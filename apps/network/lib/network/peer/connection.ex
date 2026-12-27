defmodule Network.Peer.Connection do
  use Supervisor

  alias Network.Mux

  alias Network.Protocol.{
    BlockFetch,
    BlockFetchServer,
    ChainSync,
    ChainSyncServer,
    KeepAlive,
    KeepAliveServer,
    LeiosFetch,
    LeiosFetchServer,
    LeiosNotify,
    LeiosNotifyServer,
    PeerSharing,
    PeerSharingServer,
    TxSubmission2
  }

  def start_link(opts) do
    Supervisor.start_link(__MODULE__, opts)
  end

  def pids(conn_sup) do
    children = Supervisor.which_children(conn_sup)

    %{
      mux: find_child(children, Mux),
      keep_alive: find_child(children, KeepAlive),
      keep_alive_server: find_child(children, KeepAliveServer),
      peer_sharing: find_child(children, PeerSharing),
      peer_sharing_server: find_child(children, PeerSharingServer),
      chain_sync: find_child(children, ChainSync),
      chain_sync_server: find_child(children, ChainSyncServer),
      block_fetch: find_child(children, BlockFetch),
      block_fetch_server: find_child(children, BlockFetchServer),
      leios_notify: find_child(children, LeiosNotify),
      leios_notify_server: find_child(children, LeiosNotifyServer),
      leios_fetch: find_child(children, LeiosFetch),
      leios_fetch_server: find_child(children, LeiosFetchServer),
      tx_submission_client: find_child(children, TxSubmission2.Client),
      tx_submission_server: find_child(children, TxSubmission2.Server)
    }
  end

  @impl true
  def init(opts) do
    peer_id = Keyword.get(opts, :peer_id, make_ref())
    consumer = Keyword.fetch!(opts, :consumer)
    mux_name = {:via, Registry, {Network.PeerRegistry, {peer_id, :mux}}}
    shadow_forge = Keyword.get(opts, :shadow_forge, false) == true
    chain_provider = Keyword.get(opts, :chain_provider)
    mempool_provider = Keyword.get(opts, :mempool_provider)
    initiator_only = Keyword.get(opts, :initiator_only, true)
    effective_initiator_only = shadow_forge or initiator_only or is_nil(chain_provider)

    mux_opts =
      opts
      |> Keyword.take([
        :socket,
        :handshake,
        :host,
        :port,
        :network_magic,
        :connect_timeout_ms,
        :handshake_timeout_ms,
        :sdu_timeout_ms,
        :inactivity_timeout_ms,
        :versions,
        :peer_sharing
      ])
      |> Keyword.put(:initiator_only, effective_initiator_only)
      |> Keyword.put(:name, mux_name)
      |> Keyword.put(:auto_activate, false)

    mux_opts =
      if shadow_forge do
        Keyword.put(mux_opts, :peer_sharing, 0)
      else
        mux_opts
      end

    handshake_ps =
      case Keyword.get(opts, :handshake) do
        %{version_data: %{peer_sharing: ps}} -> ps
        _ -> 0
      end

    local_ps = if shadow_forge, do: 0, else: Keyword.get(opts, :peer_sharing, 0)
    agreed_peer_sharing = local_ps == 1 and handshake_ps == 1

    ka_opts =
      opts
      |> Keyword.take([:keep_alive_interval_ms, :keep_alive_server_timeout_ms])
      |> rename_key(:keep_alive_interval_ms, :interval_ms)
      |> rename_key(:keep_alive_server_timeout_ms, :server_timeout_ms)
      |> Keyword.put(:mux, mux_name)
      |> Keyword.put_new(:auto_ping, true)

    cs_opts =
      opts
      |> Keyword.take([:high_mark, :low_mark, :trusted, :must_reply_timeout_ms])
      |> Keyword.put(:mux, mux_name)
      |> Keyword.put(:consumer, consumer)

    bf_opts =
      opts
      |> Keyword.take([:busy_timeout_ms, :streaming_timeout_ms])
      |> Keyword.put(:mux, mux_name)

    ps_opts = [
      mux: mux_name,
      enabled: agreed_peer_sharing,
      busy_timeout_ms: Keyword.get(opts, :peer_sharing_busy_timeout_ms, 60_000)
    ]

    ps_client_children =
      if agreed_peer_sharing do
        [
          %{
            id: PeerSharing,
            start: {PeerSharing, :start_link, [ps_opts]},
            restart: :temporary,
            significant: true
          }
        ]
      else
        []
      end

    children =
      [
        %{id: Mux, start: {Mux, :start_link, [mux_opts]}, restart: :temporary, significant: true},
        %{
          id: KeepAlive,
          start: {KeepAlive, :start_link, [ka_opts]},
          restart: :temporary,
          significant: true
        }
      ] ++
        ps_client_children ++
        [
          %{
            id: ChainSync,
            start: {ChainSync, :start_link, [cs_opts]},
            restart: :temporary,
            significant: true
          },
          %{
            id: BlockFetch,
            start: {BlockFetch, :start_link, [bf_opts]},
            restart: :temporary,
            significant: true
          }
        ]

    chain_server_children =
      if not effective_initiator_only do
        cs_srv_opts =
          opts
          |> Keyword.take([:idle_timeout_ms, :on_headers_served])
          |> rename_key(:on_headers_served, :on_served)
          |> Keyword.put_new(:idle_timeout_ms, :infinity)
          |> Keyword.put(:mux, mux_name)
          |> Keyword.put(:mode, :headers)
          |> Keyword.put(:provider, chain_provider)

        bf_srv_opts =
          opts
          |> Keyword.take([:on_blocks_served])
          |> Keyword.put(:mux, mux_name)
          |> Keyword.put(:provider, chain_provider)

        ka_srv_opts =
          opts
          |> Keyword.take([:keep_alive_responder_timeout_ms])
          |> rename_key(:keep_alive_responder_timeout_ms, :client_timeout_ms)
          |> Keyword.put_new(:client_timeout_ms, :infinity)
          |> Keyword.put(:mux, mux_name)

        ps_server_children =
          if agreed_peer_sharing do
            ps_srv_opts = [
              mux: mux_name,
              enabled: true,
              provider: Keyword.get(opts, :peer_sharing_provider),
              remote_ip: resolve_remote_ip(Keyword.get(opts, :host)),
              on_peers_shared: Keyword.get(opts, :on_peers_shared)
            ]

            [
              %{
                id: PeerSharingServer,
                start: {PeerSharingServer, :start_link, [ps_srv_opts]},
                restart: :temporary,
                significant: true
              }
            ]
          else
            []
          end

        [
          %{
            id: KeepAliveServer,
            start: {KeepAliveServer, :start_link, [ka_srv_opts]},
            restart: :temporary,
            significant: true
          }
        ] ++
          ps_server_children ++
          [
            %{
              id: ChainSyncServer,
              start: {ChainSyncServer, :start_link, [cs_srv_opts]},
              restart: :temporary,
              significant: true
            },
            %{
              id: BlockFetchServer,
              start: {BlockFetchServer, :start_link, [bf_srv_opts]},
              restart: :temporary,
              significant: true
            }
          ]
      else
        []
      end

    tx_children =
      if mempool_provider do
        client_provider =
          if shadow_forge do
            {Network.Protocol.TxSubmission2.NullProvider, nil}
          else
            mempool_provider
          end

        tx_client = %{
          id: TxSubmission2.Client,
          start:
            {TxSubmission2.Client, :start_link,
             [[mux: mux_name, provider: client_provider, max_unacked: 10]]},
          restart: :temporary,
          significant: true
        }

        tx_server =
          if not effective_initiator_only do
            [
              %{
                id: TxSubmission2.Server,
                start:
                  {TxSubmission2.Server, :start_link,
                   [[mux: mux_name, provider: mempool_provider, max_unacked: 10]]},
                restart: :temporary,
                significant: true
              }
            ]
          else
            []
          end

        [tx_client | tx_server]
      else
        []
      end

    handshake_ver =
      case Keyword.get(opts, :handshake) do
        %{version: v} when is_integer(v) -> v
        _ -> 0
      end

    leios_children =
      if Keyword.get(opts, :leios, false) == true and handshake_ver >= 16 do
        ln_opts = [
          mux: mux_name,
          subscriber: Keyword.get(opts, :leios_subscriber),
          auto_request: true,
          busy_timeout_ms: Keyword.get(opts, :leios_notify_busy_timeout_ms, :infinity)
        ]

        lf_opts = [mux: mux_name]

        leios_client_children = [
          %{
            id: LeiosNotify,
            start: {LeiosNotify, :start_link, [ln_opts]},
            restart: :temporary,
            significant: true
          },
          %{
            id: LeiosFetch,
            start: {LeiosFetch, :start_link, [lf_opts]},
            restart: :temporary,
            significant: true
          }
        ]

        leios_server_children =
          if not effective_initiator_only do
            ln_srv_opts = [
              mux: mux_name,
              provider: Keyword.get(opts, :leios_notify_provider)
            ]

            lf_srv_opts = [
              mux: mux_name,
              provider: chain_provider
            ]

            [
              %{
                id: LeiosNotifyServer,
                start: {LeiosNotifyServer, :start_link, [ln_srv_opts]},
                restart: :temporary,
                significant: true
              },
              %{
                id: LeiosFetchServer,
                start: {LeiosFetchServer, :start_link, [lf_srv_opts]},
                restart: :temporary,
                significant: true
              }
            ]
          else
            []
          end

        leios_client_children ++ leios_server_children
      else
        []
      end

    Supervisor.init(children ++ leios_children ++ chain_server_children ++ tx_children,
      strategy: :rest_for_one,
      max_restarts: 0,
      auto_shutdown: :any_significant
    )
  end

  defp find_child(children, id) do
    case List.keyfind(children, id, 0) do
      {^id, pid, _type, _mods} when is_pid(pid) -> pid
      _ -> nil
    end
  end

  defp rename_key(opts, old, new) do
    case Keyword.pop(opts, old) do
      {nil, rest} -> rest
      {val, rest} -> Keyword.put(rest, new, val)
    end
  end

  defp resolve_remote_ip(host) when is_tuple(host) and tuple_size(host) in [4, 8], do: host

  defp resolve_remote_ip(host) when is_binary(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, ip} -> ip
      _ -> nil
    end
  end

  defp resolve_remote_ip(_), do: nil
end
