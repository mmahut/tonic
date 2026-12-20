defmodule Network.N2N.InboundConnection do
  use Supervisor

  alias Network.Mux

  alias Network.Protocol.{
    BlockFetchServer,
    ChainSyncServer,
    KeepAlive,
    KeepAliveServer,
    LeiosFetchServer,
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
      keep_alive_server: find_child(children, KeepAliveServer),
      keep_alive_client: find_child(children, KeepAlive),
      peer_sharing_server: find_child(children, PeerSharingServer),
      peer_sharing_client: find_child(children, PeerSharing),
      chain_sync_server: find_child(children, ChainSyncServer),
      block_fetch_server: find_child(children, BlockFetchServer),
      leios_notify_server: find_child(children, LeiosNotifyServer),
      leios_fetch_server: find_child(children, LeiosFetchServer),
      tx_submission_server: find_child(children, TxSubmission2.Server),
      tx_submission_client: find_child(children, TxSubmission2.Client)
    }
  end

  @impl true
  def init(opts) do
    conn_id = Keyword.get(opts, :conn_id, make_ref())
    mux_name = {:via, Registry, {Network.PeerRegistry, {conn_id, :inbound_mux}}}
    chain_provider = Keyword.fetch!(opts, :chain_provider)
    mempool_provider = Keyword.get(opts, :mempool_provider)
    duplex = Keyword.get(opts, :duplex, false)

    mux_opts =
      opts
      |> Keyword.take([
        :socket,
        :handshake,
        :network_magic,
        :handshake_timeout_ms,
        :sdu_timeout_ms,
        :inactivity_timeout_ms,
        :versions,
        :initiator_only,
        :peer_sharing
      ])
      |> Keyword.put_new(:inactivity_timeout_ms, 300_000)
      |> Keyword.put(:name, mux_name)
      |> Keyword.put(:protocol_family, :n2n)
      |> Keyword.put_new(:handshake_role, :responder)
      |> Keyword.put(:auto_activate, false)

    ka_opts =
      opts
      |> Keyword.take([:keep_alive_client_timeout_ms])
      |> rename_key(:keep_alive_client_timeout_ms, :client_timeout_ms)
      |> Keyword.put(:mux, mux_name)

    cs_opts =
      opts
      |> Keyword.take([:idle_timeout_ms, :on_headers_served])
      |> rename_key(:on_headers_served, :on_served)
      |> Keyword.put(:mux, mux_name)
      |> Keyword.put(:provider, chain_provider)
      |> Keyword.put(:mode, :headers)

    bf_opts =
      opts
      |> Keyword.take([:on_blocks_served])
      |> Keyword.put(:mux, mux_name)
      |> Keyword.put(:provider, chain_provider)

    handshake_ps =
      case Keyword.get(opts, :handshake) do
        %{version_data: %{peer_sharing: ps}} -> ps
        _ -> 0
      end

    agreed_peer_sharing = Keyword.get(opts, :peer_sharing, 0) == 1 and handshake_ps == 1

    ps_server_children =
      if agreed_peer_sharing do
        ps_srv_opts = [
          mux: mux_name,
          enabled: true,
          provider: Keyword.get(opts, :peer_sharing_provider),
          remote_ip: Keyword.get(opts, :remote_ip),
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

    base_children =
      [
        %{id: Mux, start: {Mux, :start_link, [mux_opts]}, restart: :temporary, significant: true},
        %{
          id: KeepAliveServer,
          start: {KeepAliveServer, :start_link, [ka_opts]},
          restart: :temporary,
          significant: true
        }
      ] ++
        ps_server_children ++
        [
          %{
            id: ChainSyncServer,
            start: {ChainSyncServer, :start_link, [cs_opts]},
            restart: :temporary,
            significant: true
          },
          %{
            id: BlockFetchServer,
            start: {BlockFetchServer, :start_link, [bf_opts]},
            restart: :temporary,
            significant: true
          }
        ]

    keep_alive_client_children =
      if duplex do
        ka_client_opts = [
          mux: mux_name,
          auto_ping: true,
          interval_ms: Keyword.get(opts, :keep_alive_interval_ms, 10_000)
        ]

        ps_client_children =
          if agreed_peer_sharing do
            ps_client_opts = [
              mux: mux_name,
              enabled: true,
              busy_timeout_ms: Keyword.get(opts, :peer_sharing_busy_timeout_ms, 60_000)
            ]

            [
              %{
                id: PeerSharing,
                start: {PeerSharing, :start_link, [ps_client_opts]},
                restart: :temporary,
                significant: true
              }
            ]
          else
            []
          end

        [
          %{
            id: KeepAlive,
            start: {KeepAlive, :start_link, [ka_client_opts]},
            restart: :temporary,
            significant: true
          }
        ] ++ ps_client_children
      else
        []
      end

    tx_children =
      if mempool_provider do
        tx_server_opts = [
          mux: mux_name,
          provider: mempool_provider,
          max_unacked: 10,
          on_tx_rejected: Keyword.get(opts, :on_tx_rejected)
        ]

        tx_server = %{
          id: TxSubmission2.Server,
          start: {TxSubmission2.Server, :start_link, [tx_server_opts]},
          restart: :temporary,
          significant: true
        }

        tx_client =
          if duplex do
            [
              %{
                id: TxSubmission2.Client,
                start:
                  {TxSubmission2.Client, :start_link,
                   [[mux: mux_name, provider: mempool_provider, max_unacked: 10]]},
                restart: :temporary,
                significant: true
              }
            ]
          else
            []
          end

        [tx_server | tx_client]
      else
        []
      end

    handshake_ver =
      case Keyword.get(opts, :handshake) do
        %{version: v} when is_integer(v) -> v
        _ -> 0
      end

    leios_children =
      if Keyword.get(opts, :leios, false) == true and handshake_ver >= 17 do
        [
          %{
            id: LeiosNotifyServer,
            start:
              {LeiosNotifyServer, :start_link,
               [[mux: mux_name, provider: Keyword.get(opts, :leios_notify_provider)]]},
            restart: :temporary,
            significant: true
          },
          %{
            id: LeiosFetchServer,
            start: {LeiosFetchServer, :start_link, [[mux: mux_name, provider: chain_provider]]},
            restart: :temporary,
            significant: true
          }
        ]
      else
        []
      end

    Supervisor.init(
      base_children ++ keep_alive_client_children ++ tx_children ++ leios_children,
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
end
