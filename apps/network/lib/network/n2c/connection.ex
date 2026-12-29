defmodule Network.N2C.Connection do
  use Supervisor

  alias Network.Mux

  alias Network.Protocol.{
    ChainSyncServer,
    HandshakeN2C,
    LocalStateQueryServer,
    LocalTxMonitorServer,
    LocalTxSubmissionServer
  }

  def start_link(opts) do
    Supervisor.start_link(__MODULE__, opts)
  end

  def pids(conn_sup) do
    children = Supervisor.which_children(conn_sup)

    %{
      mux: find_child(children, Mux),
      local_chain_sync: find_child(children, ChainSyncServer),
      local_tx_submission: find_child(children, LocalTxSubmissionServer),
      local_state_query: find_child(children, LocalStateQueryServer),
      local_tx_monitor: find_child(children, LocalTxMonitorServer)
    }
  end

  @impl true
  def init(opts) do
    conn_id = Keyword.get(opts, :conn_id, make_ref())
    mux_name = {:via, Registry, {Network.PeerRegistry, {conn_id, :n2c_mux}}}
    chain_provider = Keyword.fetch!(opts, :chain_provider)
    state_provider = Keyword.fetch!(opts, :state_provider)
    mempool_provider = Keyword.fetch!(opts, :mempool_provider)

    mux_opts =
      opts
      |> Keyword.take([
        :socket,
        :handshake,
        :network_magic,
        :versions,
        :handshake_timeout_ms,
        :sdu_timeout_ms,
        :inactivity_timeout_ms
      ])
      |> Keyword.put(:name, mux_name)
      |> Keyword.put(:protocol_family, :n2c)
      |> Keyword.put(:handshake_mod, HandshakeN2C)
      |> Keyword.put_new(:handshake_timeout_ms, HandshakeN2C.default_timeout_ms())
      |> Keyword.put_new(:sdu_timeout_ms, 60_000)
      |> Keyword.put_new(:inactivity_timeout_ms, 300_000)
      |> Keyword.put_new(:handshake_role, :responder)
      |> Keyword.put(:auto_activate, false)

    children = [
      %{id: Mux, start: {Mux, :start_link, [mux_opts]}, restart: :temporary, significant: true},
      %{
        id: ChainSyncServer,
        start:
          {ChainSyncServer, :start_link,
           [
             [
               mux: mux_name,
               provider: chain_provider,
               mode: :blocks,
               protocol_id: 5,
               idle_timeout_ms: :infinity
             ]
           ]},
        restart: :temporary,
        significant: true
      },
      %{
        id: LocalTxSubmissionServer,
        start:
          {LocalTxSubmissionServer, :start_link, [[mux: mux_name, provider: mempool_provider]]},
        restart: :temporary,
        significant: true
      },
      %{
        id: LocalStateQueryServer,
        start: {LocalStateQueryServer, :start_link, [[mux: mux_name, provider: state_provider]]},
        restart: :temporary,
        significant: true
      },
      %{
        id: LocalTxMonitorServer,
        start: {LocalTxMonitorServer, :start_link, [[mux: mux_name, provider: mempool_provider]]},
        restart: :temporary,
        significant: true
      }
    ]

    Supervisor.init(children,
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
end
