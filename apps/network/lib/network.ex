defmodule Network do
  alias Network.{Peer, Topology}

  def start_peer(opts) when is_list(opts) do
    spec = %{
      id: {Peer, Keyword.fetch!(opts, :host), Keyword.fetch!(opts, :port)},
      start: {Peer, :start_link, [opts]},
      restart: :permanent,
      type: :worker
    }

    DynamicSupervisor.start_child(Network.PeerDynamicSupervisor, spec)
  end

  def start_from_topology(path, opts \\ []) when is_binary(path) and is_list(opts) do
    with {:ok, peers} <- Topology.load_file(path) do
      started =
        Enum.map(peers, fn %{host: host, port: port} = peer ->
          peer_opts =
            opts
            |> Keyword.put(:host, host)
            |> Keyword.put(:port, port)
            |> Keyword.put_new(:trusted, Map.get(peer, :trusted, false))

          start_peer(peer_opts)
        end)

      case Enum.find(started, &match?({:error, _}, &1)) do
        nil -> {:ok, Enum.map(started, fn {:ok, pid} -> pid end)}
        err -> err
      end
    end
  end

  def stop_peer(pid) when is_pid(pid) do
    DynamicSupervisor.terminate_child(Network.PeerDynamicSupervisor, pid)
  end

  def tip(pid) when is_pid(pid), do: Peer.status(pid)

  def fetch_block(pid, point, timeout \\ 60_000) when is_pid(pid) do
    Peer.fetch_block(pid, point, timeout)
  end
end
