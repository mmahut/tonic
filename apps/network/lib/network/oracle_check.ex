defmodule Network.OracleCheck do
  alias Network.Mux
  alias Network.Protocol.ChainSync

  def verify_points(host, port, magic, points, opts \\ [])
      when is_binary(host) and is_integer(port) and is_integer(magic) and is_list(points) do
    timeout_ms = Keyword.get(opts, :timeout_ms, 30_000)
    parent = self()
    req_ref = make_ref()

    {worker, mon_ref} =
      spawn_monitor(fn ->
        Process.flag(:trap_exit, true)
        res = do_verify_points(host, port, magic, points, opts)
        send(parent, {:oracle_check_result, req_ref, res})
      end)

    receive do
      {:oracle_check_result, ^req_ref, res} ->
        Process.demonitor(mon_ref, [:flush])
        res

      {:DOWN, ^mon_ref, :process, ^worker, reason} ->
        {:error, {:oracle_check_exit, reason}}
    after
      timeout_ms ->
        Process.demonitor(mon_ref, [:flush])
        Process.exit(worker, :kill)
        {:error, :oracle_check_timeout}
    end
  end

  defp do_verify_points(host, port, magic, points, opts) do
    connect_timeout = Keyword.get(opts, :connect_timeout_ms, 10_000)
    handshake_timeout = Keyword.get(opts, :handshake_timeout_ms, 10_000)

    case Mux.start_link(
           host: host,
           port: port,
           network_magic: magic,
           connect_timeout_ms: connect_timeout,
           handshake_timeout_ms: handshake_timeout,
           auto_activate: false
         ) do
      {:ok, mux} ->
        try do
          with {:ok, cs} <- ChainSync.start_link(mux: mux),
               :ok <- Mux.activate(mux),
               {:ok, %{version: version}} <- Mux.negotiated(mux) do
            result = check_each_point(cs, points, %{matched: 0, not_found: 0, ahead: 0, tip: nil})
            safe_stop(cs)
            {:ok, Map.put(result, :negotiated_version, version)}
          end
        after
          safe_close(mux)
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp check_each_point(_cs, [], acc), do: acc

  defp check_each_point(cs, [{slot, hash} = pt | rest], acc)
       when is_integer(slot) and is_binary(hash) and byte_size(hash) == 32 do
    case safe_intersect(cs, pt) do
      {:ok, {:found, ^pt, tip}} ->
        check_each_point(cs, rest, %{acc | matched: acc.matched + 1, tip: tip})

      {:ok, {:not_found, tip}} ->
        tip_slot =
          case tip.point do
            {s, _} -> s
            :origin -> 0
          end

        next =
          if tip_slot < slot do
            %{acc | ahead: acc.ahead + 1, tip: tip}
          else
            %{acc | not_found: acc.not_found + 1, tip: tip}
          end

        check_each_point(cs, rest, next)

      {:error, _reason} ->
        %{acc | not_found: acc.not_found + 1 + length(rest)}
    end
  end

  defp safe_intersect(cs, pt) do
    ChainSync.find_intersect(cs, [pt])
  catch
    :exit, reason -> {:error, {:exit, reason}}
  end

  defp safe_stop(cs) do
    ChainSync.stop(cs, 2_000)
  catch
    :exit, _ -> :ok
  end

  defp safe_close(mux) do
    Mux.close(mux)
  catch
    :exit, _ -> :ok
  end
end
