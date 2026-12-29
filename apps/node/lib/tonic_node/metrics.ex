defmodule TonicNode.Metrics do
  use GenServer

  @gauge_keys [
    :tonic_chain_tip_slot,
    :tonic_chain_tip_block_no,
    :tonic_chain_tip_epoch,
    :tonic_mempool_txs,
    :tonic_mempool_bytes,
    :tonic_peers_outbound,
    :tonic_peers_inbound,
    :tonic_n2c_clients,
    :tonic_forge_kes_period,
    :tonic_forge_kes_remaining_periods,
    :tonic_forge_latency_ms_last,
    :tonic_forge_latency_ms_p50,
    :tonic_forge_latency_ms_p90,
    :tonic_genesis_caught_up
  ]

  @counter_keys [
    :tonic_blocks_applied_total,
    :tonic_blocks_rolled_back_total,
    :tonic_txs_applied_total,
    :tonic_blocks_served_total,
    :tonic_headers_served_total,
    :tonic_forge_leader_slots_total,
    :tonic_forge_blocks_forged_total,
    :tonic_forge_blocks_adopted_total,
    :tonic_forge_blocks_failed_total,
    :tonic_forge_double_sign_prevented_total,
    :tonic_forge_slots_missed_total,
    :tonic_peer_disconnects_total,
    :tonic_blocks_rejected_total,
    :tonic_mempool_rejected_total,
    :tonic_txsub_dropped_total,
    :tonic_leios_announcements_total,
    :tonic_leios_ebs_fetched_total,
    :tonic_leios_eb_txs_fetched_total,
    :tonic_leios_votes_received_total,
    :tonic_leios_votes_cast_total,
    :tonic_leios_certs_verified_total,
    :tonic_leios_certs_aggregated_total,
    :tonic_leios_ebs_applied_total,
    :tonic_peer_sharing_requests_total,
    :tonic_peer_sharing_peers_shared_total,
    :tonic_peer_sharing_peers_discovered_total
  ]

  @latency_buckets [1, 2, 5, 10, 20, 50, 100, 250, 1_000]
  @max_labeled_entries 512

  def start_link(opts \\ []) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  def set_gauge(nil, _key, _value), do: :ok

  def set_gauge(server, key, value) when key in @gauge_keys and is_integer(value) do
    table = table_for(server)
    :ets.insert(table, {key, value})
    :ok
  catch
    _, _ -> :ok
  end

  def inc_counter(server, key, delta \\ 1)

  def inc_counter(nil, _key, _delta), do: :ok

  def inc_counter(server, key, delta)
      when key in @counter_keys and is_integer(delta) and delta >= 0 do
    table = table_for(server)
    :ets.update_counter(table, key, {2, delta}, {key, 0})
    :ok
  catch
    _, _ -> :ok
  end

  def inc_labeled_counter(server, metric, labels, delta \\ 1)

  def inc_labeled_counter(nil, _metric, _labels, _delta), do: :ok

  def inc_labeled_counter(server, metric, labels, delta)
      when is_atom(metric) and (is_map(labels) or is_list(labels)) and is_integer(delta) and
             delta >= 0 do
    table = table_for(server)
    sorted_labels = labels |> Enum.map(fn {k, v} -> {to_string(k), to_string(v)} end) |> Enum.sort()
    ets_key = {:labeled_counter, Atom.to_string(metric), sorted_labels}

    bounded_key =
      if :ets.member(table, ets_key) or :ets.info(table, :size) < @max_labeled_entries do
        ets_key
      else
        {:labeled_counter, Atom.to_string(metric), [{"overflow", "true"}]}
      end

    :ets.update_counter(table, bounded_key, {2, delta}, {bounded_key, 0})
    :ok
  catch
    _, _ -> :ok
  end

  def set_labeled_gauge(nil, _metric, _labels, _value), do: :ok

  def set_labeled_gauge(server, metric, labels, value)
      when is_atom(metric) and (is_map(labels) or is_list(labels)) and is_integer(value) do
    table = table_for(server)
    sorted_labels = labels |> Enum.map(fn {k, v} -> {to_string(k), to_string(v)} end) |> Enum.sort()
    ets_key = {:labeled_gauge, Atom.to_string(metric), sorted_labels}

    if :ets.member(table, ets_key) or :ets.info(table, :size) < @max_labeled_entries do
      :ets.insert(table, {ets_key, value})
    end

    :ok
  catch
    _, _ -> :ok
  end

  def set_pool_kes_remaining(nil, _pool_id_hex, _remaining), do: :ok

  def set_pool_kes_remaining(server, pool_id_hex, remaining)
      when is_binary(pool_id_hex) and is_integer(remaining) do
    table = table_for(server)
    :ets.insert(table, {{:__pool_kes__, pool_id_hex}, remaining})
    recompute_min_pool_kes(table)
    :ok
  catch
    _, _ -> :ok
  end

  def clear_pool_kes_remaining(nil, _pool_id_hex), do: :ok

  def clear_pool_kes_remaining(server, pool_id_hex) when is_binary(pool_id_hex) do
    table = table_for(server)
    :ets.delete(table, {:__pool_kes__, pool_id_hex})
    recompute_min_pool_kes(table)
    :ok
  catch
    _, _ -> :ok
  end

  defp recompute_min_pool_kes(table) do
    values =
      :ets.match_object(table, {{:__pool_kes__, :_}, :_})
      |> Enum.map(fn {_k, v} -> v end)

    min_val =
      case values do
        [] -> 0
        list -> Enum.min(list)
      end

    :ets.insert(table, {:tonic_forge_kes_remaining_periods, min_val})
  end

  def observe_forge_latency(nil, _ms), do: :ok

  def observe_forge_latency(server, ms) when is_integer(ms) and ms >= 0 do
    GenServer.call(server, {:observe_forge_latency, ms})
  catch
    _, _ -> :ok
  end

  def snapshot(server) do
    {table, started_ms} = table_and_start_for(server)

    values =
      (@gauge_keys ++ @counter_keys)
      |> Map.new(fn k ->
        val =
          case :ets.lookup(table, k) do
            [{^k, v}] -> v
            [] -> 0
          end

        {k, val}
      end)

    uptime_s = max(div(System.monotonic_time(:millisecond) - started_ms, 1_000), 0)
    Map.put(values, :tonic_uptime_seconds, uptime_s)
  end

  def port(server), do: GenServer.call(server, :port)

  def prometheus_text(server) do
    table = table_for(server)
    snap = snapshot(server)

    gauge_lines =
      Enum.flat_map(@gauge_keys ++ [:tonic_uptime_seconds], fn k ->
        name = Atom.to_string(k)
        ["# TYPE #{name} gauge", "#{name} #{Map.fetch!(snap, k)}"]
      end)

    counter_lines =
      Enum.flat_map(@counter_keys, fn k ->
        name = Atom.to_string(k)
        ["# TYPE #{name} counter", "#{name} #{Map.fetch!(snap, k)}"]
      end)

    labeled_lines = format_labeled_counters(table)
    labeled_gauge_lines = format_labeled_gauges(table)
    hist_lines = format_forge_latency_histogram(table)

    Enum.join(gauge_lines ++ counter_lines ++ labeled_lines ++ labeled_gauge_lines ++ hist_lines, "\n") <>
      "\n"
  end

  @max_http_conns 32

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    table = :ets.new(:tonic_node_metrics, [:set, :public, read_concurrency: true, write_concurrency: true])
    started_at_ms = System.monotonic_time(:millisecond)
    :persistent_term.put({__MODULE__, self()}, {table, started_at_ms})
    conn_counter = :atomics.new(1, signed: true)

    Enum.each(@gauge_keys ++ @counter_keys, fn k ->
      :ets.insert(table, {k, 0})
    end)

    :ets.insert(table, {:__meta_table__, table})

    {listen_socket, port, acceptor_pid} =
      case Keyword.get(opts, :metrics_port) do
        nil ->
          {nil, nil, nil}

        p when is_integer(p) and p >= 0 ->
          host = Keyword.get(opts, :metrics_host, {127, 0, 0, 1})
          ip = parse_ip(host)

          {:ok, ls} =
            :gen_tcp.listen(p, [
              :binary,
              {:ip, ip},
              {:active, false},
              {:packet, :raw},
              {:reuseaddr, true}
            ])

          {:ok, actual_port} = :inet.port(ls)
          server_pid = self()
          pid = spawn_link(fn -> accept_loop(ls, server_pid, conn_counter) end)
          {ls, actual_port, pid}
      end

    {:ok,
     %{
       table: table,
       started_at_ms: started_at_ms,
       listen_socket: listen_socket,
       port: port,
       acceptor_pid: acceptor_pid,
       latency_samples: [],
       latency_count: 0,
       latency_sum: 0
     }}
  end

  @impl true
  def handle_call(:table, _from, state), do: {:reply, state.table, state}
  def handle_call(:started_at_ms, _from, state), do: {:reply, state.started_at_ms, state}
  def handle_call(:port, _from, state), do: {:reply, state.port, state}

  def handle_call({:observe_forge_latency, ms}, _from, state) do
    samples = [ms | state.latency_samples] |> Enum.take(256)
    count = state.latency_count + 1
    sum = state.latency_sum + ms
    sorted = Enum.sort(samples)
    p50 = percentile(sorted, 50)
    p90 = percentile(sorted, 90)

    :ets.insert(state.table, {:tonic_forge_latency_ms_last, ms})
    :ets.insert(state.table, {:tonic_forge_latency_ms_p50, p50})
    :ets.insert(state.table, {:tonic_forge_latency_ms_p90, p90})
    :ets.insert(state.table, {:__forge_latency_sum__, sum})
    :ets.insert(state.table, {:__forge_latency_count__, count})

    Enum.each(@latency_buckets, fn b ->
      if ms <= b do
        :ets.update_counter(state.table, {:__forge_latency_bucket__, b}, {2, 1}, {{:__forge_latency_bucket__, b}, 0})
      end
    end)

    :ets.update_counter(
      state.table,
      {:__forge_latency_bucket__, "+Inf"},
      {2, 1},
      {{:__forge_latency_bucket__, "+Inf"}, 0}
    )

    {:reply, :ok, %{state | latency_samples: samples, latency_count: count, latency_sum: sum}}
  end

  @impl true
  def handle_info({:EXIT, pid, :normal}, %{acceptor_pid: pid} = state) do
    {:noreply, %{state | acceptor_pid: nil}}
  end

  def handle_info({:EXIT, _pid, :normal}, state), do: {:noreply, state}
  def handle_info({:EXIT, _pid, :shutdown}, state), do: {:stop, :shutdown, state}
  def handle_info({:EXIT, _pid, {:shutdown, _} = reason}, state), do: {:stop, reason, state}
  def handle_info({:EXIT, _pid, reason}, state), do: {:stop, reason, state}

  @impl true
  def terminate(_reason, state) do
    :persistent_term.erase({__MODULE__, self()})
    if state.listen_socket, do: :gen_tcp.close(state.listen_socket)
    :ok
  catch
    _, _ -> :ok
  end

  defp table_for(pid) when is_pid(pid) do
    case :persistent_term.get({__MODULE__, pid}, nil) do
      {table, _started_ms} ->
        table

      nil ->
        case Process.get({__MODULE__, :table_cache, pid}) do
          nil ->
            t = GenServer.call(pid, :table)
            Process.put({__MODULE__, :table_cache, pid}, t)
            t

          t ->
            t
        end
    end
  end

  defp table_for(name) do
    case GenServer.whereis(name) do
      pid when is_pid(pid) -> table_for(pid)
      nil -> GenServer.call(name, :table)
    end
  end

  defp table_and_start_for(pid) when is_pid(pid) do
    case :persistent_term.get({__MODULE__, pid}, nil) do
      {table, started_ms} -> {table, started_ms}
      nil -> {table_for(pid), GenServer.call(pid, :started_at_ms)}
    end
  end

  defp table_and_start_for(name) do
    case GenServer.whereis(name) do
      pid when is_pid(pid) -> table_and_start_for(pid)
      nil -> {table_for(name), GenServer.call(name, :started_at_ms)}
    end
  end

  defp accept_loop(listen_socket, server_pid, conn_counter) do
    case :gen_tcp.accept(listen_socket) do
      {:ok, sock} ->
        if :atomics.add_get(conn_counter, 1, 1) <= @max_http_conns do
          spawn(fn ->
            try do
              handle_http(sock, server_pid)
            after
              :atomics.sub(conn_counter, 1, 1)
            end
          end)
        else
          :atomics.sub(conn_counter, 1, 1)
          :gen_tcp.close(sock)
        end

        accept_loop(listen_socket, server_pid, conn_counter)

      {:error, :closed} ->
        :ok

      {:error, _} ->
        Process.sleep(50)
        accept_loop(listen_socket, server_pid, conn_counter)
    end
  end

  defp handle_http(sock, server_pid) do
    case :gen_tcp.recv(sock, 0, 2_000) do
      {:ok, req} ->
        body = prometheus_text(server_pid)

        response =
          if String.starts_with?(req, "GET /metrics") or String.starts_with?(req, "GET / ") do
            [
              "HTTP/1.1 200 OK\r\n",
              "content-type: text/plain; version=0.0.4\r\n",
              "content-length: #{byte_size(body)}\r\n",
              "connection: close\r\n\r\n",
              body
            ]
          else
            [
              "HTTP/1.1 404 Not Found\r\n",
              "content-length: 0\r\n",
              "connection: close\r\n\r\n"
            ]
          end

        :gen_tcp.send(sock, response)

      _ ->
        :ok
    end
  after
    :gen_tcp.close(sock)
  end

  defp percentile([], _p), do: 0

  defp percentile(sorted, p) do
    n = length(sorted)
    idx = max(div((n - 1) * p + 99, 100), 0) |> min(n - 1)
    Enum.at(sorted, idx, 0)
  end

  defp format_labeled_counters(table) do
    entries = :ets.match_object(table, {{:labeled_counter, :_, :_}, :_})

    entries
    |> Enum.group_by(fn {{:labeled_counter, name, _labels}, _v} -> name end)
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.flat_map(fn {name, items} ->
      lines =
        items
        |> Enum.sort_by(fn {{:labeled_counter, _, labels}, _} -> labels end)
        |> Enum.map(fn {{:labeled_counter, _, labels}, val} ->
          label_str =
            Enum.map_join(labels, ",", fn {k, v} ->
              ~s(#{k}="#{escape_label(v)}")
            end)

          "#{name}{#{label_str}} #{val}"
        end)

      ["# TYPE #{name} counter" | lines]
    end)
  end

  defp format_labeled_gauges(table) do
    entries = :ets.match_object(table, {{:labeled_gauge, :_, :_}, :_})

    entries
    |> Enum.group_by(fn {{:labeled_gauge, name, _labels}, _v} -> name end)
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.flat_map(fn {name, items} ->
      lines =
        items
        |> Enum.sort_by(fn {{:labeled_gauge, _, labels}, _} -> labels end)
        |> Enum.map(fn {{:labeled_gauge, _, labels}, val} ->
          label_str =
            Enum.map_join(labels, ",", fn {k, v} ->
              ~s(#{k}="#{escape_label(v)}")
            end)

          "#{name}{#{label_str}} #{val}"
        end)

      ["# TYPE #{name} gauge" | lines]
    end)
  end

  defp format_forge_latency_histogram(table) do
    count =
      case :ets.lookup(table, :__forge_latency_count__) do
        [{:__forge_latency_count__, v}] -> v
        [] -> 0
      end

    sum =
      case :ets.lookup(table, :__forge_latency_sum__) do
        [{:__forge_latency_sum__, v}] -> v
        [] -> 0
      end

    bucket_lines =
      Enum.map(@latency_buckets ++ ["+Inf"], fn b ->
        val =
          case :ets.lookup(table, {:__forge_latency_bucket__, b}) do
            [{{:__forge_latency_bucket__, ^b}, v}] -> v
            [] -> 0
          end

        ~s(tonic_forge_latency_ms_bucket{le="#{b}"} #{val})
      end)

    ["# TYPE tonic_forge_latency_ms histogram"] ++
      bucket_lines ++
      ["tonic_forge_latency_ms_sum #{sum}", "tonic_forge_latency_ms_count #{count}"]
  end

  defp escape_label(str) do
    str
    |> String.replace("\\", "\\\\")
    |> String.replace("\"", "\\\"")
    |> String.replace("\n", " ")
  end

  defp parse_ip(ip) when is_tuple(ip), do: ip

  defp parse_ip(host) when is_binary(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, tuple} -> tuple
      {:error, _} -> {127, 0, 0, 1}
    end
  end
end
