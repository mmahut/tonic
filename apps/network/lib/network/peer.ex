defmodule Network.Peer do
  use GenServer

  alias Network.Mux
  alias Network.Peer.Connection
  alias Network.Protocol.{BlockFetch, ChainSync, Handshake, LeiosFetch, PeerSharing}
  alias Network.Protocol.ChainSync.Pipeline

  @default_reconnect_min_ms 1_000
  @default_reconnect_max_ms 15_000
  @stable_connection_ms 10_000
  @max_recent_points 32
  @max_fetch_queue 64

  def start_link(opts) do
    {gen_opts, peer_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, peer_opts, gen_opts)
  end

  def status(peer), do: GenServer.call(peer, :status)

  def fetch_block(peer, point, timeout \\ 125_000) do
    GenServer.call(peer, {:fetch_block, point, timeout}, timeout + 5_000)
  end

  def fetch_range(peer, from_point, to_point, timeout \\ 125_000) do
    GenServer.call(peer, {:fetch_range, from_point, to_point, timeout}, timeout + 5_000)
  end

  def fetch_eb(peer, point, timeout \\ 60_000) do
    case GenServer.call(peer, :leios_fetch_pid) do
      {:ok, lf_pid} -> LeiosFetch.fetch_eb(lf_pid, point, timeout)
      {:error, _} = err -> err
    end
  end

  def fetch_eb_txs(peer, point, indices, tx_count \\ nil, timeout \\ 60_000) do
    case GenServer.call(peer, :leios_fetch_pid) do
      {:ok, lf_pid} -> LeiosFetch.fetch_eb_txs(lf_pid, point, indices, tx_count, timeout)
      {:error, _} = err -> err
    end
  end

  def reset_sync(peer) do
    GenServer.cast(peer, :reset_sync)
  end

  def pause_sync(peer) do
    GenServer.cast(peer, :pause_sync)
  end

  def resume_sync(peer) do
    GenServer.cast(peer, :resume_sync)
  end

  def share_request(peer, amount, timeout \\ 65_000)
      when is_integer(amount) and amount >= 0 and amount <= 255 do
    case GenServer.call(peer, :peer_sharing_pid) do
      {:ok, ps_pid} ->
        safe_call(fn -> PeerSharing.share_request(ps_pid, amount, timeout) end)

      {:error, _} = err ->
        err
    end
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    state = %{
      peer_id: make_ref(),
      host: Keyword.fetch!(opts, :host),
      port: Keyword.fetch!(opts, :port),
      opts: opts,
      start_from: Keyword.get(opts, :start_from, :tip),
      start_points: Keyword.get(opts, :start_points, [:origin]),
      points_fn: Keyword.get(opts, :points_fn),
      fetch_blocks: Keyword.get(opts, :fetch_blocks, false),
      subscriber: Keyword.get(opts, :subscriber),
      leios_subscriber: Keyword.get(opts, :leios_subscriber),
      low_mark: Keyword.get(opts, :low_mark, ChainSync.default_low_mark()),
      high_mark: Keyword.get(opts, :high_mark, ChainSync.default_high_mark()),
      reconnect_min_ms: Keyword.get(opts, :reconnect_min_ms, @default_reconnect_min_ms),
      reconnect_max_ms: Keyword.get(opts, :reconnect_max_ms, @default_reconnect_max_ms),
      backoff_ms: Keyword.get(opts, :reconnect_min_ms, @default_reconnect_min_ms),
      connected_at_ms: nil,
      status: :connecting,
      connect_ref: nil,
      conn_sup: nil,
      conn_ref: nil,
      mux: nil,
      chain_sync: nil,
      block_fetch: nil,
      keep_alive: nil,
      leios_notify: nil,
      leios_fetch: nil,
      peer_sharing: nil,
      peer_sharing_enabled: false,
      negotiated_version: nil,
      server_tip: nil,
      current_point: :origin,
      current_block_no: nil,
      recent_points: [],
      point_heights: %{},
      in_flight: 0,
      sync_paused: false,
      headers_seen: 0,
      rollbacks_seen: 0,
      blocks_fetched: 0,
      last_block: nil,
      reconnect_count: 0,
      had_connected: false,
      last_error: nil,
      fetch_queue: :queue.new(),
      fetch_queue_len: 0,
      fetch_job_ref: nil,
      fetch_worker_ref: nil,
      fetch_worker_meta: nil
    }

    send(self(), :connect)
    {:ok, state}
  end

  @impl true
  def handle_call(:status, _from, state) do
    reply = %{
      host: state.host,
      port: state.port,
      status: state.status,
      negotiated_version: state.negotiated_version,
      peer_sharing_enabled: state.peer_sharing_enabled,
      tip: state.server_tip,
      current_point: state.current_point,
      current_block_no: state.current_block_no,
      headers_seen: state.headers_seen,
      rollbacks_seen: state.rollbacks_seen,
      blocks_fetched: state.blocks_fetched,
      last_block_hash: if(state.last_block, do: state.last_block.hash, else: nil),
      reconnect_count: state.reconnect_count,
      last_error: state.last_error
    }

    {:reply, reply, state}
  end

  def handle_call(:peer_sharing_pid, _from, %{conn_sup: nil} = state) do
    {:reply, {:error, :not_connected}, state}
  end

  def handle_call(:peer_sharing_pid, _from, %{peer_sharing_enabled: false} = state) do
    {:reply, {:error, :peer_sharing_disabled}, state}
  end

  def handle_call(:peer_sharing_pid, _from, %{peer_sharing: nil} = state) do
    {:reply, {:error, :peer_sharing_disabled}, state}
  end

  def handle_call(:peer_sharing_pid, _from, %{peer_sharing: ps_pid} = state) do
    {:reply, {:ok, ps_pid}, state}
  end

  def handle_call({:fetch_block, _point, _timeout}, _from, %{block_fetch: nil} = state) do
    {:reply, {:error, :not_connected}, state}
  end

  def handle_call({:fetch_block, point, timeout}, from, state) do
    next = enqueue_fetch(state, {:single, point, timeout, from})
    {:noreply, maybe_start_fetch_worker(next)}
  end

  def handle_call(:leios_fetch_pid, _from, %{leios_fetch: nil} = state) do
    {:reply, {:error, :not_connected}, state}
  end

  def handle_call(:leios_fetch_pid, _from, %{leios_fetch: lf} = state) do
    {:reply, {:ok, lf}, state}
  end

  def handle_call({:fetch_range, _from_pt, _to_pt, _timeout}, _from, %{block_fetch: nil} = state) do
    {:reply, {:error, :not_connected}, state}
  end

  def handle_call({:fetch_range, from_pt, to_pt, timeout}, from, state) do
    next = enqueue_fetch(state, {:range, from_pt, to_pt, timeout, from})
    {:noreply, maybe_start_fetch_worker(next)}
  end

  @impl true
  def handle_cast(:reset_sync, state) do
    {:noreply, trigger_disconnect(%{state | backoff_ms: 100}, :sync_reset)}
  end

  def handle_cast(:pause_sync, state) do
    {:noreply, %{state | sync_paused: true}}
  end

  def handle_cast(:resume_sync, state) do
    {:noreply, maybe_drive_pipeline(%{state | sync_paused: false})}
  end

  @impl true
  def handle_info(:connect, %{conn_sup: pid} = state) when is_pid(pid) do
    {:noreply, state}
  end

  def handle_info(:connect, %{connect_ref: ref} = state) when is_reference(ref) do
    {:noreply, state}
  end

  def handle_info(:connect, state) do
    peer_pid = self()

    conn_opts =
      state.opts
      |> Keyword.put(:peer_id, make_ref())
      |> Keyword.put(:consumer, peer_pid)
      |> then(fn opts ->
        if is_pid(state.leios_subscriber),
          do: Keyword.put(opts, :leios_subscriber, peer_pid),
          else: opts
      end)

    start_points =
      cond do
        is_function(state.points_fn, 0) ->
          case state.points_fn.() do
            pts when is_list(pts) and pts != [] -> pts
            _ -> [:origin]
          end

        state.recent_points != [] ->
          state.recent_points ++ [:origin]

        state.start_from == :tip ->
          [:origin]

        true ->
          state.start_points
      end

    start_from =
      if is_function(state.points_fn, 0) do
        :points
      else
        state.start_from
      end

    has_recent = is_function(state.points_fn, 0) or state.recent_points != []

    {_pid, ref} =
      spawn_monitor(fn ->
        result = establish_connection(conn_opts, start_points, start_from, has_recent)
        send(peer_pid, {:connect_result, result})
      end)

    {:noreply, %{state | status: :connecting, connect_ref: ref}}
  end

  def handle_info({:connect_result, {:ok, conn_info}}, state) do
    if state.connect_ref, do: Process.demonitor(state.connect_ref, [:flush])
    conn_ref = Process.monitor(conn_info.conn_sup)

    was_reconnect = state.had_connected
    resumed_point = conn_info.found_point

    point_heights =
      case {conn_info.found_point, conn_info.block_no} do
        {{_, _} = pt, bno} when is_integer(bno) -> Map.put(state.point_heights, pt, bno)
        _ -> state.point_heights
      end

    next = %{
      state
      | connect_ref: nil,
        conn_sup: conn_info.conn_sup,
        conn_ref: conn_ref,
        mux: conn_info.pids.mux,
        chain_sync: conn_info.pids.chain_sync,
        block_fetch: conn_info.pids.block_fetch,
        keep_alive: conn_info.pids.keep_alive,
        leios_notify: conn_info.pids.leios_notify,
        leios_fetch: conn_info.pids.leios_fetch,
        peer_sharing: conn_info.pids.peer_sharing,
        peer_sharing_enabled: conn_info.peer_sharing_enabled,
        negotiated_version: conn_info.version,
        server_tip: conn_info.tip,
        current_point: conn_info.found_point,
        current_block_no: conn_info.block_no,
        recent_points: push_point(state.recent_points, conn_info.found_point),
        point_heights: trim_heights(point_heights, state.recent_points, conn_info.found_point),
        connected_at_ms: System.monotonic_time(:millisecond),
        last_error: nil,
        in_flight: 0,
        sync_paused: false,
        had_connected: true,
        status: conn_info.status
    }

    notify_subscriber(
      next,
      {:connected,
       %{
         version: conn_info.version,
         tip: conn_info.tip,
         peer_sharing_enabled: conn_info.peer_sharing_enabled
       }}
    )

    if was_reconnect do
      notify_subscriber(
        next,
        {:reconnected,
         %{version: conn_info.version, tip: conn_info.tip, resumed_point: resumed_point}}
      )
    end

    {:noreply, maybe_drive_pipeline(next)}
  end

  def handle_info({:connect_result, {:error, reason}}, state) do
    if state.connect_ref, do: Process.demonitor(state.connect_ref, [:flush])
    {:noreply, schedule_reconnect(%{state | connect_ref: nil}, reason)}
  end

  def handle_info({:chain_sync, :await_reply}, state) do
    next = %{state | status: :at_tip}
    notify_subscriber(next, {:at_tip, next.server_tip})
    {:noreply, next}
  end

  def handle_info({:chain_sync, {:roll_forward, header, tip}}, state) do
    point =
      if is_integer(header.slot) do
        {header.slot, header.hash}
      else
        state.current_point
      end

    block_no =
      header.block_no ||
        if(is_integer(state.current_block_no), do: state.current_block_no + 1, else: nil)

    recent_points = push_point(state.recent_points, point)

    point_heights =
      if match?({_, _}, point) and is_integer(block_no) do
        state.point_heights
        |> Map.put(point, block_no)
        |> trim_heights(recent_points, point)
      else
        state.point_heights
      end

    at_tip = is_integer(block_no) and block_no >= tip.block_no

    next = %{
      state
      | server_tip: tip,
        current_point: point,
        current_block_no: block_no,
        recent_points: recent_points,
        point_heights: point_heights,
        in_flight: max(state.in_flight - 1, 0),
        headers_seen: state.headers_seen + 1,
        status: if(at_tip, do: :at_tip, else: :syncing)
    }

    notify_subscriber(next, {:roll_forward, header, tip})

    next =
      if next.fetch_blocks and match?({_, _}, point) do
        next
        |> enqueue_fetch({:auto, point, header.hash, 125_000})
        |> maybe_start_fetch_worker()
      else
        next
      end

    {:noreply, maybe_drive_pipeline(next)}
  end

  def handle_info({:chain_sync, {:roll_backward, point, tip}}, state) do
    recent_points = trim_points(state.recent_points, point)

    block_no =
      case point do
        :origin -> 0
        pt -> Map.get(state.point_heights, pt)
      end

    next = %{
      state
      | server_tip: tip,
        current_point: point,
        current_block_no: block_no,
        recent_points: recent_points,
        in_flight: max(state.in_flight - 1, 0),
        rollbacks_seen: state.rollbacks_seen + 1
    }

    notify_subscriber(next, {:roll_backward, point, tip})
    {:noreply, maybe_drive_pipeline(next)}
  end

  def handle_info({:fetch_worker_done, job_ref, result}, %{fetch_job_ref: job_ref} = state) do
    if state.fetch_worker_ref, do: Process.demonitor(state.fetch_worker_ref, [:flush])
    meta = state.fetch_worker_meta
    base = %{state | fetch_job_ref: nil, fetch_worker_ref: nil, fetch_worker_meta: nil}
    next = handle_fetch_result(meta, result, base)
    {:noreply, maybe_start_fetch_worker(next)}
  end

  def handle_info({:fetch_worker_done, _stale_ref, _result}, state) do
    {:noreply, state}
  end

  def handle_info({:leios_notify, _ln_pid, event}, state) do
    if is_pid(state.leios_subscriber) do
      send(state.leios_subscriber, {:leios_notify, self(), event})
    end

    {:noreply, state}
  end

  def handle_info({:DOWN, ref, :process, _pid, reason}, %{connect_ref: ref} = state) do
    {:noreply, schedule_reconnect(%{state | connect_ref: nil}, {:connect_crash, reason})}
  end

  def handle_info({:DOWN, ref, :process, _pid, reason}, %{fetch_worker_ref: ref} = state) do
    meta = state.fetch_worker_meta
    base = %{state | fetch_job_ref: nil, fetch_worker_ref: nil, fetch_worker_meta: nil}
    next = handle_fetch_result(meta, {:error, {:fetch_worker_exit, reason}}, base)
    {:noreply, maybe_start_fetch_worker(next)}
  end

  def handle_info({:DOWN, ref, :process, _pid, reason}, %{conn_ref: ref} = state) do
    {:noreply, handle_disconnect(state, reason)}
  end

  def handle_info({:DOWN, _ref, :process, _pid, _reason}, state) do
    {:noreply, state}
  end

  def handle_info({:EXIT, _pid, :normal}, state), do: {:noreply, state}
  def handle_info({:EXIT, _pid, reason}, state), do: {:stop, reason, state}

  @impl true
  def terminate(_reason, state) do
    if state.conn_sup, do: stop_connection(state.conn_sup)
    :ok
  end

  defp establish_connection(conn_opts, start_points, start_from, has_recent) do
    host = Keyword.fetch!(conn_opts, :host)
    port = Keyword.fetch!(conn_opts, :port)
    connect_timeout = Keyword.get(conn_opts, :connect_timeout_ms, 10_000)
    handshake_timeout = Keyword.get(conn_opts, :handshake_timeout_ms, 10_000)
    shadow_forge = Keyword.get(conn_opts, :shadow_forge, false) == true
    chain_provider = Keyword.get(conn_opts, :chain_provider)
    initiator_only = Keyword.get(conn_opts, :initiator_only, true)
    effective_initiator_only = shadow_forge or initiator_only or is_nil(chain_provider)

    effective_peer_sharing =
      if(shadow_forge, do: 0, else: Keyword.get(conn_opts, :peer_sharing, 0))

    tcp_host = if is_binary(host), do: String.to_charlist(host), else: host
    tcp_opts = [:binary, active: false, packet: :raw, nodelay: true]

    with {:ok, socket} <- :gen_tcp.connect(tcp_host, port, tcp_opts, connect_timeout),
         {:ok, hs} <-
           Handshake.execute(socket,
             timeout_ms: handshake_timeout,
             network_magic: Keyword.get(conn_opts, :network_magic, 1),
             versions: Keyword.get(conn_opts, :versions, Handshake.supported_versions()),
             initiator_only: effective_initiator_only,
             peer_sharing: effective_peer_sharing
           ) do
      ready_opts =
        conn_opts
        |> Keyword.put(:socket, socket)
        |> Keyword.put(:handshake, hs)

      spec = %{
        id: make_ref(),
        start: {Connection, :start_link, [ready_opts]},
        restart: :temporary,
        type: :supervisor
      }

      case DynamicSupervisor.start_child(Network.ConnectionDynamicSupervisor, spec) do
        {:ok, conn_sup} ->
          pids = Connection.pids(conn_sup)

          with :ok <- transfer_socket(socket, pids.mux),
               :ok <- safe_call(fn -> Mux.activate(pids.mux) end),
               {:ok, sync_info} <-
                 negotiate_intersect(pids.chain_sync, start_points, start_from, has_recent) do
            {:ok,
             Map.merge(sync_info, %{
               conn_sup: conn_sup,
               pids: pids,
               version: hs.version,
               peer_sharing_enabled:
                 effective_peer_sharing == 1 and hs.version_data.peer_sharing == 1
             })}
          else
            {:error, reason} ->
              :gen_tcp.close(socket)
              stop_connection(conn_sup)
              {:error, reason}
          end

        {:error, reason} ->
          :gen_tcp.close(socket)
          {:error, reason}
      end
    end
  end

  defp transfer_socket(socket, mux) do
    case :gen_tcp.controlling_process(socket, mux) do
      :ok -> :ok
      {:error, reason} -> {:error, {:controlling_process_failed, reason}}
    end
  end

  defp negotiate_intersect(cs, points, start_from, has_recent) do
    case safe_call(fn -> ChainSync.find_intersect(cs, points) end) do
      {:ok, {:found, :origin, %{point: {_, _} = tip_point}}}
      when not has_recent and start_from == :tip ->
        case safe_call(fn -> ChainSync.find_intersect(cs, [tip_point, :origin]) end) do
          {:ok, {:found, found_pt, tip2}} ->
            {:ok, %{found_point: found_pt, tip: tip2, block_no: tip2.block_no, status: :at_tip}}

          {:ok, {:not_found, tip2}} ->
            {:ok, %{found_point: :origin, tip: tip2, block_no: 0, status: :syncing}}

          {:error, _} = err ->
            err
        end

      {:ok, {:found, :origin, tip}} ->
        {:ok, %{found_point: :origin, tip: tip, block_no: 0, status: :syncing}}

      {:ok, {:found, found_pt, tip}} ->
        block_no = if found_pt == tip.point, do: tip.block_no, else: nil
        {:ok, %{found_point: found_pt, tip: tip, block_no: block_no, status: :syncing}}

      {:ok, {:not_found, tip}} ->
        {:ok, %{found_point: :origin, tip: tip, block_no: 0, status: :syncing}}

      {:error, _} = err ->
        err
    end
  end

  defp maybe_drive_pipeline(%{chain_sync: nil} = state), do: state
  defp maybe_drive_pipeline(%{sync_paused: true} = state), do: state

  defp maybe_drive_pipeline(state) do
    tip_bno =
      case state.server_tip do
        %{block_no: bno} -> bno
        _ -> nil
      end

    request_count =
      Pipeline.next_request_count(
        state.low_mark,
        state.high_mark,
        state.in_flight,
        state.current_block_no,
        tip_bno
      )

    if request_count > 0 do
      case safe_call(fn -> ChainSync.pipeline_next(state.chain_sync, request_count) end) do
        {:ok, sent} ->
          %{state | in_flight: state.in_flight + sent}

        {:error, :pipeline_full} ->
          state

        {:error, :awaiting_reply} ->
          state

        {:error, reason} ->
          trigger_disconnect(state, reason)
      end
    else
      state
    end
  end

  defp enqueue_fetch(state, item) do
    if state.fetch_queue_len >= @max_fetch_queue do
      case item do
        {:auto, _, _, _} ->
          state

        {_, _, _, from} ->
          GenServer.reply(from, {:error, :fetch_queue_full})
          state

        {_, _, _, _, from} ->
          GenServer.reply(from, {:error, :fetch_queue_full})
          state
      end
    else
      %{
        state
        | fetch_queue: :queue.in(item, state.fetch_queue),
          fetch_queue_len: state.fetch_queue_len + 1
      }
    end
  end

  defp maybe_start_fetch_worker(%{fetch_job_ref: ref} = state) when is_reference(ref), do: state
  defp maybe_start_fetch_worker(%{block_fetch: nil} = state), do: state

  defp maybe_start_fetch_worker(state) do
    case :queue.out(state.fetch_queue) do
      {:empty, _} ->
        state

      {{:value, job}, rest} ->
        bf = state.block_fetch
        peer_pid = self()
        job_ref = make_ref()

        {_pid, mon_ref} =
          spawn_monitor(fn ->
            res = run_fetch_job(bf, job)
            send(peer_pid, {:fetch_worker_done, job_ref, res})
          end)

        %{
          state
          | fetch_queue: rest,
            fetch_queue_len: state.fetch_queue_len - 1,
            fetch_job_ref: job_ref,
            fetch_worker_ref: mon_ref,
            fetch_worker_meta: job
        }
    end
  end

  defp run_fetch_job(bf, {:auto, point, _expected_hash, timeout}) do
    safe_call(fn -> BlockFetch.fetch_block(bf, point, timeout) end)
  end

  defp run_fetch_job(bf, {:single, point, timeout, _from}) do
    safe_call(fn -> BlockFetch.fetch_block(bf, point, timeout) end)
  end

  defp run_fetch_job(bf, {:range, from_pt, to_pt, timeout, _from}) do
    safe_call(fn -> BlockFetch.fetch_range(bf, from_pt, to_pt, timeout) end)
  end

  defp handle_fetch_result(
         {:auto, _point, expected_hash, _timeout},
         {:ok, %{hash: actual} = block},
         state
       ) do
    if actual == expected_hash do
      next = %{state | blocks_fetched: state.blocks_fetched + 1, last_block: block}
      notify_subscriber(next, {:block_fetched, expected_hash, block})
      next
    else
      trigger_disconnect(state, {:block_hash_mismatch, expected_hash, actual})
    end
  end

  defp handle_fetch_result({:auto, _point, _expected_hash, _timeout}, {:ok, :no_blocks}, state) do
    state
  end

  defp handle_fetch_result({:auto, _point, _expected_hash, _timeout}, {:error, reason}, state) do
    trigger_disconnect(state, reason)
  end

  defp handle_fetch_result({:single, _point, _timeout, from}, {:ok, %{hash: _} = block}, state) do
    GenServer.reply(from, {:ok, block})
    %{state | blocks_fetched: state.blocks_fetched + 1, last_block: block}
  end

  defp handle_fetch_result({:single, _point, _timeout, from}, other, state) do
    GenServer.reply(from, other)
    state
  end

  defp handle_fetch_result({:range, _from_pt, _to_pt, _timeout, from}, {:ok, blocks}, state)
       when is_list(blocks) do
    GenServer.reply(from, {:ok, blocks})
    last = List.last(blocks) || state.last_block
    %{state | blocks_fetched: state.blocks_fetched + length(blocks), last_block: last}
  end

  defp handle_fetch_result({:range, _from_pt, _to_pt, _timeout, from}, other, state) do
    GenServer.reply(from, other)
    state
  end

  defp trigger_disconnect(%{conn_sup: nil} = state, _reason), do: state

  defp trigger_disconnect(state, reason) do
    if state.conn_ref, do: Process.demonitor(state.conn_ref, [:flush])
    stop_connection(state.conn_sup)
    handle_disconnect(state, reason)
  end

  defp handle_disconnect(state, reason) do
    fail_pending_fetches(state.fetch_queue, state.fetch_worker_meta, {:disconnected, reason})
    notify_subscriber(state, {:disconnected, reason})

    stable? =
      is_integer(state.connected_at_ms) and
        System.monotonic_time(:millisecond) - state.connected_at_ms >= @stable_connection_ms

    cleared = %{
      state
      | conn_sup: nil,
        conn_ref: nil,
        mux: nil,
        chain_sync: nil,
        block_fetch: nil,
        keep_alive: nil,
        leios_notify: nil,
        leios_fetch: nil,
        peer_sharing: nil,
        peer_sharing_enabled: false,
        in_flight: 0,
        sync_paused: false,
        fetch_queue: :queue.new(),
        fetch_queue_len: 0,
        fetch_job_ref: nil,
        fetch_worker_ref: nil,
        fetch_worker_meta: nil,
        backoff_ms: if(stable?, do: state.reconnect_min_ms, else: state.backoff_ms),
        connected_at_ms: nil,
        status: :disconnected,
        reconnect_count: state.reconnect_count + 1
    }

    schedule_reconnect(cleared, reason)
  end

  defp fail_pending_fetches(queue, active_meta, reason) do
    items =
      case active_meta do
        nil -> :queue.to_list(queue)
        meta -> [meta | :queue.to_list(queue)]
      end

    Enum.each(items, fn
      {:single, _pt, _to, from} -> GenServer.reply(from, {:error, reason})
      {:range, _f, _t, _to, from} -> GenServer.reply(from, {:error, reason})
      _ -> :ok
    end)
  end

  defp schedule_reconnect(state, reason) do
    delay = state.backoff_ms
    next_backoff = min(delay * 2, state.reconnect_max_ms)
    Process.send_after(self(), :connect, delay)
    %{state | status: :disconnected, last_error: reason, backoff_ms: next_backoff}
  end

  defp stop_connection(conn_sup) do
    if Process.alive?(conn_sup) do
      DynamicSupervisor.terminate_child(Network.ConnectionDynamicSupervisor, conn_sup)
    end
  catch
    :exit, _ -> :ok
  end

  defp safe_call(fun) do
    fun.()
  catch
    :exit, reason -> {:error, {:exit, reason}}
  end

  defp push_point(points, :origin), do: points

  defp push_point(points, point) do
    [point | Enum.reject(points, &(&1 == point))]
    |> Enum.take(@max_recent_points)
  end

  defp trim_points(_points, :origin), do: []

  defp trim_points(points, {slot, _hash} = point) do
    kept =
      Enum.filter(points, fn
        {s, _} -> s <= slot
        _ -> false
      end)

    push_point(kept, point)
  end

  defp trim_heights(heights, recent_points, current_point) do
    allowed = MapSet.new([current_point | recent_points])
    Map.take(heights, MapSet.to_list(allowed))
  end

  defp notify_subscriber(%{subscriber: nil}, _event), do: :ok
  defp notify_subscriber(%{subscriber: pid}, event), do: send(pid, {:network_peer, self(), event})
end
