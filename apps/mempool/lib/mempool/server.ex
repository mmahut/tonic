defmodule Mempool.Server do
  use GenServer

  alias Consensus.SlotClock
  alias Ledger.{Fee, PParams, State, TxDecoder}
  alias Ledger.Rules.Utxo
  alias Mempool.{Entry, Measure}

  @conway_era_idx 6
  @tx_id_registry :mempool_tx_id_tables
  @ticket_registry :mempool_ticket_tables
  @view_registry :mempool_view_tables
  @max_rejected_local 2_048
  @max_rejected_remote_light 1_024
  @max_rejected_remote_heavy 1_024
  @reject_ttl_ms 60_000
  @default_max_remote_waiter_bytes 8_388_608
  @default_remote_rate_burst 256
  @default_remote_rate_interval_ms 10
  @max_remote_add_workers 4
  @max_total_add_workers 6
  @max_pending_add_jobs 64
  @max_peer_buckets 512

  def start_link(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  def add_tx(server, raw_tx, opts \\ []) when is_binary(raw_tx) do
    call_timeout = Keyword.get(opts, :call_timeout, 30_000)
    GenServer.call(server, {:add_tx, raw_tx, opts}, call_timeout)
  end

  def sync_with_tip(server, new_tip, %State{} = new_base_state, new_utxo_lookup \\ nil) do
    GenServer.call(server, {:sync_with_tip, new_tip, new_base_state, new_utxo_lookup})
  end

  def sync_with_tip_async(server, new_tip, %State{} = new_base_state, new_utxo_lookup \\ nil) do
    GenServer.cast(server, {:sync_with_tip, new_tip, new_base_state, new_utxo_lookup})
  end

  def remove_txs(server, tx_ids) when is_list(tx_ids) do
    GenServer.call(server, {:remove_txs, tx_ids})
  end

  def snapshot(server), do: GenServer.call(server, :snapshot)

  def snapshot_meta(server) do
    case lookup_meta(server) do
      {:ok, meta} -> build_snapshot_meta_from_ets(meta)
      :fallback -> GenServer.call(server, :snapshot_meta)
    end
  end

  def entries_for_base(server, base_tip, timeout \\ 5_000) do
    with {:ok, meta} <- lookup_meta(server),
         true <- tip_key(meta.tip) == tip_key(base_tip),
         {:ok, ticket_tab} <- lookup_table(@ticket_registry, server) do
      meta.ticket_nos
      |> Enum.flat_map(fn tkt ->
        case :ets.lookup(ticket_tab, tkt) do
          [{^tkt, entry}] -> [entry]
          [] -> []
        end
      end)
    else
      _ -> GenServer.call(server, {:entries_for_base, base_tip}, timeout)
    end
  rescue
    ArgumentError -> GenServer.call(server, {:entries_for_base, base_tip}, timeout)
  end

  def txs_after(server, last_ticket_no, limit \\ :infinity)
      when is_integer(last_ticket_no) and last_ticket_no >= 0 do
    with {:ok, meta} <- lookup_meta(server),
         {:ok, ticket_tab} <- lookup_table(@ticket_registry, server) do
      entries = collect_tickets_after(ticket_tab, last_ticket_no, limit)

      high_ticket =
        case List.last(entries) do
          nil -> meta.last_ticket_no
          last -> max(meta.last_ticket_no, last.ticket_no)
        end

      {:ok, entries, high_ticket}
    else
      _ ->
        GenServer.call(server, {:txs_after, last_ticket_no, limit}, 30_000)
    end
  rescue
    ArgumentError -> GenServer.call(server, {:txs_after, last_ticket_no, limit}, 30_000)
  end

  def lookup_tx(server, ticket_no) when is_integer(ticket_no) do
    with {:ok, ticket_tab} <- lookup_table(@ticket_registry, server),
         [{^ticket_no, entry}] <- :ets.lookup(ticket_tab, ticket_no) do
      {:ok, entry}
    else
      [] -> :not_found
      :fallback -> GenServer.call(server, {:lookup_tx, ticket_no})
    end
  rescue
    ArgumentError -> GenServer.call(server, {:lookup_tx, ticket_no})
  end

  def lookup_tx_by_id(server, tx_id) when is_binary(tx_id) do
    with {:ok, tx_id_tab} <- lookup_table(@tx_id_registry, server),
         [{^tx_id, entry}] <- :ets.lookup(tx_id_tab, tx_id) do
      {:ok, entry}
    else
      [] -> :not_found
      :fallback -> GenServer.call(server, {:lookup_tx_by_id, tx_id}, 30_000)
    end
  rescue
    ArgumentError -> GenServer.call(server, {:lookup_tx_by_id, tx_id}, 30_000)
  end

  def has_tx?(server, tx_id) when is_binary(tx_id) do
    with pid when is_pid(pid) <- GenServer.whereis(server),
         true <- :ets.whereis(@tx_id_registry) != :undefined,
         [{^pid, tab}] <- :ets.lookup(@tx_id_registry, pid) do
      :ets.member(tab, tx_id)
    else
      _ -> GenServer.call(server, {:has_tx?, tx_id}, 30_000)
    end
  rescue
    ArgumentError -> GenServer.call(server, {:has_tx?, tx_id}, 30_000)
  end

  def sizes(server) do
    case lookup_meta(server) do
      {:ok, meta} ->
        %{
          capacity_bytes: meta.capacity.bytes,
          size_bytes: meta.used.bytes,
          count: meta.count
        }

      :fallback ->
        GenServer.call(server, :sizes)
    end
  end

  def measures(server) do
    case lookup_meta(server) do
      {:ok, meta} ->
        %{
          tx_count: meta.count,
          measures: %{
            "transaction_bytes" => {meta.used.bytes, meta.capacity.bytes},
            "ex_units_memory" => {meta.used.ex_units_mem, meta.capacity.ex_units_mem},
            "ex_units_steps" => {meta.used.ex_units_steps, meta.capacity.ex_units_steps},
            "reference_scripts_bytes" =>
              {meta.used.ref_scripts_bytes, meta.capacity.ref_scripts_bytes}
          }
        }

      :fallback ->
        GenServer.call(server, :measures)
    end
  end

  def current_era_idx(server) do
    case lookup_meta(server) do
      {:ok, %{era_idx: era_idx}} when is_integer(era_idx) -> era_idx
      _ -> GenServer.call(server, :current_era_idx)
    end
  end

  def subscribe(server, pid \\ self()) do
    GenServer.cast(server, {:subscribe, pid})
    :ok
  end

  def unsubscribe(server, pid \\ self()) do
    GenServer.cast(server, {:unsubscribe, pid})
    :ok
  end

  @impl true
  def init(opts) do
    clock = Keyword.get_lazy(opts, :clock, &SlotClock.preprod/0)
    network_id = Keyword.get(opts, :network_id, 0)
    tip = Keyword.get(opts, :tip, :origin)
    base_state = Keyword.get_lazy(opts, :base_state, fn -> State.new(network_id: network_id) end)

    {utxo_lookup, lookup_releaser} =
      normalize_lookup_opt(Keyword.get(opts, :utxo_lookup, fn _tx_in -> :not_found end))

    capacity_override = Keyword.get(opts, :capacity_override)
    era_history = Keyword.get_lazy(opts, :era_history, fn -> build_era_history(clock) end)
    on_change = Keyword.get(opts, :on_change)
    use_wall_clock = Keyword.get(opts, :use_wall_clock, false) == true
    expire_interval_ms = Keyword.get(opts, :expire_interval_ms, 5_000)
    max_waiters = Keyword.get(opts, :max_waiters, 4_096)

    max_local_waiters =
      Keyword.get(opts, :max_local_waiters, Keyword.get(opts, :max_waiters, 2_048))

    max_remote_waiters =
      Keyword.get(opts, :max_remote_waiters, min(Keyword.get(opts, :max_waiters, 2_048), 2_048))

    clean_base = %{base_state | utxo: %{}}
    mempool_slot = compute_validation_slot(tip, clock, use_wall_clock)
    capacity = Measure.mempool_capacity(clean_base.pparams, capacity_override)
    ensure_registry(@tx_id_registry)
    ensure_registry(@ticket_registry)
    ensure_registry(@view_registry)
    tx_id_table = :ets.new(:mempool_tx_ids, [:set, :protected, read_concurrency: true])
    ticket_table = :ets.new(:mempool_tickets, [:ordered_set, :protected, read_concurrency: true])
    view_table = :ets.new(:mempool_views, [:set, :protected, read_concurrency: true])
    :ets.insert(@tx_id_registry, {self(), tx_id_table})
    :ets.insert(@ticket_registry, {self(), ticket_table})
    :ets.insert(@view_registry, {self(), view_table})

    expire_timer_ref =
      if use_wall_clock do
        Process.send_after(self(), :expire_tick, expire_interval_ms)
      else
        nil
      end

    state = %{
      clock: clock,
      network_id: network_id,
      era_history: era_history,
      tip: tip,
      slot: mempool_slot,
      forecast_slot: tip_slot(tip),
      use_wall_clock: use_wall_clock,
      expire_interval_ms: expire_interval_ms,
      expire_timer_ref: expire_timer_ref,
      base_state: clean_base,
      working_state: clean_base,
      spent_utxos: MapSet.new(),
      created_utxos: %{},
      utxo_lookup: utxo_lookup,
      lookup_releaser: lookup_releaser,
      capacity_override: capacity_override,
      capacity: capacity,
      eval_timeout_ms: Keyword.get(opts, :eval_timeout_ms, 5_000),
      used: Measure.zero(),
      entries_rev: [],
      ticket_nos_rev: [],
      entry_count: 0,
      tx_ids: MapSet.new(),
      by_tx_id: %{},
      tx_id_table: tx_id_table,
      ticket_table: ticket_table,
      view_table: view_table,
      by_ticket: %{},
      last_ticket_no: 0,
      mempool_gen: 0,
      rejected_txs: %{},
      rejected_orders: %{local: :queue.new(), remote_light: :queue.new(), remote_heavy: :queue.new()},
      subscribers: %{},
      on_change: on_change,
      on_reject: Keyword.get(opts, :on_reject),
      local_waiters: :queue.new(),
      remote_waiters: :queue.new(),
      waiter_count: 0,
      remote_waiter_bytes: 0,
      max_waiters: max_waiters,
      max_local_waiters: max_local_waiters,
      max_remote_waiters: max_remote_waiters,
      max_remote_waiter_bytes:
        Keyword.get(opts, :max_remote_waiter_bytes, @default_max_remote_waiter_bytes),
      max_remote_waiter_age_ms: Keyword.get(opts, :max_remote_waiter_age_ms, 60_000),
      waiter_tx_ids: MapSet.new(),
      waiter_monitors: %{},
      next_drain_turn: :local,
      drain_timer_ref: nil,
      drain_interval_ms: Keyword.get(opts, :drain_interval_ms, 500),
      recent_entries_by_tip: [],
      remote_rate_burst: Keyword.get(opts, :remote_rate_burst, @default_remote_rate_burst),
      remote_rate_interval_ms:
        Keyword.get(opts, :remote_rate_interval_ms, @default_remote_rate_interval_ms),
      peer_rate_buckets: %{},
      add_workers: %{},
      worker_monitors: %{},
      remote_worker_count: 0,
      pending_local_jobs: :queue.new(),
      pending_remote_jobs: :queue.new(),
      pending_job_count: 0
    }

    {:ok, publish_read_view(state)}
  end

  @impl true
  def terminate(_reason, state) do
    Enum.each(state.add_workers, fn {_ref, w} ->
      Process.demonitor(w.mref, [:flush])
      if Process.alive?(w.pid), do: Process.exit(w.pid, :kill)
    end)

    if state.drain_timer_ref != nil do
      Process.cancel_timer(state.drain_timer_ref)
    end

    if state.expire_timer_ref != nil do
      Process.cancel_timer(state.expire_timer_ref)
    end

    try do
      :ets.delete(@tx_id_registry, self())
    rescue
      _ -> :ok
    end

    try do
      :ets.delete(@ticket_registry, self())
    rescue
      _ -> :ok
    end

    try do
      :ets.delete(@view_registry, self())
    rescue
      _ -> :ok
    end

    safe_release_lookup(state.lookup_releaser)
    :ok
  end

  @impl true
  def handle_call({:add_tx, raw_tx, opts}, from, state) do
    source = normalize_source(Keyword.get(opts, :source, :local))
    block? = Keyword.get(opts, :block, true)
    active_idx = active_era_idx(state)
    era_idx = Keyword.get(opts, :era_idx, active_idx)
    wire_size = Measure.tx_wire_size(raw_tx, era_idx)

    cond do
      era_idx != active_idx ->
        notify_reject(state, source, {:unsupported_era, era_idx}, nil)
        {:reply, {:error, {:unsupported_era, era_idx}}, state}

      byte_size(raw_tx) > Measure.max_wire_tx_size() * 2 ->
        reason = {:tx_wire_size_too_large, wire_size, Measure.max_wire_tx_size()}
        notify_reject(state, source, reason, nil)
        {:reply, {:error, reason}, state}

      true ->
        raw_hash = Crypto.blake2b_256(raw_tx)
        cache_entry_key = {era_idx, source, raw_hash}

        case lookup_rejected_tx(state, cache_entry_key) do
          {:hit, reason, tx_id, pruned_state} ->
            notify_reject(pruned_state, source, reason, tx_id)
            {:reply, {:error, reason}, pruned_state}

          {:miss, pruned_state} ->
            peer_id = Keyword.get(opts, :peer_id, elem(from, 0))

            case check_add_rate_limit(pruned_state, source, peer_id) do
              {:ok, rate_state} ->
                job = %{
                  raw_tx: :binary.copy(raw_tx),
                  raw_hash: raw_hash,
                  cache_key: cache_entry_key,
                  opts: opts,
                  from: from,
                  source: source,
                  block?: block?,
                  era_idx: era_idx,
                  retries: 0
                }

                dispatch_or_queue_add_job(job, rate_state)

              {:error, :mempool_rate_limited, rate_state} ->
                notify_reject(rate_state, source, :mempool_rate_limited, nil)
                {:reply, {:error, :mempool_rate_limited}, rate_state}
            end
        end
    end
  end

  def handle_call({:sync_with_tip, new_tip, new_base_state, new_lookup}, _from, state) do
    {reply, next_state} = do_sync_with_tip(new_tip, new_base_state, new_lookup, state)
    {:reply, reply, next_state}
  end

  def handle_call({:remove_txs, tx_ids}, _from, state) do
    drop_set = MapSet.new(tx_ids)
    cur_entries = ordered_entries(state)
    remaining = Enum.reject(cur_entries, &MapSet.member?(drop_set, &1.tx_id))

    if length(remaining) == state.entry_count do
      drained = drain_waiters(state)
      {:reply, :ok, drained}
    else
      fresh = %{
        state
        | working_state: state.base_state,
          spent_utxos: MapSet.new(),
          created_utxos: %{},
          used: Measure.zero(),
          entries_rev: [],
          ticket_nos_rev: [],
          entry_count: 0,
          tx_ids: MapSet.new(),
          by_tx_id: %{},
          by_ticket: %{},
          mempool_gen: state.mempool_gen + 1
      }

      {revalidated, _dropped} = revalidate_entries(remaining, fresh)
      sync_entry_tables(state.by_tx_id, state.by_ticket, revalidated)
      revalidated = publish_read_view(revalidated)
      notify_subscribers(revalidated)
      drained = drain_waiters(revalidated)
      {:reply, :ok, drained}
    end
  end

  def handle_call(:snapshot, _from, state) do
    {:reply, build_snapshot(state), state}
  end

  def handle_call(:snapshot_meta, _from, state) do
    {:reply, build_snapshot_meta(state), state}
  end

  def handle_call({:entries_for_base, base_tip}, _from, state) do
    {:reply, entries_for_base_tip(state, base_tip), state}
  end

  def handle_call({:txs_after, last_ticket_no, limit}, _from, state) do
    after_entries =
      state
      |> ordered_entries()
      |> Enum.filter(&(&1.ticket_no > last_ticket_no))

    limited =
      case limit do
        :infinity -> after_entries
        n when is_integer(n) and n >= 0 -> Enum.take(after_entries, n)
      end

    {:reply, {:ok, limited, state.last_ticket_no}, state}
  end

  def handle_call({:lookup_tx, ticket_no}, _from, state) do
    case Map.get(state.by_ticket, ticket_no) do
      nil -> {:reply, :not_found, state}
      entry -> {:reply, {:ok, entry}, state}
    end
  end

  def handle_call({:lookup_tx_by_id, tx_id}, _from, state) do
    case Map.get(state.by_tx_id, tx_id) do
      nil -> {:reply, :not_found, state}
      entry -> {:reply, {:ok, entry}, state}
    end
  end

  def handle_call({:has_tx?, tx_id}, _from, state) do
    {:reply, Map.has_key?(state.by_tx_id, tx_id), state}
  end

  def handle_call(:sizes, _from, state) do
    {:reply,
     %{
       capacity_bytes: state.capacity.bytes,
       size_bytes: state.used.bytes,
       count: state.entry_count
     }, state}
  end

  def handle_call(:measures, _from, state) do
    {:reply,
     %{
       tx_count: state.entry_count,
       measures: %{
         "transaction_bytes" => {state.used.bytes, state.capacity.bytes},
         "ex_units_memory" => {state.used.ex_units_mem, state.capacity.ex_units_mem},
         "ex_units_steps" => {state.used.ex_units_steps, state.capacity.ex_units_steps},
         "reference_scripts_bytes" =>
           {state.used.ref_scripts_bytes, state.capacity.ref_scripts_bytes}
       }
     }, state}
  end

  def handle_call(:current_era_idx, _from, state) do
    {:reply, active_era_idx(state), state}
  end

  def handle_call({:subscribe, pid}, _from, state) do
    if Map.has_key?(state.subscribers, pid) do
      {:reply, :ok, state}
    else
      ref = Process.monitor(pid)
      {:reply, :ok, %{state | subscribers: Map.put(state.subscribers, pid, ref)}}
    end
  end

  def handle_call({:unsubscribe, pid}, _from, state) do
    case Map.pop(state.subscribers, pid) do
      {nil, _} ->
        {:reply, :ok, state}

      {ref, rest} ->
        Process.demonitor(ref, [:flush])
        {:reply, :ok, %{state | subscribers: rest}}
    end
  end

  @impl true
  def handle_cast({:subscribe, pid}, state) do
    if Map.has_key?(state.subscribers, pid) do
      {:noreply, state}
    else
      ref = Process.monitor(pid)
      {:noreply, %{state | subscribers: Map.put(state.subscribers, pid, ref)}}
    end
  end

  def handle_cast({:unsubscribe, pid}, state) do
    case Map.pop(state.subscribers, pid) do
      {nil, _} ->
        {:noreply, state}

      {ref, rest} ->
        Process.demonitor(ref, [:flush])
        {:noreply, %{state | subscribers: rest}}
    end
  end

  def handle_cast({:sync_with_tip, new_tip, new_base_state, new_lookup}, state) do
    {latest_tip, latest_base, latest_lookup} =
      drain_latest_sync_cast(new_tip, new_base_state, new_lookup)

    {_reply, next_state} = do_sync_with_tip(latest_tip, latest_base, latest_lookup, state)
    {:noreply, next_state}
  end

  defp drain_latest_sync_cast(tip, base_state, lookup) do
    receive do
      {:"$gen_cast", {:sync_with_tip, next_tip, next_base_state, next_lookup}} ->
        if next_lookup != nil do
          release_lookup_arg(lookup)
        end

        kept_lookup = if(next_lookup != nil, do: next_lookup, else: lookup)
        drain_latest_sync_cast(next_tip, next_base_state, kept_lookup)
    after
      0 -> {tip, base_state, lookup}
    end
  end

  @impl true
  def handle_info(:drain_waiters_tick, state) do
    drained =
      %{state | drain_timer_ref: nil}
      |> expire_stale_remote_waiters()
      |> drain_waiters()
      |> ensure_drain_timer()

    {:noreply, drained}
  end

  def handle_info(:expire_tick, state) do
    next_ref =
      if state.use_wall_clock do
        Process.send_after(self(), :expire_tick, state.expire_interval_ms)
      else
        nil
      end

    state = %{state | expire_timer_ref: next_ref}

    if state.use_wall_clock do
      cur_slot = current_validation_slot(state)
      wall_epoch = SlotClock.slot_to_epoch(state.clock, cur_slot)
      epoch_rolled? = wall_epoch > state.base_state.epoch

      expired_any? =
        Enum.any?(state.entries_rev, fn entry ->
          ttl = entry.decoded_tx.body.ttl
          is_integer(ttl) and ttl <= cur_slot
        end)

      next_state =
        if epoch_rolled? or expired_any? do
          revalidate_for_slot_and_epoch(state, cur_slot)
        else
          if cur_slot != state.slot do
            publish_read_view(%{state | slot: cur_slot})
          else
            state
          end
        end

      {:noreply, next_state}
    else
      {:noreply, state}
    end
  end

  def handle_info({:add_worker_done, worker_ref, outcome}, state) do
    case pop_add_worker(state, worker_ref) do
      nil ->
        {:noreply, state}

      {worker_entry, popped_state} ->
        pumped_state = maybe_pump_add_workers(popped_state)
        next_state = handle_worker_outcome(worker_entry.job, outcome, pumped_state)
        {:noreply, next_state}
    end
  end

  def handle_info({:DOWN, ref, :process, pid, reason}, state) do
    case pop_add_worker_by_monitor(state, ref) do
      {worker_entry, popped_state} ->
        job = worker_entry.job
        notify_reject(popped_state, job.source, {:validation_exception, reason}, nil)
        GenServer.reply(job.from, {:error, {:validation_exception, reason}})
        {:noreply, maybe_pump_add_workers(popped_state)}

      nil ->
        case Map.pop(state.waiter_monitors, ref) do
          {{source, waiter_id}, rest_monitors} ->
            next_state =
              state
              |> Map.put(:waiter_monitors, rest_monitors)
              |> drop_waiter_by_id(source, waiter_id)
              |> drain_waiters()
              |> cancel_drain_timer_if_empty()

            {:noreply, next_state}

          {nil, _} ->
            case Map.get(state.subscribers, pid) do
              ^ref -> {:noreply, %{state | subscribers: Map.delete(state.subscribers, pid)}}
              _ -> {:noreply, state}
            end
        end
    end
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp normalize_source(:remote), do: :remote
  defp normalize_source(_), do: :local

  defp precheck_tx(raw_tx, source, opts, state) do
    active_era = active_era(state)
    active_idx = era_to_idx(active_era)
    era_idx = Keyword.get(opts, :era_idx, active_idx)

    if era_idx != active_idx do
      {:error, {:unsupported_era, era_idx}, nil}
    else
      raw_tx = :binary.copy(raw_tx)
      wire_size = Measure.tx_wire_size(raw_tx, era_idx)
      pp = state.base_state.pparams

      if wire_size > Measure.max_wire_tx_size() do
        {:error, {:tx_wire_size_too_large, wire_size, Measure.max_wire_tx_size()}, nil}
      else
        case decode_tx(raw_tx, active_era) do
          {:error, reason} ->
            {:error, reason, nil}

          {:ok, decoded} ->
            tx_id = decoded.tx_id
            base_measure = Measure.tx_measure(raw_tx, decoded, 0)

            cond do
              ledger_tx_size(decoded) > pp.max_tx_size ->
                {:error, "MaxTxSizeUTxO", tx_id}

              MapSet.member?(state.tx_ids, tx_id) ->
                {:error, :already_in_mempool, tx_id}

              check_phase1_ex_units(decoded, pp) != :ok ->
                {:error, "ExUnitsTooBigUTxO", tx_id}

              not Measure.fits?(Measure.zero(), base_measure, state.capacity) ->
                {:error, :tx_exceeds_mempool_capacity, tx_id}

              not Measure.fits?(Measure.zero(), base_measure, Measure.block_capacity(pp)) ->
                {:error, :tx_exceeds_block_capacity, tx_id}

              true ->
                {:ok,
                 %{
                   raw_tx: raw_tx,
                   decoded: decoded,
                   tx_id: tx_id,
                   wire_size: wire_size,
                   era_idx: era_idx,
                   source: source,
                   base_measure: base_measure
                 }}
            end
        end
      end
    end
  end

  defp complete_add_tx(prepared, state) do
    cur_slot = current_validation_slot(state)

    state =
      if state.use_wall_clock and
           SlotClock.slot_to_epoch(state.clock, cur_slot) > state.base_state.epoch do
        revalidate_for_slot_and_epoch(state, cur_slot)
      else
        %{state | slot: cur_slot}
      end

    pp = state.base_state.pparams
    source = Map.get(prepared, :source, :local)

    try do
      with :ok <- check_not_duplicate(prepared.tx_id, state),
           :ok <-
             if(ledger_tx_size(prepared.decoded) <= pp.max_tx_size,
               do: :ok,
               else: {:error, "MaxTxSizeUTxO"}
             ),
           :ok <- check_phase1_ex_units(prepared.decoded, pp),
           {:ok, fetched} <- fetch_tx_utxos(prepared.decoded, state),
           {:ok, final_raw, final_wire_size, final_decoded, final_measure, next_ledger,
            next_spent, next_created} <-
             admit_for_source(prepared, source, fetched, state, pp) do
        ticket_no = state.last_ticket_no + 1

        phase2_key =
          compute_phase2_key(
            final_decoded,
            fetched,
            pp,
            state.era_history,
            state.forecast_slot
          )

        entry = %Entry{
          tx_id: prepared.tx_id,
          ticket_no: ticket_no,
          raw_tx: final_raw,
          wire_size: final_wire_size,
          decoded_tx: final_decoded,
          measure: final_measure,
          era_idx: prepared.era_idx,
          inserted_at_ms: System.monotonic_time(:millisecond),
          phase2_key: phase2_key
        }

        next_state =
          state
          |> apply_entry_state(entry, next_ledger, next_spent, next_created, final_measure)
          |> Map.put(:last_ticket_no, ticket_no)

        {:ok, entry, next_state}
      end
    rescue
      e -> {:error, {:validation_exception, Exception.message(e)}}
    catch
      :exit, reason -> {:error, {:validation_exception, reason}}
    end
  end

  defp admit_for_source(prepared, :remote, fetched, state, pp) do
    {valid_raw, valid_decoded} =
      rectify_tx_validity(prepared.raw_tx, prepared.decoded, prepared.era_idx, true)

    case try_admit_candidate(valid_raw, valid_decoded, prepared.era_idx, fetched, state, pp) do
      {:error, "ValidationTagMismatch"} ->
        {invalid_raw, invalid_decoded} =
          rectify_tx_validity(prepared.raw_tx, prepared.decoded, prepared.era_idx, false)

        try_admit_candidate(invalid_raw, invalid_decoded, prepared.era_idx, fetched, state, pp)

      other ->
        other
    end
  end

  defp admit_for_source(prepared, _local, fetched, state, pp) do
    try_admit_candidate(
      prepared.raw_tx,
      prepared.decoded,
      prepared.era_idx,
      fetched,
      state,
      pp
    )
  end

  defp try_admit_candidate(cand_raw, cand_decoded, era_idx, fetched, state, pp) do
    ref_bytes = compute_ref_scripts_bytes(cand_decoded, fetched)
    wire_size = Measure.tx_wire_size(cand_raw, era_idx)

    with :ok <-
           if(cand_decoded.is_valid,
             do: check_ref_scripts_cap(ref_bytes, pp),
             else: :ok
           ),
         measure = Measure.tx_measure(cand_raw, cand_decoded, ref_bytes),
         :ok <-
           check_fits_mempool_and_block(measure, state.capacity, Measure.block_capacity(pp)),
         :ok <- check_capacity_measure(state.used, measure, state.capacity),
         {:ok, next_ledger, next_spent, next_created} <-
           validate_against_ledger(cand_decoded, fetched, state) do
      {:ok, cand_raw, wire_size, cand_decoded, measure, next_ledger, next_spent, next_created}
    end
  end

  defp rectify_tx_validity(raw_tx, %{is_valid: cur} = decoded, _era_idx, new_is_valid)
       when cur == new_is_valid do
    {raw_tx, decoded}
  end

  defp rectify_tx_validity(raw_tx, decoded, 6, new_is_valid) do
    aux_term = if decoded.aux_raw == nil, do: {:simple, 22}, else: {:raw, decoded.aux_raw}

    {body_raw, wits_raw} =
      case Cbor.decode(raw_tx, max_depth: Cbor.block_max_depth(), max_nodes: Cbor.tx_max_nodes()) do
        {:ok, %Cbor.Annotated{term: {k, [body_a, wits_a | _]}}}
        when k in [:array, :array_indef] ->
          {body_a.raw, wits_a.raw}

        _ ->
          {decoded.body.raw, Map.get(decoded.witness_set, :raw, <<0xA0>>)}
      end

    next_raw =
      Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, new_is_valid, aux_term]})

    {next_raw, %{decoded | is_valid: new_is_valid, raw: next_raw}}
  end

  defp rectify_tx_validity(raw_tx, decoded, _era_idx, new_is_valid) do
    {raw_tx, %{decoded | is_valid: new_is_valid}}
  end

  defp check_capacity_measure(used, add, cap) do
    if Measure.fits?(used, add, cap) do
      :ok
    else
      {:error, {:mempool_full, add}}
    end
  end

  defp maybe_park_waiter(prepared, from, source, opts, state) do
    q_key = if source == :local, do: :local_waiters, else: :remote_waiters
    src_len = :queue.len(Map.fetch!(state, q_key))
    src_cap = if source == :local, do: state.max_local_waiters, else: state.max_remote_waiters
    raw_bytes = byte_size(prepared.raw_tx)

    over_cap? =
      src_len >= src_cap or
        (source == :remote and
           (state.waiter_count >= state.max_waiters or
              state.remote_waiter_bytes + raw_bytes > state.max_remote_waiter_bytes))

    already_queued? =
      if source == :remote do
        MapSet.member?(state.waiter_tx_ids, prepared.tx_id)
      else
        Enum.any?(:queue.to_list(state.local_waiters), &(&1.tx_id == prepared.tx_id))
      end

    cond do
      already_queued? ->
        notify_reject(state, source, :already_in_mempool, prepared.tx_id)
        {:reply, {:error, :already_in_mempool}, state}

      over_cap? ->
        notify_reject(state, source, :mempool_waiter_queue_full, prepared.tx_id)
        {:reply, {:error, :mempool_waiter_queue_full}, state}

      true ->
        waiter_id = make_ref()
        {caller_pid, _tag} = from
        mon_ref = Process.monitor(caller_pid)

        waiter = %{
          id: waiter_id,
          from: from,
          raw_tx: prepared.raw_tx,
          tx_id: prepared.tx_id,
          wire_size: prepared.wire_size,
          era_idx: prepared.era_idx,
          base_measure: prepared.base_measure,
          opts: opts,
          source: source,
          mon_ref: mon_ref,
          parked_at_ms: System.monotonic_time(:millisecond)
        }

        next_state =
          state
          |> enqueue_waiter(source, waiter, :back)
          |> ensure_drain_timer()

        {:noreply, next_state}
    end
  end

  defp queue_has_items?(state, :local), do: not :queue.is_empty(state.local_waiters)
  defp queue_has_items?(state, :remote), do: not :queue.is_empty(state.remote_waiters)

  defp enqueue_waiter(state, source, waiter, order) do
    q_key = if source == :local, do: :local_waiters, else: :remote_waiters
    q = Map.fetch!(state, q_key)
    updated_q = if order == :front, do: :queue.in_r(waiter, q), else: :queue.in(waiter, q)

    added_bytes = if source == :remote, do: byte_size(waiter.raw_tx), else: 0

    %{
      state
      | waiter_count: state.waiter_count + 1,
        remote_waiter_bytes: state.remote_waiter_bytes + added_bytes,
        waiter_monitors: Map.put(state.waiter_monitors, waiter.mon_ref, {source, waiter.id}),
        waiter_tx_ids: MapSet.put(state.waiter_tx_ids, waiter.tx_id)
    }
    |> Map.put(q_key, updated_q)
  end

  defp drop_waiter_by_id(state, source, waiter_id) do
    q_key = if source == :local, do: :local_waiters, else: :remote_waiters
    q = Map.fetch!(state, q_key)
    list = :queue.to_list(q)
    {dropped, kept} = Enum.split_with(list, fn w -> w.id == waiter_id end)
    filtered = :queue.from_list(kept)

    {next_tx_ids, dropped_bytes} =
      Enum.reduce(dropped, {state.waiter_tx_ids, 0}, fn w, {set, bytes} ->
        w_bytes = if source == :remote, do: byte_size(w.raw_tx), else: 0
        {MapSet.delete(set, w.tx_id), bytes + w_bytes}
      end)

    new_count =
      :queue.len(state.local_waiters) + :queue.len(state.remote_waiters) - length(dropped)

    state
    |> Map.put(q_key, filtered)
    |> Map.put(:waiter_tx_ids, next_tx_ids)
    |> Map.put(:waiter_count, max(new_count, 0))
    |> Map.put(:remote_waiter_bytes, max(state.remote_waiter_bytes - dropped_bytes, 0))
  end

  defp expire_stale_remote_waiters(state) do
    now_ms = System.monotonic_time(:millisecond)

    {expired, kept} =
      state.remote_waiters
      |> :queue.to_list()
      |> Enum.split_with(fn w ->
        now_ms - Map.get(w, :parked_at_ms, now_ms) >= state.max_remote_waiter_age_ms
      end)

    if expired == [] do
      state
    else
      {next_monitors, next_tx_ids, expired_bytes} =
        Enum.reduce(
          expired,
          {state.waiter_monitors, state.waiter_tx_ids, 0},
          fn w, {mons, ids, bytes} ->
            Process.demonitor(w.mon_ref, [:flush])
            notify_reject(state, :remote, :mempool_waiter_timeout, w.tx_id)
            GenServer.reply(w.from, {:error, :mempool_waiter_timeout})
            {Map.delete(mons, w.mon_ref), MapSet.delete(ids, w.tx_id), bytes + byte_size(w.raw_tx)}
          end
        )

      %{
        state
        | remote_waiters: :queue.from_list(kept),
          waiter_count: max(state.waiter_count - length(expired), 0),
          remote_waiter_bytes: max(state.remote_waiter_bytes - expired_bytes, 0),
          waiter_monitors: next_monitors,
          waiter_tx_ids: next_tx_ids
      }
      |> cancel_drain_timer_if_empty()
    end
  end

  defp drain_waiters(%{waiter_count: 0} = state), do: cancel_drain_timer_if_empty(state)

  defp drain_waiters(state) do
    {next_state, changed?} = do_drain_waiters(state, false, MapSet.new())

    next_state =
      if changed? do
        updated = publish_read_view(next_state)
        notify_subscribers(updated)
        updated
      else
        next_state
      end

    cancel_drain_timer_if_empty(next_state)
  end

  defp do_drain_waiters(%{waiter_count: 0} = state, changed?, _blocked_sources),
    do: {state, changed?}

  defp do_drain_waiters(state, changed?, blocked_sources) do
    case pop_fitting_waiter(state, blocked_sources) do
      :none ->
        {state, changed?}

      {:ok, waiter, popped_state} ->
        case prepare_waiter(waiter, popped_state) do
          {:ok, prepared} ->
            case complete_add_tx(prepared, popped_state) do
              {:ok, entry, next_state} ->
                GenServer.reply(waiter.from, {:ok, entry})
                do_drain_waiters(next_state, true, blocked_sources)

              {:error, {:mempool_full, full_measure}} ->
                {caller_pid, _} = waiter.from
                re_mon = Process.monitor(caller_pid)
                updated_waiter = %{waiter | base_measure: full_measure, mon_ref: re_mon}
                reparked = enqueue_waiter(popped_state, waiter.source, updated_waiter, :front)
                do_drain_waiters(reparked, changed?, MapSet.put(blocked_sources, waiter.source))

              {:error, reason} ->
                notify_reject(popped_state, waiter.source, reason, waiter.tx_id)
                GenServer.reply(waiter.from, {:error, reason})
                do_drain_waiters(popped_state, changed?, blocked_sources)
            end

          {:error, reason} ->
            notify_reject(popped_state, waiter.source, reason, waiter.tx_id)
            GenServer.reply(waiter.from, {:error, reason})
            do_drain_waiters(popped_state, changed?, blocked_sources)
        end
    end
  end

  defp prepare_waiter(%{decoded: decoded} = waiter, _state) when not is_nil(decoded),
    do: {:ok, waiter}

  defp prepare_waiter(waiter, state) do
    with {:ok, decoded} <- decode_tx(waiter.raw_tx, active_era(state)) do
      {:ok, Map.put(waiter, :decoded, decoded)}
    end
  end

  defp ensure_drain_timer(%{waiter_count: count} = state) when count <= 0 do
    cancel_drain_timer_if_empty(state)
  end

  defp ensure_drain_timer(%{drain_timer_ref: nil} = state) do
    ref = Process.send_after(self(), :drain_waiters_tick, state.drain_interval_ms)
    %{state | drain_timer_ref: ref}
  end

  defp ensure_drain_timer(state), do: state

  defp cancel_drain_timer_if_empty(%{waiter_count: 0, drain_timer_ref: ref} = state)
       when ref != nil do
    Process.cancel_timer(ref)
    %{state | drain_timer_ref: nil}
  end

  defp cancel_drain_timer_if_empty(state), do: state

  defp pop_fitting_waiter(state, blocked_sources) do
    {first, second} =
      case state.next_drain_turn do
        :local -> {:local, :remote}
        :remote -> {:remote, :local}
      end

    with :none <- maybe_pop_queue(state, first, blocked_sources, second) do
      maybe_pop_queue(state, second, blocked_sources, first)
    end
  end

  defp maybe_pop_queue(state, source, blocked_sources, next_turn) do
    if MapSet.member?(blocked_sources, source) do
      :none
    else
      case try_pop_queue(state, source) do
        {:ok, waiter, next_state} -> {:ok, waiter, %{next_state | next_drain_turn: next_turn}}
        :none -> :none
      end
    end
  end

  defp try_pop_queue(state, source) do
    q_key = if source == :local, do: :local_waiters, else: :remote_waiters
    q = Map.fetch!(state, q_key)

    case :queue.peek(q) do
      :empty ->
        :none

      {:value, waiter} ->
        if Measure.fits?(state.used, waiter.base_measure, state.capacity) do
          {{:value, ^waiter}, rest_q} = :queue.out(q)
          Process.demonitor(waiter.mon_ref, [:flush])

          removed_bytes = if source == :remote, do: byte_size(waiter.raw_tx), else: 0

          next_state =
            %{
              state
              | waiter_count: max(state.waiter_count - 1, 0),
                remote_waiter_bytes: max(state.remote_waiter_bytes - removed_bytes, 0),
                waiter_monitors: Map.delete(state.waiter_monitors, waiter.mon_ref),
                waiter_tx_ids: MapSet.delete(state.waiter_tx_ids, waiter.tx_id)
            }
            |> Map.put(q_key, rest_q)

          {:ok, waiter, next_state}
        else
          :none
        end
    end
  end

  defp notify_reject(%{on_reject: nil}, _source, _reason, _tx_id), do: :ok

  defp notify_reject(%{on_reject: cb}, source, reason, tx_id) when is_function(cb, 3) do
    cb.(source, reason, tx_id)
    :ok
  catch
    _, _ -> :ok
  end

  defp notify_reject(%{on_reject: cb}, source, reason, _tx_id) when is_function(cb, 2) do
    cb.(source, reason)
    :ok
  catch
    _, _ -> :ok
  end

  defp entries_for_base_tip(state, base_tip) do
    base_key = tip_key(base_tip)
    cur_entries = ordered_entries(state)

    if tip_key(state.tip) == base_key do
      cur_entries
    else
      case Enum.find(state.recent_entries_by_tip, fn {k, _entries} -> k == base_key end) do
        {^base_key, base_entries} ->
          {merged_rev, _seen} =
            Enum.reduce(base_entries ++ cur_entries, {[], MapSet.new()}, fn entry, {acc, seen} ->
              if MapSet.member?(seen, entry.tx_id) do
                {acc, seen}
              else
                {[entry | acc], MapSet.put(seen, entry.tx_id)}
              end
            end)

          merged_rev |> Enum.reverse() |> Enum.sort_by(& &1.ticket_no)

        nil ->
          cur_entries
      end
    end
  end

  defp tip_key(:origin), do: :origin
  defp tip_key(%{slot: slot, hash: hash}), do: {slot, hash}
  defp tip_key(_), do: :unknown

  defp revalidate_entries(entries, init_state) do
    pp = init_state.base_state.pparams

    {st_rev, dropped} =
      Enum.reduce(entries, {init_state, 0}, fn entry, {st, dropped} ->
        result =
          try do
            with :ok <-
                   if(ledger_tx_size(entry.decoded_tx) <= pp.max_tx_size,
                     do: :ok,
                     else: {:error, "MaxTxSizeUTxO"}
                   ),
                 :ok <-
                   if(entry.wire_size <= Measure.max_wire_tx_size(),
                     do: :ok,
                     else: {:error, :tx_wire_size_too_large}
                   ),
                 :ok <- check_phase1_ex_units(entry.decoded_tx, pp),
                 {:ok, fetched} <- fetch_tx_utxos(entry.decoded_tx, st),
                 ref_bytes = compute_ref_scripts_bytes(entry.decoded_tx, fetched),
                 :ok <-
                   if(entry.decoded_tx.is_valid,
                     do: check_ref_scripts_cap(ref_bytes, pp),
                     else: :ok
                   ),
                 measure = Measure.tx_measure(entry.raw_tx, entry.decoded_tx, ref_bytes),
                 :ok <-
                   check_fits_mempool_and_block(measure, st.capacity, Measure.block_capacity(pp)),
                 :ok <- check_capacity(st.used, measure, st.capacity),
                 phase2_key =
                   compute_phase2_key(
                     entry.decoded_tx,
                     fetched,
                     pp,
                     st.era_history,
                     st.forecast_slot
                   ),
                 skip_phase2? = entry.phase2_key != nil and entry.phase2_key == phase2_key,
                 {:ok, next_ledger, next_spent, next_created} <-
                   validate_against_ledger(entry.decoded_tx, fetched, st, skip_phase2?) do
              {:ok, %{entry | measure: measure, phase2_key: phase2_key}, next_ledger, next_spent,
               next_created, measure}
            end
          rescue
            _ -> {:error, :validation_exception}
          catch
            :exit, _ -> {:error, :validation_exception}
          end

        case result do
          {:ok, updated_entry, next_ledger, next_spent, next_created, measure} ->
            next_st =
              apply_entry_state_rev(
                st,
                updated_entry,
                next_ledger,
                next_spent,
                next_created,
                measure
              )

            {next_st, dropped}

          {:error, _reason} ->
            {st, dropped + 1}
        end
      end)

    {st_rev, dropped}
  end

  defp apply_entry_state_rev(state, entry, next_ledger, next_spent, next_created, measure) do
    %{
      state
      | working_state: %{next_ledger | utxo: %{}},
        spent_utxos: next_spent,
        created_utxos: next_created,
        used: Measure.add(state.used, measure),
        entries_rev: [entry | state.entries_rev],
        ticket_nos_rev: [entry.ticket_no | state.ticket_nos_rev],
        entry_count: state.entry_count + 1,
        tx_ids: MapSet.put(state.tx_ids, entry.tx_id),
        by_tx_id: Map.put(state.by_tx_id, entry.tx_id, entry),
        by_ticket: Map.put(state.by_ticket, entry.ticket_no, entry)
    }
  end

  defp apply_entry_state(state, entry, next_ledger, next_spent, next_created, measure) do
    :ets.insert(state.tx_id_table, {entry.tx_id, entry})
    :ets.insert(state.ticket_table, {entry.ticket_no, entry})

    %{
      state
      | working_state: %{next_ledger | utxo: %{}},
        spent_utxos: next_spent,
        created_utxos: next_created,
        used: Measure.add(state.used, measure),
        entries_rev: [entry | state.entries_rev],
        ticket_nos_rev: [entry.ticket_no | state.ticket_nos_rev],
        entry_count: state.entry_count + 1,
        tx_ids: MapSet.put(state.tx_ids, entry.tx_id),
        by_tx_id: Map.put(state.by_tx_id, entry.tx_id, entry),
        by_ticket: Map.put(state.by_ticket, entry.ticket_no, entry),
        mempool_gen: state.mempool_gen + 1
    }
  end

  defp check_fits_mempool_and_block(measure, mempool_cap, block_cap) do
    cond do
      not Measure.fits?(Measure.zero(), measure, mempool_cap) ->
        {:error, :tx_exceeds_mempool_capacity}

      not Measure.fits?(Measure.zero(), measure, block_cap) ->
        {:error, :tx_exceeds_block_capacity}

      true ->
        :ok
    end
  end

  defp decode_tx(raw_tx, era) do
    case Ledger.decode_tx(raw_tx, era: era, mode: :mempool) do
      {:ok, decoded} -> {:ok, decoded}
      {:error, _} -> {:error, "DecodingFailure"}
    end
  end

  defp active_era(state), do: State.effective_era(state.base_state)
  defp active_era_idx(state), do: era_to_idx(active_era(state))

  defp era_to_idx(:byron), do: 0
  defp era_to_idx(:shelley), do: 1
  defp era_to_idx(:allegra), do: 2
  defp era_to_idx(:mary), do: 3
  defp era_to_idx(:alonzo), do: 4
  defp era_to_idx(:babbage), do: 5
  defp era_to_idx(:conway), do: 6
  defp era_to_idx(:dijkstra), do: 7
  defp era_to_idx(_), do: @conway_era_idx

  defp check_not_duplicate(tx_id, state) do
    if MapSet.member?(state.tx_ids, tx_id) do
      {:error, :already_in_mempool}
    else
      :ok
    end
  end

  defp check_phase1_ex_units(decoded, %PParams{} = pp) do
    eu = Measure.tx_ex_units(decoded)

    if eu.mem <= pp.max_tx_ex_units.mem and eu.steps <= pp.max_tx_ex_units.steps do
      :ok
    else
      {:error, "ExUnitsTooBigUTxO"}
    end
  end

  defp check_ref_scripts_cap(ref_bytes, %PParams{} = pp) do
    if ref_bytes <= pp.max_ref_scripts_size_per_tx do
      :ok
    else
      {:error, "ConwayTxRefScriptsSizeTooBig"}
    end
  end

  defp check_capacity(used, add, cap) do
    if Measure.fits?(used, add, cap) do
      :ok
    else
      {:error, :mempool_full}
    end
  end

  defp fetch_tx_utxos(decoded, state) do
    needed = TxDecoder.all_referenced_tx_ins(decoded)

    needed
    |> Enum.uniq()
    |> Enum.reduce_while({:ok, %{}}, fn tx_in, {:ok, acc} ->
      cond do
        MapSet.member?(state.spent_utxos, tx_in) ->
          {:cont, {:ok, acc}}

        Map.has_key?(state.created_utxos, tx_in) ->
          {:cont, {:ok, Map.put(acc, tx_in, Map.fetch!(state.created_utxos, tx_in))}}

        true ->
          case state.utxo_lookup.(tx_in) do
            {:ok, out} -> {:cont, {:ok, Map.put(acc, tx_in, out)}}
            :not_found -> {:cont, {:ok, acc}}
            :error -> {:cont, {:ok, acc}}
            {:error, reason} -> {:halt, {:error, reason}}
          end
      end
    end)
  end

  defp compute_ref_scripts_bytes(decoded, fetched_utxos) do
    inputs = TxDecoder.unwrap_set(decoded.body.inputs)
    ref_inputs = TxDecoder.unwrap_set(decoded.body.reference_inputs)
    Utxo.compute_ref_scripts_size(inputs, ref_inputs, fetched_utxos)
  end

  defp validate_against_ledger(decoded, fetched_utxos, state, skip_phase2? \\ false) do
    epoch = SlotClock.slot_to_epoch(state.clock, state.slot)

    ctx = %{
      slot: state.slot,
      forecast_slot: state.forecast_slot,
      epoch: epoch,
      network_id: state.network_id,
      era_history: state.era_history,
      skip_phase2: skip_phase2?
    }

    ledger_input = %{state.working_state | utxo: fetched_utxos}

    with :ok <- maybe_precheck_utxo(decoded, ledger_input, state.slot),
         :ok <- check_pv10_unelected_committee_voters(decoded, fetched_utxos, state.working_state),
         {:ok, next_ledger} <- bounded_apply_tx(decoded, ledger_input, ctx, state.eval_timeout_ms) do
      fetched_keys = Map.keys(fetched_utxos)

      spent_now =
        Enum.reject(fetched_keys, fn k -> Map.has_key?(next_ledger.utxo, k) end)

      created_now = Map.drop(next_ledger.utxo, fetched_keys)

      next_spent =
        Enum.reduce(spent_now, state.spent_utxos, fn k, s -> MapSet.put(s, k) end)

      next_created =
        state.created_utxos
        |> Map.drop(spent_now)
        |> Map.merge(created_now)

      {:ok, next_ledger, next_spent, next_created}
    end
  end

  defp check_pv10_unelected_committee_voters(decoded, fetched_utxos, %State{} = working_state) do
    pv_major = PParams.major_version(working_state.pparams)
    voting_procedures = Map.get(decoded.body, :voting_procedures)
    not_all_spent? = Enum.any?(TxDecoder.unwrap_set(decoded.body.inputs), &Map.has_key?(fetched_utxos, &1))

    if pv_major >= 11 or voting_procedures in [nil, [], %{}] or not not_all_spent? do
      :ok
    else
      authorized_elected_hots =
        if working_state.committee_present do
          for {cold, {:authorized, hot_cred}} <- working_state.committee_state,
              Map.has_key?(working_state.committee_members, cold),
              into: MapSet.new() do
            hot_cred
          end
        else
          MapSet.new()
        end

      unelected? =
        Enum.any?(voting_procedures, fn
          {{tag, _hash} = hot_cred, _votes} when tag in [0, 1] ->
            not MapSet.member?(authorized_elected_hots, hot_cred)

          _ ->
            false
        end)

      if unelected? do
        {:error, "UnelectedCommitteeVoters"}
      else
        :ok
      end
    end
  end

  defp maybe_precheck_utxo(%{body: body} = decoded, ledger_input, slot) do
    if Map.get(body, :sub_transactions_norm, []) == [] and
         body.certs in [nil, []] and
         body.proposal_procedures in [nil, []] and
         (body.withdrawals == nil or body.withdrawals == %{} or body.withdrawals == []) and
         body.donation in [nil, 0] do
      Utxo.validate(decoded, ledger_input, slot, %{
        initial_state: ledger_input,
        cert_state: ledger_input
      })
    else
      :ok
    end
  end

  defp bounded_apply_tx(decoded, ledger_input, ctx, eval_timeout_ms) do
    parent = self()
    ref = make_ref()

    {pid, mref} =
      spawn_monitor(fn ->
        res =
          try do
            Ledger.apply_tx(decoded, ledger_input, ctx)
          rescue
            e -> {:error, {:validation_exception, Exception.message(e)}}
          catch
            :exit, reason -> {:error, {:validation_exception, reason}}
          end

        send(parent, {ref, res})
      end)

    receive do
      {^ref, res} ->
        Process.demonitor(mref, [:flush])
        res

      {:DOWN, ^mref, :process, ^pid, reason} ->
        {:error, {:validation_exception, reason}}
    after
      eval_timeout_ms ->
        Process.exit(pid, :kill)

        receive do
          {:DOWN, ^mref, :process, ^pid, _} -> :ok
        after
          50 -> Process.demonitor(mref, [:flush])
        end

        receive do
          {^ref, _} -> :ok
        after
          0 -> :ok
        end

        {:error, :script_eval_timeout}
    end
  end

  defp build_snapshot(state) do
    %{
      tip: state.tip,
      slot: state.slot,
      era_idx: active_era_idx(state),
      capacity: state.capacity,
      used: state.used,
      entries: ordered_entries(state),
      ticket_nos: Enum.reverse(state.ticket_nos_rev),
      last_ticket_no: state.last_ticket_no,
      tx_ids: state.tx_ids
    }
  end

  defp do_sync_with_tip(new_tip, new_base_state, new_lookup, state) do
    old_sig = {state.slot, Enum.reverse(state.ticket_nos_rev)}

    {lookup, next_releaser, old_releaser} =
      if new_lookup == nil do
        {state.utxo_lookup, state.lookup_releaser, nil}
      else
        {fn_lookup, rel} = normalize_lookup_opt(new_lookup)
        {fn_lookup, rel, state.lookup_releaser}
      end

    clean_base = %{new_base_state | utxo: %{}}
    mempool_slot = compute_validation_slot(new_tip, state.clock, state.use_wall_clock)

    clean_base =
      if state.use_wall_clock do
        tick_ledger_to_slot(clean_base, state.clock, mempool_slot)
      else
        clean_base
      end

    forecast_slot = tip_slot(new_tip)
    capacity = Measure.mempool_capacity(clean_base.pparams, state.capacity_override)

    old_key = tip_key(state.tip)
    new_key = tip_key(new_tip)
    cur_entries = ordered_entries(state)

    recent_by_tip =
      if old_key != new_key and cur_entries != [] do
        [
          {old_key, cur_entries}
          | Enum.reject(state.recent_entries_by_tip, fn {k, _} -> k == old_key end)
        ]
        |> Enum.take(4)
      else
        state.recent_entries_by_tip
      end

    fresh = %{
      state
      | tip: new_tip,
        slot: mempool_slot,
        forecast_slot: forecast_slot,
        base_state: clean_base,
        working_state: clean_base,
        spent_utxos: MapSet.new(),
        created_utxos: %{},
        utxo_lookup: lookup,
        lookup_releaser: next_releaser,
        capacity: capacity,
        used: Measure.zero(),
        entries_rev: [],
        ticket_nos_rev: [],
        entry_count: 0,
        tx_ids: MapSet.new(),
        by_tx_id: %{},
        by_ticket: %{},
        recent_entries_by_tip: recent_by_tip,
        mempool_gen: state.mempool_gen + 1
    }

    {revalidated, dropped_count} = revalidate_entries(cur_entries, fresh)
    sync_entry_tables(state.by_tx_id, state.by_ticket, revalidated)
    safe_release_lookup(old_releaser)
    revalidated = publish_read_view(revalidated)
    new_sig = {revalidated.slot, Enum.reverse(revalidated.ticket_nos_rev)}
    if new_sig != old_sig, do: notify_subscribers(revalidated)
    drained = drain_waiters(revalidated)

    {{:ok, %{kept: drained.entry_count, dropped: dropped_count, slot: drained.slot}}, drained}
  end

  defp lookup_table(registry, server) do
    with pid when is_pid(pid) <- GenServer.whereis(server),
         true <- :ets.whereis(registry) != :undefined,
         [{^pid, tab}] <- :ets.lookup(registry, pid) do
      {:ok, tab}
    else
      _ -> :fallback
    end
  rescue
    ArgumentError -> :fallback
  end

  defp lookup_meta(server) do
    with {:ok, tab} <- lookup_table(@view_registry, server),
         [{:meta, meta}] <- :ets.lookup(tab, :meta) do
      {:ok, meta}
    else
      _ -> :fallback
    end
  rescue
    ArgumentError -> :fallback
  end

  defp collect_tickets_after(ticket_tab, last_ticket_no, limit) do
    first = :ets.next(ticket_tab, last_ticket_no)
    do_collect_tickets_after(ticket_tab, first, limit, 0, [])
  end

  defp do_collect_tickets_after(_tab, :"$end_of_table", _limit, _count, acc),
    do: Enum.reverse(acc)

  defp do_collect_tickets_after(_tab, _key, limit, count, acc)
       when is_integer(limit) and count >= limit,
       do: Enum.reverse(acc)

  defp do_collect_tickets_after(tab, key, limit, count, acc) do
    next_key = :ets.next(tab, key)

    case :ets.lookup(tab, key) do
      [{^key, entry}] ->
        do_collect_tickets_after(tab, next_key, limit, count + 1, [entry | acc])

      [] ->
        do_collect_tickets_after(tab, next_key, limit, count, acc)
    end
  end

  defp build_snapshot_meta(state) do
    %{
      slot: state.slot,
      era_idx: active_era_idx(state),
      capacity: state.capacity,
      used: state.used,
      count: state.entry_count,
      ticket_nos: Enum.reverse(state.ticket_nos_rev),
      tx_ids: state.tx_ids
    }
  end

  defp build_snapshot_meta_from_ets(meta) do
    Map.take(meta, [:slot, :era_idx, :capacity, :used, :count, :ticket_nos, :tx_ids])
  end

  defp publish_read_view(state) do
    meta = %{
      tip: state.tip,
      slot: state.slot,
      era_idx: active_era_idx(state),
      capacity: state.capacity,
      used: state.used,
      last_ticket_no: state.last_ticket_no,
      count: state.entry_count,
      ticket_nos: Enum.reverse(state.ticket_nos_rev),
      tx_ids: state.tx_ids
    }

    :ets.insert(state.view_table, {:meta, meta})
    state
  end

  defp sync_entry_tables(old_by_tx_id, old_by_ticket, new_state) do
    new_by_tx_id = new_state.by_tx_id
    new_by_ticket = new_state.by_ticket

    Enum.each(old_by_tx_id, fn {tx_id, _entry} ->
      unless Map.has_key?(new_by_tx_id, tx_id) do
        :ets.delete(new_state.tx_id_table, tx_id)
      end
    end)

    Enum.each(new_by_tx_id, fn {tx_id, entry} ->
      if Map.get(old_by_tx_id, tx_id) != entry do
        :ets.insert(new_state.tx_id_table, {tx_id, entry})
      end
    end)

    Enum.each(old_by_ticket, fn {tkt, _entry} ->
      unless Map.has_key?(new_by_ticket, tkt) do
        :ets.delete(new_state.ticket_table, tkt)
      end
    end)

    Enum.each(new_by_ticket, fn {tkt, entry} ->
      if Map.get(old_by_ticket, tkt) != entry do
        :ets.insert(new_state.ticket_table, {tkt, entry})
      end
    end)
  end

  defp lookup_rejected_tx(state, cache_key) do
    now_ms = System.monotonic_time(:millisecond)

    case Map.fetch(state.rejected_txs, cache_key) do
      {:ok, entry} ->
        if reject_entry_valid?(entry, state, now_ms) do
          {:hit, entry.reason, entry.tx_id, state}
        else
          {:miss, %{state | rejected_txs: Map.delete(state.rejected_txs, cache_key)}}
        end

      :error ->
        {:miss, state}
    end
  end

  defp reject_entry_valid?(entry, state, now_ms) do
    fresh? = now_ms - entry.cached_at_ms <= @reject_ttl_ms
    cur_tip = tip_key(state.tip)
    cur_slot = if state.use_wall_clock, do: current_validation_slot(state), else: state.slot

    fresh? and
      case entry.scope do
        :static -> true
        :tip -> entry.tip_key == cur_tip
        :slot -> entry.tip_key == cur_tip and entry.slot == cur_slot
      end
  end

  defp maybe_cache_rejected_tx(state, cache_key, reason, tx_id, heavy?) do
    if cacheable_rejection?(reason) do
      {_era_idx, source, _raw_hash} = cache_key
      part = reject_partition(source, heavy?)
      max_for_part = reject_partition_cap(part)
      now_ms = System.monotonic_time(:millisecond)
      cur_slot = if state.use_wall_clock, do: current_validation_slot(state), else: state.slot

      entry = %{
        reason: reason,
        tx_id: tx_id,
        tip_key: tip_key(state.tip),
        slot: cur_slot,
        cached_at_ms: now_ms,
        scope: reject_scope(reason, heavy?),
        part: part
      }

      if Map.has_key?(state.rejected_txs, cache_key) do
        %{state | rejected_txs: Map.put(state.rejected_txs, cache_key, entry)}
      else
        order_q = Map.fetch!(state.rejected_orders, part)
        {trimmed_map, trimmed_q} = trim_reject_partition(state.rejected_txs, order_q, max_for_part)

        %{
          state
          | rejected_txs: Map.put(trimmed_map, cache_key, entry),
            rejected_orders: Map.put(state.rejected_orders, part, :queue.in(cache_key, trimmed_q))
        }
      end
    else
      state
    end
  end

  defp trim_reject_partition(map, q, max_size) do
    if :queue.len(q) >= max_size do
      case :queue.out(q) do
        {{:value, oldest_key}, rest_q} ->
          next_map =
            case Map.get(map, oldest_key) do
              nil -> map
              _ -> Map.delete(map, oldest_key)
            end

          trim_reject_partition(next_map, rest_q, max_size)

        {:empty, empty} ->
          {map, empty}
      end
    else
      {map, q}
    end
  end

  defp reject_partition(:local, _heavy?), do: :local
  defp reject_partition(:remote, true), do: :remote_heavy
  defp reject_partition(:remote, false), do: :remote_light

  defp reject_partition_cap(:local), do: @max_rejected_local
  defp reject_partition_cap(:remote_heavy), do: @max_rejected_remote_heavy
  defp reject_partition_cap(:remote_light), do: @max_rejected_remote_light

  defp reject_scope(:script_eval_timeout, _heavy?), do: :static
  defp reject_scope({:validation_exception, _}, _heavy?), do: :static
  defp reject_scope(_reason, false), do: :static
  defp reject_scope("OutsideValidityIntervalUTxO", _heavy?), do: :slot
  defp reject_scope(_reason, true), do: :tip

  defp cacheable_rejection?(:already_in_mempool), do: false
  defp cacheable_rejection?(:mempool_full), do: false
  defp cacheable_rejection?({:mempool_full, _}), do: false
  defp cacheable_rejection?(:mempool_waiter_queue_full), do: false
  defp cacheable_rejection?(:mempool_rate_limited), do: false
  defp cacheable_rejection?(:mempool_busy), do: false
  defp cacheable_rejection?(_), do: true

  defp normalize_lookup_opt({fun, rel}) when is_function(fun, 1) and is_function(rel, 0),
    do: {fun, rel}

  defp normalize_lookup_opt(fun) when is_function(fun, 1), do: {fun, nil}
  defp normalize_lookup_opt(_), do: {fn _tx_in -> :not_found end, nil}

  defp release_lookup_arg({_fun, rel}) when is_function(rel, 0), do: safe_release_lookup(rel)
  defp release_lookup_arg(_), do: :ok

  defp safe_release_lookup(rel) when is_function(rel, 0) do
    rel.()
    :ok
  rescue
    _ -> :ok
  catch
    _, _ -> :ok
  end

  defp safe_release_lookup(_), do: :ok

  defp compute_phase2_key(decoded, fetched_utxos, %PParams{} = pp, era_history, forecast_slot) do
    sorted_fetched =
      fetched_utxos
      |> Enum.map(fn {k, out} -> {k, Map.get(out, :raw) || out} end)
      |> Enum.sort()

    Crypto.blake2b_256(
      :erlang.term_to_binary({
        decoded.tx_id,
        decoded.is_valid,
        decoded.witness_set.raw,
        sorted_fetched,
        pp.protocol_version,
        pp.cost_models,
        era_history,
        validity_horizon_key(decoded, era_history, forecast_slot)
      })
    )
  end

  defp validity_horizon_key(%{body: body}, era_history, forecast_slot) do
    v_start = Map.get(body, :validity_start)
    ttl = Map.get(body, :ttl)

    if v_start == nil and ttl == nil do
      :no_validity
    else
      {slot_horizon_status(v_start, era_history, forecast_slot),
       slot_horizon_status(ttl, era_history, forecast_slot)}
    end
  end

  defp validity_horizon_key(_, _era_history, _forecast_slot), do: :no_validity

  defp slot_horizon_status(nil, _era_history, _forecast_slot), do: nil

  defp slot_horizon_status(slot, %{eras: eras} = era_history, forecast_slot)
       when is_integer(slot) and is_list(eras) and is_integer(forecast_slot) do
    sw = Map.get(era_history, :stability_window, 129_600)
    find_horizon_era(eras, slot, forecast_slot, sw)
  end

  defp slot_horizon_status(_slot, _era_history, _forecast_slot), do: :no_horizon

  defp find_horizon_era([], _slot, _forecast_slot, _sw), do: :outside_forecast

  defp find_horizon_era([era | rest], slot, forecast_slot, sw) do
    cond do
      era.end_slot != nil and slot < era.end_slot ->
        {:ok, Map.get(era, :index, era.start_epoch)}

      era.end_slot == nil ->
        safe_slot = forecast_slot + 1 + sw
        rel_safe = max(safe_slot - era.start_slot, 0)

        horizon_epochs =
          if rel_safe == 0 do
            1
          else
            div(rel_safe + era.epoch_size - 1, era.epoch_size)
          end

        horizon_slot = era.start_slot + horizon_epochs * era.epoch_size

        if slot < horizon_slot do
          {:ok, Map.get(era, :index, era.start_epoch)}
        else
          :outside_forecast
        end

      true ->
        find_horizon_era(rest, slot, forecast_slot, sw)
    end
  end

  defp tick_ledger_to_slot(base_state, clock, slot) do
    target_epoch = SlotClock.slot_to_epoch(clock, slot)

    if target_epoch > base_state.epoch do
      Enum.reduce((base_state.epoch + 1)..target_epoch, base_state, fn ep, acc ->
        Ledger.EpochBoundary.apply_new_epoch(acc, ep)
      end)
    else
      base_state
    end
  end

  defp revalidate_for_slot_and_epoch(state, cur_slot) do
    next_base = tick_ledger_to_slot(state.base_state, state.clock, cur_slot)
    next_cap = Measure.mempool_capacity(next_base.pparams, state.capacity_override)
    cur_entries = ordered_entries(state)

    fresh = %{
      state
      | slot: cur_slot,
        base_state: next_base,
        working_state: next_base,
        capacity: next_cap,
        spent_utxos: MapSet.new(),
        created_utxos: %{},
        used: Measure.zero(),
        entries_rev: [],
        ticket_nos_rev: [],
        entry_count: 0,
        tx_ids: MapSet.new(),
        by_tx_id: %{},
        by_ticket: %{},
        mempool_gen: state.mempool_gen + 1
    }

    {revalidated, _dropped} = revalidate_entries(cur_entries, fresh)
    sync_entry_tables(state.by_tx_id, state.by_ticket, revalidated)
    revalidated = publish_read_view(revalidated)
    notify_subscribers(revalidated)
    drain_waiters(revalidated)
  end

  defp compute_validation_slot(tip, clock, true) do
    case SlotClock.unix_ms_to_slot(clock, System.system_time(:millisecond)) do
      {:ok, wall} -> max(slot_for_tip(tip), wall)
      {:error, _} -> slot_for_tip(tip)
    end
  end

  defp compute_validation_slot(tip, _clock, false), do: slot_for_tip(tip)

  defp current_validation_slot(%{use_wall_clock: true} = state) do
    compute_validation_slot(state.tip, state.clock, true)
  end

  defp current_validation_slot(state), do: state.slot

  defp ensure_registry(name) do
    case :ets.whereis(name) do
      :undefined ->
        try do
          :ets.new(name, [:named_table, :set, :public, read_concurrency: true])
        rescue
          ArgumentError -> :ok
        end

      _ ->
        :ok
    end
  end

  defp notify_subscribers(state) do
    summary = %{
      slot: state.slot,
      count: state.entry_count,
      size_bytes: state.used.bytes,
      ticket_nos: Enum.reverse(state.ticket_nos_rev),
      last_ticket_no: state.last_ticket_no
    }

    if is_function(state.on_change, 1) do
      state.on_change.(summary)
    end

    Enum.each(state.subscribers, fn {pid, _ref} ->
      send(pid, {:mempool_updated, summary})
    end)
  end

  defp ordered_entries(state), do: Enum.reverse(state.entries_rev)

  defp check_add_rate_limit(state, :local, _peer_id), do: {:ok, state}

  defp check_add_rate_limit(%{remote_rate_burst: burst} = state, :remote, _peer_id)
       when burst <= 0 do
    {:ok, state}
  end

  defp check_add_rate_limit(state, :remote, peer_id) do
    now_ms = System.monotonic_time(:millisecond)
    buckets = prune_stale_peer_buckets(state.peer_rate_buckets, now_ms)
    interval = max(state.remote_rate_interval_ms, 1)

    {tokens, last_ms} =
      Map.get(buckets, peer_id, {state.remote_rate_burst * 1.0, now_ms})

    elapsed = max(now_ms - last_ms, 0)
    refilled = min(state.remote_rate_burst * 1.0, tokens + elapsed / interval)

    if refilled >= 1.0 do
      next_buckets = Map.put(buckets, peer_id, {refilled - 1.0, now_ms})
      {:ok, %{state | peer_rate_buckets: next_buckets}}
    else
      {:error, :mempool_rate_limited, %{state | peer_rate_buckets: buckets}}
    end
  end

  defp prune_stale_peer_buckets(buckets, now_ms) do
    if map_size(buckets) < @max_peer_buckets do
      buckets
    else
      kept =
        Enum.reduce(buckets, %{}, fn {pid, {_tok, ts} = v}, acc ->
          if now_ms - ts < 60_000, do: Map.put(acc, pid, v), else: acc
        end)

      if map_size(kept) >= @max_peer_buckets, do: %{}, else: kept
    end
  end

  defp dispatch_or_queue_add_job(job, state) do
    cond do
      can_start_worker?(job.source, state) ->
        {:noreply, start_add_worker(job, state)}

      state.pending_job_count < @max_pending_add_jobs ->
        {:noreply, enqueue_pending_add_job(job, state)}

      true ->
        notify_reject(state, job.source, :mempool_busy, nil)
        {:reply, {:error, :mempool_busy}, state}
    end
  end

  defp can_start_worker?(:local, state) do
    map_size(state.add_workers) < @max_total_add_workers
  end

  defp can_start_worker?(:remote, state) do
    map_size(state.add_workers) < @max_total_add_workers and
      state.remote_worker_count < @max_remote_add_workers
  end

  defp enqueue_pending_add_job(job, state) do
    q_key = if job.source == :local, do: :pending_local_jobs, else: :pending_remote_jobs
    q = Map.fetch!(state, q_key)

    %{state | pending_job_count: state.pending_job_count + 1}
    |> Map.put(q_key, :queue.in(job, q))
  end

  defp start_add_worker(job, state) do
    parent = self()
    worker_ref = make_ref()
    snap = build_worker_snapshot(state)

    {pid, mref} =
      spawn_monitor(fn ->
        outcome = validate_job_in_worker(snap, job)
        send(parent, {:add_worker_done, worker_ref, outcome})
      end)

    entry = %{job: job, pid: pid, mref: mref, source: job.source}

    remote_inc = if job.source == :remote, do: 1, else: 0

    %{
      state
      | add_workers: Map.put(state.add_workers, worker_ref, entry),
        worker_monitors: Map.put(state.worker_monitors, mref, worker_ref),
        remote_worker_count: state.remote_worker_count + remote_inc
    }
  end

  defp pop_add_worker(state, worker_ref) do
    case Map.pop(state.add_workers, worker_ref) do
      {nil, _} ->
        nil

      {entry, rest_workers} ->
        Process.demonitor(entry.mref, [:flush])
        remote_dec = if entry.source == :remote, do: 1, else: 0

        next_state = %{
          state
          | add_workers: rest_workers,
            worker_monitors: Map.delete(state.worker_monitors, entry.mref),
            remote_worker_count: max(state.remote_worker_count - remote_dec, 0)
        }

        {entry, next_state}
    end
  end

  defp pop_add_worker_by_monitor(state, mref) do
    case Map.pop(state.worker_monitors, mref) do
      {nil, _} ->
        nil

      {worker_ref, rest_mons} ->
        {entry, rest_workers} = Map.pop(state.add_workers, worker_ref)
        remote_dec = if entry && entry.source == :remote, do: 1, else: 0

        next_state = %{
          state
          | add_workers: rest_workers,
            worker_monitors: rest_mons,
            remote_worker_count: max(state.remote_worker_count - remote_dec, 0)
        }

        {entry, next_state}
    end
  end

  defp maybe_pump_add_workers(%{pending_job_count: 0} = state), do: state

  defp maybe_pump_add_workers(state) do
    cond do
      not :queue.is_empty(state.pending_local_jobs) and can_start_worker?(:local, state) ->
        {{:value, job}, rest_q} = :queue.out(state.pending_local_jobs)

        %{
          state
          | pending_local_jobs: rest_q,
            pending_job_count: max(state.pending_job_count - 1, 0)
        }
        |> start_add_worker_and_continue(job)

      not :queue.is_empty(state.pending_remote_jobs) and can_start_worker?(:remote, state) ->
        {{:value, job}, rest_q} = :queue.out(state.pending_remote_jobs)

        %{
          state
          | pending_remote_jobs: rest_q,
            pending_job_count: max(state.pending_job_count - 1, 0)
        }
        |> start_add_worker_and_continue(job)

      true ->
        state
    end
  end

  defp start_add_worker_and_continue(state, job) do
    state
    |> (&start_add_worker(job, &1)).()
    |> maybe_pump_add_workers()
  end

  defp build_worker_snapshot(state) do
    cur_slot = current_validation_slot(state)

    base_state =
      if state.use_wall_clock and
           SlotClock.slot_to_epoch(state.clock, cur_slot) > state.base_state.epoch do
        tick_ledger_to_slot(state.base_state, state.clock, cur_slot)
      else
        state.base_state
      end

    working_state =
      if state.entry_count == 0 do
        base_state
      else
        state.working_state
      end

    %{
      clock: state.clock,
      network_id: state.network_id,
      era_history: state.era_history,
      tip: state.tip,
      slot: cur_slot,
      forecast_slot: state.forecast_slot,
      base_state: base_state,
      working_state: working_state,
      spent_utxos: state.spent_utxos,
      created_utxos: state.created_utxos,
      utxo_lookup: state.utxo_lookup,
      capacity: state.capacity,
      used: state.used,
      eval_timeout_ms: state.eval_timeout_ms,
      tx_ids: state.tx_ids,
      mempool_gen: state.mempool_gen,
      local_queue_non_empty: queue_has_items?(state, :local),
      remote_queue_non_empty: queue_has_items?(state, :remote)
    }
  end

  defp validate_job_in_worker(snap, job) do
    case precheck_tx(job.raw_tx, job.source, job.opts, snap) do
      {:error, reason, tx_id} ->
        {:error, reason, tx_id, false}

      {:ok, prepared} ->
        queue_non_empty? =
          if job.source == :local,
            do: snap.local_queue_non_empty,
            else: snap.remote_queue_non_empty

        fits_used? = Measure.fits?(snap.used, prepared.base_measure, snap.capacity)

        if queue_non_empty? or not fits_used? do
          {:park_candidate, Map.delete(prepared, :decoded)}
        else
          pp = snap.base_state.pparams

          try do
            with :ok <-
                   if(ledger_tx_size(prepared.decoded) <= pp.max_tx_size,
                     do: :ok,
                     else: {:error, "MaxTxSizeUTxO"}
                   ),
                 :ok <- check_phase1_ex_units(prepared.decoded, pp),
                 {:ok, fetched} <- fetch_tx_utxos(prepared.decoded, snap),
                 {:ok, final_raw, final_wire_size, final_decoded, final_measure, next_ledger,
                  next_spent, next_created} <-
                   admit_for_source(prepared, job.source, fetched, snap, pp) do
              phase2_key =
                compute_phase2_key(
                  final_decoded,
                  fetched,
                  pp,
                  snap.era_history,
                  snap.forecast_slot
                )

              {:admitted, snap.mempool_gen, snap.slot, prepared.tx_id,
               Map.drop(prepared, [:decoded]),
               {final_raw, final_wire_size, final_decoded, final_measure, next_ledger, next_spent,
                next_created, phase2_key}}
            else
              {:error, {:mempool_full, full_measure}} ->
                {:park_candidate,
                 prepared |> Map.delete(:decoded) |> Map.put(:base_measure, full_measure)}

              {:error, reason} ->
                {:error, reason, prepared.tx_id, true}
            end
          rescue
            e -> {:error, {:validation_exception, Exception.message(e)}, prepared.tx_id, true}
          catch
            :exit, reason -> {:error, {:validation_exception, reason}, prepared.tx_id, true}
          end
        end
    end
  end

  defp handle_worker_outcome(job, {:error, reason, tx_id, heavy?}, state) do
    if heavy? and reason != :already_in_mempool and is_binary(tx_id) and
         Map.has_key?(state.by_tx_id, tx_id) do
      notify_reject(state, job.source, :already_in_mempool, tx_id)
      GenServer.reply(job.from, {:error, :already_in_mempool})
      state
    else
      next_state = maybe_cache_rejected_tx(state, job.cache_key, reason, tx_id, heavy?)
      notify_reject(next_state, job.source, reason, tx_id)
      GenServer.reply(job.from, {:error, reason})
      next_state
    end
  end

  defp handle_worker_outcome(job, {:park_candidate, prepared}, state) do
    cond do
      job.era_idx != active_era_idx(state) ->
        notify_reject(state, job.source, {:unsupported_era, job.era_idx}, prepared.tx_id)
        GenServer.reply(job.from, {:error, {:unsupported_era, job.era_idx}})
        state

      Map.has_key?(state.by_tx_id, prepared.tx_id) ->
        notify_reject(state, job.source, :already_in_mempool, prepared.tx_id)
        GenServer.reply(job.from, {:error, :already_in_mempool})
        state

      queue_has_items?(state, job.source) or
          not Measure.fits?(state.used, prepared.base_measure, state.capacity) ->
        if job.block? do
          case maybe_park_waiter(prepared, job.from, job.source, job.opts, state) do
            {:noreply, parked_state} ->
              parked_state

            {:reply, reply, rej_state} ->
              GenServer.reply(job.from, reply)
              rej_state
          end
        else
          notify_reject(state, job.source, :mempool_full, prepared.tx_id)
          GenServer.reply(job.from, {:error, :mempool_full})
          state
        end

      job.retries < 2 ->
        dispatch_or_requeue_in_handler(%{job | retries: job.retries + 1}, state)

      true ->
        fallback_sync_add(job, state)
    end
  end

  defp handle_worker_outcome(
         job,
         {:admitted, snap_gen, snap_slot, tx_id, prepared_meta, res},
         state
       ) do
    {final_raw, final_wire_size, final_decoded, final_measure, next_ledger, next_spent,
     next_created, phase2_key} = res

    cur_slot = current_validation_slot(state)

    cond do
      job.era_idx != active_era_idx(state) ->
        notify_reject(state, job.source, {:unsupported_era, job.era_idx}, tx_id)
        GenServer.reply(job.from, {:error, {:unsupported_era, job.era_idx}})
        state

      Map.has_key?(state.by_tx_id, tx_id) ->
        notify_reject(state, job.source, :already_in_mempool, tx_id)
        GenServer.reply(job.from, {:error, :already_in_mempool})
        state

      queue_has_items?(state, job.source) or
          not Measure.fits?(state.used, final_measure, state.capacity) ->
        if job.block? do
          park_meta = %{prepared_meta | base_measure: final_measure}

          case maybe_park_waiter(park_meta, job.from, job.source, job.opts, state) do
            {:noreply, parked_state} ->
              parked_state

            {:reply, reply, rej_state} ->
              GenServer.reply(job.from, reply)
              rej_state
          end
        else
          notify_reject(state, job.source, :mempool_full, tx_id)
          GenServer.reply(job.from, {:error, :mempool_full})
          state
        end

      state.mempool_gen == snap_gen and cur_slot == snap_slot ->
        ticket_no = state.last_ticket_no + 1

        entry = %Entry{
          tx_id: tx_id,
          ticket_no: ticket_no,
          raw_tx: final_raw,
          wire_size: final_wire_size,
          decoded_tx: final_decoded,
          measure: final_measure,
          era_idx: job.era_idx,
          inserted_at_ms: System.monotonic_time(:millisecond),
          phase2_key: phase2_key
        }

        next_state =
          state
          |> apply_entry_state(entry, next_ledger, next_spent, next_created, final_measure)
          |> Map.put(:last_ticket_no, ticket_no)
          |> publish_read_view()

        notify_subscribers(next_state)

        drained =
          if next_state.waiter_count > 0 do
            drain_waiters(next_state)
          else
            next_state
          end

        GenServer.reply(job.from, {:ok, entry})
        drained

      job.retries < 2 ->
        dispatch_or_requeue_in_handler(%{job | retries: job.retries + 1}, state)

      true ->
        fallback_sync_add(job, state)
    end
  end

  defp dispatch_or_requeue_in_handler(job, state) do
    case dispatch_or_queue_add_job(job, state) do
      {:noreply, next_state} ->
        next_state

      {:reply, reply, rej_state} ->
        GenServer.reply(job.from, reply)
        rej_state
    end
  end

  defp fallback_sync_add(job, state) do
    case precheck_tx(job.raw_tx, job.source, job.opts, state) do
      {:error, reason, tx_id} ->
        next_state = maybe_cache_rejected_tx(state, job.cache_key, reason, tx_id, false)
        notify_reject(next_state, job.source, reason, tx_id)
        GenServer.reply(job.from, {:error, reason})
        next_state

      {:ok, prepared} ->
        case complete_add_tx(prepared, state) do
          {:ok, entry, next_state} ->
            next_state = publish_read_view(next_state)
            notify_subscribers(next_state)
            GenServer.reply(job.from, {:ok, entry})
            next_state

          {:error, {:mempool_full, full_measure}} when job.block? ->
            park_meta = prepared |> Map.delete(:decoded) |> Map.put(:base_measure, full_measure)

            case maybe_park_waiter(park_meta, job.from, job.source, job.opts, state) do
              {:noreply, parked} ->
                parked

              {:reply, reply, rej} ->
                GenServer.reply(job.from, reply)
                rej
            end

          {:error, {:mempool_full, _}} ->
            notify_reject(state, job.source, :mempool_full, prepared.tx_id)
            GenServer.reply(job.from, {:error, :mempool_full})
            state

          {:error, reason} ->
            next_state =
              maybe_cache_rejected_tx(state, job.cache_key, reason, prepared.tx_id, true)

            notify_reject(next_state, job.source, reason, prepared.tx_id)
            GenServer.reply(job.from, {:error, reason})
            next_state
        end
    end
  end

  defp ledger_tx_size(decoded) do
    Fee.size_tx_for_fee(decoded.body.raw, decoded.witness_set.raw, decoded.aux_raw)
  end

  defp slot_for_tip(:origin), do: 0
  defp slot_for_tip(%{slot: slot}) when is_integer(slot), do: slot + 1

  defp tip_slot(:origin), do: 0
  defp tip_slot(%{slot: slot}) when is_integer(slot), do: slot

  defp build_era_history(%SlotClock{} = clock) do
    eras =
      Enum.map(clock.eras, fn e ->
        %{
          start_slot: e.start_slot,
          start_epoch: e.start_epoch,
          start_time_ms: e.start_time_ms,
          end_slot: e.end_slot,
          epoch_size: e.epoch_size,
          slot_length_ms: e.slot_length_ms
        }
      end)

    %{
      stability_window: SlotClock.stability_window(clock),
      system_start_ms: clock.system_start_ms,
      eras: eras
    }
  end
end
