defmodule Mempool.Server do
  use GenServer

  alias Consensus.SlotClock
  alias Ledger.{Fee, PParams, State, TxDecoder}
  alias Ledger.Rules.Utxo
  alias Mempool.{Entry, Measure}

  @conway_era_idx 6
  @tx_id_registry :mempool_tx_id_tables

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

  def entries_for_base(server, base_tip, timeout \\ 5_000) do
    GenServer.call(server, {:entries_for_base, base_tip}, timeout)
  end

  def txs_after(server, last_ticket_no, limit \\ :infinity)
      when is_integer(last_ticket_no) and last_ticket_no >= 0 do
    GenServer.call(server, {:txs_after, last_ticket_no, limit}, 30_000)
  end

  def lookup_tx(server, ticket_no) when is_integer(ticket_no) do
    GenServer.call(server, {:lookup_tx, ticket_no})
  end

  def lookup_tx_by_id(server, tx_id) when is_binary(tx_id) do
    GenServer.call(server, {:lookup_tx_by_id, tx_id}, 30_000)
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

  def sizes(server), do: GenServer.call(server, :sizes)
  def measures(server), do: GenServer.call(server, :measures)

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
    utxo_lookup = Keyword.get(opts, :utxo_lookup, fn _tx_in -> :not_found end)
    capacity_override = Keyword.get(opts, :capacity_override)
    era_history = Keyword.get_lazy(opts, :era_history, fn -> build_era_history(clock) end)
    on_change = Keyword.get(opts, :on_change)

    clean_base = %{base_state | utxo: %{}}
    mempool_slot = slot_for_tip(tip)
    capacity = Measure.mempool_capacity(clean_base.pparams, capacity_override)
    ensure_tx_id_registry()
    tx_id_table = :ets.new(:mempool_tx_ids, [:set, :protected, read_concurrency: true])
    :ets.insert(@tx_id_registry, {self(), tx_id_table})

    state = %{
      clock: clock,
      network_id: network_id,
      era_history: era_history,
      tip: tip,
      slot: mempool_slot,
      forecast_slot: tip_slot(tip),
      base_state: clean_base,
      working_state: clean_base,
      spent_utxos: MapSet.new(),
      created_utxos: %{},
      utxo_lookup: utxo_lookup,
      capacity_override: capacity_override,
      capacity: capacity,
      eval_timeout_ms: Keyword.get(opts, :eval_timeout_ms, 5_000),
      used: Measure.zero(),
      entries: [],
      by_tx_id: %{},
      tx_id_table: tx_id_table,
      by_ticket: %{},
      last_ticket_no: 0,
      subscribers: %{},
      on_change: on_change,
      on_reject: Keyword.get(opts, :on_reject),
      local_waiters: :queue.new(),
      remote_waiters: :queue.new(),
      waiter_count: 0,
      max_waiters: Keyword.get(opts, :max_waiters, 4_096),
      waiter_monitors: %{},
      next_drain_turn: :local,
      drain_timer_ref: nil,
      drain_interval_ms: Keyword.get(opts, :drain_interval_ms, 500),
      recent_entries_by_tip: []
    }

    {:ok, state}
  end

  @impl true
  def terminate(_reason, state) do
    if state.drain_timer_ref != nil do
      Process.cancel_timer(state.drain_timer_ref)
    end

    try do
      :ets.delete(@tx_id_registry, self())
    rescue
      _ -> :ok
    end

    :ok
  end

  @impl true
  def handle_call({:add_tx, raw_tx, opts}, from, state) do
    source = normalize_source(Keyword.get(opts, :source, :local))
    block? = Keyword.get(opts, :block, true)

    case precheck_tx(raw_tx, opts, state) do
      {:error, reason, tx_id} ->
        notify_reject(state, source, reason, tx_id)
        {:reply, {:error, reason}, state}

      {:ok, prepared} ->
        queue_non_empty? = queue_has_items?(state, source)
        fits_used? = Measure.fits?(state.used, prepared.base_measure, state.capacity)

        if queue_non_empty? or not fits_used? do
          if block? do
            maybe_park_waiter(prepared, from, source, opts, state)
          else
            notify_reject(state, source, :mempool_full, prepared.tx_id)
            {:reply, {:error, :mempool_full}, state}
          end
        else
          case complete_add_tx(prepared, state) do
            {:ok, entry, next_state} ->
              notify_subscribers(next_state)

              drained =
                if(next_state.waiter_count > 0, do: drain_waiters(next_state), else: next_state)

              {:reply, {:ok, entry}, drained}

            {:error, {:mempool_full, full_measure}} when block? ->
              maybe_park_waiter(
                %{prepared | base_measure: full_measure},
                from,
                source,
                opts,
                state
              )

            {:error, {:mempool_full, _full_measure}} ->
              notify_reject(state, source, :mempool_full, prepared.tx_id)
              {:reply, {:error, :mempool_full}, state}

            {:error, reason} ->
              notify_reject(state, source, reason, prepared.tx_id)
              {:reply, {:error, reason}, state}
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
    remaining = Enum.reject(state.entries, &MapSet.member?(drop_set, &1.tx_id))

    if length(remaining) == length(state.entries) do
      drained = drain_waiters(state)
      {:reply, :ok, drained}
    else
      :ets.delete_all_objects(state.tx_id_table)

      fresh = %{
        state
        | working_state: state.base_state,
          spent_utxos: MapSet.new(),
          created_utxos: %{},
          used: Measure.zero(),
          entries: [],
          by_tx_id: %{},
          by_ticket: %{}
      }

      {revalidated, _dropped} = revalidate_entries(remaining, fresh)
      notify_subscribers(revalidated)
      drained = drain_waiters(revalidated)
      {:reply, :ok, drained}
    end
  end

  def handle_call(:snapshot, _from, state) do
    {:reply, build_snapshot(state), state}
  end

  def handle_call({:entries_for_base, base_tip}, _from, state) do
    {:reply, entries_for_base_tip(state, base_tip), state}
  end

  def handle_call({:txs_after, last_ticket_no, limit}, _from, state) do
    after_entries = Enum.filter(state.entries, &(&1.ticket_no > last_ticket_no))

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
       count: length(state.entries)
     }, state}
  end

  def handle_call(:measures, _from, state) do
    {:reply,
     %{
       tx_count: length(state.entries),
       measures: %{
         "transaction_bytes" => {state.used.bytes, state.capacity.bytes},
         "ex_units_memory" => {state.used.ex_units_mem, state.capacity.ex_units_mem},
         "ex_units_steps" => {state.used.ex_units_steps, state.capacity.ex_units_steps},
         "reference_scripts_bytes" =>
           {state.used.ref_scripts_bytes, state.capacity.ref_scripts_bytes}
       }
     }, state}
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
        drain_latest_sync_cast(next_tip, next_base_state, next_lookup)
    after
      0 -> {tip, base_state, lookup}
    end
  end

  @impl true
  def handle_info(:drain_waiters_tick, state) do
    drained =
      %{state | drain_timer_ref: nil}
      |> drain_waiters()
      |> ensure_drain_timer()

    {:noreply, drained}
  end

  def handle_info({:DOWN, ref, :process, pid, _reason}, state) do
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

  defp normalize_source(:remote), do: :remote
  defp normalize_source(_), do: :local

  defp precheck_tx(raw_tx, opts, state) do
    era_idx = Keyword.get(opts, :era_idx, @conway_era_idx)

    if era_idx != @conway_era_idx do
      {:error, {:unsupported_era, era_idx}, nil}
    else
      raw_tx = :binary.copy(raw_tx)
      wire_size = Measure.tx_wire_size(raw_tx, era_idx)
      pp = state.base_state.pparams

      if wire_size > Measure.max_wire_tx_size() do
        {:error, {:tx_wire_size_too_large, wire_size, Measure.max_wire_tx_size()}, nil}
      else
        case decode_tx(raw_tx) do
          {:error, reason} ->
            {:error, reason, nil}

          {:ok, decoded} ->
            tx_id = decoded.tx_id
            base_measure = Measure.tx_measure(raw_tx, decoded, 0)

            cond do
              decoded.is_valid == false ->
                {:error, :invalid_script_flag, tx_id}

              ledger_tx_size(decoded) > pp.max_tx_size ->
                {:error, "MaxTxSizeUTxO", tx_id}

              Map.has_key?(state.by_tx_id, tx_id) ->
                {:error, :already_in_mempool, tx_id}

              check_phase1_ex_units(decoded, pp) != :ok ->
                {:error, "ExUnitsTooBigUTxO", tx_id}

              not Measure.fits?(Measure.zero(), base_measure, state.capacity) ->
                {:error, :tx_exceeds_mempool_capacity, tx_id}

              true ->
                {:ok,
                 %{
                   raw_tx: raw_tx,
                   decoded: decoded,
                   tx_id: tx_id,
                   wire_size: wire_size,
                   era_idx: era_idx,
                   base_measure: base_measure
                 }}
            end
        end
      end
    end
  end

  defp complete_add_tx(prepared, state) do
    pp = state.base_state.pparams

    try do
      with :ok <- check_not_duplicate(prepared.tx_id, state),
           :ok <-
             if(prepared.decoded.is_valid == false,
               do: {:error, :invalid_script_flag},
               else: :ok
             ),
           :ok <-
             if(ledger_tx_size(prepared.decoded) <= pp.max_tx_size,
               do: :ok,
               else: {:error, "MaxTxSizeUTxO"}
             ),
           :ok <- check_phase1_ex_units(prepared.decoded, pp),
           {:ok, fetched} <- fetch_tx_utxos(prepared.decoded, state),
           ref_bytes = compute_ref_scripts_bytes(prepared.decoded, fetched),
           :ok <- check_ref_scripts_cap(ref_bytes, pp),
           measure = Measure.tx_measure(prepared.raw_tx, prepared.decoded, ref_bytes),
           :ok <-
             if(Measure.fits?(Measure.zero(), measure, state.capacity),
               do: :ok,
               else: {:error, :tx_exceeds_mempool_capacity}
             ),
           :ok <- check_capacity_measure(state.used, measure, state.capacity),
           {:ok, next_ledger, next_spent, next_created} <-
             validate_against_ledger(prepared.decoded, fetched, state) do
        ticket_no = state.last_ticket_no + 1

        entry = %Entry{
          tx_id: prepared.tx_id,
          ticket_no: ticket_no,
          raw_tx: prepared.raw_tx,
          wire_size: prepared.wire_size,
          decoded_tx: prepared.decoded,
          measure: measure,
          era_idx: prepared.era_idx,
          inserted_at_ms: System.monotonic_time(:millisecond)
        }

        next_state =
          state
          |> apply_entry_state(entry, next_ledger, next_spent, next_created, measure)
          |> Map.put(:last_ticket_no, ticket_no)

        {:ok, entry, next_state}
      end
    rescue
      e -> {:error, {:validation_exception, Exception.message(e)}}
    catch
      :exit, reason -> {:error, {:validation_exception, reason}}
    end
  end

  defp check_capacity_measure(used, add, cap) do
    if Measure.fits?(used, add, cap) do
      :ok
    else
      {:error, {:mempool_full, add}}
    end
  end

  defp maybe_park_waiter(prepared, from, source, opts, state) do
    if state.waiter_count >= state.max_waiters do
      notify_reject(state, source, :mempool_waiter_queue_full, prepared.tx_id)
      {:reply, {:error, :mempool_waiter_queue_full}, state}
    else
      waiter_id = make_ref()
      {caller_pid, _tag} = from
      mon_ref = Process.monitor(caller_pid)

      waiter = %{
        id: waiter_id,
        from: from,
        raw_tx: prepared.raw_tx,
        decoded: prepared.decoded,
        tx_id: prepared.tx_id,
        wire_size: prepared.wire_size,
        era_idx: prepared.era_idx,
        base_measure: prepared.base_measure,
        opts: opts,
        source: source,
        mon_ref: mon_ref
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

    %{
      state
      | waiter_count: state.waiter_count + 1,
        waiter_monitors: Map.put(state.waiter_monitors, waiter.mon_ref, {source, waiter.id})
    }
    |> Map.put(q_key, updated_q)
  end

  defp drop_waiter_by_id(state, source, waiter_id) do
    q_key = if source == :local, do: :local_waiters, else: :remote_waiters
    q = Map.fetch!(state, q_key)
    filtered = :queue.filter(fn w -> w.id != waiter_id end, q)

    new_count =
      :queue.len(state.local_waiters) + :queue.len(state.remote_waiters) -
        (:queue.len(q) - :queue.len(filtered))

    state
    |> Map.put(q_key, filtered)
    |> Map.put(:waiter_count, max(new_count, 0))
  end

  defp drain_waiters(%{waiter_count: 0} = state), do: cancel_drain_timer_if_empty(state)

  defp drain_waiters(state) do
    {next_state, changed?} = do_drain_waiters(state, false, MapSet.new())
    if changed?, do: notify_subscribers(next_state)
    cancel_drain_timer_if_empty(next_state)
  end

  defp do_drain_waiters(%{waiter_count: 0} = state, changed?, _blocked_sources),
    do: {state, changed?}

  defp do_drain_waiters(state, changed?, blocked_sources) do
    case pop_fitting_waiter(state, blocked_sources) do
      :none ->
        {state, changed?}

      {:ok, waiter, popped_state} ->
        case complete_add_tx(waiter, popped_state) do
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

          next_state =
            %{
              state
              | waiter_count: max(state.waiter_count - 1, 0),
                waiter_monitors: Map.delete(state.waiter_monitors, waiter.mon_ref)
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

    if tip_key(state.tip) == base_key do
      state.entries
    else
      case Enum.find(state.recent_entries_by_tip, fn {k, _entries} -> k == base_key end) do
        {^base_key, base_entries} ->
          {merged_rev, _seen} =
            Enum.reduce(base_entries ++ state.entries, {[], MapSet.new()}, fn entry,
                                                                              {acc, seen} ->
              if MapSet.member?(seen, entry.tx_id) do
                {acc, seen}
              else
                {[entry | acc], MapSet.put(seen, entry.tx_id)}
              end
            end)

          merged_rev |> Enum.reverse() |> Enum.sort_by(& &1.ticket_no)

        nil ->
          state.entries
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
                 :ok <- check_ref_scripts_cap(ref_bytes, pp),
                 measure = Measure.tx_measure(entry.raw_tx, entry.decoded_tx, ref_bytes),
                 :ok <- check_capacity(st.used, measure, st.capacity),
                 {:ok, next_ledger, next_spent, next_created} <-
                   validate_against_ledger(entry.decoded_tx, fetched, st) do
              {:ok, %{entry | measure: measure}, next_ledger, next_spent, next_created, measure}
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

    {%{st_rev | entries: Enum.reverse(st_rev.entries)}, dropped}
  end

  defp apply_entry_state_rev(state, entry, next_ledger, next_spent, next_created, measure) do
    :ets.insert(state.tx_id_table, {entry.tx_id, true})

    %{
      state
      | working_state: %{next_ledger | utxo: %{}},
        spent_utxos: next_spent,
        created_utxos: next_created,
        used: Measure.add(state.used, measure),
        entries: [entry | state.entries],
        by_tx_id: Map.put(state.by_tx_id, entry.tx_id, entry),
        by_ticket: Map.put(state.by_ticket, entry.ticket_no, entry)
    }
  end

  defp apply_entry_state(state, entry, next_ledger, next_spent, next_created, measure) do
    :ets.insert(state.tx_id_table, {entry.tx_id, true})

    %{
      state
      | working_state: %{next_ledger | utxo: %{}},
        spent_utxos: next_spent,
        created_utxos: next_created,
        used: Measure.add(state.used, measure),
        entries: state.entries ++ [entry],
        by_tx_id: Map.put(state.by_tx_id, entry.tx_id, entry),
        by_ticket: Map.put(state.by_ticket, entry.ticket_no, entry)
    }
  end

  defp decode_tx(raw_tx) do
    case Ledger.decode_tx(raw_tx) do
      {:ok, decoded} -> {:ok, decoded}
      {:error, _} -> {:error, "DecodingFailure"}
    end
  end

  defp check_not_duplicate(tx_id, state) do
    if Map.has_key?(state.by_tx_id, tx_id) do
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
    body = decoded.body

    needed =
      TxDecoder.unwrap_set(body.inputs) ++
        TxDecoder.unwrap_set(body.reference_inputs) ++
        TxDecoder.unwrap_set(body.collateral)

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

  defp validate_against_ledger(decoded, fetched_utxos, state) do
    epoch = SlotClock.slot_to_epoch(state.clock, state.slot)

    ctx = %{
      slot: state.slot,
      forecast_slot: state.forecast_slot,
      epoch: epoch,
      network_id: state.network_id,
      era_history: state.era_history
    }

    ledger_input = %{state.working_state | utxo: fetched_utxos}

    with :ok <- maybe_precheck_utxo(decoded, ledger_input, state.slot),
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

  defp maybe_precheck_utxo(%{body: body} = decoded, ledger_input, slot) do
    if body.certs in [nil, []] and
         body.proposal_procedures in [nil, []] and
         (body.withdrawals == nil or body.withdrawals == %{} or body.withdrawals == []) and
         body.donation in [nil, 0] do
      Utxo.validate(decoded, ledger_input, slot)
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
          0 -> Process.demonitor(mref, [:flush])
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
      capacity: state.capacity,
      used: state.used,
      entries: state.entries,
      ticket_nos: Enum.map(state.entries, & &1.ticket_no),
      last_ticket_no: state.last_ticket_no,
      tx_ids: MapSet.new(Map.keys(state.by_tx_id))
    }
  end

  defp do_sync_with_tip(new_tip, new_base_state, new_lookup, state) do
    old_sig = {state.slot, Enum.map(state.entries, & &1.ticket_no)}
    lookup = new_lookup || state.utxo_lookup
    clean_base = %{new_base_state | utxo: %{}}
    mempool_slot = slot_for_tip(new_tip)
    forecast_slot = tip_slot(new_tip)
    capacity = Measure.mempool_capacity(clean_base.pparams, state.capacity_override)

    old_key = tip_key(state.tip)
    new_key = tip_key(new_tip)

    recent_by_tip =
      if old_key != new_key and state.entries != [] do
        [
          {old_key, state.entries}
          | Enum.reject(state.recent_entries_by_tip, fn {k, _} -> k == old_key end)
        ]
        |> Enum.take(4)
      else
        state.recent_entries_by_tip
      end

    :ets.delete_all_objects(state.tx_id_table)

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
        capacity: capacity,
        used: Measure.zero(),
        entries: [],
        by_tx_id: %{},
        by_ticket: %{},
        recent_entries_by_tip: recent_by_tip
    }

    {revalidated, dropped_count} = revalidate_entries(state.entries, fresh)
    new_sig = {revalidated.slot, Enum.map(revalidated.entries, & &1.ticket_no)}
    if new_sig != old_sig, do: notify_subscribers(revalidated)
    drained = drain_waiters(revalidated)

    {{:ok, %{kept: length(drained.entries), dropped: dropped_count, slot: drained.slot}}, drained}
  end

  defp notify_subscribers(state) do
    summary = %{
      slot: state.slot,
      count: length(state.entries),
      size_bytes: state.used.bytes,
      ticket_nos: Enum.map(state.entries, & &1.ticket_no),
      last_ticket_no: state.last_ticket_no
    }

    if is_function(state.on_change, 1) do
      state.on_change.(summary)
    end

    Enum.each(state.subscribers, fn {pid, _ref} ->
      send(pid, {:mempool_updated, summary})
    end)
  end

  defp ensure_tx_id_registry do
    case :ets.whereis(@tx_id_registry) do
      :undefined ->
        try do
          :ets.new(@tx_id_registry, [:named_table, :set, :public, read_concurrency: true])
        rescue
          ArgumentError -> :ok
        end

      _ ->
        :ok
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
