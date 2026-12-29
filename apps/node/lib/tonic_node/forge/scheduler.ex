defmodule TonicNode.Forge.Scheduler do
  use GenServer

  alias Consensus.Leios.CertTiming
  alias Consensus.SlotClock
  alias TonicNode.{ChainDB, Config, Log, Metrics}

  alias TonicNode.Forge.{
    BlockBuilder,
    Cip0203,
    Credentials,
    DoubleSignGuard,
    Manager,
    SchedulePrinter
  }

  alias TonicNode.Leios.VotePool

  @default_max_public_forge_lag_slots 300
  @default_max_forge_slot_age_ms 5_000
  @default_mempool_forge_timeout_ms 100

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  @spec check_slot(GenServer.server(), non_neg_integer()) ::
          {:ok, :not_leader | {:forged, map()} | {:skipped, term()}} | {:error, term()}
  def check_slot(server, slot) when is_integer(slot) and slot >= 0 do
    GenServer.call(server, {:check_slot, slot}, 30_000)
  end

  @spec reload_credentials(GenServer.server()) :: :ok | {:error, term()}
  def reload_credentials(server) do
    GenServer.call(server, :reload_credentials, 10_000)
  end

  @spec status(GenServer.server()) :: map()
  def status(server) do
    GenServer.call(server, :status, 10_000)
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    clock = Keyword.fetch!(opts, :clock)
    network = Keyword.get(opts, :network, :devnet)
    network_id = Keyword.get(opts, :network_id, 0)
    producer_id = Keyword.get(opts, :producer_id, Cip0203.tonic_id())
    cip0203_payload = Keyword.get(opts, :cip0203_payload, false)
    allow_preprod? = Keyword.get(opts, :allow_preprod_forging, false) == true
    allow_preview? = Keyword.get(opts, :allow_preview_forging, false) == true
    allow_musashi? = Keyword.get(opts, :allow_musashi_forging, false) == true
    allow_mainnet? = Keyword.get(opts, :allow_mainnet_forging, false) == true
    shadow_forge? = Keyword.get(opts, :shadow_forge, false) == true
    print_schedule? = Keyword.get(opts, :print_leader_schedule, false) == true
    auto_tick? = Keyword.get(opts, :auto_tick, true)
    data_dir = Keyword.get(opts, :data_dir)
    guard = Keyword.fetch!(opts, :guard)
    multi_pool? = Keyword.get(opts, :multi_pool, false) == true
    schedule_limiter = Keyword.get(opts, :schedule_limiter)
    manager = Keyword.get(opts, :manager)

    with :ok <-
           Config.validate_forge_allowed(network, clock.network_magic, network_id, true,
             allow_preprod_forging: allow_preprod?,
             allow_preview_forging: allow_preview?,
             allow_musashi_forging: allow_musashi?,
             allow_mainnet_forging: allow_mainnet?,
             shadow_forge: shadow_forge?
           ),
         {:ok, header_minor_version} <-
           Cip0203.resolve_header_minor(
             producer_id: producer_id,
             cip0203_payload: cip0203_payload
           ),
         {:ok, creds} <- load_credentials(opts, clock),
         :ok <- acquire_guard_pool_lock(guard, creds.pool_id) do
      pool_id_hex = Base.encode16(creds.pool_id, case: :lower)

      pool_name =
        Keyword.get(opts, :pool_name) ||
          if(multi_pool?, do: String.slice(pool_id_hex, 0, 12), else: "default")

      state = %{
        creds: creds,
        pool_name: pool_name,
        pool_id_hex: pool_id_hex,
        multi_pool: multi_pool?,
        guard: guard,
        chain_db: Keyword.fetch!(opts, :chain_db),
        mempool: Keyword.get(opts, :mempool),
        vote_pool: Keyword.get(opts, :vote_pool),
        metrics: Keyword.get(opts, :metrics),
        schedule_limiter: schedule_limiter,
        holding_schedule_slot: false,
        clock: clock,
        network: network,
        data_dir: data_dir,
        leios_params: Keyword.get(opts, :leios_params),
        producer_id: producer_id,
        cip0203_payload: cip0203_payload,
        header_minor_version: header_minor_version,
        shadow_forge: shadow_forge?,
        auto_tick: auto_tick?,
        max_public_forge_lag_slots:
          Keyword.get(opts, :max_public_forge_lag_slots, @default_max_public_forge_lag_slots),
        max_forge_slot_age_ms:
          Keyword.get(opts, :max_forge_slot_age_ms, @default_max_forge_slot_age_ms),
        enforce_slot_deadline: Keyword.get(opts, :enforce_slot_deadline, auto_tick?),
        mempool_forge_timeout_ms:
          Keyword.get(opts, :mempool_forge_timeout_ms, @default_mempool_forge_timeout_ms),
        print_leader_schedule: print_schedule?,
        schedule_max_concurrency:
          Keyword.get(opts, :schedule_max_concurrency, max(div(System.schedulers_online(), 4), 1)),
        printed_schedule_keys: MapSet.new(),
        printed_next_schedule_keys: MapSet.new(),
        expected_schedule_keys: %{},
        schedule_worker_ref: nil,
        schedule_active_job: nil,
        schedule_queue: [],
        current_schedule: nil,
        next_schedule: nil,
        last_checked_slot: -1,
        leader_slots: 0,
        blocks_forged: 0,
        blocks_failed: 0,
        slots_missed: 0,
        double_sign_refusals: 0,
        max_consecutive_orphaned: Keyword.get(opts, :max_consecutive_orphaned, 5),
        max_consecutive_self_check_failures:
          Keyword.get(opts, :max_consecutive_self_check_failures, 3),
        orphan_check_depth: Keyword.get(opts, :orphan_check_depth, 2),
        pending_adoption_checks: [],
        consecutive_orphaned: 0,
        consecutive_self_check_failures: 0,
        forging_halted_reason: nil,
        timer_ref: nil,
        pre_timer_ref: nil,
        precomputed: nil,
        pre_reserved: nil,
        cached_leadership: nil
      }

      if is_pid(manager) do
        send(manager, {:scheduler_registered, creds.pool_id, self()})
      end

      if not shadow_forge? do
        try do
          ChainDB.subscribe(state.chain_db, self())
        catch
          _, _ -> :ok
        end
      end

      if state.vote_pool != nil and creds.bls_keys != [] do
        VotePool.put_pool_bls_keys(state.vote_pool, creds.pool_id, creds.bls_keys)
      end

      Metrics.set_labeled_gauge(state.metrics, :tonic_forge_pool_halted, pool_labels(state), 0)

      if state.print_leader_schedule or state.shadow_forge do
        send(self(), :refresh_startup_schedule)
      end

      next_state =
        if state.auto_tick do
          schedule_next_tick(state)
        else
          state
        end

      log_forge(next_state, :info, "scheduler_started", public_status(next_state))
      {:ok, next_state}
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  @impl true
  def handle_call({:check_slot, slot}, _from, state) do
    {result, next_state} = do_check_slot(slot, state)
    {:reply, result, next_state}
  end

  def handle_call(:reload_credentials, _from, state) do
    case Credentials.reload(state.creds) do
      {:ok, reloaded} ->
        cond do
          reloaded.cold_vkey != state.creds.cold_vkey ->
            {:reply, {:error, :credential_identity_mismatch}, state}

          reloaded.ocert_seq_no < state.creds.ocert_seq_no ->
            {:reply, {:error, :ocert_seq_regressed}, state}

          true ->
            log_forge(state, :info, "credentials_reloaded", %{
              ocert_seq_no: reloaded.ocert_seq_no,
              start_kes_period: reloaded.start_kes_period
            })

            if state.vote_pool != nil do
              VotePool.put_pool_bls_keys(state.vote_pool, reloaded.pool_id, reloaded.bls_keys)
            end

            if state.pre_timer_ref != nil do
              Process.cancel_timer(state.pre_timer_ref)
            end

            {:reply, :ok,
             %{state | creds: reloaded, precomputed: nil, pre_reserved: nil, pre_timer_ref: nil}}
        end

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call(:status, _from, state) do
    {:reply, public_status(state), state}
  end

  @impl true
  def handle_info(:slot_tick, state) do
    now_ms = System.system_time(:millisecond)

    next_state =
      case SlotClock.unix_ms_to_slot(state.clock, now_ms) do
        {:ok, slot} ->
          if state.last_checked_slot >= 0 and slot > state.last_checked_slot + 1 do
            Log.warning("forge", "slots_skipped_behind", %{
              skipped: slot - state.last_checked_slot - 1,
              from_slot: state.last_checked_slot + 1,
              current_slot: slot
            })
          end

          state
          |> then(fn st -> elem(do_check_slot(slot, st), 1) end)
          |> precompute_next_slot(slot + 1)
          |> schedule_next_tick()

        {:error, :before_system_start} ->
          schedule_before_start(state)
      end

    {:noreply, next_state}
  end

  def handle_info({:pre_reserve, target_slot}, state) do
    next_state = %{state | pre_timer_ref: nil}

    next_state =
      case next_state.precomputed do
        %{slot: ^target_slot, epoch_nonce: epoch_nonce} ->
          tip = current_tip(next_state.chain_db)

          if next_state.forging_halted_reason != nil or
               syncing_behind_tip?(next_state, target_slot, tip) do
            %{next_state | pre_reserved: nil}
          else
            next_bno = current_next_block_no(next_state.chain_db)

            case DoubleSignGuard.reserve_slot(
                   next_state.guard,
                   next_state.creds.pool_id,
                   target_slot,
                   next_bno,
                   next_state.creds.ocert_seq_no
                 ) do
              :ok ->
                %{
                  next_state
                  | pre_reserved: %{
                      slot: target_slot,
                      ocert_seq_no: next_state.creds.ocert_seq_no,
                      epoch_nonce: epoch_nonce
                    }
                }

              {:error, reason} ->
                maybe_halt_on_guard_error(next_state, target_slot, next_bno, reason)
            end
          end

        _ ->
          next_state
      end

    {:noreply, next_state}
  end

  def handle_info(:refresh_startup_schedule, state) do
    {:noreply, maybe_print_startup_schedule(state)}
  end

  def handle_info(:retry_schedule_worker, state) do
    {:noreply, maybe_start_schedule_worker(state)}
  end

  def handle_info({:schedule_worker_done, kind, input_key, tip, sched}, state) do
    expected = Map.get(state.expected_schedule_keys, kind)

    next_state =
      if expected == input_key do
        apply_computed_schedule(state, kind, input_key, tip, sched)
      else
        state
      end

    {:noreply, next_state}
  end

  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{schedule_worker_ref: ref} = state) do
    state =
      release_schedule_slot_if_held(%{state | schedule_worker_ref: nil, schedule_active_job: nil})

    {:noreply, maybe_start_schedule_worker(state)}
  end

  def handle_info({:chain_update, %{point: {tip_slot, tip_hash}, block_no: tip_bno}}, state) do
    next_state =
      state
      |> verify_pending_adoptions(tip_slot, tip_bno)
      |> update_cached_leadership_tip(tip_slot, tip_bno, tip_hash)

    {:noreply, next_state}
  end

  def handle_info({:chain_update, _}, state) do
    {:noreply, %{state | cached_leadership: nil}}
  end

  @impl true
  def terminate(_reason, state) do
    if state.timer_ref != nil do
      Process.cancel_timer(state.timer_ref)
    end

    if state.pre_timer_ref != nil do
      Process.cancel_timer(state.pre_timer_ref)
    end

    _ = release_schedule_slot_if_held(state)

    if state.vote_pool != nil do
      VotePool.delete_pool_bls_keys(state.vote_pool, state.creds.pool_id)
    end

    Metrics.clear_pool_kes_remaining(state.metrics, state.pool_id_hex)
    :ok
  end

  @impl true
  def format_status(%{state: state} = status) when is_map(state) do
    %{status | state: public_status(state)}
  end

  def format_status(status), do: status

  defp do_check_slot(slot, %{last_checked_slot: last} = state) when slot <= last do
    {{:ok, {:skipped, :already_checked}}, state}
  end

  defp do_check_slot(slot, %{forging_halted_reason: reason} = state) when not is_nil(reason) do
    {{:ok, {:skipped, {:forging_halted, reason}}}, %{state | last_checked_slot: slot}}
  end

  defp do_check_slot(slot, state) do
    creds = state.creds
    abs_kes = SlotClock.slot_to_kes_period(state.clock, slot)
    remaining_kes = max(Credentials.remaining_kes_periods(creds, abs_kes), 0)
    Metrics.set_gauge(state.metrics, :tonic_forge_kes_period, abs_kes)

    Metrics.set_labeled_gauge(
      state.metrics,
      :tonic_forge_pool_kes_remaining_periods,
      pool_labels(state),
      remaining_kes
    )

    Metrics.set_pool_kes_remaining(state.metrics, state.pool_id_hex, remaining_kes)
    state = %{state | last_checked_slot: slot}

    {ctx_us, light_res, state} = fetch_leadership_context(slot, state)

    case light_res do
      {:ok, light_ctx} ->
        state = maybe_print_slot_schedule(state, slot, light_ctx)

        if syncing_behind_tip?(state, slot, light_ctx.tip) do
          {{:ok, {:skipped, :syncing_behind_tip}}, state}
        else
          with {:ok, pool} <- fetch_pool_entry(light_ctx.pool_entry, creds.vrf_vkey_hash) do
            {vrf_us, vrf_res} =
              :timer.tc(fn ->
                check_or_reuse_vrf(state.precomputed, creds, slot, light_ctx, pool)
              end)

            case vrf_res do
              {:ok, :not_leader} ->
                {{:ok, :not_leader}, state}

              {:ok, :leader, vrf_result} ->
                inc_forge_counter(
                  state,
                  :tonic_forge_leader_slots_total,
                  :tonic_forge_pool_leader_slots_total
                )

                state = %{state | leader_slots: state.leader_slots + 1}

                case check_signing_deadline(state, slot) do
                  {:error, reason} ->
                    inc_forge_counter(
                      state,
                      :tonic_forge_slots_missed_total,
                      :tonic_forge_pool_slots_missed_total
                    )

                    {{:ok, {:skipped, reason}},
                     %{state | slots_missed: state.slots_missed + 1, pre_reserved: nil}}

                  :ok ->
                    acquire_and_forge_leader_slot(
                      slot,
                      vrf_result,
                      light_ctx,
                      ctx_us,
                      vrf_us,
                      state
                    )
                end

              {:error, reason} ->
                inc_forge_counter(
                  state,
                  :tonic_forge_slots_missed_total,
                  :tonic_forge_pool_slots_missed_total
                )

                {{:error, reason}, %{state | slots_missed: state.slots_missed + 1}}
            end
          else
            {:error, :pool_not_in_stake_distr} ->
              {{:ok, {:skipped, :pool_not_in_stake_distr}}, state}

            {:error, reason} ->
              inc_forge_counter(
                state,
                :tonic_forge_slots_missed_total,
                :tonic_forge_pool_slots_missed_total
              )

              {{:ok, {:skipped, reason}}, %{state | slots_missed: state.slots_missed + 1}}
          end
        end

      {:error, {:slot_not_ahead_of_tip, ^slot, ^slot} = reason} ->
        {{:ok, {:skipped, reason}}, state}

      {:error, reason} ->
        inc_forge_counter(
          state,
          :tonic_forge_slots_missed_total,
          :tonic_forge_pool_slots_missed_total
        )

        {{:ok, {:skipped, reason}}, %{state | slots_missed: state.slots_missed + 1}}
    end
  end

  defp acquire_and_forge_leader_slot(slot, vrf_result, light_ctx, ctx_us, vrf_us, state) do
    creds = state.creds

    {snap_us, snap_res} =
      :timer.tc(fn ->
        try do
          ChainDB.forging_snapshot(state.chain_db, slot)
        catch
          :exit, reason -> {:error, {:chain_db_unavailable, reason}}
        end
      end)

    case snap_res do
      {:ok, ctx, snap_handle, pinned_lookup} ->
        try do
          verified =
            if ctx.praos_state.epoch_nonce == light_ctx.epoch_nonce do
              {:ok, :leader, vrf_result}
            else
              with {:ok, pool} <-
                     fetch_pool_stake(ctx.pool_distr, creds.pool_id, creds.vrf_vkey_hash) do
                Consensus.check_leader(
                  creds.vrf_skey,
                  slot,
                  ctx.praos_state.epoch_nonce,
                  {pool.stake, pool.total_stake},
                  ctx.clock.active_slot_coeff
                )
              end
            end

          case verified do
            {:ok, :leader, final_vrf} ->
              timings = %{ctx_us: ctx_us + snap_us, vrf_us: vrf_us}
              handle_leader_slot(slot, final_vrf, ctx, pinned_lookup, timings, state)

            {:ok, :not_leader} ->
              {{:ok, :not_leader}, state}

            {:error, reason} ->
              inc_forge_counter(
                state,
                :tonic_forge_slots_missed_total,
                :tonic_forge_pool_slots_missed_total
              )

              {{:ok, {:skipped, reason}}, %{state | slots_missed: state.slots_missed + 1}}
          end
        after
          ChainDB.release_forging_snapshot(state.chain_db, snap_handle)
        end

      {:error, {:slot_not_ahead_of_tip, ^slot, ^slot} = reason} ->
        {{:ok, {:skipped, reason}}, state}

      {:error, reason} ->
        inc_forge_counter(
          state,
          :tonic_forge_slots_missed_total,
          :tonic_forge_pool_slots_missed_total
        )

        {{:ok, {:skipped, reason}}, %{state | slots_missed: state.slots_missed + 1}}
    end
  end

  defp check_signing_deadline(%{enforce_slot_deadline: false}, _slot), do: :ok

  defp check_signing_deadline(%{enforce_slot_deadline: true} = state, slot) do
    age_ms = System.system_time(:millisecond) - SlotClock.slot_to_unix_ms(state.clock, slot)

    if age_ms > state.max_forge_slot_age_ms do
      Log.warning("forge", "slot_signing_deadline_missed", %{
        slot: slot,
        age_ms: age_ms,
        max_forge_slot_age_ms: state.max_forge_slot_age_ms
      })

      {:error, {:slot_deadline_missed, age_ms}}
    else
      :ok
    end
  end

  defp check_or_reuse_vrf(
         %{slot: slot, epoch_nonce: nonce, vrf_result: vrf_result},
         _creds,
         slot,
         %{epoch_nonce: nonce},
         _pool
       ) do
    {:ok, :leader, vrf_result}
  end

  defp check_or_reuse_vrf(_precomputed, creds, slot, light_ctx, pool) do
    Consensus.check_leader(
      creds.vrf_skey,
      slot,
      light_ctx.epoch_nonce,
      {pool.stake, pool.total_stake},
      light_ctx.clock.active_slot_coeff
    )
  end

  defp handle_leader_slot(slot, vrf_result, ctx, pinned_lookup, timings, state) do
    case check_signing_deadline(state, slot) do
      {:error, reason} ->
        inc_forge_counter(
          state,
          :tonic_forge_slots_missed_total,
          :tonic_forge_pool_slots_missed_total
        )

        {{:ok, {:skipped, reason}},
         %{state | slots_missed: state.slots_missed + 1, pre_reserved: nil}}

      :ok ->
        creds = state.creds
        next_bno = if ctx.tip == :origin, do: 0, else: ctx.tip.block_no + 1

        {guard_us, reserve_res} =
          :timer.tc(fn ->
            if pre_reserved_match?(
                 state.pre_reserved,
                 slot,
                 creds.ocert_seq_no,
                 ctx.praos_state.epoch_nonce
               ) do
              :ok
            else
              DoubleSignGuard.reserve_slot(
                state.guard,
                creds.pool_id,
                slot,
                next_bno,
                creds.ocert_seq_no
              )
            end
          end)

        case reserve_res do
          :ok ->
            build_and_adopt(
              slot,
              vrf_result,
              ctx,
              pinned_lookup,
              Map.put(timings, :guard_us, guard_us),
              %{state | pre_reserved: nil}
            )

          {:error, {:double_sign_prevented, _, _, _} = reason} ->
            inc_forge_counter(
              state,
              :tonic_forge_double_sign_prevented_total,
              :tonic_forge_pool_double_sign_prevented_total
            )

            log_forge(state, :warning, "double_sign_prevented", %{
              slot: slot,
              block_no: next_bno,
              reason: inspect(reason)
            })

            {{:ok, {:skipped, reason}},
             %{state | double_sign_refusals: state.double_sign_refusals + 1}}

          {:error, reason} ->
            inc_forge_counter(
              state,
              :tonic_forge_blocks_failed_total,
              :tonic_forge_pool_blocks_failed_total
            )

            log_forge(state, :error, "double_sign_guard_reserve_failed", %{
              slot: slot,
              block_no: next_bno,
              reason: inspect(reason)
            })

            next_state = %{state | blocks_failed: state.blocks_failed + 1}
            next_state = maybe_halt_on_guard_error(next_state, slot, next_bno, reason)
            {{:error, reason}, next_state}
        end
    end
  end

  defp maybe_halt_on_guard_error(state, slot, block_no, {:forged_slots_write_error, _} = reason) do
    halt_for_guard_error(state, slot, block_no, reason)
  end

  defp maybe_halt_on_guard_error(state, slot, block_no, {:double_sign_guard_halted, _} = reason) do
    halt_for_guard_error(state, slot, block_no, reason)
  end

  defp maybe_halt_on_guard_error(state, _slot, _block_no, _reason), do: state

  defp halt_for_guard_error(state, slot, block_no, reason) do
    if state.forging_halted_reason == nil do
      log_forge(state, :error, "forging_halted", %{
        reason: :double_sign_guard_persistence_failed,
        detail: inspect(reason),
        slot: slot,
        block_no: block_no
      })

      Metrics.set_labeled_gauge(state.metrics, :tonic_forge_pool_halted, pool_labels(state), 1)
      %{state | forging_halted_reason: {:double_sign_guard_error, reason}}
    else
      state
    end
  end

  defp pre_reserved_match?(
         %{slot: slot, ocert_seq_no: seq, epoch_nonce: nonce},
         slot,
         seq,
         nonce
       ),
       do: true

  defp pre_reserved_match?(_pre_reserved, _slot, _seq, _nonce), do: false

  defp build_and_adopt(slot, vrf_result, ctx, pinned_lookup, timings, state) do
    entries = base_mempool_entries(state.mempool, ctx.tip, state.mempool_forge_timeout_ms)
    mempool_txs_at_forge = length(entries)

    build_deadline_ms =
      if state.enforce_slot_deadline do
        slot_start_ms = SlotClock.slot_to_unix_ms(state.clock, slot)

        remaining_ms =
          slot_start_ms + state.max_forge_slot_age_ms - System.system_time(:millisecond)

        System.monotonic_time(:millisecond) + max(remaining_ms - 500, 100)
      else
        nil
      end

    leios_cert = resolve_forged_leios_cert(state, ctx, slot)
    eb_announcement = resolve_forged_eb_announcement(state, ctx, slot)

    build_params = %{
      credentials: state.creds,
      slot: slot,
      tip: ctx.tip,
      vrf_result: vrf_result,
      raw_praos_state: ctx.raw_praos_state,
      ledger_state: ctx.ledger_state,
      pool_distrs: ctx.pool_distrs,
      clock: ctx.clock,
      era_history: ctx.era_history,
      network_id: ctx.network_id,
      utxo_lookup: pinned_lookup,
      mempool_entries: entries,
      producer_id: state.producer_id,
      cip0203_payload: state.cip0203_payload,
      leios_cert: leios_cert,
      eb_announcement: eb_announcement,
      verify_bbody: false,
      deadline_ms: build_deadline_ms
    }

    {build_us, build_res} = :timer.tc(fn -> BlockBuilder.build_block(build_params) end)

    with {:ok, built, updated_creds} <- build_res,
         :ok <- verify_forged_vrf_proof(built.raw_wrapped, updated_creds, slot, ctx) do
      inc_forge_counter(
        state,
        :tonic_forge_blocks_forged_total,
        :tonic_forge_pool_blocks_forged_total
      )

      state = %{state | creds: updated_creds, blocks_forged: state.blocks_forged + 1}

      {adopt_us, adopt_res} =
        :timer.tc(fn ->
          try do
            ChainDB.add_block(state.chain_db, built.raw_wrapped,
              validate_header: true,
              sync: false,
              promote_immutable: :async,
              prevalidated: built.prevalidated
            )
          catch
            :exit, reason -> {:error, {:chain_db_unavailable, reason}}
          end
        end)

      slot_start_ms = SlotClock.slot_to_unix_ms(state.clock, built.slot)
      latency_ms = max(System.system_time(:millisecond) - slot_start_ms, 0)

      log_fields =
        forge_log_fields(
          built,
          ctx,
          mempool_txs_at_forge,
          timings,
          build_us,
          adopt_us,
          updated_creds,
          latency_ms,
          state
        )

      case adopt_res do
        {:ok, status, _tip} when status in [:adopted, :switched_fork] ->
          if status == :adopted do
            evict_dropped_txs(state.mempool, Map.get(built, :dropped_tx_ids, []))
          end

          inc_forge_counter(
            state,
            :tonic_forge_blocks_adopted_total,
            :tonic_forge_pool_blocks_adopted_total
          )

          Metrics.observe_forge_latency(state.metrics, latency_ms)
          log_forge(state, :info, "block_forged", Map.put(log_fields, :status, status))

          if Map.get(ctx.ledger_state, :era) == :dijkstra and state.vote_pool != nil and
               is_binary(Map.get(built, :raw_header)) and
               match?({eb_h, _sz} when is_binary(eb_h), Map.get(built, :eb_announcement)) do
            {eb_hash, _eb_size} = built.eb_announcement

            VotePool.broadcast_event(
              state.vote_pool,
              {:block_announcement,
               %{era_tag: 7, raw: built.raw_header, hash: built.header_hash, eb_hash: eb_hash}}
            )
          end

          next_pending =
            if state.shadow_forge do
              state.pending_adoption_checks
            else
              entry = %{slot: built.slot, block_no: built.block_no, hash: built.header_hash}
              Enum.take(state.pending_adoption_checks ++ [entry], -32)
            end

          {{:ok, {:forged, built}},
           %{state | consecutive_self_check_failures: 0, pending_adoption_checks: next_pending}}

        {:ok, other_status, _tip} ->
          Metrics.observe_forge_latency(state.metrics, latency_ms)

          log_forge(
            state,
            :warning,
            "forged_block_not_tip",
            Map.put(log_fields, :status, other_status)
          )

          {{:ok, {:forged, built}}, %{state | consecutive_self_check_failures: 0}}

        {:error, reason} ->
          inc_forge_counter(
            state,
            :tonic_forge_blocks_failed_total,
            :tonic_forge_pool_blocks_failed_total
          )

          log_forge(state, :error, "forged_block_rejected", %{
            slot: slot,
            reason: inspect(reason)
          })

          {{:error, reason}, %{state | blocks_failed: state.blocks_failed + 1}}
      end
    else
      {:error, {:self_verification_failed, reason}} ->
        inc_forge_counter(
          state,
          :tonic_forge_blocks_failed_total,
          :tonic_forge_pool_blocks_failed_total
        )

        next_fails = state.consecutive_self_check_failures + 1

        next_halted =
          if next_fails >= state.max_consecutive_self_check_failures and
               state.forging_halted_reason == nil do
            log_forge(state, :error, "forging_halted", %{
              reason: :consecutive_self_check_failures,
              count: next_fails,
              threshold: state.max_consecutive_self_check_failures
            })

            Metrics.set_labeled_gauge(
              state.metrics,
              :tonic_forge_pool_halted,
              pool_labels(state),
              1
            )

            :consecutive_self_check_failures
          else
            state.forging_halted_reason
          end

        log_forge(state, :error, "forged_header_self_check_failed", %{
          slot: slot,
          reason: inspect(reason),
          consecutive_self_check_failures: next_fails
        })

        {{:error, {:self_verification_failed, reason}},
         %{
           state
           | blocks_failed: state.blocks_failed + 1,
             consecutive_self_check_failures: next_fails,
             forging_halted_reason: next_halted
         }}

      {:error, reason} ->
        inc_forge_counter(
          state,
          :tonic_forge_blocks_failed_total,
          :tonic_forge_pool_blocks_failed_total
        )

        log_forge(state, :error, "block_build_failed", %{
          slot: slot,
          reason: inspect(reason)
        })

        {{:error, reason}, %{state | blocks_failed: state.blocks_failed + 1}}
    end
  end

  defp resolve_forged_leios_cert(%{vote_pool: nil}, _ctx, _slot), do: nil

  defp resolve_forged_leios_cert(
         state,
         %{
           ledger_state: %{era: :dijkstra} = ls,
           tip: %{hash: prev_hash, slot: prev_slot},
           clock: clock
         },
         slot
       )
       when is_binary(prev_hash) and is_integer(prev_slot) and is_integer(slot) do
    leios_params = CertTiming.merge_params(Map.get(state, :leios_params), ls.pparams.leios)

    with {:ok, %{eb_hash: eb_hash} = ann} <-
           ChainDB.get_leios_announcement(state.chain_db, prev_hash),
         announcing_slot = Map.get(ann, :slot) || prev_slot,
         :ok <- CertTiming.check_certifiable(clock, leios_params, announcing_slot, slot),
         {:ok, cert} <- VotePool.cert_for(state.vote_pool, prev_hash),
         true <- eb_ready_for_certification?(state.chain_db, eb_hash) do
      cert
    else
      {:error, {:leios_cert_too_young, ann_slot, cur_slot, earliest}} ->
        Log.info("forge", "leios_cert_skipped_too_young", %{
          announcing_slot: ann_slot,
          slot: cur_slot,
          earliest_slot: earliest
        })

        nil

      {:error, {:leios_cert_across_epoch_boundary, ann_slot, cur_slot}} ->
        Log.info("forge", "leios_cert_skipped_epoch_boundary", %{
          announcing_slot: ann_slot,
          slot: cur_slot
        })

        nil

      _ ->
        nil
    end
  end

  defp resolve_forged_leios_cert(_state, _ctx, _slot), do: nil

  defp resolve_forged_eb_announcement(state, %{ledger_state: %{era: :dijkstra}}, slot)
       when is_integer(slot) do
    eb_raw = Network.Protocol.LeiosFetch.canonical_eb_encode([])
    eb_hash = Crypto.blake2b_256(eb_raw)

    if state.chain_db != nil do
      try do
        ChainDB.put_leios_eb(state.chain_db, eb_hash, %{
          slot: slot,
          eb_hash: eb_hash,
          refs: [],
          raw_eb: eb_raw
        })
      catch
        :exit, _ -> :ok
      end
    end

    {eb_hash, byte_size(eb_raw)}
  end

  defp resolve_forged_eb_announcement(_state, _ctx, _slot), do: nil

  defp eb_ready_for_certification?(chain_db, eb_hash) do
    case ChainDB.get_leios_eb(chain_db, eb_hash) do
      {:ok, %{refs: refs}} when is_list(refs) ->
        Enum.all?(refs, fn {tx_hash, _sz} -> ChainDB.has_leios_tx?(chain_db, tx_hash) end)

      _ ->
        false
    end
  end

  defp verify_forged_vrf_proof(raw_wrapped, creds, slot, ctx) do
    ticked = Consensus.Praos.State.tick(ctx.raw_praos_state, slot, ctx.clock)

    with {:ok, hdr, _} <- Consensus.decode_block_header(raw_wrapped),
         {vrf_out, vrf_proof} <- hdr.body.vrf_result,
         {:ok, _} <-
           Consensus.Praos.Vrf.verify_vrf(
             creds.vrf_vkey,
             slot,
             ticked.epoch_nonce,
             vrf_out,
             vrf_proof
           ) do
      :ok
    else
      {:error, reason} -> {:error, {:self_verification_failed, reason}}
      other -> {:error, {:self_verification_failed, other}}
    end
  end

  defp forge_log_fields(
         built,
         ctx,
         mempool_txs_at_forge,
         timings,
         build_us,
         adopt_us,
         creds,
         latency_ms,
         state
       ) do
    %{
      slot: built.slot,
      block_no: built.block_no,
      tx_count: built.tx_count,
      tx_ids: Enum.map(built.tx_ids, &Base.encode16(&1, case: :lower)),
      mempool_txs_at_forge: mempool_txs_at_forge,
      base_tip: format_tip(ctx.tip),
      latency_ms: latency_ms,
      ctx_us: timings.ctx_us,
      vrf_us: timings.vrf_us,
      guard_us: timings.guard_us,
      build_us: build_us,
      adopt_us: adopt_us,
      body_size: built.body_size,
      kes_period: creds.kes_period,
      shadow_forge: state.shadow_forge,
      hash: Base.encode16(built.header_hash, case: :lower)
    }
  end

  defp fetch_pool_stake(pool_distr, pool_id, vrf_hash) do
    fetch_pool_entry(Map.get(pool_distr, pool_id), vrf_hash)
  end

  defp fetch_pool_entry(%{stake: stake, total_stake: total, vrf_hash: vrf_hash} = pool, vrf_hash)
       when stake > 0 and total > 0 do
    {:ok, pool}
  end

  defp fetch_pool_entry(%{vrf_hash: _other}, _vrf_hash), do: {:error, :vrf_key_mismatch}
  defp fetch_pool_entry(_entry, _vrf_hash), do: {:error, :pool_not_in_stake_distr}

  defp base_mempool_entries(nil, _tip, _timeout_ms), do: []

  defp base_mempool_entries(mempool, tip, timeout_ms) do
    Mempool.entries_for_base(mempool, tip, timeout_ms)
  catch
    :exit, reason ->
      Log.warning("forge", "mempool_fetch_timeout", %{
        timeout_ms: timeout_ms,
        reason: inspect(reason)
      })

      []
  end

  defp format_tip(:origin), do: "origin"

  defp format_tip(%{slot: slot, block_no: bno, hash: hash}) do
    "#{slot}:#{bno}:#{Base.encode16(hash, case: :lower)}"
  end

  defp precompute_next_slot(%{auto_tick: false} = state, _next_slot), do: state

  defp precompute_next_slot(%{forging_halted_reason: reason} = state, _next_slot)
       when reason != nil do
    if state.pre_timer_ref != nil do
      Process.cancel_timer(state.pre_timer_ref)
    end

    %{state | precomputed: nil, pre_reserved: nil, pre_timer_ref: nil}
  end

  defp precompute_next_slot(state, next_slot) do
    if state.pre_timer_ref != nil do
      Process.cancel_timer(state.pre_timer_ref)
    end

    creds = state.creds
    {_ctx_us, light_res, state} = fetch_leadership_context(next_slot, state)

    next_pre =
      with {:ok, light_ctx} <- light_res,
           false <- syncing_behind_tip?(state, next_slot, light_ctx.tip),
           {:ok, pool} <- fetch_pool_entry(light_ctx.pool_entry, creds.vrf_vkey_hash),
           {:ok, :leader, vrf_result} <-
             Consensus.check_leader(
               creds.vrf_skey,
               next_slot,
               light_ctx.epoch_nonce,
               {pool.stake, pool.total_stake},
               light_ctx.clock.active_slot_coeff
             ) do
        %{slot: next_slot, epoch_nonce: light_ctx.epoch_nonce, vrf_result: vrf_result}
      else
        _ -> nil
      end

    pre_timer_ref =
      case next_pre do
        %{slot: ^next_slot} ->
          now_ms = System.system_time(:millisecond)
          next_ms = SlotClock.slot_to_unix_ms(state.clock, next_slot)
          lead_ms = next_ms - now_ms

          if lead_ms > 45 do
            Process.send_after(self(), {:pre_reserve, next_slot}, lead_ms - 35)
          else
            nil
          end

        _ ->
          nil
      end

    %{state | precomputed: next_pre, pre_reserved: nil, pre_timer_ref: pre_timer_ref}
  end

  defp current_tip(chain_db) do
    case ChainDB.tip(chain_db) do
      {:ok, %{point: :origin}} -> :origin
      {:ok, %{point: {slot, _hash}}} -> %{slot: slot}
      _ -> :origin
    end
  catch
    :exit, _ -> :origin
  end

  defp current_next_block_no(chain_db) do
    case ChainDB.tip(chain_db) do
      {:ok, %{point: :origin}} -> 0
      {:ok, %{block_no: bno}} -> bno + 1
      _ -> 0
    end
  catch
    :exit, _ -> 0
  end

  defp fetch_leadership_context(
         slot,
         %{auto_tick: true, shadow_forge: false, cached_leadership: cached} = state
       )
       when is_map(cached) do
    slot_epoch = SlotClock.slot_to_epoch(state.clock, slot)

    if cached.slot_epoch == slot_epoch and
         cached.pool_entry != nil and
         cached.tip != :origin and
         slot > cached.tip.slot and
         not syncing_behind_tip?(state, slot, cached.tip) do
      {0, {:ok, cached}, state}
    else
      fetch_leadership_context_from_chain_db(slot, state)
    end
  end

  defp fetch_leadership_context(slot, state) do
    fetch_leadership_context_from_chain_db(slot, state)
  end

  defp fetch_leadership_context_from_chain_db(slot, state) do
    creds = state.creds

    {ctx_us, light_res} =
      :timer.tc(fn ->
        try do
          ChainDB.leadership_check_context(state.chain_db, slot, creds.pool_id)
        catch
          :exit, reason -> {:error, {:chain_db_unavailable, reason}}
        end
      end)

    next_state =
      case light_res do
        {:ok, light_ctx}
        when state.auto_tick == true and state.shadow_forge == false and
               light_ctx.pool_entry != nil and light_ctx.tip != :origin ->
          %{state | cached_leadership: light_ctx}

        _ ->
          state
      end

    {ctx_us, light_res, next_state}
  end

  defp update_cached_leadership_tip(%{cached_leadership: nil} = state, _slot, _bno, _hash),
    do: state

  defp update_cached_leadership_tip(
         %{cached_leadership: cached} = state,
         tip_slot,
         tip_bno,
         tip_hash
       ) do
    if SlotClock.slot_to_epoch(state.clock, tip_slot) == cached.slot_epoch do
      updated = %{cached | tip: %{slot: tip_slot, block_no: tip_bno, hash: tip_hash}}
      %{state | cached_leadership: updated}
    else
      %{state | cached_leadership: nil}
    end
  end

  defp safe_leadership_check_context(chain_db, slot, pool_id) do
    ChainDB.leadership_check_context(chain_db, slot, pool_id)
  catch
    :exit, reason -> {:error, {:chain_db_unavailable, reason}}
  end

  defp evict_dropped_txs(nil, _), do: :ok
  defp evict_dropped_txs(_mempool, []), do: :ok

  defp evict_dropped_txs(mempool, dropped_tx_ids) do
    spawn(fn ->
      try do
        Mempool.remove_txs(mempool, dropped_tx_ids)
      catch
        :exit, _ -> :ok
      end
    end)

    :ok
  end

  defp schedule_before_start(state) do
    now_ms = System.system_time(:millisecond)
    delay_ms = max(state.clock.system_start_ms - now_ms + 5, 10)
    ref = Process.send_after(self(), :slot_tick, delay_ms)
    %{state | timer_ref: ref}
  end

  defp schedule_next_tick(state) do
    now_us = System.system_time(:microsecond)
    now_ms = div(now_us, 1_000)

    delay_ms =
      case SlotClock.unix_ms_to_slot(state.clock, now_ms) do
        {:ok, slot} ->
          next_us = SlotClock.slot_to_unix_ms(state.clock, slot + 1) * 1_000
          max(div(next_us - now_us + 1_500, 1_000), 1)

        {:error, :before_system_start} ->
          max(state.clock.system_start_ms - now_ms + 1, 1)
      end

    ref = Process.send_after(self(), :slot_tick, delay_ms)
    %{state | timer_ref: ref}
  end

  defp maybe_print_startup_schedule(%{print_leader_schedule: false} = state), do: state

  defp maybe_print_startup_schedule(state) do
    now_ms = System.system_time(:millisecond)

    with {:ok, slot} <- SlotClock.unix_ms_to_slot(state.clock, now_ms),
         {:ok, light_ctx} <-
           ChainDB.leadership_check_context(state.chain_db, slot, state.creds.pool_id) do
      maybe_print_slot_schedule(state, slot, light_ctx)
    else
      _ -> state
    end
  catch
    :exit, _ -> state
  end

  defp maybe_print_slot_schedule(
         %{print_leader_schedule: false, shadow_forge: false} = state,
         _slot,
         _light_ctx
       ),
       do: state

  defp maybe_print_slot_schedule(state, slot, light_ctx) do
    epoch = SlotClock.slot_to_epoch(light_ctx.clock, slot)

    if not ready_to_print_schedule?(state.network, light_ctx.tip, epoch, light_ctx.clock) do
      state
    else
      cur_key = schedule_input_key_from_light(epoch, light_ctx)

      state =
        put_in(state, [:expected_schedule_keys, :current], cur_key)
        |> maybe_fetch_and_enqueue_schedule(:current, epoch, slot, cur_key)

      next_epoch = epoch + 1
      next_ep_first = SlotClock.epoch_first_slot(light_ctx.clock, next_epoch)

      if adopted_tip_stable_for_next?(light_ctx.tip, next_ep_first, light_ctx.clock) do
        case safe_leadership_check_context(state.chain_db, next_ep_first, state.creds.pool_id) do
          {:ok, next_light_ctx} ->
            next_key = schedule_input_key_from_light(next_epoch, next_light_ctx)

            state
            |> put_in([:expected_schedule_keys, :next], next_key)
            |> maybe_fetch_and_enqueue_schedule(:next, next_epoch, next_ep_first, next_key)

          _ ->
            state
        end
      else
        state
      end
    end
  end

  defp maybe_fetch_and_enqueue_schedule(state, kind, epoch, query_slot, input_key) do
    if schedule_known?(state, kind, input_key) do
      state
    else
      case (try do
              ChainDB.forging_context(state.chain_db, query_slot)
            catch
              :exit, _ -> {:error, :chain_db_unavailable}
            end) do
        {:ok, ctx} ->
          maybe_enqueue_schedule(state, kind, epoch, input_key, ctx)

        _ ->
          state
      end
    end
  end

  defp schedule_known?(state, kind, input_key) do
    seen_set =
      if kind == :current,
        do: state.printed_schedule_keys,
        else: state.printed_next_schedule_keys

    active_match? =
      match?(%{kind: ^kind, input_key: ^input_key}, state.schedule_active_job)

    queued_match? =
      Enum.any?(state.schedule_queue, fn j -> j.kind == kind and j.input_key == input_key end)

    MapSet.member?(seen_set, input_key) or active_match? or queued_match?
  end

  defp maybe_enqueue_schedule(state, kind, epoch, input_key, ctx) do
    if schedule_known?(state, kind, input_key) do
      state
    else
      job = %{
        kind: kind,
        epoch: epoch,
        input_key: input_key,
        tip: ctx.tip,
        ctx: trim_schedule_ctx(ctx, epoch)
      }

      filtered_queue = Enum.reject(state.schedule_queue, fn j -> j.kind == kind end)
      next_state = %{state | schedule_queue: filtered_queue ++ [job]}
      maybe_start_schedule_worker(next_state)
    end
  end

  defp maybe_start_schedule_worker(%{schedule_worker_ref: ref} = state) when not is_nil(ref),
    do: state

  defp maybe_start_schedule_worker(%{schedule_queue: []} = state), do: state

  defp maybe_start_schedule_worker(%{schedule_queue: [job | rest]} = state) do
    case acquire_schedule_slot_if_limited(state) do
      {:ok, state} ->
        parent = self()
        creds = state.creds
        max_conc = state.schedule_max_concurrency

        {_pid, ref} =
          spawn_monitor(fn ->
            sched =
              SchedulePrinter.compute_epoch_schedule(creds, job.ctx, job.epoch,
                max_concurrency: max_conc
              )

            send(parent, {:schedule_worker_done, job.kind, job.input_key, job.tip, sched})
          end)

        %{
          state
          | schedule_worker_ref: ref,
            schedule_active_job: %{kind: job.kind, input_key: job.input_key},
            schedule_queue: rest
        }

      :busy ->
        Process.send_after(self(), :retry_schedule_worker, 250)
        state
    end
  end

  defp apply_computed_schedule(state, :current, input_key, tip, sched) do
    if state.print_leader_schedule do
      SchedulePrinter.print_epoch_schedule(sched,
        network: state.network,
        producer_id: state.producer_id,
        tip: tip
      )
    end

    next_sched =
      if state.next_schedule && state.next_schedule.epoch == sched.epoch + 1 do
        state.next_schedule
      else
        nil
      end

    next_state = %{
      state
      | current_schedule: sched,
        next_schedule: next_sched,
        printed_schedule_keys: MapSet.put(state.printed_schedule_keys, input_key)
    }

    persist_leader_schedule(next_state, tip)
    next_state
  end

  defp apply_computed_schedule(state, :next, input_key, tip, sched) do
    if state.print_leader_schedule do
      SchedulePrinter.print_epoch_schedule(sched,
        network: state.network,
        producer_id: state.producer_id,
        tip: tip
      )
    end

    next_state = %{
      state
      | next_schedule: sched,
        printed_next_schedule_keys: MapSet.put(state.printed_next_schedule_keys, input_key)
    }

    persist_leader_schedule(next_state, tip)
    next_state
  end

  defp schedule_input_key_from_light(epoch, light_ctx) do
    pool_entry =
      case light_ctx.pool_entry do
        %{stake: s, total_stake: ts, vrf_hash: vh} -> {s, ts, vh}
        other -> other
      end

    {epoch, light_ctx.epoch_nonce, pool_entry}
  end

  defp trim_schedule_ctx(ctx, epoch) do
    ls = Map.get(ctx, :ledger_state) || %{}
    pds = Map.get(ctx, :pool_distrs)

    trimmed_pds =
      if is_map(pds) and map_size(pds) > 0 do
        %{epoch => Map.get(pds, epoch, %{})}
      else
        %{}
      end

    %{
      tip: ctx.tip,
      clock: ctx.clock,
      praos_state: %{epoch_nonce: ctx.praos_state.epoch_nonce},
      pool_distr: Map.get(ctx, :pool_distr) || %{},
      pool_distrs: trimmed_pds,
      ledger_state: %{
        epoch: Map.get(ls, :epoch, epoch),
        pools: Map.get(ls, :pools, %{}),
        future_pools: Map.get(ls, :future_pools, %{})
      }
    }
  end

  defp adopted_tip_stable_for_next?(:origin, _next_ep_first, _clock), do: false

  defp adopted_tip_stable_for_next?(%{slot: tip_slot}, next_ep_first, clock) do
    window = SlotClock.randomness_stabilisation_window(clock, tip_slot)
    tip_slot + window >= next_ep_first
  end

  defp persist_leader_schedule(%{data_dir: dir} = state, tip) when is_binary(dir) do
    {target_dir, filename} =
      if state.multi_pool do
        {Path.join(dir, "leader_schedules"), "#{state.pool_id_hex}.json"}
      else
        {dir, "leader_schedule.json"}
      end

    File.mkdir_p!(target_dir)

    payload =
      %{
        "updated_at" => DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
        "network" => Atom.to_string(state.network),
        "pool_id" => state.pool_id_hex,
        "tip" => format_tip(tip),
        "current" => schedule_to_json(state.current_schedule),
        "next" => schedule_to_json(state.next_schedule)
      }
      |> then(fn p ->
        if state.multi_pool, do: Map.put(p, "pool_name", state.pool_name), else: p
      end)

    path = Path.join(target_dir, filename)
    tmp = path <> ".tmp"
    File.write!(tmp, IO.iodata_to_binary(:json.encode(payload)))
    File.chmod!(tmp, 0o600)
    File.rename!(tmp, path)
  catch
    _, _ -> :ok
  end

  defp persist_leader_schedule(_state, _tip), do: :ok

  defp schedule_to_json(nil), do: :null

  defp schedule_to_json(s) do
    %{
      "epoch" => s.epoch,
      "epoch_start_slot" => s.epoch_start_slot,
      "epoch_end_slot" => s.epoch_end_slot,
      "pool_id" => s.pool_id_hex,
      "registered" => s.registered,
      "status" => inspect(s.status),
      "stake" => s.stake,
      "total_stake" => s.total_stake,
      "leader_slots_count" => s.leader_slots_count,
      "slots" => Enum.map(s.slots, fn item -> %{"slot" => item.slot, "utc" => item.utc} end)
    }
  end

  defp ready_to_print_schedule?(:devnet, _tip, _epoch, _clock), do: true
  defp ready_to_print_schedule?(_network, :origin, _epoch, _clock), do: false

  defp ready_to_print_schedule?(_network, %{slot: tip_slot}, epoch, clock) do
    SlotClock.slot_to_epoch(clock, tip_slot) == epoch
  end

  defp syncing_behind_tip?(%{network: :devnet}, _slot, _tip), do: false
  defp syncing_behind_tip?(%{auto_tick: false}, _slot, _tip), do: false
  defp syncing_behind_tip?(_state, _slot, :origin), do: true

  defp syncing_behind_tip?(state, slot, %{slot: tip_slot}) do
    slot - tip_slot > state.max_public_forge_lag_slots
  end

  defp load_credentials(opts, clock) do
    case Keyword.get(opts, :credentials) do
      %Credentials{} = creds ->
        {:ok, creds}

      nil ->
        forge = Keyword.fetch!(opts, :forge)

        Credentials.load(
          kes_path: Map.fetch!(forge, :kes_path),
          vrf_path: Map.fetch!(forge, :vrf_path),
          ocert_path: Map.fetch!(forge, :ocert_path),
          bls_path: Map.get(forge, :bls_path),
          max_kes_evolutions: clock.max_kes_evolutions
        )
    end
  end

  defp verify_pending_adoptions(%{shadow_forge: true} = state, _tip_slot, _tip_bno), do: state

  defp verify_pending_adoptions(%{pending_adoption_checks: []} = state, _tip_slot, _tip_bno),
    do: state

  defp verify_pending_adoptions(state, tip_slot, tip_bno) do
    {ready, remaining} =
      Enum.split_with(state.pending_adoption_checks, fn entry ->
        tip_bno >= entry.block_no + state.orphan_check_depth
      end)

    Enum.reduce(ready, %{state | pending_adoption_checks: remaining}, fn entry, acc ->
      lookup =
        try do
          ChainDB.hash_at_block_no(acc.chain_db, entry.block_no)
        catch
          :exit, _ -> :unavailable
        end

      case lookup do
        {:ok, %{hash: hash}} when hash == entry.hash ->
          %{acc | consecutive_orphaned: 0}

        {:ok, hash} when is_binary(hash) and hash == entry.hash ->
          %{acc | consecutive_orphaned: 0}

        :unavailable ->
          acc

        other ->
          canonical_hex =
            case other do
              {:ok, %{hash: h}} when is_binary(h) -> Base.encode16(h, case: :lower)
              {:ok, h} when is_binary(h) -> Base.encode16(h, case: :lower)
              _ -> nil
            end

          next_cnt = acc.consecutive_orphaned + 1

          log_forge(acc, :warning, "forged_block_orphaned", %{
            slot: entry.slot,
            block_no: entry.block_no,
            forged_hash: Base.encode16(entry.hash, case: :lower),
            canonical_hash: canonical_hex,
            tip_slot: tip_slot,
            tip_block_no: tip_bno,
            consecutive_orphaned: next_cnt
          })

          next_halted =
            if next_cnt >= acc.max_consecutive_orphaned and acc.forging_halted_reason == nil do
              log_forge(acc, :error, "forging_halted", %{
                reason: :consecutive_own_blocks_orphaned,
                consecutive_orphaned: next_cnt,
                threshold: acc.max_consecutive_orphaned
              })

              Metrics.set_labeled_gauge(
                acc.metrics,
                :tonic_forge_pool_halted,
                pool_labels(acc),
                1
              )

              :consecutive_own_blocks_orphaned
            else
              acc.forging_halted_reason
            end

          %{acc | consecutive_orphaned: next_cnt, forging_halted_reason: next_halted}
      end
    end)
  end

  defp acquire_guard_pool_lock(guard, pool_id)
       when is_pid(guard) or is_atom(guard) or is_tuple(guard) do
    DoubleSignGuard.acquire_pool_lock(guard, pool_id)
  catch
    :exit, reason -> {:error, {:double_sign_guard_unavailable, reason}}
  end

  defp acquire_schedule_slot_if_limited(%{schedule_limiter: nil} = state), do: {:ok, state}
  defp acquire_schedule_slot_if_limited(%{holding_schedule_slot: true} = state), do: {:ok, state}

  defp acquire_schedule_slot_if_limited(%{schedule_limiter: limiter} = state) do
    case Manager.acquire_schedule_slot(limiter, self()) do
      :ok -> {:ok, %{state | holding_schedule_slot: true}}
      :busy -> :busy
    end
  end

  defp release_schedule_slot_if_held(
         %{holding_schedule_slot: true, schedule_limiter: limiter} = state
       )
       when not is_nil(limiter) do
    Manager.release_schedule_slot(limiter, self())
    %{state | holding_schedule_slot: false}
  end

  defp release_schedule_slot_if_held(state), do: %{state | holding_schedule_slot: false}

  defp pool_labels(state), do: %{pool: state.pool_name, pool_id: state.pool_id_hex}

  defp inc_forge_counter(state, agg_key, pool_key, delta \\ 1) do
    Metrics.inc_counter(state.metrics, agg_key, delta)
    Metrics.inc_labeled_counter(state.metrics, pool_key, pool_labels(state), delta)
  end

  defp log_forge(state, level, event, fields) do
    enriched =
      fields
      |> Map.put(:pool_name, state.pool_name)
      |> Map.put(:pool_id, state.pool_id_hex)

    case level do
      :info -> Log.info("forge", event, enriched)
      :warning -> Log.warning("forge", event, enriched)
      :error -> Log.error("forge", event, enriched)
    end
  end

  defp public_status(state) do
    %{
      pool_name: state.pool_name,
      pool_id_hex: state.pool_id_hex,
      kes_period: state.creds.kes_period,
      start_kes_period: state.creds.start_kes_period,
      ocert_seq_no: state.creds.ocert_seq_no,
      producer_id: state.producer_id,
      header_minor_version: state.header_minor_version,
      shadow_forge: state.shadow_forge,
      last_checked_slot: state.last_checked_slot,
      leader_slots: state.leader_slots,
      blocks_forged: state.blocks_forged,
      blocks_failed: state.blocks_failed,
      slots_missed: state.slots_missed,
      double_sign_refusals: state.double_sign_refusals,
      consecutive_orphaned: state.consecutive_orphaned,
      consecutive_self_check_failures: state.consecutive_self_check_failures,
      forging_halted_reason: state.forging_halted_reason
    }
  end
end
