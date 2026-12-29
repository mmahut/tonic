defmodule TonicNode.ChainDB do
  use GenServer

  alias Consensus.{ChainSelection, SlotClock}
  alias Consensus.Byron.Pbft, as: ByronPbft
  alias Consensus.Leios.{BlsCert, CertTiming, Committee}
  alias Consensus.Praos.HeaderValidator
  alias Consensus.Praos.State, as: PraosState
  alias Consensus.Tpraos.Overlay
  alias Ledger.Byron.Rules, as: ByronRules
  alias Ledger.Byron.Update, as: ByronUpdate
  alias Ledger.{EpochBoundary, MemPackTxOut, PParams, State, TxDecoder}
  alias Ledger.Rules.{Bbody, LeiosEb}
  alias Network.Point
  alias Storage.{FileLock, Immutable, LedgerStore, LeiosStore, Snapshot, Volatile}
  alias TonicNode.{DevnetGenesis, Log, Metrics, PublicGenesis, SnapshotUtil, StoreAccess}

  @extra_ledger_state "node:ledger_state"
  @extra_snapshots "node:snapshots"
  @extra_ledger_state_tip "node:ledger_state_tip"
  @extra_praos_state "node:praos_state"
  @extra_byron_state "node:byron_state"
  @extra_byron_pbft "node:byron_pbft"
  @extra_genesis_bundle "node:genesis_bundle"
  @extra_pool_distrs "node:pool_distrs"
  @extra_era_bounds "node:era_bounds"
  @extra_snapshot_tip "node:snapshot_tip"
  @extra_immutable_index "node:immutable_index"
  @extra_imm_ledger_state "node:imm_ledger_state"
  @extra_imm_tip "node:imm_tip"
  @extra_ckpt_praos_state "node:ckpt_praos_state"
  @extra_imm_praos_state "node:imm_praos_state"
  @extra_imm_snapshots "node:imm_snapshots"
  @extra_imm_pool_distrs "node:imm_pool_distrs"
  @imm_slot_prefix "imm_s:"
  @imm_hash_prefix "imm_h:"
  @shadow_marker_file "shadow_forge.marker"
  @default_checkpoint_interval 256
  @max_block_fetch_range 2_160
  @max_invalid_blocks 4_096
  @max_acquired_snapshots 16
  @max_concurrent_heavy_queries 2
  @max_wildcard_query_entries 50_000
  @read_view_registry :tonic_chain_db_read_views

  def start_link(opts) do
    {gen_opts, db_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, db_opts, gen_opts)
  end

  def tip(db), do: GenServer.call(db, :tip, 30_000)
  def immutable_tip(db), do: GenServer.call(db, :immutable_tip, 30_000)
  def initial_cursor(db), do: GenServer.call(db, :initial_cursor, 30_000)
  def clock(db), do: GenServer.call(db, :clock, 30_000)
  def state_summary(db), do: GenServer.call(db, :state_summary, 30_000)
  def ledger_state(db), do: GenServer.call(db, :ledger_state, 30_000)
  def ledger_relays(db), do: GenServer.call(db, :ledger_relays, 30_000)

  def forging_context(db, slot) when is_integer(slot) and slot >= 0,
    do: GenServer.call(db, {:forging_context, slot}, 30_000)

  def leadership_check_context(db, slot, pool_id)
      when is_integer(slot) and slot >= 0 and is_binary(pool_id),
      do: GenServer.call(db, {:leadership_check_context, slot, pool_id}, 30_000)

  def forging_snapshot(db, slot) when is_integer(slot) and slot >= 0,
    do: GenServer.call(db, {:forging_snapshot, slot}, 30_000)

  def release_forging_snapshot(db, handle) do
    GenServer.call(db, {:release_forging_snapshot, handle}, 30_000)
  catch
    :exit, _ -> :ok
  end

  def recent_points(db, limit \\ 32), do: GenServer.call(db, {:recent_points, limit}, 30_000)

  def hash_at_block_no(db, block_no),
    do: GenServer.call(db, {:hash_at_block_no, block_no}, 30_000)

  def add_block(db, block_or_raw, opts \\ []) do
    GenServer.call(db, {:add_block, block_or_raw, opts}, 120_000)
  end

  def set_mempool(db, mempool_pid) do
    GenServer.call(db, {:set_mempool, mempool_pid}, 30_000)
  end

  def get_utxo(db, tx_in), do: GenServer.call(db, {:get_utxo, tx_in}, 30_000)
  def utxo_lookup_fn(db), do: fn tx_in -> get_utxo(db, tx_in) end

  def on_active_chain?(db, hash) when is_binary(hash) do
    case read_with_view_retry(db, fn view ->
           {:ok, point_hash_on_active_chain?(view, hash)}
         end) do
      {:ok, active?} -> active?
      :fallback -> GenServer.call(db, {:on_active_chain, hash}, 30_000)
    end
  catch
    :exit, _ -> true
  end

  def on_active_chain_fast?(db, hash) when is_binary(hash) do
    case lookup_read_view(db) do
      {:ok, _tab, view} -> point_hash_on_active_chain?(view, hash)
      :none -> false
    end
  rescue
    ArgumentError -> false
  catch
    :exit, _ -> false
  end

  def immutable_slot(db) do
    with {:ok, rv} <- lookup_read_view_table(db),
         [{:immutable_slot, slot}] when is_integer(slot) <-
           safe_ets_lookup(rv, :immutable_slot) do
      slot
    else
      _ -> GenServer.call(db, :immutable_slot, 30_000)
    end
  catch
    :exit, _ -> 0
  end

  def find_intersect(db, points) do
    case read_with_view_retry(db, fn view ->
           {:ok, compute_find_intersect(view, points)}
         end) do
      {:ok, res} -> res
      :fallback -> GenServer.call(db, {:find_intersect, points}, 30_000)
    end
  end

  def next_after(db, cursor, mode) do
    case read_with_view_retry(db, fn view ->
           compute_next_after_result(view, cursor, mode)
         end) do
      {:ok, res} -> res
      :fallback -> GenServer.call(db, {:next_after, cursor, mode}, 30_000)
    end
  end

  def get_block_range(db, from_pt, to_pt) do
    case read_with_view_retry(db, fn view ->
           compute_block_range_result(view, from_pt, to_pt)
         end) do
      {:ok, res} -> res
      :fallback -> GenServer.call(db, {:get_block_range, from_pt, to_pt}, 60_000)
    end
  end

  def get_block_range_points(db, from_pt, to_pt) do
    case read_with_view_retry(db, fn view ->
           {:ok, compute_block_range_points(view, from_pt, to_pt)}
         end) do
      {:ok, res} -> res
      :fallback -> GenServer.call(db, {:get_block_range_points, from_pt, to_pt}, 30_000)
    end
  end

  def get_block_by_point(db, pt_ref) do
    case read_with_view_retry(db, fn view ->
           read_block_by_ref_result(view, pt_ref)
         end) do
      {:ok, res} -> res
      :fallback -> GenServer.call(db, {:get_block_by_point, pt_ref}, 30_000)
    end
  end

  def acquire_state(db, target), do: GenServer.call(db, {:acquire_state, target}, 30_000)
  def release_state(db, handle), do: GenServer.call(db, {:release_state, handle}, 30_000)

  def query_state(db, handle, {:shelley, :get_utxo_whole} = query),
    do: query_utxo_snapshot(db, handle, query)

  def query_state(db, handle, {:shelley, {:get_utxo_by_tx_in, _}} = query),
    do: query_utxo_snapshot(db, handle, query)

  def query_state(db, handle, {:shelley, {:get_utxo_by_address, _}} = query),
    do: query_utxo_snapshot(db, handle, query)

  def query_state(db, handle, query) do
    GenServer.call(db, {:query_state, handle, query}, 30_000)
  end

  defp query_utxo_snapshot(db, handle, query) do
    case GenServer.call(db, {:get_acquired_utxo_snap, handle}, 30_000) do
      {:ok, store, utxo_acq, heavy_counter} ->
        if heavy_utxo_query?(query) do
          if :atomics.add_get(heavy_counter, 1, 1) > @max_concurrent_heavy_queries do
            :atomics.sub(heavy_counter, 1, 1)
            {:error, :query_busy}
          else
            try do
              run_state_query(store, utxo_acq, query)
            rescue
              e -> {:error, {:query_error, Exception.message(e)}}
            after
              :atomics.sub(heavy_counter, 1, 1)
            end
          end
        else
          try do
            run_state_query(store, utxo_acq, query)
          rescue
            e -> {:error, {:query_error, Exception.message(e)}}
          end
        end

      {:error, _} = err ->
        err
    end
  end

  defp heavy_utxo_query?({:shelley, :get_utxo_whole}), do: true
  defp heavy_utxo_query?({:shelley, {:get_utxo_by_address, _}}), do: true
  defp heavy_utxo_query?(_), do: false

  def subscribe(db, pid \\ self()), do: GenServer.call(db, {:subscribe, pid}, 30_000)
  def unsubscribe(db, pid \\ self()), do: GenServer.call(db, {:unsubscribe, pid}, 30_000)
  def sync_mempool(db), do: GenServer.call(db, :sync_mempool, 30_000)

  def put_leios_eb(db, eb_hash, metadata) do
    GenServer.call(db, {:put_leios_eb, eb_hash, metadata}, 30_000)
  end

  def put_leios_txs(db, pairs) do
    GenServer.call(db, {:put_leios_txs, pairs}, 30_000)
  end

  def put_leios_announcement(db, rb_hash, announcement) do
    GenServer.call(db, {:put_leios_announcement, rb_hash, announcement}, 30_000)
  end

  def has_leios_eb?(db, eb_hash) do
    GenServer.call(db, {:has_leios_eb, eb_hash}, 30_000)
  catch
    :exit, _ -> false
  end

  def has_leios_tx?(db, tx_hash) do
    GenServer.call(db, {:has_leios_tx, tx_hash}, 30_000)
  catch
    :exit, _ -> false
  end

  def get_leios_eb(db, eb_hash) do
    GenServer.call(db, {:get_leios_eb, eb_hash}, 30_000)
  catch
    :exit, _ -> :not_found
  end

  def get_leios_tx(db, tx_hash) do
    GenServer.call(db, {:get_leios_tx, tx_hash}, 30_000)
  catch
    :exit, _ -> :not_found
  end

  def get_leios_announcement(db, rb_hash) do
    GenServer.call(db, {:get_leios_announcement, rb_hash}, 30_000)
  catch
    :exit, _ -> :not_found
  end

  def leios_committee(db) do
    GenServer.call(db, :leios_committee, 30_000)
  catch
    :exit, _ -> {:ok, nil, []}
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    ensure_persisted_modules_loaded()
    config = Keyword.fetch!(opts, :config)
    metrics = Keyword.get(opts, :metrics)
    mempool = Keyword.get(opts, :mempool)
    data_dir = config.data_dir
    imm_dir = Path.join(data_dir, "immutable")
    vol_dir = Path.join(data_dir, "volatile")
    ledger_dir = Path.join(data_dir, "ledger")
    leios_dir = Path.join(data_dir, "leios")

    File.mkdir_p!(data_dir)
    ledger_store_opts = Keyword.get(opts, :ledger_store_opts, [])

    case check_shadow_marker(data_dir, config.shadow_forge == true) do
      {:error, reason} ->
        {:stop, reason}

      :ok ->
        case acquire_data_dir_lock(data_dir) do
          {:error, reason} ->
            {:stop, reason}

          {:ok, lock_port} ->
            imm_by_slot = :ets.new(:tonic_imm_by_slot, [:ordered_set, :protected])
            imm_by_hash = :ets.new(:tonic_imm_by_hash, [:set, :protected])
            mempool_snaps = :ets.new(:chain_db_mempool_snaps, [:set, :public])

            read_view =
              :ets.new(:tonic_chain_db_read_view, [:set, :protected, read_concurrency: true])

            heavy_query_counter = :atomics.new(1, [])

            with {:ok, imm0} <- Immutable.open(imm_dir, index_hashes: false, recover: true),
                 {:ok, vol} <- Volatile.open(vol_dir, recover_corrupt_files: true),
                 {:ok, store} <- open_ledger_store(ledger_dir, config, ledger_store_opts),
                 imm = %{imm0 | engine: {store.engine, store.db}},
                 {:ok, initial_leios_store} <- maybe_open_leios_store_early(leios_dir, config),
                 {:ok, boot} <-
                   bootstrap_state(
                     store,
                     imm,
                     vol,
                     config,
                     opts,
                     imm_by_slot,
                     imm_by_hash,
                     initial_leios_store
                   ),
                 {:ok, vol} <- maybe_startup_volatile_gc(vol, imm, boot.tip),
                 {:ok, leios_store} <-
                   ensure_leios_store(initial_leios_store, leios_dir, config, boot.ledger_state),
                 {:ok, {leios_comm, leios_seats}} <-
                   build_leios_committee(boot.ledger_state.leios_set_seats, nil, nil) do
              chain =
                rebuild_chain_selection(
                  boot.clock,
                  boot.tip,
                  boot.praos_state,
                  imm,
                  vol,
                  boot.snapshot_tip,
                  Map.get(boot, :replayed_praos, %{}),
                  imm_anchor_praos(boot.imm_tip_entry, imm, boot.snapshot_tip)
                )

              base_vol_ledgers =
                case Map.get(boot, :replayed_vol_ledgers) do
                  nil ->
                    %{
                      tip_map_key(boot.tip) => %{
                        tip: boot.tip,
                        ledger_state: boot.ledger_state,
                        praos_state: boot.praos_state,
                        pool_distrs: boot.pool_distrs
                      }
                    }

                  m when is_map(m) ->
                    m
                end

              vol_ledgers = Map.take(base_vol_ledgers, MapSet.to_list(chain.history_hashes))

              state = %{
                config: config,
                clock: boot.clock,
                era_history: boot.era_history,
                genesis_config: config.genesis_config,
                metrics: metrics,
                mempool: mempool,
                lock_port: lock_port,
                imm: imm,
                vol: vol,
                store: store,
                chain: chain,
                tip: boot.tip,
                snapshot_tip: boot.snapshot_tip,
                imm_by_slot: imm_by_slot,
                imm_by_hash: imm_by_hash,
                imm_tip_entry: boot.imm_tip_entry,
                imm_overlay: nil,
                leios_store: leios_store,
                leios_committee: leios_comm,
                leios_committee_seats: leios_seats,
                ledger_state: %{boot.ledger_state | utxo: %{}},
                byron_state: Map.get(boot, :byron_state),
                byron_pbft: Map.get(boot, :byron_pbft),
                genesis_bundle: Map.get(boot, :genesis_bundle),
                pool_distrs: prune_pool_distrs(boot.pool_distrs, boot.ledger_state.epoch),
                volatile_ledgers: vol_ledgers,
                tip_utxo_undo: nil,
                forge_ctx_cache: %{},
                invalid_blocks: MapSet.new(),
                invalid_blocks_queue: :queue.new(),
                checkpoint_interval:
                  Keyword.get(
                    opts,
                    :checkpoint_interval,
                    min(@default_checkpoint_interval, max(config.k, 1))
                  ),
                blocks_since_ckpt: 0,
                imm_blocks_since_persist: 0,
                imm_persisted_epoch: imm_entry_epoch(boot.imm_tip_entry),
                subscribers: %{},
                acquired: %{},
                acquired_by_ref: %{},
                mempool_snaps: mempool_snaps,
                read_view: read_view,
                read_view_gen: 0,
                heavy_query_counter: heavy_query_counter,
                max_volatile_orphans:
                  Keyword.get(opts, :max_volatile_orphans, max(config.k * 2, 256)),
                max_volatile_blocks:
                  Keyword.get(
                    opts,
                    :max_volatile_blocks,
                    vol.blocks_per_file + max(config.k * 4, 1_024)
                  )
              }

              register_read_view(read_view)
              state = publish_read_view(state)
              update_tip_metrics(state)

              if state.byron_state != nil do
                {:ok, state, {:continue, :adopt_stored_successors}}
              else
                {:ok, state}
              end
            else
              {:error, reason} ->
                FileLock.release(lock_port)
                :ets.delete(imm_by_slot)
                :ets.delete(imm_by_hash)
                :ets.delete(mempool_snaps)
                :ets.delete(read_view)
                {:stop, reason}
            end
        end
    end
  end

  @impl true
  def handle_continue(:adopt_stored_successors, state) do
    case adopt_stored_successors(state, []) do
      {:ok, next_state} when next_state.tip != state.tip ->
        next_state = publish_read_view(next_state)
        update_tip_metrics(next_state)
        broadcast_chain_update(next_state)
        {:noreply, next_state}

      {:ok, next_state} ->
        {:noreply, next_state}

      {:error, _reason} ->
        {:noreply, state}
    end
  end

  defp acquire_data_dir_lock(data_dir) do
    case FileLock.acquire(Path.join(data_dir, "lock")) do
      {:ok, port} -> {:ok, port}
      {:error, {:locked, _}} -> {:error, {:data_dir_locked, data_dir}}
      {:error, reason} -> {:error, {:data_dir_lock_failed, data_dir, reason}}
    end
  end

  defp open_ledger_store(ledger_dir, config, ledger_store_opts) do
    base_opts = Keyword.merge([k: config.k], ledger_store_opts)

    case LedgerStore.open(ledger_dir, base_opts) do
      {:error, :incomplete_snapshot_import} when is_binary(config.snapshot_dir) ->
        Log.warning("chain_db", "recovering_incomplete_snapshot_import", %{
          ledger_dir: ledger_dir,
          snapshot_dir: config.snapshot_dir
        })

        LedgerStore.open(ledger_dir, Keyword.put(base_opts, :allow_incomplete_import, true))

      other ->
        other
    end
  end

  @impl true
  def terminate(_reason, state) do
    Enum.each(state.acquired, fn {_ref, acq} ->
      if acq.snap, do: StoreAccess.release_snapshot(state.store, acq.snap)
    end)

    case Map.get(state, :mempool_snaps) do
      nil ->
        :ok

      snaps_tab ->
        Enum.each(:ets.tab2list(snaps_tab), fn {snap_id, _snap} ->
          case :ets.take(snaps_tab, snap_id) do
            [{^snap_id, s}] -> StoreAccess.release_snapshot(state.store, s)
            [] -> :ok
          end
        end)

        :ets.delete(snaps_tab)
    end

    if state.imm_tip_entry do
      StoreAccess.put_extra_batch(
        state.store,
        imm_entry_extra_puts(state.imm_tip_entry, true),
        sync: true
      )
    end

    if state.byron_state != nil do
      _ = Volatile.sync(state.vol)

      StoreAccess.put_extra_batch(
        state.store,
        byron_checkpoint_puts(
          state.ledger_state,
          state.tip,
          state.byron_state,
          state.byron_pbft
        ),
        sync: true
      )
    else
      if state.blocks_since_ckpt > 0 do
        _ = Volatile.sync(state.vol)
      end
    end

    if Map.get(state, :leios_store), do: LeiosStore.close(state.leios_store)
    unregister_read_view()

    case Map.get(state, :read_view) do
      nil -> :ok
      rv -> :ets.delete(rv)
    end

    LedgerStore.close(state.store)
    FileLock.release(Map.get(state, :lock_port))
    :ok
  catch
    _, _ -> :ok
  end

  @impl true
  def handle_call(:tip, _from, state) do
    {:reply, {:ok, to_net_tip(state.tip)}, state}
  end

  def handle_call(:immutable_tip, _from, state) do
    imm_t =
      case Immutable.tip(state.imm) do
        %{header_hash: hash} = tip_entry ->
          {slot, bno} =
            case :ets.lookup(state.imm_by_hash, hash) do
              [{^hash, s, b}] -> {s, b}
              _ -> {imm_entry_slot(tip_entry, state.imm.chunk_size), 0}
            end

          %{point: {slot, hash}, block_no: bno}

        nil ->
          to_net_tip(state.snapshot_tip)
      end

    {:reply, {:ok, imm_t}, state}
  end

  def handle_call(:initial_cursor, _from, state) do
    cursor =
      case state.snapshot_tip do
        :origin -> :origin
        %{slot: slot, hash: hash} -> {slot, hash}
      end

    {:reply, cursor, state}
  end

  def handle_call(:clock, _from, state) do
    {:reply, state.clock, state}
  end

  def handle_call(:state_summary, _from, state) do
    {:reply,
     %{
       tip: state.tip,
       epoch: state.ledger_state.epoch,
       immutable_tip: Immutable.tip(state.imm),
       volatile_count: Volatile.count(state.vol),
       snapshot_tip: state.snapshot_tip
     }, state}
  end

  def handle_call(:ledger_state, _from, state) do
    {:reply, state.ledger_state, state}
  end

  def handle_call(:ledger_relays, _from, state) do
    tip_slot =
      case state.tip do
        %{slot: slot} -> slot
        _ -> 0
      end

    relays = extract_ledger_relays(Map.get(state.ledger_state, :pools, %{}))
    {:reply, {:ok, tip_slot, relays}, state}
  end

  def handle_call({:forging_context, slot}, _from, state) do
    case build_forging_context(slot, state) do
      {:ok, ctx, next_state} -> {:reply, {:ok, ctx}, next_state}
      {:error, _} = err -> {:reply, err, state}
    end
  end

  def handle_call({:leadership_check_context, slot, pool_id}, _from, state) do
    case build_forging_snapshot_context(slot, state) do
      {:ok, ctx, _undo, next_state} ->
        light = %{
          tip: ctx.tip,
          slot_epoch: SlotClock.slot_to_epoch(state.clock, slot),
          epoch_nonce: ctx.praos_state.epoch_nonce,
          pool_entry: Map.get(ctx.pool_distr, pool_id),
          clock: state.clock
        }

        {:reply, {:ok, light}, next_state}

      {:error, _} = err ->
        {:reply, err, state}
    end
  end

  def handle_call({:forging_snapshot, slot}, {caller_pid, _tag}, state) do
    with {:ok, ctx, undo, ctx_state} <- build_forging_snapshot_context(slot, state),
         {:ok, snap} <- StoreAccess.acquire_snapshot(ctx_state.store) do
      handle = make_ref()
      mref = Process.monitor(caller_pid)
      store = ctx_state.store
      utxo_lookup = build_snapshot_utxo_lookup(store, snap, undo)

      acq = %{
        snap: snap,
        tip: ctx.tip,
        ledger_state: ctx.ledger_state,
        clock: ctx_state.clock,
        genesis_config: ctx_state.genesis_config,
        owner: caller_pid,
        owner_ref: mref
      }

      next_state = %{
        ctx_state
        | acquired: Map.put(ctx_state.acquired, handle, acq),
          acquired_by_ref: Map.put(ctx_state.acquired_by_ref, mref, handle)
      }

      trimmed_ctx = %{
        ctx
        | ledger_state: %{ctx.ledger_state | snapshots: %{}, leios_seen_txs: MapSet.new()}
      }
      {:reply, {:ok, trimmed_ctx, handle, utxo_lookup}, next_state}
    else
      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call({:recent_points, limit}, _from, state) do
    pts = collect_recent_points(state, limit)
    {:reply, pts, state}
  end

  def handle_call({:hash_at_block_no, block_no}, _from, state) do
    {:reply, lookup_block_by_no(state, block_no), state}
  end

  def handle_call({:set_mempool, pid}, _from, state) do
    {:reply, :ok, %{state | mempool: pid}}
  end

  def handle_call({:put_leios_eb, _eb_hash, _metadata}, _from, %{leios_store: nil} = state) do
    {:reply, :ok, state}
  end

  def handle_call({:put_leios_eb, eb_hash, metadata}, _from, state) do
    {:reply, LeiosStore.put_eb(state.leios_store, eb_hash, metadata), state}
  end

  def handle_call({:put_leios_txs, _pairs}, _from, %{leios_store: nil} = state) do
    {:reply, :ok, state}
  end

  def handle_call({:put_leios_txs, pairs}, _from, state) do
    {:reply, LeiosStore.put_txs(state.leios_store, pairs), state}
  end

  def handle_call({:put_leios_announcement, _rb_hash, _ann}, _from, %{leios_store: nil} = state) do
    {:reply, :ok, state}
  end

  def handle_call({:put_leios_announcement, rb_hash, ann}, _from, state) do
    {:reply, LeiosStore.put_announcement(state.leios_store, rb_hash, ann), state}
  end

  def handle_call({:has_leios_eb, _eb_hash}, _from, %{leios_store: nil} = state) do
    {:reply, false, state}
  end

  def handle_call({:has_leios_eb, eb_hash}, _from, state) do
    {:reply, LeiosStore.has_eb?(state.leios_store, eb_hash), state}
  end

  def handle_call({:has_leios_tx, _tx_hash}, _from, %{leios_store: nil} = state) do
    {:reply, false, state}
  end

  def handle_call({:has_leios_tx, tx_hash}, _from, state) do
    {:reply, LeiosStore.has_tx?(state.leios_store, tx_hash), state}
  end

  def handle_call({:get_leios_eb, _eb_hash}, _from, %{leios_store: nil} = state) do
    {:reply, :not_found, state}
  end

  def handle_call({:get_leios_eb, eb_hash}, _from, state) do
    {:reply, LeiosStore.get_eb(state.leios_store, eb_hash), state}
  end

  def handle_call({:get_leios_tx, _tx_hash}, _from, %{leios_store: nil} = state) do
    {:reply, :not_found, state}
  end

  def handle_call({:get_leios_tx, tx_hash}, _from, state) do
    {:reply, LeiosStore.get_tx(state.leios_store, tx_hash), state}
  end

  def handle_call({:get_leios_announcement, _rb_hash}, _from, %{leios_store: nil} = state) do
    {:reply, :not_found, state}
  end

  def handle_call({:get_leios_announcement, rb_hash}, _from, state) do
    {:reply, LeiosStore.get_announcement(state.leios_store, rb_hash), state}
  end

  def handle_call(:leios_committee, _from, state) do
    {:reply, {:ok, state.leios_committee, state.leios_committee_seats}, state}
  end

  def handle_call({:get_utxo, tx_in}, _from, state) do
    {:reply, StoreAccess.get_utxo_decoded(state.store, tx_in), state}
  end

  def handle_call({:add_block, block_or_raw, opts}, _from, state) do
    case block_or_raw do
      %{slot: slot, hash: hash, raw_wrapped: raw_wrapped}
      when is_integer(slot) and is_binary(hash) and is_binary(raw_wrapped) ->
        cond do
          known_invalid_block?(state, hash) ->
            {:reply, {:error, :known_invalid_block}, state}

          point_known?(state, slot, hash) ->
            if volatile_extends_tip?(state, hash) do
              handle_add_block_raw(raw_wrapped, opts, state)
            else
              {:reply, {:ok, :duplicate, state.tip}, state}
            end

          true ->
            handle_add_block_raw(raw_wrapped, opts, state)
        end

      _ ->
        raw_wrapped = extract_raw_wrapped(block_or_raw)
        handle_add_block_raw(raw_wrapped, opts, state)
    end
  end

  def handle_call({:on_active_chain, hash}, _from, state) do
    {:reply, point_hash_on_active_chain?(state, hash), state}
  end

  def handle_call(:immutable_slot, _from, state) do
    {:reply, immutable_slot_from_view(state), state}
  end

  def handle_call({:find_intersect, points}, _from, state) do
    {:reply, compute_find_intersect(state, points), state}
  end

  def handle_call({:next_after, cursor, mode}, _from, state) do
    case compute_next_after_result(state, cursor, mode) do
      {:ok, res} -> {:reply, res, state}
      {:retry, _} -> {:reply, :at_tip, state}
    end
  end

  def handle_call({:get_block_range, from_pt, to_pt}, _from, state) do
    case compute_block_range_result(state, from_pt, to_pt) do
      {:ok, res} -> {:reply, res, state}
      {:retry, _} -> {:reply, :not_found, state}
    end
  end

  def handle_call({:get_block_range_points, from_pt, to_pt}, _from, state) do
    {:reply, compute_block_range_points(state, from_pt, to_pt), state}
  end

  def handle_call({:get_block_by_point, pt_ref}, _from, state) do
    {:reply, read_block_by_ref(state, pt_ref), state}
  end

  def handle_call({:acquire_state, :volatile_tip}, {caller_pid, _tag}, state) do
    acquire_with_snapshot(state, state.tip, state.ledger_state, state.pool_distrs, caller_pid)
  end

  def handle_call({:acquire_state, :immutable_tip}, {caller_pid, _tag}, state) do
    {imm_tip, imm_ls, imm_pds} =
      case state.imm_tip_entry do
        %{tip: t, ledger_state: ls} = entry ->
          {t, %{ls | snapshots: Map.get(entry, :snapshots, ls.snapshots)},
           Map.get(entry, :pool_distrs, state.pool_distrs)}

        _ ->
          {state.tip, state.ledger_state, state.pool_distrs}
      end

    acquire_with_snapshot(state, imm_tip, imm_ls, imm_pds, caller_pid)
  end

  def handle_call({:acquire_state, {:point, :origin}}, {caller_pid, _tag}, state) do
    cond do
      state.tip == :origin ->
        acquire_with_snapshot(state, state.tip, state.ledger_state, state.pool_distrs, caller_pid)

      state.snapshot_tip == :origin ->
        {:reply, {:error, :point_too_old}, state}

      true ->
        {:reply, {:error, :point_not_on_chain}, state}
    end
  end

  def handle_call({:acquire_state, {:point, {slot, hash}}}, {caller_pid, _tag}, state) do
    cond do
      match?(%{tip: %{slot: ^slot, hash: ^hash}}, Map.get(state.volatile_ledgers, hash)) ->
        entry = Map.fetch!(state.volatile_ledgers, hash)

        acquire_with_snapshot(
          state,
          entry.tip,
          entry.ledger_state,
          Map.get(entry, :pool_distrs, state.pool_distrs),
          caller_pid
        )

      match?(%{tip: %{slot: ^slot, hash: ^hash}}, state.imm_tip_entry) ->
        imm_entry = state.imm_tip_entry

        imm_ls = %{
          imm_entry.ledger_state
          | snapshots: Map.get(imm_entry, :snapshots, imm_entry.ledger_state.snapshots)
        }

        acquire_with_snapshot(
          state,
          imm_entry.tip,
          imm_ls,
          Map.get(imm_entry, :pool_distrs, state.pool_distrs),
          caller_pid
        )

      point_on_active_chain?(state, slot, hash) ->
        {:reply, {:error, :point_too_old}, state}

      true ->
        {:reply, {:error, :point_not_on_chain}, state}
    end
  end

  def handle_call({:get_acquired, handle}, _from, state) do
    case Map.get(state.acquired, handle) do
      nil -> {:reply, {:error, :not_acquired}, state}
      acq -> {:reply, {:ok, state.store, acq}, state}
    end
  end

  def handle_call({:get_acquired_utxo_snap, handle}, _from, state) do
    case Map.get(state.acquired, handle) do
      nil ->
        {:reply, {:error, :not_acquired}, state}

      acq ->
        {:reply,
         {:ok, state.store,
          %{
            snap: acq.snap,
            utxo_overlay: acq.utxo_overlay,
            max_utxo_whole: Map.get(state.config, :max_utxo_whole, :infinity)
          }, state.heavy_query_counter}, state}
    end
  end

  def handle_call({:release_state, handle}, _from, state) do
    {:reply, :ok, release_acquired_handle(state, handle)}
  end

  def handle_call({:release_forging_snapshot, handle}, _from, state) do
    {:reply, :ok, release_acquired_handle(state, handle)}
  end

  def handle_call({:query_state, handle, query}, _from, state) do
    reply =
      case Map.get(state.acquired, handle) do
        nil ->
          {:error, :not_acquired}

        acq ->
          try do
            run_state_query(state.store, acq, query)
          rescue
            e -> {:error, {:query_error, Exception.message(e)}}
          end
      end

    {:reply, reply, state}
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

  def handle_call(:sync_mempool, _from, state) do
    do_sync_mempool(state)
    {:reply, :ok, state}
  end

  defp build_forging_snapshot_context(slot, state) do
    tip_slot = if state.tip == :origin, do: -1, else: state.tip.slot

    cond do
      slot > tip_slot ->
        with {:ok, ctx, next_state} <- build_forging_context(slot, state) do
          {:ok, ctx, nil, next_state}
        end

      slot == tip_slot and state.tip != :origin ->
        predecessor_forging_context(slot, state)

      true ->
        {:error, {:slot_not_ahead_of_tip, slot, state.tip.slot}}
    end
  end

  defp predecessor_forging_context(slot, state) do
    tip_hash = state.tip.hash

    with %{tip_hash: ^tip_hash} = undo <- state.tip_utxo_undo,
         {:ok, info} <- Volatile.get_info(state.vol, tip_hash),
         pred_key = if(info.prev_hash == <<0::256>>, do: :origin, else: info.prev_hash),
         {:ok, pred_entry} <- Map.fetch(state.volatile_ledgers, pred_key),
         true <- pred_entry.tip == :origin or pred_entry.tip.slot < slot do
      ctx =
        compute_forging_context(
          slot,
          pred_entry.tip,
          pred_entry.ledger_state,
          pred_entry.praos_state,
          pred_entry.pool_distrs,
          state
        )

      {:ok, ctx, undo, state}
    else
      _ -> {:error, {:slot_not_ahead_of_tip, slot, state.tip.slot}}
    end
  end

  defp build_snapshot_utxo_lookup(store, snap, nil) do
    fn tx_in -> StoreAccess.snapshot_get_utxo(store, snap, tx_in) end
  end

  defp build_snapshot_utxo_lookup(store, snap, %{spent: spent, created: created}) do
    fn tx_in ->
      case Map.fetch(spent, tx_in) do
        {:ok, out} ->
          {:ok, out}

        :error ->
          if MapSet.member?(created, tx_in) do
            :not_found
          else
            StoreAccess.snapshot_get_utxo(store, snap, tx_in)
          end
      end
    end
  end

  defp compute_forging_context(slot, tip, ledger_state, praos_state, pool_distrs, state) do
    slot_epoch = SlotClock.slot_to_epoch(state.clock, slot)

    {st1, pds1, clock1} =
      advance_epochs_distrs_and_clock(
        ledger_state,
        pool_distrs,
        slot_epoch,
        state.clock,
        state.config.dijkstra_genesis
      )

    era_history1 =
      if clock1 == state.clock,
        do: state.era_history,
        else: TonicNode.Config.build_era_history(clock1)

    st2 = maybe_compute_rupd(st1, clock1, slot, state.config.rupd_offset)
    pd = Map.get(pds1, slot_epoch, %{})
    ticked_ps = PraosState.tick(praos_state, slot, clock1)

    %{
      tip: tip,
      praos_state: ticked_ps,
      raw_praos_state: praos_state,
      ledger_state: st2,
      pool_distr: pd,
      pool_distrs: pds1,
      clock: clock1,
      era_history: era_history1,
      network_id: state.config.network_id
    }
  end

  defp build_forging_context(slot, state) do
    tip_slot = if state.tip == :origin, do: -1, else: state.tip.slot

    if slot <= tip_slot do
      {:error, {:slot_not_ahead_of_tip, slot, state.tip.slot}}
    else
      slot_epoch = SlotClock.slot_to_epoch(state.clock, slot)
      tip_key = if state.tip == :origin, do: :origin, else: {state.tip.slot, state.tip.hash}
      ep_start = SlotClock.epoch_first_slot(state.clock, slot_epoch)
      rupd_ready? = EpochBoundary.rupd_ready?(slot, ep_start, state.config.rupd_offset)
      cache_key = {tip_key, slot_epoch, rupd_ready?}
      cache = if is_map(state.forge_ctx_cache), do: state.forge_ctx_cache, else: %{}

      {ctx_parts, next_cache} =
        case Map.get(cache, cache_key) do
          %{
            ledger_state: cached_st,
            pool_distrs: cached_pds,
            pool_distr: cached_pd,
            clock: cached_clock,
            era_history: cached_eh
          } ->
            {{cached_st, cached_pds, cached_pd, cached_clock, cached_eh}, cache}

          nil ->
            {st1, pds1, clock1} =
              advance_epochs_distrs_and_clock(
                state.ledger_state,
                state.pool_distrs,
                slot_epoch,
                state.clock,
                state.config.dijkstra_genesis
              )

            era_history1 =
              if clock1 == state.clock,
                do: state.era_history,
                else: TonicNode.Config.build_era_history(clock1)

            computed_st = maybe_compute_rupd(st1, clock1, slot, state.config.rupd_offset)
            pd = Map.get(pds1, slot_epoch, %{})

            cache_entry = %{
              ledger_state: computed_st,
              pool_distrs: pds1,
              pool_distr: pd,
              clock: clock1,
              era_history: era_history1
            }

            trimmed_cache = if map_size(cache) >= 4, do: %{}, else: cache

            {{computed_st, pds1, pd, clock1, era_history1},
             Map.put(trimmed_cache, cache_key, cache_entry)}
        end

      {st2, pool_distrs1, pool_distr, clock1, era_history1} = ctx_parts
      ticked_ps = PraosState.tick(state.chain.praos_state, slot, clock1)

      ctx = %{
        tip: state.tip,
        praos_state: ticked_ps,
        raw_praos_state: state.chain.praos_state,
        ledger_state: st2,
        pool_distr: pool_distr,
        pool_distrs: pool_distrs1,
        clock: clock1,
        era_history: era_history1,
        network_id: state.config.network_id
      }

      {:ok, ctx, %{state | forge_ctx_cache: next_cache}}
    end
  end

  defp release_acquired_handle(state, handle) do
    case Map.pop(state.acquired, handle) do
      {nil, _} ->
        state

      {acq, rest} ->
        Process.demonitor(acq.owner_ref, [:flush])
        if acq.snap, do: StoreAccess.release_snapshot(state.store, acq.snap)

        %{
          state
          | acquired: rest,
            acquired_by_ref: Map.delete(state.acquired_by_ref, acq.owner_ref)
        }
    end
  end

  @impl true
  def handle_info({:DOWN, ref, :process, pid, _reason}, state) do
    state =
      case Map.get(state.subscribers, pid) do
        ^ref -> %{state | subscribers: Map.delete(state.subscribers, pid)}
        _ -> state
      end

    state =
      case Map.pop(state.acquired_by_ref, ref) do
        {nil, _} ->
          state

        {handle, rest_refs} ->
          case Map.pop(state.acquired, handle) do
            {nil, _} ->
              %{state | acquired_by_ref: rest_refs}

            {acq, rest_acq} ->
              if acq.snap, do: StoreAccess.release_snapshot(state.store, acq.snap)
              %{state | acquired: rest_acq, acquired_by_ref: rest_refs}
          end
      end

    {:noreply, state}
  end

  def handle_info(:promote_immutable, state) do
    case state.tip do
      %{hash: tip_hash} ->
        imm_persist = imm_persist_opts(state)

        case maybe_promote_immutable(
               state.vol,
               state.imm,
               state.imm_by_slot,
               state.imm_by_hash,
               tip_hash,
               state.snapshot_tip,
               state.config.k,
               state.store,
               state.volatile_ledgers,
               state.imm_tip_entry,
               state.clock,
               state.era_history,
               state.config,
               imm_persist,
               state.tip,
               state.imm_overlay,
               state.leios_store
             ) do
          {:ok, vol3, imm2, next_imm_tip_entry, next_imm_since, next_imm_ep, next_imm_overlay} ->
            next_state =
              %{
                state
                | vol: vol3,
                  imm: imm2,
                  imm_tip_entry: next_imm_tip_entry,
                  imm_overlay: next_imm_overlay,
                  imm_blocks_since_persist: next_imm_since,
                  imm_persisted_epoch: next_imm_ep
              }
              |> publish_read_view()

            {:noreply, next_state}

          {:error, {:storage_write_failed, _op, _reason} = err} ->
            {:stop, {:shutdown, err}, state}
        end

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({port, {:exit_status, status}}, %{lock_port: port} = state)
      when is_port(port) do
    Log.error("chain_db", "data_dir_lock_lost", %{
      status: status,
      data_dir: state.config.data_dir
    })

    {:stop, {:data_dir_lock_lost, {:exit_status, status}}, %{state | lock_port: nil}}
  end

  def handle_info({:EXIT, port, reason}, %{lock_port: port} = state) when is_port(port) do
    Log.error("chain_db", "data_dir_lock_lost", %{
      reason: inspect(reason),
      data_dir: state.config.data_dir
    })

    {:stop, {:data_dir_lock_lost, reason}, %{state | lock_port: nil}}
  end

  def handle_info(_msg, state), do: {:noreply, state}

  defp acquire_with_snapshot(state, tip, ledger_state, pool_distrs, caller_pid) do
    if map_size(state.acquired) >= @max_acquired_snapshots do
      {:reply, {:error, :too_many_acquired_snapshots}, state}
    else
      overlay_res =
        if tip == state.tip do
          {:ok, nil}
        else
          LedgerStore.read_undo_overlay(state.store, tip)
        end

      case overlay_res do
        {:ok, overlay} ->
          case StoreAccess.acquire_snapshot(state.store) do
            {:ok, snap} ->
              handle = make_ref()
              mref = Process.monitor(caller_pid)

              acq = %{
                snap: snap,
                utxo_overlay: overlay,
                tip: tip,
                ledger_state: ledger_state,
                pool_distrs: pool_distrs,
                clock: state.clock,
                genesis_config: state.genesis_config,
                owner: caller_pid,
                owner_ref: mref
              }

              {:reply, {:ok, handle},
               %{
                 state
                 | acquired: Map.put(state.acquired, handle, acq),
                   acquired_by_ref: Map.put(state.acquired_by_ref, mref, handle)
               }}

            {:error, reason} ->
              {:reply, {:error, reason}, state}
          end

        {:error, _reason} ->
          {:reply, {:error, :point_too_old}, state}
      end
    end
  end

  defp bootstrap_state(
         store,
         imm,
         vol,
         config,
         opts,
         imm_by_slot,
         imm_by_hash,
         leios_store
       ) do
    case {StoreAccess.get_extra(store, @extra_ledger_state),
          StoreAccess.get_extra(store, @extra_praos_state)} do
      {{:ok, ls_bin}, {:ok, ps_bin}} ->
        clock =
          case StoreAccess.get_extra(store, @extra_era_bounds) do
            {:ok, bin} ->
              bounds = safe_binary_to_term(bin)

              case SlotClock.with_era_bounds(config.clock, bounds) do
                {:ok, updated} -> updated
                _ -> config.clock
              end

            _ ->
              config.clock
          end

        raw_ledger_state = attach_snapshots(safe_binary_to_term(ls_bin), store)

        ledger_state =
          raw_ledger_state
          |> sync_network_state_params(config, clock, true)
          |> strip_in_memory_leios_seen(leios_store)

        praos_state = safe_binary_to_term(ps_bin)
        byron_state = get_optional_extra_term(store, @extra_byron_state)
        byron_pbft = get_optional_extra_term(store, @extra_byron_pbft)
        genesis_bundle = get_optional_extra_term(store, @extra_genesis_bundle)

        pool_distrs =
          case StoreAccess.get_extra(store, @extra_pool_distrs) do
            {:ok, bin} -> safe_binary_to_term(bin)
            _ -> SnapshotUtil.pool_distrs_from_ledger_state(ledger_state)
          end

        era_history = TonicNode.Config.build_era_history(clock)

        snapshot_tip =
          case StoreAccess.get_extra(store, @extra_snapshot_tip) do
            {:ok, bin} -> safe_binary_to_term(bin)
            _ -> :origin
          end

        raw_imm_tip_entry =
          load_imm_tip_entry(store, snapshot_tip, ledger_state, praos_state, pool_distrs)

        imm_tip_entry = %{
          raw_imm_tip_entry
          | ledger_state:
              raw_imm_tip_entry.ledger_state
              |> sync_network_state_params(config, clock, false)
              |> strip_in_memory_leios_seen(leios_store)
        }

        with :ok <- load_and_reconcile_imm_index(store, imm, imm_by_slot, imm_by_hash),
             {:ok, store_tip} <- LedgerStore.tip(store),
             ckpt_tip =
               (case StoreAccess.get_extra(store, @extra_ledger_state_tip) do
                  {:ok, bin} -> safe_binary_to_term(bin)
                  _ -> store_tip
                end) do
          if store_tip == :origin and ckpt_tip == :origin and config.snapshot_dir != nil do
            bootstrap_fresh(store, config, opts)
          else
            imm_tip_entry =
              maybe_catch_up_imm_tip_entry(
                imm_tip_entry,
                store,
                imm,
                vol,
                imm_by_slot,
                imm_by_hash,
                snapshot_tip,
                store_tip,
                clock,
                era_history,
                config,
                leios_store
              )

            with ckpt_praos_decoded =
                   (case StoreAccess.get_extra(store, @extra_ckpt_praos_state) do
                      {:ok, ps_ckpt_bin} ->
                        ps_ckpt_bin |> safe_binary_to_term() |> decode_ckpt_praos()

                      _ when ckpt_tip == store_tip ->
                        {store_tip, praos_state}

                      _ ->
                        nil
                    end),
                 {:ok, r_tip, r_ls, r_ps, r_pds} <-
                   select_recovery_base(
                     store,
                     imm,
                     vol,
                     config,
                     clock,
                     era_history,
                     snapshot_tip,
                     imm_by_slot,
                     imm_by_hash,
                     store_tip,
                     ckpt_tip,
                     ledger_state,
                     ckpt_praos_decoded,
                     praos_state,
                     pool_distrs,
                     imm_tip_entry
                   ),
                 {:ok, rec} <-
                   recover_from_checkpoint(
                     store,
                     imm,
                     vol,
                     config,
                     clock,
                     era_history,
                     snapshot_tip,
                     imm_by_slot,
                     imm_by_hash,
                     store_tip,
                     r_tip,
                     r_ls,
                     r_ps,
                     r_pds,
                     leios_store
                   ),
                 {:ok, rec2, reconciled?} <-
                   reconcile_store_with_immutable(
                     store,
                     imm,
                     vol,
                     config,
                     clock,
                     era_history,
                     snapshot_tip,
                     imm_by_slot,
                     imm_by_hash,
                     rec,
                     leios_store
                   ) do
              final_imm_entry =
                if reconciled? do
                  maybe_catch_up_imm_tip_entry(
                    imm_tip_entry,
                    store,
                    imm,
                    vol,
                    imm_by_slot,
                    imm_by_hash,
                    snapshot_tip,
                    rec2.tip,
                    clock,
                    era_history,
                    config,
                    leios_store
                  )
                else
                  imm_tip_entry
                end

              {:ok,
               rec2
               |> Map.put(:imm_tip_entry, final_imm_entry)
               |> Map.put_new(:byron_state, byron_state)
               |> Map.put_new(:byron_pbft, byron_pbft)
               |> Map.put_new(:genesis_bundle, genesis_bundle)}
            end
          end
        end

      _ ->
        bootstrap_fresh(store, config, opts)
    end
  end

  defp select_recovery_base(
         store,
         imm,
         vol,
         config,
         _clock,
         _era_history,
         snapshot_tip,
         imm_by_slot,
         imm_by_hash,
         store_tip,
         ckpt_tip,
         ledger_state,
         ckpt_ps_decoded,
         tip_ps,
         pool_distrs,
         imm_tip_entry
       ) do
    cond do
      Map.get(ledger_state, :era) == :byron and ckpt_tip == store_tip ->
        {:ok, ckpt_tip, ledger_state, unwrap_ckpt_praos(ckpt_ps_decoded) || tip_ps, pool_distrs}

      ckpt_ps_decoded != nil and ckpt_praos_matches_tip?(ckpt_ps_decoded, ckpt_tip) ->
        {:ok, ckpt_tip, ledger_state, unwrap_ckpt_praos(ckpt_ps_decoded), pool_distrs}

      imm_tip_entry != nil and imm_tip_entry.praos_state != nil and
          praos_matches_tip?(imm_tip_entry.praos_state, imm_tip_entry.tip) ->
        Log.warning("chain_db", "praos_checkpoint_mismatch_fallback_imm", %{
          ckpt_tip: inspect(ckpt_tip),
          imm_tip: inspect(imm_tip_entry.tip),
          store_tip: inspect(store_tip)
        })

        imm_ls = %{imm_tip_entry.ledger_state | utxo: %{}, snapshots: imm_tip_entry.snapshots}
        {:ok, imm_tip_entry.tip, imm_ls, imm_tip_entry.praos_state, imm_tip_entry.pool_distrs}

      ckpt_tip == store_tip and praos_matches_tip?(tip_ps, store_tip) ->
        {:ok, ckpt_tip, ledger_state, tip_ps, pool_distrs}

      ckpt_ps_decoded == nil and ckpt_tip != store_tip ->
        case migrate_legacy_praos_checkpoint(
               store,
               imm,
               vol,
               config,
               snapshot_tip,
               imm_by_slot,
               imm_by_hash,
               store_tip,
               ckpt_tip,
               ledger_state,
               pool_distrs
             ) do
          {:ok, _, _, _, _} = ok ->
            ok

          _ ->
            Log.error("chain_db", "praos_checkpoint_mismatch", %{
              ckpt_tip: inspect(ckpt_tip),
              ckpt_praos_last_slot: nil,
              store_tip: inspect(store_tip)
            })

            {:error, {:praos_checkpoint_mismatch, ckpt_tip, nil}}
        end

      true ->
        ps_only = unwrap_ckpt_praos(ckpt_ps_decoded)

        Log.error("chain_db", "praos_checkpoint_mismatch", %{
          ckpt_tip: inspect(ckpt_tip),
          ckpt_praos_last_slot: inspect(ps_only && ps_only.last_slot),
          store_tip: inspect(store_tip)
        })

        {:error, {:praos_checkpoint_mismatch, ckpt_tip, ps_only && ps_only.last_slot}}
    end
  end

  defp migrate_legacy_praos_checkpoint(
         store,
         imm,
         vol,
         _config,
         snapshot_tip,
         imm_by_slot,
         imm_by_hash,
         store_tip,
         ckpt_tip,
         ledger_state,
         pool_distrs
       ) do
    with {:ok, _tail_raws} <-
           collect_blocks_between(
             imm,
             vol,
             imm_by_slot,
             imm_by_hash,
             snapshot_tip,
             ckpt_tip,
             store_tip
           ),
         {:ok, ^ckpt_tip} <- rollback_store_to(store, tip_hash_or_origin(ckpt_tip)),
         {:ok, ps_bin} <- StoreAccess.get_extra(store, @extra_praos_state),
         restored_ps = safe_binary_to_term(ps_bin),
         true <- praos_matches_tip?(restored_ps, ckpt_tip),
         :ok <- persist_checkpoint(store, ledger_state, ckpt_tip, restored_ps, pool_distrs, true) do
      Log.info("chain_db", "migrated_legacy_praos_checkpoint", %{
        ckpt_tip: inspect(ckpt_tip),
        store_tip: inspect(store_tip)
      })

      {:ok, ckpt_tip, ledger_state, restored_ps, pool_distrs}
    else
      _ -> {:error, :legacy_praos_migration_failed}
    end
  end

  defp load_imm_tip_entry(store, snapshot_tip, fallback_ls, fallback_ps, fallback_pds) do
    imm_tip =
      case StoreAccess.get_extra(store, @extra_imm_tip) do
        {:ok, bin} -> safe_binary_to_term(bin)
        _ -> snapshot_tip
      end

    imm_ls =
      case StoreAccess.get_extra(store, @extra_imm_ledger_state) do
        {:ok, bin} -> bin |> safe_binary_to_term() |> normalize_persisted_state()
        _ -> %{fallback_ls | utxo: %{}, snapshots: %{}}
      end

    imm_snaps =
      case StoreAccess.get_extra(store, @extra_imm_snapshots) do
        {:ok, bin} -> safe_binary_to_term(bin)
        _ -> fallback_ls.snapshots
      end

    imm_ps =
      case StoreAccess.get_extra(store, @extra_imm_praos_state) do
        {:ok, bin} ->
          safe_binary_to_term(bin)

        _ ->
          if(imm_tip == :origin,
            do: default_praos_state(),
            else: if(praos_matches_tip?(fallback_ps, imm_tip), do: fallback_ps, else: nil)
          )
      end

    imm_pds =
      case StoreAccess.get_extra(store, @extra_imm_pool_distrs) do
        {:ok, bin} -> safe_binary_to_term(bin)
        _ -> fallback_pds
      end

    %{
      tip: imm_tip,
      ledger_state: imm_ls,
      snapshots: imm_snaps,
      praos_state: imm_ps,
      pool_distrs: imm_pds
    }
  end

  defp load_and_reconcile_imm_index(store, imm, imm_by_slot, imm_by_hash) do
    _ =
      StoreAccess.fold_prefix(store, @imm_slot_prefix, :ok, fn {<<@imm_slot_prefix,
                                                                 slot::64-big>>, val},
                                                               :ok ->
        {block_no, hash} = safe_binary_to_term(val)
        :ets.insert(imm_by_slot, {slot, block_no, hash})
        :ets.insert(imm_by_hash, {hash, slot, block_no})
        :ok
      end)

    with :ok <-
           (if :ets.info(imm_by_slot, :size) == 0 do
              case StoreAccess.get_extra(store, @extra_immutable_index) do
                {:ok, bin} ->
                  legacy = safe_binary_to_term(bin)

                  if is_list(legacy) and legacy != [] do
                    persist_imm_entries(store, imm_by_slot, imm_by_hash, legacy, true)
                  else
                    :ok
                  end

                _ ->
                  :ok
              end
            else
              :ok
            end),
         :ok <-
           (case Immutable.tip(imm) do
              %{header_hash: imm_tip_hash} ->
                if :ets.lookup(imm_by_hash, imm_tip_hash) == [] do
                  last_slot =
                    case :ets.last(imm_by_slot) do
                      :"$end_of_table" -> -1
                      s -> s
                    end

                  missing =
                    Immutable.chunks(imm)
                    |> Enum.filter(fn chunk_no -> (chunk_no + 1) * imm.chunk_size > last_slot end)
                    |> Enum.flat_map(fn chunk_no ->
                      case Immutable.iter_chunk(imm.dir, chunk_no, [], fn {bytes, sec}, acc ->
                             sec_slot = imm_entry_slot(sec, imm.chunk_size)

                             if sec_slot > last_slot or
                                  :ets.lookup(imm_by_hash, sec.header_hash) == [] do
                               case Point.decode_wrapped_block(bytes) do
                                 {:ok, dw} ->
                                   [%{slot: dw.slot, block_no: dw.block_no, hash: dw.hash} | acc]

                                 _ ->
                                   acc
                               end
                             else
                               acc
                             end
                           end) do
                        {:ok, rev} -> Enum.reverse(rev)
                        _ -> []
                      end
                    end)

                  if missing != [] do
                    persist_imm_entries(store, imm_by_slot, imm_by_hash, missing, true)
                  else
                    :ok
                  end
                else
                  :ok
                end

              nil ->
                :ok
            end) do
      :ok
    end
  end

  defp persist_imm_entries(_store, _imm_by_slot, _imm_by_hash, [], _sync?), do: :ok

  defp persist_imm_entries(store, imm_by_slot, imm_by_hash, entries, sync?) do
    puts =
      Enum.flat_map(entries, fn e ->
        :ets.insert(imm_by_slot, {e.slot, e.block_no, e.hash})
        :ets.insert(imm_by_hash, {e.hash, e.slot, e.block_no})

        [
          {@imm_slot_prefix <> <<e.slot::64-big>>, :erlang.term_to_binary({e.block_no, e.hash})},
          {@imm_hash_prefix <> e.hash, <<e.slot::64-big, e.block_no::64-big>>}
        ]
      end)

    StoreAccess.put_extra_batch(store, puts, sync: sync?)
    |> check_storage_write(:put_extra_batch, store.path)
  end

  defp recover_from_checkpoint(
         store,
         imm,
         vol,
         config,
         clock,
         era_history,
         snapshot_tip,
         imm_by_slot,
         imm_by_hash,
         store_tip,
         ckpt_tip,
         ledger_state,
         praos_state,
         pool_distrs,
         leios_store
       )

  defp recover_from_checkpoint(
         _store,
         _imm,
         _vol,
         _config,
         clock,
         era_history,
         snapshot_tip,
         _imm_by_slot,
         _imm_by_hash,
         store_tip,
         ckpt_tip,
         ledger_state,
         praos_state,
         pool_distrs,
         _leios_store
       )
       when ckpt_tip == store_tip do
    {:ok,
     %{
       clock: clock,
       era_history: era_history,
       tip: store_tip,
       snapshot_tip: snapshot_tip,
       ledger_state: ledger_state,
       praos_state: praos_state,
       pool_distrs: pool_distrs,
       replayed_vol_ledgers: %{
         tip_map_key(store_tip) => %{
           tip: store_tip,
           ledger_state: ledger_state,
           praos_state: praos_state,
           pool_distrs: pool_distrs
         }
       },
       replayed_praos: %{tip_map_key(store_tip) => praos_state}
     }}
  end

  defp recover_from_checkpoint(
         store,
         imm,
         vol,
         config,
         clock,
         era_history,
         snapshot_tip,
         imm_by_slot,
         imm_by_hash,
         store_tip,
         ckpt_tip,
         ledger_state,
         praos_state,
         pool_distrs,
         leios_store
       ) do
    with {:ok, tail_raws} <-
           collect_blocks_between(
             imm,
             vol,
             imm_by_slot,
             imm_by_hash,
             snapshot_tip,
             ckpt_tip,
             store_tip
           ),
         {:ok, ^ckpt_tip} <- rollback_store_to(store, tip_hash_or_origin(ckpt_tip)),
         :ok <- rollback_leios_seen(leios_store, ckpt_tip),
         {:ok, {final_tip, final_ls, final_ps, final_pds, vol_ledgers, praos_map}} <-
           replay_tail_blocks(
             store,
             tail_raws,
             ckpt_tip,
             ledger_state,
             praos_state,
             pool_distrs,
             clock,
             era_history,
             config,
             leios_store
           ) do
      {:ok,
       %{
         clock: clock,
         era_history: era_history,
         tip: final_tip,
         snapshot_tip: snapshot_tip,
         ledger_state: final_ls,
         praos_state: final_ps,
         pool_distrs: final_pds,
         replayed_vol_ledgers: vol_ledgers,
         replayed_praos: praos_map
       }}
    end
  end

  defp reconcile_store_with_immutable(
         store,
         imm,
         vol,
         config,
         clock,
         era_history,
         snapshot_tip,
         imm_by_slot,
         imm_by_hash,
         rec,
         leios_store
       ) do
    with %{header_hash: imm_hash} <- Immutable.tip(imm),
         [{^imm_hash, imm_slot, imm_bno}] <- :ets.lookup(imm_by_hash, imm_hash),
         true <- rec.tip == :origin or rec.tip.slot < imm_slot do
      imm_tip = %{slot: imm_slot, block_no: imm_bno, hash: imm_hash}

      Log.warning("chain_db", "reconciling_store_behind_immutable", %{
        store_tip: inspect(rec.tip),
        imm_tip: inspect(imm_tip)
      })

      with {:ok, tail_raws} <-
             collect_blocks_between(
               imm,
               vol,
               imm_by_slot,
               imm_by_hash,
               snapshot_tip,
               rec.tip,
               imm_tip
             ),
           true <- tail_raws != [],
           {:ok, {final_tip, final_ls, final_ps, final_pds, vol_ledgers, praos_map}} <-
             replay_tail_blocks(
               store,
               tail_raws,
               rec.tip,
               rec.ledger_state,
               rec.praos_state,
               rec.pool_distrs,
               clock,
               era_history,
               config,
               leios_store
             ),
           :ok <-
             LedgerStore.set_metadata(
               store,
               %{immutable_floor: %{slot: imm_slot, block_no: imm_bno}},
               sync: true
             )
             |> check_storage_write(:set_metadata, store.path) do
        updated = %{
          rec
          | tip: final_tip,
            ledger_state: final_ls,
            praos_state: final_ps,
            pool_distrs: final_pds,
            replayed_vol_ledgers: Map.merge(rec.replayed_vol_ledgers || %{}, vol_ledgers),
            replayed_praos: Map.merge(rec.replayed_praos || %{}, praos_map)
        }

        {:ok, updated, true}
      else
        false -> {:ok, rec, false}
        {:error, _} = err -> err
      end
    else
      _ -> {:ok, rec, false}
    end
  end

  defp replay_tail_blocks(
         store,
         tail_raws,
         base_tip,
         ledger_state,
         praos_state,
         pool_distrs,
         clock,
         era_history,
         config,
         leios_store
       ) do
    clean_base = %{ledger_state | utxo: %{}}

    init_vl = %{
      tip_map_key(base_tip) => %{
        tip: base_tip,
        ledger_state: clean_base,
        praos_state: praos_state,
        pool_distrs: pool_distrs
      }
    }

    init_praos = %{tip_map_key(base_tip) => praos_state}
    last_idx = length(tail_raws) - 1

    tail_raws
    |> Enum.with_index()
    |> Enum.reduce_while(
      {:ok,
       {base_tip, clean_base, praos_state, pool_distrs, init_vl, init_praos, clock, era_history}},
      fn {raw_wrapped, idx},
         {:ok, {cur_tip, cur_ls, cur_ps, cur_pds, acc_vl, acc_ps, cur_clock, cur_eh}} ->
        with {:ok, dw} <- Point.decode_wrapped_block(raw_wrapped),
             {:ok, hdr, _body_parts} <- Consensus.decode_block_header(raw_wrapped),
             {:ok, bbody} <- Bbody.decode_block_raw(raw_wrapped) do
          slot_epoch = SlotClock.slot_to_epoch(cur_clock, dw.slot)

          {st1, pds1, next_clock} =
            advance_epochs_distrs_and_clock(
              cur_ls,
              cur_pds,
              slot_epoch,
              cur_clock,
              config.dijkstra_genesis
            )

          with :ok <- check_block_era(dw.era, st1) do
            avvm_deletes = compute_avvm_deletes(cur_ls, st1)

            next_eh =
              if next_clock == cur_clock,
                do: cur_eh,
                else: TonicNode.Config.build_era_history(next_clock)

            st2 = maybe_compute_rupd(st1, next_clock, dw.slot, config.rupd_offset)
            chain_tmp = ChainSelection.new(next_clock, cur_tip, cur_ps)

            {:ok, chain2} =
              validate_and_step_chain(chain_tmp, hdr, %{}, st2, pds1, false, [])

            ctx = build_block_ctx(dw.slot, cur_tip, st2, next_clock, config.network_id, next_eh)

            seen_fn =
              if leios_store != nil do
                fn tx_id -> LeiosStore.seen_tx?(leios_store, tx_id) end
              else
                fn _ -> false end
              end

            case apply_replay_block(
                   bbody,
                   dw,
                   st2,
                   ctx,
                   leios_store,
                   &fetch_needed_utxos(store, &1),
                   seen_fn
                 ) do
              {:ok, next_ls, fetched, eb_ids} ->
                clean_ls = %{next_ls | utxo: %{}}
                {dels, ins} = compute_utxo_delta(fetched, next_ls.utxo)
                next_tip = %{slot: dw.slot, block_no: dw.block_no, hash: dw.hash}
                final_step? = idx == last_idx

                step_puts =
                  [{@extra_praos_state, :erlang.term_to_binary(chain2.praos_state)}]
                  |> maybe_prepend_checkpoint_puts(
                    final_step?,
                    clean_ls,
                    next_tip,
                    chain2.praos_state
                  )
                  |> maybe_prepend_epoch_puts(
                    final_step? or clean_ls.epoch != cur_ls.epoch,
                    clean_ls.snapshots,
                    pds1
                  )
                  |> maybe_prepend_era_bounds(next_clock, cur_clock)

                case LedgerStore.apply_block(
                       store,
                       next_tip,
                       %{
                         utxo_deletes: avvm_deletes ++ dels,
                         utxo_inserts: ins,
                         extra_puts: step_puts,
                         epoch: clean_ls.epoch
                       },
                       sync: final_step?
                     )
                     |> check_storage_write(:apply_block, store.path) do
                  :ok ->
                    persist_leios_block_effects(
                      leios_store,
                      dw.slot,
                      dw.hash,
                      bbody,
                      eb_ids
                    )

                    next_vl =
                      Map.put(acc_vl, dw.hash, %{
                        tip: next_tip,
                        ledger_state: clean_ls,
                        praos_state: chain2.praos_state,
                        pool_distrs: pds1
                      })

                    next_ps_map = Map.put(acc_ps, dw.hash, chain2.praos_state)

                    {:cont,
                     {:ok,
                      {next_tip, clean_ls, chain2.praos_state, pds1, next_vl, next_ps_map,
                       next_clock, next_eh}}}

                  {:error, _} = err ->
                    {:halt, err}
                end

              {:error, reason} ->
                {:halt, {:error, reason}}
            end
          else
            {:error, reason} -> {:halt, {:error, reason}}
          end
        else
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end
    )
    |> case do
      {:ok, {t, ls, ps, pds, vl, psm, _clk, _eh}} -> {:ok, {t, ls, ps, pds, vl, psm}}
      other -> other
    end
  end

  defp bootstrap_fresh(store, config, opts) do
    case config.snapshot_dir do
      nil ->
        effective_genesis_dir =
          cond do
            is_binary(config.genesis_dir) ->
              config.genesis_dir

            config.network in [:devnet, :dijkstra] and is_binary(config.config_dir) and
                File.regular?(
                  DevnetGenesis.resolve_genesis_path(
                    config.config_dir,
                    config.config_json,
                    "ShelleyGenesisFile",
                    "shelley-genesis.json"
                  )
                ) ->
              config.config_dir

            true ->
              nil
          end

        case effective_genesis_dir do
          nil ->
            bootstrap_from_opts_or_origin(store, config, opts)

          genesis_dir when is_binary(genesis_dir) ->
            if Keyword.has_key?(opts, :initial_ledger_state) do
              bootstrap_from_opts_or_origin(store, config, opts)
            else
              with {:ok, gen} <-
                     DevnetGenesis.load(genesis_dir,
                       k: config.k,
                       network_magic: config.network_magic,
                       forging?: config.forge != nil,
                       config_json: config.config_json,
                       max_major_pv: config.clock.max_major_pv
                     ) do
                clock = if config.network == :dijkstra, do: config.clock, else: gen.clock

                rupd_offset =
                  if config.network == :devnet,
                    do: TonicNode.Config.default_rupd_offset(config.network, clock),
                    else: config.rupd_offset

                next_cfg = %{
                  config
                  | clock: clock,
                    era_history: TonicNode.Config.build_era_history(clock),
                    rupd_offset: rupd_offset
                }

                gen_opts =
                  opts
                  |> Keyword.put(:initial_ledger_state, gen.ledger_state)
                  |> Keyword.put(:initial_praos_state, gen.praos_state)
                  |> Keyword.put(:initial_pool_distrs, gen.pool_distrs)
                  |> Keyword.put(:initial_utxos, gen.utxos)

                bootstrap_from_opts_or_origin(store, next_cfg, gen_opts)
              end
            end
        end

      snap_dir ->
        Log.info("chain_db", "importing_snapshot", %{snapshot_dir: snap_dir})

        net_params = network_state_params(config, config.clock)

        with :ok <- verify_snapshot_if_required(snap_dir, config),
             {:ok, import_stats} <-
               Snapshot.import_snapshot(store, snap_dir,
                 batch_size: 16_384,
                 wipe: true,
                 verify_meta: Keyword.get(opts, :verify_meta, true),
                 defer_commit: true,
                 return_decoded_root: true
               ),
             {:ok, extracted} <-
               SnapshotUtil.extract_praos_and_bounds_from_root(import_stats.decoded_root),
             {:ok, clock} <- SlotClock.with_era_bounds(config.clock, extracted.era_bounds),
             final_params = network_state_params(config, clock),
             {:ok, loaded} <-
               Ledger.SnapshotLoader.load_from_root(
                 import_stats.decoded_root,
                 snap_dir,
                 import_stats.tip,
                 network_id: config.network_id,
                 slots_per_epoch: final_params.slots_per_epoch || net_params.slots_per_epoch,
                 active_slot_coeff: final_params.active_slot_coeff,
                 max_lovelace_supply: final_params.max_lovelace_supply
               ) do
          ledger_state =
            %{loaded.state | utxo: %{}}
            |> sync_network_state_params(config, clock, false)

          pool_distrs = SnapshotUtil.pool_distrs_from_ledger_state(ledger_state)
          stripped_ls = %{ledger_state | utxo: %{}, snapshots: %{}}

          imm_entry = %{
            tip: import_stats.tip,
            ledger_state: stripped_ls,
            snapshots: ledger_state.snapshots,
            praos_state: extracted.praos_state,
            pool_distrs: pool_distrs
          }

          extra_puts =
            checkpoint_extra_puts(
              ledger_state,
              import_stats.tip,
              extracted.praos_state,
              pool_distrs,
              true
            ) ++
              [
                {@extra_era_bounds, :erlang.term_to_binary(extracted.era_bounds)},
                {@extra_snapshot_tip, :erlang.term_to_binary(import_stats.tip)}
                | imm_entry_extra_puts(imm_entry)
              ]

          with :ok <-
                 LedgerStore.commit_import(
                   store,
                   Map.put(import_stats.commit_meta, :extra_puts, extra_puts)
                 )
                 |> check_storage_write(:commit_import, store.path) do
            _ = File.write(Path.join(store.path, ".import_complete"), "ok\n")

            Log.info("chain_db", "snapshot_imported", %{
              tip_slot: import_stats.tip.slot,
              tip_block_no: import_stats.tip.block_no,
              epoch: import_stats.epoch,
              utxo_count: import_stats.utxo_count
            })

            {:ok,
             %{
               clock: clock,
               era_history: TonicNode.Config.build_era_history(clock),
               tip: import_stats.tip,
               snapshot_tip: import_stats.tip,
               ledger_state: ledger_state,
               praos_state: extracted.praos_state,
               pool_distrs: pool_distrs,
               imm_tip_entry: imm_entry
             }}
          end
        end
    end
  end

  defp verify_snapshot_if_required(snap_dir, config) do
    cond do
      config.allow_unverified_snapshot == true ->
        :ok

      config.network not in [:mainnet, :preview, :preprod] ->
        :ok

      true ->
        with {:ok, mcfg} <- Storage.Mithril.network_config(config.network),
             :ok <-
               Storage.Mithril.verify_cached_snapshot(snap_dir, mcfg.ancillary_vkey,
                 expected_network: config.network,
                 require_provenance: true
               ) do
          :ok
        else
          {:error, reason} -> {:error, {:unverified_snapshot, reason}}
        end
    end
  end

  defp bootstrap_from_opts_or_origin(store, config, opts) do
    has_initial_opt? =
      Keyword.has_key?(opts, :initial_ledger_state) or
        Keyword.has_key?(opts, :initial_utxos) or
        Keyword.has_key?(opts, :initial_tip) or
        Keyword.get(opts, :allow_empty_origin, false) == true

    cond do
      config.network in [:mainnet, :preprod, :preview, :sanchonet] and not has_initial_opt? ->
        if is_binary(config.config_path) or is_binary(config.genesis_dir) do
          with {:ok, gen} <- PublicGenesis.load(config) do
            gen_opts =
              opts
              |> Keyword.put(:initial_ledger_state, gen.ledger_state)
              |> Keyword.put(:initial_praos_state, gen.praos_state)
              |> Keyword.put(:initial_pool_distrs, gen.pool_distrs)
              |> Keyword.put(:initial_utxos, gen.utxos)
              |> Keyword.put(:initial_byron_state, gen.byron_state)
              |> Keyword.put(:initial_byron_pbft, gen.byron_pbft)
              |> Keyword.put(:initial_genesis_bundle, gen.genesis_bundle)

            do_bootstrap_from_opts_or_origin(store, config, gen_opts)
          end
        else
          {:error, {:snapshot_required_for_public_network, config.network}}
        end

      config.network == :musashi and not has_initial_opt? ->
        {:error, {:snapshot_required_for_public_network, config.network}}

      true ->
        do_bootstrap_from_opts_or_origin(store, config, opts)
    end
  end

  defp do_bootstrap_from_opts_or_origin(store, config, opts) do
    init_tip = Keyword.get(opts, :initial_tip, :origin)
    init_utxos = Keyword.get(opts, :initial_utxos, %{})
    init_byron_state = Keyword.get(opts, :initial_byron_state)
    init_byron_pbft = Keyword.get(opts, :initial_byron_pbft)
    init_genesis_bundle = Keyword.get(opts, :initial_genesis_bundle)

    init_ls =
      Keyword.get_lazy(opts, :initial_ledger_state, fn ->
        params = network_state_params(config, config.clock)

        State.new(
          network_id: config.network_id,
          slots_per_epoch: params.slots_per_epoch,
          active_slot_coeff: params.active_slot_coeff,
          max_lovelace_supply: params.max_lovelace_supply
        )
      end)

    init_ps = Keyword.get_lazy(opts, :initial_praos_state, &default_praos_state/0)
    pool_distrs = Keyword.get_lazy(opts, :initial_pool_distrs, fn -> %{} end)

    clean_ls = %{init_ls | utxo: %{}}
    stripped_ls = %{clean_ls | snapshots: %{}}

    imm_entry = %{
      tip: init_tip,
      ledger_state: stripped_ls,
      snapshots: clean_ls.snapshots,
      praos_state: init_ps,
      pool_distrs: pool_distrs
    }

    extra_genesis_puts =
      byron_extra_puts(init_byron_state, init_byron_pbft, init_genesis_bundle)

    with :ok <-
           LedgerStore.begin_import(store)
           |> check_storage_write(:begin_import, store.path),
         :ok <-
           (if map_size(init_utxos) > 0 do
              entries =
                Enum.map(init_utxos, fn {tx_in, out} ->
                  norm_out = ensure_address_raw(out)
                  {StoreAccess.encode_tx_in_key(tx_in), MemPackTxOut.encode(norm_out)}
                end)

              LedgerStore.bulk_put_utxos(store, entries, sync: true)
              |> check_storage_write(:bulk_put_utxos, store.path)
            else
              :ok
            end),
         commit_meta = %{
           tip: if(init_tip == :origin, do: nil, else: init_tip),
           epoch: init_ls.epoch,
           account: %{treasury: init_ls.treasury, reserves: init_ls.reserves},
           extra_puts:
             checkpoint_extra_puts(clean_ls, init_tip, init_ps, pool_distrs, true) ++
               [{@extra_snapshot_tip, :erlang.term_to_binary(init_tip)}] ++
               extra_genesis_puts ++ imm_entry_extra_puts(imm_entry)
         },
         :ok <-
           LedgerStore.commit_import(store, commit_meta)
           |> check_storage_write(:commit_import, store.path) do
      {:ok,
       %{
         clock: config.clock,
         era_history: config.era_history,
         tip: init_tip,
         snapshot_tip: init_tip,
         ledger_state: clean_ls,
         praos_state: init_ps,
         pool_distrs: pool_distrs,
         byron_state: init_byron_state,
         byron_pbft: init_byron_pbft,
         genesis_bundle: init_genesis_bundle,
         imm_tip_entry: imm_entry
       }}
    end
  end

  defp rebuild_chain_selection(
         clock,
         :origin,
         praos_state,
         _imm,
         _vol,
         _snap_tip,
         _praos_by_hash,
         _anchor_praos_state
       ) do
    ChainSelection.new(clock, :origin, praos_state)
  end

  defp rebuild_chain_selection(
         clock,
         tip,
         praos_state,
         imm,
         vol,
         snap_tip,
         praos_by_hash,
         anchor_praos_state
       ) do
    anchor = current_anchor_hash(imm, snap_tip)

    case Volatile.chain_to_tip(vol, tip.hash, anchor) do
      {:ok, []} ->
        ChainSelection.new(clock, tip, praos_state)

      {:ok, vol_infos} ->
        start_ps = anchor_praos_state || Map.get(praos_by_hash, anchor)

        {rev_entries, _} =
          Enum.reduce(vol_infos, {[], start_ps}, fn info, {acc, cur_ps} ->
            hdr =
              case Volatile.get_block(vol, info.hash) do
                {:ok, bytes, _} ->
                  case Consensus.decode_block_header(bytes) do
                    {:ok, decoded_hdr, _} -> decoded_hdr
                    _ -> nil
                  end

                _ ->
                  nil
              end

            cached_ps = Map.get(praos_by_hash, info.hash)

            entry_ps =
              cond do
                cached_ps != nil and praos_matches_tip?(cached_ps, info) ->
                  cached_ps

                cur_ps != nil and hdr != nil ->
                  step_praos_state(cur_ps, hdr, clock)

                true ->
                  nil
              end

            entry_tip =
              case hdr do
                nil ->
                  %{slot: info.slot, block_no: info.block_no, hash: info.hash}

                decoded_hdr ->
                  {_hot, seq_no, _c0, _sig} = decoded_hdr.body.operational_cert
                  vrf_out = extract_vrf_output(decoded_hdr.body)

                  %{
                    slot: info.slot,
                    block_no: info.block_no,
                    hash: info.hash,
                    issuer_vkey: decoded_hdr.body.issuer_vkey,
                    ocert_seq_no: seq_no,
                    vrf_output: vrf_out,
                    consensus_era: Map.get(decoded_hdr, :consensus_era, :praos)
                  }
              end

            {[%{tip: entry_tip, praos_state: entry_ps} | acc], entry_ps}
          end)

        anchor_ps = start_ps

        anchor_entry =
          case anchor do
            :origin ->
              %{tip: :origin, praos_state: anchor_ps}

            h when snap_tip != :origin and snap_tip.hash == h ->
              %{tip: snap_tip, praos_state: anchor_ps}

            h ->
              {anchor_slot, anchor_bno} = resolve_imm_anchor_coords(imm, h)
              %{tip: %{slot: anchor_slot, block_no: anchor_bno, hash: h}, praos_state: anchor_ps}
          end

        history = Enum.take(rev_entries ++ [anchor_entry], clock.security_param + 1)

        hashes =
          MapSet.new(history, fn e -> if(e.tip == :origin, do: :origin, else: e.tip.hash) end)

        head_entry = hd(history)

        %ChainSelection{
          clock: clock,
          tip: head_entry.tip,
          praos_state: head_entry.praos_state,
          history: history,
          history_hashes: hashes
        }

      _ ->
        ChainSelection.new(clock, tip, praos_state)
    end
  end

  defp handle_add_block_raw(raw_wrapped, opts, state) do
    case do_add_block(raw_wrapped, opts, state) do
      {:ok, :duplicate, next_state} ->
        {:reply, {:ok, :duplicate, next_state.tip}, next_state}

      {:ok, status, next_state} ->
        published_state = publish_read_view(next_state)

        if published_state.tip != state.tip do
          broadcast_chain_update(published_state)

          if published_state.byron_state == nil and Keyword.get(opts, :sync_mempool, true) do
            do_sync_mempool(published_state)
          end
        end

        {:reply, {:ok, status, published_state.tip}, published_state}

      {:error, {:storage_write_failed, _op, _reason} = err} ->
        {:stop, {:shutdown, err}, {:error, err}, state}

      {:error, {:storage_inconsistent, _reason} = err} ->
        Log.error("chain_db", "storage_inconsistent_abort", %{reason: inspect(err)})
        {:stop, {:shutdown, err}, {:error, err}, state}

      {:error, {:extends_invalid_block, bad_hash}} ->
        {:reply, {:error, :extends_invalid_block}, record_invalid_block(state, bad_hash)}

      {:error, {:invalid_block, bad_hash, reason}} ->
        {:reply, {:error, reason}, record_invalid_block(state, bad_hash)}

      {:error_with_state, reason, next_state} ->
        {:reply, {:error, reason}, next_state}

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  defp do_add_block(raw_wrapped, opts, state) do
    validate_hdr? = Keyword.get(opts, :validate_header, state.config.validate_headers)

    with {:ok, decoded_wrap} <- Point.decode_wrapped_block(raw_wrapped) do
      hash = decoded_wrap.hash

      cond do
        known_invalid_block?(state, hash) ->
          {:error, :known_invalid_block}

        point_known?(state, decoded_wrap.slot, hash) ->
          maybe_adopt_known_volatile(decoded_wrap, opts, state)

        known_invalid_block?(state, decoded_wrap.prev_hash) ->
          {:error, {:extends_invalid_block, hash}}

        immutable_slot_from_view(state) > 0 and
            decoded_wrap.slot < immutable_slot_from_view(state) ->
          {:error, :below_immutable_tip}

        true ->
          if decoded_wrap.era_tag in [0, 1] do
            apply_byron_block(raw_wrapped, decoded_wrap, validate_hdr?, opts, state)
          else
            vol_meta = %{
              slot: decoded_wrap.slot,
              block_no: decoded_wrap.block_no,
              hash: hash,
              prev_hash: decoded_wrap.prev_hash || <<0::256>>,
              bytes: raw_wrapped
            }

            expected_prev = if state.tip == :origin, do: nil, else: state.tip.hash

            cond do
              decoded_wrap.prev_hash == expected_prev ->
                forward_opts = Keyword.put(opts, :vol_meta, vol_meta)

                with {:ok, consensus_hdr, body_parts} <-
                       Consensus.decode_block_header(raw_wrapped),
                     {:ok, bbody_decoded} <- Bbody.decode_block_raw(raw_wrapped),
                     {:ok, prepared_state} <-
                       maybe_byron_handoff(
                         decoded_wrap,
                         consensus_hdr,
                         body_parts,
                         validate_hdr?,
                         forward_opts,
                         state
                       ),
                     {:ok, :adopted, next_state} <-
                       apply_forward_block(
                         decoded_wrap,
                         consensus_hdr,
                         body_parts,
                         bbody_decoded,
                         forward_opts,
                         prepared_state
                       ),
                     {:ok, final_state} <- adopt_stored_successors(next_state, opts) do
                  {:ok, :adopted, final_state}
                end

              state.byron_state != nil ->
                with {:ok, consensus_hdr, body_parts} <-
                       Consensus.decode_block_header(raw_wrapped),
                     {:ok, _bbody_decoded} <- Bbody.decode_block_raw(raw_wrapped),
                     :ok <-
                       check_forward_slot_bound(
                         validate_hdr?,
                         state.clock,
                         decoded_wrap.slot,
                         opts
                       ),
                     :ok <- validate_forward_body(validate_hdr?, consensus_hdr, body_parts),
                     :ok <- check_volatile_capacity(state, decoded_wrap.prev_hash),
                     :ok <- prevalidate_stateless_orphan(validate_hdr?, consensus_hdr, state),
                     {:ok, vol2, _info} <-
                       Volatile.put_block(state.vol, vol_meta, sync: false)
                       |> check_storage_write(:volatile_put_block, state.vol.dir) do
                  {:ok, :stored_non_extending, %{state | vol: vol2}}
                end

              true ->
                with {:ok, consensus_hdr, body_parts} <-
                       Consensus.decode_block_header(raw_wrapped),
                     {:ok, _bbody_decoded} <- Bbody.decode_block_raw(raw_wrapped),
                     :ok <-
                       check_forward_slot_bound(
                         validate_hdr?,
                         state.clock,
                         decoded_wrap.slot,
                         opts
                       ),
                     :ok <- validate_forward_body(validate_hdr?, consensus_hdr, body_parts),
                     :ok <- check_volatile_capacity(state, decoded_wrap.prev_hash),
                     :ok <-
                       prevalidate_non_extending_header(
                         validate_hdr?,
                         consensus_hdr,
                         decoded_wrap,
                         opts,
                         state
                       ),
                     {:ok, vol2, _info} <-
                       Volatile.put_block(state.vol, vol_meta, sync: false)
                       |> check_storage_write(:volatile_put_block, state.vol.dir) do
                  state_with_vol = %{state | vol: vol2}

                  if in_volatile_or_history?(state_with_vol, decoded_wrap.prev_hash) do
                    try_ranked_fork_leaves(hash, opts, state_with_vol)
                  else
                    {:ok, :stored_non_extending, state_with_vol}
                  end
                end
            end
          end
      end
    end
  rescue
    e ->
      {:error, {:unexpected_block_error, Exception.message(e)}}
  end

  defp apply_byron_block(_raw_wrapped, _decoded_wrap, _validate_hdr?, _opts, %{byron_state: nil}) do
    {:error, :unexpected_byron_block}
  end

  defp apply_byron_block(raw_wrapped, decoded_wrap, validate_hdr?, opts, state) do
    with :ok <- check_forward_slot_bound(validate_hdr?, state.clock, decoded_wrap.slot, opts) do
      expected_prev =
        if state.tip == :origin, do: state.byron_pbft.last_hash, else: state.tip.hash

      vol_prev =
        if state.tip == :origin, do: <<0::256>>, else: decoded_wrap.prev_hash || <<0::256>>

      vol_meta = %{
        slot: decoded_wrap.slot,
        block_no: decoded_wrap.block_no,
        hash: decoded_wrap.hash,
        prev_hash: vol_prev,
        bytes: raw_wrapped
      }

      if decoded_wrap.prev_hash == expected_prev do
        forward_opts = Keyword.put(opts, :vol_meta, vol_meta)

        with {:ok, :adopted, next_state} <-
               apply_byron_forward(raw_wrapped, decoded_wrap, forward_opts, state),
             {:ok, final_state} <- adopt_stored_successors(next_state, opts) do
          {:ok, :adopted, final_state}
        end
      else
        orphan_vol_meta = %{vol_meta | prev_hash: decoded_wrap.prev_hash || <<0::256>>}

        with :ok <- check_volatile_capacity(state, decoded_wrap.prev_hash),
             {:ok, vol2, _info} <-
               Volatile.put_block(state.vol, orphan_vol_meta, sync: false)
               |> check_storage_write(:volatile_put_block, state.vol.dir) do
          {:ok, :stored_non_extending, %{state | vol: vol2}}
        end
      end
    end
  end

  defp apply_byron_forward(_raw_wrapped, _decoded_wrap, _opts, %{byron_state: nil}) do
    {:error, :unexpected_byron_block}
  end

  defp apply_byron_forward(raw_wrapped, decoded_wrap, opts, state) do
    validate_hdr? = Keyword.get(opts, :validate_header, state.config.validate_headers)

    with :ok <- check_forward_slot_bound(validate_hdr?, state.clock, decoded_wrap.slot, opts),
         {:ok, byron_blk} <-
           Codec.Byron.decode_wrapped_block(raw_wrapped,
             epoch_slots: state.byron_state.epoch_slots
           ),
         {:ok, next_pbft} <-
           (if validate_hdr? do
              max_hdr =
                Map.get(state.byron_state.bvd, :max_header_size, state.byron_pbft.max_header_size)

              max_blk =
                Map.get(state.byron_state.bvd, :max_block_size, state.byron_pbft.max_block_size)

              ByronPbft.validate_block(byron_blk, state.byron_pbft,
                max_header_size: max_hdr,
                max_block_size: max_blk
              )
            else
              {:ok, state.byron_pbft}
            end),
         {:ok, next_bs} <- ByronRules.apply_block(byron_blk, state.byron_state) do
      new_tip = %{
        slot: decoded_wrap.slot,
        block_no: decoded_wrap.block_no,
        hash: decoded_wrap.hash
      }

      next_ls = %{state.ledger_state | epoch: next_bs.epoch}
      epoch_changed? = next_ls.epoch != state.ledger_state.epoch

      checkpoint? =
        epoch_changed? or Keyword.get(opts, :checkpoint, false) or
          state.blocks_since_ckpt + 1 >= state.checkpoint_interval

      sync_write? = Keyword.get(opts, :sync, checkpoint?) or checkpoint?

      extra_puts =
        if checkpoint? do
          byron_checkpoint_puts(next_ls, new_tip, next_bs, next_pbft)
        else
          []
        end

      next_entry = %{tip: new_tip, praos_state: state.chain.praos_state}

      next_history =
        Enum.take([next_entry | state.chain.history], state.chain.clock.security_param + 1)

      next_hashes = MapSet.new(next_history, &tip_map_key(&1.tip))
      chain2 = %{state.chain | tip: new_tip, history: next_history, history_hashes: next_hashes}

      all_vol_ledgers =
        Map.put(state.volatile_ledgers, new_tip.hash, %{
          tip: new_tip,
          ledger_state: next_ls,
          praos_state: chain2.praos_state,
          pool_distrs: state.pool_distrs
        })

      promote_mode = Keyword.get(opts, :promote_immutable, true)
      imm_persist = imm_persist_opts(state)

      with {:ok, vol2} <-
             maybe_put_volatile(state.vol, Keyword.get(opts, :vol_meta), sync_write?),
           :ok <-
             LedgerStore.apply_block(
               state.store,
               new_tip,
               %{
                 utxo_deletes: [],
                 utxo_inserts: [],
                 extra_puts: extra_puts,
                 epoch: next_ls.epoch
               },
               sync: sync_write?
             )
             |> check_storage_write(:apply_block, state.store.path),
           {:ok, vol3, imm2, next_imm_tip_entry, next_imm_since, next_imm_ep, next_imm_overlay} <-
             (if promote_mode == true do
                maybe_promote_immutable(
                  vol2,
                  state.imm,
                  state.imm_by_slot,
                  state.imm_by_hash,
                  new_tip.hash,
                  state.snapshot_tip,
                  state.config.k,
                  state.store,
                  all_vol_ledgers,
                  state.imm_tip_entry,
                  state.clock,
                  state.era_history,
                  state.config,
                  imm_persist,
                  new_tip,
                  state.imm_overlay,
                  state.leios_store
                )
              else
                {:ok, vol2, state.imm, state.imm_tip_entry, state.imm_blocks_since_persist,
                 state.imm_persisted_epoch, state.imm_overlay}
              end) do
        pruned_vol_ledgers = Map.take(all_vol_ledgers, MapSet.to_list(chain2.history_hashes))
        tx_count = length(Map.get(byron_blk, :txs, []))

        next_state = %{
          state
          | vol: vol3,
            imm: imm2,
            chain: chain2,
            tip: new_tip,
            imm_tip_entry: next_imm_tip_entry,
            imm_overlay: next_imm_overlay,
            imm_blocks_since_persist: next_imm_since,
            imm_persisted_epoch: next_imm_ep,
            ledger_state: next_ls,
            byron_state: next_bs,
            byron_pbft: next_pbft,
            volatile_ledgers: pruned_vol_ledgers,
            forge_ctx_cache: %{},
            blocks_since_ckpt: if(checkpoint?, do: 0, else: state.blocks_since_ckpt + 1)
        }

        Metrics.inc_counter(state.metrics, :tonic_blocks_applied_total, 1)
        Metrics.inc_counter(state.metrics, :tonic_txs_applied_total, tx_count)
        update_tip_metrics(next_state)
        if promote_mode == :async, do: send(self(), :promote_immutable)
        {:ok, :adopted, next_state}
      end
    end
  end

  defp maybe_byron_handoff(
         _decoded_wrap,
         _consensus_hdr,
         _body_parts,
         _validate_hdr?,
         _opts,
         %{byron_state: nil} = state
       ) do
    {:ok, state}
  end

  defp maybe_byron_handoff(
         decoded_wrap,
         consensus_hdr,
         body_parts,
         validate_hdr?,
         opts,
         %{byron_state: bs, genesis_bundle: bundle} = state
       )
       when is_map(bundle) do
    slot = decoded_wrap.slot
    slot_epoch = SlotClock.slot_to_epoch(state.clock, slot)
    byron_ep = ByronUpdate.apply_epoch_boundary(bs, slot_epoch)

    with {:ok, handoff_ls} <-
           State.from_byron_handoff(byron_ep, bundle.shelley_json,
             alonzo_genesis: bundle.alonzo_json,
             conway_genesis: bundle.conway_json
           ) do
      clean_ls = %{handoff_ls | utxo: %{}}
      init_nonce = {:nonce, Crypto.blake2b_256(bundle.shelley_raw)}

      init_ps = %PraosState{
        last_slot: :origin,
        ocert_counters: %{},
        evolving_nonce: init_nonce,
        candidate_nonce: init_nonce,
        epoch_nonce: init_nonce,
        previous_epoch_nonce: :neutral,
        lab_nonce: :neutral,
        last_epoch_block_nonce: :neutral
      }

      pds = SnapshotUtil.pool_distrs_from_ledger_state(clean_ls)
      chain2 = %{state.chain | praos_state: init_ps}

      vol_ledgers =
        Map.put(state.volatile_ledgers, tip_map_key(state.tip), %{
          tip: state.tip,
          ledger_state: clean_ls,
          praos_state: init_ps,
          pool_distrs: pds
        })

      candidate_state = %{
        state
        | chain: chain2,
          ledger_state: clean_ls,
          pool_distrs: pds,
          byron_state: nil,
          byron_pbft: nil,
          volatile_ledgers: vol_ledgers
      }

      with :ok <-
             validate_byron_handoff_header(
               validate_hdr?,
               slot,
               consensus_hdr,
               body_parts,
               opts,
               candidate_state
             ) do
        utxo_entries =
          Enum.map(handoff_ls.utxo, fn {tx_in, out} ->
            norm_out = ensure_address_raw(out)
            {StoreAccess.encode_tx_in_key(tx_in), MemPackTxOut.encode(norm_out)}
          end)

        with :ok <-
               (if utxo_entries != [] do
                  LedgerStore.bulk_put_utxos(state.store, utxo_entries, sync: true)
                  |> check_storage_write(:bulk_put_utxos, state.store.path)
                else
                  :ok
                end),
             :ok <-
               StoreAccess.put_extra_batch(
                 state.store,
                 checkpoint_extra_puts(clean_ls, state.tip, init_ps, pds, true) ++
                   [
                     {@extra_byron_state, :erlang.term_to_binary(nil)},
                     {@extra_byron_pbft, :erlang.term_to_binary(nil)}
                   ],
                 sync: true
               )
               |> check_storage_write(:put_extra_batch, state.store.path) do
          {:ok, candidate_state}
        end
      end
    end
  end

  defp validate_byron_handoff_header(false, _slot, _hdr, _body_parts, _opts, _state), do: :ok

  defp validate_byron_handoff_header(true, slot, consensus_hdr, body_parts, opts, state) do
    slot_epoch = SlotClock.slot_to_epoch(state.clock, slot)

    {st1, pds1, clock1} =
      advance_epochs_distrs_and_clock(
        state.ledger_state,
        state.pool_distrs,
        slot_epoch,
        state.clock,
        state.config.dijkstra_genesis
      )

    with :ok <- check_forward_slot_bound(true, state.clock, slot, opts),
         :ok <- validate_forward_body(true, consensus_hdr, body_parts),
         {:ok, _chain2} <-
           validate_and_step_chain(
             %{state.chain | clock: clock1},
             consensus_hdr,
             body_parts,
             st1,
             pds1,
             true,
             opts
           ) do
      :ok
    end
  end

  defp check_volatile_capacity(state, prev_hash) do
    connected? = in_volatile_or_history?(state, prev_hash)

    cond do
      not connected? and count_volatile_orphans(state) >= state.max_volatile_orphans ->
        {:error, :volatile_orphan_limit}

      Volatile.count(state.vol) >= state.max_volatile_blocks ->
        {:error, :volatile_capacity_exceeded}

      true ->
        :ok
    end
  end

  defp count_volatile_orphans(state) do
    roots =
      Enum.map(state.chain.history_hashes, fn
        :origin -> <<0::256>>
        h -> h
      end)

    initial_vol = Enum.filter(roots, &Map.has_key?(state.vol.by_hash, &1))
    visited_vol = traverse_vol_reachable(roots, state.vol, MapSet.new(initial_vol))
    max(Volatile.count(state.vol) - MapSet.size(visited_vol), 0)
  end

  defp traverse_vol_reachable([], _vol, visited), do: visited

  defp traverse_vol_reachable([node | rest], vol, visited) do
    children =
      vol.successors
      |> Map.get(node, MapSet.new())
      |> Enum.reject(&MapSet.member?(visited, &1))

    next_visited = Enum.reduce(children, visited, &MapSet.put(&2, &1))
    traverse_vol_reachable(children ++ rest, vol, next_visited)
  end

  defp prevalidate_non_extending_header(false, _hdr, _dw, _opts, _state), do: :ok

  defp prevalidate_non_extending_header(true, consensus_hdr, decoded_wrap, opts, state) do
    parent_key = if decoded_wrap.prev_hash == nil, do: :origin, else: decoded_wrap.prev_hash
    slot_epoch = SlotClock.slot_to_epoch(state.clock, decoded_wrap.slot)
    now_ms = Keyword.get(opts, :now_ms, System.system_time(:millisecond))

    case Map.get(state.volatile_ledgers, parent_key) do
      %{tip: parent_tip, praos_state: parent_ps, ledger_state: parent_ls, pool_distrs: parent_pd}
      when parent_ps != nil ->
        {ls_for_slot, pd_for_slot, clock_for_slot} =
          advance_epochs_distrs_and_clock(
            parent_ls,
            parent_pd,
            slot_epoch,
            state.clock,
            state.config.dijkstra_genesis
          )

        val_opts = [
          clock: clock_for_slot,
          now_ms: now_ms,
          expected_prev: parent_tip,
          ledger_view: ledger_view_from_pp(ls_for_slot.pparams),
          max_major_pv: clock_for_slot.max_major_pv,
          gen_delegs: ls_for_slot.gen_delegs,
          d: ls_for_slot.pparams.d,
          extra_entropy: ls_for_slot.pparams.extra_entropy
        ]

        with :ok <- check_block_era(decoded_wrap.era, ls_for_slot),
             {:ok, _next_ps, _hash} <-
               validate_header_for_era(consensus_hdr, parent_ps, pd_for_slot, val_opts) do
          :ok
        end

      _ ->
        hist_entry =
          Enum.find(state.chain.history, fn e ->
            tip_map_key(e.tip) == parent_key and e.praos_state != nil
          end)

        if hist_entry != nil and Map.has_key?(state.pool_distrs, slot_epoch) do
          {ls_for_slot, _pd, clock_for_slot} =
            advance_epochs_distrs_and_clock(
              state.ledger_state,
              state.pool_distrs,
              slot_epoch,
              state.clock,
              state.config.dijkstra_genesis
            )

          val_opts = [
            clock: clock_for_slot,
            now_ms: now_ms,
            expected_prev: hist_entry.tip,
            ledger_view: ledger_view_from_pp(ls_for_slot.pparams),
            max_major_pv: clock_for_slot.max_major_pv,
            gen_delegs: ls_for_slot.gen_delegs,
            d: ls_for_slot.pparams.d,
            extra_entropy: ls_for_slot.pparams.extra_entropy
          ]

          with :ok <- check_block_era(decoded_wrap.era, ls_for_slot),
               {:ok, _next_ps, _hash} <-
                 validate_header_for_era(
                   consensus_hdr,
                   hist_entry.praos_state,
                   state.pool_distrs,
                   val_opts
                 ) do
            :ok
          end
        else
          prevalidate_stateless_orphan(true, consensus_hdr, state)
        end
    end
  end

  defp prevalidate_stateless_orphan(false, _consensus_hdr, _state), do: :ok

  defp prevalidate_stateless_orphan(true, consensus_hdr, state) do
    body = consensus_hdr.body
    slot = body.slot
    {hot_vk, seq_no, start_kes_period, ocert_sig} = body.operational_cert
    pool_id = Crypto.blake2b_224(body.issuer_vkey)

    with :ok <- check_known_issuer(pool_id, state),
         :ok <- HeaderValidator.check_kes_period(state.clock, slot, start_kes_period),
         :ok <-
           HeaderValidator.check_ocert_signature(
             body.issuer_vkey,
             hot_vk,
             seq_no,
             start_kes_period,
             ocert_sig
           ),
         :ok <-
           HeaderValidator.check_kes_signature(
             hot_vk,
             SlotClock.slot_to_kes_period(state.clock, slot) - start_kes_period,
             HeaderValidator.header_body_signable(consensus_hdr),
             consensus_hdr.body_signature
           ) do
      :ok
    end
  end

  defp prevalidate_forward_header_before_epoch(false, _consensus_hdr, _state), do: :ok

  defp prevalidate_forward_header_before_epoch(true, consensus_hdr, state) do
    body = consensus_hdr.body

    with :ok <- HeaderValidator.check_continuity(body, state.chain.tip),
         :ok <- prevalidate_stateless_orphan(true, consensus_hdr, state) do
      :ok
    end
  end

  defp check_known_issuer(pool_id, state) do
    in_distrs? =
      Enum.any?(state.pool_distrs || %{}, fn
        {^pool_id, _} -> true
        {_epoch, distr} when is_map(distr) -> Map.has_key?(distr, pool_id)
        _ -> false
      end)

    in_pools? =
      case state.ledger_state do
        %{pools: pools} when is_map(pools) -> Map.has_key?(pools, pool_id)
        _ -> false
      end

    in_gen_delegs? =
      case state.ledger_state do
        %{gen_delegs: gds} when is_map(gds) ->
          Enum.any?(gds, fn {_gk, gd} -> Map.get(gd, :delegate) == pool_id end)

        _ ->
          false
      end

    in_bundle_delegs? =
      case Map.get(state, :genesis_bundle) do
        %{shelley_json: %{"genDelegs" => gds}} when is_map(gds) ->
          Enum.any?(gds, fn {_gk, gd} ->
            case Map.get(gd, "delegate") do
              hex when is_binary(hex) ->
                case Base.decode16(hex, case: :mixed) do
                  {:ok, ^pool_id} -> true
                  _ -> false
                end

              _ ->
                false
            end
          end)

        _ ->
          false
      end

    if in_distrs? or in_pools? or in_gen_delegs? or in_bundle_delegs? do
      :ok
    else
      {:error, {:unknown_pool, pool_id}}
    end
  end

  defp known_invalid_block?(state, hash) when is_binary(hash) do
    MapSet.member?(state.invalid_blocks, hash)
  end

  defp known_invalid_block?(_state, _hash), do: false

  defp permanent_invalid_reason?({:slot_from_near_future, _}), do: false
  defp permanent_invalid_reason?(:slot_from_near_future), do: false
  defp permanent_invalid_reason?({:candidate_too_sparse, _, _, _}), do: false
  defp permanent_invalid_reason?(:fork_exceeds_security_param), do: false
  defp permanent_invalid_reason?({:rollback_exceeds_k, _, _}), do: false
  defp permanent_invalid_reason?(:rollback_exceeds_k), do: false
  defp permanent_invalid_reason?(:missing_intersection_praos_state), do: false
  defp permanent_invalid_reason?({:missing_pool_distr_for_epoch, _}), do: false
  defp permanent_invalid_reason?({:missing_leios_eb, _}), do: false
  defp permanent_invalid_reason?({:missing_leios_eb_tx, _, _}), do: false
  defp permanent_invalid_reason?({:wrong_block_era, _, _}), do: false
  defp permanent_invalid_reason?(_reason), do: true

  defp maybe_record_invalid_block(state, hash, reason) do
    if permanent_invalid_reason?(reason) do
      record_invalid_block(state, hash)
    else
      state
    end
  end

  defp record_invalid_block(state, hash) when is_binary(hash) do
    if MapSet.member?(state.invalid_blocks, hash) do
      state
    else
      next_set = MapSet.put(state.invalid_blocks, hash)
      next_q = :queue.in(hash, state.invalid_blocks_queue)

      {final_set, final_q} =
        if MapSet.size(next_set) > @max_invalid_blocks do
          case :queue.out(next_q) do
            {{:value, oldest}, trimmed_q} -> {MapSet.delete(next_set, oldest), trimmed_q}
            {:empty, trimmed_q} -> {next_set, trimmed_q}
          end
        else
          {next_set, next_q}
        end

      %{state | invalid_blocks: final_set, invalid_blocks_queue: final_q}
    end
  end

  defp record_invalid_block(state, _hash), do: state

  defp try_ranked_fork_leaves(root_hash, opts, state_with_vol) do
    leaves =
      ranked_fork_leaves(state_with_vol.vol, root_hash, state_with_vol.clock)
      |> Enum.reject(&known_invalid_block?(state_with_vol, &1.hash))

    case Enum.reduce_while(leaves, {nil, state_with_vol}, fn leaf, {best_non_switch, cur_state} ->
           case maybe_switch_fork(leaf.hash, opts, cur_state) do
             {:ok, :switched_fork, next_state} ->
               with {:ok, final_state} <- adopt_stored_successors(next_state, opts) do
                 {:halt, {:switched, {:ok, :switched_fork, final_state}}}
               else
                 err -> {:halt, {:err, err}}
               end

             {:error, {:storage_write_failed, _, _} = err} ->
               {:halt, {:err, {:error, err}}}

             {:error, {:storage_inconsistent, _} = err} ->
               {:halt, {:err, {:error, err}}}

             {:ok, _tag, next_state} = outcome ->
               {:cont, {pick_higher_priority_outcome(best_non_switch, outcome), next_state}}

             outcome ->
               {:cont, {pick_higher_priority_outcome(best_non_switch, outcome), cur_state}}
           end
         end) do
      {:switched, res} ->
        res

      {:err, err} ->
        err

      {nil, final_state} ->
        {:ok, :kept_fork, final_state}

      {{:ok, tag, _old_state}, final_state} ->
        {:ok, tag, final_state}

      {{:error, {:slot_from_near_future, _} = err}, final_state} ->
        {:error_with_state, err, final_state}

      {best_err, _final_state} ->
        best_err
    end
  end

  defp pick_higher_priority_outcome(nil, candidate), do: candidate

  defp pick_higher_priority_outcome(current, candidate) do
    if fork_outcome_priority(candidate) > fork_outcome_priority(current) do
      candidate
    else
      current
    end
  end

  defp fork_outcome_priority({:error, {:slot_from_near_future, _}}), do: 4
  defp fork_outcome_priority({:error, _}), do: 3
  defp fork_outcome_priority({:ok, :fork_invalid_reverted, _}), do: 2
  defp fork_outcome_priority({:ok, :fork_rollback_unavailable, _}), do: 1
  defp fork_outcome_priority({:ok, :kept_fork, _}), do: 0
  defp fork_outcome_priority(_), do: 0

  defp ranked_fork_leaves(vol, root_hash, _clock) do
    leaves = collect_fork_leaves(vol, root_hash)
    cands = Map.new(leaves, fn info -> {info.hash, leaf_selection_candidate(vol, info)} end)

    Enum.sort(leaves, fn l1, l2 ->
      c1 = Map.fetch!(cands, l1.hash)
      c2 = Map.fetch!(cands, l2.hash)

      case ChainSelection.compare_candidates(c1, c2) do
        :gt -> true
        :lt -> false
        :eq -> {l1.block_no, -l1.slot, l1.hash} >= {l2.block_no, -l2.slot, l2.hash}
      end
    end)
  end

  defp collect_fork_leaves(vol, hash) do
    case Volatile.successors(vol, hash) do
      [] ->
        case Volatile.get_info(vol, hash) do
          {:ok, info} -> [info]
          :not_found -> []
        end

      children ->
        Enum.flat_map(children, fn c -> collect_fork_leaves(vol, c.hash) end)
    end
  end

  defp adopt_stored_successors(state, opts) do
    parent_hash = if state.tip == :origin, do: <<0::256>>, else: state.tip.hash
    parent_slot = if state.tip == :origin, do: :origin, else: state.tip.slot

    case collect_reachable_paths(state.vol, parent_hash, parent_slot) do
      [] ->
        {:ok, state}

      paths ->
        sorted_paths = sort_descendant_paths(paths, state.vol, state.clock)

        Enum.reduce_while(sorted_paths, {:ok, state}, fn path, {:ok, cur_state} ->
          leaf = List.last(path)

          cond do
            Enum.any?(path, &known_invalid_block?(cur_state, &1.hash)) ->
              {:cont, {:ok, cur_state}}

            cur_state.tip == state.tip ->
              case apply_path_forward(path, opts, cur_state) do
                {:ok, _status, next_state} ->
                  {:cont, {:ok, next_state}}

                {:error, {:storage_write_failed, _op, _reason} = err} ->
                  {:halt, {:error, err}}

                {:error, {:storage_inconsistent, _} = err} ->
                  {:halt, {:error, err}}
              end

            true ->
              case maybe_switch_fork(leaf.hash, opts, cur_state) do
                {:ok, :switched_fork, switched_state} ->
                  {:cont, {:ok, switched_state}}

                {:ok, _, kept_state} ->
                  {:cont, {:ok, kept_state}}

                {:error, {:storage_write_failed, _op, _reason} = err} ->
                  {:halt, {:error, err}}

                {:error, {:storage_inconsistent, _} = err} ->
                  {:halt, {:error, err}}

                _ ->
                  {:cont, {:ok, cur_state}}
              end
          end
        end)
    end
  end

  defp collect_reachable_paths(vol, parent_hash, parent_slot) do
    collect_reachable_paths(vol, parent_hash, parent_slot, MapSet.new([parent_hash]))
  end

  defp collect_reachable_paths(vol, parent_hash, parent_slot, visited) do
    children =
      Volatile.successors(vol, parent_hash)
      |> Enum.filter(fn c ->
        not MapSet.member?(visited, c.hash) and
          (parent_slot == :origin or c.slot >= parent_slot)
      end)

    Enum.flat_map(children, fn c ->
      next_visited = MapSet.put(visited, c.hash)

      case collect_reachable_paths(vol, c.hash, c.slot, next_visited) do
        [] -> [[c]]
        subpaths -> Enum.map(subpaths, fn path -> [c | path] end)
      end
    end)
  end

  defp maybe_adopt_known_volatile(decoded_wrap, opts, state) do
    expected_prev =
      cond do
        state.tip != :origin ->
          state.tip.hash

        decoded_wrap.era_tag in [0, 1] and state.byron_pbft != nil ->
          state.byron_pbft.last_hash

        true ->
          nil
      end

    hash = decoded_wrap.hash
    not_tip? = state.tip == :origin or state.tip.hash != hash

    if decoded_wrap.prev_hash == expected_prev and not_tip? and
         match?({:ok, _}, Volatile.get_info(state.vol, hash)) do
      case adopt_stored_successors(state, opts) do
        {:ok, next_state} when next_state.tip != state.tip ->
          {:ok, :adopted, next_state}

        {:ok, next_state} ->
          {:ok, :duplicate, next_state}

        {:error, _} = err ->
          err
      end
    else
      {:ok, :duplicate, state}
    end
  end

  defp volatile_extends_tip?(state, hash) do
    not_tip? = state.tip == :origin or state.tip.hash != hash
    expected_prev = if state.tip == :origin, do: <<0::256>>, else: state.tip.hash

    not_tip? and
      case Volatile.get_info(state.vol, hash) do
        {:ok, info} -> info.prev_hash == expected_prev
        :not_found -> false
      end
  end

  defp sort_descendant_paths([single], _vol, _clock), do: [single]

  defp sort_descendant_paths(paths, vol, _clock) do
    cands =
      Map.new(paths, fn path ->
        leaf = List.last(path)
        {leaf.hash, leaf_selection_candidate(vol, leaf)}
      end)

    Enum.sort(paths, fn p1, p2 ->
      l1 = List.last(p1)
      l2 = List.last(p2)
      c1 = Map.fetch!(cands, l1.hash)
      c2 = Map.fetch!(cands, l2.hash)

      case ChainSelection.compare_candidates(c1, c2) do
        :gt -> true
        :lt -> false
        :eq -> {l1.block_no, -l1.slot, l1.hash} >= {l2.block_no, -l2.slot, l2.hash}
      end
    end)
  end

  defp leaf_selection_candidate(vol, info) do
    base = %{slot: info.slot, block_no: info.block_no, hash: info.hash}

    with {:ok, raw_wrapped, _} <- Volatile.get_block(vol, info.hash),
         {:ok, hdr, _} <- Consensus.decode_block_header(raw_wrapped) do
      {_hot_vk, seq_no, _c0, _sig} = hdr.body.operational_cert
      vrf_output = extract_vrf_output(hdr.body)

      Map.merge(base, %{
        issuer_vkey: hdr.body.issuer_vkey,
        ocert_seq_no: seq_no,
        vrf_output: vrf_output,
        consensus_era: Map.get(hdr, :consensus_era, :praos)
      })
    else
      _ -> base
    end
  end

  defp apply_path_forward(path, opts, state) do
    path
    |> Enum.reduce_while({:ok, :unchanged, state}, fn info, {:ok, status, cur_state} ->
      res =
        with {:ok, raw_wrapped, _} <- Volatile.get_block(cur_state.vol, info.hash),
             {:ok, dw} <- Point.decode_wrapped_block(raw_wrapped) do
          if dw.era_tag in [0, 1] do
            apply_byron_forward(raw_wrapped, dw, opts, cur_state)
          else
            validate_hdr? = Keyword.get(opts, :validate_header, cur_state.config.validate_headers)

            with {:ok, hdr, body_parts} <- Consensus.decode_block_header(raw_wrapped),
                 {:ok, bbody} <- Bbody.decode_block_raw(raw_wrapped),
                 {:ok, prepared_state} <-
                   maybe_byron_handoff(dw, hdr, body_parts, validate_hdr?, opts, cur_state) do
              apply_forward_block(dw, hdr, body_parts, bbody, opts, prepared_state)
            end
          end
        end

      case res do
        {:ok, :adopted, next_state} ->
          {:cont, {:ok, :adopted, next_state}}

        {:error, {:storage_write_failed, _op, _reason} = err} ->
          {:halt, {:error, err}}

        {:error, {:storage_inconsistent, _} = err} ->
          {:halt, {:error, err}}

        {:error, reason} ->
          {:halt, {:ok, status, maybe_record_invalid_block(cur_state, info.hash, reason)}}

        _ ->
          {:halt, {:ok, status, cur_state}}
      end
    end)
  end

  defp check_block_era(block_era, %Ledger.State{} = st) when is_atom(block_era) do
    expected_era = Ledger.State.effective_era(st)

    if block_era == expected_era do
      :ok
    else
      {:error, {:wrong_block_era, block_era, expected_era}}
    end
  end

  defp check_block_era(_block_era, _st), do: :ok

  defp apply_forward_block(decoded_wrap, consensus_hdr, body_parts, bbody_decoded, opts, state) do
    validate_hdr? = Keyword.get(opts, :validate_header, state.config.validate_headers)
    slot = decoded_wrap.slot
    block_no = decoded_wrap.block_no
    hash = decoded_wrap.hash

    with :ok <- check_forward_slot_bound(validate_hdr?, state.clock, slot, opts),
         :ok <-
           check_forecast_range(
             validate_hdr? and Keyword.get(opts, :enforce_forecast_horizon, false),
             state.chain.tip,
             slot,
             state.clock
           ),
         :ok <- validate_forward_body(validate_hdr?, consensus_hdr, body_parts),
         :ok <- prevalidate_forward_header_before_epoch(validate_hdr?, consensus_hdr, state),
         slot_epoch = SlotClock.slot_to_epoch(state.clock, slot),
         {st1, pool_distrs1, clock1} =
           advance_epochs_distrs_and_clock(
             state.ledger_state,
             state.pool_distrs,
             slot_epoch,
             state.clock,
             state.config.dijkstra_genesis
           ),
         :ok <- check_block_era(decoded_wrap.era, st1),
         avvm_deletes = compute_avvm_deletes(state.ledger_state, st1),
         era_history1 =
           if(clock1 == state.clock,
             do: state.era_history,
             else: TonicNode.Config.build_era_history(clock1)
           ),
         chain1 = %{state.chain | clock: clock1},
         resolved_ann =
           resolve_eb_announcement(
             st1,
             state.leios_store,
             decoded_wrap.prev_hash,
             state.chain.tip
           ),
         :ok <-
           check_leios_cert_timing(
             validate_hdr?,
             bbody_decoded,
             resolved_ann,
             slot,
             clock1,
             st1.pparams.leios,
             state.config
           ),
         {:ok, chain2} <-
           validate_and_step_chain(
             chain1,
             consensus_hdr,
             body_parts,
             st1,
             pool_distrs1,
             validate_hdr?,
             opts
           ),
         st2 = maybe_compute_rupd(st1, clock1, slot, state.config.rupd_offset),
         {:ok, {comm, comm_seats}} <-
           build_leios_committee(
             st2.leios_set_seats,
             state.leios_committee,
             state.leios_committee_seats
           ),
         :ok <-
           verify_leios_cert(
             validate_hdr?,
             bbody_decoded,
             resolved_ann,
             slot,
             clock1,
             st2.pparams.leios,
             comm,
             state.config
           ),
         {:ok, clean_ledger, utxo_deletes, utxo_inserts, tip_undo, eb_applied_ids, eb_applied?} <-
           apply_or_reuse_bbody(
             bbody_decoded,
             decoded_wrap,
             st2,
             slot,
             %{state | clock: clock1, era_history: era_history1},
             opts
           ) do
      new_tip = %{slot: slot, block_no: block_no, hash: hash}
      epoch_changed? = clean_ledger.epoch != state.ledger_state.epoch

      checkpoint? =
        epoch_changed? or
          Keyword.get(opts, :checkpoint, false) or
          state.blocks_since_ckpt + 1 >= state.checkpoint_interval

      extra_puts =
        [{@extra_praos_state, :erlang.term_to_binary(chain2.praos_state)}]
        |> maybe_prepend_checkpoint_puts(checkpoint?, clean_ledger, new_tip, chain2.praos_state)
        |> maybe_prepend_epoch_puts(epoch_changed?, clean_ledger.snapshots, pool_distrs1)
        |> maybe_prepend_era_bounds(clock1, state.clock)

      all_vol_ledgers =
        Map.put(state.volatile_ledgers, hash, %{
          tip: new_tip,
          ledger_state: clean_ledger,
          praos_state: chain2.praos_state,
          pool_distrs: pool_distrs1
        })

      promote_mode = Keyword.get(opts, :promote_immutable, true)
      imm_persist = imm_persist_opts(state)

      imm_overlay_after_tip =
        advance_imm_overlay_for_tip(state.imm_overlay, state.tip, new_tip, tip_undo)

      sync_write? = Keyword.get(opts, :sync, checkpoint?) or checkpoint?

      with {:ok, vol_after_put} <-
             maybe_put_volatile(state.vol, Keyword.get(opts, :vol_meta), sync_write?),
           state = %{state | vol: vol_after_put},
           :ok <-
             LedgerStore.apply_block(
               state.store,
               new_tip,
               %{
                 utxo_deletes: avvm_deletes ++ utxo_deletes,
                 utxo_inserts: utxo_inserts,
                 extra_puts: extra_puts,
                 epoch: clean_ls_epoch(clean_ledger)
               },
               sync: sync_write?
             )
             |> check_storage_write(:apply_block, state.store.path),
           {:ok, vol3, imm2, next_imm_tip_entry, next_imm_since, next_imm_ep, next_imm_overlay} <-
             (if promote_mode == true do
                maybe_promote_immutable(
                  state.vol,
                  state.imm,
                  state.imm_by_slot,
                  state.imm_by_hash,
                  new_tip.hash,
                  state.snapshot_tip,
                  state.config.k,
                  state.store,
                  all_vol_ledgers,
                  state.imm_tip_entry,
                  clock1,
                  era_history1,
                  state.config,
                  imm_persist,
                  new_tip,
                  imm_overlay_after_tip,
                  state.leios_store
                )
              else
                {:ok, state.vol, state.imm, state.imm_tip_entry, state.imm_blocks_since_persist,
                 state.imm_persisted_epoch, imm_overlay_after_tip}
              end),
           {:ok, {next_comm, next_comm_seats}} <-
             build_leios_committee(clean_ledger.leios_set_seats, comm, comm_seats) do
        pruned_vol_ledgers = Map.take(all_vol_ledgers, MapSet.to_list(chain2.history_hashes))
        pruned_pds = prune_pool_distrs(pool_distrs1, clean_ledger.epoch)

        persist_leios_block_effects(
          state.leios_store,
          slot,
          hash,
          bbody_decoded,
          eb_applied_ids
        )

        next_state = %{
          state
          | vol: vol3,
            imm: imm2,
            chain: chain2,
            clock: clock1,
            era_history: era_history1,
            tip: new_tip,
            imm_tip_entry: next_imm_tip_entry,
            imm_overlay: next_imm_overlay,
            imm_blocks_since_persist: next_imm_since,
            imm_persisted_epoch: next_imm_ep,
            leios_committee: next_comm,
            leios_committee_seats: next_comm_seats,
            ledger_state: clean_ledger,
            pool_distrs: pruned_pds,
            volatile_ledgers: pruned_vol_ledgers,
            tip_utxo_undo: tip_undo,
            forge_ctx_cache: %{},
            blocks_since_ckpt: if(checkpoint?, do: 0, else: state.blocks_since_ckpt + 1)
        }

        Metrics.inc_counter(state.metrics, :tonic_blocks_applied_total, 1)

        Metrics.inc_counter(
          state.metrics,
          :tonic_txs_applied_total,
          length(bbody_decoded.txs) + length(eb_applied_ids)
        )

        if validate_hdr? and Map.get(bbody_decoded, :leios_cert) != nil do
          Metrics.inc_counter(state.metrics, :tonic_leios_certs_verified_total, 1)
        end

        if eb_applied? do
          Metrics.inc_counter(state.metrics, :tonic_leios_ebs_applied_total, 1)
        end

        update_tip_metrics(next_state)
        if promote_mode == :async, do: send(self(), :promote_immutable)
        {:ok, :adopted, next_state}
      end
    end
  end

  defp apply_or_reuse_bbody(bbody_decoded, decoded_wrap, st2, slot, state, opts) do
    case Keyword.get(opts, :prevalidated) do
      %{
        header_hash: hdr_hash,
        base_tip: base_tip,
        base_epoch: base_epoch,
        next_ledger: next_ledger,
        initial_fetched: initial_fetched,
        final_utxo: final_utxo
      }
      when hdr_hash == bbody_decoded.header_hash and base_tip == state.tip and
             base_epoch == st2.epoch ->
        {utxo_deletes, utxo_inserts} = compute_utxo_delta(initial_fetched, final_utxo)
        undo = compute_utxo_undo(initial_fetched, final_utxo, hdr_hash)

        clean_pre =
          %{next_ledger | utxo: %{}, snapshots: st2.snapshots}
          |> strip_in_memory_leios_seen(state.leios_store)

        {:ok, clean_pre, utxo_deletes, utxo_inserts, undo, [], false}

      _ ->
        resolved_ann =
          resolve_eb_announcement(st2, state.leios_store, decoded_wrap.prev_hash, state.tip)

        with {:ok, eb_txs, eb_present?, eb_slot} <-
               load_certified_eb_txs(
                 state.leios_store,
                 resolved_ann,
                 st2.last_eb_announcement,
                 bbody_decoded,
                 st2.pparams.leios
               ) do
          all_txs = eb_txs ++ bbody_decoded.txs
          fetched_utxos = fetch_needed_utxos(state.store, all_txs)

          ctx =
            build_block_ctx(
              slot,
              state.tip,
              st2,
              state.clock,
              state.config.network_id,
              state.era_history
            )

          seen_fn =
            if state.leios_store != nil do
              fn tx_id -> LeiosStore.seen_tx?(state.leios_store, tx_id) end
            else
              fn _ -> false end
            end

          with {:ok, st_after_eb, eb_applied_ids} <-
                 apply_loaded_eb_txs(
                   eb_txs,
                   %{st2 | utxo: fetched_utxos},
                   eb_block_ctx(ctx, eb_slot),
                   seen_fn,
                   state.leios_store == nil,
                   eb_present?
                 ),
               {:ok, next_ledger} <- Bbody.apply_block(bbody_decoded, st_after_eb, ctx) do
            {utxo_deletes, utxo_inserts} = compute_utxo_delta(fetched_utxos, next_ledger.utxo)
            undo = compute_utxo_undo(fetched_utxos, next_ledger.utxo, bbody_decoded.header_hash)
            clean_next = strip_in_memory_leios_seen(%{next_ledger | utxo: %{}}, state.leios_store)

            {:ok, clean_next, utxo_deletes, utxo_inserts, undo, eb_applied_ids, eb_present?}
          end
        end
    end
  end

  defp maybe_open_leios_store_early(leios_dir, config) do
    if TonicNode.Config.dijkstra_enabled?(config) or File.dir?(leios_dir) do
      LeiosStore.open(leios_dir)
    else
      {:ok, nil}
    end
  end

  defp ensure_leios_store(nil, leios_dir, config, ledger_state) do
    maybe_open_leios_store(leios_dir, config, ledger_state)
  end

  defp ensure_leios_store(leios_store, _leios_dir, _config, _ledger_state) do
    {:ok, leios_store}
  end

  defp maybe_open_leios_store(leios_dir, config, ledger_state) do
    if TonicNode.Config.dijkstra_enabled?(config) or ledger_state.era == :dijkstra do
      LeiosStore.open(leios_dir)
    else
      {:ok, nil}
    end
  end

  defp apply_replay_block(
         bbody,
         dw,
         st2,
         ctx,
         leios_store,
         fetch_fn,
         seen_fn \\ nil
       ) do
    resolved_ann = resolve_eb_announcement(st2, leios_store, dw.prev_hash, :origin)

    effective_seen_fn =
      cond do
        is_function(seen_fn, 1) ->
          seen_fn

        leios_store != nil ->
          fn tx_id -> LeiosStore.seen_before_slot?(leios_store, tx_id, dw.slot) end

        true ->
          fn _ -> false end
      end

    with {:ok, eb_txs, eb_present?, eb_slot} <-
           load_certified_eb_txs(
             leios_store,
             resolved_ann,
             st2.last_eb_announcement,
             bbody,
             st2.pparams.leios
           ),
         fetched = fetch_fn.(eb_txs ++ bbody.txs),
         {:ok, st_after_eb, eb_ids} <-
           apply_loaded_eb_txs(
             eb_txs,
             %{st2 | utxo: fetched},
             eb_block_ctx(ctx, eb_slot),
             effective_seen_fn,
             leios_store == nil,
             eb_present?
           ),
         {:ok, next_ls} <- Bbody.apply_block(bbody, st_after_eb, ctx) do
      {:ok, strip_in_memory_leios_seen(next_ls, leios_store), fetched, eb_ids}
    end
  end

  defp rollback_leios_seen(nil, _ckpt_tip), do: :ok

  defp rollback_leios_seen(leios_store, ckpt_tip) do
    rb_slot = if ckpt_tip == :origin, do: 0, else: ckpt_tip.slot
    LeiosStore.rollback_seen(leios_store, rb_slot)
  end

  defp eb_block_ctx(ctx, eb_slot) when is_integer(eb_slot) and eb_slot >= 0 do
    %{ctx | slot: eb_slot}
  end

  defp eb_block_ctx(ctx, _eb_slot), do: ctx

  defp build_leios_committee(nil, cached_comm, cached_seats),
    do: {:ok, {cached_comm, cached_seats}}

  defp build_leios_committee([], cached_comm, cached_seats),
    do: {:ok, {cached_comm, cached_seats}}

  defp build_leios_committee(seats, cached_comm, cached_seats)
       when is_list(seats) and seats == cached_seats and cached_comm != nil do
    {:ok, {cached_comm, cached_seats}}
  end

  defp build_leios_committee(seats, _cached_comm, _cached_seats) when is_list(seats) do
    case Committee.from_seats(seats) do
      {:ok, comm} -> {:ok, {comm, seats}}
      {:error, _} = err -> err
    end
  end

  defp build_leios_committee(other, _cached_comm, _cached_seats),
    do: {:error, {:invalid_leios_seats, other}}

  defp resolve_eb_announcement(ledger_state, leios_store, prev_hash, tip) do
    case Map.get(ledger_state, :last_eb_announcement) do
      %{block_header_hash: ann_hash, slot: ann_slot} = ann
      when is_binary(ann_hash) and is_integer(ann_slot) ->
        ann

      _ ->
        ann_res =
          if leios_store != nil and is_binary(prev_hash) do
            LeiosStore.get_announcement(leios_store, prev_hash)
          else
            :not_found
          end

        case ann_res do
          {:ok, %{eb_hash: eb_hash, slot: ann_slot} = store_ann} when is_integer(ann_slot) ->
            %{
              eb_hash: eb_hash,
              eb_size: Map.get(store_ann, :size, 0),
              slot: ann_slot,
              block_header_hash: prev_hash,
              eb_is_applied: true
            }

          _ ->
            %{
              slot: if(tip == :origin, do: :origin, else: tip.slot),
              block_header_hash: prev_hash
            }
        end
    end
  end

  defp check_leios_cert_timing(false, _bbody, _ann, _slot, _clock, _pp_leios, _config), do: :ok

  defp check_leios_cert_timing(true, %{leios_cert: nil}, _ann, _slot, _clock, _pp_leios, _config),
    do: :ok

  defp check_leios_cert_timing(true, %{leios_cert: cert}, ann, slot, clock, pp_leios, config)
       when cert != nil do
    if is_binary(Map.get(ann, :eb_hash)) do
      leios_params = CertTiming.merge_params(config.leios_params, pp_leios)
      CertTiming.check_certifiable(clock, leios_params, ann.slot, slot)
    else
      {:error, :leios_cert_without_eb_announcement}
    end
  end

  defp check_leios_cert_timing(true, _bbody, _ann, _slot, _clock, _pp_leios, _config), do: :ok

  defp verify_leios_cert(
         false,
         _bbody,
         _ann,
         _slot,
         _clock,
         _pp_leios,
         _comm,
         _config
       ),
       do: :ok

  defp verify_leios_cert(
         true,
         %{leios_cert: nil},
         _ann,
         _slot,
         _clock,
         _pp_leios,
         _comm,
         _config
       ),
       do: :ok

  defp verify_leios_cert(
         true,
         %{leios_cert: cert},
         ann,
         slot,
         clock,
         pp_leios,
         comm,
         config
       )
       when cert != nil do
    if not is_binary(Map.get(ann, :eb_hash)) do
      {:error, :leios_cert_without_eb_announcement}
    else
      leios_params = CertTiming.merge_params(config.leios_params, pp_leios)

      with :ok <- CertTiming.check_certifiable(clock, leios_params, ann.slot, slot) do
        case comm do
          %Committee{} ->
            BlsCert.verify(ann.block_header_hash, cert, comm, tau: leios_tau(leios_params))

          _ ->
            {:error, :missing_leios_committee}
        end
      end
    end
  end

  defp verify_leios_cert(
         true,
         _bbody,
         _ann,
         _slot,
         _clock,
         _pp_leios,
         _comm,
         _config
       ),
       do: :ok

  defp leios_tau(leios_params) do
    case Map.get(leios_params || %{}, :quorum_threshold) ||
           Map.get(leios_params || %{}, :quorum_stake_threshold) do
      {n, d} when is_integer(n) and is_integer(d) and d > 0 -> {n, d}
      v when is_float(v) and v > 0.0 and v <= 1.0 -> {round(v * 10_000), 10_000}
      _ -> {3, 4}
    end
  end

  defp load_certified_eb_txs(
         _leios_store,
         _resolved_ann,
         _last_eb_ann,
         %{leios_cert: nil},
         _pp_leios
       ),
       do: {:ok, [], false, nil}

  defp load_certified_eb_txs(nil, _resolved_ann, _last_eb_ann, %{leios_cert: cert}, _pp_leios)
       when not is_nil(cert) do
    {:error, :certified_eb_missing}
  end

  defp load_certified_eb_txs(
         leios_store,
         resolved_ann,
         last_eb_ann,
         %{leios_cert: cert},
         pp_leios
       )
       when not is_nil(cert) do
    cond do
      is_map(last_eb_ann) and Map.get(last_eb_ann, :eb_is_applied) == true ->
        {:error, {:eb_already_applied, Map.get(last_eb_ann, :eb_hash)}}

      not is_binary(Map.get(resolved_ann || %{}, :block_header_hash)) ->
        {:error, :leios_cert_without_eb_announcement}

      true ->
        ann_hash = resolved_ann.block_header_hash

        case LeiosStore.get_announcement(leios_store, ann_hash) do
          :not_found ->
            {:error, :leios_cert_without_eb_announcement}

          {:ok, %{eb_hash: eb_hash} = store_ann} ->
            with :ok <- check_announced_eb_hash_match(last_eb_ann, eb_hash),
                 {:ok, %{refs: refs} = eb_meta} <- fetch_eb_from_store(leios_store, eb_hash),
                 :ok <-
                   validate_eb_meta(
                     eb_meta,
                     eb_hash,
                     Map.get(last_eb_ann || %{}, :eb_size) || Map.get(store_ann, :size),
                     pp_leios
                   ),
                 :ok <- check_unique_eb_refs(refs),
                 {:ok, raw_txs} <- fetch_eb_raw_txs(leios_store, eb_hash, refs),
                 {:ok, decoded_txs} <- LeiosEb.decode_eb_txs(raw_txs) do
              eb_slot = Map.get(store_ann, :slot) || Map.get(eb_meta, :slot)
              {:ok, decoded_txs, true, eb_slot}
            end
        end
    end
  end

  defp load_certified_eb_txs(_leios_store, _resolved_ann, _last_eb_ann, _bbody, _pp_leios),
    do: {:ok, [], false, nil}

  defp check_announced_eb_hash_match(%{eb_hash: ledger_eb_hash}, store_eb_hash)
       when is_binary(ledger_eb_hash) and ledger_eb_hash != store_eb_hash do
    {:error, {:eb_announcement_hash_mismatch, store_eb_hash, ledger_eb_hash}}
  end

  defp check_announced_eb_hash_match(_last_eb_ann, _store_eb_hash), do: :ok

  defp validate_eb_meta(eb_meta, eb_hash, announced_size, pp_leios) do
    max_eb_refs_size = get_in(pp_leios || %{}, [:max_eb_refs_size])

    case Map.get(eb_meta, :raw_eb) do
      raw_eb when is_binary(raw_eb) ->
        actual_hash = Crypto.blake2b_256(raw_eb)
        actual_size = byte_size(raw_eb)

        cond do
          is_integer(max_eb_refs_size) and actual_size > max_eb_refs_size ->
            {:error, {:eb_references_size_too_big, actual_size, max_eb_refs_size}}

          actual_hash != eb_hash ->
            {:error, {:eb_announcement_hash_mismatch, actual_hash, eb_hash}}

          is_integer(announced_size) and announced_size > 0 and actual_size != announced_size ->
            {:error, {:eb_announcement_size_mismatch, actual_size, announced_size}}

          true ->
            :ok
        end

      _ ->
        :ok
    end
  end

  defp check_unique_eb_refs(refs) do
    refs
    |> Enum.reduce_while(MapSet.new(), fn {tx_hash, _sz}, acc ->
      if MapSet.member?(acc, tx_hash) do
        {:halt, {:error, {:duplicate_eb_tx, tx_hash}}}
      else
        {:cont, MapSet.put(acc, tx_hash)}
      end
    end)
    |> case do
      {:error, _} = err -> err
      _ -> :ok
    end
  end

  defp fetch_eb_from_store(leios_store, eb_hash) do
    case LeiosStore.get_eb(leios_store, eb_hash) do
      {:ok, _} = ok -> ok
      :not_found -> {:error, {:missing_leios_eb, eb_hash}}
      {:error, _} = err -> err
    end
  end

  defp fetch_eb_raw_txs(leios_store, eb_hash, refs) do
    refs
    |> Enum.reduce_while({:ok, []}, fn {tx_hash, ref_size}, {:ok, acc} ->
      case LeiosStore.get_tx(leios_store, tx_hash) do
        {:ok, raw_tx} ->
          actual_hash = Crypto.blake2b_256(raw_tx)
          actual_size = byte_size(raw_tx)

          cond do
            actual_hash != tx_hash ->
              {:halt, {:error, {:eb_tx_hash_mismatch, actual_hash, tx_hash}}}

            is_integer(ref_size) and ref_size > 0 and actual_size != ref_size ->
              {:halt, {:error, {:eb_tx_size_mismatch, actual_size, ref_size}}}

            true ->
              {:cont, {:ok, [raw_tx | acc]}}
          end

        :not_found ->
          {:halt, {:error, {:missing_leios_eb_tx, eb_hash, tx_hash}}}

        {:error, _} = err ->
          {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp strip_in_memory_leios_seen(ledger_state, nil), do: ledger_state

  defp strip_in_memory_leios_seen(ledger_state, _leios_store) do
    %{ledger_state | leios_seen_txs: MapSet.new()}
  end

  defp apply_loaded_eb_txs([], state, _ctx, _seen_fn, _track_in_state?, eb_present?) do
    {:ok, mark_eb_applied(state, eb_present?), []}
  end

  defp apply_loaded_eb_txs(eb_txs, state, ctx, seen_fn, track_in_state?, eb_present?) do
    with {:ok, next_st, applied_ids} <-
           LeiosEb.apply_eb(eb_txs, state, ctx,
             seen_fn: seen_fn,
             track_in_state: track_in_state?
           ) do
      {:ok, mark_eb_applied(next_st, eb_present?), applied_ids}
    end
  end

  defp mark_eb_applied(%{last_eb_announcement: %{} = ann} = state, true) do
    %{state | last_eb_announcement: Map.put(ann, :eb_is_applied, true)}
  end

  defp mark_eb_applied(state, _eb_present?), do: state

  defp persist_leios_block_effects(nil, _slot, _hash, _bbody, _eb_applied_ids), do: :ok

  defp persist_leios_block_effects(leios_store, slot, hash, bbody, eb_applied_ids) do
    case get_in(bbody, [:header, :body, :eb_announcement]) do
      {eb_hash, eb_size} when is_binary(eb_hash) and is_integer(eb_size) ->
        LeiosStore.put_announcement(leios_store, hash, %{
          slot: slot,
          eb_hash: eb_hash,
          size: eb_size
        })

      _ ->
        :ok
    end

    seen_ids = eb_applied_ids ++ Enum.map(bbody.txs, & &1.tx_id)
    LeiosStore.mark_seen_txs(leios_store, slot, seen_ids)
  end

  defp compute_utxo_undo(initial_utxos, final_utxo, tip_hash) do
    spent = Map.drop(initial_utxos, Map.keys(final_utxo))

    created =
      final_utxo
      |> Map.keys()
      |> Enum.reject(&Map.has_key?(initial_utxos, &1))
      |> MapSet.new()

    %{tip_hash: tip_hash, spent: spent, created: created}
  end

  defp maybe_put_volatile(vol, nil, _sync?), do: {:ok, vol}

  defp maybe_put_volatile(vol, vol_meta, sync?) do
    case Volatile.put_block(vol, vol_meta, sync: sync?)
         |> check_storage_write(:volatile_put_block, vol.dir) do
      {:ok, vol2, _info} -> {:ok, vol2}
      {:error, _} = err -> err
    end
  end

  defp clean_ls_epoch(%{epoch: ep}), do: ep

  defp maybe_switch_fork(cand_tip_hash, opts, state) do
    case build_fork_candidate(state.vol, state.chain.history_hashes, cand_tip_hash, []) do
      {:ok, intersection_hash, branch_infos} ->
        branch_blocks =
          Enum.map(branch_infos, fn info ->
            {:ok, bytes, _} = Volatile.get_block(state.vol, info.hash)
            {:ok, hdr, _} = Consensus.decode_block_header(bytes)
            {bytes, hdr}
          end)

        validate_hdr? = Keyword.get(opts, :validate_header, state.config.validate_headers)

        fork_decision =
          if validate_hdr? do
            our_tip = ensure_selection_tip(state, state.chain.tip)
            inter_tip = resolve_intersection_tip(state, intersection_hash)

            case check_fork_forecast_horizon(our_tip, inter_tip, branch_blocks, state.clock) do
              :ok ->
                eval_validated_fork_switch(intersection_hash, branch_blocks, opts, state)

              {:prefix, prefix_count} ->
                eval_validated_fork_switch(
                  intersection_hash,
                  Enum.take(branch_blocks, prefix_count),
                  opts,
                  state
                )

              :too_sparse ->
                Log.warning("chain_db", "fork_candidate_too_sparse", %{
                  intersection: inspect(intersection_hash)
                })

                {:keep, state}
            end
          else
            cand_last = List.last(branch_infos)
            ours = %{slot: state.tip.slot, block_no: state.tip.block_no, hash: state.tip.hash}
            cand = %{slot: cand_last.slot, block_no: cand_last.block_no, hash: cand_last.hash}

            if ChainSelection.prefer_candidate?(ours, cand, state.clock) do
              {:switch, branch_blocks, state}
            else
              {:keep, state}
            end
          end

        case fork_decision do
          {:switch, selected_blocks, next_state} ->
            execute_fork_switch(intersection_hash, selected_blocks, opts, next_state)

          {:near_future, err} ->
            {:error, err}

          {:keep, next_state} ->
            {:ok, :kept_fork, next_state}
        end

      :not_found ->
        {:ok, :stored_non_extending, state}
    end
  end

  defp eval_validated_fork_switch(intersection_hash, branch_blocks, opts, state) do
    cand_headers =
      Enum.map(branch_blocks, fn {bytes, hdr} ->
        case Point.decode_wrapped_block(bytes) do
          {:ok, %{era: era}} -> Map.put(hdr, :block_era, era)
          _ -> hdr
        end
      end)

    {base_ls, base_pd} = resolve_fork_base_ledger(state, intersection_hash)

    max_fork_epoch =
      cand_headers
      |> Enum.map(&SlotClock.slot_to_epoch(state.clock, &1.body.slot))
      |> Enum.max(fn -> base_ls.epoch end)

    {_fork_ls, fork_pd, fork_clock} =
      advance_epochs_distrs_and_clock(
        base_ls,
        base_pd,
        max(max_fork_epoch, base_ls.epoch),
        state.clock,
        state.config.dijkstra_genesis
      )

    dijkstra_gen = state.config.dijkstra_genesis

    per_header_opts_fn = fn header, cur_opts ->
      {cur_ls, cur_pds, cur_clock} = Keyword.fetch!(cur_opts, :__fork_epoch_state)
      hdr_epoch = SlotClock.slot_to_epoch(cur_clock, header.body.slot)

      {next_ls, next_pds, next_clock} =
        advance_epochs_distrs_and_clock(
          cur_ls,
          cur_pds,
          max(hdr_epoch, cur_ls.epoch),
          cur_clock,
          dijkstra_gen
        )

      next_opts =
        cur_opts
        |> Keyword.put(:clock, next_clock)
        |> Keyword.put(:expected_era, Ledger.State.effective_era(next_ls))
        |> Keyword.put(:ledger_view, ledger_view_from_pp(next_ls.pparams))
        |> Keyword.put(:max_major_pv, next_clock.max_major_pv)
        |> Keyword.put(:gen_delegs, next_ls.gen_delegs)
        |> Keyword.put(:d, next_ls.pparams.d)
        |> Keyword.put(:extra_entropy, next_ls.pparams.extra_entropy)
        |> Keyword.put(:__fork_epoch_state, {next_ls, next_pds, next_clock})

      {next_opts, next_pds}
    end

    val_opts = [
      clock: state.clock,
      now_ms: Keyword.get(opts, :now_ms, System.system_time(:millisecond)),
      expected_era: Ledger.State.effective_era(base_ls),
      ledger_view: ledger_view_from_pp(base_ls.pparams),
      max_major_pv: state.clock.max_major_pv,
      gen_delegs: base_ls.gen_delegs,
      d: base_ls.pparams.d,
      extra_entropy: base_ls.pparams.extra_entropy,
      __fork_epoch_state: {base_ls, base_pd, state.clock},
      per_header_opts_fn: per_header_opts_fn
    ]

    case ChainSelection.switch_fork(
           %{state.chain | clock: fork_clock},
           intersection_hash,
           cand_headers,
           fork_pd,
           val_opts
         ) do
      {:ok, :switched, _next_chain} ->
        {:switch, branch_blocks, state}

      {:ok, :kept, _next_chain} ->
        {:keep, state}

      {:ok, :switched_prefix, next_chain, reason} ->
        Log.warning("chain_db", "fork_prefix_selected", %{
          intersection: inspect(intersection_hash),
          tip_hash: Base.encode16(next_chain.tip.hash, case: :lower),
          reason: inspect(reason)
        })

        prefix_blocks = take_blocks_through_hash(branch_blocks, next_chain.tip.hash)

        next_state =
          record_first_rejected_branch_block(
            state,
            branch_blocks,
            length(prefix_blocks),
            reason
          )

        if prefix_blocks == [] do
          {:keep, next_state}
        else
          {:switch, prefix_blocks, next_state}
        end

      {:error, {:slot_from_near_future, _} = err} ->
        {:near_future, err}

      {:error, reason} ->
        Log.warning("chain_db", "fork_switch_rejected", %{
          intersection: inspect(intersection_hash),
          reason: inspect(reason)
        })

        next_state = record_first_rejected_branch_block(state, branch_blocks, 0, reason)
        {:keep, next_state}
    end
  end

  defp check_forecast_range(false, _tip, _slot, _clock), do: :ok

  defp check_forecast_range(true, tip, slot, clock) do
    max_for = forecast_max_for(tip, clock)

    if slot < max_for do
      :ok
    else
      {:error, {:candidate_too_sparse, tip, slot, max_for}}
    end
  end

  defp forecast_max_for(:origin, clock) do
    era = SlotClock.era_for_slot(clock, 0)
    forecast_lookahead(era.name, clock)
  end

  defp forecast_max_for(%{slot: slot}, clock) do
    era = SlotClock.era_for_slot(clock, slot)
    slot + 1 + forecast_lookahead(era.name, clock)
  end

  defp forecast_lookahead(:byron, clock), do: 2 * clock.security_param
  defp forecast_lookahead(_era_name, clock), do: SlotClock.stability_window(clock)

  defp resolve_intersection_tip(_state, :origin), do: :origin

  defp resolve_intersection_tip(state, intersection_hash) when is_binary(intersection_hash) do
    case Enum.find(state.chain.history, fn entry ->
           tip_map_key(entry.tip) == intersection_hash
         end) do
      %{tip: tip} ->
        ensure_selection_tip(state, tip)

      nil ->
        case Volatile.get_info(state.vol, intersection_hash) do
          {:ok, info} ->
            leaf_selection_candidate(state.vol, info)

          :not_found ->
            case state.imm_tip_entry do
              %{tip: %{hash: ^intersection_hash} = tip} -> ensure_selection_tip(state, tip)
              _ -> ensure_selection_tip(state, state.chain.tip)
            end
        end
    end
  end

  defp ensure_selection_tip(_state, :origin), do: :origin

  defp ensure_selection_tip(state, %{hash: hash} = tip) do
    if Map.has_key?(tip, :issuer_vkey) and tip.issuer_vkey != nil do
      tip
    else
      leaf_selection_candidate(state.vol, tip)
      |> then(fn cand ->
        if Map.has_key?(cand, :issuer_vkey) do
          cand
        else
          case immutable_get_by_hash(state.imm, state.imm_by_hash, hash) do
            {:ok, raw, _entry} ->
              case Consensus.decode_block_header(raw) do
                {:ok, hdr, _} -> selection_tip_from_header(hdr)
                _ -> Map.merge(%{issuer_vkey: nil, ocert_seq_no: nil, vrf_output: nil}, cand)
              end

            _ ->
              Map.merge(%{issuer_vkey: nil, ocert_seq_no: nil, vrf_output: nil}, cand)
          end
        end
      end)
    end
  end

  defp check_fork_forecast_horizon(our_tip, inter_tip, branch_blocks, clock) do
    branch_blocks
    |> Enum.with_index()
    |> Enum.reduce_while({inter_tip, inter_tip, nil}, fn {{_bytes, hdr}, idx},
                                                         {anchor_tip, prev_tip, pref_idx} ->
      cand_tip = selection_tip_from_header(hdr)
      max_for = forecast_max_for(anchor_tip, clock)

      next_pref_idx =
        if cand_strictly_preferable?(our_tip, prev_tip, clock) do
          idx
        else
          pref_idx
        end

      if hdr.body.slot < max_for do
        {:cont, {anchor_tip, cand_tip, next_pref_idx}}
      else
        if cand_strictly_preferable?(our_tip, prev_tip, clock) do
          prev_max_for = forecast_max_for(prev_tip, clock)

          if hdr.body.slot < prev_max_for do
            {:cont, {prev_tip, cand_tip, idx}}
          else
            {:halt, {:prefix, idx}}
          end
        else
          case next_pref_idx do
            i when is_integer(i) and i > 0 -> {:halt, {:prefix, i}}
            _ -> {:halt, :too_sparse}
          end
        end
      end
    end)
    |> case do
      {:prefix, count} -> {:prefix, count}
      :too_sparse -> :too_sparse
      {_anchor_tip, _prev_tip, _pref_idx} -> :ok
    end
  end

  defp cand_strictly_preferable?(_ours, :origin, _clock), do: false

  defp cand_strictly_preferable?(ours, cand, clock) do
    ChainSelection.prefer_candidate?(ours, cand, clock)
  end

  defp selection_tip_from_header(hdr) do
    {_hot_vk, seq_no, _c0, _sig} = hdr.body.operational_cert

    %{
      slot: hdr.body.slot,
      block_no: hdr.body.block_number,
      hash: Consensus.header_hash(hdr),
      issuer_vkey: hdr.body.issuer_vkey,
      ocert_seq_no: seq_no,
      vrf_output: extract_vrf_output(hdr.body),
      consensus_era: Map.get(hdr, :consensus_era, :praos)
    }
  end

  defp resolve_fork_base_ledger(state, intersection_hash) do
    case Map.get(state.volatile_ledgers, intersection_hash) do
      %{ledger_state: ls, pool_distrs: pd} ->
        {ls, pd}

      _ ->
        case imm_tip_entry_for_hash(state.imm_tip_entry, intersection_hash) do
          %{ledger_state: imm_ls, snapshots: imm_snaps, pool_distrs: imm_pds} ->
            {%{imm_ls | utxo: %{}, snapshots: imm_snaps}, imm_pds}

          nil ->
            case reconstruct_fork_base_ledger(state, intersection_hash) do
              {:ok, ls, pd} ->
                {ls, pd}

              :error ->
                fallback_fork_base_ledger(state)
            end
        end
    end
  end

  defp imm_tip_entry_for_hash(
         %{tip: imm_tip} = entry,
         intersection_hash
       ) do
    imm_hash = if imm_tip == :origin, do: :origin, else: imm_tip.hash
    if imm_hash == intersection_hash, do: entry, else: nil
  end

  defp imm_tip_entry_for_hash(_entry, _hash), do: nil

  defp fallback_fork_base_ledger(state) do
    case state.imm_tip_entry do
      %{ledger_state: imm_ls, snapshots: imm_snaps, pool_distrs: imm_pds} ->
        {%{imm_ls | utxo: %{}, snapshots: imm_snaps}, imm_pds}

      _ ->
        {state.ledger_state, state.pool_distrs}
    end
  end

  defp reconstruct_fork_base_ledger(state, intersection_hash) do
    with {:ok, target_tip} <- resolve_tip_for_hash(state, intersection_hash),
         {:ok, base_tip, prefix_pairs, base_ls, _base_ps, base_pds} <-
           plan_checkpoint_or_imm_base(state, target_tip, []) do
      if prefix_pairs == [] do
        {:ok, base_ls, base_pds}
      else
        case {LedgerStore.read_undo_overlay(state.store, base_tip),
              StoreAccess.acquire_snapshot(state.store)} do
          {{:ok, ov}, {:ok, snap}} ->
            try do
              base_lookup = build_snapshot_undo_overlay_lookup(state.store, snap, ov)

              replay_prefix_in_memory(
                prefix_pairs,
                base_tip,
                base_ls,
                base_pds,
                state.clock,
                state.era_history,
                state.config,
                state.leios_store,
                base_lookup
              )
            after
              StoreAccess.release_snapshot(state.store, snap)
            end

          {_, {:ok, snap}} ->
            StoreAccess.release_snapshot(state.store, snap)
            :error

          _ ->
            :error
        end
      end
    else
      _ -> :error
    end
  end

  defp build_snapshot_undo_overlay_lookup(store, snap, %{deleted: deleted, restored: restored}) do
    fn tx_in ->
      raw_k = StoreAccess.encode_tx_in_key(tx_in)

      cond do
        Map.has_key?(restored, raw_k) ->
          case MemPackTxOut.decode(Map.fetch!(restored, raw_k)) do
            {:ok, out} -> {:ok, out}
            _ -> :not_found
          end

        MapSet.member?(deleted, raw_k) ->
          :not_found

        true ->
          StoreAccess.snapshot_get_utxo(store, snap, tx_in)
      end
    end
  end

  defp replay_prefix_in_memory(
         prefix_pairs,
         base_tip,
         base_ls,
         base_pds,
         clock,
         era_history,
         config,
         leios_store,
         base_lookup
       ) do
    init_acc = {base_tip, %{base_ls | utxo: %{}}, base_pds, clock, era_history, %{}, MapSet.new()}

    case Enum.reduce_while(prefix_pairs, {:ok, init_acc}, fn {raw_wrapped, _hdr},
                                                             {:ok,
                                                              {cur_tip, cur_ls, cur_pds,
                                                               cur_clock, cur_eh, fwd_utxos,
                                                               fwd_spent}} ->
           fetch_fn = fn txs ->
             fetch_needed_utxos_in_memory(txs, fwd_utxos, fwd_spent, base_lookup)
           end

           with {:ok, dw} <- Point.decode_wrapped_block(raw_wrapped),
                {:ok, bbody} <- Bbody.decode_block_raw(raw_wrapped),
                slot_epoch = SlotClock.slot_to_epoch(cur_clock, dw.slot),
                {st1, pds1, next_clock} =
                  advance_epochs_distrs_and_clock(
                    cur_ls,
                    cur_pds,
                    slot_epoch,
                    cur_clock,
                    config.dijkstra_genesis
                  ),
                :ok <- check_block_era(dw.era, st1),
                next_eh =
                  if(next_clock == cur_clock,
                    do: cur_eh,
                    else: TonicNode.Config.build_era_history(next_clock)
                  ),
                st2 = maybe_compute_rupd(st1, next_clock, dw.slot, config.rupd_offset),
                ctx =
                  build_block_ctx(dw.slot, cur_tip, st2, next_clock, config.network_id, next_eh),
                {:ok, next_ls, fetched, _eb_ids} <-
                  apply_replay_block(bbody, dw, st2, ctx, leios_store, fetch_fn) do
             spent_keys =
               fetched
               |> Map.keys()
               |> Enum.reject(&Map.has_key?(next_ls.utxo, &1))

             created_entries =
               Enum.reject(next_ls.utxo, fn {k, _v} -> Map.has_key?(fetched, k) end)

             next_fwd_utxos =
               fwd_utxos
               |> Map.drop(spent_keys)
               |> Map.merge(Map.new(created_entries))

             next_fwd_spent = Enum.reduce(spent_keys, fwd_spent, &MapSet.put(&2, &1))
             next_tip = %{slot: dw.slot, block_no: dw.block_no, hash: dw.hash}
             clean_next_ls = %{next_ls | utxo: %{}}

             {:cont,
              {:ok,
               {next_tip, clean_next_ls, pds1, next_clock, next_eh, next_fwd_utxos,
                next_fwd_spent}}}
           else
             _ -> {:halt, :error}
           end
         end) do
      {:ok, {_tip, final_ls, final_pds, _clock, _eh, _fu, _fs}} ->
        {:ok, final_ls, final_pds}

      :error ->
        :error
    end
  end

  defp fetch_needed_utxos_in_memory(txs, fwd_utxos, fwd_spent, base_lookup) do
    txs
    |> Enum.flat_map(&TxDecoder.all_referenced_tx_ins/1)
    |> Enum.uniq()
    |> Enum.reduce(%{}, fn tx_in, acc ->
      cond do
        Map.has_key?(fwd_utxos, tx_in) ->
          Map.put(acc, tx_in, Map.fetch!(fwd_utxos, tx_in))

        MapSet.member?(fwd_spent, tx_in) ->
          acc

        true ->
          case base_lookup.(tx_in) do
            {:ok, out} -> Map.put(acc, tx_in, out)
            _ -> acc
          end
      end
    end)
  end

  defp record_first_rejected_branch_block(state, branch_blocks, offset, reason) do
    case Enum.at(branch_blocks, offset) do
      {_raw, hdr} ->
        maybe_record_invalid_block(state, Consensus.header_hash(hdr), reason)

      _ ->
        state
    end
  end

  defp execute_fork_switch(intersection_hash, branch_blocks, opts, state) do
    old_tip = state.tip
    anchor = current_anchor_hash(state.imm, state.snapshot_tip)

    with {:ok, old_branch} <- Volatile.chain_to_tip(state.vol, old_tip.hash, anchor),
         {:ok, rollback_tip, replay_blocks, restored_ls, restored_ps, restored_pd} <-
           prepare_fork_base(state, intersection_hash, branch_blocks) do
      vl_praos = Map.new(state.volatile_ledgers, fn {k, v} -> {k, v.praos_state} end)

      restored_chain =
        rebuild_chain_selection(
          state.clock,
          rollback_tip,
          restored_ps,
          state.imm,
          state.vol,
          state.snapshot_tip,
          vl_praos,
          imm_anchor_praos(state.imm_tip_entry, state.imm, state.snapshot_tip)
        )

      if state.leios_store != nil do
        rb_slot = if rollback_tip == :origin, do: 0, else: rollback_tip.slot
        LeiosStore.rollback_seen(state.leios_store, rb_slot)
      end

      rolled_state = %{
        state
        | tip: rollback_tip,
          chain: restored_chain,
          ledger_state: %{restored_ls | utxo: %{}},
          pool_distrs: restored_pd,
          tip_utxo_undo: nil,
          imm_overlay: nil,
          forge_ctx_cache: %{},
          blocks_since_ckpt: 0
      }

      last_idx = length(replay_blocks) - 1
      branch_hashes = MapSet.new(branch_blocks, fn {_, h} -> Consensus.header_hash(h) end)

      replay_res =
        replay_blocks
        |> Enum.with_index()
        |> Enum.reduce_while({:ok, rolled_state}, fn {{raw_wrapped, hdr}, idx}, {:ok, acc} ->
          step_opts =
            opts
            |> Keyword.put(:checkpoint, idx == last_idx)
            |> Keyword.put(:promote_immutable, false)
            |> Keyword.put(:sync_mempool, false)
            |> Keyword.put(:sync, idx == last_idx)

          with {:ok, dw} <- Point.decode_wrapped_block(raw_wrapped),
               {:ok, _hdr, body_parts} <- Consensus.decode_block_header(raw_wrapped),
               {:ok, bbody} <- Bbody.decode_block_raw(raw_wrapped),
               {:ok, :adopted, next_acc} <-
                 apply_forward_block(dw, hdr, body_parts, bbody, step_opts, acc) do
            {:cont, {:ok, next_acc}}
          else
            {:error, {:storage_write_failed, _op, _reason} = err} ->
              {:halt, {:fatal_error, err}}

            {:error, {:storage_inconsistent, _} = err} ->
              {:halt, {:fatal_error, err}}

            {:error, reason} ->
              {:halt, {:partial_error, acc, Consensus.header_hash(hdr), reason}}
          end
        end)

      final_res =
        case replay_res do
          {:ok, switched_state} ->
            {:ok, switched_state}

          {:fatal_error, err} ->
            err

          {:partial_error, partial_acc, failed_hash, reason} ->
            if partial_acc.tip != rollback_tip and partial_acc.tip != :origin and
                 MapSet.member?(branch_hashes, partial_acc.tip.hash) and
                 ChainSelection.prefer_candidate?(
                   state.chain.tip,
                   partial_acc.chain.tip,
                   state.clock
                 ) do
              Log.warning("chain_db", "fork_partial_prefix_adopted", %{
                tip_hash: Base.encode16(partial_acc.tip.hash, case: :lower),
                reason: inspect(reason)
              })

              case persist_checkpoint(
                     partial_acc.store,
                     partial_acc.ledger_state,
                     partial_acc.tip,
                     partial_acc.chain.praos_state,
                     partial_acc.pool_distrs,
                     true
                   ) do
                :ok ->
                  {:ok, maybe_record_invalid_block(partial_acc, failed_hash, reason)}

                {:error, ckpt_err} ->
                  {:error, ckpt_err}
              end
            else
              {:error, failed_hash, reason}
            end
        end

      case final_res do
        {:ok, switched_state} ->
          imm_persist = imm_persist_opts(switched_state)

          with {:ok, vol3, imm2, next_imm_tip_entry, next_imm_since, next_imm_ep,
                next_imm_overlay} <-
                 maybe_promote_immutable(
                   switched_state.vol,
                   switched_state.imm,
                   switched_state.imm_by_slot,
                   switched_state.imm_by_hash,
                   switched_state.tip.hash,
                   switched_state.snapshot_tip,
                   switched_state.config.k,
                   switched_state.store,
                   switched_state.volatile_ledgers,
                   switched_state.imm_tip_entry,
                   switched_state.clock,
                   switched_state.era_history,
                   switched_state.config,
                   imm_persist,
                   switched_state.tip,
                   switched_state.imm_overlay,
                   switched_state.leios_store
                 ) do
            pruned_vl =
              Map.take(
                switched_state.volatile_ledgers,
                MapSet.to_list(switched_state.chain.history_hashes)
              )

            final_switched = %{
              switched_state
              | vol: vol3,
                imm: imm2,
                imm_tip_entry: next_imm_tip_entry,
                imm_overlay: next_imm_overlay,
                imm_blocks_since_persist: next_imm_since,
                imm_persisted_epoch: next_imm_ep,
                volatile_ledgers: pruned_vl
            }

            rolled_back_count = length(drop_through_hash(old_branch, intersection_hash))
            Metrics.inc_counter(state.metrics, :tonic_blocks_rolled_back_total, rolled_back_count)
            {:ok, :switched_fork, final_switched}
          end

        {:error, {:storage_write_failed, _op, _reason} = err} ->
          {:error, err}

        {:error, {:storage_inconsistent, _reason} = err} ->
          {:error, err}

        {:error, failed_hash, reason} ->
          Log.warning("chain_db", "fork_invalid_reverted", %{reason: inspect(reason)})

          case restore_old_branch_after_failed_fork(state, rollback_tip, old_tip, rolled_state) do
            :ok ->
              {:ok, :fork_invalid_reverted,
               maybe_record_invalid_block(state, failed_hash, reason)}

            {:error, {:storage_write_failed, _op, _reason} = err} ->
              {:error, err}

            {:error, err_reason} ->
              {:error, {:storage_inconsistent, err_reason}}
          end

        {:error, reason} ->
          Log.warning("chain_db", "fork_invalid_reverted", %{reason: inspect(reason)})

          case restore_old_branch_after_failed_fork(state, rollback_tip, old_tip, rolled_state) do
            :ok -> {:ok, :fork_invalid_reverted, state}
            {:error, {:storage_write_failed, _op, _reason} = err} -> {:error, err}
            {:error, err_reason} -> {:error, {:storage_inconsistent, err_reason}}
          end
      end
    else
      {:error, {:storage_write_failed, _op, _reason} = err} ->
        {:error, err}

      {:error, {:storage_inconsistent, _reason} = err} ->
        {:error, err}

      {:error, reason} ->
        Log.warning("chain_db", "fork_rollback_unavailable", %{reason: inspect(reason)})
        {:ok, :fork_rollback_unavailable, state}

      other ->
        Log.warning("chain_db", "fork_rollback_unavailable", %{reason: inspect(other)})
        {:ok, :fork_rollback_unavailable, state}
    end
  end

  defp drop_through_hash(old_branch, :origin), do: old_branch

  defp drop_through_hash(old_branch, intersection_hash) do
    case Enum.find_index(old_branch, &(&1.hash == intersection_hash)) do
      nil -> old_branch
      idx -> Enum.drop(old_branch, idx + 1)
    end
  end

  defp prepare_fork_base(state, intersection_hash, branch_blocks) do
    case Map.fetch(state.volatile_ledgers, intersection_hash) do
      {:ok, entry} ->
        with {:ok, rollback_tip} <- rollback_store_to(state.store, intersection_hash) do
          {:ok, rollback_tip, branch_blocks, entry.ledger_state, entry.praos_state,
           entry.pool_distrs}
        end

      :error ->
        with {:ok, target_tip} <- resolve_tip_for_hash(state, intersection_hash),
             {:ok, base_tip, replay_pairs, restored_ls, restored_ps, restored_pd} <-
               plan_checkpoint_or_imm_base(state, target_tip, branch_blocks) do
          case rollback_store_to(state.store, tip_hash_or_origin(base_tip)) do
            {:ok, ^base_tip} ->
              {:ok, base_tip, replay_pairs, restored_ls, restored_ps, restored_pd}

            {:ok, unexpected_tip} ->
              case restore_to_old_tip_fallback(state, unexpected_tip) do
                :ok -> {:error, {:rollback_tip_mismatch, base_tip, unexpected_tip}}
                {:error, _} = err -> err
              end

            {:error, reason} ->
              case LedgerStore.tip(state.store) do
                {:ok, cur_store_tip} when cur_store_tip == state.tip ->
                  {:error, reason}

                {:ok, cur_store_tip} ->
                  case restore_to_old_tip_fallback(state, cur_store_tip) do
                    :ok -> {:error, reason}
                    {:error, _} = err -> err
                  end

                _ ->
                  {:error, {:storage_inconsistent, reason}}
              end
          end
        end
    end
  end

  defp plan_checkpoint_or_imm_base(state, target_tip, branch_blocks) do
    case try_checkpoint_prefix(state, target_tip, branch_blocks) do
      {:ok, _, _, _, _, _} = ok -> ok
      _ -> fallback_to_imm_entry(state, target_tip, branch_blocks)
    end
  end

  defp try_checkpoint_prefix(state, target_tip, branch_blocks) do
    with {:ok, restored_ls_bin} <- StoreAccess.get_extra(state.store, @extra_ledger_state) do
      restored_ls =
        restored_ls_bin
        |> safe_binary_to_term()
        |> attach_snapshots(state.store)
        |> sync_network_state_params(state.config, state.clock, true)

      restored_pd =
        case StoreAccess.get_extra(state.store, @extra_pool_distrs) do
          {:ok, bin} -> safe_binary_to_term(bin)
          _ -> SnapshotUtil.pool_distrs_from_ledger_state(restored_ls)
        end

      ckpt_tip =
        case StoreAccess.get_extra(state.store, @extra_ledger_state_tip) do
          {:ok, bin} -> safe_binary_to_term(bin)
          _ -> target_tip
        end

      ckpt_ps_decoded =
        case StoreAccess.get_extra(state.store, @extra_ckpt_praos_state) do
          {:ok, bin} ->
            bin |> safe_binary_to_term() |> decode_ckpt_praos()

          _ ->
            case StoreAccess.get_extra(state.store, @extra_praos_state) do
              {:ok, bin} -> bin |> safe_binary_to_term() |> decode_ckpt_praos()
              _ -> nil
            end
        end

      cond do
        ckpt_ps_decoded == nil or not ckpt_praos_matches_tip?(ckpt_ps_decoded, ckpt_tip) ->
          {:error, :praos_checkpoint_mismatch}

        ckpt_tip == target_tip ->
          {:ok, target_tip, branch_blocks, restored_ls, unwrap_ckpt_praos(ckpt_ps_decoded),
           restored_pd}

        true ->
          with {:ok, prefix_raws} <-
                 collect_blocks_between(
                   state.imm,
                   state.vol,
                   state.imm_by_slot,
                   state.imm_by_hash,
                   state.snapshot_tip,
                   ckpt_tip,
                   target_tip
                 ) do
            prefix_pairs =
              Enum.map(prefix_raws, fn raw ->
                {:ok, hdr, _} = Consensus.decode_block_header(raw)
                {raw, hdr}
              end)

            {:ok, ckpt_tip, prefix_pairs ++ branch_blocks, restored_ls,
             unwrap_ckpt_praos(ckpt_ps_decoded), restored_pd}
          end
      end
    end
  end

  defp fallback_to_imm_entry(state, target_tip, branch_blocks) do
    with %{
           tip: imm_tip,
           ledger_state: imm_ls,
           snapshots: imm_snaps,
           praos_state: imm_ps,
           pool_distrs: imm_pds
         } <-
           state.imm_tip_entry,
         true <- imm_ps != nil and praos_matches_tip?(imm_ps, imm_tip) do
      full_imm_ls = %{imm_ls | utxo: %{}, snapshots: imm_snaps}

      if imm_tip == target_tip do
        {:ok, target_tip, branch_blocks, full_imm_ls, imm_ps, imm_pds}
      else
        with {:ok, prefix_raws} <-
               collect_blocks_between(
                 state.imm,
                 state.vol,
                 state.imm_by_slot,
                 state.imm_by_hash,
                 state.snapshot_tip,
                 imm_tip,
                 target_tip
               ) do
          prefix_pairs =
            Enum.map(prefix_raws, fn raw ->
              {:ok, hdr, _} = Consensus.decode_block_header(raw)
              {raw, hdr}
            end)

          {:ok, imm_tip, prefix_pairs ++ branch_blocks, full_imm_ls, imm_ps, imm_pds}
        end
      end
    else
      _ -> {:error, :imm_fallback_unavailable}
    end
  end

  defp restore_to_old_tip_fallback(state, from_tip) do
    base_res =
      case Map.fetch(state.volatile_ledgers, tip_map_key(from_tip)) do
        {:ok, entry} ->
          {:ok, from_tip, [], entry.ledger_state, entry.praos_state, entry.pool_distrs}

        :error ->
          plan_checkpoint_or_imm_base(state, from_tip, [])
      end

    with {:ok, base_tip, prefix_pairs, restored_ls, restored_ps, restored_pd} <- base_res,
         {:ok, ^base_tip} <- rollback_store_to(state.store, tip_hash_or_origin(base_tip)),
         {:ok, tail_raws} <-
           collect_blocks_between(
             state.imm,
             state.vol,
             state.imm_by_slot,
             state.imm_by_hash,
             state.snapshot_tip,
             from_tip,
             state.tip
           ) do
      vl_praos = Map.new(state.volatile_ledgers, fn {k, v} -> {k, v.praos_state} end)

      restored_chain =
        rebuild_chain_selection(
          state.clock,
          base_tip,
          restored_ps,
          state.imm,
          state.vol,
          state.snapshot_tip,
          vl_praos,
          imm_anchor_praos(state.imm_tip_entry, state.imm, state.snapshot_tip)
        )

      rolled = %{
        state
        | tip: base_tip,
          chain: restored_chain,
          ledger_state: %{restored_ls | utxo: %{}},
          pool_distrs: restored_pd,
          forge_ctx_cache: %{},
          blocks_since_ckpt: 0
      }

      all_raws = Enum.map(prefix_pairs, &elem(&1, 0)) ++ tail_raws
      last_idx = length(all_raws) - 1

      res =
        all_raws
        |> Enum.with_index()
        |> Enum.reduce_while({:ok, rolled}, fn {raw_wrapped, idx}, {:ok, acc} ->
          step_opts = [
            validate_header: false,
            checkpoint: idx == last_idx,
            promote_immutable: false,
            sync_mempool: false,
            sync: idx == last_idx
          ]

          with {:ok, dw} <- Point.decode_wrapped_block(raw_wrapped),
               {:ok, hdr, _} <- Consensus.decode_block_header(raw_wrapped),
               {:ok, bbody} <- Bbody.decode_block_raw(raw_wrapped),
               {:ok, :adopted, next_acc} <-
                 apply_forward_block(dw, hdr, %{}, bbody, step_opts, acc) do
            {:cont, {:ok, next_acc}}
          else
            {:error, reason} -> {:halt, {:error, reason}}
          end
        end)

      case res do
        {:ok, _final} -> :ok
        {:error, reason} -> {:error, {:storage_inconsistent, reason}}
      end
    else
      {:error, {:storage_write_failed, _op, _reason} = err} -> err
      {:error, {:storage_inconsistent, _} = err} -> err
      {:error, reason} -> {:error, {:storage_inconsistent, reason}}
      other -> {:error, {:storage_inconsistent, other}}
    end
  end

  defp resolve_tip_for_hash(_state, :origin), do: {:ok, :origin}

  defp resolve_tip_for_hash(state, hash) when is_binary(hash) do
    cond do
      state.snapshot_tip != :origin and state.snapshot_tip.hash == hash ->
        {:ok, state.snapshot_tip}

      true ->
        case Volatile.get_info(state.vol, hash) do
          {:ok, info} ->
            {:ok, %{slot: info.slot, block_no: info.block_no, hash: info.hash}}

          :not_found ->
            case :ets.lookup(state.imm_by_hash, hash) do
              [{^hash, slot, bno}] -> {:ok, %{slot: slot, block_no: bno, hash: hash}}
              _ -> {:error, :target_not_found}
            end
        end
    end
  end

  defp take_blocks_through_hash(blocks, target_hash) do
    Enum.reduce_while(blocks, [], fn {_bytes, hdr} = pair, acc ->
      if Consensus.header_hash(hdr) == target_hash do
        {:halt, Enum.reverse([pair | acc])}
      else
        {:cont, [pair | acc]}
      end
    end)
  end

  defp restore_old_branch_after_failed_fork(state, rollback_tip, old_tip, rolled_state) do
    with {:ok, ^rollback_tip} <- rollback_store_to(state.store, tip_hash_or_origin(rollback_tip)),
         {:ok, restore_raws} <-
           (if rollback_tip == old_tip do
              {:ok, []}
            else
              collect_blocks_between(
                state.imm,
                state.vol,
                state.imm_by_slot,
                state.imm_by_hash,
                state.snapshot_tip,
                rollback_tip,
                old_tip
              )
            end) do
      last_idx = length(restore_raws) - 1

      res =
        restore_raws
        |> Enum.with_index()
        |> Enum.reduce_while({:ok, rolled_state}, fn {raw_wrapped, idx}, {:ok, acc} ->
          step_opts = [
            validate_header: false,
            checkpoint: idx == last_idx,
            promote_immutable: false,
            sync_mempool: false,
            sync: idx == last_idx
          ]

          with {:ok, dw} <- Point.decode_wrapped_block(raw_wrapped),
               {:ok, hdr, _} <- Consensus.decode_block_header(raw_wrapped),
               {:ok, bbody} <- Bbody.decode_block_raw(raw_wrapped),
               {:ok, :adopted, next_acc} <-
                 apply_forward_block(dw, hdr, %{}, bbody, step_opts, acc) do
            {:cont, {:ok, next_acc}}
          else
            {:error, reason} -> {:halt, {:error, reason}}
          end
        end)

      case res do
        {:ok, _final} -> :ok
        {:error, _} = err -> err
      end
    else
      {:error, {:storage_write_failed, _op, _reason} = err} -> err
      {:error, {:storage_inconsistent, _} = err} -> err
      {:error, reason} -> {:error, {:storage_inconsistent, reason}}
      other -> {:error, {:storage_inconsistent, other}}
    end
  end

  defp rollback_store_to(store, :origin) do
    LedgerStore.rollback_to_origin(store, sync: true)
  end

  defp rollback_store_to(store, target_hash) when is_binary(target_hash) do
    LedgerStore.rollback_to_hash(store, target_hash, sync: true)
  end

  defp build_fork_candidate(vol, history_hashes, hash, acc) do
    case Volatile.get_info(vol, hash) do
      {:ok, info} ->
        next_acc = [info | acc]
        prev_key = if info.prev_hash == <<0::256>>, do: :origin, else: info.prev_hash

        if MapSet.member?(history_hashes, prev_key) do
          {:ok, prev_key, next_acc}
        else
          build_fork_candidate(vol, history_hashes, info.prev_hash, next_acc)
        end

      :not_found ->
        :not_found
    end
  end

  defp validate_and_step_chain(chain, hdr, _body_parts, st_or_pp, _pds, false, _opts) do
    pp = if match?(%State{}, st_or_pp), do: st_or_pp.pparams, else: st_or_pp
    {_hot, seq_no, _c0, _sig} = hdr.body.operational_cert
    vrf_out = extract_vrf_output(hdr.body)
    hash = Consensus.header_hash(hdr)
    next_ps = step_praos_state(chain.praos_state, hdr, chain.clock, pp.extra_entropy)

    new_tip = %{
      slot: hdr.body.slot,
      block_no: hdr.body.block_number,
      hash: hash,
      issuer_vkey: hdr.body.issuer_vkey,
      ocert_seq_no: seq_no,
      vrf_output: vrf_out,
      consensus_era: Map.get(hdr, :consensus_era, :praos)
    }

    next_history =
      Enum.take(
        [%{tip: new_tip, praos_state: next_ps} | chain.history],
        chain.clock.security_param + 1
      )

    hashes =
      MapSet.new(next_history, fn e -> if(e.tip == :origin, do: :origin, else: e.tip.hash) end)

    {:ok,
     %{chain | tip: new_tip, praos_state: next_ps, history: next_history, history_hashes: hashes}}
  end

  defp validate_and_step_chain(chain, hdr, body_parts, %State{} = st, pool_distrs, true, opts) do
    pp = st.pparams

    val_opts = [
      clock: chain.clock,
      now_ms: Keyword.get(opts, :now_ms, System.system_time(:millisecond)),
      ledger_view: ledger_view_from_pp(pp),
      max_major_pv: chain.clock.max_major_pv,
      gen_delegs: st.gen_delegs,
      d: pp.d,
      extra_entropy: pp.extra_entropy
    ]

    with :ok <- Consensus.validate_block_body(hdr, body_parts),
         {:ok, next_chain, _hash} <-
           ChainSelection.apply_header(chain, hdr, pool_distrs, val_opts) do
      {:ok, next_chain}
    end
  end

  defp validate_and_step_chain(chain, hdr, body_parts, pp, pool_distrs, true, opts) do
    val_opts = [
      clock: chain.clock,
      now_ms: Keyword.get(opts, :now_ms, System.system_time(:millisecond)),
      ledger_view: ledger_view_from_pp(pp),
      max_major_pv: chain.clock.max_major_pv
    ]

    with :ok <- Consensus.validate_block_body(hdr, body_parts),
         {:ok, next_chain, _hash} <-
           ChainSelection.apply_header(chain, hdr, pool_distrs, val_opts) do
      {:ok, next_chain}
    end
  end

  defp advance_epochs_distrs_and_clock(st, pool_distrs, slot_epoch, clock, _dijkstra_gen)
       when slot_epoch <= st.epoch do
    {st, pool_distrs, clock}
  end

  defp advance_epochs_distrs_and_clock(st, pool_distrs, slot_epoch, clock, dijkstra_gen) do
    Enum.reduce((st.epoch + 1)..slot_epoch, {st, pool_distrs, clock}, fn next_ep,
                                                                         {cur_st, cur_pds,
                                                                          cur_clock} ->
      raw_next_st = EpochBoundary.apply_new_epoch(cur_st, next_ep)

      next_clock =
        if raw_next_st.era != cur_st.era do
          SlotClock.transition_era(cur_clock, raw_next_st.era, next_ep)
        else
          cur_clock
        end

      next_st =
        if raw_next_st.era != cur_st.era and raw_next_st.era == :dijkstra do
          raw_next_st
          |> ensure_dijkstra_v4_cost_model(dijkstra_gen)
          |> ensure_dijkstra_min_pool_margin(dijkstra_gen)
          |> ensure_dijkstra_leios_params(dijkstra_gen)
        else
          raw_next_st
        end

      updated_pds = Map.merge(cur_pds, SnapshotUtil.pool_distrs_from_ledger_state(next_st))
      {next_st, updated_pds, next_clock}
    end)
  end

  defp compute_avvm_deletes(
         %State{stashed_avvm_utxos: old_stashed},
         %State{stashed_avvm_utxos: new_stashed}
       )
       when map_size(old_stashed) > 0 and map_size(new_stashed) == 0 do
    old_stashed
    |> Map.keys()
    |> Enum.map(&StoreAccess.encode_tx_in_key/1)
  end

  defp compute_avvm_deletes(_old, _new), do: []

  defp maybe_prepend_era_bounds(puts, clock1, clock0) when clock1 == clock0, do: puts

  defp maybe_prepend_era_bounds(puts, clock1, _clock0) do
    [{@extra_era_bounds, :erlang.term_to_binary(SlotClock.era_bounds(clock1))} | puts]
  end

  defp maybe_compute_rupd(%State{reward_update: nil} = st, clock, slot, rupd_offset) do
    ep_start = SlotClock.epoch_first_slot(clock, st.epoch)

    if EpochBoundary.rupd_ready?(slot, ep_start, rupd_offset) do
      %{st | reward_update: EpochBoundary.compute_reward_update(st)}
    else
      st
    end
  end

  defp maybe_compute_rupd(st, _clock, _slot, _rupd_offset), do: st

  defp fetch_needed_utxos(store, txs) do
    txs
    |> Enum.flat_map(&TxDecoder.all_referenced_tx_ins/1)
    |> Enum.uniq()
    |> Enum.reduce(%{}, fn tx_in, acc ->
      case StoreAccess.get_utxo_decoded(store, tx_in) do
        {:ok, out} ->
          Map.put(acc, tx_in, out)

        :not_found ->
          acc

        {:error, reason} ->
          Log.warning("chain_db", "utxo_decode_failed", %{reason: inspect(reason)})
          acc
      end
    end)
  end

  defp compute_utxo_delta(initial_utxos, final_utxo) do
    deletes =
      initial_utxos
      |> Enum.reject(fn {ref, _out} -> Map.has_key?(final_utxo, ref) end)
      |> Enum.map(fn {ref, _out} -> StoreAccess.encode_tx_in_key(ref) end)

    inserts =
      final_utxo
      |> Enum.reject(fn {ref, _out} -> Map.has_key?(initial_utxos, ref) end)
      |> Enum.map(fn {ref, out} ->
        {StoreAccess.encode_tx_in_key(ref), MemPackTxOut.encode(ensure_address_raw(out))}
      end)

    {deletes, inserts}
  end

  defp ensure_address_raw(%{address_raw: raw} = out) when is_binary(raw), do: out

  defp ensure_address_raw(%{address: addr} = out) when is_binary(addr) do
    Map.put(out, :address_raw, addr)
  end

  defp ensure_address_raw(out), do: out

  defp maybe_promote_immutable(
         vol,
         imm,
         imm_by_slot,
         imm_by_hash,
         tip_hash,
         snap_tip,
         k,
         store,
         vol_ledgers,
         prev_imm_tip_entry,
         clock,
         era_history,
         config,
         imm_persist,
         store_tip,
         imm_overlay,
         leios_store
       ) do
    anchor = current_anchor_hash(imm, snap_tip)

    case Volatile.chain_to_tip(vol, tip_hash, anchor) do
      {:ok, chain} ->
        promote_count = max(length(chain) - k, 0)

        if promote_count == 0 do
          {:ok, vol, imm, prev_imm_tip_entry, imm_persist.blocks_since,
           imm_persist.persisted_epoch, imm_overlay}
        else
          to_promote = Enum.take(chain, promote_count)

          append_res =
            Enum.reduce_while(to_promote, {:ok, {imm, []}}, fn info, {:ok, {cur_imm, acc}} ->
              with {:ok, raw_bytes, _} <- Volatile.get_block(vol, info.hash),
                   is_ebb = ebb_wrapped_bytes?(raw_bytes),
                   {:ok, next_imm, _entry} <-
                     Immutable.append(cur_imm, %{
                       slot: info.slot,
                       hash: info.hash,
                       bytes: raw_bytes,
                       is_ebb: is_ebb
                     })
                     |> check_storage_write(:immutable_append, cur_imm.dir) do
                {:cont,
                 {:ok,
                  {next_imm,
                   [
                     %{slot: info.slot, block_no: info.block_no, hash: info.hash, is_ebb: is_ebb}
                     | acc
                   ]}}}
              else
                {:error, _} = err -> {:halt, err}
                other -> {:halt, check_storage_write(other, :immutable_append, cur_imm.dir)}
              end
            end)

          last_promoted = List.last(to_promote)

          with {:ok, {imm2, new_entries}} <- append_res,
               ordered_entries = Enum.reverse(new_entries),
               :ok <-
                 persist_imm_entries(store, imm_by_slot, imm_by_hash, ordered_entries, true),
               gc_slot =
                 if(List.last(ordered_entries).is_ebb,
                   do: last_promoted.slot,
                   else: last_promoted.slot + 1
                 ),
               {:ok, vol2, _} <-
                 Volatile.gc(vol, gc_slot)
                 |> check_storage_write(:volatile_gc, vol.dir),
               :ok <-
                 LedgerStore.set_metadata(
                   store,
                   %{
                     immutable_floor: %{
                       slot: last_promoted.slot,
                       block_no: last_promoted.block_no
                     }
                   },
                   sync: true
                 )
                 |> check_storage_write(:set_metadata, store.path),
               {:ok, next_imm_tip_entry, next_blocks_since, next_persisted_epoch,
                next_imm_overlay} <-
                 persist_promoted_imm_entry(
                   last_promoted,
                   ordered_entries,
                   promote_count,
                   imm2,
                   vol_ledgers,
                   prev_imm_tip_entry,
                   store,
                   clock,
                   era_history,
                   config,
                   imm_persist,
                   store_tip,
                   imm_overlay,
                   leios_store
                 ) do
            {:ok, vol2, imm2, next_imm_tip_entry, next_blocks_since, next_persisted_epoch,
             next_imm_overlay}
          end
        end

      _ ->
        {:ok, vol, imm, prev_imm_tip_entry, imm_persist.blocks_since, imm_persist.persisted_epoch,
         imm_overlay}
    end
  end

  defp persist_promoted_imm_entry(
         last_promoted,
         ordered_entries,
         promote_count,
         imm2,
         vol_ledgers,
         prev_imm_tip_entry,
         store,
         clock,
         era_history,
         config,
         imm_persist,
         store_tip,
         imm_overlay,
         leios_store
       ) do
    entry_res =
      case Map.get(vol_ledgers, last_promoted.hash) do
        %{tip: t, ledger_state: ls, praos_state: ps, pool_distrs: pds} ->
          stripped = %{ls | utxo: %{}, snapshots: %{}} |> strip_in_memory_leios_seen(leios_store)
          pruned_pds = prune_pool_distrs(pds, ls.epoch)

          {:ok,
           %{
             tip: t,
             ledger_state: stripped,
             snapshots: ls.snapshots,
             praos_state: ps,
             pool_distrs: pruned_pds
           }, nil}

        _ ->
          reconstruct_promoted_imm_entry(
            imm2,
            ordered_entries,
            prev_imm_tip_entry,
            store,
            clock,
            era_history,
            config,
            store_tip,
            imm_overlay,
            leios_store
          )
      end

    case entry_res do
      {:ok, entry, next_imm_overlay} ->
        entry_epoch = imm_entry_epoch(entry)
        epoch_changed? = entry_epoch != imm_persist.persisted_epoch
        next_blocks = imm_persist.blocks_since + promote_count

        if epoch_changed? or next_blocks >= imm_persist.interval do
          case StoreAccess.put_extra_batch(
                 store,
                 imm_entry_extra_puts(entry, epoch_changed?),
                 sync: true
               )
               |> check_storage_write(:put_extra_batch, store.path) do
            :ok -> {:ok, entry, 0, entry_epoch, next_imm_overlay}
            {:error, _} = err -> err
          end
        else
          {:ok, entry, next_blocks, imm_persist.persisted_epoch, next_imm_overlay}
        end

      _ ->
        {:ok, prev_imm_tip_entry, imm_persist.blocks_since, imm_persist.persisted_epoch, nil}
    end
  end

  defp resolve_imm_anchor_coords(imm, hash) do
    case Immutable.get_by_hash(imm, hash) do
      {:ok, raw_wrapped, _entry} ->
        case Point.decode_wrapped_block(raw_wrapped) do
          {:ok, dw} -> {dw.slot, dw.block_no}
          _ -> fallback_imm_anchor_coords(imm, hash)
        end

      _ ->
        fallback_imm_anchor_coords(imm, hash)
    end
  end

  defp fallback_imm_anchor_coords(imm, hash) do
    case Immutable.tip(imm) do
      %{header_hash: ^hash} = entry -> {imm_entry_slot(entry, imm.chunk_size), 0}
      _ -> {0, 0}
    end
  end

  defp ebb_wrapped_bytes?(<<130, 0, _::binary>>), do: true
  defp ebb_wrapped_bytes?(<<159, 0, _::binary>>), do: true
  defp ebb_wrapped_bytes?(_), do: false

  defp imm_entry_slot(%{is_ebb: true, block_or_ebb: epoch}, chunk_size), do: epoch * chunk_size
  defp imm_entry_slot(%{block_or_ebb: slot}, _chunk_size), do: slot

  defp maybe_startup_volatile_gc(vol, imm, %{slot: tip_slot}) do
    case Immutable.tip(imm) do
      %{} = imm_tip ->
        imm_slot = imm_entry_slot(imm_tip, imm.chunk_size)
        gc_slot = if Map.get(imm_tip, :is_ebb, false), do: imm_slot, else: imm_slot + 1

        if tip_slot >= imm_slot do
          with {:ok, vol2, _} <-
                 Volatile.gc(vol, gc_slot)
                 |> check_storage_write(:volatile_gc, vol.dir) do
            {:ok, vol2}
          end
        else
          {:ok, vol}
        end

      nil ->
        {:ok, vol}
    end
  end

  defp maybe_startup_volatile_gc(vol, _imm, _tip), do: {:ok, vol}

  defp reconstruct_promoted_imm_entry(
         imm,
         ordered_entries,
         prev_imm_tip_entry,
         store,
         clock,
         era_history,
         config,
         store_tip,
         cached_imm_overlay,
         leios_store
       )

  defp reconstruct_promoted_imm_entry(
         _imm,
         _ordered_entries,
         nil,
         _store,
         _clock,
         _era_history,
         _config,
         _store_tip,
         _cached_imm_overlay,
         _leios_store
       ),
       do: :error

  defp reconstruct_promoted_imm_entry(
         imm,
         ordered_entries,
         prev_imm_tip_entry,
         store,
         clock,
         era_history,
         config,
         store_tip,
         cached_imm_overlay,
         leios_store
       ) do
    init_overlay_res =
      case cached_imm_overlay do
        %{store_tip: ^store_tip, imm_tip: cached_imm_tip, overlay: ov}
        when store_tip != nil and cached_imm_tip == prev_imm_tip_entry.tip ->
          {:ok, ov}

        _ ->
          LedgerStore.read_undo_overlay(store, prev_imm_tip_entry.tip)
      end

    with {:ok, init_overlay} <- init_overlay_res do
      init_ls = %{
        prev_imm_tip_entry.ledger_state
        | utxo: %{},
          snapshots:
            Map.get(prev_imm_tip_entry, :snapshots, prev_imm_tip_entry.ledger_state.snapshots)
      }

      init_acc =
        {prev_imm_tip_entry.tip, init_ls, prev_imm_tip_entry.praos_state,
         prev_imm_tip_entry.pool_distrs, init_overlay, clock, era_history}

      Enum.reduce_while(ordered_entries, {:ok, init_acc}, fn info,
                                                             {:ok,
                                                              {cur_tip, cur_ls, cur_ps, cur_pds,
                                                               ov, cur_clock, cur_eh}} ->
        with {:ok, raw_wrapped, _entry} <-
               immutable_get_by_hash(imm, nil, info.hash, info.slot),
             {:ok, dw} <- Point.decode_wrapped_block(raw_wrapped),
             {:ok, hdr, _body_parts} <- Consensus.decode_block_header(raw_wrapped),
             {:ok, bbody} <- Bbody.decode_block_raw(raw_wrapped),
             slot_epoch = SlotClock.slot_to_epoch(cur_clock, dw.slot),
             {st1, pds1, next_clock} =
               advance_epochs_distrs_and_clock(
                 cur_ls,
                 cur_pds,
                 slot_epoch,
                 cur_clock,
                 config.dijkstra_genesis
               ),
             :ok <- check_block_era(dw.era, st1),
             next_eh =
               if(next_clock == cur_clock,
                 do: cur_eh,
                 else: TonicNode.Config.build_era_history(next_clock)
               ),
             st2 = maybe_compute_rupd(st1, next_clock, dw.slot, config.rupd_offset),
             next_ps =
               if(cur_ps != nil, do: step_praos_state(cur_ps, hdr, next_clock), else: nil),
             ctx = build_block_ctx(dw.slot, cur_tip, st2, next_clock, config.network_id, next_eh),
             {:ok, next_ls, fetched, _eb_ids} <-
               apply_replay_block(
                 bbody,
                 dw,
                 st2,
                 ctx,
                 leios_store,
                 &fetch_needed_utxos_with_overlay(store, ov, &1)
               ) do
          next_ov = apply_utxo_delta_to_overlay(ov, fetched, next_ls.utxo)
          next_tip = %{slot: dw.slot, block_no: dw.block_no, hash: dw.hash}
          clean_next_ls = %{next_ls | utxo: %{}}

          {:cont,
           {:ok,
            {next_tip, clean_next_ls, next_ps, prune_pool_distrs(pds1, clean_next_ls.epoch),
             next_ov, next_clock, next_eh}}}
        else
          err -> {:halt, {:error, err}}
        end
      end)
      |> case do
        {:ok, {final_tip, final_ls, final_ps, final_pds, final_ov, _final_clk, _final_eh}} ->
          next_cached_overlay =
            if store_tip != nil do
              %{store_tip: store_tip, imm_tip: final_tip, overlay: final_ov}
            else
              nil
            end

          {:ok,
           %{
             tip: final_tip,
             ledger_state: %{final_ls | utxo: %{}, snapshots: %{}},
             snapshots: final_ls.snapshots,
             praos_state: final_ps,
             pool_distrs: final_pds
           }, next_cached_overlay}

        err ->
          err
      end
    end
  end

  defp advance_imm_overlay_for_tip(nil, _prev_tip, _new_tip, _tip_undo), do: nil

  defp advance_imm_overlay_for_tip(
         %{store_tip: prev_tip, imm_tip: imm_tip, overlay: ov},
         prev_tip,
         new_tip,
         %{spent: spent, created: created}
       ) do
    deleted1 =
      Enum.reduce(created, ov.deleted, fn tx_in, d_acc ->
        raw_k = StoreAccess.encode_tx_in_key(tx_in)

        if Map.has_key?(ov.restored, raw_k) or MapSet.member?(d_acc, raw_k) do
          d_acc
        else
          MapSet.put(d_acc, raw_k)
        end
      end)

    restored1 =
      Enum.reduce(spent, ov.restored, fn {tx_in, out}, r_acc ->
        raw_k = StoreAccess.encode_tx_in_key(tx_in)

        if Map.has_key?(r_acc, raw_k) or MapSet.member?(deleted1, raw_k) do
          r_acc
        else
          Map.put(r_acc, raw_k, MemPackTxOut.encode(ensure_address_raw(out)))
        end
      end)

    %{store_tip: new_tip, imm_tip: imm_tip, overlay: %{deleted: deleted1, restored: restored1}}
  end

  defp advance_imm_overlay_for_tip(_cached, _prev_tip, _new_tip, _tip_undo), do: nil

  defp fetch_needed_utxos_with_overlay(store, ov, txs) do
    deleted = ov.deleted
    restored = ov.restored

    txs
    |> Enum.flat_map(&TxDecoder.all_referenced_tx_ins/1)
    |> Enum.uniq()
    |> Enum.reduce(%{}, fn tx_in, acc ->
      raw_k = StoreAccess.encode_tx_in_key(tx_in)

      cond do
        Map.has_key?(restored, raw_k) ->
          case MemPackTxOut.decode(Map.fetch!(restored, raw_k)) do
            {:ok, out} -> Map.put(acc, tx_in, out)
            _ -> acc
          end

        MapSet.member?(deleted, raw_k) ->
          acc

        true ->
          case StoreAccess.get_utxo_decoded(store, tx_in) do
            {:ok, out} ->
              Map.put(acc, tx_in, out)

            :not_found ->
              acc

            {:error, reason} ->
              Log.warning("chain_db", "utxo_decode_failed", %{reason: inspect(reason)})
              acc
          end
      end
    end)
  end

  defp apply_utxo_delta_to_overlay(ov, initial_fetched, final_utxo) do
    {deletes, inserts} = compute_utxo_delta(initial_fetched, final_utxo)
    d1 = Enum.reduce(deletes, ov.deleted, &MapSet.put(&2, &1))
    r1 = Map.drop(ov.restored, deletes)
    d2 = Enum.reduce(inserts, d1, fn {k, _v}, acc -> MapSet.delete(acc, k) end)
    r2 = Enum.reduce(inserts, r1, fn {k, v}, acc -> Map.put(acc, k, v) end)
    %{deleted: d2, restored: r2}
  end

  defp ensure_read_view_registry do
    case :ets.whereis(@read_view_registry) do
      :undefined ->
        try do
          :ets.new(@read_view_registry, [:set, :public, :named_table, read_concurrency: true])
        rescue
          ArgumentError -> :ok
        end

      _ ->
        :ok
    end
  end

  defp register_read_view(read_view) do
    ensure_read_view_registry()
    :ets.insert(@read_view_registry, {self(), read_view})
    :ok
  end

  defp unregister_read_view do
    case :ets.whereis(@read_view_registry) do
      :undefined -> :ok
      _ -> :ets.delete(@read_view_registry, self())
    end
  rescue
    ArgumentError -> :ok
  end

  defp lookup_read_view_table(db) do
    with pid when is_pid(pid) <- GenServer.whereis(db),
         tab when tab != :undefined <- :ets.whereis(@read_view_registry),
         [{^pid, rv}] <- :ets.lookup(tab, pid) do
      {:ok, rv}
    else
      _ -> :none
    end
  rescue
    ArgumentError -> :none
  end

  defp safe_ets_lookup(tab, key) do
    :ets.lookup(tab, key)
  rescue
    ArgumentError -> []
  end

  defp lookup_read_view(db) do
    with {:ok, rv} <- lookup_read_view_table(db),
         [{:view, view}] <- safe_ets_lookup(rv, :view) do
      {:ok, rv, view}
    else
      _ -> :none
    end
  end

  defp read_with_view_retry(db, fun, attempts \\ 3) do
    case lookup_read_view(db) do
      {:ok, tab, view} ->
        case safe_read_with_view(tab, view, fun) do
          {:ok, _} = ok ->
            ok

          {:retry, _} when attempts > 1 ->
            Process.sleep(1)
            read_with_view_retry(db, fun, attempts - 1)

          _ ->
            :fallback
        end

      :none ->
        :fallback
    end
  end

  defp safe_read_with_view(tab, view, fun) do
    res = fun.(view)

    case :ets.lookup(tab, :view) do
      [{:view, %{gen: gen}}] when gen == view.gen -> res
      _ -> {:retry, :view_changed}
    end
  rescue
    ArgumentError -> {:retry, :ets_deleted}
  end

  defp publish_read_view(%{read_view: read_view} = state) do
    next_gen = Map.get(state, :read_view_gen, 0) + 1
    anchor = current_anchor_hash(state.imm, state.snapshot_tip)

    vol_chain =
      case state.tip do
        :origin ->
          []

        t ->
          case Volatile.chain_to_tip(state.vol, t.hash, anchor) do
            {:ok, c} -> c
            _ -> []
          end
      end

    vol_set = MapSet.new(vol_chain, fn i -> {i.slot, i.hash} end)
    vol_hashes = MapSet.new(vol_chain, & &1.hash)

    view = %{
      gen: next_gen,
      tip: state.tip,
      snapshot_tip: state.snapshot_tip,
      imm: state.imm,
      vol: state.vol,
      imm_by_slot: state.imm_by_slot,
      imm_by_hash: state.imm_by_hash,
      active_vol_chain: vol_chain,
      active_vol_set: vol_set,
      active_vol_hashes: vol_hashes
    }

    imm_slot = immutable_slot_from_view(state)
    :ets.insert(read_view, [{:view, view}, {:immutable_slot, imm_slot}])
    %{state | read_view_gen: next_gen}
  end

  defp publish_read_view(state), do: state

  defp immutable_slot_from_view(view) do
    case Immutable.tip(view.imm) do
      %{header_hash: hash} = tip_entry ->
        case :ets.lookup(view.imm_by_hash, hash) do
          [{^hash, s, _b}] -> s
          _ -> imm_entry_slot(tip_entry, view.imm.chunk_size)
        end

      nil ->
        case view.snapshot_tip do
          %{slot: slot} when is_integer(slot) -> slot
          _ -> 0
        end
    end
  end

  defp point_hash_on_active_chain?(view, hash) do
    cond do
      view.tip != :origin and view.tip.hash == hash ->
        true

      view.snapshot_tip != :origin and view.snapshot_tip.hash == hash ->
        true

      :ets.member(view.imm_by_hash, hash) ->
        true

      Map.has_key?(view, :active_vol_hashes) ->
        MapSet.member?(view.active_vol_hashes, hash)

      true ->
        anchor = current_anchor_hash(view.imm, view.snapshot_tip)

        case view.tip do
          :origin ->
            false

          t ->
            case Volatile.chain_to_tip(view.vol, t.hash, anchor) do
              {:ok, c} -> Enum.any?(c, fn i -> i.hash == hash end)
              _ -> false
            end
        end
    end
  end

  defp compute_find_intersect(state, points) do
    net_tip = to_net_tip(state.tip)

    vol_set =
      case Map.fetch(state, :active_vol_set) do
        {:ok, s} -> s
        :error -> active_volatile_point_set(state)
      end

    found =
      Enum.find(points, fn
        :origin -> state.snapshot_tip == :origin
        {slot, hash} -> point_on_active_chain_fast?(state, vol_set, slot, hash)
      end)

    case found do
      nil -> {:not_found, net_tip}
      pt -> {:found, pt, net_tip}
    end
  end

  defp compute_block_range_result(state, from_pt, to_pt) do
    case compute_block_range_points(state, from_pt, to_pt) do
      {:ok, pt_refs} ->
        blocks =
          Enum.reduce_while(pt_refs, {:ok, []}, fn ref, {:ok, acc} ->
            case read_block_by_ref_result(state, ref) do
              {:ok, {:ok, bytes}} -> {:cont, {:ok, [bytes | acc]}}
              {:ok, :not_found} -> {:halt, {:ok, :not_found}}
              {:retry, _} = retry -> {:halt, retry}
            end
          end)

        case blocks do
          {:ok, :not_found} -> {:ok, :not_found}
          {:ok, rev} -> {:ok, {:ok, Enum.reverse(rev)}}
          {:retry, _} = retry -> retry
        end

      :not_found ->
        {:ok, :not_found}
    end
  end

  defp compute_next_after_result(state, cursor, mode) do
    net_tip = to_net_tip(state.tip)

    vol_chain =
      case Map.fetch(state, :active_vol_chain) do
        {:ok, c} ->
          c

        :error ->
          anchor = current_anchor_hash(state.imm, state.snapshot_tip)

          case state.tip do
            :origin ->
              []

            t ->
              case Volatile.chain_to_tip(state.vol, t.hash, anchor) do
                {:ok, c} -> c
                _ -> []
              end
          end
      end

    snap_pt =
      if state.snapshot_tip == :origin,
        do: :origin,
        else: {state.snapshot_tip.slot, state.snapshot_tip.hash}

    cond do
      cursor == :origin or cursor == snap_pt ->
        case :ets.first(state.imm_by_slot) do
          :"$end_of_table" ->
            case vol_chain do
              [] -> {:ok, :at_tip}
              [first | _] -> serve_vol_info(state.vol, first, mode, net_tip)
            end

          first_slot ->
            case :ets.lookup(state.imm_by_slot, first_slot) do
              [{^first_slot, bno, hash}] ->
                serve_imm_entry(
                  state.imm,
                  %{slot: first_slot, block_no: bno, hash: hash},
                  mode,
                  net_tip
                )

              [] ->
                {:retry, :imm_slot_missing}
            end
        end

      true ->
        case Enum.find_index(vol_chain, fn info -> {info.slot, info.hash} == cursor end) do
          idx when is_integer(idx) ->
            case Enum.at(vol_chain, idx + 1) do
              nil -> {:ok, :at_tip}
              next_info -> serve_vol_info(state.vol, next_info, mode, net_tip)
            end

          nil ->
            {c_slot, c_hash} = cursor

            case :ets.lookup(state.imm_by_hash, c_hash) do
              [{^c_hash, ^c_slot, _bno}] ->
                case :ets.next(state.imm_by_slot, c_slot) do
                  :"$end_of_table" ->
                    case vol_chain do
                      [] -> {:ok, :at_tip}
                      [first | _] -> serve_vol_info(state.vol, first, mode, net_tip)
                    end

                  next_slot ->
                    case :ets.lookup(state.imm_by_slot, next_slot) do
                      [{^next_slot, next_bno, next_h}] ->
                        serve_imm_entry(
                          state.imm,
                          %{slot: next_slot, block_no: next_bno, hash: next_h},
                          mode,
                          net_tip
                        )

                      [] ->
                        {:retry, :imm_slot_missing}
                    end
                end

              _ ->
                rollback_pt = find_rollback_ancestor(state, vol_chain, c_hash)
                {:ok, {:roll_backward, rollback_pt, net_tip}}
            end
        end
    end
  end

  defp find_rollback_ancestor(state, vol_chain, hash) do
    vol_set = MapSet.new(vol_chain, & &1.hash)
    walk_ancestor(state.vol, vol_set, state.imm_by_hash, state.snapshot_tip, hash, 0)
  end

  defp walk_ancestor(_vol, _vol_set, _imm_by_hash, snap_tip, _hash, depth) when depth > 4_096 do
    if snap_tip == :origin, do: :origin, else: {snap_tip.slot, snap_tip.hash}
  end

  defp walk_ancestor(vol, vol_set, imm_by_hash, snap_tip, hash, depth) do
    case Volatile.get_info(vol, hash) do
      {:ok, info} ->
        cond do
          MapSet.member?(vol_set, info.prev_hash) ->
            {:ok, prev} = Volatile.get_info(vol, info.prev_hash)
            {prev.slot, prev.hash}

          true ->
            case :ets.lookup(imm_by_hash, info.prev_hash) do
              [{_h, imm_slot, _bno}] ->
                {imm_slot, info.prev_hash}

              [] ->
                cond do
                  snap_tip != :origin and info.prev_hash == snap_tip.hash ->
                    {snap_tip.slot, snap_tip.hash}

                  info.prev_hash == <<0::256>> ->
                    :origin

                  true ->
                    walk_ancestor(vol, vol_set, imm_by_hash, snap_tip, info.prev_hash, depth + 1)
                end
            end
        end

      :not_found ->
        if snap_tip == :origin, do: :origin, else: {snap_tip.slot, snap_tip.hash}
    end
  end

  defp serve_imm_entry(imm, entry, mode, net_tip) do
    case immutable_get_by_hash(imm, nil, entry.hash, entry.slot) do
      {:ok, bytes, _sec} ->
        item = format_served_item(bytes, mode)
        {:ok, {:roll_forward, item, {entry.slot, entry.hash}, net_tip}}

      _ ->
        {:retry, :imm_not_found}
    end
  end

  defp serve_vol_info(vol, info, mode, net_tip) do
    case Volatile.get_block(vol, info.hash) do
      {:ok, bytes, _meta} ->
        item = format_served_item(bytes, mode)
        {:ok, {:roll_forward, item, {info.slot, info.hash}, net_tip}}

      {:error, reason} ->
        {:retry, reason}

      :not_found ->
        {:retry, :vol_not_found}
    end
  end

  defp format_served_item(raw_wrapped, :blocks), do: raw_wrapped

  defp format_served_item(raw_wrapped, :headers) do
    {:ok, blk} = Point.decode_wrapped_block(raw_wrapped)
    Point.wrapped_header_from_block(blk)
  end

  defp compute_block_range_points(state, {from_slot, from_hash}, {to_slot, to_hash})
       when is_integer(from_slot) and is_binary(from_hash) and is_integer(to_slot) and
              is_binary(to_hash) do
    if from_slot > to_slot do
      :not_found
    else
      with {:ok, vol_from} <- Volatile.get_info(state.vol, from_hash),
           {:ok, _vol_to} <- Volatile.get_info(state.vol, to_hash),
           true <- vol_from.slot == from_slot,
           vol_anchor =
             if(vol_from.prev_hash == <<0::256>>, do: :origin, else: vol_from.prev_hash),
           {:ok, vol_slice} when vol_slice != [] <-
             Volatile.chain_to_tip(state.vol, to_hash, vol_anchor) do
        if hd(vol_slice).hash == from_hash and length(vol_slice) <= @max_block_fetch_range do
          {:ok, Enum.map(vol_slice, fn i -> {:vol, i.slot, i.hash} end)}
        else
          compute_active_range_points(state, from_slot, from_hash, to_slot, to_hash)
        end
      else
        _ -> compute_active_range_points(state, from_slot, from_hash, to_slot, to_hash)
      end
    end
  end

  defp compute_block_range_points(_state, _from_pt, _to_pt), do: :not_found

  defp compute_active_range_points(state, from_slot, from_hash, to_slot, to_hash) do
    anchor = current_anchor_hash(state.imm, state.snapshot_tip)

    vol_chain =
      case state.tip do
        :origin ->
          []

        t ->
          case Volatile.chain_to_tip(state.vol, t.hash, anchor) do
            {:ok, c} -> Enum.map(c, fn i -> {:vol, i.slot, i.hash} end)
            _ -> []
          end
      end

    from_in_imm? =
      match?([{^from_hash, ^from_slot, _}], :ets.lookup(state.imm_by_hash, from_hash))

    to_in_imm? = match?([{^to_hash, ^to_slot, _}], :ets.lookup(state.imm_by_hash, to_hash))

    from_vol_idx =
      Enum.find_index(vol_chain, fn {_, s, h} -> s == from_slot and h == from_hash end)

    to_vol_idx = Enum.find_index(vol_chain, fn {_, s, h} -> s == to_slot and h == to_hash end)

    cond do
      is_integer(from_vol_idx) and is_integer(to_vol_idx) and from_vol_idx <= to_vol_idx ->
        count = to_vol_idx - from_vol_idx + 1

        if count <= @max_block_fetch_range do
          {:ok, Enum.slice(vol_chain, from_vol_idx..to_vol_idx)}
        else
          :not_found
        end

      from_in_imm? and to_in_imm? ->
        collect_imm_range(state.imm_by_slot, from_slot, to_slot, @max_block_fetch_range, [])

      from_in_imm? and is_integer(to_vol_idx) ->
        with {:ok, imm_part} <-
               collect_imm_range(
                 state.imm_by_slot,
                 from_slot,
                 :infinity,
                 @max_block_fetch_range,
                 []
               ) do
          vol_part = Enum.slice(vol_chain, 0..to_vol_idx)

          if length(imm_part) + length(vol_part) <= @max_block_fetch_range do
            {:ok, imm_part ++ vol_part}
          else
            :not_found
          end
        end

      true ->
        :not_found
    end
  end

  defp collect_imm_range(_tab, _slot, _end_slot, remaining, _acc) when remaining < 0,
    do: :not_found

  defp collect_imm_range(tab, slot, end_slot, remaining, acc) do
    case :ets.lookup(tab, slot) do
      [{^slot, _bno, hash}] ->
        entry = {:imm, slot, hash}
        next_acc = [entry | acc]

        if end_slot != :infinity and slot >= end_slot do
          {:ok, Enum.reverse(next_acc)}
        else
          case :ets.next(tab, slot) do
            :"$end_of_table" ->
              if end_slot == :infinity, do: {:ok, Enum.reverse(next_acc)}, else: :not_found

            next_slot ->
              collect_imm_range(tab, next_slot, end_slot, remaining - 1, next_acc)
          end
        end

      [] ->
        :not_found
    end
  end

  defp read_block_by_ref(state, pt_ref) do
    case read_block_by_ref_result(state, pt_ref) do
      {:ok, res} -> res
      {:retry, _} -> :not_found
    end
  end

  defp read_block_by_ref_result(state, {:imm, slot, hash}) do
    case immutable_get_by_hash(state.imm, state.imm_by_hash, hash, slot) do
      {:ok, bytes, _sec} -> {:ok, {:ok, bytes}}
      _ -> {:retry, :imm_not_found}
    end
  end

  defp read_block_by_ref_result(state, {:vol, _slot, hash}) do
    case Volatile.get_block(state.vol, hash) do
      {:ok, bytes, _meta} -> {:ok, {:ok, bytes}}
      :not_found -> {:ok, :not_found}
      {:error, reason} -> {:retry, reason}
    end
  end

  defp read_block_by_ref_result(state, {slot, hash}) do
    case Volatile.get_block(state.vol, hash) do
      {:ok, bytes, _meta} ->
        {:ok, {:ok, bytes}}

      {:error, reason} ->
        {:retry, reason}

      :not_found ->
        case immutable_get_by_hash(state.imm, state.imm_by_hash, hash, slot) do
          {:ok, bytes, _sec} -> {:ok, {:ok, bytes}}
          _ -> {:ok, :not_found}
        end
    end
  end

  defp read_block_by_ref_result(_state, _), do: {:ok, :not_found}

  defp lookup_block_by_no(state, block_no) when is_integer(block_no) and block_no >= 0 do
    anchor = current_anchor_hash(state.imm, state.snapshot_tip)

    vol_match =
      case state.tip do
        :origin ->
          nil

        %{block_no: ^block_no} = t ->
          t

        t ->
          case Volatile.chain_to_tip(state.vol, t.hash, anchor) do
            {:ok, c} ->
              case Enum.find(c, &(&1.block_no == block_no)) do
                nil -> nil
                i -> %{slot: i.slot, block_no: i.block_no, hash: i.hash}
              end

            _ ->
              nil
          end
      end

    cond do
      vol_match != nil ->
        {:ok, vol_match}

      state.snapshot_tip != :origin and state.snapshot_tip.block_no == block_no ->
        {:ok, state.snapshot_tip}

      true ->
        case :ets.match_object(state.imm_by_slot, {:_, block_no, :_}) do
          [{slot, ^block_no, hash} | _] -> {:ok, %{slot: slot, block_no: block_no, hash: hash}}
          [] -> :not_found
        end
    end
  end

  defp lookup_block_by_no(_state, _), do: :not_found

  defp current_era_idx(acq) do
    era_from_clock =
      if acq.tip != :origin and acq.clock != nil do
        slot = acq.tip.slot

        Enum.find_value(acq.clock.eras, fn era ->
          if era.start_slot != nil and era.start_slot <= slot and
               (era.end_slot == nil or slot < era.end_slot) do
            era.index
          end
        end)
      end

    era_from_clock || era_idx_from_pv(acq.ledger_state.pparams.protocol_version)
  end

  defp era_idx_from_pv({maj, _min}) when is_integer(maj) do
    cond do
      maj <= 1 -> 0
      maj == 2 -> 1
      maj == 3 -> 2
      maj == 4 -> 3
      maj in [5, 6] -> 4
      maj in [7, 8] -> 5
      maj in 9..11 -> 6
      maj >= 12 -> 7
    end
  end

  defp era_idx_from_pv(_), do: 6

  defp run_state_query(store, acq, query) do
    case query do
      :get_system_start ->
        {:ok, acq.clock.system_start_ms}

      :get_chain_block_no ->
        {:ok, if(acq.tip == :origin, do: :origin, else: acq.tip.block_no)}

      :get_chain_point ->
        {:ok, if(acq.tip == :origin, do: :origin, else: {acq.tip.slot, acq.tip.hash})}

      :get_interpreter ->
        {:ok, %{eras: acq.clock.eras, stability_window: SlotClock.stability_window(acq.clock)}}

      :get_current_era ->
        {:ok, current_era_idx(acq)}

      {:get_era_start, era_idx} ->
        case Enum.find(acq.clock.eras, &(&1.index == era_idx)) do
          nil ->
            {:ok, nil}

          era ->
            {:ok, %{time_ms: era.start_time_ms, slot: era.start_slot, epoch: era.start_epoch}}
        end

      :debug_ledger_config ->
        {:error, :unsupported_query}

      {:shelley, inner} ->
        run_shelley_query(store, acq, inner)

      _ ->
        {:error, :unsupported_query}
    end
  end

  defp run_shelley_query(_store, acq, :get_ledger_tip) do
    {:ok, if(acq.tip == :origin, do: :origin, else: {acq.tip.slot, acq.tip.hash})}
  end

  defp run_shelley_query(_store, acq, :get_epoch_no) do
    {:ok, acq.ledger_state.epoch}
  end

  defp run_shelley_query(_store, acq, :get_current_pparams) do
    {:ok, acq.ledger_state.pparams}
  end

  defp run_shelley_query(_store, acq, :get_stake_pools) do
    {:ok, Map.keys(acq.ledger_state.pools)}
  end

  defp run_shelley_query(_store, acq, :get_stake_distribution) do
    {pools_map, _tot} = build_current_stake_distribution(acq.ledger_state)
    {:ok, pools_map}
  end

  defp run_shelley_query(_store, acq, :get_stake_distribution2) do
    {pools_map, total_active} = build_current_stake_distribution(acq.ledger_state)
    {:ok, %{pools: pools_map, total_stake: total_active}}
  end

  defp run_shelley_query(_store, acq, {:get_pool_distr, pool_ids}) do
    {pools_map, _total} =
      build_pool_distr_info(acq.ledger_state, Map.get(acq, :pool_distrs), pool_ids)

    {:ok, pools_map}
  end

  defp run_shelley_query(_store, acq, {:get_pool_distr2, pool_ids}) do
    {pools_map, total_active} =
      build_pool_distr_info(acq.ledger_state, Map.get(acq, :pool_distrs), pool_ids)

    {:ok, %{pools: pools_map, total_stake: total_active}}
  end

  defp run_shelley_query(_store, acq, {:get_stake_snapshots, pool_ids}) do
    {:ok, build_stake_snapshots(acq.ledger_state, pool_ids)}
  end

  defp run_shelley_query(_store, acq, :get_constitution) do
    {:ok, acq.ledger_state.constitution}
  end

  defp run_shelley_query(
         _store,
         acq,
         {:get_committee_members_state, cold_creds, hot_creds, statuses}
       ) do
    {:ok, build_committee_members_state(acq.ledger_state, cold_creds, hot_creds, statuses)}
  end

  defp run_shelley_query(_store, acq, :get_gov_state) do
    ls = acq.ledger_state

    tip_slot =
      case acq.tip do
        %{slot: s} when is_integer(s) -> s
        _ -> 0
      end

    era = SlotClock.era_for_slot(acq.clock, tip_slot)
    slot_in_epoch = SlotClock.slot_in_epoch(acq.clock, tip_slot)
    sw = SlotClock.stability_window(acq.clock)
    blocks_in_epoch = Enum.reduce(ls.blocks_cur || %{}, 0, fn {_k, v}, acc -> acc + v end)
    future_pparams_predicted = ls.epoch == 0 or blocks_in_epoch >= 2

    future_pparams_solidified =
      ls.epoch == 0 or (blocks_in_epoch >= 2 and slot_in_epoch >= era.epoch_size - 2 * sw)

    future_pparams_none =
      ls.epoch == 0 and
        not match?(%{ratify_state: %{enacted: [_ | _]}}, ls.drep_pulser_ratify)

    {:ok,
     %{
       proposals_roots: ls.proposals_roots,
       proposals: ls.proposals,
       committee_present: ls.committee_present,
       committee_members: ls.committee_members,
       committee_quorum: ls.committee_quorum,
       constitution: ls.constitution,
       cur_pparams: ls.pparams,
       prev_pparams: ls.prev_pparams,
       drep_pulser_ratify: ls.drep_pulser_ratify,
       future_pparams_predicted: future_pparams_predicted,
       future_pparams_solidified: future_pparams_solidified,
       future_pparams_none: future_pparams_none,
       dreps: ls.dreps,
       treasury: ls.treasury
     }}
  end

  defp run_shelley_query(_store, acq, :get_genesis_config) do
    {:ok, acq.genesis_config}
  end

  defp run_shelley_query(store, acq, {:get_utxo_by_tx_in, tx_ins}) do
    StoreAccess.snapshot_utxos_by_tx_in(store, acq.snap, tx_ins, Map.get(acq, :utxo_overlay))
  end

  defp run_shelley_query(store, acq, {:get_utxo_by_address, addresses}) do
    StoreAccess.snapshot_utxos_by_address(
      store,
      acq.snap,
      addresses,
      Map.get(acq, :utxo_overlay)
    )
  end

  defp run_shelley_query(store, acq, :get_utxo_whole) do
    StoreAccess.snapshot_all_utxos(
      store,
      acq.snap,
      Map.get(acq, :max_utxo_whole, :infinity),
      Map.get(acq, :utxo_overlay)
    )
  end

  defp run_shelley_query(_store, acq, {:get_proposals, filter_ids}) do
    ls = acq.ledger_state

    proposals =
      case ls.drep_pulser_ratify do
        %{snapshot: %{proposals: snap_props}} when is_list(snap_props) -> snap_props
        _ -> ls.proposals || []
      end

    filtered =
      case filter_ids do
        list when is_list(list) and list != [] ->
          wanted = MapSet.new(list)
          Enum.filter(proposals, fn prop -> MapSet.member?(wanted, prop.id) end)

        _ ->
          proposals
      end

    {:ok, filtered}
  end

  defp run_shelley_query(_store, acq, {:get_filtered_delegations_and_rewards, creds}) do
    if creds == [] and map_size(acq.ledger_state.accounts) > @max_wildcard_query_entries do
      {:error, :query_too_large}
    else
      target = if creds == [], do: Map.keys(acq.ledger_state.accounts), else: creds

      {delegs, rewards} =
        Enum.reduce(target, {%{}, %{}}, fn cred, {d_acc, r_acc} ->
          case Map.get(acq.ledger_state.accounts, cred) do
            nil ->
              {d_acc, r_acc}

            acct ->
              d_acc2 = if acct.pool, do: Map.put(d_acc, cred, acct.pool), else: d_acc
              r_acc2 = Map.put(r_acc, cred, acct.rewards)
              {d_acc2, r_acc2}
          end
        end)

      {:ok, {delegs, rewards}}
    end
  end

  defp run_shelley_query(_store, acq, {:get_stake_deleg_deposits, creds}) do
    if creds == [] and map_size(acq.ledger_state.accounts) > @max_wildcard_query_entries do
      {:error, :query_too_large}
    else
      target = if creds == [], do: Map.keys(acq.ledger_state.accounts), else: creds

      deps =
        Enum.reduce(target, %{}, fn cred, acc ->
          case Map.get(acq.ledger_state.accounts, cred) do
            nil ->
              acc

            acct ->
              Map.put(acc, cred, Map.get(acct, :deposit, acq.ledger_state.pparams.key_deposit))
          end
        end)

      {:ok, deps}
    end
  end

  defp run_shelley_query(_store, acq, {:get_filtered_vote_delegatees, creds}) do
    if creds == [] and map_size(acq.ledger_state.accounts) > @max_wildcard_query_entries do
      {:error, :query_too_large}
    else
      target = if creds == [], do: Map.keys(acq.ledger_state.accounts), else: creds

      vote_delegs =
        Enum.reduce(target, %{}, fn cred, acc ->
          case Map.get(acq.ledger_state.accounts, cred) do
            %{drep: drep} when not is_nil(drep) -> Map.put(acc, cred, drep)
            _ -> acc
          end
        end)

      {:ok, vote_delegs}
    end
  end

  defp run_shelley_query(_store, acq, {:get_drep_state, creds}) do
    ls = acq.ledger_state

    if creds == [] and map_size(ls.dreps) > @max_wildcard_query_entries do
      {:error, :query_too_large}
    else
      target = if creds == [], do: Map.keys(ls.dreps), else: creds
      dormant = ls.drep_dormant_epochs

      res =
        Enum.reduce(target, %{}, fn cred, acc ->
          case Map.get(ls.dreps, cred) do
            nil ->
              acc

            drep ->
              stored_expiry = Map.get(drep, :expiry, 0)
              actual_expiry = stored_expiry + dormant

              effective_expiry =
                if dormant == 0 or actual_expiry < ls.epoch,
                  do: stored_expiry,
                  else: actual_expiry

              delegators =
                case Map.get(drep, :delegators) do
                  list when is_list(list) -> list
                  _ -> drep |> Map.get(:delegs, MapSet.new()) |> Enum.to_list()
                end

              info =
                drep
                |> Map.put(:expiry, effective_expiry)
                |> Map.put(:delegators, delegators)

              Map.put(acc, cred, info)
          end
        end)

      {:ok, res}
    end
  end

  defp run_shelley_query(_store, acq, :get_account_state) do
    {:ok, %{treasury: acq.ledger_state.treasury, reserves: acq.ledger_state.reserves}}
  end

  defp run_shelley_query(_store, acq, {:get_pool_state, filter_ids}) do
    ls = acq.ledger_state

    total_pools =
      map_size(ls.pools) + map_size(ls.future_pools) + map_size(ls.retiring)

    if filter_ids == nil and total_pools > @max_wildcard_query_entries do
      {:error, :query_too_large}
    else
      filter_map = fn m ->
        case filter_ids do
          nil -> m
          [] -> %{}
          ids -> Map.take(m, ids)
        end
      end

      {:ok,
       %{
         pools: filter_map.(ls.pools),
         future_pools: filter_map.(ls.future_pools),
         retiring: filter_map.(ls.retiring)
       }}
    end
  end

  defp run_shelley_query(_store, acq, {:get_drep_stake_distr, filter_dreps}) do
    ls = acq.ledger_state

    if filter_dreps == [] and map_size(ls.dreps) > @max_wildcard_query_entries do
      {:error, :query_too_large}
    else
      all_distr =
        Enum.reduce(ls.accounts, %{}, fn {cred, acct}, acc ->
          case Map.get(acct, :drep) do
            nil ->
              acc

            drep ->
              stake = Map.get(ls.stake_distr, cred, 0) + Map.get(acct, :rewards, 0)
              Map.update(acc, drep, stake, &(&1 + stake))
          end
        end)

      filtered =
        case filter_dreps do
          [] -> all_distr
          list -> Map.take(all_distr, list)
        end

      {:ok, filtered}
    end
  end

  defp run_shelley_query(_store, acq, {:get_spo_stake_distr, filter_pools}) do
    ls = acq.ledger_state

    if filter_pools == [] and map_size(ls.pools) > @max_wildcard_query_entries do
      {:error, :query_too_large}
    else
      mark_pd = SnapshotUtil.pool_distr_from_snapshot(ls.snapshots.mark)

      base_pd =
        if map_size(mark_pd) > 0 do
          mark_pd
        else
          {cur_pd, _total} = build_current_stake_distribution(ls)
          cur_pd
        end

      all_distr = Map.new(base_pd, fn {pid, info} -> {pid, info.stake} end)

      filtered =
        case filter_pools do
          [] -> all_distr
          list -> Map.take(all_distr, list)
        end

      {:ok, filtered}
    end
  end

  defp run_shelley_query(_store, _acq, _unsupported) do
    {:error, :unsupported_query}
  end

  defp build_current_stake_distribution(ls) do
    {stakes_by_pool, total_active, delegators_seen} =
      Enum.reduce(ls.accounts, {%{}, 0, MapSet.new()}, fn {cred, acct}, {acc, tot, seen} ->
        case acct.pool do
          nil ->
            {acc, tot, seen}

          pid ->
            if Map.has_key?(ls.pools, pid) do
              cred_stake = Map.get(ls.stake_distr, cred, 0) + Map.get(acct, :rewards, 0)

              {Map.update(acc, pid, cred_stake, &(&1 + cred_stake)), tot + cred_stake,
               MapSet.put(seen, pid)}
            else
              {acc, tot, seen}
            end
        end
      end)

    circulation = max(ls.max_lovelace_supply - ls.reserves, 1)

    pools_map =
      Enum.reduce(ls.pools, %{}, fn {pid, pool}, acc ->
        p_stake = Map.get(stakes_by_pool, pid, 0)

        if MapSet.member?(delegators_seen, pid) or p_stake > 0 do
          Map.put(acc, pid, %{
            stake: p_stake,
            total_stake: circulation,
            vrf_hash: pool.vrf
          })
        else
          acc
        end
      end)

    {pools_map, total_active}
  end

  defp build_pool_distr_info(ls, pool_distrs, filter_pool_ids) do
    raw =
      case Map.get(pool_distrs || %{}, ls.epoch) do
        pd when is_map(pd) and map_size(pd) > 0 -> pd
        _ -> SnapshotUtil.pool_distr_from_snapshot(ls.snapshots.set)
      end

    filtered =
      case filter_pool_ids do
        nil ->
          raw

        [] ->
          raw

        ids ->
          allow = MapSet.new(ids)
          Map.filter(raw, fn {pid, _info} -> MapSet.member?(allow, pid) end)
      end
      |> attach_pool_bls_keys(ls)

    total_active = Enum.reduce(raw, 0, fn {_pid, info}, acc -> acc + info.stake end)
    {filtered, total_active}
  end

  defp attach_pool_bls_keys(entries, %Ledger.State{era: :dijkstra} = ls) do
    pops = ls.pool_bls_pops || %{}

    Map.new(entries, fn {pid, info} ->
      case Map.get(pops, pid) do
        {pk, pop} -> {pid, Map.put(info, :bls_key, {pk, pop})}
        _ -> {pid, info}
      end
    end)
  end

  defp attach_pool_bls_keys(entries, _ls), do: entries

  defp build_stake_snapshots(ls, filter_pool_ids) do
    mark = SnapshotUtil.pool_distr_from_snapshot(ls.snapshots.mark)
    set = SnapshotUtil.pool_distr_from_snapshot(ls.snapshots.set)
    go = SnapshotUtil.pool_distr_from_snapshot(ls.snapshots.go)

    mark_total = Enum.reduce(mark, 0, fn {_pid, info}, acc -> acc + info.stake end)
    set_total = Enum.reduce(set, 0, fn {_pid, info}, acc -> acc + info.stake end)
    go_total = Enum.reduce(go, 0, fn {_pid, info}, acc -> acc + info.stake end)

    pool_ids =
      case filter_pool_ids do
        nil ->
          [mark, set, go]
          |> Enum.flat_map(&Map.keys/1)
          |> Enum.uniq()

        ids when is_list(ids) ->
          Enum.uniq(ids)
      end

    pools =
      Enum.reduce(pool_ids, %{}, fn pid, acc ->
        m = get_in(mark, [pid, :stake]) || 0
        s = get_in(set, [pid, :stake]) || 0
        g = get_in(go, [pid, :stake]) || 0

        if filter_pool_ids == nil and m == 0 and s == 0 and g == 0 do
          acc
        else
          Map.put(acc, pid, %{mark: m, set: s, go: g})
        end
      end)

    %{pools: pools, mark_total: mark_total, set_total: set_total, go_total: go_total}
  end

  defp build_committee_members_state(ls, cold_creds, hot_creds, statuses) do
    com_members = if ls.committee_present, do: ls.committee_members || %{}, else: %{}

    next_com_members =
      case ls.drep_pulser_ratify do
        %{ratify_state: %{enact_state: es}} ->
          if Map.get(es, :committee_present, true),
            do: Map.get(es, :committee_members, %{}),
            else: %{}

        _ ->
          com_members
      end

    com_state = ls.committee_state || %{}
    cold_filter = MapSet.new(cold_creds)
    hot_filter = MapSet.new(hot_creds)
    status_filter = MapSet.new(statuses)

    base_cold =
      if MapSet.size(status_filter) == 0 or MapSet.member?(status_filter, :unrecognized) do
        Map.keys(com_members)
        |> Kernel.++(Map.keys(com_state))
        |> Kernel.++(Map.keys(next_com_members))
        |> MapSet.new()
      else
        Map.keys(com_members) |> MapSet.new()
      end

    filtered_cold =
      if MapSet.size(cold_filter) == 0,
        do: base_cold,
        else: MapSet.intersection(base_cold, cold_filter)

    relevant =
      if MapSet.size(hot_filter) == 0 do
        filtered_cold
      else
        hot_matching =
          Enum.reduce(com_state, MapSet.new(), fn
            {ck, {:authorized, hk}}, acc ->
              if MapSet.member?(hot_filter, hk), do: MapSet.put(acc, ck), else: acc

            _, acc ->
              acc
          end)

        MapSet.intersection(filtered_cold, hot_matching)
      end

    cur_epoch = ls.epoch

    committee_map =
      Enum.reduce(relevant, %{}, fn ck, acc ->
        expiry = Map.get(com_members, ck)

        status =
          cond do
            expiry == nil -> :unrecognized
            cur_epoch > expiry -> :expired
            true -> :active
          end

        if MapSet.size(status_filter) == 0 or MapSet.member?(status_filter, status) do
          hot_status =
            case Map.get(com_state, ck) do
              {:authorized, hk} -> {:authorized, hk}
              {:resigned, anchor} -> {:resigned, anchor}
              _ -> :not_authorized
            end

          next_change = committee_next_epoch_change(ck, com_members, next_com_members, cur_epoch)

          Map.put(acc, ck, %{
            hot_status: hot_status,
            status: status,
            expiration: expiry,
            next_epoch_change: next_change
          })
        else
          acc
        end
      end)

    threshold = if ls.committee_present, do: ls.committee_quorum, else: nil
    %{committee: committee_map, threshold: threshold, epoch: cur_epoch}
  end

  defp committee_next_epoch_change(ck, cur_members, next_members, cur_epoch) do
    cur_term = Map.get(cur_members, ck)
    next_term = Map.get(next_members, ck)

    cond do
      cur_term == nil and next_term != nil -> :to_be_enacted
      next_term == nil -> :to_be_removed
      cur_term != next_term and next_term != cur_epoch -> {:term_adjusted, next_term}
      cur_term == cur_epoch or next_term == cur_epoch -> :to_be_expired
      true -> :no_change_expected
    end
  end

  defp point_known?(state, slot, hash) do
    (state.tip != :origin and state.tip.slot == slot and state.tip.hash == hash) or
      (state.snapshot_tip != :origin and state.snapshot_tip.slot == slot and
         state.snapshot_tip.hash == hash) or
      match?([{^hash, ^slot, _}], :ets.lookup(state.imm_by_hash, hash)) or
      match?({:ok, _}, Volatile.get_info(state.vol, hash))
  end

  defp active_volatile_point_set(%{tip: :origin}), do: MapSet.new()

  defp active_volatile_point_set(state) do
    anchor = current_anchor_hash(state.imm, state.snapshot_tip)

    case Volatile.chain_to_tip(state.vol, state.tip.hash, anchor) do
      {:ok, c} -> MapSet.new(c, fn i -> {i.slot, i.hash} end)
      _ -> MapSet.new()
    end
  end

  defp point_on_active_chain_fast?(state, vol_set, slot, hash) do
    cond do
      state.tip != :origin and state.tip.slot == slot and state.tip.hash == hash ->
        true

      state.snapshot_tip != :origin and state.snapshot_tip.slot == slot and
          state.snapshot_tip.hash == hash ->
        true

      match?([{^hash, ^slot, _}], :ets.lookup(state.imm_by_hash, hash)) ->
        true

      true ->
        MapSet.member?(vol_set, {slot, hash})
    end
  end

  defp point_on_active_chain?(state, slot, hash) do
    cond do
      state.tip != :origin and state.tip.slot == slot and state.tip.hash == hash ->
        true

      state.snapshot_tip != :origin and state.snapshot_tip.slot == slot and
          state.snapshot_tip.hash == hash ->
        true

      match?([{^hash, ^slot, _}], :ets.lookup(state.imm_by_hash, hash)) ->
        true

      true ->
        anchor = current_anchor_hash(state.imm, state.snapshot_tip)

        case state.tip do
          :origin ->
            false

          t ->
            case Volatile.chain_to_tip(state.vol, t.hash, anchor) do
              {:ok, c} -> Enum.any?(c, fn i -> i.slot == slot and i.hash == hash end)
              _ -> false
            end
        end
    end
  end

  defp in_volatile_or_history?(state, prev_hash) do
    key = if prev_hash == nil, do: :origin, else: prev_hash

    MapSet.member?(state.chain.history_hashes, key) or
      (is_binary(prev_hash) and match?({:ok, _}, Volatile.get_info(state.vol, prev_hash)))
  end

  defp current_anchor_hash(imm, snap_tip) do
    case Immutable.tip(imm) do
      %{header_hash: h} -> h
      nil -> if(snap_tip == :origin, do: :origin, else: snap_tip.hash)
    end
  end

  defp collect_recent_points(state, limit) do
    anchor = current_anchor_hash(state.imm, state.snapshot_tip)

    vol_pts =
      case state.tip do
        :origin ->
          []

        t ->
          case Volatile.chain_to_tip(state.vol, t.hash, anchor) do
            {:ok, c} -> c |> Enum.reverse() |> Enum.map(fn i -> {i.slot, i.hash} end)
            _ -> [{t.slot, t.hash}]
          end
      end

    imm_last_pt = lookup_imm_slot_point(state.imm_by_slot, :ets.last(state.imm_by_slot))

    snap_pts =
      if state.snapshot_tip == :origin do
        []
      else
        [{state.snapshot_tip.slot, state.snapshot_tip.hash}]
      end

    anchor_count =
      if(imm_last_pt, do: 1, else: 0) + length(snap_pts)

    vol_budget = max(limit - anchor_count, 1)
    sampled_vol_pts = exponential_sample_points(vol_pts, vol_budget)

    imm_budget =
      max(limit - length(sampled_vol_pts) - length(snap_pts), if(imm_last_pt, do: 1, else: 0))

    imm_pts =
      collect_recent_imm_points(state.imm_by_slot, :ets.last(state.imm_by_slot), imm_budget, [])

    imm_pts =
      if length(imm_pts) < imm_budget do
        case lookup_imm_slot_point(state.imm_by_slot, :ets.first(state.imm_by_slot)) do
          nil -> imm_pts
          first_pt -> imm_pts ++ [first_pt]
        end
      else
        imm_pts
      end

    (sampled_vol_pts ++ imm_pts ++ snap_pts)
    |> Enum.uniq()
    |> Enum.take(limit)
  end

  defp lookup_imm_slot_point(_tab, :"$end_of_table"), do: nil

  defp lookup_imm_slot_point(tab, slot) do
    case :ets.lookup(tab, slot) do
      [{^slot, _bno, hash}] -> {slot, hash}
      [] -> nil
    end
  end

  defp exponential_sample_points(pts, budget) when budget <= 0 or pts == [], do: []
  defp exponential_sample_points(pts, budget) when length(pts) <= budget, do: pts

  defp exponential_sample_points(pts, budget) do
    tup = List.to_tuple(pts)
    n = tuple_size(tup)

    dense_end = min(7, n - 1)
    dense = Enum.to_list(0..dense_end)
    pow2 = exp_sample_indices(8, n - 1)
    indices = (dense ++ pow2 ++ [n - 1]) |> Enum.uniq() |> Enum.take(budget)
    Enum.map(indices, &elem(tup, &1))
  end

  defp exp_sample_indices(step, max_idx) when step >= max_idx, do: []

  defp exp_sample_indices(step, max_idx) do
    [step | exp_sample_indices(step * 2, max_idx)]
  end

  defp collect_recent_imm_points(_tab, :"$end_of_table", _rem, acc), do: Enum.reverse(acc)
  defp collect_recent_imm_points(_tab, _key, rem, acc) when rem <= 0, do: Enum.reverse(acc)

  defp collect_recent_imm_points(tab, slot, rem, acc) do
    case :ets.lookup(tab, slot) do
      [{^slot, _bno, hash}] ->
        collect_recent_imm_points(tab, :ets.prev(tab, slot), rem - 1, [{slot, hash} | acc])

      [] ->
        Enum.reverse(acc)
    end
  end

  defp to_net_tip(:origin), do: %{point: :origin, block_no: 0}

  defp to_net_tip(%{slot: slot, block_no: bno, hash: hash}) do
    %{point: {slot, hash}, block_no: bno}
  end

  defp extract_ledger_relays(pools) when is_map(pools) do
    pools
    |> Map.values()
    |> Enum.flat_map(fn pool ->
      pool
      |> Map.get(:relays, [])
      |> Enum.flat_map(&pool_relay_endpoints/1)
    end)
    |> Enum.uniq()
  end

  defp extract_ledger_relays(_), do: []

  defp pool_relay_endpoints({:single_host_addr, port, ipv4, ipv6})
       when is_integer(port) and port >= 1 and port <= 65_535 do
    v4 =
      case ipv4 do
        <<a, b, c, d>> -> [%{host: {a, b, c, d}, port: port}]
        _ -> []
      end

    v6 =
      case ipv6 do
        <<w1::16, w2::16, w3::16, w4::16, w5::16, w6::16, w7::16, w8::16>> ->
          [%{host: {w1, w2, w3, w4, w5, w6, w7, w8}, port: port}]

        _ ->
          []
      end

    v4 ++ v6
  end

  defp pool_relay_endpoints({:single_host_name, port, dns})
       when is_integer(port) and port >= 1 and port <= 65_535 and is_binary(dns) and
              byte_size(dns) > 0 do
    [%{host: dns, port: port}]
  end

  defp pool_relay_endpoints(_), do: []

  defp ledger_view_from_pp(%PParams{} = pp) do
    %{
      max_header_size: pp.max_block_header_size,
      max_body_size: pp.max_block_body_size,
      max_eb_size: get_in(pp.leios || %{}, [:max_eb_refs_size]),
      protocol_version_major: PParams.major_version(pp)
    }
  end

  defp build_block_ctx(slot, tip, %State{} = st, clock, network_id, era_history) do
    forecast_slot = if tip == :origin, do: slot, else: tip.slot
    pv_major = PParams.major_version(st.pparams)

    base = %{
      slot: slot,
      forecast_slot: forecast_slot,
      epoch: st.epoch,
      network_id: network_id,
      era_history: era_history
    }

    if pv_major < 9 do
      ep_first = SlotClock.epoch_first_slot(clock, st.epoch)

      Map.merge(base, %{
        is_overlay: Overlay.is_overlay_slot?(ep_first, st.pparams.d, slot),
        next_epoch_first_slot: SlotClock.epoch_first_slot(clock, st.epoch + 1),
        stability_window: SlotClock.stability_window(clock)
      })
    else
      base
    end
  end

  defp extract_raw_wrapped(%{raw_wrapped: raw}) when is_binary(raw), do: raw
  defp extract_raw_wrapped(raw) when is_binary(raw), do: raw

  defp do_sync_mempool(%{mempool: nil}), do: :ok

  defp do_sync_mempool(state) do
    store = state.store
    snaps_tab = state.mempool_snaps

    {lookup_arg, snap_cleanup} =
      case StoreAccess.acquire_snapshot(store) do
        {:ok, snap} ->
          snap_id = make_ref()
          :ets.insert(snaps_tab, {snap_id, snap})

          release_fn = fn ->
            try do
              case :ets.take(snaps_tab, snap_id) do
                [{^snap_id, s}] -> StoreAccess.release_snapshot(store, s)
                [] -> :ok
              end
            rescue
              _ -> :ok
            catch
              _, _ -> :ok
            end
          end

          utxo_fn = fn tx_in -> StoreAccess.snapshot_get_utxo(store, snap, tx_in) end
          {{utxo_fn, release_fn}, release_fn}

        _ ->
          {fn tx_in -> StoreAccess.get_utxo_decoded(store, tx_in) end, nil}
      end

    next_slot = if state.tip == :origin, do: 0, else: state.tip.slot + 1
    next_epoch = SlotClock.slot_to_epoch(state.clock, next_slot)

    mempool_ls =
      if state.byron_state == nil and next_epoch > state.ledger_state.epoch do
        {ticked_ls, _pd, _clk} =
          advance_epochs_distrs_and_clock(
            state.ledger_state,
            state.pool_distrs,
            next_epoch,
            state.clock,
            state.config.dijkstra_genesis
          )

        ticked_ls
      else
        state.ledger_state
      end

    light_ls = %{
      mempool_ls
      | utxo: %{},
        stake_distr: %{},
        snapshots: %{mark: %{}, set: %{}, go: %{}},
        reward_update: nil,
        drep_pulser_ratify: nil,
        blocks_prev: %{},
        blocks_cur: %{},
        leios_seen_txs: MapSet.new()
    }

    try do
      Mempool.sync_with_tip_async(state.mempool, state.tip, light_ls, lookup_arg)
      :ok
    catch
      _, _ ->
        if is_function(snap_cleanup, 0), do: snap_cleanup.()
        :ok
    end
  end

  defp update_tip_metrics(%{metrics: nil}), do: :ok

  defp update_tip_metrics(state) do
    {slot, bno} =
      case state.tip do
        :origin -> {0, 0}
        t -> {t.slot, t.block_no}
      end

    Metrics.set_gauge(state.metrics, :tonic_chain_tip_slot, slot)
    Metrics.set_gauge(state.metrics, :tonic_chain_tip_block_no, bno)
    Metrics.set_gauge(state.metrics, :tonic_chain_tip_epoch, state.ledger_state.epoch)
  end

  defp broadcast_chain_update(state) do
    net_tip = to_net_tip(state.tip)

    Enum.each(state.subscribers, fn {pid, _ref} ->
      send(pid, {:chain_update, net_tip})
    end)
  end

  defp attach_snapshots(ls, store) do
    ls = normalize_persisted_state(ls)

    snaps =
      case StoreAccess.get_extra(store, @extra_snapshots) do
        {:ok, bin} -> safe_binary_to_term(bin)
        _ -> ls.snapshots
      end

    %{ls | utxo: %{}, snapshots: snaps}
  end

  defp normalize_persisted_state(%State{} = ls) do
    ls = Map.merge(%State{}, ls)

    %{
      ls
      | pparams: normalize_pparams(ls.pparams),
        prev_pparams: normalize_pparams(ls.prev_pparams),
        drep_pulser_ratify: normalize_drep_pulser(ls.drep_pulser_ratify)
    }
  end

  defp normalize_persisted_state(other), do: other

  defp normalize_pparams(%PParams{} = pp), do: Map.merge(%PParams{}, pp)
  defp normalize_pparams(other), do: other

  defp normalize_drep_pulser(%{ratify_state: %{enact_state: %{} = es} = rs} = dp) do
    next_es =
      es
      |> maybe_normalize_map_pparam(:cur_pparams)
      |> maybe_normalize_map_pparam(:prev_pparams)

    %{dp | ratify_state: %{rs | enact_state: next_es}}
  end

  defp normalize_drep_pulser(other), do: other

  defp maybe_normalize_map_pparam(map, key) do
    if Map.has_key?(map, key) do
      Map.update!(map, key, &normalize_pparams/1)
    else
      map
    end
  end

  defp persist_checkpoint(store, ls, tip, praos_state, pool_distrs, write_snapshots?) do
    puts = checkpoint_extra_puts(ls, tip, praos_state, pool_distrs, write_snapshots?)

    StoreAccess.put_extra_batch(store, puts, sync: true)
    |> check_storage_write(:persist_checkpoint, store.path)
  end

  defp checkpoint_extra_puts(ls, tip, praos_state, pool_distrs, write_snapshots?) do
    stripped_ls = %{ls | utxo: %{}, snapshots: %{}}

    base_puts = [
      {@extra_ledger_state, :erlang.term_to_binary(stripped_ls)},
      {@extra_ledger_state_tip, :erlang.term_to_binary(tip)},
      {@extra_ckpt_praos_state, :erlang.term_to_binary({tip, praos_state})},
      {@extra_praos_state, :erlang.term_to_binary(praos_state)}
    ]

    if write_snapshots? do
      base_puts ++
        [
          {@extra_snapshots, :erlang.term_to_binary(ls.snapshots)},
          {@extra_pool_distrs, :erlang.term_to_binary(pool_distrs)}
        ]
    else
      base_puts
    end
  end

  defp check_shadow_marker(data_dir, shadow_forge?) do
    marker_path = Path.join(data_dir, @shadow_marker_file)

    cond do
      shadow_forge? ->
        case File.write(marker_path, "shadow_forge\n") do
          :ok ->
            :ok

          {:error, reason} ->
            Log.error("chain_db", "storage_write_failed", %{
              op: :shadow_marker,
              path: marker_path,
              reason: inspect(reason)
            })

            {:error, {:storage_write_failed, :shadow_marker, reason}}
        end

      File.exists?(marker_path) ->
        Log.error("chain_db", "shadow_db_cannot_open_in_live_mode", %{
          data_dir: data_dir,
          marker_path: marker_path
        })

        {:error, :shadow_db_cannot_open_in_live_mode}

      true ->
        :ok
    end
  end

  defp check_storage_write(:ok, _op, _path), do: :ok
  defp check_storage_write({:ok, _} = ok, _op, _path), do: ok
  defp check_storage_write({:ok, _, _} = ok, _op, _path), do: ok

  defp check_storage_write({:error, reason}, op, path) do
    Log.error("chain_db", "storage_write_failed", %{
      op: op,
      path: path,
      reason: inspect(reason)
    })

    {:error, {:storage_write_failed, op, reason}}
  end

  defp check_storage_write(other, op, path) do
    Log.error("chain_db", "storage_write_failed", %{
      op: op,
      path: path,
      reason: inspect(other)
    })

    {:error, {:storage_write_failed, op, other}}
  end

  defp maybe_prepend_checkpoint_puts(puts, false, _ls, _tip, _ps), do: puts

  defp maybe_prepend_checkpoint_puts(puts, true, ls, tip, ps) do
    stripped_ls = %{ls | utxo: %{}, snapshots: %{}}

    [
      {@extra_ledger_state, :erlang.term_to_binary(stripped_ls)},
      {@extra_ledger_state_tip, :erlang.term_to_binary(tip)},
      {@extra_ckpt_praos_state, :erlang.term_to_binary({tip, ps})}
      | puts
    ]
  end

  defp imm_entry_epoch(%{ledger_state: %{epoch: ep}}), do: ep
  defp imm_entry_epoch(_), do: nil

  defp imm_persist_opts(state) do
    %{
      interval: min(state.checkpoint_interval, @default_checkpoint_interval),
      blocks_since: state.imm_blocks_since_persist,
      persisted_epoch: state.imm_persisted_epoch
    }
  end

  defp check_forward_slot_bound(false, _clock, _slot, _opts), do: :ok

  defp check_forward_slot_bound(true, clock, slot, opts) do
    now_ms = Keyword.get(opts, :now_ms, System.system_time(:millisecond))

    case SlotClock.check_future_slot(clock, slot, now_ms) do
      {:error, _} = err -> err
      _ -> :ok
    end
  end

  defp validate_forward_body(false, _hdr, _body_parts), do: :ok

  defp validate_forward_body(true, hdr, body_parts) do
    Consensus.validate_block_body(hdr, body_parts)
  end

  defp maybe_catch_up_imm_tip_entry(
         imm_tip_entry,
         store,
         imm,
         vol,
         imm_by_slot,
         imm_by_hash,
         snapshot_tip,
         store_tip,
         clock,
         era_history,
         config,
         leios_store
       )

  defp maybe_catch_up_imm_tip_entry(
         imm_tip_entry,
         _store,
         _imm,
         _vol,
         _imm_by_slot,
         _imm_by_hash,
         _snap_tip,
         :origin,
         _clock,
         _era_history,
         _config,
         _leios_store
       ),
       do: imm_tip_entry

  defp maybe_catch_up_imm_tip_entry(
         imm_tip_entry,
         store,
         imm,
         vol,
         imm_by_slot,
         imm_by_hash,
         snapshot_tip,
         _store_tip,
         clock,
         era_history,
         config,
         leios_store
       ) do
    anchor_hash = current_anchor_hash(imm, snapshot_tip)

    if tip_hash_or_origin(imm_tip_entry.tip) == anchor_hash do
      imm_tip_entry
    else
      case Immutable.tip(imm) do
        %{header_hash: target_hash} ->
          case :ets.lookup(imm_by_hash, target_hash) do
            [{^target_hash, target_slot, target_bno}] ->
              target_tip = %{slot: target_slot, block_no: target_bno, hash: target_hash}

              with {:ok, raws} <-
                     collect_blocks_between(
                       imm,
                       vol,
                       imm_by_slot,
                       imm_by_hash,
                       snapshot_tip,
                       imm_tip_entry.tip,
                       target_tip
                     ),
                   true <- raws != [],
                   entries =
                     Enum.map(raws, fn raw ->
                       {:ok, dw} = Point.decode_wrapped_block(raw)
                       %{slot: dw.slot, block_no: dw.block_no, hash: dw.hash}
                     end),
                   {:ok, caught_up, _ov} <-
                     reconstruct_promoted_imm_entry(
                       imm,
                       entries,
                       imm_tip_entry,
                       store,
                       clock,
                       era_history,
                       config,
                       nil,
                       nil,
                       leios_store
                     ),
                   :ok <-
                     StoreAccess.put_extra_batch(
                       store,
                       imm_entry_extra_puts(caught_up, true),
                       sync: true
                     ) do
                caught_up
              else
                _ -> imm_tip_entry
              end

            _ ->
              imm_tip_entry
          end

        _ ->
          imm_tip_entry
      end
    end
  end

  defp imm_entry_extra_puts(entry, write_snapshots? \\ true) do
    imm_ls = %{entry.ledger_state | utxo: %{}, snapshots: %{}}

    [
      {@extra_imm_tip, :erlang.term_to_binary(entry.tip)},
      {@extra_imm_ledger_state, :erlang.term_to_binary(imm_ls)}
    ] ++
      if(write_snapshots? and Map.has_key?(entry, :snapshots),
        do: [{@extra_imm_snapshots, :erlang.term_to_binary(entry.snapshots)}],
        else: []
      ) ++
      if(Map.get(entry, :praos_state) != nil,
        do: [{@extra_imm_praos_state, :erlang.term_to_binary(entry.praos_state)}],
        else: []
      ) ++
      if(write_snapshots? and Map.has_key?(entry, :pool_distrs),
        do: [{@extra_imm_pool_distrs, :erlang.term_to_binary(entry.pool_distrs)}],
        else: []
      )
  end

  defp imm_anchor_praos(%{tip: imm_tip, praos_state: ps}, imm, snap_tip) when ps != nil do
    if tip_hash_or_origin(imm_tip) == current_anchor_hash(imm, snap_tip) and
         praos_matches_tip?(ps, imm_tip) do
      ps
    else
      nil
    end
  end

  defp imm_anchor_praos(_entry, _imm, _snap_tip), do: nil

  defp decode_ckpt_praos({stored_tip, %PraosState{} = ps}), do: {stored_tip, ps}
  defp decode_ckpt_praos(%PraosState{} = ps), do: ps
  defp decode_ckpt_praos(_), do: nil

  defp ckpt_praos_matches_tip?({stored_tip, %PraosState{last_slot: :origin} = ps}, tip)
       when stored_tip == tip do
    ps.epoch_nonce != :neutral or tip == :origin
  end

  defp ckpt_praos_matches_tip?({stored_tip, %PraosState{} = ps}, tip) do
    stored_tip == tip and praos_matches_tip?(ps, tip)
  end

  defp ckpt_praos_matches_tip?(%PraosState{} = ps, tip), do: praos_matches_tip?(ps, tip)
  defp ckpt_praos_matches_tip?(_, _), do: false

  defp unwrap_ckpt_praos({_tip, %PraosState{} = ps}), do: ps
  defp unwrap_ckpt_praos(%PraosState{} = ps), do: ps
  defp unwrap_ckpt_praos(_), do: nil

  defp praos_matches_tip?(%PraosState{last_slot: :origin}, :origin), do: true
  defp praos_matches_tip?(%PraosState{last_slot: {:at, slot}}, %{slot: slot}), do: true
  defp praos_matches_tip?(_ps, _tip), do: false

  defp validate_header_for_era(hdr, ps, pool_distrs, opts) do
    if Map.get(hdr, :consensus_era) == :tpraos do
      Consensus.validate_tpraos_header(hdr, ps, pool_distrs, opts)
    else
      HeaderValidator.validate_header(hdr, ps, pool_distrs, opts)
    end
  end

  defp step_praos_state(praos_state, hdr, clock, extra_entropy \\ :neutral) do
    body = hdr.body
    {_hot, seq_no, _c0, _sig} = body.operational_cert
    pool_id = Crypto.blake2b_224(body.issuer_vkey)
    ticked = PraosState.tick(praos_state, body.slot, clock, extra_entropy)

    case body do
      %{nonce_vrf: {nonce_out, _proof}} ->
        PraosState.update_tpraos(
          ticked,
          body.slot,
          pool_id,
          seq_no,
          nonce_out,
          body.prev_hash,
          clock
        )

      %{vrf_result: {vrf_out, _proof}} ->
        PraosState.update(ticked, body.slot, pool_id, seq_no, vrf_out, body.prev_hash, clock)
    end
  end

  defp extract_vrf_output(%{vrf_result: {out, _proof}}), do: out
  defp extract_vrf_output(%{leader_vrf: {out, _proof}}), do: out

  @persisted_atom_apps [
    :tonic_crypto,
    :cbor,
    :codec,
    :consensus,
    :plutus,
    :ledger,
    :storage,
    :mempool,
    :network,
    :node
  ]

  defp ensure_persisted_modules_loaded do
    Enum.each(@persisted_atom_apps, fn app ->
      _ = Application.load(app)

      case :application.get_key(app, :modules) do
        {:ok, modules} -> Enum.each(modules, &Code.ensure_loaded/1)
        _ -> :ok
      end
    end)

    :ok
  end

  defp safe_binary_to_term(bin) when is_binary(bin) do
    :erlang.binary_to_term(bin, [:safe])
  end

  defp get_optional_extra_term(store, key) do
    case StoreAccess.get_extra(store, key) do
      {:ok, bin} -> safe_binary_to_term(bin)
      _ -> nil
    end
  end

  defp byron_extra_puts(nil, nil, nil), do: []

  defp byron_extra_puts(bs, pbft, bundle) do
    [
      {@extra_byron_state, :erlang.term_to_binary(bs)},
      {@extra_byron_pbft, :erlang.term_to_binary(pbft)},
      {@extra_genesis_bundle, :erlang.term_to_binary(bundle)}
    ]
  end

  defp byron_checkpoint_puts(ls, tip, bs, pbft) do
    stripped_ls = %{ls | utxo: %{}, snapshots: %{}}

    [
      {@extra_ledger_state, :erlang.term_to_binary(stripped_ls)},
      {@extra_ledger_state_tip, :erlang.term_to_binary(tip)},
      {@extra_byron_state, :erlang.term_to_binary(bs)},
      {@extra_byron_pbft, :erlang.term_to_binary(pbft)}
    ]
  end

  defp maybe_prepend_epoch_puts(puts, false, _snaps, _pds), do: puts

  defp maybe_prepend_epoch_puts(puts, true, snaps, pds) do
    [
      {@extra_snapshots, :erlang.term_to_binary(snaps)},
      {@extra_pool_distrs, :erlang.term_to_binary(pds)}
      | puts
    ]
  end

  defp prune_pool_distrs(pds, current_epoch) when is_map(pds) do
    min_ep = current_epoch - 2
    Map.filter(pds, fn {k, _v} -> not is_integer(k) or k >= min_ep end)
  end

  defp network_state_params(config, clock) do
    genesis = config.genesis_config || %{}
    last_era = List.last(clock.eras)

    %{
      slots_per_epoch: Map.get(genesis, :epoch_length) || last_era.epoch_size,
      active_slot_coeff: clock.active_slot_coeff,
      max_lovelace_supply: Map.get(genesis, :max_lovelace_supply, 45_000_000_000_000_000)
    }
  end

  defp sync_network_state_params(%State{era: :byron} = ls, _config, _clock, _recompute_rupd?),
    do: ls

  defp sync_network_state_params(%State{} = ls, config, clock, recompute_rupd?) do
    ls = normalize_persisted_state(ls)
    params = network_state_params(config, clock)

    changed? =
      ls.slots_per_epoch != params.slots_per_epoch or
        ls.active_slot_coeff != params.active_slot_coeff or
        ls.max_lovelace_supply != params.max_lovelace_supply

    next_ls =
      %{
        ls
        | slots_per_epoch: params.slots_per_epoch,
          active_slot_coeff: params.active_slot_coeff,
          max_lovelace_supply: params.max_lovelace_supply
      }
      |> ensure_dijkstra_v4_cost_model(config.dijkstra_genesis)
      |> ensure_dijkstra_min_pool_margin(config.dijkstra_genesis)
      |> ensure_dijkstra_leios_params(config.dijkstra_genesis)

    if recompute_rupd? and changed? and next_ls.reward_update != nil do
      %{next_ls | reward_update: EpochBoundary.compute_reward_update(next_ls)}
    else
      next_ls
    end
  end

  defp ensure_dijkstra_v4_cost_model(%State{era: :dijkstra} = st, dijkstra_gen) do
    case Map.get(dijkstra_gen || %{}, "plutusV4CostModel") do
      v4_cm when is_list(v4_cm) ->
        update_dijkstra_pparams(st, fn pp ->
          if Map.has_key?(pp.cost_models, :v4) do
            pp
          else
            %{pp | cost_models: Map.put(pp.cost_models, :v4, v4_cm)}
          end
        end)

      _ ->
        st
    end
  end

  defp ensure_dijkstra_v4_cost_model(%State{} = st, _dijkstra_gen), do: st

  defp ensure_dijkstra_min_pool_margin(%State{era: :dijkstra} = st, dijkstra_gen) do
    case PParams.min_pool_margin_from_genesis(dijkstra_gen) do
      nil ->
        st

      margin ->
        update_dijkstra_pparams(st, fn pp ->
          if pp.min_pool_margin == {0, 1} do
            %{pp | min_pool_margin: margin}
          else
            pp
          end
        end)
    end
  end

  defp ensure_dijkstra_min_pool_margin(%State{} = st, _dijkstra_gen), do: st

  defp ensure_dijkstra_leios_params(%State{era: :dijkstra} = st, dijkstra_gen)
       when is_map(dijkstra_gen) and map_size(dijkstra_gen) > 0 do
    eu = Map.get(dijkstra_gen, "maxEndorserBlockExecutionUnits", %{})

    leios_map = %{
      announcement_period_ms: Map.get(dijkstra_gen, "leiosAnnouncementPeriodLength", 1_000),
      vote_period_ms: Map.get(dijkstra_gen, "leiosVotePeriodLength", 4_000),
      diffusion_period_ms: Map.get(dijkstra_gen, "leiosDiffusionPeriodLength", 7_000),
      committee_size: Map.get(dijkstra_gen, "leiosCommitteeSize", 900),
      quorum_threshold:
        dijkstra_genesis_rat(Map.get(dijkstra_gen, "leiosQuorumStakeThreshold"), {3, 4}),
      max_eb_refs_size: Map.get(dijkstra_gen, "maxEndorserBlockReferencesSize", 40_000),
      max_eb_txs_size: Map.get(dijkstra_gen, "maxEndorserBlockTxsSize", 260_000),
      max_eb_ex_units: %{
        mem: Map.get(eu, "memory", 720_000_000),
        steps: Map.get(eu, "steps", 200_000_000_000)
      },
      max_ref_script_size_per_eb: Map.get(dijkstra_gen, "maxRefScriptSizePerEndorserBlock", 4_000_000)
    }

    update_dijkstra_pparams(st, fn pp ->
      if pp.leios != nil do
        pp
      else
        next_pp = %{pp | leios: leios_map}

        next_pp =
          case Map.get(dijkstra_gen, "maxRefScriptSizePerBlock") do
            v when is_integer(v) -> %{next_pp | max_ref_scripts_size_per_block: v}
            _ -> next_pp
          end

        next_pp =
          case Map.get(dijkstra_gen, "maxRefScriptSizePerTx") do
            v when is_integer(v) -> %{next_pp | max_ref_scripts_size_per_tx: v}
            _ -> next_pp
          end

        next_pp =
          case Map.get(dijkstra_gen, "refScriptCostStride") do
            v when is_integer(v) -> %{next_pp | ref_script_range: v}
            _ -> next_pp
          end

        next_pp =
          case Map.get(dijkstra_gen, "refScriptCostMultiplier") do
            nil ->
              next_pp

            mult ->
              %{
                next_pp
                | ref_script_multiplier:
                    dijkstra_genesis_rat(mult, next_pp.ref_script_multiplier)
              }
          end

        next_pp =
          case Map.get(dijkstra_gen, "maxPledgeLeverage") do
            nil -> next_pp
            mpl -> %{next_pp | max_pledge_leverage: dijkstra_genesis_rat(mpl, nil)}
          end

        next_pp =
          case {
            Map.get(dijkstra_gen, "perasMinCandidateBlockAge"),
            Map.get(dijkstra_gen, "perasHealingFactor"),
            Map.get(dijkstra_gen, "perasCertBoost"),
            Map.get(dijkstra_gen, "perasTargetCommitteeSize"),
            Map.get(dijkstra_gen, "perasQuorumThresholdSafetyMargin")
          } do
            {nil, nil, nil, nil, nil} ->
              next_pp

            _ ->
              %{
                next_pp
                | peras: %{
                    min_candidate_block_age: Map.get(dijkstra_gen, "perasMinCandidateBlockAge", 0),
                    healing_factor:
                      dijkstra_genesis_rat(Map.get(dijkstra_gen, "perasHealingFactor"), {1, 1}),
                    cert_boost: Map.get(dijkstra_gen, "perasCertBoost", 0),
                    target_committee_size: Map.get(dijkstra_gen, "perasTargetCommitteeSize", 0),
                    bootstrap_round: Map.get(dijkstra_gen, "perasBootstrapRound"),
                    quorum_threshold_safety_margin:
                      dijkstra_genesis_rat(
                        Map.get(dijkstra_gen, "perasQuorumThresholdSafetyMargin"),
                        {0, 1}
                      )
                  }
              }
          end

        next_pp =
          case Map.get(dijkstra_gen, "refInputsCostPerMultiAssetByte") do
            v when is_integer(v) -> %{next_pp | ref_inputs_cost_per_multi_asset_byte: v}
            _ -> next_pp
          end

        case Map.get(dijkstra_gen, "refInputsCostPerDatumByte") do
          v when is_integer(v) -> %{next_pp | ref_inputs_cost_per_datum_byte: v}
          _ -> next_pp
        end
      end
    end)
  end

  defp ensure_dijkstra_leios_params(%State{} = st, _dijkstra_gen), do: st

  defp dijkstra_genesis_rat({n, d}, _default)
       when is_integer(n) and is_integer(d) and d > 0 do
    g = Integer.gcd(abs(n), d)
    {div(n, g), div(d, g)}
  end

  defp dijkstra_genesis_rat(n, _default) when is_integer(n), do: {n, 1}

  defp dijkstra_genesis_rat(%{"numerator" => n, "denominator" => d}, _default)
       when is_integer(n) and is_integer(d) and d > 0 do
    g = Integer.gcd(abs(n), d)
    {div(n, g), div(d, g)}
  end

  defp dijkstra_genesis_rat(f, _default) when is_float(f) do
    n = round(f * 1_000_000)
    d = 1_000_000
    g = Integer.gcd(abs(n), d)
    {div(n, g), div(d, g)}
  end

  defp dijkstra_genesis_rat(_val, default), do: default

  defp update_dijkstra_pparams(%State{} = st, fun) do
    st_pp = %{st | pparams: fun.(st.pparams)}

    case st_pp.drep_pulser_ratify do
      %{ratify_state: %{enact_state: %{cur_pparams: cur_pp} = es} = rs} = dp ->
        next_cur_pp = fun.(cur_pp)

        if next_cur_pp == cur_pp do
          st_pp
        else
          next_es = %{es | cur_pparams: next_cur_pp}
          next_rs = %{rs | enact_state: next_es}
          %{st_pp | drep_pulser_ratify: %{dp | ratify_state: next_rs}}
        end

      _ ->
        st_pp
    end
  end

  defp tip_map_key(:origin), do: :origin
  defp tip_map_key(%{hash: h}), do: h

  defp tip_hash_or_origin(:origin), do: :origin
  defp tip_hash_or_origin(%{hash: h}), do: h

  defp collect_blocks_between(imm, vol, imm_by_slot, imm_by_hash, snap_tip, from_tip, to_tip) do
    anchor = current_anchor_hash(imm, snap_tip)

    vol_chain =
      case to_tip do
        :origin ->
          []

        t ->
          case Volatile.chain_to_tip(vol, t.hash, anchor) do
            {:ok, c} -> Enum.map(c, fn i -> {:vol, i.hash} end)
            _ -> []
          end
      end

    from_after_imm_slot =
      cond do
        from_tip == :origin ->
          {:from_imm_start, 0}

        snap_tip != :origin and from_tip == snap_tip ->
          {:from_imm_start, 0}

        is_map(from_tip) ->
          case :ets.lookup(imm_by_hash, from_tip.hash) do
            [{_, f_slot, _}] -> {:from_imm_after_slot, f_slot}
            [] -> :check_vol
          end

        true ->
          :not_found
      end

    with {:ok, imm_part, vol_part} <-
           resolve_between_parts(imm_by_slot, vol_chain, from_after_imm_slot, from_tip, to_tip) do
      (imm_part ++ vol_part)
      |> Enum.reduce_while({:ok, []}, fn
        {:imm, h}, {:ok, acc} ->
          case immutable_get_by_hash(imm, imm_by_hash, h) do
            {:ok, bytes, _} -> {:cont, {:ok, [bytes | acc]}}
            :not_found -> {:halt, {:error, {:missing_block, :imm, h}}}
            {:error, reason} -> {:halt, {:error, reason}}
          end

        {:vol, h}, {:ok, acc} ->
          case Volatile.get_block(vol, h) do
            {:ok, bytes, _} -> {:cont, {:ok, [bytes | acc]}}
            :not_found -> {:halt, {:error, {:missing_block, :vol, h}}}
            {:error, reason} -> {:halt, {:error, reason}}
          end
      end)
      |> case do
        {:ok, rev} -> {:ok, Enum.reverse(rev)}
        {:error, _} = err -> err
      end
    end
  end

  defp resolve_between_parts(imm_by_slot, vol_chain, {:from_imm_start, _}, _from_tip, to_tip) do
    with {:ok, imm_all} <-
           collect_all_imm_hashes(imm_by_slot, :ets.first(imm_by_slot), to_tip, []) do
      resolve_vol_tail(imm_all, vol_chain, 0, to_tip)
    end
  end

  defp resolve_between_parts(
         imm_by_slot,
         vol_chain,
         {:from_imm_after_slot, f_slot},
         _from_tip,
         to_tip
       ) do
    with {:ok, imm_tail} <-
           collect_all_imm_hashes(imm_by_slot, :ets.next(imm_by_slot, f_slot), to_tip, []) do
      resolve_vol_tail(imm_tail, vol_chain, 0, to_tip)
    end
  end

  defp resolve_between_parts(_imm_by_slot, vol_chain, :check_vol, %{hash: fh}, to_tip) do
    case Enum.find_index(vol_chain, fn {:vol, h} -> h == fh end) do
      nil -> {:error, :from_tip_not_found}
      idx -> resolve_vol_tail([], vol_chain, idx + 1, to_tip)
    end
  end

  defp resolve_between_parts(_imm_by_slot, _vol_chain, _, _from_tip, _to_tip),
    do: {:error, :invalid_range}

  defp collect_all_imm_hashes(_tab, :"$end_of_table", _to_tip, acc),
    do: {:ok, Enum.reverse(acc)}

  defp collect_all_imm_hashes(tab, slot, to_tip, acc) do
    [{^slot, _bno, h}] = :ets.lookup(tab, slot)
    next_acc = [{:imm, h} | acc]

    if is_map(to_tip) and to_tip.hash == h do
      {:ok, Enum.reverse(next_acc)}
    else
      collect_all_imm_hashes(tab, :ets.next(tab, slot), to_tip, next_acc)
    end
  end

  defp resolve_vol_tail(imm_part, vol_chain, start_vol_idx, to_tip) do
    if is_map(to_tip) and List.last(imm_part) == {:imm, to_tip.hash} do
      {:ok, imm_part, []}
    else
      to_hash = tip_hash_or_origin(to_tip)

      case Enum.find_index(vol_chain, fn {:vol, h} -> h == to_hash end) do
        nil ->
          if to_tip == :origin and imm_part == [] and start_vol_idx == 0 do
            {:ok, [], []}
          else
            {:error, :to_tip_not_found}
          end

        end_idx when start_vol_idx <= end_idx + 1 ->
          vol_part =
            if start_vol_idx <= end_idx,
              do: Enum.slice(vol_chain, start_vol_idx..end_idx),
              else: []

          {:ok, imm_part, vol_part}

        _ ->
          {:error, :invalid_order}
      end
    end
  end

  defp default_praos_state do
    %PraosState{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: :neutral,
      candidate_nonce: :neutral,
      epoch_nonce: :neutral,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }
  end

  defp immutable_get_by_hash(imm, imm_by_hash, hash, slot_hint \\ nil) do
    case Immutable.get_by_hash(imm, hash) do
      {:ok, _, _} = ok ->
        ok

      :not_found ->
        slot =
          cond do
            is_integer(slot_hint) ->
              slot_hint

            imm_by_hash != nil ->
              case :ets.lookup(imm_by_hash, hash) do
                [{^hash, s, _bno}] -> s
                [] -> nil
              end

            true ->
              nil
          end

        if is_integer(slot) do
          Immutable.get_by_slot(imm, slot)
        else
          :not_found
        end

      other ->
        other
    end
  end
end
