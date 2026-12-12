defmodule Ledger.OracleReplay do
  alias Consensus.SlotClock
  alias Ledger.{EpochBoundary, MemPackTxOut, SnapshotLoader, State, StateHash, TxDecoder}
  alias Ledger.Rules.Bbody
  alias Storage.{Immutable, LedgerStore, Snapshot}

  @preprod_rupd_offset 172_800
  @preview_rupd_offset 34_560
  @mainnet_rupd_offset 172_800

  @spec replay_between_snapshots(String.t(), String.t(), String.t(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def replay_between_snapshots(start_snap_dir, end_snap_dir, immutable_dir, opts \\ []) do
    replay_with_checkpoints(start_snap_dir, [end_snap_dir], immutable_dir, opts)
  end

  @spec replay_with_checkpoints(String.t(), [String.t()], String.t(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def replay_with_checkpoints(start_snap_dir, checkpoint_dirs, immutable_dir, opts \\ [])
      when is_list(checkpoint_dirs) and checkpoint_dirs != [] do
    network = Keyword.get(opts, :network, :preprod)
    clock = Keyword.get(opts, :clock, default_clock(network))
    network_id = Keyword.get(opts, :network_id, if(network == :mainnet, do: 1, else: 0))
    verify_utxo_hash? = Keyword.get(opts, :verify_utxo_hash, true)
    verify_meta? = Keyword.get(opts, :verify_meta, true)
    progress_fn = Keyword.get(opts, :progress_fn)
    started_ms = System.monotonic_time(:millisecond)

    max_lovelace_supply = Keyword.get(opts, :max_lovelace_supply, 45_000_000_000_000_000)

    snap_opts = [
      slots_per_epoch: List.last(clock.eras).epoch_size,
      active_slot_coeff: clock.active_slot_coeff,
      max_lovelace_supply: max_lovelace_supply
    ]

    with {:ok, start_snap} <- load_snapshot_with_meta(start_snap_dir, network_id, verify_meta?, snap_opts),
         {:ok, checkpoints} <- load_checkpoints(checkpoint_dirs, network_id, verify_meta?, snap_opts),
         sorted_cps = Enum.sort_by(checkpoints, & &1.tip.slot),
         end_snap = List.last(sorted_cps),
         :ok <- validate_checkpoint_order(start_snap, sorted_cps),
         {:ok, imm} <- Immutable.open(immutable_dir),
         {:ok, blocks, needed_keys} <-
           load_blocks_and_needed_keys(imm, start_snap.tip.slot + 1, end_snap.tip.slot),
         :ok <- verify_chain_continuity(blocks, start_snap.tip, sorted_cps),
         {:ok, initial_utxos, start_tables_crc} <-
           prefetch_needed_utxos(start_snap.tables_path, needed_keys),
         :ok <- verify_snapshot_checksum(start_snap, start_tables_crc, verify_meta?) do
      if progress_fn do
        progress_fn.(%{
          stage: :loaded,
          blocks: length(blocks),
          checkpoints: length(sorted_cps),
          prefetched_utxos: map_size(initial_utxos),
          elapsed_ms: System.monotonic_time(:millisecond) - started_ms
        })
      end

      era_history = Keyword.get(opts, :era_history) || build_era_history(clock)
      rupd_offset = Keyword.get(opts, :rupd_offset, default_rupd_offset(network))

      init_acc = %{
        state: %{start_snap.state | utxo: initial_utxos},
        initial_utxos: initial_utxos,
        start_tables_path: start_snap.tables_path,
        pending_checkpoints: sorted_cps,
        verified_checkpoints: [],
        prev_tip_slot: start_snap.tip.slot,
        blocks_applied: 0,
        txs_applied: 0,
        epoch_boundaries: [],
        verify_utxo_hash: verify_utxo_hash?,
        verify_meta: verify_meta?,
        progress_fn: progress_fn,
        total_blocks: length(blocks),
        started_ms: started_ms
      }

      case replay_blocks(blocks, init_acc, clock, network_id, era_history, rupd_offset) do
        {:ok, final_acc} ->
          if final_acc.pending_checkpoints != [] do
            {:error, {:unreached_checkpoints, Enum.map(final_acc.pending_checkpoints, & &1.tip.slot)}}
          else
            verified = Enum.reverse(final_acc.verified_checkpoints)
            last_cp = List.last(verified)
            elapsed_ms = System.monotonic_time(:millisecond) - started_ms
            all_passed = Enum.all?(verified, & &1.passed)

            {:ok,
             %{
               network: Atom.to_string(network),
               start_slot: start_snap.tip.slot,
               start_tip_hash: Base.encode16(start_snap.tip.hash, case: :lower),
               start_epoch: start_snap.state.epoch,
               start_meta_checksum: start_snap.meta_checksum,
               end_slot: end_snap.tip.slot,
               end_tip_hash: Base.encode16(end_snap.tip.hash, case: :lower),
               end_epoch: end_snap.state.epoch,
               end_meta_checksum: end_snap.meta_checksum,
               blocks_applied: final_acc.blocks_applied,
               txs_applied: final_acc.txs_applied,
               chain_continuity_verified: true,
               meta_checksums_verified: verify_meta?,
               epoch_boundaries: Enum.reverse(final_acc.epoch_boundaries),
               checkpoints: verified,
               utxo_parity: last_cp.utxo_parity,
               ledger_state_hash: last_cp.ledger_state_hash,
               state_comparison: last_cp.state_comparison,
               passed: all_passed,
               elapsed_ms: elapsed_ms
             }}
          end

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp load_snapshot_with_meta(snap_dir, network_id, verify_meta?, snap_opts) do
    state_path = Path.join(snap_dir, "state")
    meta_path = Path.join(snap_dir, "meta")

    with {:ok, loaded} <-
           SnapshotLoader.load(snap_dir, Keyword.put(snap_opts, :network_id, network_id)),
         {:ok, state_bin} <- File.read(state_path),
         {:ok, meta} <- maybe_load_meta(meta_path, verify_meta?) do
      {:ok,
       Map.merge(loaded, %{
         dir: snap_dir,
         state_crc: :erlang.crc32(state_bin),
         meta_checksum: meta && meta.checksum
       })}
    end
  end

  defp maybe_load_meta(_meta_path, false), do: {:ok, nil}
  defp maybe_load_meta(meta_path, true), do: Snapshot.parse_meta_file(meta_path)

  defp load_checkpoints(dirs, network_id, verify_meta?, snap_opts) do
    Enum.reduce_while(dirs, {:ok, []}, fn dir, {:ok, acc} ->
      case load_snapshot_with_meta(dir, network_id, verify_meta?, snap_opts) do
        {:ok, snap} -> {:cont, {:ok, [snap | acc]}}
        {:error, reason} -> {:halt, {:error, {:checkpoint_load_failed, dir, reason}}}
      end
    end)
  end

  defp validate_checkpoint_order(start_snap, sorted_cps) do
    slots = [start_snap.tip.slot | Enum.map(sorted_cps, & &1.tip.slot)]

    if slots == Enum.uniq(slots) and Enum.all?(sorted_cps, &(&1.tip.slot > start_snap.tip.slot)) do
      :ok
    else
      {:error, {:invalid_checkpoint_slots, slots}}
    end
  end

  defp verify_snapshot_checksum(_snap, _tables_crc, false), do: :ok

  defp verify_snapshot_checksum(%{meta_checksum: expected, state_crc: state_crc, dir: dir}, tables_crc, true) do
    computed = Snapshot.compute_snapshot_checksum(state_crc, tables_crc)

    if computed == expected do
      :ok
    else
      {:error, {:snapshot_meta_checksum_mismatch, dir, computed, expected}}
    end
  end

  defp load_blocks_and_needed_keys(imm, start_slot, end_slot) do
    {c_start, _} = Immutable.slot_to_chunk_rel(start_slot)
    {c_end, _} = Immutable.slot_to_chunk_rel(end_slot)

    result =
      Enum.reduce_while(c_start..c_end, {:ok, [], MapSet.new()}, fn chunk_no, {:ok, blks, keys} ->
        case Immutable.iter_chunk(imm.dir, chunk_no, {:ok, blks, keys}, fn
               {_bytes, _entry}, {:error, _} = err ->
                 err

               {bytes, entry}, {:ok, b_acc, k_acc} ->
                 slot = entry.block_or_ebb

                 if entry.is_ebb or slot < start_slot or slot > end_slot do
                   {:ok, b_acc, k_acc}
                 else
                   case Bbody.decode_block_raw(bytes) do
                     {:ok, decoded} ->
                       next_keys = collect_block_needed_keys(decoded.txs, k_acc)
                       {:ok, [decoded | b_acc], next_keys}

                     {:error, reason} ->
                       {:error, {:block_decode_failed, slot, reason}}
                   end
                 end
             end) do
          {:ok, {:ok, b_acc, k_acc}} -> {:cont, {:ok, b_acc, k_acc}}
          {:ok, {:error, reason}} -> {:halt, {:error, reason}}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end)

    case result do
      {:ok, blks, keys} -> {:ok, Enum.reverse(blks), keys}
      err -> err
    end
  end

  defp verify_chain_continuity(blocks, start_tip, checkpoints) do
    cp_by_slot = Map.new(checkpoints, fn cp -> {cp.tip.slot, cp.tip.hash} end)

    case Enum.reduce_while(blocks, {:ok, start_tip.hash, MapSet.new()}, fn block,
                                                                           {:ok, expected_prev,
                                                                            seen_cps} ->
           hb = block.header.body

           cond do
             hb.prev_hash != expected_prev ->
               {:halt, {:error, {:chain_discontinuity, hb.slot, hb.prev_hash, expected_prev}}}

             Map.has_key?(cp_by_slot, hb.slot) and Map.fetch!(cp_by_slot, hb.slot) != block.header_hash ->
               {:halt,
                {:error,
                 {:checkpoint_tip_hash_mismatch, hb.slot, block.header_hash,
                  Map.fetch!(cp_by_slot, hb.slot)}}}

             true ->
               next_seen =
                 if Map.has_key?(cp_by_slot, hb.slot),
                   do: MapSet.put(seen_cps, hb.slot),
                   else: seen_cps

               {:cont, {:ok, block.header_hash, next_seen}}
           end
         end) do
      {:ok, _last_hash, seen_cps} ->
        missing =
          checkpoints
          |> Enum.map(& &1.tip.slot)
          |> Enum.reject(&MapSet.member?(seen_cps, &1))

        if missing == [] do
          :ok
        else
          {:error, {:checkpoint_blocks_missing, missing}}
        end

      {:error, _} = err ->
        err
    end
  end

  defp collect_block_needed_keys(txs, acc) do
    Enum.reduce(txs, acc, fn tx, k_acc ->
      inputs = TxDecoder.unwrap_set(tx.body.inputs)
      ref_inputs = TxDecoder.unwrap_set(tx.body.reference_inputs)
      coll = TxDecoder.unwrap_set(tx.body.collateral)

      Enum.reduce(inputs ++ ref_inputs ++ coll, k_acc, fn tx_in, s ->
        MapSet.put(s, encode_tx_in_key(tx_in))
      end)
    end)
  end

  defp prefetch_needed_utxos(tables_path, needed_key_set) do
    case Snapshot.stream_tables_file(
           tables_path,
           %{},
           fn key_bin, val_bin, acc ->
             if MapSet.member?(needed_key_set, key_bin) do
               tx_in = decode_tx_in_key(key_bin)
               {:ok, out} = MemPackTxOut.decode(val_bin)
               Map.put(acc, tx_in, out)
             else
               acc
             end
           end
         ) do
      {:ok, utxos, crc} -> {:ok, utxos, crc}
      {:error, reason} -> {:error, reason}
    end
  end

  defp replay_blocks(blocks, init_acc, clock, network_id, era_history, rupd_offset) do
    Enum.reduce_while(blocks, {:ok, init_acc}, fn block, {:ok, acc} ->
      slot = block.header.body.slot
      slot_epoch = SlotClock.slot_to_epoch(clock, slot)

      acc1 = maybe_advance_epoch(acc, slot_epoch)
      acc2 = maybe_compute_rupd(acc1, clock, slot, rupd_offset)

      ctx = %{
        slot: slot,
        forecast_slot: acc2.prev_tip_slot,
        epoch: acc2.state.epoch,
        network_id: network_id,
        era_history: era_history
      }

      case Bbody.apply_block(block, acc2.state, ctx) do
        {:ok, next_state} ->
          acc3 = %{
            acc2
            | state: next_state,
              prev_tip_slot: slot,
              blocks_applied: acc2.blocks_applied + 1,
              txs_applied: acc2.txs_applied + length(block.txs)
          }

          if acc3.progress_fn && rem(acc3.blocks_applied, 2_000) == 0 do
            acc3.progress_fn.(%{
              stage: :replaying,
              blocks_applied: acc3.blocks_applied,
              total_blocks: acc3.total_blocks,
              txs_applied: acc3.txs_applied,
              epoch: acc3.state.epoch,
              elapsed_ms: System.monotonic_time(:millisecond) - acc3.started_ms
            })
          end

          case maybe_verify_checkpoint(acc3, slot) do
            {:ok, acc4} -> {:cont, {:ok, acc4}}
            {:error, reason} -> {:halt, {:error, reason}}
          end

        {:error, reason} ->
          {:halt, {:error, {:replay_failed, slot, block.header.body.block_number, reason}}}
      end
    end)
  end

  defp maybe_verify_checkpoint(%{pending_checkpoints: [cp | rest]} = acc, slot)
       when slot == cp.tip.slot do
    {deleted_from_u0, created_live} = derive_utxo_delta(acc.initial_utxos, acc.state.utxo)

    with {:ok, utxo_parity, rep_utxo_hash, ora_utxo_hash} <-
           verify_checkpoint_utxos(
             acc.start_tables_path,
             cp,
             deleted_from_u0,
             created_live,
             acc.verify_utxo_hash,
             acc.verify_meta
           ) do
      rep_lsh = StateHash.compute(acc.state, rep_utxo_hash)
      ora_lsh = StateHash.compute(cp.state, ora_utxo_hash)
      comparison = compare_states(acc.state, cp.state, rep_lsh, ora_lsh)

      ledger_state_hash = %{
        matched: rep_lsh.hash == ora_lsh.hash,
        replayed_hash: Base.encode16(rep_lsh.hash, case: :lower),
        oracle_hash: Base.encode16(ora_lsh.hash, case: :lower)
      }

      passed =
        comparison.all_matched and ledger_state_hash.matched and
          (not acc.verify_utxo_hash or utxo_parity.matched)

      cp_report = %{
        slot: cp.tip.slot,
        epoch: cp.state.epoch,
        tip_hash: Base.encode16(cp.tip.hash, case: :lower),
        oracle_meta_checksum: cp.meta_checksum,
        blocks_applied: acc.blocks_applied,
        txs_applied: acc.txs_applied,
        reward_update_present: cp.state.reward_update != nil,
        utxo_parity: utxo_parity,
        ledger_state_hash: ledger_state_hash,
        state_comparison: comparison,
        passed: passed
      }

      if acc.progress_fn do
        acc.progress_fn.(%{
          stage: :checkpoint,
          slot: cp.tip.slot,
          epoch: cp.state.epoch,
          passed: passed,
          ledger_state_hash: ledger_state_hash.replayed_hash,
          elapsed_ms: System.monotonic_time(:millisecond) - acc.started_ms
        })
      end

      {:ok,
       %{
         acc
         | pending_checkpoints: rest,
           verified_checkpoints: [cp_report | acc.verified_checkpoints]
       }}
    end
  end

  defp maybe_verify_checkpoint(acc, _slot), do: {:ok, acc}

  defp derive_utxo_delta(initial_utxos, final_utxo) do
    deleted =
      Enum.reduce(initial_utxos, MapSet.new(), fn {ref, _out}, acc ->
        if Map.has_key?(final_utxo, ref) do
          acc
        else
          MapSet.put(acc, encode_tx_in_key(ref))
        end
      end)

    created =
      Enum.reduce(final_utxo, %{}, fn {ref, out}, acc ->
        if Map.has_key?(initial_utxos, ref) do
          acc
        else
          Map.put(acc, encode_tx_in_key(ref), MemPackTxOut.encode(out))
        end
      end)

    {deleted, created}
  end

  defp verify_checkpoint_utxos(_start_tables, _cp, _del, _created, false, _verify_meta?) do
    zero_hash = <<0::256>>
    {:ok, %{verified: false, matched: false}, zero_hash, zero_hash}
  end

  defp verify_checkpoint_utxos(start_tables_path, cp, deleted_from_u0, created_live, true, verify_meta?) do
    sorted_created = created_live |> Enum.sort_by(&elem(&1, 0))
    init_hash = {LedgerStore.utxo_hash_init(), [], 0, 0}

    with {:ok, {hash_acc, rem_created}, _start_crc} <-
           Snapshot.stream_tables_file(
             start_tables_path,
             {init_hash, sorted_created},
             fn k, v, {h_acc, pending} ->
               {h_acc1, pending1} = emit_created_before(k, h_acc, pending)

               if MapSet.member?(deleted_from_u0, k) do
                 {h_acc1, pending1}
               else
                 {LedgerStore.utxo_hash_step(k, v, h_acc1), pending1}
               end
             end
           ),
         {:ok, %{count: oracle_count, hash: oracle_hash, tables_crc: oracle_tables_crc}} <-
           Snapshot.hash_tables_file(cp.tables_path),
         :ok <- verify_snapshot_checksum(cp, oracle_tables_crc, verify_meta?) do
      {final_h, final_buf, _blen, replayed_count} =
        Enum.reduce(rem_created, hash_acc, fn {ck, cv}, h_a ->
          LedgerStore.utxo_hash_step(ck, cv, h_a)
        end)

      replayed_hash = LedgerStore.utxo_hash_finalize(final_h, final_buf)

      parity = %{
        verified: true,
        matched: replayed_count == oracle_count and replayed_hash == oracle_hash,
        replayed_count: replayed_count,
        oracle_count: oracle_count,
        replayed_hash: Base.encode16(replayed_hash, case: :lower),
        oracle_hash: Base.encode16(oracle_hash, case: :lower)
      }

      {:ok, parity, replayed_hash, oracle_hash}
    end
  end

  defp maybe_advance_epoch(acc, slot_epoch) when slot_epoch <= acc.state.epoch, do: acc

  defp maybe_advance_epoch(acc, slot_epoch) do
    Enum.reduce((acc.state.epoch + 1)..slot_epoch, acc, fn next_ep, cur ->
      next_state = EpochBoundary.apply_new_epoch(cur.state, next_ep)

      boundary = %{
        epoch: next_ep,
        treasury: next_state.treasury,
        reserves: next_state.reserves,
        fees: next_state.fees,
        deposited: next_state.deposited,
        mark_stake_total: sum_map_values(next_state.snapshots.mark.stake),
        set_stake_total: sum_map_values(next_state.snapshots.set.stake),
        go_stake_total: sum_map_values(next_state.snapshots.go.stake),
        total_rewards: sum_account_rewards(next_state.accounts)
      }

      %{
        cur
        | state: next_state,
          epoch_boundaries: [boundary | cur.epoch_boundaries]
      }
    end)
  end

  defp maybe_compute_rupd(%{state: %State{reward_update: nil} = st} = acc, clock, slot, rupd_offset) do
    ep_start = SlotClock.epoch_first_slot(clock, st.epoch)

    if EpochBoundary.rupd_ready?(slot, ep_start, rupd_offset) do
      ru = EpochBoundary.compute_reward_update(st)
      %{acc | state: %{st | reward_update: ru}}
    else
      acc
    end
  end

  defp maybe_compute_rupd(acc, _clock, _slot, _rupd_offset), do: acc

  defp emit_created_before(k, h_acc, [{ck, cv} | rest]) when ck < k do
    emit_created_before(k, LedgerStore.utxo_hash_step(ck, cv, h_acc), rest)
  end

  defp emit_created_before(_k, h_acc, pending), do: {h_acc, pending}

  @section_check_keys %{
    utxo: :utxo_exact,
    scalars: :scalars_exact,
    accounts: :accounts_exact,
    pools: :pools_exact,
    future_pools: :future_pools_exact,
    retiring: :retiring_exact,
    vrf_key_hashes: :vrf_key_hashes_exact,
    dreps: :dreps_exact,
    committee: :committee_exact,
    committee_state: :committee_state_exact,
    constitution: :constitution_exact,
    proposals_roots: :proposals_roots_exact,
    proposals: :proposals_exact,
    pparams: :pparams_exact,
    prev_pparams: :prev_pparams_exact,
    snapshots: :snapshots_exact,
    blocks_prev: :blocks_prev_exact,
    blocks_cur: :blocks_cur_exact,
    stake_distr: :stake_distr_exact,
    reward_update: :reward_update_exact,
    drep_pulser: :drep_pulser_exact
  }

  defp compare_states(rep, ora, rep_lsh, ora_lsh) do
    acct_rew_diffs =
      count_map_diffs(account_rewards_map(rep.accounts), account_rewards_map(ora.accounts))

    mark_diffs = count_map_diffs(rep.snapshots.mark.stake, ora.snapshots.mark.stake)
    set_diffs = count_map_diffs(rep.snapshots.set.stake, ora.snapshots.set.stake)
    go_diffs = count_map_diffs(rep.snapshots.go.stake, ora.snapshots.go.stake)
    sd_diffs = count_map_diffs(rep.stake_distr, ora.stake_distr)

    section_checks =
      Map.new(rep_lsh.sections, fn {sec, h} ->
        {Map.fetch!(@section_check_keys, sec), h == Map.fetch!(ora_lsh.sections, sec)}
      end)

    checks =
      Map.merge(section_checks, %{
        epoch: rep.epoch == ora.epoch,
        treasury: rep.treasury == ora.treasury,
        reserves: rep.reserves == ora.reserves,
        fees: rep.fees == ora.fees,
        deposited: rep.deposited == ora.deposited,
        donation: rep.donation == ora.donation,
        snap_fee: rep.snapshots.fee == ora.snapshots.fee,
        blocks_prev: rep.blocks_prev == ora.blocks_prev,
        blocks_cur: rep.blocks_cur == ora.blocks_cur,
        pools_count: map_size(rep.pools) == map_size(ora.pools),
        accounts_count: map_size(rep.accounts) == map_size(ora.accounts),
        proposals_count: length(rep.proposals) == length(ora.proposals),
        account_rewards_exact: acct_rew_diffs == 0,
        mark_stake_exact: mark_diffs == 0,
        set_stake_exact: set_diffs == 0,
        go_stake_exact: go_diffs == 0,
        stake_distr_exact: sd_diffs == 0,
        ledger_state_hash_exact: rep_lsh.hash == ora_lsh.hash
      })

    %{
      all_matched: Enum.all?(Map.values(checks)),
      checks: checks,
      replayed: %{
        treasury: rep.treasury,
        reserves: rep.reserves,
        fees: rep.fees,
        deposited: rep.deposited,
        donation: rep.donation,
        snap_fee: rep.snapshots.fee,
        total_rewards: sum_account_rewards(rep.accounts),
        mark_stake_total: sum_map_values(rep.snapshots.mark.stake),
        set_stake_total: sum_map_values(rep.snapshots.set.stake),
        go_stake_total: sum_map_values(rep.snapshots.go.stake),
        pools: map_size(rep.pools),
        accounts: map_size(rep.accounts),
        dreps: map_size(rep.dreps),
        proposals: length(rep.proposals)
      },
      oracle: %{
        treasury: ora.treasury,
        reserves: ora.reserves,
        fees: ora.fees,
        deposited: ora.deposited,
        donation: ora.donation,
        snap_fee: ora.snapshots.fee,
        total_rewards: sum_account_rewards(ora.accounts),
        mark_stake_total: sum_map_values(ora.snapshots.mark.stake),
        set_stake_total: sum_map_values(ora.snapshots.set.stake),
        go_stake_total: sum_map_values(ora.snapshots.go.stake),
        pools: map_size(ora.pools),
        accounts: map_size(ora.accounts),
        dreps: map_size(ora.dreps),
        proposals: length(ora.proposals)
      },
      diff_counts: %{
        account_rewards: acct_rew_diffs,
        mark_stake: mark_diffs,
        set_stake: set_diffs,
        go_stake: go_diffs,
        stake_distr: sd_diffs
      }
    }
  end

  defp account_rewards_map(accounts) do
    Map.new(accounts, fn {cred, acct} -> {cred, acct.rewards} end)
  end

  defp count_map_diffs(m1, m2) do
    keys = MapSet.union(MapSet.new(Map.keys(m1)), MapSet.new(Map.keys(m2)))
    Enum.count(keys, fn k -> Map.get(m1, k) != Map.get(m2, k) end)
  end

  defp sum_account_rewards(accounts) do
    Enum.reduce(accounts, 0, fn {_c, a}, acc -> acc + a.rewards end)
  end

  defp sum_map_values(m) do
    Enum.reduce(m, 0, fn {_k, v}, acc -> acc + v end)
  end

  defp encode_tx_in_key({tx_id, idx}), do: <<tx_id::binary-size(32), idx::16-big>>
  defp decode_tx_in_key(<<tx_id::binary-size(32), idx::16-big>>), do: {tx_id, idx}

  defp default_clock(:preprod), do: SlotClock.preprod()
  defp default_clock(:preview), do: SlotClock.preview()

  defp default_clock(other) do
    raise ArgumentError, "unsupported network without explicit :clock option: #{inspect(other)}"
  end

  defp default_rupd_offset(:preprod), do: @preprod_rupd_offset
  defp default_rupd_offset(:preview), do: @preview_rupd_offset
  defp default_rupd_offset(:mainnet), do: @mainnet_rupd_offset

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
