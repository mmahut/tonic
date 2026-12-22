defmodule Conformance.DiffFuzz.BlockMutators do
  alias Codec.Conway.Certificates
  alias Conformance.DiffFuzz.{CborMutator, ChainForge}
  alias Consensus.Praos.{State, Vrf}
  alias Consensus.SlotClock

  def header_and_body_cases do
    [
      mut_case("bad_prev_hash_1bit", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        prev = cand.prev_hash || :binary.copy(<<0>>, 32)
        forge_cand(st, cand, override_prev_hash: flip_first_bit(prev))
      end),
      mut_case("bad_block_no_skip", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, override_block_no: cand.block_no + 1)
      end),
      mut_case("bad_block_no_same", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, override_block_no: max(cand.block_no - 1, 0))
      end),
      mut_case("bad_slot_equal_prev", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)

        prev_slot =
          case st.tip do
            :origin -> 0
            %{slot: s} -> s
          end

        forge_cand(st, cand, override_slot: prev_slot)
      end),
      mut_case("bad_slot_far_future", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, override_slot: wall_slot(st.clock) + 500)
      end),
      mut_case("bad_vrf_proof_1bit", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {out, proof} = cand.header_body.vrf_result
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

        ChainForge.forge_at_slot(
          st,
          cand.pool_key,
          cand.slot,
          {out, flip_first_bit(proof)},
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          mutate_only: true
        )
      end),
      mut_case("bad_vrf_output_1bit", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {out, proof} = cand.header_body.vrf_result
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

        ChainForge.forge_at_slot(
          st,
          cand.pool_key,
          cand.slot,
          {flip_first_bit(out), proof},
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          mutate_only: true
        )
      end),
      mut_case("non_leader_slot_forged", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)

        case ChainForge.find_non_leader_slot(st, cand.pool_key, cand.slot) do
          {bad_slot, vrf_res, ls2, pd2} ->
            ChainForge.forge_at_slot(
              st,
              cand.pool_key,
              bad_slot,
              vrf_res,
              st.praos_state,
              ls2,
              pd2,
              [],
              mutate_only: true
            )

          nil ->
            forge_cand(st, cand, override_kes_sig: flip_first_bit(cand.kes_sig))
        end
      end),
      mut_case("bad_kes_signature_1bit", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, override_kes_sig: flip_first_bit(cand.kes_sig))
      end),
      mut_case("wrong_kes_period_signed", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        kes_slots = st.clock.slots_per_kes_period
        forge_cand(st, cand, sign_kes_slot: cand.slot + kes_slots)
      end),
      mut_case("bad_ocert_sigma_1bit", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        pool_entry = Map.fetch!(st.pools, cand.pool_key)
        {hot_vk, seq, start_kp, sig} = cand.header_body.operational_cert

        bad_hdr_body =
          Map.put(
            cand.header_body,
            :operational_cert,
            {hot_vk, seq, start_kp, flip_first_bit(sig)}
          )

        rebuild_header_from_body(bad_hdr_body, cand, pool_entry, st)
      end),
      mut_case("ocert_counter_jump_2", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, ocert_seq_no: cand.ocert_seq_no + 2)
      end),
      mut_case("ocert_counter_increment_1_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, pool: :pool1, mutate_only: true)
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

        ChainForge.forge_at_slot(
          st,
          :pool1,
          cand.slot,
          cand.header_body.vrf_result,
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          ocert_seq_no: cand.ocert_seq_no + 1
        )
      end),
      mut_case("ocert_counter_same_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, pool: :pool1, mutate_only: true)
        ChainForge.forge_next(st, pool: :pool1, ocert_seq_no: cand.ocert_seq_no)
      end),
      mut_case("ocert_counter_decrease_1", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, pool: :pool1, mutate_only: true)
        forge_cand(st, cand, ocert_seq_no: cand.ocert_seq_no - 1)
      end),
      mut_case("bad_vrf_wrong_slot_domain", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        pool_entry = Map.fetch!(st.pools, cand.pool_key)
        ticked_ps = State.tick(st.praos_state, cand.slot, st.clock)

        {:ok, wrong_vrf} =
          Vrf.prove_vrf(pool_entry.base_creds.vrf_skey, cand.slot + 1, ticked_ps.epoch_nonce)

        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

        ChainForge.forge_at_slot(
          st,
          cand.pool_key,
          cand.slot,
          wrong_vrf,
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          mutate_only: true
        )
      end),
      mut_case("bad_vrf_wrong_nonce_domain", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        pool_entry = Map.fetch!(st.pools, cand.pool_key)
        ticked_ps = State.tick(st.praos_state, cand.slot, st.clock)
        bad_nonce = flip_nonce(ticked_ps.epoch_nonce)
        {:ok, wrong_vrf} = Vrf.prove_vrf(pool_entry.base_creds.vrf_skey, cand.slot, bad_nonce)
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

        ChainForge.forge_at_slot(
          st,
          cand.pool_key,
          cand.slot,
          wrong_vrf,
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          mutate_only: true
        )
      end),
      mut_case("bad_unregistered_pool_forging", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        unreg = pool_keyset(0x7A)
        ticked_ps = State.tick(st.praos_state, cand.slot, st.clock)
        {:ok, vrf_res} = Vrf.prove_vrf(unreg.vrf_sk, cand.slot, ticked_ps.epoch_nonce)
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

        ChainForge.forge_at_slot(
          st,
          :unregistered,
          cand.slot,
          vrf_res,
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          mutate_only: true,
          override_cold_seed: unreg.cold_seed,
          override_vrf_vkey: unreg.vrf_pk,
          override_kes_pair: {unreg.kes_sk, unreg.hot_vk}
        )
      end),
      mut_case("body_register_pool3_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        p3 = pool_keyset(0x33)

        cert =
          Certificates.encode_certificate(
            {:pool_reg, p3.pool_id, p3.vrf_hash, 0, 340_000_000, {0, 1}, <<0xE0>> <> p3.owner_vkh,
             {true, [p3.owner_vkh]}, [], nil}
          )

        tx =
          ChainForge.build_signed_tx(st,
            certs: [cert],
            deposit: synced_ls.pparams.pool_deposit,
            fee: 300_000,
            extra_signers: [p3.cold_seed, p3.owner_seed]
          )

        ChainForge.forge_next(st, txs: [tx])
      end),
      mut_case("bad_zero_stake_unactive_pool3_forging", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        p3 = pool_keyset(0x33)
        ticked_ps = State.tick(st.praos_state, cand.slot, st.clock)
        {:ok, vrf_res} = Vrf.prove_vrf(p3.vrf_sk, cand.slot, ticked_ps.epoch_nonce)
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

        ChainForge.forge_at_slot(
          st,
          :pool3,
          cand.slot,
          vrf_res,
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          mutate_only: true,
          override_cold_seed: p3.cold_seed,
          override_vrf_vkey: p3.vrf_pk,
          override_kes_pair: {p3.kes_sk, p3.hot_vk}
        )
      end),
      mut_case("bad_body_hash_1bit", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, override_body_hash: flip_first_bit(cand.header_body.block_body_hash))
      end),
      mut_case("bad_body_size_plus_1", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, override_body_size: cand.header_body.block_body_size + 1)
      end),
      mut_case("bad_body_size_minus_1", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, override_body_size: max(cand.header_body.block_body_size - 1, 0))
      end),
      mut_case("header_pv_major_too_high", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, override_pv: {99, 0})
      end),
      mut_case("header_unknown_issuer_vkey", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        pool_entry = Map.fetch!(st.pools, cand.pool_key)

        forge_cand(st, cand,
          override_issuer_vkey: flip_first_bit(pool_entry.base_creds.cold_vkey)
        )
      end),
      mut_case("body_valid_single_tx", true, fn st ->
        tx = ChainForge.build_signed_tx(st)
        ChainForge.forge_next(st, txs: [tx])
      end),
      mut_case("body_valid_chained_tx_pair", true, fn st ->
        tx1 = ChainForge.build_signed_tx(st, send_coin: 3_000_000)
        tx2 = ChainForge.build_signed_tx(st, input: tx1.change_output, send_coin: 2_000_000)
        ChainForge.forge_next(st, txs: [tx1, tx2])
      end),
      mut_case("body_tx_bad_fee_minus_1", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, fee_delta: -1, out_delta: 1)
        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_tx_value_not_conserved", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, out_delta: 1)
        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_tx_nonexistent_input", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, input: {{:binary.copy(<<0x77>>, 32), 0}, 10_000_000})
        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_tx_bad_ed25519_sig", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, bad_sig: true)
        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_duplicate_tx_same_block", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st)
        forge_cand_with_txs(st, cand, [tx, tx])
      end),
      mut_case("body_double_spend_two_txs_same_block", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx1 = ChainForge.build_signed_tx(st, send_coin: 2_000_000)
        tx2 = ChainForge.build_signed_tx(st, send_coin: 2_500_000)
        forge_cand_with_txs(st, cand, [tx1, tx2])
      end),
      mut_case("body_tx_ttl_expired_at_block_slot", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, ttl: cand.slot)
        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_tx_ttl_min_valid_block_slot", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, ttl: cand.slot + 1)
        ChainForge.forge_next(st, txs: [tx])
      end),
      mut_case("body_invalid_tx_idx_oob", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st)
        forge_cand_with_txs(st, cand, [tx], override_invalids: [{:uint, 5}])
      end),
      mut_case("body_plain_tx_marked_invalid", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, is_valid: false)
        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_missing_aux_data_for_tx_hash", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)

        tx =
          ChainForge.build_signed_tx(st,
            aux_data: {:map, [{{:uint, 674}, {:text, "x"}}]},
            omit_aux_when_hash_present: true
          )

        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_bodies_wits_length_mismatch", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st)
        forge_cand_with_txs(st, cand, [tx], drop_last_wit: true)
      end),
      mut_case("body_trailing_garbage_bytes", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        forge_cand(st, cand, trailing_bytes: <<0x01>>)
      end),
      mut_case("body_phase2_passing_tx_marked_invalid", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        txs =
          build_prep_and_p2_txs(
            st,
            synced_ls.pparams,
            1,
            false,
            false,
            {100_000, 50_000_000},
            true
          )

        forge_cand_with_txs(st, cand, txs)
      end),
      mut_case("body_phase2_failing_tx_marked_valid", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        txs =
          build_prep_and_p2_txs(st, synced_ls.pparams, 1, true, true, {100_000, 50_000_000}, true)

        forge_cand_with_txs(st, cand, txs)
      end),
      mut_case("body_valid_phase2_failing_tx_is_valid_false", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        txs =
          build_prep_and_p2_txs(
            st,
            synced_ls.pparams,
            1,
            true,
            false,
            {100_000, 50_000_000},
            true
          )

        ChainForge.forge_next(st, txs: txs)
      end),
      mut_case("header_over_max_bh_size_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {base_out, _proof} = cand.header_body.vrf_result
        max_bh = st.ledger_state.pparams.max_block_header_size
        target = max_bh + 1
        delta = max(target - byte_size(cand.raw_header), 0)
        pad0 = max(delta - 1, 0)

        {:ok, c1, _} =
          forge_cand(st, cand, override_vrf_output_bytes: base_out <> :binary.copy(<<0>>, pad0))

        adj = target - byte_size(c1.raw_header)

        if adj == 0 do
          {:ok, c1, st}
        else
          pad1 = max(pad0 + adj, 0)
          forge_cand(st, cand, override_vrf_output_bytes: base_out <> :binary.copy(<<0>>, pad1))
        end
      end),
      mut_case("body_exact_max_bb_size_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        max_bb = synced_ls.pparams.max_block_body_size
        {txs_exact, _pad5} = build_sized_txs(st, max_bb)
        ChainForge.forge_next(st, txs: txs_exact)
      end),
      mut_case("body_over_max_bb_size_plus_1_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        max_bb = synced_ls.pparams.max_block_body_size
        {txs_over, _pad5} = build_sized_txs(st, max_bb + 1)
        forge_cand_with_txs(st, cand, txs_over)
      end),
      mut_case("body_agg_ex_units_at_max_block_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        pp = synced_ls.pparams
        max_blk_steps = pp.max_block_ex_units.steps
        per_steps = div(max_blk_steps, 2)
        txs = build_prep_and_p2_txs(st, pp, 2, false, true, {10_000_000, per_steps}, false)
        ChainForge.forge_next(st, txs: txs)
      end),
      mut_case("body_agg_ex_units_over_max_block_steps_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        pp = synced_ls.pparams
        per_steps = div(pp.max_block_ex_units.steps, 3) + 1_000_000_000
        txs = build_prep_and_p2_txs(st, pp, 3, false, true, {1_000_000, per_steps}, false)
        forge_cand_with_txs(st, cand, txs)
      end),
      mut_case("body_agg_ex_units_over_max_block_mem_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        pp = synced_ls.pparams
        per_mem = div(pp.max_block_ex_units.mem, 5) + 600_000
        txs = build_prep_and_p2_txs(st, pp, 5, false, true, {per_mem, 100_000_000}, false)
        forge_cand_with_txs(st, cand, txs)
      end),
      mut_case("bad_merkle_bodies_1bit", false, fn st ->
        forge_merkle_mutation(st, :bodies)
      end),
      mut_case("bad_merkle_wits_1bit", false, fn st ->
        forge_merkle_mutation(st, :wits)
      end),
      mut_case("bad_merkle_aux_1bit", false, fn st ->
        forge_merkle_mutation(st, :aux)
      end),
      mut_case("bad_merkle_invalids_1bit", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        [prep, f0] =
          build_prep_and_p2_txs(
            st,
            synced_ls.pparams,
            1,
            true,
            false,
            {100_000, 50_000_000},
            true
          )

        {:ok, ref_cand, _} = forge_cand_with_txs(st, cand, [prep, f0])
        {b, w, a, i} = ref_cand.body_parts

        forge_cand_with_txs(st, cand, [prep, f0],
          override_body_hash: ref_cand.header_body.block_body_hash,
          override_body_parts: {b, w, a, flip_last_byte(i)}
        )
      end),
      mut_case("body_invalid_tx0_then_tx1_spends_uncreated_normal_out", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        [prep, f0] =
          build_prep_and_p2_txs(
            st,
            synced_ls.pparams,
            1,
            true,
            false,
            {100_000, 50_000_000},
            true
          )

        spend_bad =
          ChainForge.build_signed_tx(st,
            signer: :utxo2,
            input: f0.send_output,
            send_coin: 1_000_000,
            fee: 175_000
          )

        forge_cand_with_txs(st, cand, [prep, f0, spend_bad])
      end),
      mut_case("body_invalid_tx0_then_tx1_spends_collateral_return_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        [prep, f0] =
          build_prep_and_p2_txs(
            st,
            synced_ls.pparams,
            1,
            true,
            false,
            {100_000, 50_000_000},
            true
          )

        spend_coll_ret =
          ChainForge.build_signed_tx(st,
            signer: :utxo2,
            input: f0.coll_return_output,
            send_coin: 2_000_000,
            fee: 175_000
          )

        ChainForge.forge_next(st, txs: [prep, f0, spend_coll_ret])
      end),
      mut_case("body_phase1_failure_marked_invalid", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        {prep, [o0, o1]} = prep_utxo2_outputs(st, 2)

        bad_p1 =
          ChainForge.build_phase2_mint_tx(st, synced_ls.pparams,
            input: o0,
            collateral: o1,
            fail_script?: true,
            mark_is_valid?: false,
            bad_fee?: true
          )

        forge_cand_with_txs(st, cand, [prep, bad_p1])
      end),
      mut_case("body_duplicate_invalid_tx_indices", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        txs =
          build_prep_and_p2_txs(
            st,
            synced_ls.pparams,
            2,
            true,
            false,
            {100_000, 50_000_000},
            true
          )

        forge_cand_with_txs(st, cand, txs,
          override_invalids: [{:uint, 1}, {:uint, 1}, {:uint, 2}]
        )
      end),
      mut_case("body_unsorted_invalid_tx_indices", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        txs =
          build_prep_and_p2_txs(
            st,
            synced_ls.pparams,
            2,
            true,
            false,
            {100_000, 50_000_000},
            true
          )

        forge_cand_with_txs(st, cand, txs, override_invalids: [{:uint, 2}, {:uint, 1}])
      end),
      mut_case("body_tx_multi_invalid_and_valid_mix", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        {prep, [o0, o1]} = prep_utxo2_outputs(st, 2)

        valid_tx0 =
          ChainForge.build_signed_tx(st, input: prep.change_output, send_coin: 2_500_000)

        invalid_tx1 =
          ChainForge.build_phase2_mint_tx(st, synced_ls.pparams,
            input: o0,
            collateral: o1,
            fail_script?: true,
            mark_is_valid?: false,
            ex_units: {100_000, 50_000_000}
          )

        valid_tx2 =
          ChainForge.build_signed_tx(st,
            signer: :utxo2,
            input: invalid_tx1.coll_return_output,
            send_coin: 2_000_000,
            fee: 175_000
          )

        ChainForge.forge_next(st, txs: [prep, valid_tx0, invalid_tx1, valid_tx2])
      end),
      mut_case("body_aux_data_extra_unreferenced_idx", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st)
        dummy_aux = Cbor.encode({:map, [{{:uint, 674}, {:text, "unref"}}]})
        forge_cand_with_txs(st, cand, [tx], extra_aux_pairs: [{{:uint, 0}, {:raw, dummy_aux}}])
      end),
      mut_case("body_aux_data_oob_idx", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st)
        dummy_aux = Cbor.encode({:map, [{{:uint, 674}, {:text, "oob"}}]})
        forge_cand_with_txs(st, cand, [tx], extra_aux_pairs: [{{:uint, 5}, {:raw, dummy_aux}}])
      end),
      mut_case("body_invalid_tx_missing_collateral", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        {prep, [o0, o1]} = prep_utxo2_outputs(st, 2)

        bad_tx =
          ChainForge.build_phase2_mint_tx(st, synced_ls.pparams,
            input: o0,
            collateral: o1,
            fail_script?: true,
            mark_is_valid?: false,
            omit_collateral?: true
          )

        forge_cand_with_txs(st, cand, [prep, bad_tx])
      end),
      mut_case("body_tx_invalid_before_eq_slot_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, validity_interval_start: cand.slot)
        ChainForge.forge_next(st, txs: [tx], min_slot: cand.slot)
      end),
      mut_case("body_tx_invalid_before_gt_slot_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        tx = ChainForge.build_signed_tx(st, validity_interval_start: cand.slot + 1)
        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_agg_ex_units_multi_tx_exact_max_block_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        txs = build_exact_block_ex_units_txs(st, synced_ls.pparams, false)
        ChainForge.forge_next(st, txs: txs)
      end),
      mut_case("body_agg_ex_units_multi_tx_over_max_block_mem_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)
        txs = build_exact_block_ex_units_txs(st, synced_ls.pparams, true)
        forge_cand_with_txs(st, cand, txs)
      end),
      mut_case("header_kes_start_period_future_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        kp = SlotClock.slot_to_kes_period(st.clock, cand.slot)
        forge_cand(st, cand, override_start_kes_period: kp + 5)
      end),
      mut_case("header_pv_major_below_current_valid", true, fn st ->
        ChainForge.forge_next(st, override_pv: {9, 0})
      end),
      mut_case("kes_before_start_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        kp = SlotClock.slot_to_kes_period(st.clock, cand.slot)
        forge_cand(st, cand, override_start_kes_period: kp + 1)
      end),
      mut_case("kes_max_evolutions_minus_1_valid", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, min_slot: 61)
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)
        kp = SlotClock.slot_to_kes_period(st.clock, cand.slot)

        ChainForge.forge_at_slot(
          st,
          cand.pool_key,
          cand.slot,
          cand.header_body.vrf_result,
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          override_start_kes_period: kp - 61
        )
      end),
      mut_case("kes_max_evolutions_expired_reject", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, min_slot: 62)
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)
        kp = SlotClock.slot_to_kes_period(st.clock, cand.slot)

        ChainForge.forge_at_slot(
          st,
          cand.pool_key,
          cand.slot,
          cand.header_body.vrf_result,
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          mutate_only: true,
          override_start_kes_period: kp - 62
        )
      end)
    ]
  end

  defp mut_case(name, expect_valid?, fun) do
    %{name: name, expect_valid?: expect_valid?, fun: fun}
  end

  defp forge_cand(st, cand, opts) do
    {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

    ChainForge.forge_at_slot(
      st,
      cand.pool_key,
      cand.slot,
      cand.header_body.vrf_result,
      st.praos_state,
      synced_ls,
      synced_pds,
      cand.txs,
      Keyword.merge([mutate_only: true], opts)
    )
  end

  defp forge_cand_with_txs(st, cand, txs, opts \\ []) do
    {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

    ChainForge.forge_at_slot(
      st,
      cand.pool_key,
      cand.slot,
      cand.header_body.vrf_result,
      st.praos_state,
      synced_ls,
      synced_pds,
      txs,
      Keyword.merge([mutate_only: true], opts)
    )
  end

  defp rebuild_header_from_body(hdr_body, cand, pool_entry, st) do
    header_body_raw = hdr_body |> Codec.Conway.Block.encode_header_body() |> Cbor.encode()
    abs_kp = SlotClock.slot_to_kes_period(st.clock, cand.slot)

    {:ok, kes_sig, _} =
      TonicNode.Forge.Credentials.sign_header_body(pool_entry.base_creds, header_body_raw, abs_kp)

    header_raw = Cbor.encode({:array, [{:raw, header_body_raw}, {:bytes, kes_sig}]})
    {b_raw, w_raw, a_raw, inv_raw} = cand.body_parts

    raw_wrapped =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array,
            [{:raw, header_raw}, {:raw, b_raw}, {:raw, w_raw}, {:raw, a_raw}, {:raw, inv_raw}]}
         ]}
      )

    {:ok,
     %{
       cand
       | raw_header: header_raw,
         raw_wrapped: raw_wrapped,
         hash: Crypto.blake2b_256(header_raw)
     }, st}
  end

  defp sync_epochs_view(st, slot) do
    slot_epoch = SlotClock.slot_to_epoch(st.clock, slot)

    if slot_epoch <= st.ledger_state.epoch do
      {st.ledger_state, st.pool_distrs}
    else
      Enum.reduce(
        (st.ledger_state.epoch + 1)..slot_epoch,
        {st.ledger_state, st.pool_distrs},
        fn ep, {ls, pds} ->
          nls = Ledger.EpochBoundary.apply_new_epoch(ls, ep)
          npds = Map.merge(pds, TonicNode.SnapshotUtil.pool_distrs_from_ledger_state(nls))
          {nls, npds}
        end
      )
    end
  end

  defp wall_slot(clock) do
    case SlotClock.unix_ms_to_slot(clock, System.system_time(:millisecond)) do
      {:ok, s} -> s
      _ -> 400
    end
  end

  defp flip_first_bit(<<b, rest::binary>>), do: <<Bitwise.bxor(b, 1)>> <> rest
  defp flip_first_bit(<<>>), do: <<1>>

  defp flip_last_byte(<<>>), do: <<1>>

  defp flip_last_byte(bin) do
    len = byte_size(bin)
    prefix = binary_part(bin, 0, len - 1)
    last = :binary.at(bin, len - 1)
    prefix <> <<Bitwise.bxor(last, 1)>>
  end

  defp flip_nonce({:nonce, <<b, rest::binary>>}), do: {:nonce, <<Bitwise.bxor(b, 1)>> <> rest}
  defp flip_nonce(:neutral), do: {:nonce, :binary.copy(<<1>>, 32)}

  defp pool_keyset(tag_byte) do
    cold_seed = :binary.copy(<<tag_byte>>, 32)
    cold_vk = CborMutator.pub_key!(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_pk, vrf_sk}} = Crypto.vrf_keypair_from_seed(:binary.copy(<<tag_byte + 1>>, 32))
    vrf_hash = Crypto.blake2b_256(vrf_pk)
    {:ok, {kes_sk, hot_vk}} = Crypto.kes_keygen(:binary.copy(<<tag_byte + 2>>, 32))
    owner_seed = :binary.copy(<<tag_byte + 3>>, 32)
    owner_vk = CborMutator.pub_key!(owner_seed)
    owner_vkh = Crypto.blake2b_224(owner_vk)

    %{
      cold_seed: cold_seed,
      cold_vk: cold_vk,
      pool_id: pool_id,
      vrf_pk: vrf_pk,
      vrf_sk: vrf_sk,
      vrf_hash: vrf_hash,
      kes_sk: kes_sk,
      hot_vk: hot_vk,
      owner_seed: owner_seed,
      owner_vkh: owner_vkh
    }
  end

  defp build_sized_txs(st, target_body_size) do
    {prefix_rev, cur_in} =
      Enum.reduce(1..5, {[], st.utxo1_lane}, fn _, {acc, inp} ->
        tx =
          ChainForge.build_signed_tx(st,
            input: inp,
            send_coin: 2_000_000,
            fee: 950_000,
            pad_aux_bytes: 14_500
          )

        {[tx | acc], tx.change_output}
      end)

    prefix = Enum.reverse(prefix_rev)
    pad5 = bsearch_pad5(st, prefix, cur_in, target_body_size, 10_000, 15_500)

    final_tx5 =
      ChainForge.build_signed_tx(st,
        input: cur_in,
        send_coin: 2_000_000,
        fee: 950_000,
        pad_aux_bytes: pad5
      )

    if block_body_bytes(prefix ++ [final_tx5]) == target_body_size do
      {prefix ++ [final_tx5], pad5}
    else
      [_tx4 | rev_rest] = Enum.reverse(prefix)

      tx4_b =
        ChainForge.build_signed_tx(st,
          input: tx4_input_guess(rev_rest, st.utxo1_lane),
          send_coin: 2_000_000,
          fee: 950_000,
          pad_aux_bytes: 14_501
        )

      prefix_b = Enum.reverse([tx4_b | rev_rest])
      pad5_b = bsearch_pad5(st, prefix_b, tx4_b.change_output, target_body_size, 10_000, 15_500)

      final_tx5_b =
        ChainForge.build_signed_tx(st,
          input: tx4_b.change_output,
          send_coin: 2_000_000,
          fee: 950_000,
          pad_aux_bytes: pad5_b
        )

      {prefix_b ++ [final_tx5_b], pad5_b}
    end
  end

  defp tx4_input_guess([], fallback), do: fallback
  defp tx4_input_guess([prev | _], _fallback), do: prev.change_output

  defp bsearch_pad5(_st, _prefix, _cur_in, _target, lo, hi) when lo >= hi, do: lo

  defp bsearch_pad5(st, prefix, cur_in, target, lo, hi) do
    mid = div(lo + hi, 2)

    tx5 =
      ChainForge.build_signed_tx(st,
        input: cur_in,
        send_coin: 2_000_000,
        fee: 950_000,
        pad_aux_bytes: mid
      )

    sz = block_body_bytes(prefix ++ [tx5])

    cond do
      sz == target -> mid
      sz < target -> bsearch_pad5(st, prefix, cur_in, target, mid + 1, hi)
      true -> bsearch_pad5(st, prefix, cur_in, target, lo, mid)
    end
  end

  defp block_body_bytes(txs) do
    bodies = Cbor.encode({:array, Enum.map(txs, &{:raw, &1.body_raw})})
    wits = Cbor.encode({:array, Enum.map(txs, &{:raw, &1.wits_raw})})

    aux_pairs =
      txs
      |> Enum.with_index()
      |> Enum.flat_map(fn {tx, ix} ->
        if tx.aux_raw == nil, do: [], else: [{{:uint, ix}, {:raw, tx.aux_raw}}]
      end)

    aux = Cbor.encode({:map, aux_pairs})
    invalid = Cbor.encode({:array, []})
    byte_size(bodies) + byte_size(wits) + byte_size(aux) + byte_size(invalid)
  end

  defp prep_utxo2_outputs(st, count) do
    extra = List.duplicate({st.utxo2_addr, 15_000_000}, count)

    prep =
      ChainForge.build_signed_tx(st,
        send_coin: 2_000_000,
        fee: 250_000,
        extra_outputs: extra
      )

    {prep, prep.extra_outputs}
  end

  defp build_prep_and_p2_txs(
         st,
         pp,
         count,
         fail_script?,
         mark_is_valid?,
         ex_units,
         separate_coll?
       ) do
    needed_outs = if separate_coll?, do: count * 2, else: count + 1
    {prep, outs} = prep_utxo2_outputs(st, needed_outs)

    p2_txs =
      if separate_coll? do
        outs
        |> Enum.chunk_every(2)
        |> Enum.map(fn [in_out, coll_out] ->
          ChainForge.build_phase2_mint_tx(st, pp,
            input: in_out,
            collateral: coll_out,
            fail_script?: fail_script?,
            mark_is_valid?: mark_is_valid?,
            ex_units: ex_units
          )
        end)
      else
        [shared_coll | in_outs] = outs

        Enum.map(in_outs, fn in_out ->
          ChainForge.build_phase2_mint_tx(st, pp,
            input: in_out,
            collateral: shared_coll,
            fail_script?: fail_script?,
            mark_is_valid?: mark_is_valid?,
            ex_units: ex_units
          )
        end)
      end

    [prep | p2_txs]
  end

  defp forge_merkle_mutation(st, section) do
    {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
    tx = ChainForge.build_signed_tx(st, aux_data: {:map, [{{:uint, 674}, {:bytes, <<0::64>>}}]})
    {:ok, ref_cand, _} = forge_cand_with_txs(st, cand, [tx])
    {b, w, a, i} = ref_cand.body_parts

    mut_parts =
      case section do
        :bodies -> {flip_last_byte(b), w, a, i}
        :wits -> {b, flip_last_byte(w), a, i}
        :aux -> {b, w, flip_last_byte(a), i}
      end

    forge_cand_with_txs(st, cand, [tx],
      override_body_hash: ref_cand.header_body.block_body_hash,
      override_body_parts: mut_parts
    )
  end

  defp build_exact_block_ex_units_txs(st, pp, over_mem_by_one?) do
    max_blk_mem = pp.max_block_ex_units.mem
    max_blk_steps = pp.max_block_ex_units.steps
    max_tx_mem = max(pp.max_tx_ex_units.mem, 1)
    max_tx_steps = max(pp.max_tx_ex_units.steps, 1)

    count_mem = div(max_blk_mem + max_tx_mem - 1, max_tx_mem)
    count_steps = div(max_blk_steps + max_tx_steps - 1, max_tx_steps)
    count = max(max(count_mem, count_steps), 2)

    base_mem = div(max_blk_mem, count)
    rem_mem = rem(max_blk_mem, count)
    base_steps = div(max_blk_steps, count)
    rem_steps = rem(max_blk_steps, count)

    {prep, [shared_coll | in_outs]} = prep_utxo2_outputs(st, count + 1)

    p2_txs =
      in_outs
      |> Enum.with_index()
      |> Enum.map(fn {in_out, idx} ->
        m_extra = if idx < rem_mem, do: 1, else: 0
        s_extra = if idx < rem_steps, do: 1, else: 0
        bump = if over_mem_by_one? and idx == 0, do: 1, else: 0

        ChainForge.build_phase2_mint_tx(st, pp,
          input: in_out,
          collateral: shared_coll,
          fail_script?: false,
          mark_is_valid?: true,
          ex_units: {base_mem + m_extra + bump, base_steps + s_extra}
        )
      end)

    [prep | p2_txs]
  end
end
