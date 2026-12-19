defmodule Conformance.DiffFuzz.BlockMutators do
  alias Conformance.DiffFuzz.ChainForge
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
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, synced_pds} = sync_epochs_view(st, cand.slot)

        ChainForge.forge_at_slot(
          st,
          cand.pool_key,
          cand.slot,
          cand.header_body.vrf_result,
          st.praos_state,
          synced_ls,
          synced_pds,
          [],
          ocert_seq_no: cand.ocert_seq_no + 1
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

        tx =
          ChainForge.build_phase2_mint_tx(st, synced_ls.pparams,
            fail_script?: false,
            mark_is_valid?: false
          )

        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_phase2_failing_tx_marked_valid", false, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        tx =
          ChainForge.build_phase2_mint_tx(st, synced_ls.pparams,
            fail_script?: true,
            mark_is_valid?: true
          )

        forge_cand_with_txs(st, cand, [tx])
      end),
      mut_case("body_valid_phase2_failing_tx_is_valid_false", true, fn st ->
        {:ok, cand, _} = ChainForge.forge_next(st, mutate_only: true)
        {synced_ls, _} = sync_epochs_view(st, cand.slot)

        tx =
          ChainForge.build_phase2_mint_tx(st, synced_ls.pparams,
            fail_script?: true,
            mark_is_valid?: false
          )

        ChainForge.forge_next(st, txs: [tx])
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
end
