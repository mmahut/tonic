defmodule Conformance.DiffFuzz.LedgerGovMutators do
  alias Codec.Conway.Certificates
  alias Conformance.DiffFuzz.CborMutator
  alias Ledger.{Fee, ScriptIntegrity, TxDecoder}
  alias Ledger.Rules.Utxo

  def cases(seeds, devnet) do
    (address_byron_cases(seeds, devnet) ++
       utxo_collateral_ref_cases(seeds, devnet) ++
       witness_native_aux_cases(seeds, devnet) ++
       certs_withdrawals_cases(seeds, devnet) ++
       gov_actions_voting_cases(seeds, devnet))
    |> Enum.filter(fn c -> Map.has_key?(seeds.by_name, c.seed_key) end)
  end

  defp address_byron_cases(_seeds, devnet) do
    vkh = devnet.keys.utxo1_vkh
    extra_seed = devnet.keys.extra_skey.seed
    extra_vkey = CborMutator.pub_key!(extra_seed)
    magic = Map.get(devnet.pparams_json || %{}, "networkMagic", 42)
    valid_byron = build_byron_address(extra_vkey, <<>>, magic, false)
    mainnet_byron = build_byron_address(extra_vkey, <<>>, nil, false)
    bad_crc_byron = build_byron_address(extra_vkey, <<>>, magic, true)

    valid_ptr = <<0x40>> <> vkh <> <<0, 0, 0>>
    overflow_ptr = <<0x40>> <> vkh <> <<0x81, 0x80, 0x80, 0x80, 0x80, 0x00, 0x00, 0x00>>
    trunc_ptr = <<0x40>> <> vkh <> <<0x81>>

    base_mainnet = <<0x01>> <> vkh <> devnet.keys.active_stake.vkh
    ent_mainnet = <<0x61>> <> vkh
    reward_mainnet = <<0xE1>> <> devnet.keys.active_stake.vkh

    [
      case_raw("byron_out_valid_magic42", :plain_ada, fn ast, seed ->
        replace_first_out_addr_exact_fee(ast, seed, devnet.pparams, valid_byron)
      end),
      case_raw("byron_out_wrong_magic_mainnet", :plain_ada, fn ast, seed ->
        replace_first_out_addr_exact_fee(ast, seed, devnet.pparams, mainnet_byron)
      end),
      case_raw("byron_out_corrupt_crc32", :plain_ada, fn ast, seed ->
        replace_first_out_addr_exact_fee(ast, seed, devnet.pparams, bad_crc_byron)
      end),
      case_raw("pointer_out_valid", :plain_ada, fn ast, seed ->
        replace_first_out_addr_exact_fee(ast, seed, devnet.pparams, valid_ptr)
      end),
      case_ast("pointer_out_vlq_overflow", :plain_ada, fn ast ->
        {set_first_out_addr(ast, overflow_ptr), []}
      end),
      case_ast("pointer_out_truncated_vlq", :plain_ada, fn ast ->
        {set_first_out_addr(ast, trunc_ptr), []}
      end),
      case_ast("wrong_network_base_out_0x01", :plain_ada, fn ast ->
        {set_first_out_addr(ast, base_mainnet), []}
      end),
      case_ast("wrong_network_enterprise_out_0x61", :plain_ada, fn ast ->
        {set_first_out_addr(ast, ent_mainnet), []}
      end),
      case_ast("wrong_network_withdrawal_0xe1", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 5, fn _ ->
           {:map, [{{:bytes, reward_mainnet}, {:uint, 0}}]}
         end), []}
      end),
      case_ast("wrong_network_gov_return_addr_0xe1", :gov_proposal_info, fn ast ->
        ast2 =
          CborMutator.update_body_uint(ast, 20, fn props_term ->
            {tagged?, [{:array, [dep, _ret, act, anc]} | rest]} =
              CborMutator.unwrap_set_items(props_term)

            items = [{:array, [dep, {:bytes, reward_mainnet}, act, anc]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast2, []}
      end),
      case_ast("body_network_id_0_valid", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 15, fn _ -> {:uint, 0} end), []}
      end),
      case_ast("body_network_id_1_mismatch", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 15, fn _ -> {:uint, 1} end), []}
      end)
    ]
  end

  defp utxo_collateral_ref_cases(_seeds, devnet) do
    pp = devnet.pparams
    utxo_map = devnet.frozen_ledger_state.utxo
    vkh = devnet.keys.utxo1_vkh
    extra_seed = devnet.keys.extra_skey.seed
    extra_vkey = CborMutator.pub_key!(extra_seed)
    byron_addr = build_byron_address(extra_vkey, <<>>, 42, false)
    ptr_addr = <<0x40>> <> vkh <> <<0, 0, 0>>
    base_addr = <<0x00>> <> vkh <> devnet.keys.active_stake.vkh
    ent_addr = <<0x60>> <> vkh

    addr_variants = [
      {"enterprise", ent_addr},
      {"base", base_addr},
      {"pointer", ptr_addr},
      {"byron", byron_addr}
    ]

    min_utxo_cases =
      Enum.flat_map(addr_variants, fn {label, addr} ->
        [
          case_raw("minutxo_#{label}_exact", :plain_ada, fn ast, seed ->
            ast2 = set_first_out_addr(ast, addr)
            build_exact_min_utxo_raw(ast2, seed, pp, utxo_map, 0)
          end),
          case_raw("minutxo_#{label}_minus_1", :plain_ada, fn ast, seed ->
            ast2 = set_first_out_addr(ast, addr)
            build_exact_min_utxo_raw(ast2, seed, pp, utxo_map, -1)
          end)
        ]
      end)

    coll_cases = [
      case_raw("collateral_ceil_exact", :plutus_v3_spend, fn ast, seed ->
        build_exact_collateral_raw(ast, seed, pp, utxo_map, 0, [:v3])
      end),
      case_raw("collateral_ceil_minus_1", :plutus_v3_spend, fn ast, seed ->
        build_exact_collateral_raw(ast, seed, pp, utxo_map, -1, [:v3])
      end),
      case_ast("collateral_return_zero_coin", :plutus_v3_spend, fn ast ->
        {:uint, fee} = CborMutator.get_body_uint(ast, 2)
        min_col = div(fee * pp.collateral_percentage + 99, 100)

        ast2 =
          ast
          |> CborMutator.update_body_uint(17, fn _ -> {:uint, min_col} end)
          |> CborMutator.update_body_uint(16, fn _ ->
            {:map, [{{:uint, 0}, {:bytes, ent_addr}}, {{:uint, 1}, {:uint, 0}}]}
          end)

        {ast2, []}
      end),
      case_ast("collateral_overlap_with_regular_input", :plutus_v3_spend, fn ast ->
        {:tag, 258, {:array, [first_in | _]}} = CborMutator.get_body_uint(ast, 0)

        {CborMutator.update_body_uint(ast, 13, fn _ ->
           {:tag, 258, {:array, [first_in]}}
         end), []}
      end),
      case_ast("collateral_overlap_with_ref_input", :plutus_v3_spend, fn ast ->
        coll = CborMutator.get_body_uint(ast, 13)
        {CborMutator.update_body_uint(ast, 18, fn _ -> coll end), []}
      end),
      case_ast("collateral_fields_on_plain_non_plutus_tx", :plain_ada, fn ast ->
        coll_t = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.coll_utxos, 0))

        ast2 =
          ast
          |> CborMutator.update_body_uint(13, fn _ ->
            {:tag, 258, {:array, [CborMutator.txin_cbor(coll_t)]}}
          end)
          |> CborMutator.update_body_uint(17, fn _ -> {:uint, 300_000} end)

        {ast2, []}
      end)
    ]

    ref_fee_cases = [
      case_raw("ref_script_single_exact_min_fee", :plutus_v3_ref_spend, fn ast, seed ->
        build_exact_fee_raw(ast, seed, pp, utxo_map, 0, recompute_sdh: true, used_langs: [:v3])
      end),
      case_raw("ref_script_single_min_fee_minus_1", :plutus_v3_ref_spend, fn ast, seed ->
        build_exact_fee_raw(ast, seed, pp, utxo_map, -1, recompute_sdh: true, used_langs: [:v3])
      end),
      case_raw("ref_script_two_distinct_exact_min_fee", :plutus_v3_ref_spend, fn ast, seed ->
        v2_ref = CborMutator.parse_txin_tuple(devnet.utxos.v2_ref_utxo)
        {:tag, 258, {:array, refs}} = CborMutator.get_body_uint(ast, 18)

        ast2 =
          CborMutator.update_body_uint(ast, 18, fn _ ->
            {:tag, 258, {:array, Enum.uniq(refs ++ [CborMutator.txin_cbor(v2_ref)])}}
          end)

        build_exact_fee_raw(ast2, seed, pp, utxo_map, 0, recompute_sdh: true, used_langs: [:v3])
      end),
      case_raw("ref_script_two_distinct_min_fee_minus_1", :plutus_v3_ref_spend, fn ast, seed ->
        v2_ref = CborMutator.parse_txin_tuple(devnet.utxos.v2_ref_utxo)
        {:tag, 258, {:array, refs}} = CborMutator.get_body_uint(ast, 18)

        ast2 =
          CborMutator.update_body_uint(ast, 18, fn _ ->
            {:tag, 258, {:array, Enum.uniq(refs ++ [CborMutator.txin_cbor(v2_ref)])}}
          end)

        build_exact_fee_raw(ast2, seed, pp, utxo_map, -1, recompute_sdh: true, used_langs: [:v3])
      end)
    ]

    min_utxo_cases ++ coll_cases ++ ref_fee_cases
  end

  defp witness_native_aux_cases(_seeds, devnet) do
    pp = devnet.pparams
    utxo_map = devnet.frozen_ledger_state.utxo
    tip_slot = Map.get(devnet.frozen_tip || %{}, "slot", 10)
    vkh1 = devnet.keys.utxo1_vkh
    vkh_extra = devnet.keys.extra_skey.vkh
    extra_seed = devnet.keys.extra_skey.seed
    utxo1_seed = devnet.keys.utxo1_seed

    sig1 = {:array, [{:uint, 0}, {:bytes, vkh1}]}
    sig_extra = {:array, [{:uint, 0}, {:bytes, vkh_extra}]}

    native_specs = [
      {"native_mint_all_valid", {:array, [{:uint, 1}, {:array, [sig1]}]}, [utxo1_seed]},
      {"native_mint_all_missing_second_sig", {:array, [{:uint, 1}, {:array, [sig1, sig_extra]}]},
       [utxo1_seed]},
      {"native_mint_all_both_sigs_valid", {:array, [{:uint, 1}, {:array, [sig1, sig_extra]}]},
       [utxo1_seed, extra_seed]},
      {"native_mint_any_one_valid", {:array, [{:uint, 2}, {:array, [sig1, sig_extra]}]},
       [utxo1_seed]},
      {"native_mint_any_empty_fail", {:array, [{:uint, 2}, {:array, []}]}, [utxo1_seed]},
      {"native_mint_all_empty_valid", {:array, [{:uint, 1}, {:array, []}]}, [utxo1_seed]},
      {"native_mint_nofk_k0_valid", {:array, [{:uint, 3}, {:uint, 0}, {:array, [sig_extra]}]},
       [utxo1_seed]},
      {"native_mint_nofk_k1_valid",
       {:array, [{:uint, 3}, {:uint, 1}, {:array, [sig1, sig_extra]}]}, [utxo1_seed]},
      {"native_mint_nofk_k2_fail_only1sig",
       {:array, [{:uint, 3}, {:uint, 2}, {:array, [sig1, sig_extra]}]}, [utxo1_seed]},
      {"native_mint_nofk_k_gt_len_fail", {:array, [{:uint, 3}, {:uint, 2}, {:array, [sig1]}]},
       [utxo1_seed]},
      {"native_mint_invalid_before_at_tip_valid", {:array, [{:uint, 4}, {:uint, tip_slot}]},
       [utxo1_seed]},
      {"native_mint_invalid_before_tip_plus_1_valid",
       {:array, [{:uint, 4}, {:uint, tip_slot + 1}]}, [utxo1_seed]},
      {"native_mint_invalid_before_tip_plus_2_fail",
       {:array, [{:uint, 4}, {:uint, tip_slot + 2}]}, [utxo1_seed]},
      {"native_mint_invalid_hereafter_tip_plus_1_fail",
       {:array, [{:uint, 5}, {:uint, tip_slot + 1}]}, [utxo1_seed]},
      {"native_mint_invalid_hereafter_tip_plus_2_valid",
       {:array, [{:uint, 5}, {:uint, tip_slot + 2}]}, [utxo1_seed]}
    ]

    native_cases =
      for {name, ns_term, signers} <- native_specs do
        case_raw(name, :plain_ada, fn ast, _seed ->
          ns_raw = Cbor.encode(ns_term)
          pid = Crypto.blake2b_224(<<0>> <> ns_raw)
          aname = <<0x4E, 0x53>>
          ma = {:map, [{{:bytes, pid}, {:map, [{{:bytes, aname}, {:uint, 1}}]}}]}

          {:array, [first_out | _]} = CborMutator.get_body_uint(ast, 1)
          ent_addr = <<0x60>> <> vkh1

          new_out =
            first_out
            |> set_out_addr_item(ent_addr)
            |> set_out_coin_item(2_000_000)
            |> set_out_ma_item(ma)

          ast2 =
            ast
            |> CborMutator.update_body_uint(1, fn _ -> {:array, [new_out]} end)
            |> CborMutator.update_body_uint(9, fn _ -> ma end)
            |> CborMutator.update_body_uint(8, fn _ -> {:uint, tip_slot + 1} end)
            |> CborMutator.update_body_uint(3, fn _ -> {:uint, tip_slot + 10} end)
            |> CborMutator.update_wits_uint(1, fn _ -> {:tag, 258, {:array, [{:raw, ns_raw}]}} end)

          build_exact_fee_raw(ast2, %{skey_seeds: signers}, pp, utxo_map, 10_000)
        end)
      end

    datum_aux_sdh_cases = [
      case_ast("datum_supplemental_plain_not_allowed", :plain_ada, fn ast ->
        ast2 =
          CborMutator.update_wits_uint(ast, 4, fn _ -> {:tag, 258, {:array, [{:uint, 7}]}} end)

        {:ok, sdh} =
          ScriptIntegrity.compute(nil, Cbor.encode({:tag, 258, {:array, [{:uint, 7}]}}), [], pp)

        {CborMutator.update_body_uint(ast2, 11, fn _ -> {:bytes, sdh} end), []}
      end),
      case_ast("datum_inline_plus_unreferenced_witness", :plutus_v3_spend, fn ast ->
        extra_d = {:uint, 123}
        ast2 = CborMutator.update_wits_uint(ast, 4, fn _ -> {:tag, 258, {:array, [extra_d]}} end)
        {ast2, [recompute_sdh: true, used_langs: [:v3], pparams: pp]}
      end),
      case_ast("datum_v2_missing_witness_fail", :plutus_v2_ref_spend, fn ast ->
        {%{ast | wits: CborMutator.delete_map_entry(ast.wits, {:uint, 4})},
         [recompute_sdh: true, used_langs: [:v2], pparams: pp]}
      end),
      case_ast("aux_era_shelley_map_valid", :plain_ada, fn ast ->
        aux = {:map, [{{:uint, 674}, {:text, "shelley_aux"}}]}
        aux_h = Crypto.blake2b_256(Cbor.encode(aux))

        ast2 =
          ast
          |> Map.put(:aux, aux)
          |> CborMutator.update_body_uint(7, fn _ -> {:bytes, aux_h} end)

        {ast2, []}
      end),
      case_ast("aux_era_allegra_tuple_valid", :plain_ada, fn ast ->
        aux = {:array, [{:map, [{{:uint, 674}, {:text, "allegra_aux"}}]}, {:array, []}]}
        aux_h = Crypto.blake2b_256(Cbor.encode(aux))

        ast2 =
          ast
          |> Map.put(:aux, aux)
          |> CborMutator.update_body_uint(7, fn _ -> {:bytes, aux_h} end)

        {ast2, []}
      end),
      case_ast("aux_era_conway_tag259_valid", :plain_ada, fn ast ->
        aux = {:tag, 259, {:map, [{{:uint, 0}, {:map, [{{:uint, 674}, {:text, "conway_aux"}}]}}]}}
        aux_h = Crypto.blake2b_256(Cbor.encode(aux))

        ast2 =
          ast
          |> Map.put(:aux, aux)
          |> CborMutator.update_body_uint(7, fn _ -> {:bytes, aux_h} end)

        {ast2, []}
      end),
      case_raw("wire_byte_sdh_indef_redeemers", :plutus_v3_spend, fn ast, seed ->
        {:map, r_entries} = CborMutator.get_wits_uint(ast, 5)
        indef_r_raw = Cbor.encode({:map_indef, r_entries})
        {:ok, sdh} = ScriptIntegrity.compute(indef_r_raw, nil, [:v3], pp)

        ast2 =
          ast
          |> CborMutator.update_wits_uint(5, fn _ -> {:raw, indef_r_raw} end)
          |> CborMutator.update_body_uint(11, fn _ -> {:bytes, sdh} end)

        {raw, _} = CborMutator.encode_and_resign(ast2, seed.skey_seeds)
        {:ok, raw}
      end),
      case_ast("gov_ppu_short_v3_cost_model", :gov_proposal_info, fn ast ->
        cm = {:map, [{{:uint, 2}, {:array, [{:uint, 1}, {:uint, 2}, {:uint, 3}]}}]}
        ppu = {:map, [{{:uint, 18}, cm}]}
        act = {:array, [{:uint, 0}, nil, ppu, nil]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_ppu_long_v3_cost_model", :gov_proposal_info, fn ast ->
        vals = List.duplicate({:uint, 100}, 400)
        cm = {:map, [{{:uint, 2}, {:array, vals}}]}
        ppu = {:map, [{{:uint, 18}, cm}]}
        act = {:array, [{:uint, 0}, nil, ppu, nil]}
        {replace_first_proposal_action(ast, act), []}
      end)
    ]

    native_cases ++ datum_aux_sdh_cases
  end

  defp certs_withdrawals_cases(_seeds, devnet) do
    pp = devnet.pparams
    utxo1_seed = devnet.keys.utxo1_seed
    active_stake = devnet.keys.active_stake
    fresh_stake = devnet.keys.fresh_stake
    active_drep = devnet.keys.active_drep
    fresh_drep = devnet.keys.fresh_drep
    pool1_id = devnet.pool1.id_bytes
    extra_seed = devnet.keys.extra_skey.seed
    extra_vkh = devnet.keys.extra_skey.vkh
    key_dep = pp.key_deposit
    pool_dep = pp.pool_deposit
    drep_dep = pp.drep_deposit
    cur_epoch = Map.get(devnet.frozen_tip || %{}, "epoch", 0)
    extra_pool_id = extra_vkh
    vrf_hash = :binary.copy(<<0x13>>, 32)
    reward_active = <<0xE0>> <> active_stake.vkh
    reward_unreg = <<0xE0>> <> extra_vkh

    [
      case_ast("cert_legacy_shelley_reg_0_in_conway", :plain_ada, fn ast ->
        cert = Certificates.encode_certificate({:reg_cert, {0, fresh_stake.vkh}})

        {with_certs_delta(ast, [cert], 20_000, key_dep),
         [sign_seeds: [utxo1_seed, fresh_stake.seed]]}
      end),
      case_ast("cert_legacy_shelley_unreg_1_in_conway", :plain_ada, fn ast ->
        cert = Certificates.encode_certificate({:unreg_cert, {0, active_stake.vkh}})

        {with_certs_delta(ast, [cert], 20_000, -key_dep),
         [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end),
      case_ast("cert_fold_reg_deleg_pool_drep_unreg_same_tx_valid", :plain_ada, fn ast ->
        certs = [
          Certificates.encode_certificate({:reg_deposit, {0, fresh_stake.vkh}, key_dep}),
          Certificates.encode_certificate({:deleg_pool, {0, fresh_stake.vkh}, pool1_id}),
          Certificates.encode_certificate(
            {:deleg_drep, {0, fresh_stake.vkh}, {:key_hash, active_drep.vkh}}
          ),
          Certificates.encode_certificate({:unreg_deposit, {0, fresh_stake.vkh}, key_dep})
        ]

        {with_certs_delta(ast, certs, 35_000, 0), [sign_seeds: [utxo1_seed, fresh_stake.seed]]}
      end),
      case_ast("cert_fold_unreg_then_deleg_pool_invalid", :plain_ada, fn ast ->
        certs = [
          Certificates.encode_certificate({:unreg_deposit, {0, active_stake.vkh}, key_dep}),
          Certificates.encode_certificate({:deleg_pool, {0, active_stake.vkh}, pool1_id})
        ]

        {with_certs_delta(ast, certs, 30_000, -key_dep),
         [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end),
      case_ast("cert_deleg_pool_drep_10_valid", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:deleg_pool_drep, {0, active_stake.vkh}, pool1_id, {:key_hash, active_drep.vkh}}
          )

        {with_certs_delta(ast, [cert], 20_000, 0), [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end),
      case_ast("cert_reg_deleg_pool_11_valid", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:reg_deleg_pool, {0, fresh_stake.vkh}, pool1_id, key_dep}
          )

        {with_certs_delta(ast, [cert], 20_000, key_dep),
         [sign_seeds: [utxo1_seed, fresh_stake.seed]]}
      end),
      case_ast("cert_reg_deleg_drep_12_valid", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:reg_deleg_drep, {0, fresh_stake.vkh}, {:key_hash, active_drep.vkh}, key_dep}
          )

        {with_certs_delta(ast, [cert], 20_000, key_dep),
         [sign_seeds: [utxo1_seed, fresh_stake.seed]]}
      end),
      case_ast("cert_reg_deleg_pool_drep_13_valid", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:reg_deleg_pool_drep, {0, fresh_stake.vkh}, pool1_id, {:key_hash, active_drep.vkh},
             key_dep}
          )

        {with_certs_delta(ast, [cert], 25_000, key_dep),
         [sign_seeds: [utxo1_seed, fresh_stake.seed]]}
      end),
      case_ast("cert_pool_reg_new_valid", :gov_proposal_info, fn ast ->
        cert =
          encode_pool_reg(
            extra_pool_id,
            vrf_hash,
            1_000_000,
            pp.min_pool_cost,
            {1, 10},
            reward_active,
            [extra_vkh],
            [{:single_host_name, 3001, "relay.tonic.invalid"}],
            {"https://tonic.invalid/pool.json", :binary.copy(<<0x11>>, 32)}
          )

        ast2 = CborMutator.delete_map_entry(ast.body, {:uint, 20}) |> then(&%{ast | body: &1})

        {:uint, dep_refund} =
          CborMutator.get_body_uint(ast, 20)
          |> then(fn {:tag, 258, {:array, [{:array, [{:uint, d} | _]} | _]}} -> {:uint, d} end)

        {with_certs_delta(ast2, [cert], 40_000, pool_dep - dep_refund),
         [sign_seeds: [utxo1_seed, extra_seed]]}
      end),
      case_ast("cert_pool_update_existing_zero_deposit_valid", :plain_ada, fn ast ->
        cert =
          encode_pool_reg(
            pool1_id,
            vrf_hash,
            0,
            pp.min_pool_cost,
            {1, 1},
            reward_active,
            [pool1_id],
            [
              {:single_host_addr, 3001, <<127, 0, 0, 1>>, nil},
              {:single_host_name, 3002, "relay.tonic.invalid"},
              {:multi_host_name, "srv.tonic.invalid"}
            ],
            nil
          )

        {with_certs_delta(ast, [cert], 35_000, 0),
         [sign_seeds: [utxo1_seed, devnet.pool1.cold_seed]]}
      end),
      case_ast("cert_pool_update_cost_below_min_fail", :plain_ada, fn ast ->
        cert =
          encode_pool_reg(
            pool1_id,
            vrf_hash,
            0,
            max(pp.min_pool_cost - 1, 0),
            {1, 10},
            reward_active,
            [],
            [],
            nil
          )

        {with_certs_delta(ast, [cert], 30_000, 0),
         [sign_seeds: [utxo1_seed, devnet.pool1.cold_seed]]}
      end),
      case_ast("cert_pool_update_margin_over_1_fail", :plain_ada, fn ast ->
        cert =
          encode_pool_reg(
            pool1_id,
            vrf_hash,
            0,
            pp.min_pool_cost,
            {2, 1},
            reward_active,
            [],
            [],
            nil
          )

        {with_certs_delta(ast, [cert], 30_000, 0),
         [sign_seeds: [utxo1_seed, devnet.pool1.cold_seed]]}
      end),
      case_ast("cert_pool_retire_current_epoch_fail", :plain_ada, fn ast ->
        cert = Certificates.encode_certificate({:pool_retire, pool1_id, cur_epoch})

        {with_certs_delta(ast, [cert], 20_000, 0),
         [sign_seeds: [utxo1_seed, devnet.pool1.cold_seed]]}
      end),
      case_ast("cert_pool_retire_next_epoch_valid", :plain_ada, fn ast ->
        cert = Certificates.encode_certificate({:pool_retire, pool1_id, cur_epoch + 1})

        {with_certs_delta(ast, [cert], 20_000, 0),
         [sign_seeds: [utxo1_seed, devnet.pool1.cold_seed]]}
      end),
      case_ast("cert_pool_retire_emax_valid", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:pool_retire, pool1_id, cur_epoch + pp.pool_retire_max_epoch}
          )

        {with_certs_delta(ast, [cert], 20_000, 0),
         [sign_seeds: [utxo1_seed, devnet.pool1.cold_seed]]}
      end),
      case_ast("cert_pool_retire_over_emax_fail", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:pool_retire, pool1_id, cur_epoch + pp.pool_retire_max_epoch + 1}
          )

        {with_certs_delta(ast, [cert], 20_000, 0),
         [sign_seeds: [utxo1_seed, devnet.pool1.cold_seed]]}
      end),
      case_ast("cert_drep_reg_update_unreg_fold_valid", :conway_drep_cert, fn ast ->
        certs = [
          Certificates.encode_certificate({:reg_drep, {0, fresh_drep.vkh}, drep_dep, nil}),
          Certificates.encode_certificate(
            {:update_drep, {0, fresh_drep.vkh},
             {"https://tonic.invalid/d.json", :binary.copy(<<0x44>>, 32)}}
          ),
          Certificates.encode_certificate({:unreg_drep, {0, fresh_drep.vkh}, drep_dep})
        ]

        {:tag, 258, {:array, [{:array, [_, _, {:uint, orig_dep} | _]} | _]}} =
          CborMutator.get_body_uint(ast, 4)

        {with_certs_delta(ast, certs, 30_000, -orig_dep),
         [sign_seeds: [utxo1_seed, fresh_drep.seed]]}
      end),
      case_ast("cert_auth_committee_hot_unauthorized_cold", :plain_ada, fn ast ->
        cert =
          Certificates.encode_certificate(
            {:auth_committee_hot, {0, extra_vkh}, {0, active_drep.vkh}}
          )

        {with_certs_delta(ast, [cert], 20_000, 0), [sign_seeds: [utxo1_seed, extra_seed]]}
      end),
      case_ast("cert_resign_committee_cold_unauthorized", :plain_ada, fn ast ->
        cert = Certificates.encode_certificate({:resign_committee_cold, {0, extra_vkh}, nil})
        {with_certs_delta(ast, [cert], 20_000, 0), [sign_seeds: [utxo1_seed, extra_seed]]}
      end),
      case_ast("withdrawal_zero_registered_valid", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 5, fn _ ->
           {:map, [{{:bytes, reward_active}, {:uint, 0}}]}
         end), [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end),
      case_ast("withdrawal_bal_plus_1_registered_fail", :plain_ada, fn ast ->
        ast2 =
          ast
          |> CborMutator.update_body_uint(5, fn _ ->
            {:map, [{{:bytes, reward_active}, {:uint, 1}}]}
          end)
          |> CborMutator.adjust_last_output_lovelace(1)

        {ast2, [sign_seeds: [utxo1_seed, active_stake.seed]]}
      end),
      case_ast("withdrawal_zero_unregistered_fail", :plain_ada, fn ast ->
        {CborMutator.update_body_uint(ast, 5, fn _ ->
           {:map, [{{:bytes, reward_unreg}, {:uint, 0}}]}
         end), [sign_seeds: [utxo1_seed, extra_seed]]}
      end)
    ]
  end

  defp gov_actions_voting_cases(_seeds, devnet) do
    pp = devnet.pparams
    utxo1_seed = devnet.keys.utxo1_seed
    extra_seed = devnet.keys.extra_skey.seed
    extra_vkh = devnet.keys.extra_skey.vkh
    reward_active = <<0xE0>> <> devnet.keys.active_stake.vkh
    reward_mainnet = <<0xE1>> <> devnet.keys.active_stake.vkh
    reward_unreg = <<0xE0>> <> extra_vkh
    bad_prev_gaid = {:array, [{:bytes, :binary.copy(<<0xAA>>, 32)}, {:uint, 0}]}

    anc =
      {:array, [{:text, "https://tonic.invalid/a.json"}, {:bytes, :binary.copy(<<0x55>>, 32)}]}

    v3_script_bytes =
      devnet.scripts.v3_spend_path
      |> File.read!()
      |> JSON.decode!()
      |> Map.fetch!("cborHex")
      |> Base.decode16!(case: :mixed)

    guard_script_hash = Crypto.blake2b_224(<<3>> <> v3_script_bytes)

    [
      case_ast("gov_param_change_max_tx_size_valid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 0}, nil, {:map, [{{:uint, 2}, {:uint, 16_896}}]}, nil]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_param_change_empty_ppu_invalid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 0}, nil, {:map, []}, nil]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_param_change_wrong_guardrail_hash", :gov_proposal_info, fn ast ->
        act =
          {:array,
           [{:uint, 0}, nil, {:map, [{{:uint, 2}, {:uint, 16_896}}]}, {:bytes, guard_script_hash}]}

        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_param_change_wrong_prev_gaid", :gov_proposal_info, fn ast ->
        act =
          {:array, [{:uint, 0}, bad_prev_gaid, {:map, [{{:uint, 2}, {:uint, 16_896}}]}, nil]}

        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_hard_fork_10_1_valid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 1}, nil, {:array, [{:uint, 10}, {:uint, 1}]}]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_hard_fork_11_0_valid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 1}, nil, {:array, [{:uint, 11}, {:uint, 0}]}]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_hard_fork_12_0_invalid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 1}, nil, {:array, [{:uint, 12}, {:uint, 0}]}]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_hard_fork_downgrade_9_0_invalid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 1}, nil, {:array, [{:uint, 9}, {:uint, 0}]}]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_treasury_withdrawal_valid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 2}, {:map, [{{:bytes, reward_active}, {:uint, 1_000_000}}]}, nil]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_treasury_withdrawal_wrong_network_0xe1", :gov_proposal_info, fn ast ->
        act =
          {:array, [{:uint, 2}, {:map, [{{:bytes, reward_mainnet}, {:uint, 1_000_000}}]}, nil]}

        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_treasury_withdrawal_wrong_guardrail", :gov_proposal_info, fn ast ->
        act =
          {:array,
           [
             {:uint, 2},
             {:map, [{{:bytes, reward_active}, {:uint, 1_000_000}}]},
             {:bytes, guard_script_hash}
           ]}

        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_no_confidence_valid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 3}, nil]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_no_confidence_wrong_prev_gaid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 3}, bad_prev_gaid]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_update_committee_valid", :gov_proposal_info, fn ast ->
        add = {:map, [{{:array, [{:uint, 0}, {:bytes, extra_vkh}]}, {:uint, 50}}]}

        act =
          {:array,
           [
             {:uint, 4},
             nil,
             {:tag, 258, {:array, []}},
             add,
             {:tag, 30, {:array, [{:uint, 1}, {:uint, 2}]}}
           ]}

        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_update_committee_overlap_invalid", :gov_proposal_info, fn ast ->
        cred = {:array, [{:uint, 0}, {:bytes, extra_vkh}]}
        add = {:map, [{cred, {:uint, 50}}]}

        act =
          {:array,
           [
             {:uint, 4},
             nil,
             {:tag, 258, {:array, [cred]}},
             add,
             {:tag, 30, {:array, [{:uint, 1}, {:uint, 2}]}}
           ]}

        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_update_committee_expired_term", :gov_proposal_info, fn ast ->
        cred = {:array, [{:uint, 0}, {:bytes, extra_vkh}]}
        add = {:map, [{cred, {:uint, 0}}]}

        act =
          {:array,
           [
             {:uint, 4},
             nil,
             {:tag, 258, {:array, []}},
             add,
             {:tag, 30, {:array, [{:uint, 1}, {:uint, 2}]}}
           ]}

        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_new_constitution_nil_guardrail_valid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 5}, nil, {:array, [anc, nil]}]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_new_constitution_with_guardrail_valid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 5}, nil, {:array, [anc, {:bytes, guard_script_hash}]}]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_new_constitution_bad_guardrail_27b_fail", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 5}, nil, {:array, [anc, {:bytes, :binary.copy(<<0x77>>, 27)}]}]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_treasury_withdrawal_zero_amount_invalid", :gov_proposal_info, fn ast ->
        act = {:array, [{:uint, 2}, {:map, [{{:bytes, reward_active}, {:uint, 0}}]}, nil]}
        {replace_first_proposal_action(ast, act), []}
      end),
      case_ast("gov_proposal_unregistered_return_fail", :gov_proposal_info, fn ast ->
        ast2 =
          CborMutator.update_body_uint(ast, 20, fn props_term ->
            {tagged?, [{:array, [dep, _ret, act, anc_t]} | rest]} =
              CborMutator.unwrap_set_items(props_term)

            items = [{:array, [dep, {:bytes, reward_unreg}, act, anc_t]} | rest]
            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)

        {ast2, []}
      end),
      case_ast("gov_proposal_deposit_wrong_minus_1", :gov_proposal_info, fn ast ->
        ast2 =
          CborMutator.update_body_uint(ast, 20, fn props_term ->
            {tagged?, [{:array, [_dep, ret, act, anc_t]} | rest]} =
              CborMutator.unwrap_set_items(props_term)

            items = [
              {:array, [{:uint, max(pp.gov_action_deposit - 1, 0)}, ret, act, anc_t]} | rest
            ]

            if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
          end)
          |> CborMutator.adjust_last_output_lovelace(1)

        {ast2, []}
      end),
      case_ast("gov_vote_unauthorized_cc_hot", :gov_vote_drep_yes, fn ast ->
        cc_voter = {:array, [{:uint, 1}, {:bytes, extra_vkh}]}

        ast2 =
          CborMutator.update_body_uint(ast, 19, fn {:map, [{_v, inner} | _]} ->
            {:map, [{cc_voter, inner}]}
          end)

        {ast2, [sign_seeds: [utxo1_seed, extra_seed]]}
      end),
      case_ast("gov_vote_invalid_tag_3", :gov_vote_drep_yes, fn ast ->
        ast2 =
          CborMutator.update_body_uint(ast, 19, fn {:map,
                                                    [
                                                      {v, {:map, [{g, {:array, [_vt, a]}} | rv]}}
                                                      | ro
                                                    ]} ->
            {:map, [{v, {:map, [{g, {:array, [{:uint, 3}, a]}} | rv]}} | ro]}
          end)

        {ast2, []}
      end)
    ]
  end

  defp encode_pool_reg(pool_id, vrf_hash, pledge, cost, margin, reward_acct, owners, relays, meta) do
    owner_items = Enum.map(owners, &{:bytes, &1})
    relay_items = Enum.map(relays, &Certificates.encode_relay/1)
    meta_term = if meta == nil, do: nil, else: Certificates.encode_pool_metadata(meta)

    {:array,
     [
       {:uint, 3},
       {:bytes, pool_id},
       {:bytes, vrf_hash},
       {:uint, pledge},
       {:uint, cost},
       {:tag, 30, {:array, [{:uint, elem(margin, 0)}, {:uint, elem(margin, 1)}]}},
       {:bytes, reward_acct},
       {:tag, 258, {:array, owner_items}},
       {:array, relay_items},
       meta_term
     ]}
  end

  defp with_certs_delta(ast, certs, fee_delta, delta_deposit) do
    {:uint, cur_fee} = CborMutator.get_body_uint(ast, 2)

    ast
    |> CborMutator.update_body_uint(4, fn _ -> {:tag, 258, {:array, certs}} end)
    |> CborMutator.update_body_uint(2, fn _ -> {:uint, cur_fee + fee_delta} end)
    |> CborMutator.adjust_last_output_lovelace(-(fee_delta + delta_deposit))
  end

  defp replace_first_proposal_action(ast, new_act) do
    CborMutator.update_body_uint(ast, 20, fn props_term ->
      {tagged?, [{:array, [dep, ret, _act, anc]} | rest]} =
        CborMutator.unwrap_set_items(props_term)

      items = [{:array, [dep, ret, new_act, anc]} | rest]
      if tagged?, do: {:tag, 258, {:array, items}}, else: {:array, items}
    end)
  end

  def build_byron_address(vkey, chain_code, magic, corrupt_crc?) do
    attrs_entries =
      case magic do
        nil -> []
        m when is_integer(m) -> [{{:uint, 2}, {:bytes, Cbor.encode({:uint, m})}}]
      end

    attrs_raw = Cbor.encode({:map, attrs_entries})
    root = TxDecoder.bootstrap_address_root(vkey, chain_code, attrs_raw)
    payload = Cbor.encode({:array, [{:bytes, root}, {:map, attrs_entries}, {:uint, 0}]})
    crc = :erlang.crc32(payload)
    final_crc = if corrupt_crc?, do: Bitwise.bxor(crc, 1), else: crc
    Cbor.encode({:array, [{:tag, 24, {:bytes, payload}}, {:uint, final_crc}]})
  end

  defp replace_first_out_addr_exact_fee(ast, seed, pparams, addr_bytes) do
    ast2 = set_first_out_addr(ast, addr_bytes)
    {:array, [first | _rest]} = CborMutator.get_body_uint(ast2, 1)
    first_cbor = Cbor.encode(first)
    req_min = Fee.min_utxo(byte_size(first_cbor), pparams)
    cur_coin = get_out_coin(first)

    ast3 =
      if cur_coin < req_min do
        diff = req_min - cur_coin

        ast2
        |> CborMutator.update_body_uint(1, fn {:array, [f | rest]} ->
          {:array, [set_out_coin_item(f, req_min) | rest]}
        end)
        |> CborMutator.adjust_last_output_lovelace(-diff)
      else
        ast2
      end

    build_exact_fee_raw(ast3, seed, pparams, %{}, 10_000)
  end

  defp build_exact_fee_raw(ast, seed, pparams, utxo_map, delta, opts \\ []) do
    resigned_ast =
      Enum.reduce(1..3, ast, fn _, cur_ast ->
        {draft_raw, _} =
          CborMutator.encode_and_resign(cur_ast, seed.skey_seeds, opts ++ [pparams: pparams])

        {ex_units, ref_size} =
          case TxDecoder.decode_tx(draft_raw) do
            {:ok, tx} ->
              eu =
                tx.witness_set.redeemers
                |> TxDecoder.normalize_redeemers()
                |> Utxo.total_ex_units()

              inputs = TxDecoder.unwrap_set(tx.body.inputs)
              ref_inputs = TxDecoder.unwrap_set(tx.body.reference_inputs)
              {eu, Utxo.compute_ref_scripts_size(inputs, ref_inputs, utxo_map)}

            {:error, _} ->
              {%{mem: 0, steps: 0}, 0}
          end

        target_f = max(Fee.min_fee(byte_size(draft_raw), ex_units, ref_size, pparams) + delta, 0)
        {:uint, old_f} = CborMutator.get_body_uint(cur_ast, 2)
        diff = target_f - old_f

        if diff == 0 do
          cur_ast
        else
          cur_ast
          |> CborMutator.update_body_uint(2, fn _ -> {:uint, target_f} end)
          |> CborMutator.adjust_last_output_lovelace(-diff)
        end
      end)

    {final_raw, _} =
      CborMutator.encode_and_resign(resigned_ast, seed.skey_seeds, opts ++ [pparams: pparams])

    {:ok, final_raw}
  end

  defp build_exact_min_utxo_raw(ast, seed, pparams, utxo_map, delta) do
    mut_ast =
      Enum.reduce(1..2, ast, fn _, cur_ast ->
        {:array, [first | rest]} = CborMutator.get_body_uint(cur_ast, 1)
        req_min = Fee.min_utxo(byte_size(Cbor.encode(first)), pparams)
        target_coin = max(req_min + delta, 0)
        cur_coin = get_out_coin(first)
        coin_diff = target_coin - cur_coin

        if coin_diff == 0 do
          cur_ast
        else
          updated_first = set_out_coin_item(first, target_coin)

          next_ast =
            CborMutator.update_body_uint(cur_ast, 1, fn _ -> {:array, [updated_first | rest]} end)

          if length(rest) > 0 do
            CborMutator.adjust_last_output_lovelace(next_ast, -coin_diff)
          else
            next_ast
          end
        end
      end)

    build_exact_fee_raw(mut_ast, seed, pparams, utxo_map, 10_000)
  end

  defp build_exact_collateral_raw(ast, seed, pparams, utxo_map, delta, used_langs) do
    {:tag, 258, {:array, [coll_item | _]}} = CborMutator.get_body_uint(ast, 13)
    {:array, [{:bytes, txid_b}, {:uint, ix}]} = coll_item

    coll_coin =
      case Map.get(utxo_map, {txid_b, ix}) do
        %{value: %{coin: c}} -> c
        _ -> 5_000_000
      end

    ret_addr =
      case CborMutator.get_body_uint(ast, 1) do
        {:array, [first | _]} -> get_out_addr(first)
      end

    ast2 =
      Enum.reduce(1..3, ast, fn _, cur_ast ->
        {draft_raw, _} =
          CborMutator.encode_and_resign(cur_ast, seed.skey_seeds,
            recompute_sdh: true,
            used_langs: used_langs,
            pparams: pparams
          )

        {:ok, tx} = TxDecoder.decode_tx(draft_raw)

        ex_units =
          tx.witness_set.redeemers |> TxDecoder.normalize_redeemers() |> Utxo.total_ex_units()

        min_f = Fee.min_fee(byte_size(draft_raw), ex_units, 0, pparams) + 1_000
        min_col = div(min_f * pparams.collateral_percentage + 99, 100)
        target_col = max(min_col + delta, 1)
        ret_coin = max(coll_coin - target_col, 0)
        {:uint, old_f} = CborMutator.get_body_uint(cur_ast, 2)
        f_diff = min_f - old_f

        cur_ast
        |> CborMutator.update_body_uint(2, fn _ -> {:uint, min_f} end)
        |> CborMutator.adjust_last_output_lovelace(-f_diff)
        |> CborMutator.update_body_uint(17, fn _ -> {:uint, target_col} end)
        |> CborMutator.update_body_uint(16, fn _ ->
          {:map, [{{:uint, 0}, {:bytes, ret_addr}}, {{:uint, 1}, {:uint, ret_coin}}]}
        end)
      end)

    {raw, _} =
      CborMutator.encode_and_resign(ast2, seed.skey_seeds,
        recompute_sdh: true,
        used_langs: used_langs,
        pparams: pparams
      )

    {:ok, raw}
  end

  defp set_first_out_addr(ast, addr_bytes) do
    CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
      {:array, [set_out_addr_item(first, addr_bytes) | rest]}
    end)
  end

  defp set_out_addr_item({:map, kvs}, addr_bytes) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 0}, _} -> {{:uint, 0}, {:bytes, addr_bytes}}
       other -> other
     end)}
  end

  defp set_out_addr_item({:array, [_ | rest]}, addr_bytes),
    do: {:array, [{:bytes, addr_bytes} | rest]}

  defp get_out_addr({:map, kvs}) do
    {{:uint, 0}, {:bytes, addr}} = List.keyfind(kvs, {:uint, 0}, 0)
    addr
  end

  defp get_out_addr({:array, [{:bytes, addr} | _]}), do: addr

  defp get_out_coin({:map, kvs}) do
    case List.keyfind(kvs, {:uint, 1}, 0) do
      {{:uint, 1}, {:uint, c}} -> c
      {{:uint, 1}, {:array, [{:uint, c} | _]}} -> c
      _ -> 0
    end
  end

  defp get_out_coin({:array, [_addr, {:uint, c}]}), do: c
  defp get_out_coin({:array, [_addr, {:array, [{:uint, c} | _]}]}), do: c

  defp set_out_coin_item({:map, kvs}, coin) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 1}, {:array, [_ | rest]}} -> {{:uint, 1}, {:array, [{:uint, coin} | rest]}}
       {{:uint, 1}, _} -> {{:uint, 1}, {:uint, coin}}
       other -> other
     end)}
  end

  defp set_out_coin_item({:array, [addr, {:array, [_ | rest]}]}, coin),
    do: {:array, [addr, {:array, [{:uint, coin} | rest]}]}

  defp set_out_coin_item({:array, [addr, _]}, coin), do: {:array, [addr, {:uint, coin}]}

  defp set_out_ma_item({:map, kvs}, ma) do
    {:map,
     Enum.map(kvs, fn
       {{:uint, 1}, {:array, [coin | _]}} -> {{:uint, 1}, {:array, [coin, ma]}}
       {{:uint, 1}, coin} -> {{:uint, 1}, {:array, [coin, ma]}}
       other -> other
     end)}
  end

  defp set_out_ma_item({:array, [addr, {:array, [coin | _]}]}, ma),
    do: {:array, [addr, {:array, [coin, ma]}]}

  defp set_out_ma_item({:array, [addr, coin]}, ma), do: {:array, [addr, {:array, [coin, ma]}]}

  defp case_ast(name, seed_key, fun), do: %{name: name, seed_key: seed_key, kind: :ast, fun: fun}
  defp case_raw(name, seed_key, fun), do: %{name: name, seed_key: seed_key, kind: :raw, fun: fun}
end
