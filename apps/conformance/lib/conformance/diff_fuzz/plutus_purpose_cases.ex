defmodule Conformance.DiffFuzz.PlutusPurposeCases do
  alias Codec.Conway.{Certificates, Governance}
  alias Conformance.DiffFuzz.{CborMutator, Devnet, N2CClient, PlutusProbes, Runner}
  alias Ledger.{Fee, PParams, TxDecoder}
  alias Ledger.Rules.Utxo

  def run(st) do
    v1_ns = PlutusProbes.compile_script_bytes(:v1, :non_spend)
    v2_ns = PlutusProbes.compile_script_bytes(:v2, :non_spend)
    v3_ns = PlutusProbes.compile_script_bytes(:v3, :non_spend)

    scripts = %{
      v1_ns: v1_ns,
      v2_ns: v2_ns,
      v3_ns: v3_ns,
      v1_spend_sh: read_script_hash(st.devnet.scripts.v1_ctx_path, 1),
      v2_spend_sh: read_script_hash(st.devnet.scripts.v2_ctx_path, 2),
      v3_spend_sh: read_script_hash(st.devnet.scripts.v3_ctx_path, 3)
    }

    st
    |> Map.put(:purpose_cases, 0)
    |> run_spending_variants(scripts)
    |> reset_devnet_mempools()
    |> run_minting_variants(scripts)
    |> reset_devnet_mempools()
    |> run_cert_and_reward_variants(scripts)
    |> reset_devnet_mempools()
    |> run_voting_variant(scripts)
    |> reset_devnet_mempools()
    |> run_proposing_variants(scripts)
    |> reset_devnet_mempools()
    |> run_multi_purpose_and_redeemer_matrix(scripts)
    |> reset_devnet_mempools()
    |> run_multi_version_v1_v2_v3_variant(scripts)
    |> reset_devnet_mempools()
    |> run_collateral_and_invalid_variants(scripts)
    |> reset_devnet_mempools()
    |> run_exunits_cliffs(scripts)
    |> reset_devnet_mempools()
  end

  defp run_spending_variants(st, scripts) do
    devnet = st.devnet
    pp = devnet.pparams
    coll_pct = pp.collateral_percentage || 150

    st =
      Enum.reduce(
        [
          {:plutus_v1_ctx_parity, :v1},
          {:plutus_v2_ctx_parity, :v2},
          {:plutus_v3_ctx_parity, :v3}
        ],
        st,
        fn {seed_key, pv}, acc ->
          seed = Map.fetch!(devnet.seeds.by_name, seed_key)
          eu = seed.exact_ex_units
          rk = first_redeemer_key(seed.ast)

          {acc, _} =
            submit_tight_pair(
              acc,
              "purpose_spend_#{pv}",
              pv,
              seed.ast,
              seed.skey_seeds,
              rk,
              eu,
              [pv],
              pp
            )

          {acc, _} = submit_purpose(acc, "purpose_spend_#{pv}_parity", pv, seed.raw_tx)

          acc
        end
      )

    st = reset_devnet_mempools(st)

    st =
      Enum.reduce([{:plutus_v2_ctx_parity, :v2}, {:plutus_v3_ctx_parity, :v3}], st, fn {seed_key,
                                                                                        pv},
                                                                                       acc ->
        seed = Map.fetch!(acc.devnet.seeds.by_name, seed_key)
        ast_no_ref = %{seed.ast | body: CborMutator.delete_map_entry(seed.ast.body, {:uint, 18})}
        {:ok, raw_final} = finalize_ast(ast_no_ref, seed.skey_seeds, [pv], acc.devnet)
        {acc, _} = submit_purpose(acc, "purpose_spend_#{pv}_empty_ref_inputs", pv, raw_final)
        acc
      end)

    st = reset_devnet_mempools(st)

    Enum.reduce(
      [
        {:plutus_v1_ctx_parity, :v1, scripts.v1_ns},
        {:plutus_v2_ctx_parity, :v2, scripts.v2_ns},
        {:plutus_v3_ctx_parity, :v3, scripts.v3_ns}
      ],
      st,
      fn {seed_key, pv, ns}, acc ->
        seed = Map.fetch!(acc.devnet.seeds.by_name, seed_key)
        pid = ns.script_hash
        asset_name = "zero_ada_#{pv}"
        mint_map = {:map, [{{:bytes, pid}, {:map, [{{:bytes, asset_name}, {:uint, 1}}]}}]}

        addr2 = first_output_addr(seed.ast)
        out_ma = {:map, [{{:bytes, pid}, {:map, [{{:bytes, asset_name}, {:uint, 1}}]}}]}

        ast1 =
          seed.ast
          |> CborMutator.put_body_uint(9, mint_map)
          |> append_ma_to_first_output(addr2, out_ma)
          |> put_script_wit(pv, ns.script_bytes)
          |> CborMutator.update_wits_uint(5, fn {:map, kvs} ->
            {:map,
             kvs ++
               [
                 {{:array, [{:uint, 1}, {:uint, 0}]},
                  {:array, [{:uint, 0}, {:array, [{:uint, 1_000_000}, {:uint, 500_000_000}]}]}}
               ]}
          end)
          |> bump_fee_and_collateral_safe(2_200_000, coll_pct)

        {:ok, raw_final} = finalize_ast(ast1, seed.skey_seeds, [pv], acc.devnet)

        {acc, _} =
          submit_purpose(acc, "purpose_spend_#{pv}_with_mint_zero_ada_check", pv, raw_final)

        acc
      end
    )
  end

  defp run_minting_variants(st, scripts) do
    devnet = st.devnet
    [lane1, lane2, lane3, lane4, lane5 | _] = st.avail_lanes

    st =
      Enum.reduce(
        [
          {:v1, scripts.v1_ns, lane1},
          {:v2, scripts.v2_ns, lane2},
          {:v3, scripts.v3_ns, lane3}
        ],
        st,
        fn {pv, ns, lane}, acc ->
          {raw0, _} = build_mint_base_tx(acc.devnet, pv, ns.script_bytes, ns.script_hash, lane)
          {:ok, ast0} = CborMutator.decode_tx_ast(raw0)
          mint_seed = Map.fetch!(acc.devnet.seeds.by_name, :plutus_v3_mint)
          {:ok, raw_final} = finalize_ast(ast0, mint_seed.skey_seeds, [pv], acc.devnet)
          {acc, _} = submit_purpose(acc, "purpose_mint_#{pv}_ctx_parity", pv, raw_final)
          acc
        end
      )

    st = reset_devnet_mempools(st)
    mint_seed = Map.fetch!(devnet.seeds.by_name, :plutus_v3_mint)
    v3_ns = scripts.v3_ns
    {raw_base, _} = build_mint_base_tx(devnet, :v3, v3_ns.script_bytes, v3_ns.script_hash, lane4)
    {:ok, ast_base} = CborMutator.decode_tx_ast(raw_base)

    cur_treasury = devnet.frozen_ledger_state.treasury
    coll_pct = devnet.pparams.collateral_percentage || 150

    ast_donation =
      ast_base
      |> CborMutator.put_body_uint(21, {:uint, cur_treasury})
      |> CborMutator.put_body_uint(22, {:uint, 500_000})
      |> CborMutator.adjust_last_output_lovelace(-500_000)
      |> bump_fee_and_collateral_safe(2_000_000, coll_pct)

    {:ok, raw_don} = finalize_ast(ast_donation, mint_seed.skey_seeds, [:v3], devnet)
    {st, _} = submit_purpose(st, "purpose_mint_v3_treasury_donation_and_current", :v3, raw_don)

    {raw_base2, _} = build_mint_base_tx(devnet, :v3, v3_ns.script_bytes, v3_ns.script_hash, lane5)
    {:ok, ast_base2} = CborMutator.decode_tx_ast(raw_base2)
    ast_cur_only = CborMutator.put_body_uint(ast_base2, 21, {:uint, cur_treasury})
    {:ok, raw_cur} = finalize_ast(ast_cur_only, mint_seed.skey_seeds, [:v3], devnet)
    {st, _} = submit_purpose(st, "purpose_mint_v3_current_treasury_only", :v3, raw_cur)
    st
  end

  defp run_cert_and_reward_variants(st, scripts) do
    devnet = st.devnet
    pp = devnet.pparams
    coll_pct = pp.collateral_percentage || 150
    plain_seed = Map.fetch!(devnet.seeds.by_name, :plain_ada)
    coll_utxo = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.coll_utxos, 0))
    pool1_id = devnet.pool1.id_bytes
    utxo1_seed = devnet.keys.utxo1_seed
    lanes = st.avail_lanes

    addr1_bytes =
      CborMutator.get_body_uint(plain_seed.ast, 1) |> elem(1) |> hd() |> extract_out_addr()

    {st, lane_idx} =
      Enum.reduce(
        [{:v1, scripts.v1_ns}, {:v2, scripts.v2_ns}, {:v3, scripts.v3_ns}],
        {st, 0},
        fn {pv, ns}, {acc, li} ->
          sh = ns.script_hash
          {reg_in, reg_coin} = Enum.at(lanes, li)
          {del_in, del_coin} = Enum.at(lanes, li + 1)
          {wdrl_in, wdrl_coin} = Enum.at(lanes, li + 2)

          reg_cert = Certificates.encode_certificate({:reg_cert, {1, sh}})

          ast_reg =
            build_plain_custom_ast(
              [CborMutator.parse_txin_tuple(reg_in)],
              [{addr1_bytes, reg_coin - pp.key_deposit - 300_000}],
              300_000
            )
            |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [reg_cert]}})

          {raw_reg, _} = CborMutator.encode_and_resign(ast_reg, [utxo1_seed])
          {acc, reg_ok?} = submit_purpose(acc, "purpose_cert_prep_reg_#{pv}", pv, raw_reg)

          if reg_ok? do
            deleg_cert = Certificates.encode_certificate({:deleg_pool, {1, sh}, pool1_id})

            ast_del =
              build_plain_custom_ast(
                [CborMutator.parse_txin_tuple(del_in)],
                [{addr1_bytes, del_coin - 1_800_000}],
                1_800_000
              )
              |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [deleg_cert]}})
              |> add_script_execution_fields(
                pv,
                ns.script_bytes,
                [{2, 0}],
                coll_utxo,
                1_800_000,
                coll_pct
              )

            {:ok, raw_del} = finalize_ast(ast_del, [utxo1_seed], [pv], acc.devnet)
            {acc, _} = submit_purpose(acc, "purpose_cert_#{pv}_deleg_pool_parity", pv, raw_del)

            reward_acct = <<0xF0>> <> sh

            ast_wdrl =
              build_plain_custom_ast(
                [CborMutator.parse_txin_tuple(wdrl_in)],
                [{addr1_bytes, wdrl_coin - 1_800_000}],
                1_800_000
              )
              |> CborMutator.put_body_uint(5, {:map, [{{:bytes, reward_acct}, {:uint, 0}}]})
              |> add_script_execution_fields(
                pv,
                ns.script_bytes,
                [{3, 0}],
                coll_utxo,
                1_800_000,
                coll_pct
              )

            {:ok, raw_wdrl} = finalize_ast(ast_wdrl, [utxo1_seed], [pv], acc.devnet)
            {acc, _} = submit_purpose(acc, "purpose_reward_#{pv}_withdrawal_parity", pv, raw_wdrl)
            {acc, li + 3}
          else
            {acc, li + 3}
          end
        end
      )

    st = reset_devnet_mempools(st)
    v3_ns = scripts.v3_ns
    v3_sh = v3_ns.script_hash
    conway_reg_cert = Certificates.encode_certificate({:reg_deposit, {1, v3_sh}, pp.key_deposit})
    {l_txin, l_coin} = Enum.at(lanes, lane_idx)

    ast_v3_reg_dep =
      build_plain_custom_ast(
        [CborMutator.parse_txin_tuple(l_txin)],
        [{addr1_bytes, l_coin - pp.key_deposit - 1_800_000}],
        1_800_000
      )
      |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [conway_reg_cert]}})
      |> add_script_execution_fields(
        :v3,
        v3_ns.script_bytes,
        [{2, 0}],
        coll_utxo,
        1_800_000,
        coll_pct
      )

    {:ok, raw_v3_reg_dep} = finalize_ast(ast_v3_reg_dep, [utxo1_seed], [:v3], devnet)
    {st, _} = submit_purpose(st, "purpose_cert_v3_reg_deposit_parity", :v3, raw_v3_reg_dep)
    st = reset_devnet_mempools(st)

    Enum.reduce([{:v1, scripts.v1_ns}, {:v2, scripts.v2_ns}], st, fn {pv, ns}, acc ->
      bad_cert =
        Certificates.encode_certificate({:reg_deposit, {1, ns.script_hash}, pp.key_deposit})

      ast_bad =
        build_plain_custom_ast(
          [CborMutator.parse_txin_tuple(l_txin)],
          [{addr1_bytes, l_coin - pp.key_deposit - 1_800_000}],
          1_800_000
        )
        |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [bad_cert]}})
        |> add_script_execution_fields(
          pv,
          ns.script_bytes,
          [{2, 0}],
          coll_utxo,
          1_800_000,
          coll_pct
        )

      {draft_raw, _} =
        CborMutator.encode_and_resign(ast_bad, [utxo1_seed],
          recompute_sdh: true,
          used_langs: [pv],
          pparams: pp
        )

      {acc, _} = submit_purpose(acc, "purpose_cert_#{pv}_conway_cert_reject", pv, draft_raw)
      acc
    end)
  end

  defp run_voting_variant(st, scripts) do
    devnet = st.devnet
    pp = devnet.pparams
    coll_pct = pp.collateral_percentage || 150
    utxo1_seed = devnet.keys.utxo1_seed
    coll_utxo = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.coll_utxos, 0))
    plain_seed = Map.fetch!(devnet.seeds.by_name, :plain_ada)

    addr1_bytes =
      CborMutator.get_body_uint(plain_seed.ast, 1) |> elem(1) |> hd() |> extract_out_addr()

    v3_ns = scripts.v3_ns
    v3_sh = v3_ns.script_hash
    rich0_in = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.rich_utxos, 0))
    rich_amt = devnet.utxos.rich_amt
    [lane_vote | _] = st.avail_lanes

    drep_cert = Certificates.encode_certificate({:reg_drep, {1, v3_sh}, pp.drep_deposit, nil})

    ast_drep_reg =
      build_plain_custom_ast(
        [rich0_in],
        [{addr1_bytes, rich_amt - pp.drep_deposit - 1_800_000}],
        1_800_000
      )
      |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [drep_cert]}})
      |> add_script_execution_fields(
        :v3,
        v3_ns.script_bytes,
        [{2, 0}],
        coll_utxo,
        1_800_000,
        coll_pct
      )

    {:ok, raw_drep_reg} = finalize_ast(ast_drep_reg, [utxo1_seed], [:v3], devnet)
    {st, drep_ok?} = submit_purpose(st, "purpose_cert_v3_reg_drep_parity", :v3, raw_drep_reg)

    if drep_ok? do
      gaid = {devnet.active_proposal.txid_bytes, devnet.active_proposal.ix}

      votes_term =
        Governance.encode_voting_procedures([
          {{3, v3_sh}, [{gaid, {1, nil}}]}
        ])

      {vl_in, vl_coin} = lane_vote

      ast_vote =
        build_plain_custom_ast(
          [CborMutator.parse_txin_tuple(vl_in)],
          [{addr1_bytes, vl_coin - 1_800_000}],
          1_800_000
        )
        |> CborMutator.put_body_uint(19, votes_term)
        |> add_script_execution_fields(
          :v3,
          v3_ns.script_bytes,
          [{4, 0}],
          coll_utxo,
          1_800_000,
          coll_pct
        )

      {:ok, raw_vote} = finalize_ast(ast_vote, [utxo1_seed], [:v3], devnet)
      {st, _} = submit_purpose(st, "purpose_voting_v3_script_drep_parity", :v3, raw_vote)
      st
    else
      st
    end
  end

  defp run_proposing_variants(st, scripts) do
    devnet = st.devnet
    pp = devnet.pparams
    coll_pct = pp.collateral_percentage || 150
    utxo1_seed = devnet.keys.utxo1_seed
    coll_utxo = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.coll_utxos, 0))
    plain_seed = Map.fetch!(devnet.seeds.by_name, :plain_ada)

    addr1_bytes =
      CborMutator.get_body_uint(plain_seed.ast, 1) |> elem(1) |> hd() |> extract_out_addr()

    v3_ns = scripts.v3_ns
    guard_sh = v3_ns.script_hash
    reward_active = <<0xE0>> <> devnet.keys.active_stake.vkh

    anc =
      {:array,
       [
         {:text, devnet.anchor_server.url},
         {:bytes, Base.decode16!(devnet.anchor_server.hash_hex, case: :lower)}
       ]}

    rich0_in = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.rich_utxos, 0))
    rich1_in = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.rich_utxos, 1))
    rich_amt = devnet.utxos.rich_amt

    tw_action =
      {:array,
       [{:uint, 2}, {:map, [{{:bytes, reward_active}, {:uint, 1_000_000}}]}, {:bytes, guard_sh}]}

    tw_prop = {:array, [{:uint, pp.gov_action_deposit}, {:bytes, reward_active}, tw_action, anc]}

    ast_tw =
      build_plain_custom_ast(
        [rich0_in],
        [{addr1_bytes, rich_amt - pp.gov_action_deposit - 1_800_000}],
        1_800_000
      )
      |> CborMutator.put_body_uint(20, {:tag, 258, {:array, [tw_prop]}})
      |> add_script_execution_fields(
        :v3,
        v3_ns.script_bytes,
        [{5, 0}],
        coll_utxo,
        1_800_000,
        coll_pct
      )

    {:ok, raw_tw} = finalize_ast(ast_tw, [utxo1_seed], [:v3], devnet)
    {st, _} = submit_purpose(st, "purpose_proposing_v3_treasury_guardrail", :v3, raw_tw)

    {:ok, bad_tw_ast} = CborMutator.decode_tx_ast(raw_tw)

    bad_tw_ast =
      CborMutator.update_wits_uint(bad_tw_ast, 5, fn {:map, kvs} ->
        {:map,
         Enum.map(kvs, fn
           {{:array, [{:uint, 5}, {:uint, 0}]}, {:array, [_d, ex]}} ->
             {{:array, [{:uint, 5}, {:uint, 0}]},
              {:array, [{:bytes, <<0xDE, 0xAD, 0xBE, 0xEF>>}, ex]}}

           other ->
             other
         end)}
      end)

    {raw_tw_fail, _} =
      CborMutator.encode_and_resign(bad_tw_ast, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} =
      submit_purpose(st, "purpose_proposing_v3_treasury_guardrail_script_fail", :v3, raw_tw_fail)

    ppu_action =
      {:array, [{:uint, 0}, nil, {:map, [{{:uint, 2}, {:uint, 16_896}}]}, {:bytes, guard_sh}]}

    ppu_prop =
      {:array, [{:uint, pp.gov_action_deposit}, {:bytes, reward_active}, ppu_action, anc]}

    ast_ppu =
      build_plain_custom_ast(
        [rich1_in],
        [{addr1_bytes, rich_amt - pp.gov_action_deposit - 1_800_000}],
        1_800_000
      )
      |> CborMutator.put_body_uint(20, {:tag, 258, {:array, [ppu_prop]}})
      |> add_script_execution_fields(
        :v3,
        v3_ns.script_bytes,
        [{5, 0}],
        coll_utxo,
        1_800_000,
        coll_pct
      )

    {:ok, raw_ppu} = finalize_ast(ast_ppu, [utxo1_seed], [:v3], devnet)
    {st, _} = submit_purpose(st, "purpose_proposing_v3_param_change_guardrail", :v3, raw_ppu)

    bad_guard_hash = :binary.copy(<<0x11>>, 28)

    bad_ppu_action =
      {:array,
       [{:uint, 0}, nil, {:map, [{{:uint, 2}, {:uint, 16_896}}]}, {:bytes, bad_guard_hash}]}

    bad_ppu_prop =
      {:array, [{:uint, pp.gov_action_deposit}, {:bytes, reward_active}, bad_ppu_action, anc]}

    {:ok, raw_ppu_wrong_hash_ast} = CborMutator.decode_tx_ast(raw_ppu)

    raw_ppu_wrong_hash_ast =
      CborMutator.put_body_uint(
        raw_ppu_wrong_hash_ast,
        20,
        {:tag, 258, {:array, [bad_ppu_prop]}}
      )

    {raw_ppu_wrong_hash, _} =
      CborMutator.encode_and_resign(raw_ppu_wrong_hash_ast, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} =
      submit_purpose(
        st,
        "purpose_proposing_v3_param_change_wrong_guardrail_fail",
        :v3,
        raw_ppu_wrong_hash
      )

    st
  end

  defp run_multi_purpose_and_redeemer_matrix(st, scripts) do
    devnet = st.devnet
    pp = devnet.pparams
    coll_pct = pp.collateral_percentage || 150
    utxo1_seed = devnet.keys.utxo1_seed
    coll_utxo = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.coll_utxos, 0))
    plain_seed = Map.fetch!(devnet.seeds.by_name, :plain_ada)

    addr1_bytes =
      CborMutator.get_body_uint(plain_seed.ast, 1) |> elem(1) |> hd() |> extract_out_addr()

    v3_ns = scripts.v3_ns
    sh = v3_ns.script_hash
    rich0_in = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.rich_utxos, 0))
    rich_amt = devnet.utxos.rich_amt
    reward_active = <<0xE0>> <> devnet.keys.active_stake.vkh

    anc =
      {:array,
       [
         {:text, devnet.anchor_server.url},
         {:bytes, Base.decode16!(devnet.anchor_server.hash_hex, case: :lower)}
       ]}

    cert = Certificates.encode_certificate({:reg_deposit, {1, sh}, pp.key_deposit})

    tw_action =
      {:array,
       [{:uint, 2}, {:map, [{{:bytes, reward_active}, {:uint, 1_000_000}}]}, {:bytes, sh}]}

    prop = {:array, [{:uint, pp.gov_action_deposit}, {:bytes, reward_active}, tw_action, anc]}
    mint_map = {:map, [{{:bytes, sh}, {:map, [{{:bytes, "multi"}, {:uint, 1}}]}}]}

    change_coin = rich_amt - pp.key_deposit - pp.gov_action_deposit - 2_500_000

    out_with_ma =
      {:map,
       [
         {{:uint, 0}, {:bytes, addr1_bytes}},
         {{:uint, 1},
          {:array,
           [
             {:uint, change_coin},
             {:map, [{{:bytes, sh}, {:map, [{{:bytes, "multi"}, {:uint, 1}}]}}]}
           ]}}
       ]}

    ast_multi =
      build_plain_custom_ast([rich0_in], [], 2_500_000)
      |> CborMutator.put_body_uint(1, {:array, [out_with_ma]})
      |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [cert]}})
      |> CborMutator.put_body_uint(9, mint_map)
      |> CborMutator.put_body_uint(20, {:tag, 258, {:array, [prop]}})
      |> add_script_execution_fields(
        :v3,
        v3_ns.script_bytes,
        [{1, 0}, {2, 0}, {5, 0}],
        coll_utxo,
        2_500_000,
        coll_pct
      )

    {:ok, raw_valid, valid_ast} = finalize_ast_and_ast(ast_multi, [utxo1_seed], [:v3], devnet)
    {st, _} = submit_purpose(st, "purpose_multi_canonical_accept", :v3, raw_valid)
    st = reset_devnet_mempools(st)

    {:map, canon_reds} = CborMutator.get_wits_uint(valid_ast, 5)
    rev_ast = CborMutator.put_wits_uint(valid_ast, 5, {:map, Enum.reverse(canon_reds)})

    {raw_rev, _} =
      CborMutator.encode_and_resign(rev_ast, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_multi_reversed_redeemer_order", :v3, raw_rev)
    st = reset_devnet_mempools(st)

    arr_reds =
      Enum.map(canon_reds, fn {{:array, [t, i]}, {:array, [d, ex]}} ->
        {:array, [t, i, d, ex]}
      end)

    arr_ast = CborMutator.put_wits_uint(valid_ast, 5, {:array, arr_reds})

    {raw_arr, _} =
      CborMutator.encode_and_resign(arr_ast, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_multi_array_redeemers", :v3, raw_arr)
    st = reset_devnet_mempools(st)

    st =
      Enum.reduce([1, 2, 3, 4, 5], st, fn bad_tag, acc ->
        extra_entry =
          {{:array, [{:uint, bad_tag}, {:uint, 1}]},
           {:array, [{:uint, 0}, {:array, [{:uint, 1_000}, {:uint, 1_000}]}]}}

        oob_ast = CborMutator.put_wits_uint(valid_ast, 5, {:map, canon_reds ++ [extra_entry]})

        {raw_oob, _} =
          CborMutator.encode_and_resign(oob_ast, [utxo1_seed],
            recompute_sdh: true,
            used_langs: [:v3],
            pparams: pp
          )

        {acc, _} = submit_purpose(acc, "purpose_redeemer_oob_tag_#{bad_tag}", :v3, raw_oob)
        acc
      end)

    dup_ast = CborMutator.put_wits_uint(valid_ast, 5, {:map, canon_reds ++ [hd(canon_reds)]})

    {raw_dup, _} =
      CborMutator.encode_and_resign(dup_ast, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_redeemer_duplicate_key", :v3, raw_dup)
    st = reset_devnet_mempools(st)

    miss_ast = CborMutator.put_wits_uint(valid_ast, 5, {:map, tl(canon_reds)})

    {raw_miss, _} =
      CborMutator.encode_and_resign(miss_ast, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_redeemer_missing_reject", :v3, raw_miss)
    st = reset_devnet_mempools(st)

    {lane_c1, coin_c1} = Enum.at(st.avail_lanes, 10)
    {lane_c2, coin_c2} = Enum.at(st.avail_lanes, 11)
    rich1_in = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.rich_utxos, 1))
    v3_ctx_seed = Map.fetch!(devnet.seeds.by_name, :plutus_v3_ctx_parity)
    v3_spend_sh = scripts.v3_spend_sh

    reg_stake_cert = Certificates.encode_certificate({:reg_cert, {1, sh}})

    ast_prep_stake =
      build_plain_custom_ast(
        [CborMutator.parse_txin_tuple(lane_c1)],
        [{addr1_bytes, coin_c1 - pp.key_deposit - 300_000}],
        300_000
      )
      |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [reg_stake_cert]}})

    {raw_prep_stake, _} = CborMutator.encode_and_resign(ast_prep_stake, [utxo1_seed])
    {st, stake_ok?} = submit_purpose(st, "purpose_multi6_prep_stake_reg", :v3, raw_prep_stake)

    reg_drep_cert = Certificates.encode_certificate({:reg_drep, {1, sh}, pp.drep_deposit, nil})

    ast_prep_drep =
      build_plain_custom_ast(
        [CborMutator.parse_txin_tuple(lane_c2)],
        [{addr1_bytes, coin_c2 - pp.drep_deposit - 1_800_000}],
        1_800_000
      )
      |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [reg_drep_cert]}})
      |> add_script_execution_fields(
        :v3,
        v3_ns.script_bytes,
        [{2, 0}],
        coll_utxo,
        1_800_000,
        coll_pct
      )

    {:ok, raw_prep_drep} = finalize_ast(ast_prep_drep, [utxo1_seed], [:v3], devnet)
    {st, drep_ok?} = submit_purpose(st, "purpose_multi6_prep_drep_reg", :v3, raw_prep_drep)

    if stake_ok? and drep_ok? do
      ins_term = CborMutator.get_body_uint(v3_ctx_seed.ast, 0)
      {_, ctx_in_items} = CborMutator.unwrap_set_items(ins_term)

      ctx_ins =
        Enum.map(ctx_in_items, fn {:array, [{:bytes, h}, {:uint, i}]} -> {h, i} end)

      all_ins = Enum.uniq(ctx_ins ++ [rich1_in]) |> Enum.sort()

      spend_ix =
        Enum.find_index(all_ins, fn inp ->
          case Map.get(devnet.frozen_ledger_state.utxo, inp) do
            %{address_info: %{payment_cred: {1, ^v3_spend_sh}}} -> true
            _ -> false
          end
        end)

      total_coin_in =
        Enum.reduce(all_ins, 0, fn inp, acc ->
          acc + Map.fetch!(devnet.frozen_ledger_state.utxo, inp).value.coin
        end)

      deleg_cert = Certificates.encode_certificate({:deleg_pool, {1, sh}, devnet.pool1.id_bytes})
      reward_acct = <<0xF0>> <> sh
      gaid = {devnet.active_proposal.txid_bytes, devnet.active_proposal.ix}
      votes6 = Governance.encode_voting_procedures([{{3, sh}, [{gaid, {1, nil}}]}])
      mint6 = {:map, [{{:bytes, sh}, {:map, [{{:bytes, "multi6"}, {:uint, 1}}]}}]}

      out6_coin = total_coin_in - pp.gov_action_deposit - 3_500_000

      out6 =
        {:map,
         [
           {{:uint, 0}, {:bytes, addr1_bytes}},
           {{:uint, 1},
            {:array,
             [
               {:uint, out6_coin},
               {:map, [{{:bytes, sh}, {:map, [{{:bytes, "multi6"}, {:uint, 1}}]}}]}
             ]}}
         ]}

      all_skeys = Enum.uniq(v3_ctx_seed.skey_seeds ++ [utxo1_seed])

      ast6 =
        build_plain_custom_ast(all_ins, [], 3_500_000)
        |> CborMutator.put_body_uint(1, {:array, [out6]})
        |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [deleg_cert]}})
        |> CborMutator.put_body_uint(5, {:map, [{{:bytes, reward_acct}, {:uint, 0}}]})
        |> CborMutator.put_body_uint(9, mint6)
        |> CborMutator.put_body_uint(19, votes6)
        |> CborMutator.put_body_uint(20, {:tag, 258, {:array, [prop]}})
        |> add_script_execution_fields(
          :v3,
          v3_ns.script_bytes,
          [{0, spend_ix}, {1, 0}, {2, 0}, {3, 0}, {4, 0}, {5, 0}],
          coll_utxo,
          3_500_000,
          coll_pct
        )

      {:ok, raw6} = finalize_ast(ast6, all_skeys, [:v3], devnet)
      {st, _} = submit_purpose(st, "purpose_multi_6purpose_compound_accept", :v3, raw6)
      st
    else
      st
    end
  end

  defp run_multi_version_v1_v2_v3_variant(st, scripts) do
    devnet = st.devnet
    pp = devnet.pparams
    coll_pct = pp.collateral_percentage || 150
    v1_seed = Map.fetch!(devnet.seeds.by_name, :plutus_v1_ctx_parity)
    v2_ns = scripts.v2_ns
    v3_ns = scripts.v3_ns
    addr2 = first_output_addr(v1_seed.ast)

    sorted_policies =
      [
        {v2_ns.script_hash, "v2mix"},
        {v3_ns.script_hash, "v3mix"}
      ]
      |> Enum.sort_by(&elem(&1, 0))

    mint_entries =
      Enum.map(sorted_policies, fn {pid, tok} ->
        {{:bytes, pid}, {:map, [{{:bytes, tok}, {:uint, 1}}]}}
      end)

    mint_map = {:map, mint_entries}
    spend_rk = first_redeemer_key(v1_seed.ast)

    ast_v123 =
      v1_seed.ast
      |> CborMutator.put_body_uint(9, mint_map)
      |> append_ma_to_first_output(addr2, mint_map)
      |> put_script_wit(:v2, v2_ns.script_bytes)
      |> put_script_wit(:v3, v3_ns.script_bytes)
      |> CborMutator.update_wits_uint(5, fn {:map, kvs} ->
        {:map,
         kvs ++
           [
             {{:array, [{:uint, 1}, {:uint, 0}]},
              {:array, [{:uint, 0}, {:array, [{:uint, 2_000_000}, {:uint, 1_000_000_000}]}]}},
             {{:array, [{:uint, 1}, {:uint, 1}]},
              {:array, [{:uint, 0}, {:array, [{:uint, 2_000_000}, {:uint, 1_000_000_000}]}]}}
           ]}
      end)
      |> bump_fee_and_collateral_safe(2_800_000, coll_pct)

    {:ok, raw_v123, ast_final} =
      finalize_ast_and_ast(ast_v123, v1_seed.skey_seeds, [:v1, :v2, :v3], devnet)

    {st, _} = submit_purpose(st, "purpose_multi_v1_v2_v3_compound_accept", :v3, raw_v123)
    st = reset_devnet_mempools(st)

    inspected =
      PlutusProbes.inspect_raw_tx!(
        raw_v123,
        devnet.frozen_ledger_state,
        devnet.frozen_clock,
        devnet.era_history,
        devnet.frozen_tip["slot"]
      )

    Enum.reduce(inspected, st, fn item, acc ->
      rk = item.redeemer_key
      {_tag, idx} = rk
      eu = %{mem: item.spent_mem, steps: item.spent_steps}
      label = if rk == spend_rk, do: "v1spend", else: "mint_#{idx}"

      {acc2, _} =
        submit_tight_pair(
          acc,
          "purpose_multi_v123_#{label}",
          :v3,
          ast_final,
          v1_seed.skey_seeds,
          rk,
          eu,
          [:v1, :v2, :v3],
          pp
        )

      acc2
    end)
  end

  defp run_collateral_and_invalid_variants(st, scripts) do
    devnet = st.devnet
    pp = devnet.pparams
    coll_pct = pp.collateral_percentage || 150
    v3_ns = scripts.v3_ns
    utxo1_seed = devnet.keys.utxo1_seed
    plain_seed = Map.fetch!(devnet.seeds.by_name, :plain_ada)

    addr1_bytes =
      CborMutator.get_body_uint(plain_seed.ast, 1) |> elem(1) |> hd() |> extract_out_addr()

    {lane_a, _} = Enum.at(st.avail_lanes, 20)
    {lane_b, _} = Enum.at(st.avail_lanes, 21)
    {lane_c, _} = Enum.at(st.avail_lanes, 22)
    {lane_d, _} = Enum.at(st.avail_lanes, 23)
    {lane_e, _} = Enum.at(st.avail_lanes, 24)
    {lane_f, _} = Enum.at(st.avail_lanes, 25)

    ma_coll_txin = CborMutator.parse_txin_tuple(hd(devnet.utxos.ma_utxos))
    ma_utxo = Map.fetch!(devnet.frozen_ledger_state.utxo, ma_coll_txin)
    ma_coin = ma_utxo.value.coin
    ma_cbor = encode_multi_asset_map(ma_utxo.value.multiasset)

    coll0_txin = CborMutator.parse_txin_tuple(hd(devnet.utxos.coll_utxos))
    coll0_utxo = Map.fetch!(devnet.frozen_ledger_state.utxo, coll0_txin)
    coll0_coin = coll0_utxo.value.coin

    build_v3_mint_ast = fn lane_str ->
      {raw0, _} =
        build_mint_base_tx(
          devnet,
          :v3,
          v3_ns.script_bytes,
          v3_ns.script_hash,
          {lane_str,
           Map.fetch!(devnet.frozen_ledger_state.utxo, CborMutator.parse_txin_tuple(lane_str)).value.coin}
        )

      {:ok, ast0} = CborMutator.decode_tx_ast(raw0)
      {:ok, _r, ast_fin} = finalize_ast_and_ast(ast0, [utxo1_seed], [:v3], devnet)
      ast_fin
    end

    ast_a = build_v3_mint_ast.(lane_a)
    {:uint, fee_a} = CborMutator.get_body_uint(ast_a, 2)
    req_coll_a = div(fee_a * coll_pct + 99, 100)

    ma_ret_out =
      {:map,
       [
         {{:uint, 0}, {:bytes, addr1_bytes}},
         {{:uint, 1}, {:array, [{:uint, ma_coin - req_coll_a}, ma_cbor]}}
       ]}

    ast_ma_ok =
      ast_a
      |> CborMutator.put_body_uint(
        13,
        {:tag, 258, {:array, [CborMutator.txin_cbor(ma_coll_txin)]}}
      )
      |> CborMutator.put_body_uint(16, ma_ret_out)
      |> CborMutator.put_body_uint(17, {:uint, req_coll_a})

    {raw_ma_ok, _} =
      CborMutator.encode_and_resign(ast_ma_ok, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_coll_ma_with_return_accept", :v3, raw_ma_ok)
    st = reset_devnet_mempools(st)

    ast_b = build_v3_mint_ast.(lane_b)

    ast_ma_noret =
      ast_b
      |> CborMutator.put_body_uint(
        13,
        {:tag, 258, {:array, [CborMutator.txin_cbor(ma_coll_txin)]}}
      )
      |> Map.update!(:body, fn b ->
        b
        |> CborMutator.delete_map_entry({:uint, 16})
        |> CborMutator.delete_map_entry({:uint, 17})
      end)

    {raw_ma_noret, _} =
      CborMutator.encode_and_resign(ast_ma_noret, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_coll_ma_without_return_reject", :v3, raw_ma_noret)

    ast_c = build_v3_mint_ast.(lane_c)
    tiny_ret = {:map, [{{:uint, 0}, {:bytes, addr1_bytes}}, {{:uint, 1}, {:uint, 500_000}}]}

    ast_min_ret =
      ast_c
      |> CborMutator.put_body_uint(13, {:tag, 258, {:array, [CborMutator.txin_cbor(coll0_txin)]}})
      |> CborMutator.put_body_uint(16, tiny_ret)
      |> CborMutator.put_body_uint(17, {:uint, coll0_coin - 500_000})

    {raw_min_ret, _} =
      CborMutator.encode_and_resign(ast_min_ret, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_coll_return_below_min_utxo_reject", :v3, raw_min_ret)

    ast_d = build_v3_mint_ast.(lane_d)
    {:uint, fee_d} = CborMutator.get_body_uint(ast_d, 2)
    req_coll_d = div(fee_d * coll_pct + 99, 100)

    exact_ret_d =
      {:map,
       [{{:uint, 0}, {:bytes, addr1_bytes}}, {{:uint, 1}, {:uint, coll0_coin - req_coll_d}}]}

    ast_tot_m1 =
      ast_d
      |> CborMutator.put_body_uint(13, {:tag, 258, {:array, [CborMutator.txin_cbor(coll0_txin)]}})
      |> CborMutator.put_body_uint(16, exact_ret_d)
      |> CborMutator.put_body_uint(17, {:uint, req_coll_d - 1})

    {raw_tot_m1, _} =
      CborMutator.encode_and_resign(ast_tot_m1, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_coll_total_minus_1_reject", :v3, raw_tot_m1)

    ast_e = build_v3_mint_ast.(lane_e)
    {:uint, fee_e} = CborMutator.get_body_uint(ast_e, 2)
    req_coll_e = div(fee_e * coll_pct + 99, 100)

    exact_ret_e =
      {:map,
       [{{:uint, 0}, {:bytes, addr1_bytes}}, {{:uint, 1}, {:uint, coll0_coin - req_coll_e}}]}

    ast_tot_p1 =
      ast_e
      |> CborMutator.put_body_uint(13, {:tag, 258, {:array, [CborMutator.txin_cbor(coll0_txin)]}})
      |> CborMutator.put_body_uint(16, exact_ret_e)
      |> CborMutator.put_body_uint(17, {:uint, req_coll_e + 1})

    {raw_tot_p1, _} =
      CborMutator.encode_and_resign(ast_tot_p1, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_coll_total_plus_1_reject", :v3, raw_tot_p1)

    ast_f = build_v3_mint_ast.(lane_f)
    ast_is_valid_false = %{ast_f | is_valid: false}

    {raw_ivf, _} =
      CborMutator.encode_and_resign(ast_is_valid_false, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_phase2_passing_is_valid_false_n2c_reject", :v3, raw_ivf)
    st
  end

  defp encode_multi_asset_map(ma_map) when is_map(ma_map) do
    entries =
      ma_map
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {pid, assets} ->
        asset_entries =
          assets
          |> Enum.sort_by(&elem(&1, 0))
          |> Enum.map(fn {aname, qty} -> {{:bytes, aname}, {:uint, qty}} end)

        {{:bytes, pid}, {:map, asset_entries}}
      end)

    {:map, entries}
  end

  defp run_exunits_cliffs(st, scripts) do
    devnet = st.devnet
    pp = devnet.frozen_ledger_state.pparams
    coll_pct = pp.collateral_percentage || 150
    max_mem = pp.max_tx_ex_units.mem
    max_steps = pp.max_tx_ex_units.steps
    v3_ns = scripts.v3_ns
    utxo1_seed = devnet.keys.utxo1_seed
    coll_utxo = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.coll_utxos, 0))
    rich0_in = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.rich_utxos, 0))
    rich_amt = devnet.utxos.rich_amt
    plain_seed = Map.fetch!(devnet.seeds.by_name, :plain_ada)

    addr1_bytes =
      CborMutator.get_body_uint(plain_seed.ast, 1) |> elem(1) |> hd() |> extract_out_addr()

    sh = v3_ns.script_hash
    mint_map = {:map, [{{:bytes, sh}, {:map, [{{:bytes, "cliff"}, {:uint, 1}}]}}]}

    out_with_ma =
      {:map,
       [
         {{:uint, 0}, {:bytes, addr1_bytes}},
         {{:uint, 1}, {:array, [{:uint, rich_amt - 1_800_000}, mint_map]}}
       ]}

    ast_base =
      build_plain_custom_ast([rich0_in], [], 1_800_000)
      |> CborMutator.put_body_uint(1, {:array, [out_with_ma]})
      |> CborMutator.put_body_uint(9, mint_map)
      |> add_script_execution_fields(
        :v3,
        v3_ns.script_bytes,
        [{1, 0}],
        coll_utxo,
        1_800_000,
        coll_pct
      )

    {:ok, _raw_ok, ast_ok} = finalize_ast_and_ast(ast_base, [utxo1_seed], [:v3], devnet)

    ast_zero =
      PlutusProbes.update_redeemer_entry(
        ast_ok,
        {1, 0},
        get_redeemer_data(ast_ok, {1, 0}),
        {0, 0}
      )

    {raw_zero, _} =
      CborMutator.encode_and_resign(ast_zero, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_exunits_zero_budget_reject", :v3, raw_zero)

    ast_max =
      ast_ok
      |> PlutusProbes.update_redeemer_entry(
        {1, 0},
        get_redeemer_data(ast_ok, {1, 0}),
        {max_mem, max_steps}
      )
      |> bump_fee_and_collateral_exact([utxo1_seed], [:v3], pp)

    {raw_max, _} =
      CborMutator.encode_and_resign(ast_max, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_exunits_exact_max_tx_accept", :v3, raw_max)
    st = reset_devnet_mempools(st)

    ast_over_mem =
      ast_ok
      |> PlutusProbes.update_redeemer_entry(
        {1, 0},
        get_redeemer_data(ast_ok, {1, 0}),
        {max_mem + 1, max_steps}
      )
      |> bump_fee_and_collateral_exact([utxo1_seed], [:v3], pp)

    {raw_over_mem, _} =
      CborMutator.encode_and_resign(ast_over_mem, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_exunits_over_max_tx_mem_reject", :v3, raw_over_mem)

    ast_over_steps =
      ast_ok
      |> PlutusProbes.update_redeemer_entry(
        {1, 0},
        get_redeemer_data(ast_ok, {1, 0}),
        {max_mem, max_steps + 1}
      )
      |> bump_fee_and_collateral_exact([utxo1_seed], [:v3], pp)

    {raw_over_steps, _} =
      CborMutator.encode_and_resign(ast_over_steps, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_exunits_over_max_tx_steps_reject", :v3, raw_over_steps)

    st =
      if pp.max_block_ex_units && pp.max_block_ex_units.mem > max_mem do
        ast_max_block =
          ast_ok
          |> PlutusProbes.update_redeemer_entry(
            {1, 0},
            get_redeemer_data(ast_ok, {1, 0}),
            {pp.max_block_ex_units.mem, pp.max_block_ex_units.steps}
          )
          |> bump_fee_and_collateral_exact([utxo1_seed], [:v3], pp)

        {raw_max_block, _} =
          CborMutator.encode_and_resign(ast_max_block, [utxo1_seed],
            recompute_sdh: true,
            used_langs: [:v3],
            pparams: pp
          )

        {st2, _} =
          submit_purpose(st, "purpose_exunits_max_block_single_tx_reject", :v3, raw_max_block)

        st2
      else
        st
      end

    cert = Certificates.encode_certificate({:reg_deposit, {1, sh}, pp.key_deposit})

    out_with_dep =
      {:map,
       [
         {{:uint, 0}, {:bytes, addr1_bytes}},
         {{:uint, 1}, {:array, [{:uint, rich_amt - pp.key_deposit - 3_000_000}, mint_map]}}
       ]}

    ast_two =
      build_plain_custom_ast([rich0_in], [], 3_000_000)
      |> CborMutator.put_body_uint(1, {:array, [out_with_dep]})
      |> CborMutator.put_body_uint(4, {:tag, 258, {:array, [cert]}})
      |> CborMutator.put_body_uint(9, mint_map)
      |> add_script_execution_fields(
        :v3,
        v3_ns.script_bytes,
        [{1, 0}, {2, 0}],
        coll_utxo,
        3_000_000,
        coll_pct
      )

    half_mem = div(max_mem, 2) + 1

    ast_agg_over =
      ast_two
      |> PlutusProbes.update_redeemer_entry({1, 0}, {:uint, 0}, {half_mem, 50_000_000})
      |> PlutusProbes.update_redeemer_entry({2, 0}, {:uint, 0}, {half_mem, 50_000_000})
      |> bump_fee_and_collateral_exact([utxo1_seed], [:v3], pp)

    {raw_agg_over, _} =
      CborMutator.encode_and_resign(ast_agg_over, [utxo1_seed],
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: pp
      )

    {st, _} = submit_purpose(st, "purpose_exunits_agg_over_max_tx_mem_reject", :v3, raw_agg_over)
    st
  end

  defp submit_tight_pair(st, prefix, pv, ast, skey_seeds, rk, eu, used_langs, pp) do
    data_term = get_redeemer_data(ast, rk)

    st =
      if eu.mem > 0 do
        ast_m = PlutusProbes.update_redeemer_entry(ast, rk, data_term, {eu.mem - 1, eu.steps})

        {raw_m, _} =
          CborMutator.encode_and_resign(ast_m, skey_seeds,
            recompute_sdh: true,
            used_langs: used_langs,
            pparams: pp
          )

        {st2, _} = submit_purpose(st, "#{prefix}_mem_minus_1", pv, raw_m)
        %{st2 | budget_probes: st2.budget_probes + 1}
      else
        st
      end

    st =
      if eu.steps > 0 do
        ast_s = PlutusProbes.update_redeemer_entry(ast, rk, data_term, {eu.mem, eu.steps - 1})

        {raw_s, _} =
          CborMutator.encode_and_resign(ast_s, skey_seeds,
            recompute_sdh: true,
            used_langs: used_langs,
            pparams: pp
          )

        {st2, _} = submit_purpose(st, "#{prefix}_steps_minus_1", pv, raw_s)
        %{st2 | budget_probes: st2.budget_probes + 1}
      else
        st
      end

    {st, :ok}
  end

  defp build_mint_base_tx(devnet, pv, script_bytes, new_pid, lane_tuple) do
    mint_seed = Map.fetch!(devnet.seeds.by_name, :plutus_v3_mint)
    old_pid = Base.decode16!(devnet.scripts.v3_mint_pid, case: :lower)
    {lane_txin, lane_coin} = lane_tuple
    coll_pct = Map.get(devnet.pparams, :collateral_percentage) || 150

    ast0 =
      mint_seed
      |> Runner.swap_to_lane(lane_txin, lane_coin)
      |> CborMutator.update_body_uint(9, &replace_policy(&1, old_pid, new_pid))
      |> CborMutator.update_body_uint(1, &replace_policy(&1, old_pid, new_pid))
      |> bump_fee_and_collateral_safe(1_800_000, coll_pct)
      |> put_only_script_wit(pv, script_bytes)
      |> PlutusProbes.update_redeemer_entry({1, 0}, {:uint, 0}, {4_000_000, 1_500_000_000})

    CborMutator.encode_and_resign(
      ast0,
      mint_seed.skey_seeds,
      recompute_sdh: true,
      used_langs: [pv],
      pparams: devnet.pparams
    )
  end

  defp finalize_ast(ast, skey_seeds, used_langs, devnet) do
    {raw_final, _final_ast} = finalize_ast_common(ast, skey_seeds, used_langs, devnet)
    {:ok, raw_final}
  end

  defp finalize_ast_and_ast(ast, skey_seeds, used_langs, devnet) do
    {raw_final, final_ast} = finalize_ast_common(ast, skey_seeds, used_langs, devnet)
    {:ok, raw_final, final_ast}
  end

  defp finalize_ast_common(ast, skey_seeds, used_langs, devnet) do
    {draft_raw, _} =
      CborMutator.encode_and_resign(ast, skey_seeds,
        recompute_sdh: true,
        used_langs: used_langs,
        pparams: devnet.pparams
      )

    {mid_raw, _, _, _} =
      PlutusProbes.finalize_all_ctx_parity!(
        draft_raw,
        skey_seeds,
        used_langs,
        devnet.pparams,
        devnet.frozen_ledger_state,
        devnet.frozen_clock,
        devnet.era_history,
        devnet.frozen_tip["slot"]
      )

    {:ok, mid_ast} = CborMutator.decode_tx_ast(mid_raw)
    final_ast = bump_fee_and_collateral_exact(mid_ast, skey_seeds, used_langs, devnet.pparams)

    {final_raw, _} =
      CborMutator.encode_and_resign(final_ast, skey_seeds,
        recompute_sdh: true,
        used_langs: used_langs,
        pparams: devnet.pparams
      )

    {final_raw, _ast_again, _, _} =
      PlutusProbes.finalize_all_ctx_parity!(
        final_raw,
        skey_seeds,
        used_langs,
        devnet.pparams,
        devnet.frozen_ledger_state,
        devnet.frozen_clock,
        devnet.era_history,
        devnet.frozen_tip["slot"]
      )

    {:ok, f_ast} = CborMutator.decode_tx_ast(final_raw)
    {final_raw, f_ast}
  end

  defp add_script_execution_fields(ast, pv, script_bytes, rkeys, coll_utxo, target_fee, coll_pct) do
    reds =
      Enum.map(rkeys, fn {tag, ix} ->
        {{:array, [{:uint, tag}, {:uint, ix}]},
         {:array, [{:uint, 0}, {:array, [{:uint, 4_000_000}, {:uint, 1_500_000_000}]}]}}
      end)

    ast
    |> CborMutator.put_body_uint(13, {:tag, 258, {:array, [CborMutator.txin_cbor(coll_utxo)]}})
    |> put_only_script_wit(pv, script_bytes)
    |> CborMutator.put_wits_uint(5, {:map, reds})
    |> bump_fee_and_collateral_safe(target_fee, coll_pct)
  end

  defp build_plain_custom_ast(tx_ins, outputs, fee) do
    in_terms = Enum.map(tx_ins, &CborMutator.txin_cbor/1)

    out_terms =
      Enum.map(outputs, fn {addr_b, coin} ->
        {:map, [{{:uint, 0}, {:bytes, addr_b}}, {{:uint, 1}, {:uint, coin}}]}
      end)

    body_pairs = [
      {{:uint, 0}, {:tag, 258, {:array, in_terms}}},
      {{:uint, 1}, {:array, out_terms}},
      {{:uint, 2}, {:uint, fee}}
    ]

    %{body: body_pairs, wits: [], is_valid: true, aux: {:simple, 22}, wire_mode: :four}
  end

  defp submit_purpose(st, name, pv, raw_tx) do
    {res, next_o, next_t} = N2CClient.submit_both(st.oc, st.tc, 6, raw_tx, 15_000)

    next_stats =
      Runner.record_result(
        st.stats,
        name,
        pv,
        raw_tx,
        res,
        st.devnet.repros_dir,
        %{suite: "fuzz_plutus_purposes"}
      )

    accepted? = res.oracle_outcome == :accept or res.tonic_outcome == :accept
    next_acc = st.accepted_since_reset + if(accepted?, do: 1, else: 0)

    {%{
       st
       | oc: next_o,
         tc: next_t,
         stats: next_stats,
         accepted_since_reset: next_acc,
         purpose_cases: st.purpose_cases + 1
     }, accepted?}
  end

  defp reset_devnet_mempools(st) do
    N2CClient.close(st.oc)
    N2CClient.close(st.tc)
    next_devnet = Devnet.reset_frozen_mempools!(st.devnet)

    oc =
      N2CClient.new("oracle_plutus", next_devnet.cnode_sock,
        network_magic: Devnet.testnet_magic()
      )

    tc =
      N2CClient.new("tonic_plutus", next_devnet.tonic_sock, network_magic: Devnet.testnet_magic())

    %{
      st
      | devnet: next_devnet,
        oc: oc,
        tc: tc,
        accepted_since_reset: 0,
        mempool_resets: st.mempool_resets + 1
    }
  end

  defp read_script_hash(path, tag_byte) do
    bytes =
      path
      |> File.read!()
      |> JSON.decode!()
      |> Map.fetch!("cborHex")
      |> Base.decode16!(case: :mixed)

    Crypto.blake2b_224(<<tag_byte>> <> bytes)
  end

  defp wit_key(:v1), do: 3
  defp wit_key(:v2), do: 6
  defp wit_key(:v3), do: 7

  defp put_script_wit(ast, pv, script_bytes) do
    k = wit_key(pv)

    existing =
      case CborMutator.get_wits_uint(ast, k) do
        {:tag, 258, {:array, items}} -> items
        {:array, items} -> items
        _ -> []
      end

    deduped = Enum.uniq(existing ++ [{:bytes, script_bytes}])
    CborMutator.put_wits_uint(ast, k, {:tag, 258, {:array, deduped}})
  end

  defp put_only_script_wit(ast, pv, script_bytes) do
    next_wits =
      ast.wits
      |> CborMutator.delete_map_entry({:uint, 3})
      |> CborMutator.delete_map_entry({:uint, 6})
      |> CborMutator.delete_map_entry({:uint, 7})
      |> CborMutator.put_map_entry(
        {:uint, wit_key(pv)},
        {:tag, 258, {:array, [{:bytes, script_bytes}]}}
      )

    %{ast | wits: next_wits}
  end

  defp first_redeemer_key(ast) do
    case CborMutator.get_wits_uint(ast, 5) do
      {:map, [{{:array, [{:uint, tag}, {:uint, ix}]}, _} | _]} -> {tag, ix}
      {:array, [{:array, [{:uint, tag}, {:uint, ix}, _, _]} | _]} -> {tag, ix}
      _ -> {0, 0}
    end
  end

  defp get_redeemer_data(ast, {tag, ix}) do
    case CborMutator.get_wits_uint(ast, 5) do
      {:map, entries} ->
        Enum.find_value(entries, {:uint, 0}, fn
          {{:array, [{:uint, ^tag}, {:uint, ^ix}]}, {:array, [d, _]}} -> d
          _ -> nil
        end)

      _ ->
        {:uint, 0}
    end
  end

  defp first_output_addr(ast) do
    {:array, [first | _]} = CborMutator.get_body_uint(ast, 1)
    extract_out_addr(first)
  end

  defp extract_out_addr({:map, kvs}), do: List.keyfind(kvs, {:uint, 0}, 0) |> elem(1) |> elem(1)
  defp extract_out_addr({:array, [{:bytes, addr} | _]}), do: addr

  defp append_ma_to_first_output(ast, _addr, ma_term) do
    CborMutator.update_body_uint(ast, 1, fn {:array, [first | rest]} ->
      updated =
        case first do
          {:map, kvs} ->
            new_kvs =
              Enum.map(kvs, fn
                {{:uint, 1}, {:uint, c}} ->
                  {{:uint, 1}, {:array, [{:uint, c}, ma_term]}}

                {{:uint, 1}, {:array, [{:uint, c}, _old_ma]}} ->
                  {{:uint, 1}, {:array, [{:uint, c}, ma_term]}}

                other ->
                  other
              end)

            {:map, new_kvs}

          {:array, [a, {:uint, c}]} ->
            {:array, [a, {:array, [{:uint, c}, ma_term]}]}
        end

      {:array, [updated | rest]}
    end)
  end

  defp replace_policy({:bytes, b}, old_pid, new_pid) when b == old_pid, do: {:bytes, new_pid}
  defp replace_policy({:array, xs}, o, n), do: {:array, Enum.map(xs, &replace_policy(&1, o, n))}

  defp replace_policy({:array_indef, xs}, o, n),
    do: {:array_indef, Enum.map(xs, &replace_policy(&1, o, n))}

  defp replace_policy({:map, kvs}, o, n),
    do: {:map, Enum.map(kvs, fn {k, v} -> {replace_policy(k, o, n), replace_policy(v, o, n)} end)}

  defp replace_policy({:tag, t, inner}, o, n), do: {:tag, t, replace_policy(inner, o, n)}
  defp replace_policy(other, _o, _n), do: other

  defp bump_fee_and_collateral_safe(ast, target_fee, coll_pct) do
    {:uint, cur_fee} = CborMutator.get_body_uint(ast, 2)
    delta = target_fee - cur_fee

    ast1 =
      if delta == 0 do
        ast
      else
        ast
        |> CborMutator.put_body_uint(2, {:uint, target_fee})
        |> CborMutator.adjust_last_output_lovelace(-delta)
      end

    case CborMutator.get_body_uint(ast1, 17) do
      {:uint, old_total_coll} ->
        new_total_coll = div(target_fee * coll_pct + 99, 100)
        coll_delta = old_total_coll - new_total_coll

        ast1
        |> CborMutator.put_body_uint(17, {:uint, new_total_coll})
        |> CborMutator.update_body_uint(16, &CborMutator.adjust_output_lovelace(&1, coll_delta))

      _ ->
        ast1
    end
  end

  defp bump_fee_and_collateral_exact(ast, skey_seeds, used_langs, %PParams{} = pp) do
    coll_pct = pp.collateral_percentage || 150

    Enum.reduce(1..2, ast, fn _, cur_ast ->
      {draft_raw, _} =
        CborMutator.encode_and_resign(cur_ast, skey_seeds,
          recompute_sdh: true,
          used_langs: used_langs,
          pparams: pp
        )

      {:ok, tx} = TxDecoder.decode_tx(draft_raw)

      eu =
        tx.witness_set.redeemers
        |> TxDecoder.normalize_redeemers()
        |> Utxo.total_ex_units()

      req_fee = Fee.min_fee(byte_size(draft_raw), eu, 0, pp) + 5_000
      {:uint, cur_fee} = CborMutator.get_body_uint(cur_ast, 2)

      if req_fee > cur_fee do
        bump_fee_and_collateral_safe(cur_ast, req_fee, coll_pct)
      else
        cur_ast
      end
    end)
  end
end
