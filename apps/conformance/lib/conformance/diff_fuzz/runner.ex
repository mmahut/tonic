defmodule Conformance.DiffFuzz.Runner do
  alias Conformance.DiffFuzz.{
    CborMutator,
    Devnet,
    LedgerGovMutators,
    Mutators,
    N2CClient,
    ReproBundle
  }

  def run(opts \\ []) do
    seed = Keyword.get(opts, :seed, 20_261_219)
    chaos_iters = Keyword.get(opts, :chaos_iterations, 300)
    sem_iters = Keyword.get(opts, :semantic_iterations, 0)
    skip_live? = Keyword.get(opts, :skip_live_phase, false)
    keep_work_dir_opt = Keyword.get(opts, :keep_work_dir, nil)

    work_dir =
      Keyword.get(opts, :work_dir) ||
        "data/fuzz-tx/run_#{System.system_time(:second)}"

    work_dir = Path.expand(work_dir)
    lane_count = if sem_iters > 0 or chaos_iters >= 2000, do: 140, else: 80

    IO.puts(
      "Booting Conway differential fuzzing devnet in #{work_dir} (seed=#{seed}, chaos=#{chaos_iters}, semantic=#{sem_iters})..."
    )

    devnet = Devnet.setup!(work_dir, lane_count: lane_count)

    try do
      {devnet, frozen_tip} = Devnet.freeze!(devnet)
      devnet = Devnet.enrich_frozen_seeds!(devnet)

      IO.puts(
        "Devnet frozen at identical tip: block=#{frozen_tip["block"]} slot=#{frozen_tip["slot"]} hash=#{frozen_tip["hash"]}"
      )

      oracle_client =
        N2CClient.new("oracle", devnet.cnode_sock, network_magic: Devnet.testnet_magic())

      tonic_client =
        N2CClient.new("tonic", devnet.tonic_sock, network_magic: Devnet.testnet_magic())

      seeds_state = devnet.seeds

      {suite_a_stats, oracle_client, tonic_client, seeds_state} =
        run_case_suite(
          Mutators.boundary_cases(seeds_state, devnet),
          "Suite A (boundary cliffs)",
          devnet,
          seeds_state,
          oracle_client,
          tonic_client
        )

      {suite_a2_stats, oracle_client, tonic_client, seeds_state} =
        run_case_suite(
          Mutators.deep_cases(seeds_state, devnet),
          "Suite A2 (deep Plutus/Conway parity cliffs)",
          devnet,
          seeds_state,
          oracle_client,
          tonic_client
        )

      {suite_a3_stats, oracle_client, tonic_client, seeds_state} =
        run_case_suite(
          Mutators.wire_crypto_matrix_cases(seeds_state, devnet),
          "Suite A3 (wire/crypto/hash matrix)",
          devnet,
          seeds_state,
          oracle_client,
          tonic_client
        )

      {suite_a4_stats, oracle_client, tonic_client, seeds_state} =
        run_case_suite(
          Mutators.ledger_gov_cases(seeds_state, devnet),
          "Suite A4 (ledger/gov/certs/byron)",
          devnet,
          seeds_state,
          oracle_client,
          tonic_client
        )

      {suite_d_stats, oracle_client, tonic_client, seeds_state} =
        run_mempool_chaining_suite(devnet, seeds_state, oracle_client, tonic_client)

      {suite_e_stats, oracle_client, tonic_client, seeds_state, devnet} =
        if sem_iters > 0 do
          run_semantic_suite(
            devnet,
            seeds_state,
            oracle_client,
            tonic_client,
            seed,
            sem_iters
          )
        else
          {%{skipped: true, counts: %{}, divergences: []}, oracle_client, tonic_client,
           seeds_state, devnet}
        end

      {suite_b_stats, oracle_client, tonic_client, _seeds_state, devnet} =
        run_chaos_suite(devnet, seeds_state, oracle_client, tonic_client, seed, chaos_iters)

      N2CClient.close(oracle_client)
      N2CClient.close(tonic_client)

      {live_stats, devnet} =
        if skip_live? do
          {%{skipped: true, divergences: [], counts: %{}}, devnet}
        else
          run_live_forging_suite(devnet, devnet.seeds)
        end

      total_divergences =
        length(suite_a_stats.divergences) +
          length(suite_a2_stats.divergences) +
          length(suite_a3_stats.divergences) +
          length(suite_a4_stats.divergences) +
          length(suite_d_stats.divergences) +
          length(suite_e_stats.divergences) +
          length(suite_b_stats.divergences) +
          length(live_stats.divergences)

      report = %{
        seed: seed,
        chaos_iterations: chaos_iters,
        semantic_iterations: sem_iters,
        frozen_tip: frozen_tip,
        suite_a_boundary: suite_a_stats,
        suite_a2_deep: suite_a2_stats,
        suite_a3_wire_crypto: suite_a3_stats,
        suite_a4_ledger_gov: suite_a4_stats,
        suite_d_chaining: suite_d_stats,
        suite_e_semantic: suite_e_stats,
        suite_b_chaos: suite_b_stats,
        suite_c_live_forging: live_stats,
        total_divergences: total_divergences,
        generated_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
      }

      report_path = Path.join(work_dir, "fuzz_report.json")
      File.write!(report_path, JSON.encode!(report))
      print_scoreboard(report, report_path)

      keep? =
        case keep_work_dir_opt do
          nil -> total_divergences > 0
          val -> val
        end

      Devnet.stop!(devnet)

      if not keep? do
        File.rm_rf(work_dir)
      end

      if total_divergences == 0 and sem_iters > 0 do
        if Map.get(suite_e_stats.counts, "both_accept", 0) == 0 do
          Mix.raise("Suite E accepted 0 transactions — invalid semantic test setup")
        end

        if Map.get(suite_e_stats.counts, "both_disconnect", 0) > 0 do
          Mix.raise("Suite E hit both_disconnect (#{suite_e_stats.counts["both_disconnect"]})")
        end
      end

      report
    after
      Devnet.stop!(devnet)
    end
  end

  defp run_case_suite(cases, label, devnet, seeds_state, oracle_client, tonic_client) do
    IO.puts("Running #{label}: #{length(cases)} cases...")

    init = %{counts: %{}, reason_pairs: %{}, divergences: [], rotated_lanes: 0}

    {stats, final_o, final_t, final_seeds} =
      Enum.reduce(cases, {init, oracle_client, tonic_client, seeds_state}, fn c,
                                                                              {acc, oc, tc, ss} ->
        seed_map = Map.fetch!(ss.by_name, c.seed_key)
        {:ok, raw_tx} = Mutators.apply_case(c, seed_map)
        {res, next_o, next_t} = N2CClient.submit_both(oc, tc, 6, raw_tx, 15_000)

        acc = record_result(acc, c.name, c.seed_key, raw_tx, res, devnet.repros_dir, %{})

        {next_ss, rotated?} =
          maybe_rotate_seed_lane(ss, c.seed_key, res.oracle_outcome, res.tonic_outcome)

        acc = if rotated?, do: %{acc | rotated_lanes: acc.rotated_lanes + 1}, else: acc
        {acc, next_o, next_t, next_ss}
      end)

    {finalize_stats(stats), final_o, final_t, final_seeds}
  end

  defp run_mempool_chaining_suite(devnet, seeds_state, oracle_client, tonic_client) do
    IO.puts("Running Suite D (mempool tx chaining & Plutus chained spend)...")
    init = %{counts: %{}, reason_pairs: %{}, divergences: [], rotated_lanes: 0}

    case seeds_state.spare_lanes do
      [{lane1_str, lane1_coin}, {lane2_str, lane2_coin}, {lane3_str, lane3_coin} | rest_lanes] ->
        plain_seed = Map.fetch!(seeds_state.by_name, :plain_ada)
        addr1_bytes = output_addr_bytes!(plain_seed.ast, 1)
        addr2_bytes = output_addr_bytes!(plain_seed.ast, 0)
        utxo1_seed = devnet.keys.utxo1_seed
        utxo2_seed = devnet.keys.utxo2_seed

        lane1_t = CborMutator.parse_txin_tuple(lane1_str)

        ast_a =
          build_simple_chain_tx(
            plain_seed.ast,
            lane1_t,
            addr1_bytes,
            lane1_coin - 250_000,
            250_000
          )

        {raw_a, txid_a} = CborMutator.encode_and_resign(ast_a, [utxo1_seed])
        {res_a, oc, tc} = N2CClient.submit_both(oracle_client, tonic_client, 6, raw_a, 15_000)

        acc =
          record_result(
            init,
            "chain_tx_a_valid",
            :plain_ada,
            raw_a,
            res_a,
            devnet.repros_dir,
            %{}
          )

        ast_b =
          build_simple_chain_tx(
            plain_seed.ast,
            {txid_a, 0},
            addr1_bytes,
            lane1_coin - 500_000,
            250_000
          )

        {raw_b, txid_b} = CborMutator.encode_and_resign(ast_b, [utxo1_seed])
        {res_b, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_b, 15_000)

        acc =
          record_result(
            acc,
            "chain_tx_b_spends_tx_a",
            :plain_ada,
            raw_b,
            res_b,
            devnet.repros_dir,
            %{}
          )

        ast_c =
          build_simple_chain_tx(
            plain_seed.ast,
            {txid_b, 0},
            addr2_bytes,
            lane1_coin - 750_000,
            250_000
          )

        {raw_c, txid_c} = CborMutator.encode_and_resign(ast_c, [utxo1_seed])
        {res_c, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_c, 15_000)

        acc =
          record_result(
            acc,
            "chain_tx_c_spends_tx_b",
            :plain_ada,
            raw_c,
            res_c,
            devnet.repros_dir,
            %{}
          )

        ast_ds =
          build_simple_chain_tx(
            plain_seed.ast,
            {txid_a, 0},
            addr1_bytes,
            lane1_coin - 499_999,
            249_999
          )

        {raw_ds, _} = CborMutator.encode_and_resign(ast_ds, [utxo1_seed])
        {res_ds, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_ds, 15_000)

        acc =
          record_result(
            acc,
            "chain_double_spend_tx_a",
            :plain_ada,
            raw_ds,
            res_ds,
            devnet.repros_dir,
            %{}
          )

        ast_d =
          build_simple_chain_tx(plain_seed.ast, {txid_c, 0}, addr1_bytes, lane1_coin - 750_001, 1)

        {raw_d, _} = CborMutator.encode_and_resign(ast_d, [utxo2_seed])
        {res_d, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_d, 15_000)

        acc =
          record_result(
            acc,
            "chain_tx_d_bad_fee_spends_tx_c",
            :plain_ada,
            raw_d,
            res_d,
            devnet.repros_dir,
            %{}
          )

        {raw_p1, _txid_p1, raw_p2} =
          build_chain_plutus_pair(
            devnet,
            seeds_state,
            {lane2_str, lane2_coin},
            {lane3_str, lane3_coin},
            3
          )

        {res_p1, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_p1, 15_000)

        acc =
          record_result(
            acc,
            "chain_plutus_p1_create_script_utxo",
            :plain_ada,
            raw_p1,
            res_p1,
            devnet.repros_dir,
            %{}
          )

        {res_p2, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_p2, 15_000)

        acc =
          record_result(
            acc,
            "chain_plutus_p2_spend_mempool_script_utxo",
            :plutus_v3_spend,
            raw_p2,
            res_p2,
            devnet.repros_dir,
            %{}
          )

        {acc, oc, tc, final_lanes} =
          run_byron_bootstrap_subchain(devnet, plain_seed, addr1_bytes, acc, oc, tc, rest_lanes)

        acc =
          verify_local_tx_monitor_parity(
            devnet,
            acc,
            [txid_a, txid_b, txid_c]
          )

        {finalize_stats(acc), oc, tc, %{seeds_state | spare_lanes: final_lanes}}

      _ ->
        {finalize_stats(init), oracle_client, tonic_client, seeds_state}
    end
  end

  def build_chain_plutus_pair(
        devnet,
        seeds_state,
        {lane_create_str, lane_create_coin},
        {lane_spend_str, lane_spend_coin},
        coll_idx \\ 3
      ) do
    plain_seed = Map.fetch!(seeds_state.by_name, :plain_ada)
    v3_seed = Map.fetch!(seeds_state.by_name, :plutus_v3_spend)
    addr1_bytes = output_addr_bytes!(plain_seed.ast, 1)
    v3_addr_bytes = devnet.addrs.v3_addr_bytes
    utxo1_seed = devnet.keys.utxo1_seed
    lane_create_t = CborMutator.parse_txin_tuple(lane_create_str)

    p1_outs = [
      {:map,
       [
         {{:uint, 0}, {:bytes, v3_addr_bytes}},
         {{:uint, 1}, {:uint, 5_000_000}},
         {{:uint, 2}, {:array, [{:uint, 1}, {:tag, 24, {:bytes, Cbor.encode({:uint, 42})}}]}}
       ]},
      {:map,
       [{{:uint, 0}, {:bytes, addr1_bytes}}, {{:uint, 1}, {:uint, lane_create_coin - 5_300_000}}]}
    ]

    ast_p1 =
      plain_seed.ast
      |> CborMutator.update_body_uint(0, fn _ ->
        {:tag, 258, {:array, [CborMutator.txin_cbor(lane_create_t)]}}
      end)
      |> CborMutator.update_body_uint(1, fn _ -> {:array, p1_outs} end)
      |> CborMutator.update_body_uint(2, fn _ -> {:uint, 300_000} end)

    {raw_p1, txid_p1} = CborMutator.encode_and_resign(ast_p1, [utxo1_seed])

    lane_spend_t = CborMutator.parse_txin_tuple(lane_spend_str)
    coll_t = CborMutator.parse_txin_tuple(Enum.at(devnet.utxos.coll_utxos, coll_idx))
    script_in_t = {txid_p1, 0}
    sorted_ins = Enum.sort([script_in_t, lane_spend_t])
    script_ix = Enum.find_index(sorted_ins, &(&1 == script_in_t))

    ast_p2 =
      v3_seed.ast
      |> CborMutator.update_body_uint(0, fn _ ->
        {:tag, 258, {:array, Enum.map(sorted_ins, &CborMutator.txin_cbor/1)}}
      end)
      |> CborMutator.update_body_uint(13, fn _ ->
        {:tag, 258, {:array, [CborMutator.txin_cbor(coll_t)]}}
      end)
      |> CborMutator.update_wits_uint(5, fn
        {:map, entries} ->
          {:map,
           Enum.map(entries, fn
             {{:array, [{:uint, 0}, _old_ix]}, val} ->
               {{:array, [{:uint, 0}, {:uint, script_ix}]}, val}

             other ->
               other
           end)}

        {:array, entries} ->
          {:array,
           Enum.map(entries, fn
             {:array, [{:uint, 0}, _old_ix, d, ex]} ->
               {:array, [{:uint, 0}, {:uint, script_ix}, d, ex]}

             other ->
               other
           end)}
      end)
      |> CborMutator.adjust_last_output_lovelace(lane_spend_coin - elem(v3_seed.primary_lane, 1))

    {raw_p2, _} =
      CborMutator.encode_and_resign(ast_p2, v3_seed.skey_seeds,
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: devnet.pparams
      )

    {raw_p1, txid_p1, raw_p2}
  end

  def output_addr_bytes!(ast, idx) do
    {:array, outs} = CborMutator.get_body_uint(ast, 1)

    case Enum.at(outs, idx) do
      {:map, kvs} ->
        {:bytes, addr} = CborMutator.find_map_entry(kvs, {:uint, 0})
        addr

      {:array, [{:bytes, addr} | _]} ->
        addr
    end
  end

  def build_simple_chain_tx(template_ast, txin_tuple, out_addr_bytes, out_coin, fee) do
    template_ast
    |> CborMutator.update_body_uint(0, fn _ ->
      {:tag, 258, {:array, [CborMutator.txin_cbor(txin_tuple)]}}
    end)
    |> CborMutator.update_body_uint(1, fn _ ->
      {:array,
       [{:map, [{{:uint, 0}, {:bytes, out_addr_bytes}}, {{:uint, 1}, {:uint, out_coin}}]}]}
    end)
    |> CborMutator.update_body_uint(2, fn _ -> {:uint, fee} end)
  end

  defp run_byron_bootstrap_subchain(
         devnet,
         plain_seed,
         addr1_bytes,
         acc,
         oc,
         tc,
         [{byron_lane_str, byron_lane_coin} | tail_lanes]
       ) do
    utxo1_seed = devnet.keys.utxo1_seed
    extra_seed = devnet.keys.extra_skey.seed
    extra_vkey = CborMutator.pub_key!(extra_seed)
    magic = Map.get(devnet.pparams_json || %{}, "networkMagic", 42)
    chain_code = :binary.copy(<<0x55>>, 32)
    attrs_raw = Cbor.encode({:map, [{{:uint, 2}, {:bytes, Cbor.encode({:uint, magic})}}]})
    byron_addr = LedgerGovMutators.build_byron_address(extra_vkey, chain_code, magic, false)
    lane_t = CborMutator.parse_txin_tuple(byron_lane_str)
    fund_amt = 5_000_000

    ast_fund =
      plain_seed.ast
      |> CborMutator.update_body_uint(0, fn _ ->
        {:tag, 258, {:array, [CborMutator.txin_cbor(lane_t)]}}
      end)
      |> CborMutator.update_body_uint(1, fn _ ->
        {:array,
         [
           {:map, [{{:uint, 0}, {:bytes, byron_addr}}, {{:uint, 1}, {:uint, fund_amt}}]},
           {:map,
            [
              {{:uint, 0}, {:bytes, addr1_bytes}},
              {{:uint, 1}, {:uint, byron_lane_coin - fund_amt - 250_000}}
            ]}
         ]}
      end)
      |> CborMutator.update_body_uint(2, fn _ -> {:uint, 250_000} end)

    {raw_fund, txid_fund} = CborMutator.encode_and_resign(ast_fund, [utxo1_seed])
    {res_fund, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_fund, 15_000)

    acc =
      record_result(
        acc,
        "chain_byron_fund",
        :plain_ada,
        raw_fund,
        res_fund,
        devnet.repros_dir,
        %{}
      )

    spend_ast =
      build_simple_chain_tx(
        plain_seed.ast,
        {txid_fund, 0},
        addr1_bytes,
        fund_amt - 250_000,
        250_000
      )

    spend_body_raw = Cbor.encode({:map, spend_ast.body})
    spend_txid = Crypto.blake2b_256(spend_body_raw)
    {:ok, valid_sig} = Crypto.ed25519_sign(extra_seed, spend_txid)
    <<b0, sig_rest::binary>> = valid_sig
    bad_sig = <<Bitwise.bxor(b0, 1)>> <> sig_rest
    <<c0, cc_rest::binary>> = chain_code
    bad_cc = <<Bitwise.bxor(c0, 1)>> <> cc_rest

    encode_boot = fn vk, sg, cc ->
      wits =
        CborMutator.delete_map_entry(spend_ast.wits, {:uint, 0})
        |> CborMutator.put_map_entry(
          {:uint, 2},
          {:array, [{:array, [{:bytes, vk}, {:bytes, sg}, {:bytes, cc}, {:bytes, attrs_raw}]}]}
        )

      Cbor.encode({:array, [{:raw, spend_body_raw}, {:map, wits}, {:simple, 21}, spend_ast.aux]})
    end

    raw_bad_sig = encode_boot.(extra_vkey, bad_sig, chain_code)
    {res_bad_sig, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_bad_sig, 15_000)

    acc =
      record_result(
        acc,
        "chain_byron_spend_bad_sig",
        :plain_ada,
        raw_bad_sig,
        res_bad_sig,
        devnet.repros_dir,
        %{}
      )

    raw_bad_cc = encode_boot.(extra_vkey, valid_sig, bad_cc)
    {res_bad_cc, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_bad_cc, 15_000)

    acc =
      record_result(
        acc,
        "chain_byron_spend_bad_cc",
        :plain_ada,
        raw_bad_cc,
        res_bad_cc,
        devnet.repros_dir,
        %{}
      )

    raw_valid = encode_boot.(extra_vkey, valid_sig, chain_code)
    {res_valid, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_valid, 15_000)

    acc =
      record_result(
        acc,
        "chain_byron_spend_valid",
        :plain_ada,
        raw_valid,
        res_valid,
        devnet.repros_dir,
        %{}
      )

    {acc, oc, tc, tail_lanes}
  end

  defp run_byron_bootstrap_subchain(_devnet, _plain_seed, _addr1_bytes, acc, oc, tc, lanes) do
    {acc, oc, tc, lanes}
  end

  defp verify_local_tx_monitor_parity(devnet, acc, txids_bytes) do
    cli = devnet.cli_bin
    magic_str = Integer.to_string(Devnet.testnet_magic())

    query_mempool = fn sock, extra_args ->
      {out, 0} =
        System.cmd(
          cli,
          ["conway", "query", "tx-mempool", "--testnet-magic", magic_str, "--socket-path", sock] ++
            extra_args,
          stderr_to_stdout: true
        )

      JSON.decode!(out)
    end

    o_info = query_mempool.(devnet.cnode_sock, ["info"])
    t_info = query_mempool.(devnet.tonic_sock, ["info"])

    info_match? = Map.get(o_info, "numberOfTxs") == Map.get(t_info, "numberOfTxs")

    acc =
      record_monitor_check(
        acc,
        "ltm_mempool_info",
        info_match?,
        o_info,
        t_info,
        devnet.genesis_dir
      )

    missing_hex = String.duplicate("00", 32)
    check_hexes = Enum.map(txids_bytes, &Base.encode16(&1, case: :lower)) ++ [missing_hex]

    Enum.reduce(check_hexes, acc, fn txid_hex, cur_acc ->
      o_ex = query_mempool.(devnet.cnode_sock, ["tx-exists", txid_hex])
      t_ex = query_mempool.(devnet.tonic_sock, ["tx-exists", txid_hex])
      match? = Map.get(o_ex, "exists") == Map.get(t_ex, "exists")

      record_monitor_check(
        cur_acc,
        "ltm_tx_exists_#{String.slice(txid_hex, 0, 8)}",
        match?,
        o_ex,
        t_ex,
        devnet.genesis_dir
      )
    end)
  end

  defp record_monitor_check(acc, _name, true, _o_val, _t_val, _genesis_dir) do
    %{acc | counts: Map.update(acc.counts, "ltm_match", 1, &(&1 + 1))}
  end

  defp record_monitor_check(acc, name, false, o_val, t_val, genesis_dir) do
    bundle_dir =
      ReproBundle.dump!(
        suite: "fuzz_tx_ltm",
        case_name: name,
        genesis_dir: genesis_dir,
        cnode_result: o_val,
        tonic_result: t_val,
        repro_command: "nix develop --command mix conformance.fuzz_tx"
      )

    entry = %{
      name: name,
      status: "ltm_mismatch",
      oracle: o_val,
      tonic: t_val,
      repro_bundle_dir: bundle_dir
    }

    %{
      acc
      | counts: Map.update(acc.counts, "ltm_mismatch", 1, &(&1 + 1)),
        divergences: [entry | acc.divergences]
    }
  end

  defp run_semantic_suite(devnet, _seeds_state, oc, tc, seed, sem_iters) do
    {oc, tc, devnet, seeds_state} = reset_frozen_for_fresh_lanes(oc, tc, devnet)
    cases = Mutators.semantic_boundary_cases(seeds_state, devnet)

    IO.puts(
      "Running Suite E (semantic-preserving ledger cliffs + #{sem_iters} random): #{length(cases)} deterministic + #{sem_iters} random..."
    )

    init = %{
      counts: %{},
      reason_pairs: %{},
      divergences: [],
      rotated_lanes: 0,
      mempool_resets: 1,
      accepted_since_reset: 0
    }

    {acc1, oc, tc, ss1, devnet} =
      Enum.reduce(cases, {init, oc, tc, seeds_state, devnet}, fn c, {acc, o, t, ss, d} ->
        {o, t, ss, d, acc} = maybe_reset_sem_mempool(o, t, ss, d, acc)
        seed_map = Map.fetch!(ss.by_name, c.seed_key)
        {:ok, raw_tx} = Mutators.apply_case(c, seed_map)
        {res, no, nt} = N2CClient.submit_both(o, t, 6, raw_tx, 15_000)
        acc = record_result(acc, c.name, c.seed_key, raw_tx, res, d.repros_dir, %{})

        {next_ss, rotated?} =
          maybe_rotate_seed_lane(ss, c.seed_key, res.oracle_outcome, res.tonic_outcome)

        acc =
          acc
          |> then(&if(rotated?, do: %{&1 | rotated_lanes: &1.rotated_lanes + 1}, else: &1))
          |> then(&bump_accepted_counter(&1, res))

        {acc, no, nt, next_ss, d}
      end)

    {acc2, oc, tc, ss2, devnet} =
      if acc1.accepted_since_reset > 0 do
        {no, nt, nd, nss} = reset_frozen_for_fresh_lanes(oc, tc, devnet)

        {%{acc1 | mempool_resets: acc1.mempool_resets + 1, accepted_since_reset: 0}, no, nt, nss,
         nd}
      else
        {acc1, oc, tc, ss1, devnet}
      end

    rand0 = :rand.seed(:exsss, {seed + 777, 31, 127})

    {stats, final_o, final_t, final_ss, final_devnet, _} =
      Enum.reduce(1..sem_iters, {acc2, oc, tc, ss2, devnet, rand0}, fn idx,
                                                                       {acc, o, t, ss, d, r} ->
        {o, t, ss, d, acc} = maybe_reset_sem_mempool(o, t, ss, d, acc)
        {c, raw_tx, r_next} = Mutators.random_semantic_case(ss, d, r)
        {res, no, nt} = N2CClient.submit_both(o, t, 6, raw_tx, 15_000)

        acc =
          record_result(acc, "#{c.name}##{idx}", c.seed_key, raw_tx, res, d.repros_dir, %{
            op: c.op
          })

        {next_ss, rotated?} =
          maybe_rotate_seed_lane(ss, c.seed_key, res.oracle_outcome, res.tonic_outcome)

        acc =
          acc
          |> then(&if(rotated?, do: %{&1 | rotated_lanes: &1.rotated_lanes + 1}, else: &1))
          |> then(&bump_accepted_counter(&1, res))

        {acc, no, nt, next_ss, d, r_next}
      end)

    {finalize_stats(stats), final_o, final_t, final_ss, final_devnet}
  end

  defp bump_accepted_counter(acc, %{oracle_outcome: o, tonic_outcome: t})
       when o == :accept or t == :accept do
    %{acc | accepted_since_reset: acc.accepted_since_reset + 1}
  end

  defp bump_accepted_counter(acc, _), do: acc

  defp maybe_reset_sem_mempool(oc, tc, ss, devnet, acc) do
    if length(ss.spare_lanes) < 6 or acc.accepted_since_reset >= 40 do
      {no, nt, nd, nss} = reset_frozen_for_fresh_lanes(oc, tc, devnet)
      {no, nt, nss, nd, %{acc | mempool_resets: acc.mempool_resets + 1, accepted_since_reset: 0}}
    else
      {oc, tc, ss, devnet, acc}
    end
  end

  defp reset_frozen_for_fresh_lanes(oc, tc, devnet) do
    N2CClient.close(oc)
    N2CClient.close(tc)
    next_devnet = Devnet.reset_frozen_mempools!(devnet)
    no = N2CClient.new("oracle", next_devnet.cnode_sock, network_magic: Devnet.testnet_magic())
    nt = N2CClient.new("tonic", next_devnet.tonic_sock, network_magic: Devnet.testnet_magic())
    {no, nt, next_devnet, next_devnet.seeds}
  end

  defp run_chaos_suite(devnet, seeds_state, oracle_client, tonic_client, seed, chaos_iters) do
    IO.puts("Running Suite B (seeded chaos CBOR/AST fuzzer): #{chaos_iters} iterations...")
    rand0 = :rand.seed(:exsss, {seed, 17, 99})

    init = %{
      counts: %{},
      reason_pairs: %{},
      divergences: [],
      rotated_lanes: 0,
      mempool_resets: 0,
      accepted_since_reset: 0
    }

    {stats, final_o, final_t, final_seeds, final_devnet, _} =
      Enum.reduce(
        1..max(chaos_iters, 0)//1,
        {init, oracle_client, tonic_client, seeds_state, devnet, rand0},
        fn idx, {acc, oc, tc, ss, d, r} ->
          if chaos_iters == 0 do
            {acc, oc, tc, ss, d, r}
          else
            {oc, tc, ss, d, acc} = maybe_reset_sem_mempool(oc, tc, ss, d, acc)
            {c, raw_tx, r_next} = Mutators.random_chaos_case(ss, d, r)
            {res, next_o, next_t} = N2CClient.submit_both(oc, tc, 6, raw_tx, 15_000)

            {final_ops, min_raw, min_res, next_o, next_t} =
              if res.divergence? and length(c.ops) > 1 do
                shrink_chaos(
                  c.ops,
                  Map.fetch!(ss.by_name, c.seed_key),
                  d,
                  next_o,
                  next_t,
                  res.status,
                  raw_tx,
                  res
                )
              else
                {c.ops, raw_tx, res, next_o, next_t}
              end

            acc =
              record_result(
                acc,
                "#{c.name}##{idx}",
                c.seed_key,
                min_raw,
                min_res,
                d.repros_dir,
                %{
                  ops: inspect(final_ops)
                }
              )

            {next_ss, rotated?} =
              maybe_rotate_seed_lane(ss, c.seed_key, res.oracle_outcome, res.tonic_outcome)

            acc =
              acc
              |> then(&if(rotated?, do: %{&1 | rotated_lanes: &1.rotated_lanes + 1}, else: &1))
              |> then(&bump_accepted_counter(&1, res))

            {acc, next_o, next_t, next_ss, d, r_next}
          end
        end
      )

    {finalize_stats(stats), final_o, final_t, final_seeds, final_devnet}
  end

  defp shrink_chaos(ops, seed_map, devnet, oc, tc, target_status, best_raw, best_res) do
    Enum.reduce_while(0..(length(ops) - 1), {ops, best_raw, best_res, oc, tc}, fn drop_ix,
                                                                                  {cur_ops,
                                                                                   cur_raw,
                                                                                   cur_res, o_c,
                                                                                   t_c} ->
      if length(cur_ops) <= 1 do
        {:halt, {cur_ops, cur_raw, cur_res, o_c, t_c}}
      else
        cand_ops = List.delete_at(cur_ops, drop_ix)
        cand_raw = Mutators.apply_chaos_ops(cand_ops, seed_map, devnet)
        {cand_res, no, nt} = N2CClient.submit_both(o_c, t_c, 6, cand_raw, 15_000)

        if cand_res.status == target_status do
          {:halt,
           shrink_chaos(cand_ops, seed_map, devnet, no, nt, target_status, cand_raw, cand_res)}
        else
          {:cont, {cur_ops, cur_raw, cur_res, no, nt}}
        end
      end
    end)
  end

  defp run_live_forging_suite(devnet, seeds_state) do
    IO.puts("Running Suite C (live cross-forging mempool sequence wave)...")

    frozen_slot = Map.get(devnet.frozen_tip || %{}, "slot", 0)
    stability_window = get_in(devnet, [:era_history, :stability_window]) || 60

    near_forecast_limit? =
      case Consensus.SlotClock.unix_ms_to_slot(
             devnet.frozen_clock,
             System.system_time(:millisecond)
           ) do
        {:ok, cur_slot} -> cur_slot - frozen_slot >= div(stability_window, 2)
        _ -> true
      end

    if near_forecast_limit? do
      Devnet.stop!(devnet)
      live_dir = Path.join(devnet.work_dir, "live_c")
      live_devnet = Devnet.setup!(live_dir, lane_count: 60)

      try do
        live_stats = execute_live_forging_wave(live_devnet, live_devnet.seeds, devnet.repros_dir)
        {live_stats, devnet}
      after
        Devnet.stop!(live_devnet)
      end
    else
      live_stats = execute_live_forging_wave(devnet, seeds_state, devnet.repros_dir)
      {live_stats, devnet}
    end
  end

  defp execute_live_forging_wave(devnet, seeds_state, repros_dir) do
    devnet = Devnet.start_live_forging!(devnet)
    oc = N2CClient.new("oracle_live", devnet.cnode_sock, network_magic: Devnet.testnet_magic())
    tc = N2CClient.new("tonic_live", devnet.tonic_sock, network_magic: Devnet.testnet_magic())

    init = %{counts: %{}, reason_pairs: %{}, divergences: [], confirmed_txids: []}

    {stats, oc, tc, _} =
      case Map.get(seeds_state, :live_lanes, seeds_state.spare_lanes) do
        [{txin_a_str, lovelace_a}, {txin_b_str, lovelace_b}, {txin_chain_str, lovelace_chain} | _] ->
          plain_seed = Map.fetch!(seeds_state.by_name, :plain_ada)
          addr1_bytes = output_addr_bytes!(plain_seed.ast, 1)
          addr2_bytes = output_addr_bytes!(plain_seed.ast, 0)
          utxo1_seed = devnet.keys.utxo1_seed
          ast_a = swap_to_lane(plain_seed, txin_a_str, lovelace_a)
          {raw_a, txid_a} = CborMutator.encode_and_resign(ast_a, plain_seed.skey_seeds)
          txid_a_hex = Base.encode16(txid_a, case: :lower)

          ast_a_3elem = swap_to_lane(plain_seed, txin_b_str, lovelace_b)

          {raw_a_3elem, txid_b} =
            CborMutator.encode_and_resign(ast_a_3elem, plain_seed.skey_seeds, wire_mode: :three)

          txid_b_hex = Base.encode16(txid_b, case: :lower)

          {res1, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_a, 15_000)

          acc =
            record_result(
              init,
              "live_plain_4elem",
              :plain_ada,
              raw_a,
              res1,
              repros_dir,
              %{}
            )

          {res2, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_a_3elem, 15_000)

          acc =
            record_result(
              acc,
              "live_plain_3elem",
              :plain_ada,
              raw_a_3elem,
              res2,
              repros_dir,
              %{}
            )

          double_spend_ast = CborMutator.adjust_last_output_lovelace(ast_a, -100_000)
          {raw_ds, _} = CborMutator.encode_and_resign(double_spend_ast, plain_seed.skey_seeds)
          {res_ds, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_ds, 15_000)

          acc =
            record_result(
              acc,
              "live_mempool_double_spend",
              :plain_ada,
              raw_ds,
              res_ds,
              repros_dir,
              %{}
            )

          v3_seed = Map.fetch!(seeds_state.by_name, :plutus_v3_spend)
          {res_v3, oc, tc} = N2CClient.submit_both(oc, tc, 6, v3_seed.raw_tx, 15_000)

          acc =
            record_result(
              acc,
              "live_plutus_v3_spend",
              :plutus_v3_spend,
              v3_seed.raw_tx,
              res_v3,
              repros_dir,
              %{}
            )

          v2_seed = Map.fetch!(seeds_state.by_name, :plutus_v2_ref_spend)
          {res_v2, oc, tc} = N2CClient.submit_both(oc, tc, 6, v2_seed.raw_tx, 15_000)

          acc =
            record_result(
              acc,
              "live_plutus_v2_ref_spend",
              :plutus_v2_ref_spend,
              v2_seed.raw_tx,
              res_v2,
              repros_dir,
              %{}
            )

          chain_t = CborMutator.parse_txin_tuple(txin_chain_str)

          ast_lc_a =
            build_simple_chain_tx(
              plain_seed.ast,
              chain_t,
              addr1_bytes,
              lovelace_chain - 250_000,
              250_000
            )

          {raw_lc_a, txid_lc_a} = CborMutator.encode_and_resign(ast_lc_a, [utxo1_seed])
          txid_lc_a_hex = Base.encode16(txid_lc_a, case: :lower)
          {res_lc_a, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_lc_a, 15_000)

          acc =
            record_result(
              acc,
              "live_chain_tx_a",
              :plain_ada,
              raw_lc_a,
              res_lc_a,
              repros_dir,
              %{}
            )

          ast_lc_b =
            build_simple_chain_tx(
              plain_seed.ast,
              {txid_lc_a, 0},
              addr2_bytes,
              lovelace_chain - 500_000,
              250_000
            )

          {raw_lc_b, txid_lc_b} = CborMutator.encode_and_resign(ast_lc_b, [utxo1_seed])
          txid_lc_b_hex = Base.encode16(txid_lc_b, case: :lower)
          {res_lc_b, oc, tc} = N2CClient.submit_both(oc, tc, 6, raw_lc_b, 15_000)

          acc =
            record_result(
              acc,
              "live_chain_tx_b",
              :plain_ada,
              raw_lc_b,
              res_lc_b,
              repros_dir,
              %{}
            )

          confirmed =
            Enum.filter(
              [
                {txid_a_hex, res1},
                {txid_b_hex, res2},
                {v3_seed.txid_hex, res_v3},
                {v2_seed.txid_hex, res_v2},
                {txid_lc_a_hex, res_lc_a},
                {txid_lc_b_hex, res_lc_b}
              ],
              fn {_, r} -> r.status == :both_accept end
            )
            |> Enum.map(&elem(&1, 0))

          wait_confirm_ids =
            if res_lc_b.status == :both_accept do
              Enum.reject(confirmed, &(&1 == txid_lc_a_hex))
            else
              confirmed
            end

          Enum.each(wait_confirm_ids, fn txid ->
            Devnet.wait_tx_confirmed!(devnet.cli_bin, devnet.cnode_sock, txid, 45_000)
            Devnet.wait_tx_confirmed!(devnet.cli_bin, devnet.tonic_sock, txid, 45_000)
          end)

          wait_tip = wait_for_equal_tip!(devnet, 30_000)

          metrics =
            case Devnet.fetch_tonic_metrics(devnet.tonic_metrics_port) do
              {:ok, m} -> m
              _ -> %{}
            end

          {%{finalize_stats(acc) | confirmed_txids: confirmed}
           |> Map.put(:final_live_tip, wait_tip)
           |> Map.put(
             :tonic_blocks_rejected_total,
             Map.get(metrics, "tonic_blocks_rejected_total", -1)
           )
           |> Map.put(
             :tonic_blocks_forged_total,
             Map.get(metrics, "tonic_forge_blocks_forged_total", 0)
           ), oc, tc, nil}

        _ ->
          {%{
             finalize_stats(init)
             | confirmed_txids: []
           }
           |> Map.put(:tonic_blocks_forged_total, 0)
           |> Map.put(:tonic_blocks_rejected_total, 0), oc, tc, nil}
      end

    N2CClient.close(oc)
    N2CClient.close(tc)
    stats
  end

  def swap_to_lane(seed_map, new_txin_str, new_lovelace) do
    {old_txin_str, old_lovelace} = seed_map.primary_lane
    old_t = CborMutator.parse_txin_tuple(old_txin_str)
    new_t = CborMutator.parse_txin_tuple(new_txin_str)
    CborMutator.swap_input_utxo(seed_map.ast, old_t, new_t, new_lovelace, old_lovelace)
  end

  defp maybe_rotate_seed_lane(ss, seed_key, o_outcome, t_outcome)
       when o_outcome == :accept or t_outcome == :accept do
    seed_map = Map.fetch!(ss.by_name, seed_key)

    case {seed_key, ss.spare_lanes} do
      {k, [{new_txin_str, new_lovelace} | rest]}
      when k in [
             :plain_ada,
             :plain_with_metadata,
             :plutus_v3_mint,
             :conway_reg_cert,
             :conway_treasury_donation,
             :gov_proposal_info,
             :gov_vote_drep_yes,
             :gov_vote_spo_yes
           ] ->
        next_ast = swap_to_lane(seed_map, new_txin_str, new_lovelace)
        next_seed = %{seed_map | ast: next_ast, primary_lane: {new_txin_str, new_lovelace}}
        {%{ss | spare_lanes: rest, by_name: Map.put(ss.by_name, k, next_seed)}, true}

      _ ->
        {ss, false}
    end
  end

  defp maybe_rotate_seed_lane(ss, _seed_key, _o, _t), do: {ss, false}

  def record_result(acc, name, seed_key, raw_tx, res, repros_dir, extra) do
    status_str = Atom.to_string(res.status)
    counts = Map.update(acc.counts, status_str, 1, &(&1 + 1))

    pair_key = "#{res.oracle_reason} ||| #{res.tonic_reason}"

    reason_pairs =
      Map.update(
        acc.reason_pairs,
        pair_key,
        %{oracle_reason: res.oracle_reason, tonic_reason: res.tonic_reason, count: 1},
        fn e -> %{e | count: e.count + 1} end
      )

    divergences =
      if res.divergence? do
        entry =
          Map.merge(
            %{
              name: name,
              seed_key: Atom.to_string(seed_key),
              status: status_str,
              byte_size: byte_size(raw_tx),
              hex: Base.encode16(raw_tx, case: :lower),
              oracle_outcome: Atom.to_string(res.oracle_outcome),
              oracle_reason: res.oracle_reason,
              oracle_detail: res.oracle_detail,
              tonic_outcome: Atom.to_string(res.tonic_outcome),
              tonic_reason: res.tonic_reason,
              tonic_detail: res.tonic_detail
            },
            extra
          )

        raw_dir = save_repro!(repros_dir, entry, extra)
        [Map.put(entry, :repro_bundle_dir, raw_dir) | acc.divergences]
      else
        acc.divergences
      end

    %{acc | counts: counts, reason_pairs: reason_pairs, divergences: divergences}
  end

  defp save_repro!(repros_dir, entry, extra) do
    safe_name =
      entry.name
      |> String.replace(~r/[^a-zA-Z0-9_-]+/, "_")
      |> String.slice(0, 64)

    raw_bytes = Base.decode16!(entry.hex, case: :mixed)
    dir = Path.join(repros_dir, "#{entry.status}_#{safe_name}")
    File.mkdir_p!(dir)
    File.write!(Path.join(dir, "tx.cbor"), raw_bytes)
    File.write!(Path.join(dir, "meta.json"), JSON.encode!(entry))

    suite = Map.get(extra, :suite, "fuzz_tx")
    genesis_dir = Path.join(Path.dirname(repros_dir), "genesis")

    repro_cmd =
      case suite do
        "fuzz_plutus" -> "nix develop --command mix conformance.fuzz_plutus"
        "fuzz_soak" -> "nix develop --command mix conformance.fuzz_soak"
        _ -> "nix develop --command mix conformance.fuzz_tx"
      end

    ReproBundle.dump!(
      suite: suite,
      case_name: entry.name,
      input_cbor: raw_bytes,
      genesis_dir: genesis_dir,
      cnode_result: %{
        outcome: entry.oracle_outcome,
        reason: entry.oracle_reason,
        detail: entry.oracle_detail
      },
      tonic_result: %{
        outcome: entry.tonic_outcome,
        reason: entry.tonic_reason,
        detail: entry.tonic_detail
      },
      repro_command: repro_cmd
    )
  end

  def finalize_stats(stats) do
    top =
      stats.reason_pairs
      |> Map.values()
      |> Enum.sort_by(& &1.count, :desc)
      |> Enum.take(40)

    %{stats | divergences: Enum.reverse(stats.divergences)}
    |> Map.put(:top_reason_pairs, top)
    |> Map.delete(:reason_pairs)
  end

  def wait_for_equal_tip!(devnet, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_equal_tip(devnet, deadline)
  end

  defp do_wait_equal_tip(devnet, deadline) do
    ctip = Devnet.query_tip!(devnet.cli_bin, devnet.cnode_sock)
    ttip = Devnet.query_tip!(devnet.cli_bin, devnet.tonic_sock)

    if ctip["hash"] == ttip["hash"] and ctip["block"] == ttip["block"] do
      ctip
    else
      if System.monotonic_time(:millisecond) > deadline do
        Mix.raise("Live tips diverged/timed out: oracle=#{inspect(ctip)} tonic=#{inspect(ttip)}")
      else
        Process.sleep(400)
        do_wait_equal_tip(devnet, deadline)
      end
    end
  end

  defp print_scoreboard(report, report_path) do
    IO.puts("\n=== DIFFERENTIAL FUZZ SCOREBOARD ===")

    IO.puts(
      "Seed: #{report.seed} | Frozen tip: block=#{report.frozen_tip["block"]} slot=#{report.frozen_tip["slot"]}"
    )

    IO.puts(
      "Suite A (Boundary): #{inspect(report.suite_a_boundary.counts)} (divergences=#{length(report.suite_a_boundary.divergences)})"
    )

    IO.puts(
      "Suite A2 (Deep):    #{inspect(report.suite_a2_deep.counts)} (divergences=#{length(report.suite_a2_deep.divergences)})"
    )

    IO.puts(
      "Suite A3 (Crypto):  #{inspect(report.suite_a3_wire_crypto.counts)} (divergences=#{length(report.suite_a3_wire_crypto.divergences)})"
    )

    IO.puts(
      "Suite A4 (Ledger):  #{inspect(report.suite_a4_ledger_gov.counts)} (divergences=#{length(report.suite_a4_ledger_gov.divergences)})"
    )

    IO.puts(
      "Suite D (Chain):    #{inspect(report.suite_d_chaining.counts)} (divergences=#{length(report.suite_d_chaining.divergences)})"
    )

    if Map.get(report.suite_e_semantic, :skipped) do
      IO.puts("Suite E (Semantic): skipped")
    else
      IO.puts(
        "Suite E (Semantic): #{inspect(report.suite_e_semantic.counts)} (divergences=#{length(report.suite_e_semantic.divergences)})"
      )
    end

    IO.puts(
      "Suite B (Chaos):    #{inspect(report.suite_b_chaos.counts)} (divergences=#{length(report.suite_b_chaos.divergences)})"
    )

    if Map.get(report.suite_c_live_forging, :skipped) do
      IO.puts("Suite C (Live):     skipped")
    else
      IO.puts(
        "Suite C (Live):     #{inspect(report.suite_c_live_forging.counts)} (divergences=#{length(report.suite_c_live_forging.divergences)}, confirmed=#{inspect(report.suite_c_live_forging.confirmed_txids)}, tonic_forged=#{report.suite_c_live_forging.tonic_blocks_forged_total}, tonic_rejected=#{report.suite_c_live_forging.tonic_blocks_rejected_total})"
      )
    end

    IO.puts("TOTAL DIVERGENCES: #{report.total_divergences}")
    IO.puts("Report: #{report_path}")
  end
end
