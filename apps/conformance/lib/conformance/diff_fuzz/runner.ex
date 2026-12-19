defmodule Conformance.DiffFuzz.Runner do
  alias Conformance.DiffFuzz.{CborMutator, Devnet, Mutators, N2CClient}

  def run(opts \\ []) do
    seed = Keyword.get(opts, :seed, 20_261_219)
    chaos_iters = Keyword.get(opts, :chaos_iterations, 300)
    skip_live? = Keyword.get(opts, :skip_live_phase, false)
    keep_work_dir_opt = Keyword.get(opts, :keep_work_dir, nil)

    work_dir =
      Keyword.get(opts, :work_dir) ||
        "data/fuzz-tx/run_#{System.system_time(:second)}"

    work_dir = Path.expand(work_dir)

    IO.puts("Booting Conway differential fuzzing devnet in #{work_dir} (seed=#{seed})...")
    devnet = Devnet.setup!(work_dir)

    try do
      {devnet, frozen_tip} = Devnet.freeze!(devnet)

      IO.puts(
        "Devnet frozen at identical tip: block=#{frozen_tip["block"]} slot=#{frozen_tip["slot"]} hash=#{frozen_tip["hash"]}"
      )

      oracle_client =
        N2CClient.new("oracle", devnet.cnode_sock, network_magic: Devnet.testnet_magic())

      tonic_client =
        N2CClient.new("tonic", devnet.tonic_sock, network_magic: Devnet.testnet_magic())

      seeds_state = devnet.seeds

      {suite_a_stats, oracle_client, tonic_client, seeds_state} =
        run_boundary_suite(devnet, seeds_state, oracle_client, tonic_client)

      {suite_b_stats, oracle_client, tonic_client, seeds_state} =
        run_chaos_suite(devnet, seeds_state, oracle_client, tonic_client, seed, chaos_iters)

      N2CClient.close(oracle_client)
      N2CClient.close(tonic_client)

      {live_stats, devnet} =
        if skip_live? do
          {%{skipped: true, divergences: [], counts: %{}}, devnet}
        else
          run_live_forging_suite(devnet, seeds_state)
        end

      total_divergences =
        length(suite_a_stats.divergences) +
          length(suite_b_stats.divergences) +
          length(live_stats.divergences)

      report = %{
        seed: seed,
        chaos_iterations: chaos_iters,
        frozen_tip: frozen_tip,
        suite_a_boundary: suite_a_stats,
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

      report
    after
      Devnet.stop!(devnet)
    end
  end

  defp run_boundary_suite(devnet, seeds_state, oracle_client, tonic_client) do
    cases = Mutators.boundary_cases(seeds_state, devnet)
    IO.puts("Running Suite A (boundary cliffs): #{length(cases)} cases...")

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

  defp run_chaos_suite(devnet, seeds_state, oracle_client, tonic_client, seed, chaos_iters) do
    IO.puts("Running Suite B (seeded chaos CBOR/AST fuzzer): #{chaos_iters} iterations...")
    rand0 = :rand.seed(:exsss, {seed, 17, 99})
    init = %{counts: %{}, reason_pairs: %{}, divergences: [], rotated_lanes: 0}

    {stats, final_o, final_t, final_seeds, _} =
      Enum.reduce(
        1..max(chaos_iters, 0)//1,
        {init, oracle_client, tonic_client, seeds_state, rand0},
        fn idx, {acc, oc, tc, ss, r} ->
          if chaos_iters == 0 do
            {acc, oc, tc, ss, r}
          else
            {c, raw_tx, r_next} = Mutators.random_chaos_case(ss, devnet, r)
            {res, next_o, next_t} = N2CClient.submit_both(oc, tc, 6, raw_tx, 15_000)

            {final_ops, min_raw, min_res, next_o, next_t} =
              if res.divergence? and length(c.ops) > 1 do
                shrink_chaos(
                  c.ops,
                  Map.fetch!(ss.by_name, c.seed_key),
                  devnet,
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
                devnet.repros_dir,
                %{
                  ops: inspect(final_ops)
                }
              )

            {next_ss, rotated?} =
              maybe_rotate_seed_lane(ss, c.seed_key, res.oracle_outcome, res.tonic_outcome)

            acc = if rotated?, do: %{acc | rotated_lanes: acc.rotated_lanes + 1}, else: acc
            {acc, next_o, next_t, next_ss, r_next}
          end
        end
      )

    {finalize_stats(stats), final_o, final_t, final_seeds}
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
    devnet = Devnet.start_live_forging!(devnet)
    oc = N2CClient.new("oracle_live", devnet.cnode_sock, network_magic: Devnet.testnet_magic())
    tc = N2CClient.new("tonic_live", devnet.tonic_sock, network_magic: Devnet.testnet_magic())

    init = %{counts: %{}, reason_pairs: %{}, divergences: [], confirmed_txids: []}

    {stats, oc, tc, _} =
      case Map.get(seeds_state, :live_lanes, seeds_state.spare_lanes) do
        [{txin_a_str, lovelace_a}, {txin_b_str, lovelace_b} | _] ->
          plain_seed = Map.fetch!(seeds_state.by_name, :plain_ada)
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
              devnet.repros_dir,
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
              devnet.repros_dir,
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
              devnet.repros_dir,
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
              devnet.repros_dir,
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
              devnet.repros_dir,
              %{}
            )

          confirmed =
            Enum.filter(
              [
                {txid_a_hex, res1},
                {txid_b_hex, res2},
                {v3_seed.txid_hex, res_v3},
                {v2_seed.txid_hex, res_v2}
              ],
              fn {_, r} -> r.status == :both_accept end
            )
            |> Enum.map(&elem(&1, 0))

          Enum.each(confirmed, fn txid ->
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
    {stats, devnet}
  end

  defp swap_to_lane(seed_map, new_txin_str, new_lovelace) do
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
             :conway_treasury_donation
           ] ->
        next_ast = swap_to_lane(seed_map, new_txin_str, new_lovelace)
        next_seed = %{seed_map | ast: next_ast, primary_lane: {new_txin_str, new_lovelace}}
        {%{ss | spare_lanes: rest, by_name: Map.put(ss.by_name, k, next_seed)}, true}

      _ ->
        {ss, false}
    end
  end

  defp maybe_rotate_seed_lane(ss, _seed_key, _o, _t), do: {ss, false}

  defp record_result(acc, name, seed_key, raw_tx, res, repros_dir, extra) do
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

        save_repro!(repros_dir, entry)
        [entry | acc.divergences]
      else
        acc.divergences
      end

    %{acc | counts: counts, reason_pairs: reason_pairs, divergences: divergences}
  end

  defp save_repro!(repros_dir, entry) do
    safe_name =
      entry.name
      |> String.replace(~r/[^a-zA-Z0-9_-]+/, "_")
      |> String.slice(0, 64)

    dir = Path.join(repros_dir, "#{entry.status}_#{safe_name}")
    File.mkdir_p!(dir)
    File.write!(Path.join(dir, "tx.cbor"), Base.decode16!(entry.hex, case: :mixed))
    File.write!(Path.join(dir, "meta.json"), JSON.encode!(entry))
  end

  defp finalize_stats(stats) do
    top =
      stats.reason_pairs
      |> Map.values()
      |> Enum.sort_by(& &1.count, :desc)
      |> Enum.take(40)

    %{stats | divergences: Enum.reverse(stats.divergences)}
    |> Map.put(:top_reason_pairs, top)
    |> Map.delete(:reason_pairs)
  end

  defp wait_for_equal_tip!(devnet, timeout_ms) do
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
