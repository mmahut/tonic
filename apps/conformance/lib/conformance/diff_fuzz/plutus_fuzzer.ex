defmodule Conformance.DiffFuzz.PlutusFuzzer do
  alias Conformance.DiffFuzz.{CborMutator, Devnet, N2CClient, PlutusProbes, Runner}
  alias Plutus.{Flat, Syntax}

  def run(opts \\ []) do
    seed = Keyword.get(opts, :seed, 20_261_219)
    iterations = Keyword.get(opts, :iterations, 250)
    skip_tight? = Keyword.get(opts, :skip_tight_budget, false)
    keep_work_dir_opt = Keyword.get(opts, :keep_work_dir, nil)

    work_dir =
      Keyword.get(opts, :work_dir) ||
        "data/fuzz-plutus/run_#{System.system_time(:second)}"

    work_dir = Path.expand(work_dir)

    IO.puts(
      "Booting Plutus CEK/builtins differential fuzzing devnet in #{work_dir} (seed=#{seed}, iterations=#{iterations}, tight_budget=#{not skip_tight?})..."
    )

    devnet = Devnet.setup!(work_dir, lane_count: 140)

    try do
      {devnet, frozen_tip} = Devnet.freeze!(devnet)
      devnet = Devnet.enrich_frozen_seeds!(devnet)

      IO.puts(
        "Devnet frozen at identical tip: block=#{frozen_tip["block"]} slot=#{frozen_tip["slot"]} hash=#{frozen_tip["hash"]}"
      )

      oc =
        N2CClient.new("oracle_plutus", devnet.cnode_sock, network_magic: Devnet.testnet_magic())

      tc = N2CClient.new("tonic_plutus", devnet.tonic_sock, network_magic: Devnet.testnet_magic())

      base_lanes = devnet.seeds.spare_lanes

      st0 = %{
        devnet: devnet,
        oc: oc,
        tc: tc,
        all_lanes: base_lanes,
        avail_lanes: base_lanes,
        accepted_since_reset: 0,
        mempool_resets: 0,
        stats: %{counts: %{}, reason_pairs: %{}, divergences: []},
        corpus_count: 0,
        random_count: 0,
        budget_probes: 0
      }

      corpus = deterministic_corpus()
      IO.puts("Running Plutus deterministic corpus: #{length(corpus)} cases...")

      st1 =
        Enum.reduce(corpus, st0, fn spec, acc ->
          acc = run_plutus_spec(acc, spec, not skip_tight?)
          %{acc | corpus_count: acc.corpus_count + 1}
        end)

      IO.puts("Running Plutus PRNG UPLC fuzzing: #{iterations} cases...")
      prng_seed = :rand.seed(:exsss, {seed, seed + 17, seed + 4099})

      {st2, _} =
        if iterations <= 0 do
          {st1, prng_seed}
        else
          Enum.reduce(1..iterations, {st1, prng_seed}, fn idx, {acc, rng} ->
            {spec, next_rng} = random_uplc_case(idx, rng)
            tight? = not skip_tight? and rem(idx, 5) == 0
            acc = run_plutus_spec(acc, spec, tight?)
            {%{acc | random_count: acc.random_count + 1}, next_rng}
          end)
        end

      N2CClient.close(st2.oc)
      N2CClient.close(st2.tc)

      final_stats = finalize_plutus_stats(st2.stats)
      total_divergences = length(final_stats.divergences)

      report = %{
        seed: seed,
        iterations: iterations,
        skip_tight_budget: skip_tight?,
        frozen_tip: frozen_tip,
        corpus_cases: st2.corpus_count,
        random_cases: st2.random_count,
        budget_edge_probes: st2.budget_probes,
        mempool_resets: st2.mempool_resets,
        summary: final_stats,
        total_divergences: total_divergences,
        generated_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
      }

      report_path = Path.join(work_dir, "plutus_fuzz_report.json")
      File.write!(report_path, JSON.encode!(report))
      print_scoreboard(report, report_path)

      keep? =
        case keep_work_dir_opt do
          nil -> total_divergences > 0
          val -> val
        end

      Devnet.stop!(st2.devnet)

      if not keep? do
        File.rm_rf(work_dir)
      end

      if total_divergences == 0 and Map.get(final_stats.counts, "both_disconnect", 0) > 0 do
        Mix.raise(
          "Plutus fuzzer encountered both_disconnect (#{final_stats.counts["both_disconnect"]}) — mempool or connection failure"
        )
      end

      if total_divergences == 0 and Map.get(final_stats.counts, "both_accept", 0) == 0 do
        Mix.raise("Plutus fuzzer accepted 0 transactions — invalid test setup")
      end

      if total_divergences == 0 and not skip_tight? and report.budget_edge_probes == 0 do
        Mix.raise("Plutus fuzzer ran 0 ExUnits budget edge probes — inspection failed")
      end

      report
    after
      Devnet.stop!(devnet)
    end
  end

  defp run_plutus_spec(st, spec, check_tight?) do
    st = maybe_reset_mempool(st)
    [lane | rest_lanes] = st.avail_lanes
    devnet = st.devnet

    {:ok, compiled} = compile_spec(spec)

    {generous_raw, _} =
      build_mint_tx_for_script(
        devnet,
        spec.plutus_v,
        compiled.script_bytes,
        lane,
        {2_000_000, 1_000_000_000}
      )

    tonic_eval =
      case spec.expect do
        :pass ->
          case inspect_single_tx(generous_raw, devnet) do
            {:ok, %{passed?: true, spent_mem: mem, spent_steps: steps}} ->
              {:pass, mem, steps}

            other ->
              {:eval_error, other}
          end

        :fail ->
          :fail_expected
      end

    case {spec.expect, tonic_eval} do
      {:pass, {:pass, mem, steps}} ->
        {exact_raw, _} =
          build_mint_tx_for_script(
            devnet,
            spec.plutus_v,
            compiled.script_bytes,
            lane,
            {mem, steps}
          )

        {st_exact, accepted?} =
          submit_and_record(st, spec.name <> "_exact", spec.plutus_v, exact_raw, %{
            budget: "exact",
            mem: mem,
            steps: steps
          })

        st_after_lane =
          if accepted? do
            %{
              st_exact
              | avail_lanes: rest_lanes,
                accepted_since_reset: st_exact.accepted_since_reset + 1
            }
          else
            st_exact
          end

        if check_tight? do
          st_mem =
            if mem > 0 do
              st_m_prep = ensure_one_lane(st_after_lane)
              [lane_m | _] = st_m_prep.avail_lanes

              {minus_mem_raw, _} =
                build_mint_tx_for_script(
                  st_m_prep.devnet,
                  spec.plutus_v,
                  compiled.script_bytes,
                  lane_m,
                  {mem - 1, steps}
                )

              {st_m2, acc_m?} =
                submit_and_record(
                  st_m_prep,
                  spec.name <> "_mem_minus_1",
                  spec.plutus_v,
                  minus_mem_raw,
                  %{
                    budget: "mem-1",
                    mem: mem - 1,
                    steps: steps
                  }
                )

              st_m2 = %{st_m2 | budget_probes: st_m2.budget_probes + 1}
              if acc_m?, do: consume_head_lane(st_m2), else: st_m2
            else
              st_after_lane
            end

          if steps > 0 do
            st_s_prep = ensure_one_lane(st_mem)
            [lane_s | _] = st_s_prep.avail_lanes

            {minus_step_raw, _} =
              build_mint_tx_for_script(
                st_s_prep.devnet,
                spec.plutus_v,
                compiled.script_bytes,
                lane_s,
                {mem, steps - 1}
              )

            {st_s2, acc_s?} =
              submit_and_record(
                st_s_prep,
                spec.name <> "_steps_minus_1",
                spec.plutus_v,
                minus_step_raw,
                %{
                  budget: "steps-1",
                  mem: mem,
                  steps: steps - 1
                }
              )

            st_s2 = %{st_s2 | budget_probes: st_s2.budget_probes + 1}
            if acc_s?, do: consume_head_lane(st_s2), else: st_s2
          else
            st_mem
          end
        else
          st_after_lane
        end

      _ ->
        {st_next, accepted?} =
          submit_and_record(st, spec.name, spec.plutus_v, generous_raw, %{
            expect: Atom.to_string(spec.expect)
          })

        if accepted? do
          %{
            st_next
            | avail_lanes: rest_lanes,
              accepted_since_reset: st_next.accepted_since_reset + 1
          }
        else
          st_next
        end
    end
  end

  defp ensure_one_lane(st) do
    if length(st.avail_lanes) < 3 or st.accepted_since_reset >= 40 do
      maybe_reset_mempool(st)
    else
      st
    end
  end

  defp consume_head_lane(%{avail_lanes: [_ | rest]} = st) do
    %{st | avail_lanes: rest, accepted_since_reset: st.accepted_since_reset + 1}
  end

  defp maybe_reset_mempool(st) do
    if length(st.avail_lanes) < 5 or st.accepted_since_reset >= 40 do
      N2CClient.close(st.oc)
      N2CClient.close(st.tc)
      next_devnet = Devnet.reset_frozen_mempools!(st.devnet)

      oc =
        N2CClient.new("oracle_plutus", next_devnet.cnode_sock,
          network_magic: Devnet.testnet_magic()
        )

      tc =
        N2CClient.new("tonic_plutus", next_devnet.tonic_sock,
          network_magic: Devnet.testnet_magic()
        )

      %{
        st
        | devnet: next_devnet,
          oc: oc,
          tc: tc,
          avail_lanes: st.all_lanes,
          accepted_since_reset: 0,
          mempool_resets: st.mempool_resets + 1
      }
    else
      st
    end
  end

  defp submit_and_record(st, name, plutus_v, raw_tx, extra) do
    {res, next_o, next_t} = N2CClient.submit_both(st.oc, st.tc, 6, raw_tx, 15_000)

    next_stats =
      Runner.record_result(
        st.stats,
        name,
        plutus_v,
        raw_tx,
        res,
        st.devnet.repros_dir,
        Map.put(extra, :suite, "fuzz_plutus")
      )

    accepted? = res.oracle_outcome == :accept or res.tonic_outcome == :accept
    {%{st | oc: next_o, tc: next_t, stats: next_stats}, accepted?}
  end

  defp inspect_single_tx(raw_tx, devnet) do
    case PlutusProbes.inspect_raw_tx!(
           raw_tx,
           devnet.frozen_ledger_state,
           devnet.frozen_clock,
           devnet.era_history,
           devnet.frozen_tip["slot"]
         ) do
      [first | _] -> {:ok, first}
      other -> {:error, other}
    end
  end

  def compile_spec(spec) do
    parse_opts = [
      plutus_version: spec.plutus_v,
      protocol_version: Map.get(spec, :compile_pv, 10),
      check_builtins: Map.get(spec, :check_builtins, true),
      check_program_version: Map.get(spec, :check_program_version, true)
    ]

    with {:ok, prog} <- Syntax.parse(spec.src, parse_opts),
         {:ok, flat} <- Flat.encode(prog) do
      script_bytes = Cbor.encode({:bytes, flat})
      {:ok, %{program: prog, flat: flat, script_bytes: script_bytes}}
    end
  end

  def build_mint_tx_for_script(devnet, plutus_v, script_bytes, lane_tuple, {mem, steps}) do
    mint_seed = Map.fetch!(devnet.seeds.by_name, :plutus_v3_mint)
    old_pid = Base.decode16!(devnet.scripts.v3_mint_pid, case: :lower)
    new_pid = policy_hash(plutus_v, script_bytes)
    {lane_txin, lane_coin} = lane_tuple
    coll_pct = Map.get(devnet.pparams, :collateral_percentage) || 150

    ast0 = Runner.swap_to_lane(mint_seed, lane_txin, lane_coin)

    ast1 =
      ast0
      |> CborMutator.update_body_uint(9, fn term ->
        replace_policy_bytes(term, old_pid, new_pid)
      end)
      |> CborMutator.update_body_uint(1, fn term ->
        replace_policy_bytes(term, old_pid, new_pid)
      end)
      |> bump_fee_and_collateral(1_500_000, coll_pct)

    next_wits =
      ast1.wits
      |> CborMutator.delete_map_entry({:uint, 3})
      |> CborMutator.delete_map_entry({:uint, 6})
      |> CborMutator.delete_map_entry({:uint, 7})
      |> CborMutator.put_map_entry(
        {:uint, wit_key(plutus_v)},
        {:tag, 258, {:array, [{:bytes, script_bytes}]}}
      )

    ast2 =
      %{ast1 | wits: next_wits}
      |> PlutusProbes.update_redeemer_entry({1, 0}, {:uint, 0}, {mem, steps})

    CborMutator.encode_and_resign(
      ast2,
      mint_seed.skey_seeds,
      recompute_sdh: true,
      used_langs: [plutus_v],
      pparams: devnet.pparams
    )
  end

  defp policy_hash(:v1, script_bytes), do: Crypto.blake2b_224(<<1>> <> script_bytes)
  defp policy_hash(:v2, script_bytes), do: Crypto.blake2b_224(<<2>> <> script_bytes)
  defp policy_hash(:v3, script_bytes), do: Crypto.blake2b_224(<<3>> <> script_bytes)

  defp wit_key(:v1), do: 3
  defp wit_key(:v2), do: 6
  defp wit_key(:v3), do: 7

  defp replace_policy_bytes({:bytes, b}, old_pid, new_pid) when b == old_pid,
    do: {:bytes, new_pid}

  defp replace_policy_bytes({:array, xs}, old_pid, new_pid),
    do: {:array, Enum.map(xs, &replace_policy_bytes(&1, old_pid, new_pid))}

  defp replace_policy_bytes({:array_indef, xs}, old_pid, new_pid),
    do: {:array_indef, Enum.map(xs, &replace_policy_bytes(&1, old_pid, new_pid))}

  defp replace_policy_bytes({:map, kvs}, old_pid, new_pid),
    do:
      {:map,
       Enum.map(kvs, fn {k, v} ->
         {replace_policy_bytes(k, old_pid, new_pid), replace_policy_bytes(v, old_pid, new_pid)}
       end)}

  defp replace_policy_bytes({:tag, t, inner}, old_pid, new_pid),
    do: {:tag, t, replace_policy_bytes(inner, old_pid, new_pid)}

  defp replace_policy_bytes(other, _old_pid, _new_pid), do: other

  defp bump_fee_and_collateral(ast, target_fee, coll_pct) do
    {:uint, cur_fee} = CborMutator.get_body_uint(ast, 2)
    delta = target_fee - cur_fee

    ast1 =
      if delta <= 0 do
        ast
      else
        ast
        |> CborMutator.update_body_uint(2, fn _ -> {:uint, target_fee} end)
        |> CborMutator.update_body_uint(1, fn {:array, outputs} ->
          {updated_rev, _done?} =
            Enum.reduce(outputs, {[], false}, fn
              out, {acc, true} ->
                {[out | acc], true}

              {:map, kvs} = out, {acc, false} ->
                case List.keyfind(kvs, {:uint, 1}, 0) do
                  {{:uint, 1}, {:uint, coin}} when coin > delta + 1_500_000 ->
                    new_kvs =
                      List.keyreplace(kvs, {:uint, 1}, 0, {{:uint, 1}, {:uint, coin - delta}})

                    {[{:map, new_kvs} | acc], true}

                  _ ->
                    {[out | acc], false}
                end

              {:array, [addr, {:uint, coin}]}, {acc, false} when coin > delta + 1_500_000 ->
                {[{:array, [addr, {:uint, coin - delta}]} | acc], true}

              out, {acc, false} ->
                {[out | acc], false}
            end)

          {:array, Enum.reverse(updated_rev)}
        end)
      end

    case CborMutator.get_body_uint(ast1, 17) do
      {:uint, old_total_coll} ->
        new_total_coll = div(target_fee * coll_pct + 99, 100)
        coll_delta = old_total_coll - new_total_coll

        ast1
        |> CborMutator.update_body_uint(17, fn _ -> {:uint, new_total_coll} end)
        |> CborMutator.update_body_uint(16, fn ret_term ->
          CborMutator.adjust_output_lovelace(ret_term, coll_delta)
        end)

      _ ->
        ast1
    end
  end

  defp wrap_policy(:v3, body_unit_expr) do
    "(program 1.1.0 (lam ctx #{body_unit_expr}))"
  end

  defp wrap_policy(:v2, body_expr) do
    "(program 1.0.0 (lam r (lam ctx #{body_expr})))"
  end

  defp wrap_policy(:v1, body_expr) do
    "(program 1.0.0 (lam r (lam ctx #{body_expr})))"
  end

  defp assert_bool_unit(bool_expr) do
    "(force [ [ [ (force (builtin ifThenElse)) #{bool_expr} ] (delay (con unit ())) ] (delay (error)) ])"
  end

  defp int_eq(a, b), do: "[ [ (builtin equalsInteger) #{a} ] #{b} ]"
  defp bs_eq(a, b), do: "[ [ (builtin equalsByteString) #{a} ] #{b} ]"
  defp str_eq(a, b), do: "[ [ (builtin equalsString) #{a} ] #{b} ]"
  defp data_eq(a, b), do: "[ [ (builtin equalsData) #{a} ] #{b} ]"

  defp spec(name, plutus_v, expect, src, opts \\ []) do
    %{
      name: name,
      plutus_v: plutus_v,
      expect: expect,
      src: src,
      compile_pv: Keyword.get(opts, :compile_pv, 10),
      check_builtins: Keyword.get(opts, :check_builtins, true),
      check_program_version: Keyword.get(opts, :check_program_version, true)
    }
  end

  def deterministic_corpus do
    ed_seed = :binary.copy(<<0x42>>, 32)
    {:ok, ed_pk} = Crypto.ed25519_derive_public(ed_seed)
    ed_msg = "tonic-plutus-differential-msg"
    {:ok, ed_sig} = Crypto.ed25519_sign(ed_seed, ed_msg)
    ed_pk_hex = "#" <> Base.encode16(ed_pk, case: :lower)
    ed_msg_hex = "#" <> Base.encode16(ed_msg, case: :lower)
    ed_sig_hex = "#" <> Base.encode16(ed_sig, case: :lower)
    bad_sig_hex = "#" <> Base.encode16(:binary.copy(<<0x00>>, 64), case: :lower)

    big_a = "115792089237316195423570985008687907853269984665640564039457584007913129639935"
    big_b = "340282366920938463463374607431768211455"

    v3_unit = fn name, cond_expr ->
      spec(name, :v3, :pass, wrap_policy(:v3, assert_bool_unit(cond_expr)))
    end

    [
      spec("v3_non_unit_int_return_fail", :v3, :fail, wrap_policy(:v3, "(con integer 0)")),
      spec("v3_non_unit_bool_return_fail", :v3, :fail, wrap_policy(:v3, "(con bool True)")),
      spec("v2_int_return_pass", :v2, :pass, wrap_policy(:v2, "(con integer 42)")),
      spec("v1_bool_return_pass", :v1, :pass, wrap_policy(:v1, "(con bool True)")),
      spec("v3_explicit_error", :v3, :fail, wrap_policy(:v3, "(error)")),
      v3_unit.(
        "v3_div_pos_pos",
        int_eq(
          "[ [ (builtin divideInteger) (con integer 7) ] (con integer 3) ]",
          "(con integer 2)"
        )
      ),
      v3_unit.(
        "v3_div_pos_neg",
        int_eq(
          "[ [ (builtin divideInteger) (con integer 7) ] (con integer -3) ]",
          "(con integer -3)"
        )
      ),
      v3_unit.(
        "v3_div_neg_pos",
        int_eq(
          "[ [ (builtin divideInteger) (con integer -7) ] (con integer 3) ]",
          "(con integer -3)"
        )
      ),
      v3_unit.(
        "v3_div_neg_neg",
        int_eq(
          "[ [ (builtin divideInteger) (con integer -7) ] (con integer -3) ]",
          "(con integer 2)"
        )
      ),
      v3_unit.(
        "v3_quot_pos_neg",
        int_eq(
          "[ [ (builtin quotientInteger) (con integer 7) ] (con integer -3) ]",
          "(con integer -2)"
        )
      ),
      v3_unit.(
        "v3_quot_neg_pos",
        int_eq(
          "[ [ (builtin quotientInteger) (con integer -7) ] (con integer 3) ]",
          "(con integer -2)"
        )
      ),
      v3_unit.(
        "v3_mod_pos_neg",
        int_eq(
          "[ [ (builtin modInteger) (con integer 7) ] (con integer -3) ]",
          "(con integer -2)"
        )
      ),
      v3_unit.(
        "v3_mod_neg_pos",
        int_eq("[ [ (builtin modInteger) (con integer -7) ] (con integer 3) ]", "(con integer 2)")
      ),
      v3_unit.(
        "v3_rem_pos_neg",
        int_eq(
          "[ [ (builtin remainderInteger) (con integer 7) ] (con integer -3) ]",
          "(con integer 1)"
        )
      ),
      v3_unit.(
        "v3_rem_neg_pos",
        int_eq(
          "[ [ (builtin remainderInteger) (con integer -7) ] (con integer 3) ]",
          "(con integer -1)"
        )
      ),
      v3_unit.(
        "v3_exact_neg_div_mod",
        int_eq("[ [ (builtin modInteger) (con integer -9) ] (con integer 3) ]", "(con integer 0)")
      ),
      v3_unit.(
        "v3_bigint_add_sub_mul",
        int_eq(
          "[ [ (builtin multiplyInteger) [ [ (builtin subtractInteger) (con integer #{big_a}) ] (con integer #{big_b}) ] ] (con integer -1) ]",
          "[ [ (builtin subtractInteger) (con integer #{big_b}) ] (con integer #{big_a}) ]"
        )
      ),
      spec(
        "v3_div_zero_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq(
              "[ [ (builtin divideInteger) (con integer 7) ] (con integer 0) ]",
              "(con integer 0)"
            )
          )
        )
      ),
      spec(
        "v3_mod_zero_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq(
              "[ [ (builtin modInteger) (con integer 7) ] (con integer 0) ]",
              "(con integer 0)"
            )
          )
        )
      ),
      spec(
        "v3_quot_zero_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq(
              "[ [ (builtin quotientInteger) (con integer 7) ] (con integer 0) ]",
              "(con integer 0)"
            )
          )
        )
      ),
      spec(
        "v3_rem_zero_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq(
              "[ [ (builtin remainderInteger) (con integer 7) ] (con integer 0) ]",
              "(con integer 0)"
            )
          )
        )
      ),
      spec(
        "v2_cons_bs_256_wraps_pass",
        :v2,
        :pass,
        wrap_policy(
          :v2,
          assert_bool_unit(
            bs_eq(
              "[ [ (builtin consByteString) (con integer 256) ] (con bytestring #ab) ]",
              "(con bytestring #00ab)"
            )
          )
        )
      ),
      spec(
        "v2_cons_bs_neg1_wraps_pass",
        :v2,
        :pass,
        wrap_policy(
          :v2,
          assert_bool_unit(
            bs_eq(
              "[ [ (builtin consByteString) (con integer -1) ] (con bytestring #ab) ]",
              "(con bytestring #ffab)"
            )
          )
        )
      ),
      spec(
        "v3_cons_bs_256_strict_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            bs_eq(
              "[ [ (builtin consByteString) (con integer 256) ] (con bytestring #ab) ]",
              "(con bytestring #00ab)"
            )
          )
        )
      ),
      spec(
        "v3_cons_bs_neg1_strict_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            bs_eq(
              "[ [ (builtin consByteString) (con integer -1) ] (con bytestring #ab) ]",
              "(con bytestring #ffab)"
            )
          )
        )
      ),
      v3_unit.(
        "v3_cons_bs_boundary_255",
        bs_eq(
          "[ [ (builtin consByteString) (con integer 255) ] (con bytestring #) ]",
          "(con bytestring #ff)"
        )
      ),
      v3_unit.(
        "v3_slice_bs_neg_start",
        bs_eq(
          "[ [ [ (builtin sliceByteString) (con integer -2) ] (con integer 2) ] (con bytestring #010203) ]",
          "(con bytestring #0102)"
        )
      ),
      v3_unit.(
        "v3_slice_bs_len_overshoot",
        bs_eq(
          "[ [ [ (builtin sliceByteString) (con integer 1) ] (con integer 50) ] (con bytestring #010203) ]",
          "(con bytestring #0203)"
        )
      ),
      v3_unit.(
        "v3_slice_bs_start_past_end",
        bs_eq(
          "[ [ [ (builtin sliceByteString) (con integer 10) ] (con integer 3) ] (con bytestring #010203) ]",
          "(con bytestring #)"
        )
      ),
      v3_unit.(
        "v3_index_bs_valid",
        int_eq(
          "[ [ (builtin indexByteString) (con bytestring #10fe) ] (con integer 1) ]",
          "(con integer 254)"
        )
      ),
      spec(
        "v3_index_bs_oob_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq(
              "[ [ (builtin indexByteString) (con bytestring #10fe) ] (con integer 2) ]",
              "(con integer 0)"
            )
          )
        )
      ),
      spec(
        "v3_index_bs_neg_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq(
              "[ [ (builtin indexByteString) (con bytestring #10fe) ] (con integer -1) ]",
              "(con integer 0)"
            )
          )
        )
      ),
      v3_unit.(
        "v3_bs_append_and_lt",
        "[ [ [ (force (builtin ifThenElse)) [ [ (builtin lessThanByteString) (con bytestring #01) ] [ [ (builtin appendByteString) (con bytestring #01) ] (con bytestring #02) ] ] ] [ [ (builtin lessThanEqualsByteString) (con bytestring #ff) ] (con bytestring #ff) ] ] (con bool False) ]"
      ),
      v3_unit.(
        "v3_utf8_roundtrip_multibyte",
        str_eq(
          "[ (builtin decodeUtf8) [ (builtin encodeUtf8) (con string \"cardano-λ\") ] ]",
          "(con string \"cardano-λ\")"
        )
      ),
      spec(
        "v3_decode_utf8_invalid_ff_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            str_eq("[ (builtin decodeUtf8) (con bytestring #ff) ]", "(con string \"\")")
          )
        )
      ),
      spec(
        "v3_decode_utf8_truncated_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            str_eq("[ (builtin decodeUtf8) (con bytestring #f09f9a) ]", "(con string \"\")")
          )
        )
      ),
      spec(
        "v3_decode_utf8_overlong_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            str_eq("[ (builtin decodeUtf8) (con bytestring #c0af) ]", "(con string \"\")")
          )
        )
      ),
      v3_unit.(
        "v3_hashes_len_check",
        int_eq(
          "[ [ (builtin addInteger) [ (builtin lengthOfByteString) [ (builtin sha2_256) (con bytestring #616263) ] ] ] [ [ (builtin addInteger) [ (builtin lengthOfByteString) [ (builtin sha3_256) (con bytestring #616263) ] ] ] [ [ (builtin addInteger) [ (builtin lengthOfByteString) [ (builtin blake2b_256) (con bytestring #616263) ] ] ] [ [ (builtin addInteger) [ (builtin lengthOfByteString) [ (builtin blake2b_224) (con bytestring #616263) ] ] ] [ [ (builtin addInteger) [ (builtin lengthOfByteString) [ (builtin keccak_256) (con bytestring #616263) ] ] ] [ (builtin lengthOfByteString) [ (builtin ripemd_160) (con bytestring #616263) ] ] ] ] ] ] ]",
          "(con integer 176)"
        )
      ),
      v3_unit.(
        "v3_keccak_256_vector",
        bs_eq(
          "[ (builtin keccak_256) (con bytestring #) ]",
          "(con bytestring #c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470)"
        )
      ),
      v3_unit.(
        "v3_ripemd_160_vector",
        bs_eq(
          "[ (builtin ripemd_160) (con bytestring #) ]",
          "(con bytestring #9c1185a5c5e9fc54612808977ee8f548b2258d31)"
        )
      ),
      v3_unit.(
        "v3_ed25519_valid",
        "[ [ [ (builtin verifyEd25519Signature) (con bytestring #{ed_pk_hex}) ] (con bytestring #{ed_msg_hex}) ] (con bytestring #{ed_sig_hex}) ]"
      ),
      v3_unit.(
        "v3_ed25519_wrong_sig_returns_false",
        "[ (lam b [ [ (builtin equalsInteger) (force [ [ [ (force (builtin ifThenElse)) b ] (delay (con integer 1)) ] (delay (con integer 0)) ]) ] (con integer 0) ]) [ [ [ (builtin verifyEd25519Signature) (con bytestring #{ed_pk_hex}) ] (con bytestring #{ed_msg_hex}) ] (con bytestring #{bad_sig_hex}) ] ]"
      ),
      spec(
        "v3_ed25519_bad_key_len_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            "[ [ [ (builtin verifyEd25519Signature) (con bytestring #0001) ] (con bytestring #{ed_msg_hex}) ] (con bytestring #{ed_sig_hex}) ]"
          )
        )
      ),
      spec(
        "v3_ecdsa_bad_key_len_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            "[ [ [ (builtin verifyEcdsaSecp256k1Signature) (con bytestring #00) ] (con bytestring #{bad_sig_hex}) ] (con bytestring #{bad_sig_hex}) ]"
          )
        )
      ),
      spec(
        "v3_schnorr_bad_key_len_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            "[ [ [ (builtin verifySchnorrSecp256k1Signature) (con bytestring #00) ] (con bytestring #{ed_msg_hex}) ] (con bytestring #{bad_sig_hex}) ]"
          )
        )
      ),
      v3_unit.(
        "v3_serialise_data_nested",
        "[ [ (builtin equalsInteger) [ (builtin lengthOfByteString) [ (builtin serialiseData) (con data (Constr 1 [I -42, B #deadbeef, List [Map [(I 1, B #aa)]]])) ] ] ] [ (builtin lengthOfByteString) [ (builtin serialiseData) [ [ (builtin constrData) (con integer 1) ] [ [ (force (builtin mkCons)) [ (builtin iData) (con integer -42) ] ] [ [ (force (builtin mkCons)) [ (builtin bData) (con bytestring #deadbeef) ] ] [ [ (force (builtin mkCons)) [ (builtin listData) [ [ (force (builtin mkCons)) [ (builtin mapData) [ [ (force (builtin mkCons)) [ [ (builtin mkPairData) [ (builtin iData) (con integer 1) ] ] [ (builtin bData) (con bytestring #aa) ] ] ] [ (builtin mkNilPairData) (con unit ()) ] ] ] ] [ (builtin mkNilData) (con unit ()) ] ] ] ] [ (builtin mkNilData) (con unit ()) ] ] ] ] ] ] ] ]"
      ),
      v3_unit.(
        "v3_data_unbox_roundtrip",
        data_eq(
          "[ [ (builtin constrData) (con integer 2) ] [ [ (force (builtin mkCons)) [ (builtin iData) [ (builtin unIData) (con data (I 999)) ] ] ] [ [ (force (builtin mkCons)) [ (builtin bData) [ (builtin unBData) (con data (B #cafe)) ] ] ] [ (builtin mkNilData) (con unit ()) ] ] ] ]",
          "(con data (Constr 2 [I 999, B #cafe]))"
        )
      ),
      v3_unit.(
        "v3_choose_data_branch",
        int_eq(
          "(force [ [ [ [ [ [ (force (builtin chooseData)) (con data (Map [])) ] (delay (con integer 1)) ] (delay (con integer 2)) ] (delay (con integer 3)) ] (delay (con integer 4)) ] (delay (con integer 5)) ])",
          "(con integer 2)"
        )
      ),
      v3_unit.(
        "v3_pair_list_trace_unit",
        "[ [ (force (builtin trace)) (con string \"tonic-trace\") ] [ [ (builtin equalsInteger) [ (force (builtin fstPair)) (con (pair integer bool) (7, True)) ] ] [ (force (builtin headList)) [ (force (builtin tailList)) (con (list integer) [1, 7]) ] ] ] ]"
      ),
      spec(
        "v3_head_empty_list_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq("[ (force (builtin headList)) (con (list integer) []) ]", "(con integer 0)")
          )
        )
      ),
      spec(
        "v3_tail_empty_list_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            "[ (force (builtin nullList)) [ (force (builtin tailList)) (con (list integer) []) ] ]"
          )
        )
      ),
      v3_unit.(
        "v3_i2bs_be_auto",
        bs_eq(
          "[ [ [ (builtin integerToByteString) (con bool True) ] (con integer 0) ] (con integer 258) ]",
          "(con bytestring #0102)"
        )
      ),
      v3_unit.(
        "v3_i2bs_le_padded",
        bs_eq(
          "[ [ [ (builtin integerToByteString) (con bool False) ] (con integer 4) ] (con integer 258) ]",
          "(con bytestring #02010000)"
        )
      ),
      v3_unit.(
        "v3_i2bs_zero_zero",
        bs_eq(
          "[ [ [ (builtin integerToByteString) (con bool True) ] (con integer 0) ] (con integer 0) ]",
          "(con bytestring #)"
        )
      ),
      v3_unit.(
        "v3_bs2i_be_and_le",
        "[ [ [ (force (builtin ifThenElse)) [ [ (builtin equalsInteger) [ [ (builtin byteStringToInteger) (con bool True) ] (con bytestring #000102) ] ] (con integer 258) ] ] [ [ (builtin equalsInteger) [ [ (builtin byteStringToInteger) (con bool False) ] (con bytestring #020100) ] ] (con integer 258) ] ] (con bool False) ]"
      ),
      v2_int_spec(
        "v2_i2bs_bs2i_roundtrip",
        "[ [ (builtin byteStringToInteger) (con bool True) ] [ [ [ (builtin integerToByteString) (con bool True) ] (con integer 3) ] (con integer 65537) ] ]"
      ),
      spec(
        "v3_i2bs_negative_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            bs_eq(
              "[ [ [ (builtin integerToByteString) (con bool True) ] (con integer 4) ] (con integer -1) ]",
              "(con bytestring #)"
            )
          )
        )
      ),
      spec(
        "v3_i2bs_width_too_small_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            bs_eq(
              "[ [ [ (builtin integerToByteString) (con bool True) ] (con integer 1) ] (con integer 256) ]",
              "(con bytestring #)"
            )
          )
        )
      ),
      spec(
        "v3_i2bs_width_over_8192_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            bs_eq(
              "[ [ [ (builtin integerToByteString) (con bool True) ] (con integer 8193) ] (con integer 0) ]",
              "(con bytestring #)"
            )
          )
        )
      ),
      v3_unit.(
        "v3_and_bs_pad_false",
        bs_eq(
          "[ [ [ (builtin andByteString) (con bool False) ] (con bytestring #ff0f) ] (con bytestring #0f) ]",
          "(con bytestring #0f)"
        )
      ),
      v3_unit.(
        "v3_and_bs_pad_true",
        bs_eq(
          "[ [ [ (builtin andByteString) (con bool True) ] (con bytestring #ff0f) ] (con bytestring #0f) ]",
          "(con bytestring #0f0f)"
        )
      ),
      v3_unit.(
        "v3_or_bs_pad_false",
        bs_eq(
          "[ [ [ (builtin orByteString) (con bool False) ] (con bytestring #f001) ] (con bytestring #0f) ]",
          "(con bytestring #ff)"
        )
      ),
      v3_unit.(
        "v3_or_bs_pad_true",
        bs_eq(
          "[ [ [ (builtin orByteString) (con bool True) ] (con bytestring #f001) ] (con bytestring #0f) ]",
          "(con bytestring #ff01)"
        )
      ),
      v3_unit.(
        "v3_xor_bs_pad_true",
        bs_eq(
          "[ [ [ (builtin xorByteString) (con bool True) ] (con bytestring #ff00) ] (con bytestring #0f) ]",
          "(con bytestring #f000)"
        )
      ),
      v3_unit.(
        "v3_complement_bs",
        bs_eq(
          "[ (builtin complementByteString) (con bytestring #00ff) ]",
          "(con bytestring #ff00)"
        )
      ),
      v3_unit.(
        "v3_read_bit_endianness",
        "[ [ (builtin readBit) (con bytestring #0001) ] (con integer 0) ]"
      ),
      v3_unit.(
        "v3_read_bit_high_is_false",
        "[ [ (builtin equalsInteger) (force [ [ [ (force (builtin ifThenElse)) [ [ (builtin readBit) (con bytestring #0001) ] (con integer 8) ] ] (delay (con integer 1)) ] (delay (con integer 0)) ]) ] (con integer 0) ]"
      ),
      spec(
        "v3_read_bit_oob_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit("[ [ (builtin readBit) (con bytestring #ff) ] (con integer 8) ]")
        )
      ),
      spec(
        "v3_read_bit_neg_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit("[ [ (builtin readBit) (con bytestring #ff) ] (con integer -1) ]")
        )
      ),
      v3_unit.(
        "v3_write_bits",
        bs_eq(
          "[ [ [ (builtin writeBits) (con bytestring #0000) ] (con (list integer) [0, 15]) ] (con bool True) ]",
          "(con bytestring #8001)"
        )
      ),
      spec(
        "v3_write_bits_oob_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            bs_eq(
              "[ [ [ (builtin writeBits) (con bytestring #00) ] (con (list integer) [8]) ] (con bool True) ]",
              "(con bytestring #)"
            )
          )
        )
      ),
      v3_unit.(
        "v3_replicate_byte",
        bs_eq(
          "[ [ (builtin replicateByte) (con integer 4) ] (con integer 170) ]",
          "(con bytestring #aaaaaaaa)"
        )
      ),
      spec(
        "v3_replicate_byte_neg_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            bs_eq(
              "[ [ (builtin replicateByte) (con integer -1) ] (con integer 0) ]",
              "(con bytestring #)"
            )
          )
        )
      ),
      spec(
        "v3_replicate_byte_256_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            bs_eq(
              "[ [ (builtin replicateByte) (con integer 1) ] (con integer 256) ]",
              "(con bytestring #)"
            )
          )
        )
      ),
      v3_unit.(
        "v3_shift_bs_pos_neg",
        "[ [ [ (force (builtin ifThenElse)) [ [ (builtin equalsByteString) [ [ (builtin shiftByteString) (con bytestring #0100) ] (con integer 4) ] ] (con bytestring #1000) ] ] [ [ (builtin equalsByteString) [ [ (builtin shiftByteString) (con bytestring #0100) ] (con integer -8) ] ] (con bytestring #0001) ] ] (con bool False) ]"
      ),
      v3_unit.(
        "v3_rotate_bs_pos_neg",
        "[ [ [ (force (builtin ifThenElse)) [ [ (builtin equalsByteString) [ [ (builtin rotateByteString) (con bytestring #8100) ] (con integer 1) ] ] (con bytestring #0201) ] ] [ [ (builtin equalsByteString) [ [ (builtin rotateByteString) (con bytestring #8100) ] (con integer -1) ] ] (con bytestring #c080) ] ] (con bool False) ]"
      ),
      v3_unit.(
        "v3_count_and_find_first_bit",
        "[ [ [ (force (builtin ifThenElse)) [ [ (builtin equalsInteger) [ (builtin countSetBits) (con bytestring #0f81) ] ] (con integer 6) ] ] [ [ (builtin equalsInteger) [ (builtin findFirstSetBit) (con bytestring #0100) ] ] (con integer 8) ] ] (con bool False) ]"
      ),
      v3_unit.(
        "v3_find_first_set_bit_empty_neg1",
        int_eq("[ (builtin findFirstSetBit) (con bytestring #) ]", "(con integer -1)")
      ),
      v3_unit.(
        "v3_bls_g1_ops",
        "[ (lam g1 [ [ (builtin bls12_381_G1_equal) [ [ (builtin bls12_381_G1_add) g1 ] [ (builtin bls12_381_G1_neg) g1 ] ] ] [ [ (builtin bls12_381_G1_scalarMul) (con integer 0) ] g1 ] ]) [ (builtin bls12_381_G1_uncompress) [ (builtin bls12_381_G1_compress) [ [ (builtin bls12_381_G1_hashToGroup) (con bytestring #746f6e6963) ] (con bytestring #647374) ] ] ] ]"
      ),
      v3_unit.(
        "v3_bls_g2_ops",
        "[ (lam g2 [ [ (builtin bls12_381_G2_equal) [ [ (builtin bls12_381_G2_add) g2 ] [ (builtin bls12_381_G2_neg) g2 ] ] ] [ [ (builtin bls12_381_G2_scalarMul) (con integer 0) ] g2 ] ]) [ (builtin bls12_381_G2_uncompress) [ (builtin bls12_381_G2_compress) [ [ (builtin bls12_381_G2_hashToGroup) (con bytestring #746f6e6963) ] (con bytestring #647374) ] ] ] ]"
      ),
      v3_unit.(
        "v3_bls_pairing_bilinearity_pass",
        "[ (lam g1 [ (lam g2 [ [ (builtin bls12_381_finalVerify) [ [ (builtin bls12_381_millerLoop) [ [ (builtin bls12_381_G1_scalarMul) (con integer 3) ] g1 ] ] [ [ (builtin bls12_381_G2_scalarMul) (con integer 5) ] g2 ] ] ] [ [ (builtin bls12_381_millerLoop) [ [ (builtin bls12_381_G1_scalarMul) (con integer 5) ] g1 ] ] [ [ (builtin bls12_381_G2_scalarMul) (con integer 3) ] g2 ] ] ]) [ [ (builtin bls12_381_G2_hashToGroup) (con bytestring #02) ] (con bytestring #03) ] ]) [ [ (builtin bls12_381_G1_hashToGroup) (con bytestring #01) ] (con bytestring #03) ] ]"
      ),
      v3_unit.(
        "v3_bls_pairing_mul_ml_result",
        "[ (lam g1 [ (lam g2 [ (lam m1 [ [ (builtin bls12_381_finalVerify) [ [ (builtin bls12_381_mulMlResult) m1 ] m1 ] ] [ [ (builtin bls12_381_millerLoop) [ [ (builtin bls12_381_G1_scalarMul) (con integer 2) ] g1 ] ] g2 ] ]) [ [ (builtin bls12_381_millerLoop) g1 ] g2 ] ]) [ [ (builtin bls12_381_G2_hashToGroup) (con bytestring #02) ] (con bytestring #04) ] ]) [ [ (builtin bls12_381_G1_hashToGroup) (con bytestring #01) ] (con bytestring #04) ] ]"
      ),
      spec(
        "v3_bls_g1_bad_uncompress_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            "[ [ (builtin bls12_381_G1_equal) [ (builtin bls12_381_G1_uncompress) (con bytestring #" <>
              String.duplicate("00", 48) <>
              ") ] ] [ [ (builtin bls12_381_G1_hashToGroup) (con bytestring #01) ] (con bytestring #01) ] ]"
          )
        )
      ),
      spec(
        "v3_bls_g2_bad_uncompress_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            "[ [ (builtin bls12_381_G2_equal) [ (builtin bls12_381_G2_uncompress) (con bytestring #" <>
              String.duplicate("00", 96) <>
              ") ] ] [ [ (builtin bls12_381_G2_hashToGroup) (con bytestring #01) ] (con bytestring #01) ] ]"
          )
        )
      ),
      spec(
        "v3_sop_constr_case_pass",
        :v3,
        :pass,
        wrap_policy(
          :v3,
          "(case (constr 1 (con integer 42)) (lam x (error)) (lam y (con unit ())))"
        )
      ),
      spec(
        "v3_sop_constr_case_oob_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          "(case (constr 2 (con integer 42)) (lam x (con unit ())) (lam y (con unit ())))"
        )
      ),
      spec(
        "v1_disallowed_serialise_data_pv10_fail",
        :v1,
        :fail,
        wrap_policy(
          :v1,
          "[ [ (builtin equalsInteger) [ (builtin lengthOfByteString) [ (builtin serialiseData) (con data (I 1)) ] ] ] (con integer 1) ]"
        ),
        check_builtins: false
      ),
      spec(
        "v2_disallowed_blake2b_224_pv10_fail",
        :v2,
        :fail,
        wrap_policy(
          :v2,
          "[ [ (builtin equalsInteger) [ (builtin lengthOfByteString) [ (builtin blake2b_224) (con bytestring #01) ] ] ] (con integer 28) ]"
        ),
        check_builtins: false
      ),
      spec(
        "v2_disallowed_and_bs_pv10_fail",
        :v2,
        :fail,
        wrap_policy(
          :v2,
          "[ [ (builtin equalsByteString) [ [ [ (builtin andByteString) (con bool False) ] (con bytestring #01) ] (con bytestring #01) ] ] (con bytestring #01) ]"
        ),
        check_builtins: false
      ),
      spec(
        "v3_disallowed_batch6_exp_mod_pv10_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq(
              "[ [ [ (builtin expModInteger) (con integer 2) ] (con integer 3) ] (con integer 5) ]",
              "(con integer 3)"
            )
          )
        ),
        check_builtins: false,
        compile_pv: 11
      ),
      spec(
        "v3_disallowed_batch6_drop_list_pv10_fail",
        :v3,
        :fail,
        wrap_policy(
          :v3,
          assert_bool_unit(
            int_eq(
              "[ (force (builtin headList)) [ [ (force (builtin dropList)) (con integer 1) ] (con (list integer) [1, 2]) ] ]",
              "(con integer 2)"
            )
          )
        ),
        check_builtins: false,
        compile_pv: 11
      )
    ]
  end

  defp v2_int_spec(name, expr) do
    %{
      name: name,
      plutus_v: :v2,
      expect: :pass,
      src: "(program 1.0.0 (lam r (lam ctx #{expr})))",
      compile_pv: 10,
      check_builtins: true,
      check_program_version: true
    }
  end

  def random_uplc_case(idx, rng) do
    {roll, rng} = :rand.uniform_s(100, rng)

    {plutus_v, expect, src, rng} =
      cond do
        roll <= 15 ->
          {expr, ok?, rng} = gen_v2_expr(rng)
          {:v2, if(ok?, do: :pass, else: :fail), wrap_policy(:v2, assert_bool_unit(expr)), rng}

        true ->
          {expr, ok?, rng} = gen_v3_expr(rng)
          {:v3, if(ok?, do: :pass, else: :fail), wrap_policy(:v3, expr), rng}
      end

    {spec("prng_uplc_#{idx}", plutus_v, expect, src), rng}
  end

  defp gen_v2_expr(rng) do
    {choice, rng} = :rand.uniform_s(4, rng)

    case choice do
      1 ->
        {b, rng} = rand_int_range(-300, 600, rng)
        {bytes, rng} = rand_bytes(4, rng)
        hex = "#" <> Base.encode16(bytes, case: :lower)
        wrapped = Integer.mod(b, 256)
        exp_hex = "#" <> Base.encode16(<<wrapped>> <> bytes, case: :lower)

        expr =
          bs_eq(
            "[ [ (builtin consByteString) (con integer #{b}) ] (con bytestring #{hex}) ]",
            "(con bytestring #{exp_hex})"
          )

        {expr, true, rng}

      2 ->
        {n, rng} = rand_int_range(0, 5_000_000, rng)
        {w, rng} = rand_int_range(4, 8, rng)
        {be?, rng} = rand_bool(rng)
        be_str = if be?, do: "True", else: "False"

        expr =
          int_eq(
            "[ [ (builtin byteStringToInteger) (con bool #{be_str}) ] [ [ [ (builtin integerToByteString) (con bool #{be_str}) ] (con integer #{w}) ] (con integer #{n}) ] ]",
            "(con integer #{n})"
          )

        {expr, true, rng}

      3 ->
        {n, rng} = rand_int_range(-1000, 1000, rng)
        {d, rng} = rand_int_range(-20, 20, rng)

        if d == 0 do
          {int_eq(
             "[ [ (builtin divideInteger) (con integer #{n}) ] (con integer 0) ]",
             "(con integer 0)"
           ), false, rng}
        else
          q = Integer.floor_div(n, d)
          r = n - q * d

          expr =
            int_eq(
              "[ [ (builtin addInteger) [ [ (builtin multiplyInteger) [ [ (builtin divideInteger) (con integer #{n}) ] (con integer #{d}) ] ] (con integer #{d}) ] ] [ [ (builtin modInteger) (con integer #{n}) ] (con integer #{d}) ] ]",
              "(con integer #{q * d + r})"
            )

          {expr, true, rng}
        end

      _ ->
        {a, rng} = rand_int_range(-500, 500, rng)
        {b, rng} = rand_int_range(-500, 500, rng)

        expr =
          data_eq(
            "[ (builtin serialiseData) (con data (Constr 0 [I #{a}, I #{b}])) ] |> error",
            "(con data (I 0))"
          )

        real_expr =
          "[ [ (builtin equalsByteString) [ (builtin serialiseData) (con data (Constr 0 [I #{a}, I #{b}])) ] ] [ (builtin serialiseData) [ [ (builtin constrData) (con integer 0) ] [ [ (force (builtin mkCons)) [ (builtin iData) (con integer #{a}) ] ] [ [ (force (builtin mkCons)) [ (builtin iData) (con integer #{b}) ] ] [ (builtin mkNilData) (con unit ()) ] ] ] ] ] ]"

        _ = expr
        {real_expr, true, rng}
    end
  end

  defp gen_v3_expr(rng) do
    {choice, rng} = :rand.uniform_s(7, rng)

    case choice do
      1 ->
        {a, rng} = rand_int_range(-1_000_000, 1_000_000, rng)
        {b, rng} = rand_int_range(-500, 500, rng)

        if b == 0 do
          {assert_bool_unit(
             int_eq(
               "[ [ (builtin modInteger) (con integer #{a}) ] (con integer 0) ]",
               "(con integer 0)"
             )
           ), false, rng}
        else
          q = div(a, b)
          rem_v = rem(a, b)

          expr =
            int_eq(
              "[ [ (builtin addInteger) [ [ (builtin multiplyInteger) [ [ (builtin quotientInteger) (con integer #{a}) ] (con integer #{b}) ] ] (con integer #{b}) ] ] [ [ (builtin remainderInteger) (con integer #{a}) ] (con integer #{b}) ] ]",
              "(con integer #{q * b + rem_v})"
            )

          {assert_bool_unit(expr), true, rng}
        end

      2 ->
        {b, rng} = rand_int_range(-30, 290, rng)
        {bs, rng} = rand_bytes(3, rng)
        hex = "#" <> Base.encode16(bs, case: :lower)
        ok? = b >= 0 and b <= 255

        expr =
          "[ [ (builtin equalsInteger) [ (builtin lengthOfByteString) [ [ (builtin consByteString) (con integer #{b}) ] (con bytestring #{hex}) ] ] ] (con integer 4) ]"

        {assert_bool_unit(expr), ok?, rng}

      3 ->
        {len1, rng} = rand_int_range(1, 12, rng)
        {len2, rng} = rand_int_range(1, 12, rng)
        {b1, rng} = rand_bytes(len1, rng)
        {b2, rng} = rand_bytes(len2, rng)
        {pad?, rng} = rand_bool(rng)
        {shift, rng} = rand_int_range(-40, 40, rng)
        pad_str = if pad?, do: "True", else: "False"
        h1 = "#" <> Base.encode16(b1, case: :lower)
        h2 = "#" <> Base.encode16(b2, case: :lower)

        comb =
          "[ [ [ (builtin xorByteString) (con bool #{pad_str}) ] (con bytestring #{h1}) ] (con bytestring #{h2}) ]"

        shifted =
          "[ [ (builtin shiftByteString) [ [ (builtin rotateByteString) [ (builtin complementByteString) #{comb} ] ] (con integer #{shift}) ] ] (con integer #{-shift}) ]"

        expr =
          "[ [ (builtin lessThanEqualsInteger) (con integer 0) ] [ (builtin countSetBits) #{shifted} ] ]"

        {assert_bool_unit(expr), true, rng}

      4 ->
        {n, rng} = rand_int_range(-5, 100_000, rng)
        {w, rng} = rand_int_range(1, 8, rng)
        {be?, rng} = rand_bool(rng)
        be_str = if be?, do: "True", else: "False"
        ok? = n >= 0 and w * 8 >= bit_width(n)

        expr =
          "[ [ (builtin equalsInteger) [ [ (builtin byteStringToInteger) (con bool #{be_str}) ] [ [ [ (builtin integerToByteString) (con bool #{be_str}) ] (con integer #{w}) ] (con integer #{n}) ] ] ] (con integer #{max(n, 0)}) ]"

        {assert_bool_unit(expr), ok?, rng}

      5 ->
        {bs, rng} = rand_bytes(16, rng)

        {{hash_op, expected_len}, rng} =
          pick_one(
            [
              {"sha2_256", 32},
              {"sha3_256", 32},
              {"blake2b_256", 32},
              {"blake2b_224", 28},
              {"keccak_256", 32},
              {"ripemd_160", 20}
            ],
            rng
          )

        hex = "#" <> Base.encode16(bs, case: :lower)

        expr =
          int_eq(
            "[ (builtin lengthOfByteString) [ (builtin #{hash_op}) (con bytestring #{hex}) ] ]",
            "(con integer #{expected_len})"
          )

        {assert_bool_unit(expr), true, rng}

      6 ->
        {k1, rng} = rand_int_range(1, 20, rng)
        {k2, rng} = rand_int_range(1, 20, rng)
        {m1, rng} = rand_bytes(8, rng)
        {m2, rng} = rand_bytes(8, rng)
        h1 = "#" <> Base.encode16(m1, case: :lower)
        h2 = "#" <> Base.encode16(m2, case: :lower)

        cond_expr =
          "[ (lam g1 [ (lam g2 [ [ (builtin bls12_381_G1_equal) [ [ (builtin bls12_381_G1_scalarMul) (con integer #{k1 + k2}) ] g1 ] ] [ [ (builtin bls12_381_G1_add) [ [ (builtin bls12_381_G1_scalarMul) (con integer #{k1}) ] g1 ] ] [ [ (builtin bls12_381_G1_scalarMul) (con integer #{k2}) ] g1 ] ] ]) [ [ (builtin bls12_381_G2_hashToGroup) (con bytestring #{h2}) ] (con bytestring #74) ] ]) [ [ (builtin bls12_381_G1_hashToGroup) (con bytestring #{h1}) ] (con bytestring #74) ] ]"

        {assert_bool_unit(cond_expr), true, rng}

      _ ->
        {tag, rng} = rand_int_range(0, 2, rng)
        {branch_v, rng} = rand_int_range(1, 50, rng)
        ok? = tag in [0, 1]

        expr =
          "(case (constr #{tag} (con integer #{branch_v})) (lam a (con unit ())) (lam b (con unit ())))"

        {expr, ok?, rng}
    end
  end

  defp bit_width(0), do: 0
  defp bit_width(n) when n > 0, do: byte_size(:binary.encode_unsigned(n)) * 8

  defp rand_int_range(lo, hi, rng) do
    {u, next_rng} = :rand.uniform_s(hi - lo + 1, rng)
    {lo + u - 1, next_rng}
  end

  defp rand_bool(rng) do
    {u, next_rng} = :rand.uniform_s(2, rng)
    {u == 1, next_rng}
  end

  defp rand_bytes(n, rng) do
    Enum.reduce(1..n, {<<>>, rng}, fn _, {acc, r} ->
      {byte, r2} = :rand.uniform_s(256, r)
      {acc <> <<byte - 1>>, r2}
    end)
  end

  defp pick_one(items, rng) do
    {idx, next_rng} = :rand.uniform_s(length(items), rng)
    {Enum.at(items, idx - 1), next_rng}
  end

  defp finalize_plutus_stats(stats) do
    top =
      stats.reason_pairs
      |> Map.values()
      |> Enum.sort_by(& &1.count, :desc)
      |> Enum.take(40)

    %{
      counts: stats.counts,
      divergences: Enum.reverse(stats.divergences),
      top_reason_pairs: top
    }
  end

  defp print_scoreboard(report, report_path) do
    IO.puts("\n=== PLUTUS CEK & BUILTINS DIFFERENTIAL FUZZ SCOREBOARD ===")

    IO.puts(
      "Seed: #{report.seed} | Corpus: #{report.corpus_cases} | Random: #{report.random_cases} | Budget edges: #{report.budget_edge_probes} | Resets: #{report.mempool_resets}"
    )

    IO.puts("Counts: #{inspect(report.summary.counts)}")
    IO.puts("TOTAL DIVERGENCES: #{report.total_divergences}")
    IO.puts("Report: #{report_path}")
  end
end
