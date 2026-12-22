defmodule Conformance.DiffFuzz.SoakRunner do
  alias Conformance.DiffFuzz.{CborMutator, Devnet, Mutators, N2CClient, ReproBundle, Runner}

  @required_lsq_queries [
    :tip,
    :protocol_parameters,
    :stake_distribution,
    :stake_snapshot,
    :treasury,
    :gov_state,
    :drep_state,
    :utxo_whole,
    :stake_address_info
  ]

  def required_lsq_queries, do: @required_lsq_queries

  def run(opts \\ []) do
    seed = Keyword.get(opts, :seed, 20_261_219)
    target_epochs = Keyword.get(opts, :epochs, 5)
    enactment_mode = Keyword.get(opts, :enactment_mode, false)
    slot_length = Keyword.get(opts, :slot_length, 0.25)
    epoch_length = Keyword.get(opts, :epoch_length, if(enactment_mode, do: 160, else: 120))
    security_param = Keyword.get(opts, :security_param, if(enactment_mode, do: 14, else: 6))
    slots_per_kes_period = Keyword.get(opts, :slots_per_kes_period, 60)
    keep_work_dir_opt = Keyword.get(opts, :keep_work_dir, nil)

    work_dir =
      Keyword.get(opts, :work_dir) ||
        "data/fuzz-soak/run_#{System.system_time(:second)}"

    work_dir = Path.expand(work_dir)

    IO.puts(
      "Booting multi-epoch cross-forging soak devnet in #{work_dir} (seed=#{seed}, epochs=#{target_epochs}, epoch_length=#{epoch_length}, slot_length=#{slot_length}s, slots_per_kes=#{slots_per_kes_period}, enactment=#{enactment_mode})..."
    )

    devnet =
      Devnet.setup!(work_dir,
        slot_length: slot_length,
        epoch_length: epoch_length,
        security_param: security_param,
        slots_per_kes_period: slots_per_kes_period,
        lane_count: 140,
        enactment_mode: enactment_mode
      )

    try do
      devnet = Devnet.start_live_forging!(devnet)
      epoch_timeout_ms = trunc(max(epoch_length * slot_length * 2_500, 60_000))
      wait_equal_epoch!(devnet, 0, 45_000)
      wait_bidirectional_peering!(devnet, 35_000)

      devnet =
        if enactment_mode do
          Conformance.DiffFuzz.EnactmentDriver.bootstrap_chain_state!(devnet)
        else
          devnet
        end

      initial_metrics = read_tonic_metrics(devnet.tonic_metrics_port)
      start_kes_period = Map.get(initial_metrics, "tonic_forge_kes_period", 0)

      restart_epochs =
        if enactment_mode,
          do: [3, 6],
          else: if(target_epochs >= 2, do: [div(target_epochs, 2)], else: [])

      initial_state = %{
        devnet: devnet,
        spare_lanes: devnet.seeds.live_lanes ++ devnet.seeds.spare_lanes,
        current_proposal: devnet.active_proposal,
        tx_stats: %{counts: %{}, reason_pairs: %{}, divergences: [], rotated_lanes: 0},
        waves: [],
        epoch_lsq_divergences: 0,
        epoch_lsq_checks: [],
        restart_recovery: %{performed: false, ok: target_epochs < 2}
      }

      soak_state =
        Enum.reduce(0..max(target_epochs - 1, 0)//1, initial_state, fn epoch_idx, st ->
          if target_epochs == 0 do
            st
          else
            {c_tip, t_tip} = wait_equal_epoch!(st.devnet, epoch_idx, epoch_timeout_ms)

            st =
              if epoch_idx in restart_epochs do
                perform_restart_recovery!(st)
              else
                st
              end

            st_after_wave = run_epoch_wave(st, epoch_idx, c_tip, t_tip)

            if enactment_mode do
              next_devnet =
                Conformance.DiffFuzz.EnactmentDriver.run_epoch_actions!(
                  st_after_wave.devnet,
                  epoch_idx
                )

              {ep_divs, ep_check} = compare_epoch_lsq!(next_devnet, epoch_idx)

              %{
                st_after_wave
                | devnet: next_devnet,
                  epoch_lsq_divergences: st_after_wave.epoch_lsq_divergences + ep_divs,
                  epoch_lsq_checks: [ep_check | st_after_wave.epoch_lsq_checks]
              }
            else
              st_after_wave
            end
          end
        end)

      {final_c_tip, final_t_tip} =
        wait_equal_epoch!(soak_state.devnet, target_epochs, epoch_timeout_ms)

      Runner.wait_for_equal_tip!(soak_state.devnet, 45_000)
      live_metrics = read_tonic_metrics(soak_state.devnet.tonic_metrics_port)
      end_kes_period = Map.get(live_metrics, "tonic_forge_kes_period", 0)
      kes_periods_crossed = max(end_kes_period - start_kes_period, 0)

      forged_total = Map.get(live_metrics, "tonic_forge_blocks_forged_total", 0)
      adopted_total = Map.get(live_metrics, "tonic_forge_blocks_adopted_total", 0)
      rejected_total = Map.get(live_metrics, "tonic_blocks_rejected_total", 0)
      failed_total = Map.get(live_metrics, "tonic_forge_blocks_failed_total", 0)

      recovery_ok =
        if soak_state.restart_recovery.performed do
          forged_after_recovery = Map.get(soak_state.restart_recovery, :forged_after_recovery, 0)
          soak_state.restart_recovery.ok and forged_total > forged_after_recovery
        else
          true
        end

      restart_recovery =
        soak_state.restart_recovery
        |> Map.put(:ok, recovery_ok)
        |> Map.put(:forged_after_restart, forged_total)

      {frozen_devnet, frozen_tip} = Devnet.freeze!(soak_state.devnet)
      tx_stats = Runner.finalize_stats(soak_state.tx_stats)
      tx_divergences = length(tx_stats.divergences)

      lsq_diff = compare_all_lsq!(frozen_devnet)

      enact_divs =
        if frozen_devnet.enactment != nil do
          Conformance.DiffFuzz.EnactmentDriver.verify_final_parity!(frozen_devnet)
        else
          0
        end

      lsq_diff = %{
        lsq_diff
        | state_divergences:
            lsq_diff.state_divergences + enact_divs + soak_state.epoch_lsq_divergences
      }

      cnode_block_errors = scan_cnode_block_errors(frozen_devnet.cnode_log)

      invariants =
        evaluate_invariants(%{
          tx_divergences: tx_divergences,
          state_divergences: lsq_diff.state_divergences,
          tonic_blocks_forged_total: forged_total,
          tonic_blocks_adopted_total: adopted_total,
          tonic_blocks_rejected_total: rejected_total,
          tonic_forge_blocks_failed_total: failed_total,
          cnode_block_errors: length(cnode_block_errors),
          restart_recovery_ok: restart_recovery.ok,
          kes_periods_crossed: kes_periods_crossed,
          target_epochs: target_epochs
        })

      report = %{
        seed: seed,
        target_epochs: target_epochs,
        epoch_length: epoch_length,
        slot_length: slot_length,
        slots_per_kes_period: slots_per_kes_period,
        initial_metrics: initial_metrics,
        final_live_tips: %{oracle: final_c_tip, tonic: final_t_tip},
        frozen_tip: frozen_tip,
        waves: Enum.reverse(soak_state.waves),
        tx_summary: tx_stats,
        tx_divergences: tx_divergences,
        restart_recovery: restart_recovery,
        tonic_metrics: %{
          tonic_forge_blocks_forged_total: forged_total,
          tonic_forge_blocks_adopted_total: adopted_total,
          tonic_forged_before_restart: Map.get(restart_recovery, :forged_before, 0),
          tonic_blocks_rejected_total: rejected_total,
          tonic_forge_blocks_failed_total: failed_total,
          start_kes_period: start_kes_period,
          end_kes_period: end_kes_period,
          kes_periods_crossed: kes_periods_crossed
        },
        cnode_block_errors: cnode_block_errors,
        lsq_parity: lsq_diff.queries,
        epoch_lsq_checks: Enum.reverse(soak_state.epoch_lsq_checks),
        epoch_lsq_divergences: soak_state.epoch_lsq_divergences,
        state_divergences: lsq_diff.state_divergences,
        invariants_passed?: invariants.passed?,
        failed_invariants: invariants.failures,
        total_divergences: tx_divergences + lsq_diff.state_divergences,
        generated_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
      }

      report_path = Path.join(work_dir, "soak_report.json")
      File.write!(report_path, JSON.encode!(report))
      print_scoreboard(report, report_path)

      if not report.invariants_passed? or report.total_divergences > 0 do
        ReproBundle.dump!(
          suite: "fuzz_soak",
          case_name: "soak_divergence_seed_#{seed}",
          genesis_dir: frozen_devnet.genesis_dir,
          cnode_result: %{
            final_live_tip: final_c_tip,
            cnode_block_errors: cnode_block_errors,
            lsq_parity: lsq_diff.queries
          },
          tonic_result: %{
            final_live_tip: final_t_tip,
            tonic_metrics: report.tonic_metrics,
            failed_invariants: report.failed_invariants
          },
          repro_command:
            "nix develop --command mix conformance.fuzz_soak --seed #{seed} --epochs #{target_epochs}"
        )
      end

      keep? =
        case keep_work_dir_opt do
          nil -> not report.invariants_passed? or report.total_divergences > 0
          val -> val
        end

      Devnet.stop!(frozen_devnet)

      if not keep? do
        File.rm_rf(work_dir)
      end

      report
    after
      Devnet.stop!(devnet)
    end
  end

  def evaluate_invariants(params) do
    min_kes = if Map.get(params, :target_epochs, 5) >= 2, do: 2, else: 0

    checks = [
      {:tx_divergences_zero, params.tx_divergences == 0},
      {:state_divergences_zero, params.state_divergences == 0},
      {:tonic_forged_nonzero, params.tonic_blocks_forged_total > 0},
      {:tonic_adopted_nonzero,
       params.tonic_blocks_adopted_total > 0 and
         params.tonic_blocks_adopted_total <= params.tonic_blocks_forged_total},
      {:tonic_rejected_zero, params.tonic_blocks_rejected_total == 0},
      {:tonic_failed_zero, params.tonic_forge_blocks_failed_total == 0},
      {:cnode_block_errors_zero, params.cnode_block_errors == 0},
      {:restart_recovery_ok, params.restart_recovery_ok == true},
      {:kes_periods_crossed_min, params.kes_periods_crossed >= min_kes}
    ]

    failures =
      checks
      |> Enum.reject(fn {_name, ok?} -> ok? end)
      |> Enum.map(fn {name, _} -> Atom.to_string(name) end)

    %{passed?: failures == [], failures: failures}
  end

  def diff_state_maps(query_name, oracle_val, tonic_val) do
    norm_o = canonical_json(oracle_val, query_name)
    norm_t = canonical_json(tonic_val, query_name)

    if norm_o == norm_t do
      {:ok, %{match?: true}}
    else
      {:mismatch, %{match?: false, oracle: norm_o, tonic: norm_t}}
    end
  end

  def canonical_json(val, query_name \\ nil)

  def canonical_json(list, :drep_state) when is_list(list) do
    list
    |> Enum.map(&canonical_json(&1, nil))
    |> Enum.sort_by(&JSON.encode!/1)
  end

  def canonical_json(list, :stake_address_info) when is_list(list) do
    list
    |> Enum.map(&canonical_json(&1, nil))
    |> Enum.sort_by(&JSON.encode!/1)
  end

  def canonical_json(map, :tip) when is_map(map) do
    map
    |> Map.delete("syncProgress")
    |> Map.new(fn {k, v} -> {k, canonical_json(v, nil)} end)
  end

  def canonical_json(map, query_name) when is_map(map) do
    Map.new(map, fn {k, v} -> {k, canonical_json(v, query_name)} end)
  end

  def canonical_json(list, _query_name) when is_list(list) do
    Enum.map(list, &canonical_json(&1, nil))
  end

  def canonical_json(other, _query_name), do: other

  defp perform_restart_recovery!(st) do
    devnet = st.devnet
    metrics_before = read_tonic_metrics(devnet.tonic_metrics_port)
    forged_before = Map.get(metrics_before, "tonic_forge_blocks_forged_total", 0)
    tip_before = Devnet.query_tip!(devnet.cli_bin, devnet.tonic_sock)

    IO.puts(
      "Triggering mid-soak Tonic restart recovery at epoch #{tip_before["epoch"]} block #{tip_before["block"]}..."
    )

    Devnet.stop_proc!(devnet.tonic_proc)
    File.rm(devnet.tonic_sock)
    Process.sleep(1_000)

    recovered_proc =
      Devnet.start_tonic_process!(devnet, devnet.tonic_topo_path, devnet.pool2, append_log?: true)

    next_devnet = %{devnet | tonic_proc: recovered_proc}

    Devnet.wait_tonic_ready!(
      next_devnet.cli_bin,
      next_devnet.tonic_sock,
      next_devnet.tonic_metrics_port,
      next_devnet.tonic_log,
      60_000
    )

    tip_after = Runner.wait_for_equal_tip!(next_devnet, 60_000)
    wait_bidirectional_peering!(next_devnet, 35_000)
    metrics_after_recovery = read_tonic_metrics(next_devnet.tonic_metrics_port)
    forged_after_recovery = Map.get(metrics_after_recovery, "tonic_forge_blocks_forged_total", 0)

    prev_ok = if st.restart_recovery.performed, do: st.restart_recovery.ok, else: true

    recovery_info = %{
      performed: true,
      ok: prev_ok and tip_after["block"] >= tip_before["block"],
      forged_before: forged_before,
      forged_after_recovery: forged_after_recovery,
      tip_before: tip_before,
      tip_after: tip_after
    }

    %{st | devnet: next_devnet, restart_recovery: recovery_info}
  end

  defp run_epoch_wave(st, epoch_idx, _c_tip, _t_tip) do
    devnet = st.devnet
    Runner.wait_for_equal_tip!(devnet, 25_000)
    treasury_val = query_treasury!(devnet.cli_bin, devnet.cnode_sock)

    {wave_lanes, rest_lanes} = Enum.split(st.spare_lanes, 9)

    [
      lane_p4,
      lane_p3,
      lane_c1,
      lane_treas,
      lane_dv,
      lane_sv,
      lane_prop,
      lane_p1,
      lane_p2
    ] = wave_lanes

    seeds_by_name = devnet.seeds.by_name
    plain_seed = Map.fetch!(seeds_by_name, :plain_ada)
    treas_seed = Map.fetch!(seeds_by_name, :conway_treasury_donation)
    drep_vote_seed = Map.fetch!(seeds_by_name, :gov_vote_drep_yes)
    spo_vote_seed = Map.fetch!(seeds_by_name, :gov_vote_spo_yes)

    addr1_bytes = Runner.output_addr_bytes!(plain_seed.ast, 1)
    addr2_bytes = Runner.output_addr_bytes!(plain_seed.ast, 0)
    utxo1_seed = devnet.keys.utxo1_seed

    {lane_p4_str, lane_p4_coin} = lane_p4
    {lane_p3_str, lane_p3_coin} = lane_p3
    {lane_c1_str, lane_c1_coin} = lane_c1
    {lane_treas_str, lane_treas_coin} = lane_treas
    {lane_dv_str, lane_dv_coin} = lane_dv
    {lane_sv_str, lane_sv_coin} = lane_sv
    {lane_prop_str, _lane_prop_coin} = lane_prop

    ast_p4 = Runner.swap_to_lane(plain_seed, lane_p4_str, lane_p4_coin)
    {raw_p4, txid_p4} = CborMutator.encode_and_resign(ast_p4, plain_seed.skey_seeds)
    txid_p4_hex = Base.encode16(txid_p4, case: :lower)

    ast_p3 = Runner.swap_to_lane(plain_seed, lane_p3_str, lane_p3_coin)

    {raw_p3, txid_p3} =
      CborMutator.encode_and_resign(ast_p3, plain_seed.skey_seeds, wire_mode: :three)

    txid_p3_hex = Base.encode16(txid_p3, case: :lower)

    ast_ca =
      Runner.build_simple_chain_tx(
        plain_seed.ast,
        CborMutator.parse_txin_tuple(lane_c1_str),
        addr1_bytes,
        lane_c1_coin - 250_000,
        250_000
      )

    {raw_ca, txid_ca} = CborMutator.encode_and_resign(ast_ca, [utxo1_seed])
    txid_ca_hex = Base.encode16(txid_ca, case: :lower)

    ast_cb =
      Runner.build_simple_chain_tx(
        plain_seed.ast,
        {txid_ca, 0},
        addr2_bytes,
        lane_c1_coin - 500_000,
        250_000
      )

    {raw_cb, txid_cb} = CborMutator.encode_and_resign(ast_cb, [utxo1_seed])
    txid_cb_hex = Base.encode16(txid_cb, case: :lower)

    ast_treas =
      treas_seed
      |> Runner.swap_to_lane(lane_treas_str, lane_treas_coin)
      |> CborMutator.update_body_uint(21, fn _ -> {:uint, treasury_val} end)

    {raw_treas, txid_treas} = CborMutator.encode_and_resign(ast_treas, treas_seed.skey_seeds)
    txid_treas_hex = Base.encode16(txid_treas, case: :lower)

    drep_vote_val = rem(epoch_idx + 1, 3)

    ast_dv =
      drep_vote_seed
      |> Runner.swap_to_lane(lane_dv_str, lane_dv_coin)
      |> update_vote_target(st.current_proposal, drep_vote_val)

    {raw_dv, txid_dv} = CborMutator.encode_and_resign(ast_dv, drep_vote_seed.skey_seeds)
    txid_dv_hex = Base.encode16(txid_dv, case: :lower)

    spo_vote_val = rem(epoch_idx + 2, 3)

    ast_sv =
      spo_vote_seed
      |> Runner.swap_to_lane(lane_sv_str, lane_sv_coin)
      |> update_vote_target(st.current_proposal, spo_vote_val)

    {raw_sv, txid_sv} = CborMutator.encode_and_resign(ast_sv, spo_vote_seed.skey_seeds)
    txid_sv_hex = Base.encode16(txid_sv, case: :lower)

    {next_prop_txid_hex, next_prop_txid_bytes, raw_prop} =
      build_wave_proposal_tx!(devnet, epoch_idx, lane_prop_str)

    {raw_pl1, txid_pl1, raw_pl2} =
      Runner.build_chain_plutus_pair(devnet, devnet.seeds, lane_p1, lane_p2, 4)

    txid_pl1_hex = Base.encode16(txid_pl1, case: :lower)
    txid_pl2_hex = Base.encode16(txid_raw_hash(raw_pl2), case: :lower)

    {:ok, ast_pl2} = CborMutator.decode_tx_ast(raw_pl2)

    ast_adv_bad_redeemer =
      CborMutator.update_wits_uint(ast_pl2, 5, fn
        {:map, [{k, {:array, [_d, ex]}} | r]} ->
          {:map, [{k, {:array, [{:uint, 43}, ex]}} | r]}

        {:array, [{:array, [t, i, _d, ex]} | r]} ->
          {:array, [{:array, [t, i, {:uint, 43}, ex]} | r]}
      end)

    {raw_adv_redeemer, _} =
      CborMutator.encode_and_resign(
        ast_adv_bad_redeemer,
        devnet.seeds.by_name.plutus_v3_spend.skey_seeds,
        recompute_sdh: true,
        used_langs: [:v3],
        pparams: devnet.pparams
      )

    ast_adv_ds =
      Runner.build_simple_chain_tx(
        plain_seed.ast,
        {txid_ca, 0},
        addr1_bytes,
        lane_c1_coin - 499_999,
        249_999
      )

    {raw_adv_ds, _} = CborMutator.encode_and_resign(ast_adv_ds, [utxo1_seed])

    ast_adv_fee =
      Runner.build_simple_chain_tx(
        plain_seed.ast,
        {txid_cb, 0},
        addr1_bytes,
        lane_c1_coin - 500_001,
        1
      )

    {raw_adv_fee, _} = CborMutator.encode_and_resign(ast_adv_fee, [devnet.keys.utxo2_seed])

    ast_adv_badsig = CborMutator.update_body_uint(ast_p4, 3, fn _ -> {:uint, 9_999_999} end)

    {raw_adv_badsig, _} =
      CborMutator.encode_and_resign(ast_adv_badsig, [devnet.keys.extra_skey.seed])

    raw_adv_trunc = binary_part(raw_p4, 0, max(byte_size(raw_p4) - 3, 1))

    epoch0_seeds =
      if epoch_idx == 0 do
        [
          {:multi_asset, Map.fetch!(seeds_by_name, :multi_asset)},
          {:native_script_spend, Map.fetch!(seeds_by_name, :native_script_spend)},
          {:plutus_v3_spend, Map.fetch!(seeds_by_name, :plutus_v3_spend)},
          {:plutus_v3_ref_spend, Map.fetch!(seeds_by_name, :plutus_v3_ref_spend)},
          {:plutus_v2_ref_spend, Map.fetch!(seeds_by_name, :plutus_v2_ref_spend)},
          {:plutus_v1_spend, Map.fetch!(seeds_by_name, :plutus_v1_spend)},
          {:plutus_v3_mint, Map.fetch!(seeds_by_name, :plutus_v3_mint)}
        ]
      else
        []
      end

    oc =
      N2CClient.new("oracle_soak_e#{epoch_idx}", devnet.cnode_sock,
        network_magic: Devnet.testnet_magic()
      )

    tc =
      N2CClient.new("tonic_soak_e#{epoch_idx}", devnet.tonic_sock,
        network_magic: Devnet.testnet_magic()
      )

    primary = if rem(epoch_idx, 2) == 0, do: :tonic, else: :oracle
    secondary = if primary == :tonic, do: :oracle, else: :tonic

    gov_submissions =
      if devnet.enactment != nil and epoch_idx >= 5 do
        []
      else
        [
          {"e#{epoch_idx}_vote_drep", :gov_vote_drep_yes, raw_dv, txid_dv_hex, true,
           {:single, primary}},
          {"e#{epoch_idx}_vote_spo", :gov_vote_spo_yes, raw_sv, txid_sv_hex, true,
           {:single, secondary}},
          {"e#{epoch_idx}_info_proposal", :gov_proposal_info, raw_prop, next_prop_txid_hex, true,
           {:single, primary}}
        ]
      end

    submissions =
      [
        {"e#{epoch_idx}_plain_4elem", :plain_ada, raw_p4, txid_p4_hex, true, {:single, primary}},
        {"e#{epoch_idx}_plain_3elem", :plain_ada, raw_p3, txid_p3_hex, true,
         {:single, secondary}},
        {"e#{epoch_idx}_chain_tx_a", :plain_ada, raw_ca, txid_ca_hex, false, {:single, primary}},
        {"e#{epoch_idx}_chain_tx_b", :plain_ada, raw_cb, txid_cb_hex, true, {:single, primary}},
        {"e#{epoch_idx}_treasury_donation", :conway_treasury_donation, raw_treas, txid_treas_hex,
         true, {:single, secondary}}
      ] ++
        gov_submissions ++
        [
          {"e#{epoch_idx}_plutus_p1_create", :plain_ada, raw_pl1, txid_pl1_hex, false,
           {:single, primary}},
          {"e#{epoch_idx}_adv_plutus_wrong_redeemer", :plutus_v3_spend, raw_adv_redeemer, nil,
           false, :both},
          {"e#{epoch_idx}_plutus_p2_spend", :plutus_v3_spend, raw_pl2, txid_pl2_hex, true,
           {:single, primary}},
          {"e#{epoch_idx}_adv_bad_fee_tx_b", :plain_ada, raw_adv_fee, nil, false, :both},
          {"e#{epoch_idx}_adv_wrong_signer", :plain_ada, raw_adv_badsig, nil, false, :both},
          {"e#{epoch_idx}_adv_truncated_cbor", :plain_ada, raw_adv_trunc, nil, false, :both}
        ] ++
        (epoch0_seeds
         |> Enum.with_index()
         |> Enum.map(fn {{k, s}, idx} ->
           target = if rem(idx, 2) == 0, do: :tonic, else: :oracle
           {"e0_seed_#{k}", k, s.raw_tx, s.txid_hex, true, {:single, target}}
         end))

    {tx_stats, oc, tc, wait_confirm_ids, prop_accepted?} =
      Enum.reduce(submissions, {st.tx_stats, oc, tc, [], false}, fn
        {name, skey, raw, confirm_txid, wait_confirm?, mode}, {acc, o_c, t_c, ids, prop_ok} ->
          {res, no, nt} = submit_wave_tx(o_c, t_c, raw, mode)

          next_acc =
            Runner.record_result(acc, name, skey, raw, res, devnet.repros_dir, %{
              epoch: epoch_idx,
              suite: "fuzz_soak"
            })

          accepted? =
            res.status in [:both_accept, :live_cross_accept_tonic, :live_cross_accept_oracle]

          next_ids =
            if wait_confirm? and accepted? and is_binary(confirm_txid) do
              [confirm_txid | ids]
            else
              ids
            end

          next_prop_ok =
            if name == "e#{epoch_idx}_info_proposal" and accepted? do
              true
            else
              prop_ok
            end

          {next_acc, no, nt, next_ids, next_prop_ok}
      end)

    N2CClient.close(oc)
    N2CClient.close(tc)

    Enum.each(Enum.reverse(wait_confirm_ids), fn txid ->
      Devnet.wait_tx_confirmed!(devnet.cli_bin, devnet.cnode_sock, txid, 45_000)
      Devnet.wait_tx_confirmed!(devnet.cli_bin, devnet.tonic_sock, txid, 45_000)
    end)

    oc_ds =
      N2CClient.new("oracle_soak_e#{epoch_idx}_ds", devnet.cnode_sock,
        network_magic: Devnet.testnet_magic()
      )

    tc_ds =
      N2CClient.new("tonic_soak_e#{epoch_idx}_ds", devnet.tonic_sock,
        network_magic: Devnet.testnet_magic()
      )

    {ds_res, oc_ds2, tc_ds2} = N2CClient.submit_both(oc_ds, tc_ds, 6, raw_adv_ds, 15_000)
    N2CClient.close(oc_ds2)
    N2CClient.close(tc_ds2)

    tx_stats =
      Runner.record_result(
        tx_stats,
        "e#{epoch_idx}_adv_double_spend_tx_a",
        :plain_ada,
        raw_adv_ds,
        ds_res,
        devnet.repros_dir,
        %{
          epoch: epoch_idx,
          suite: "fuzz_soak"
        }
      )

    next_proposal =
      if prop_accepted? do
        %{txid_hex: next_prop_txid_hex, txid_bytes: next_prop_txid_bytes, ix: 0}
      else
        st.current_proposal
      end

    metrics = read_tonic_metrics(devnet.tonic_metrics_port)
    c_end = Devnet.query_tip!(devnet.cli_bin, devnet.cnode_sock)
    t_end = Devnet.query_tip!(devnet.cli_bin, devnet.tonic_sock)

    wave_summary = %{
      epoch: epoch_idx,
      confirmed_terminal_count: length(wait_confirm_ids),
      prop_accepted: prop_accepted?,
      next_proposal_txid: next_proposal.txid_hex,
      cnode_tip_after_wave: c_end,
      tonic_tip_after_wave: t_end,
      tonic_forged_so_far: Map.get(metrics, "tonic_forge_blocks_forged_total", 0),
      tonic_rejected_so_far: Map.get(metrics, "tonic_blocks_rejected_total", 0),
      tonic_kes_period: Map.get(metrics, "tonic_forge_kes_period", 0)
    }

    IO.puts(
      "Wave epoch #{epoch_idx}: confirmed=#{length(wait_confirm_ids)} txs, tonic_forged=#{wave_summary.tonic_forged_so_far}, tonic_rejected=#{wave_summary.tonic_rejected_so_far}, kes=#{wave_summary.tonic_kes_period}"
    )

    %{
      st
      | spare_lanes: rest_lanes,
        current_proposal: next_proposal,
        tx_stats: tx_stats,
        waves: [wave_summary | st.waves]
    }
  end

  defp update_vote_target(ast, proposal, vote_val) do
    gaid_term = {:array, [{:bytes, proposal.txid_bytes}, {:uint, proposal.ix}]}

    Mutators.update_first_vote(ast, fn voter, _gaid, {:array, [_v, anc]} ->
      {voter, gaid_term, {:array, [{:uint, vote_val}, anc]}}
    end)
  end

  defp build_wave_proposal_tx!(devnet, epoch_idx, lane_txin_str) do
    gov_dep = devnet.pparams_json["govActionDeposit"] || 1_000_000
    prop_path = Path.join(devnet.tx_work, "soak_prop_e#{epoch_idx}.action")

    {_, 0} =
      System.cmd(
        devnet.cli_bin,
        [
          "conway",
          "governance",
          "action",
          "create-info",
          "--testnet",
          "--governance-action-deposit",
          Integer.to_string(gov_dep),
          "--deposit-return-stake-verification-key-file",
          devnet.keys.active_stake.vkey_path,
          "--anchor-url",
          devnet.anchor_server.url,
          "--anchor-data-hash",
          devnet.anchor_server.hash_hex,
          "--out-file",
          prop_path
        ],
        stderr_to_stdout: true
      )

    raw_path = Path.join(devnet.tx_work, "soak_prop_e#{epoch_idx}.raw")
    sig_path = Path.join(devnet.tx_work, "soak_prop_e#{epoch_idx}.signed")

    Devnet.build_and_sign_cli_tx!(
      devnet.cli_bin,
      devnet.cnode_sock,
      [
        "--tx-in",
        lane_txin_str,
        "--proposal-file",
        prop_path,
        "--change-address",
        devnet.addrs.addr1
      ],
      [devnet.keys.utxo1_skey],
      raw_path,
      sig_path
    )
  end

  defp txid_raw_hash(raw_tx) do
    {:ok, ast} = CborMutator.decode_tx_ast(raw_tx)
    Crypto.blake2b_256(Cbor.encode({:map, ast.body}))
  end

  defp query_treasury!(cli_bin, sock_path) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "query",
          "treasury",
          "--testnet-magic",
          Integer.to_string(Devnet.testnet_magic()),
          "--socket-path",
          sock_path
        ],
        stderr_to_stdout: true
      )

    out |> String.trim() |> String.to_integer()
  end

  defp query_cli_json!(cli_bin, sock_path, args) do
    {out, st} =
      System.cmd(
        cli_bin,
        args ++
          [
            "--testnet-magic",
            Integer.to_string(Devnet.testnet_magic()),
            "--socket-path",
            sock_path
          ],
        stderr_to_stdout: true
      )

    if st != 0 do
      Mix.raise("cardano-cli query #{inspect(args)} failed (#{st}): #{out}")
    end

    JSON.decode!(out)
  end

  defp compare_all_lsq!(devnet) do
    cli = devnet.cli_bin
    cs = devnet.cnode_sock
    ts = devnet.tonic_sock

    stake_addrs = [
      {"active_stake", devnet.addrs.active_stake_addr},
      {"fresh_stake", devnet.addrs.fresh_stake_addr},
      {"delegator2", devnet.addrs.stake2_addr}
    ]

    fetch_side = fn sock ->
      stake_info =
        Map.new(stake_addrs, fn {label, addr} ->
          {label,
           query_cli_json!(cli, sock, ["conway", "query", "stake-address-info", "--address", addr])}
        end)

      %{
        tip: query_cli_json!(cli, sock, ["conway", "query", "tip"]),
        protocol_parameters:
          query_cli_json!(cli, sock, ["conway", "query", "protocol-parameters"]),
        stake_distribution: query_cli_json!(cli, sock, ["conway", "query", "stake-distribution"]),
        stake_snapshot:
          query_cli_json!(cli, sock, ["conway", "query", "stake-snapshot", "--all-stake-pools"]),
        treasury: query_treasury!(cli, sock),
        gov_state: query_cli_json!(cli, sock, ["conway", "query", "gov-state"]),
        drep_state: query_cli_json!(cli, sock, ["conway", "query", "drep-state", "--all-dreps"]),
        utxo_whole:
          query_cli_json!(cli, sock, ["conway", "query", "utxo", "--whole-utxo", "--output-json"]),
        stake_address_info: stake_info
      }
    end

    oracle_data = fetch_side.(cs)
    tonic_data = fetch_side.(ts)

    {results, divs} =
      Enum.reduce(@required_lsq_queries, {%{}, 0}, fn q_name, {acc, d_count} ->
        case diff_state_maps(
               q_name,
               Map.fetch!(oracle_data, q_name),
               Map.fetch!(tonic_data, q_name)
             ) do
          {:ok, info} ->
            {Map.put(acc, q_name, info), d_count}

          {:mismatch, info} ->
            File.mkdir_p!(devnet.repros_dir)
            diff_path = Path.join(devnet.repros_dir, "state_diff_#{q_name}.json")
            File.write!(diff_path, JSON.encode!(info))
            {Map.put(acc, q_name, Map.put(info, :repro_path, diff_path)), d_count + 1}
        end
      end)

    %{queries: results, state_divergences: divs}
  end

  defp compare_epoch_lsq!(devnet, epoch_idx) do
    {tip_info, oracle_data, tonic_data} = fetch_pinned_epoch_lsq!(devnet, 6)

    epoch_queries = [
      :gov_state,
      :committee_state,
      :drep_state,
      :protocol_parameters,
      :treasury
    ]

    {results, divs} =
      Enum.reduce(epoch_queries, {%{}, 0}, fn q_name, {acc, d_count} ->
        case diff_state_maps(
               q_name,
               Map.fetch!(oracle_data, q_name),
               Map.fetch!(tonic_data, q_name)
             ) do
          {:ok, info} ->
            {Map.put(acc, q_name, info), d_count}

          {:mismatch, info} ->
            File.mkdir_p!(devnet.repros_dir)
            diff_path = Path.join(devnet.repros_dir, "epoch_#{epoch_idx}_diff_#{q_name}.json")
            File.write!(diff_path, JSON.encode!(info))

            IO.puts("WARNING: epoch #{epoch_idx} LSQ mismatch on #{q_name} -> #{diff_path}")

            {Map.put(acc, q_name, Map.put(info, :repro_path, diff_path)), d_count + 1}
        end
      end)

    IO.puts(
      "Epoch #{epoch_idx} pinned LSQ parity (block=#{tip_info["block"]} slot=#{tip_info["slot"]}): divergences=#{divs}"
    )

    {divs,
     %{
       epoch: epoch_idx,
       tip_block: tip_info["block"],
       tip_slot: tip_info["slot"],
       tip_hash: tip_info["hash"],
       divergences: divs,
       queries: results
     }}
  end

  defp fetch_pinned_epoch_lsq!(devnet, attempts_left) do
    Runner.wait_for_equal_tip!(devnet, 30_000)
    cli = devnet.cli_bin
    cs = devnet.cnode_sock
    ts = devnet.tonic_sock

    t_o1 = query_cli_json!(cli, cs, ["conway", "query", "tip"])
    t_t1 = query_cli_json!(cli, ts, ["conway", "query", "tip"])

    if t_o1["hash"] == t_t1["hash"] do
      fetch_gov_snap = fn sock ->
        %{
          gov_state: query_cli_json!(cli, sock, ["conway", "query", "gov-state"]),
          committee_state: query_cli_json!(cli, sock, ["conway", "query", "committee-state"]),
          drep_state:
            query_cli_json!(cli, sock, ["conway", "query", "drep-state", "--all-dreps"]),
          protocol_parameters:
            query_cli_json!(cli, sock, ["conway", "query", "protocol-parameters"]),
          treasury: query_treasury!(cli, sock)
        }
      end

      oracle_snap = fetch_gov_snap.(cs)
      tonic_snap = fetch_gov_snap.(ts)
      t_o2 = query_cli_json!(cli, cs, ["conway", "query", "tip"])
      t_t2 = query_cli_json!(cli, ts, ["conway", "query", "tip"])

      if t_o2["hash"] == t_o1["hash"] and t_t2["hash"] == t_t1["hash"] do
        {t_o1, oracle_snap, tonic_snap}
      else
        retry_pinned_epoch_lsq!(devnet, attempts_left, t_o1, t_o2, t_t1, t_t2)
      end
    else
      retry_pinned_epoch_lsq!(devnet, attempts_left, t_o1, t_o1, t_t1, t_t1)
    end
  end

  defp retry_pinned_epoch_lsq!(devnet, attempts_left, t_o1, _t_o2, t_t1, _t_t2) do
    if attempts_left <= 1 do
      Mix.raise(
        "Failed to capture race-free pinned LSQ snapshot across attempts (oracle=#{inspect(t_o1)}, tonic=#{inspect(t_t1)})"
      )
    else
      Process.sleep(150)
      fetch_pinned_epoch_lsq!(devnet, attempts_left - 1)
    end
  end

  defp submit_wave_tx(o_c, t_c, raw, :both) do
    N2CClient.submit_both(o_c, t_c, 6, raw, 15_000)
  end

  defp submit_wave_tx(o_c, t_c, raw, {:single, :tonic}) do
    {outcome, raw_res, next_t} = N2CClient.submit_tx(t_c, 6, raw, 15_000)
    {build_single_result(:tonic, outcome, raw_res), o_c, next_t}
  end

  defp submit_wave_tx(o_c, t_c, raw, {:single, :oracle}) do
    {outcome, raw_res, next_o} = N2CClient.submit_tx(o_c, 6, raw, 15_000)
    {build_single_result(:oracle, outcome, raw_res), next_o, t_c}
  end

  defp build_single_result(:tonic, :accept, _raw_res) do
    %{
      status: :live_cross_accept_tonic,
      divergence?: false,
      critical?: false,
      oracle_outcome: :ok,
      oracle_reason: "live_n2n_target",
      oracle_detail: [],
      tonic_outcome: :accept,
      tonic_reason: "accept",
      tonic_detail: []
    }
  end

  defp build_single_result(:oracle, :accept, _raw_res) do
    %{
      status: :live_cross_accept_oracle,
      divergence?: false,
      critical?: false,
      oracle_outcome: :accept,
      oracle_reason: "accept",
      oracle_detail: [],
      tonic_outcome: :ok,
      tonic_reason: "live_n2n_target",
      tonic_detail: []
    }
  end

  defp build_single_result(:tonic, outcome, raw_res) do
    {reason, detail} = summarize_single_failure(outcome, raw_res, &N2CClient.classify_tonic/1)

    %{
      status: :live_cross_reject_tonic,
      divergence?: true,
      critical?: true,
      oracle_outcome: :ok,
      oracle_reason: "live_n2n_expected_accept",
      oracle_detail: [],
      tonic_outcome: outcome,
      tonic_reason: reason,
      tonic_detail: detail
    }
  end

  defp build_single_result(:oracle, outcome, raw_res) do
    {reason, detail} = summarize_single_failure(outcome, raw_res, &N2CClient.classify_oracle/1)

    %{
      status: :live_cross_reject_oracle,
      divergence?: true,
      critical?: true,
      oracle_outcome: outcome,
      oracle_reason: reason,
      oracle_detail: detail,
      tonic_outcome: :ok,
      tonic_reason: "live_n2n_expected_accept",
      tonic_detail: []
    }
  end

  defp summarize_single_failure(:reject, ann, classifier), do: classifier.(ann)

  defp summarize_single_failure(outcome, reason, _classifier) do
    {"#{outcome}:#{inspect(reason)}", [inspect(reason)]}
  end

  defp scan_cnode_block_errors(log_path) do
    case File.read(log_path) do
      {:ok, content} ->
        content
        |> String.split("\n", trim: true)
        |> Enum.filter(fn line ->
          (String.contains?(line, "InvalidBlock") or
             String.contains?(line, "ValidationError") or
             String.contains?(line, "BlockInvalid")) and
            not String.contains?(line, "Mempool.RejectedTx") and
            not String.contains?(line, "DecoderFailure")
        end)
        |> Enum.take(50)

      _ ->
        []
    end
  end

  defp wait_bidirectional_peering!(devnet, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_bidirectional_peering(devnet, deadline)
  end

  defp do_wait_bidirectional_peering(devnet, deadline) do
    m = read_tonic_metrics(devnet.tonic_metrics_port)
    inbound = Map.get(m, "tonic_peers_inbound", 0)
    outbound = Map.get(m, "tonic_peers_outbound", 0)

    if inbound >= 1 and outbound >= 1 do
      Process.sleep(750)
      Runner.wait_for_equal_tip!(devnet, 25_000)
      :ok
    else
      if System.monotonic_time(:millisecond) > deadline do
        Mix.raise(
          "Timed out waiting for bidirectional peering (inbound=#{inbound}, outbound=#{outbound})"
        )
      else
        Process.sleep(300)
        do_wait_bidirectional_peering(devnet, deadline)
      end
    end
  end

  defp wait_equal_epoch!(devnet, target_epoch, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_equal_epoch(devnet, target_epoch, deadline)
  end

  defp do_wait_equal_epoch(devnet, target_epoch, deadline) do
    ctip = Devnet.query_tip!(devnet.cli_bin, devnet.cnode_sock)
    ttip = Devnet.query_tip!(devnet.cli_bin, devnet.tonic_sock)

    if ctip["epoch"] >= target_epoch and ttip["epoch"] >= target_epoch do
      {ctip, ttip}
    else
      if System.monotonic_time(:millisecond) > deadline do
        Mix.raise(
          "Timed out waiting for epoch #{target_epoch} on both nodes: oracle=#{inspect(ctip)} tonic=#{inspect(ttip)}"
        )
      else
        Process.sleep(400)
        do_wait_equal_epoch(devnet, target_epoch, deadline)
      end
    end
  end

  defp read_tonic_metrics(port) do
    case Devnet.fetch_tonic_metrics(port) do
      {:ok, m} -> m
      _ -> %{}
    end
  end

  defp print_scoreboard(report, report_path) do
    IO.puts("\n=== MULTI-EPOCH CROSS-FORGING SOAK SCOREBOARD ===")

    IO.puts(
      "Seed: #{report.seed} | Target epochs: #{report.target_epochs} | Frozen tip: epoch=#{report.frozen_tip["epoch"]} block=#{report.frozen_tip["block"]} slot=#{report.frozen_tip["slot"]}"
    )

    IO.puts(
      "Live Tx Parity: #{inspect(report.tx_summary.counts)} (tx_divergences=#{report.tx_divergences})"
    )

    IO.puts(
      "Forging: forged=#{report.tonic_metrics.tonic_forge_blocks_forged_total} adopted=#{report.tonic_metrics.tonic_forge_blocks_adopted_total} rejected=#{report.tonic_metrics.tonic_blocks_rejected_total} failed=#{report.tonic_metrics.tonic_forge_blocks_failed_total} kes_crossed=#{report.tonic_metrics.kes_periods_crossed}"
    )

    IO.puts(
      "Restart recovery ok=#{report.restart_recovery.ok} | cnode_block_errors=#{length(report.cnode_block_errors)} | state_divergences=#{report.state_divergences}"
    )

    IO.puts(
      "Invariants passed: #{report.invariants_passed?} (failures=#{inspect(report.failed_invariants)})"
    )

    IO.puts("TOTAL DIVERGENCES: #{report.total_divergences}")
    IO.puts("Report: #{report_path}")
  end
end
