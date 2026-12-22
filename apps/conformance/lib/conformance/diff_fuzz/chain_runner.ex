defmodule Conformance.DiffFuzz.ChainRunner do
  alias Conformance.DiffFuzz.{
    BlockMutators,
    ChainForge,
    Devnet,
    LtmClient,
    MockPeer,
    N2CClient,
    ReproBundle,
    SoakRunner
  }

  alias Consensus.SlotClock

  def run(opts \\ []) do
    seed = Keyword.get(opts, :seed, 20_261_219)
    fork_steps = Keyword.get(opts, :fork_steps, 12)
    keep_work_dir_opt = Keyword.get(opts, :keep_work_dir, nil)

    work_dir =
      Keyword.get(opts, :work_dir) ||
        "data/fuzz-chain/run_#{System.system_time(:second)}"

    work_dir = Path.expand(work_dir)
    genesis_dir = Path.join(work_dir, "genesis")
    cnode_db = Path.join(work_dir, "cnode_db")
    tonic_db = Path.join(work_dir, "tonic_db")
    repros_dir = Path.join(work_dir, "repros")
    cnode_sock = Path.join(work_dir, "cnode.sock")
    tonic_sock = Path.join(work_dir, "tonic.sock")
    cnode_log = Path.join(work_dir, "cnode.log")
    tonic_log = Path.join(work_dir, "tonic.log")

    Enum.each([work_dir, genesis_dir, cnode_db, tonic_db, repros_dir], &File.mkdir_p!/1)
    File.rm(cnode_sock)
    File.rm(tonic_sock)

    node_bin = Devnet.require_executable!("cardano-node")
    cli_bin = Devnet.require_executable!("cardano-cli")
    mix_bin = Devnet.require_executable!("mix")
    sh_bin = Devnet.require_executable!("sh")
    config_dir = Devnet.preprod_config_dir(node_bin)

    start_dt =
      DateTime.utc_now()
      |> DateTime.add(-1400, :second)
      |> DateTime.truncate(:second)

    start_iso = DateTime.to_iso8601(start_dt)
    spec_path = Path.join(work_dir, "shelley.spec.json")

    Devnet.write_shelley_spec!(spec_path,
      epoch_length: 100,
      slot_length: 1.0,
      active_slots_coeff: 0.5,
      security_param: 10,
      slots_per_kes_period: 1
    )

    Devnet.generate_devnet_genesis!(cli_bin, spec_path, start_iso, genesis_dir,
      utxo_keys: 2,
      pools: 2,
      stake_delegators: 2
    )

    Devnet.normalize_alonzo_ex_units!(genesis_dir)

    {:ok, peer_a} = MockPeer.start_link(network_magic: Devnet.testnet_magic())
    {:ok, peer_b} = MockPeer.start_link(network_magic: Devnet.testnet_magic())
    {:ok, peer_c} = MockPeer.start_link(network_magic: Devnet.testnet_magic())
    {:ok, peer_d} = MockPeer.start_link(network_magic: Devnet.testnet_magic())
    peer_a_port = MockPeer.port(peer_a)
    peer_b_port = MockPeer.port(peer_b)
    peer_c_port = MockPeer.port(peer_c)
    peer_d_port = MockPeer.port(peer_d)

    cnode_cfg_path = Path.join(work_dir, "cnode-config.json")
    topo_path = Path.join(work_dir, "quad-peer-topology.json")
    Devnet.write_cnode_config!(config_dir, genesis_dir, cnode_cfg_path)

    Devnet.write_multi_peer_topology!(
      [peer_a_port, peer_b_port, peer_c_port, peer_d_port],
      topo_path
    )

    cnode_port = Devnet.reserve_ephemeral_port!()
    tonic_port = Devnet.reserve_ephemeral_port!()
    tonic_metrics_port = Devnet.reserve_ephemeral_port!()

    env = %{
      node_bin: node_bin,
      cli_bin: cli_bin,
      mix_bin: mix_bin,
      sh_bin: sh_bin,
      repo_dir: File.cwd!(),
      work_dir: work_dir,
      genesis_dir: genesis_dir,
      cnode_db: cnode_db,
      tonic_db: tonic_db,
      repros_dir: repros_dir,
      cnode_sock: cnode_sock,
      tonic_sock: tonic_sock,
      cnode_log: cnode_log,
      tonic_log: tonic_log,
      cnode_cfg_path: cnode_cfg_path,
      topo_path: topo_path,
      cnode_port: cnode_port,
      tonic_port: tonic_port,
      tonic_metrics_port: tonic_metrics_port,
      peer_a: peer_a,
      peer_b: peer_b,
      peer_c: peer_c,
      peer_d: peer_d,
      cnode_proc: nil,
      tonic_proc: nil
    }

    try do
      IO.puts("Booting Phase 2 quad-peer MockPeer harness in #{work_dir} (seed=#{seed})...")
      cnode_proc = Devnet.start_cnode_process!(env, topo_path, nil)
      tonic_proc = Devnet.start_tonic_process!(env, topo_path, nil, append_log?: false)
      env = %{env | cnode_proc: cnode_proc, tonic_proc: tonic_proc}

      Devnet.wait_cnode_ready!(cli_bin, cnode_sock, 60_000)
      Devnet.wait_tonic_ready!(cli_bin, tonic_sock, tonic_metrics_port, tonic_log, 60_000)
      wait_all_peers_subscribed!(env, 30_000)

      forge0 = ChainForge.init!(genesis_dir)
      {base_chain, base_state} = ChainForge.forge_chain(forge0, 5)
      set_all_peers(env, base_chain)

      base_tip = List.last(base_chain)
      wait_both_at_hash!(env, base_tip.hash, 30_000)

      IO.puts(
        "Synced base chain to block=#{base_tip.block_no} slot=#{base_tip.slot} hash=#{base_hash_short(base_tip)}"
      )

      {suite_2a, chain_after_2a, state_after_2a} =
        run_suite_2a(env, base_chain, base_state)

      {suite_3a, env, chain_after_3a, state_after_3a, final_oracle_tip, final_tonic_tip} =
        if suite_2a.divergences == [] do
          run_suite_3a(env, chain_after_2a, state_after_2a, seed, fork_steps)
        else
          {ot, tt} = settle_and_read_tips(env, 500)

          {%{scenarios: [], divergences: [], skipped_due_to_2a_divergence: true}, env,
           chain_after_2a, state_after_2a, ot, tt}
        end

      suite_3b =
        if suite_2a.divergences == [] and suite_3a.divergences == [] do
          run_suite_3b_mempool_rollback(env, chain_after_3a, state_after_3a)
        else
          %{scenarios: [], divergences: [], skipped: true}
        end

      total_divergences =
        length(suite_2a.divergences) + length(suite_3a.divergences) + length(suite_3b.divergences)

      report = %{
        seed: seed,
        fork_steps: fork_steps,
        suite_2a_block_mutations: suite_2a,
        suite_3a_fork_consensus: suite_3a,
        suite_3b_mempool_rollback: suite_3b,
        final_oracle_tip: final_oracle_tip,
        final_tonic_tip: final_tonic_tip,
        total_divergences: total_divergences,
        generated_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
      }

      report_path = Path.join(work_dir, "chain_fuzz_report.json")
      File.write!(report_path, JSON.encode!(report))
      print_scoreboard(report, report_path)

      keep? =
        case keep_work_dir_opt do
          nil -> total_divergences > 0
          val -> val
        end

      cleanup!(env)

      if not keep? do
        File.rm_rf(work_dir)
      end

      report
    after
      cleanup!(env)
    end
  end

  defp cleanup!(env) do
    Devnet.stop_nodes_only!(env)
    File.rm(env.cnode_sock)
    File.rm(env.tonic_sock)
    Enum.each([env.peer_a, env.peer_b, env.peer_c, env.peer_d], &MockPeer.stop/1)
    :ok
  end

  defp run_suite_2a(env, init_chain, init_state) do
    cases = BlockMutators.header_and_body_cases()
    IO.puts("Running Suite 2A (block header & body mutations): #{length(cases)} cases...")

    init_acc = %{counts: %{}, divergences: [], cases: []}

    {acc, final_chain, final_state} =
      Enum.reduce_while(cases, {init_acc, init_chain, init_state}, fn mut_case,
                                                                      {cur_acc, cur_chain,
                                                                       cur_state} ->
        wait_peer_subscribers!(env.peer_a, 2, 45_000)
        base_tip = List.last(cur_chain)
        {:ok, mut_entry, next_state_if_valid} = mut_case.fun.(cur_state)

        MockPeer.set_chain(env.peer_a, cur_chain ++ [mut_entry])
        wait_ms = if mut_case.expect_valid?, do: 12_000, else: 3_500
        outcome = wait_mutation_outcome(env, base_tip.hash, mut_entry.hash, wait_ms)

        case outcome do
          {:both_adopt, ot, tt} ->
            MockPeer.set_chain(env.peer_b, cur_chain ++ [mut_entry])
            MockPeer.set_chain(env.peer_c, cur_chain ++ [mut_entry])
            MockPeer.set_chain(env.peer_d, cur_chain ++ [mut_entry])
            _ = {ot, tt}
            IO.puts("  [2A] #{mut_case.name}: both_adopt (expected=#{mut_case.expect_valid?})")

            next_acc =
              record_2a(
                cur_acc,
                mut_case.name,
                "both_adopt",
                ot,
                tt,
                mut_entry,
                false,
                env.repros_dir
              )

            {:cont, {next_acc, cur_chain ++ [mut_entry], next_state_if_valid}}

          {:both_reject, ot, tt} ->
            MockPeer.set_chain(env.peer_a, cur_chain)
            IO.puts("  [2A] #{mut_case.name}: both_reject (expected=#{mut_case.expect_valid?})")

            next_acc =
              record_2a(
                cur_acc,
                mut_case.name,
                "both_reject",
                ot,
                tt,
                mut_entry,
                false,
                env.repros_dir
              )

            {:cont, {next_acc, cur_chain, cur_state}}

          {:divergence, ot, tt} ->
            set_all_peers(env, cur_chain)

            next_acc =
              record_2a(
                cur_acc,
                mut_case.name,
                "divergence",
                ot,
                tt,
                mut_entry,
                true,
                env.repros_dir
              )

            {:halt, {next_acc, cur_chain, cur_state}}
        end
      end)

    final_res = %{
      counts: acc.counts,
      divergences: Enum.reverse(acc.divergences),
      cases: Enum.reverse(acc.cases)
    }

    {final_res, final_chain, final_state}
  end

  defp run_suite_3a(env, base_chain, base_state, seed, fork_steps) do
    IO.puts("Running Suite 3A (consensus tip & fork scenarios, fork_steps=#{fork_steps})...")
    {base_chain, base_state} = refresh_pool_kes_for_3a(env, base_chain, base_state)
    set_all_peers(env, base_chain)
    base_tip = List.last(base_chain)
    wait_both_at_hash!(env, base_tip.hash, 15_000)

    acc = %{scenarios: [], divergences: []}

    {acc, cur_chain, cur_state} = scenario_longer_reorg(env, acc, base_chain, base_state)
    {acc, cur_chain, cur_state} = scenario_equal_length_vrf_tie(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} =
      scenario_equal_length_depth_k_vrf_tie(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} =
      scenario_candidate_too_sparse_fork(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} = scenario_ocert_tiebreaker(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} =
      scenario_vrf_tiebreaker_within_5_slots(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} =
      scenario_vrf_tiebreaker_beyond_5_slots(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} =
      scenario_ocert_diff_slot_vs_same_slot(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} =
      scenario_valid_prefix_invalid_leaf(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} = scenario_blockfetch_interruption(env, acc, cur_chain, cur_state)
    {acc, cur_chain, cur_state} = scenario_k_exact(env, acc, cur_chain, cur_state)
    {acc, cur_chain, cur_state} = scenario_epoch_rollback(env, acc, cur_chain, cur_state)
    {acc, cur_chain, cur_state} = scenario_cross_epoch_ping_pong(env, acc, cur_chain, cur_state)
    {acc, cur_chain, cur_state} = scenario_4kf_empty_end_epoch(env, acc, cur_chain, cur_state)

    {acc, env, cur_chain, cur_state} =
      scenario_chaos_forks(env, acc, cur_chain, cur_state, seed, fork_steps)

    {acc, final_chain, final_state} =
      scenario_k_over_refused(env, acc, cur_chain, cur_state)

    {ot, tt} = settle_and_read_tips(env, 3_000)

    res = %{
      scenarios: Enum.reverse(acc.scenarios),
      divergences: Enum.reverse(acc.divergences)
    }

    {res, env, final_chain, final_state, ot, tt}
  end

  defp scenario_longer_reorg(env, acc, base_chain, base_state) do
    {fork_a_blks, _st_a} = ChainForge.forge_chain(base_state, 4, pool: :pool1)
    chain_a = base_chain ++ fork_a_blks
    MockPeer.set_chain(env.peer_a, chain_a)
    wait_both_at_hash!(env, List.last(chain_a).hash, 15_000)

    {fork_b_blks, st_b} = ChainForge.forge_chain(base_state, 6, pool: :pool2)
    chain_b = base_chain ++ fork_b_blks
    MockPeer.set_chain(env.peer_b, chain_b)
    {ot, tt} = wait_both_at_hash!(env, List.last(chain_b).hash, 15_000)
    MockPeer.set_chain(env.peer_a, chain_b)

    acc =
      record_3a(
        acc,
        "longer_chain_reorg_4_vs_6",
        ot,
        tt,
        ot["hash"] == tt["hash"],
        env.repros_dir
      )

    {acc, chain_b, st_b}
  end

  defp scenario_equal_length_vrf_tie(env, acc, base_chain, base_state) do
    next_s = base_state.tip.slot + 1

    {chain_a, st_a, chain_b, st_b} =
      case ChainForge.find_same_slot_pair(base_state, next_s) do
        {:ok, s, vrf1, vrf2, t_ps, ls, pds} ->
          {:ok, b1, s1} =
            ChainForge.forge_at_slot(base_state, :pool1, s, vrf1, t_ps, ls, pds, [], [])

          {:ok, b2, s2} =
            ChainForge.forge_at_slot(base_state, :pool2, s, vrf2, t_ps, ls, pds, [], [])

          {base_chain ++ [b1], s1, base_chain ++ [b2], s2}

        nil ->
          {:ok, b1, s1} = ChainForge.forge_next(base_state, pool: :pool1)
          {:ok, b2, s2} = ChainForge.forge_next(base_state, pool: :pool2)
          {base_chain ++ [b1], s1, base_chain ++ [b2], s2}
      end

    MockPeer.set_chain(env.peer_a, chain_a)
    MockPeer.set_chain(env.peer_b, chain_b)
    {ot, tt} = settle_and_read_tips(env, 3_500)

    {win_chain, win_state} =
      if ot["hash"] == Base.encode16(List.last(chain_b).hash, case: :lower),
        do: {chain_b, st_b},
        else: {chain_a, st_a}

    MockPeer.set_chain(env.peer_a, win_chain)
    MockPeer.set_chain(env.peer_b, win_chain)

    acc =
      record_3a(
        acc,
        "equal_length_vrf_tiebreaker",
        ot,
        tt,
        ot["hash"] == tt["hash"],
        env.repros_dir
      )

    {acc, win_chain, win_state}
  end

  defp scenario_ocert_tiebreaker(env, acc, base_chain, base_state) do
    {base_chain, base_state} = refresh_pool_kes_for_3a(env, base_chain, base_state, 40)
    seq_cur = base_state.pools.pool1.base_creds.ocert_seq_no
    {:ok, b_low, _s_low} = ChainForge.forge_next(base_state, pool: :pool1, ocert_seq_no: seq_cur)
    chain_low = base_chain ++ [b_low]

    set_all_peers(env, chain_low)
    wait_both_at_hash!(env, b_low.hash, 15_000)

    {:ok, b_high, st_high} =
      ChainForge.forge_next(base_state, pool: :pool1, ocert_seq_no: seq_cur + 1)

    chain_high = base_chain ++ [b_high]
    MockPeer.set_chain(env.peer_b, chain_high)
    {ot, tt} = settle_and_read_tips(env, 3_500)

    set_all_peers(env, chain_high)
    b_high_hex = Base.encode16(b_high.hash, case: :lower)
    expected_ok? = ot["hash"] == tt["hash"] and ot["hash"] == b_high_hex
    acc = record_3a(acc, "same_slot_ocert_seq_tiebreaker", ot, tt, expected_ok?, env.repros_dir)
    {acc, chain_high, st_high}
  end

  defp forge_dense_branch(anchor_state, len, first_pool) when len >= 1 do
    {:ok, b1, s1} = ChainForge.forge_next(anchor_state, pool: first_pool)
    {rest, s_end} = ChainForge.forge_chain(s1, len - 1, pool: :any)
    {[b1 | rest], s_end}
  end

  defp scenario_k_exact(env, acc, anchor_chain, anchor_state) do
    {ext_10, _} = forge_dense_branch(anchor_state, 10, :pool1)
    chain_10 = anchor_chain ++ ext_10
    set_all_peers(env, chain_10)
    wait_both_at_hash!(env, List.last(chain_10).hash, 15_000)

    {ext_11, st_11} = forge_dense_branch(anchor_state, 11, :pool2)
    true = hd(ext_10).hash != hd(ext_11).hash

    chain_11 = anchor_chain ++ ext_11
    MockPeer.set_chain(env.peer_b, chain_11)
    {ot_k, tt_k} = wait_both_at_hash!(env, List.last(chain_11).hash, 15_000)
    set_all_peers(env, chain_11)

    acc =
      record_3a(
        acc,
        "rollback_exact_k10",
        ot_k,
        tt_k,
        ot_k["hash"] == tt_k["hash"],
        env.repros_dir
      )

    {acc, chain_11, st_11}
  end

  defp scenario_k_over_refused(env, acc, base2, st_11) do
    {deep_12, deep_state_12} = forge_dense_branch(st_11, 12, :pool1)
    chain_deep = base2 ++ deep_12
    set_all_peers(env, chain_deep)
    deep_hash = List.last(chain_deep).hash
    wait_both_at_hash!(env, deep_hash, 15_000)

    {illegal_14, _} = forge_dense_branch(st_11, 14, :pool2)
    true = hd(deep_12).hash != hd(illegal_14).hash
    MockPeer.set_chain(env.peer_b, base2 ++ illegal_14)
    {ot_gt, tt_gt} = settle_and_read_tips(env, 3_500)
    set_all_peers(env, chain_deep)

    deep_hex = Base.encode16(deep_hash, case: :lower)
    refused_ok? = ot_gt["hash"] == tt_gt["hash"] and ot_gt["hash"] == deep_hex
    acc = record_3a(acc, "rollback_over_k12_refused", ot_gt, tt_gt, refused_ok?, env.repros_dir)
    {acc, chain_deep, deep_state_12}
  end

  defp scenario_epoch_rollback(env, acc, cur_chain, cur_state) do
    cur_slot = cur_state.tip.slot
    cur_ep = Consensus.SlotClock.slot_to_epoch(cur_state.clock, cur_slot)
    target_boundary = Consensus.SlotClock.epoch_first_slot(cur_state.clock, cur_ep + 1)

    pre_blocks_needed = max(div(max(target_boundary - cur_slot - 4, 0), 2), 1)
    {pre_blks, anchor_state} = forge_until_slot_lt(cur_state, target_boundary, pre_blocks_needed)
    anchor_chain = cur_chain ++ pre_blks

    MockPeer.set_chain(env.peer_a, anchor_chain)
    MockPeer.set_chain(env.peer_b, anchor_chain)
    wait_both_at_hash!(env, List.last(anchor_chain).hash, 15_000)

    {:ok, e1_a1, s_a1} = ChainForge.forge_next(anchor_state, min_slot: target_boundary)
    {:ok, e1_a2, _} = ChainForge.forge_next(s_a1)
    chain_a = anchor_chain ++ [e1_a1, e1_a2]

    MockPeer.set_chain(env.peer_a, chain_a)
    wait_both_at_hash!(env, e1_a2.hash, 15_000)

    {:ok, e1_b1, s_b1} = ChainForge.forge_next(anchor_state, min_slot: target_boundary + 1)
    {:ok, e1_b2, s_b2} = ChainForge.forge_next(s_b1)
    {:ok, e1_b3, s_b3} = ChainForge.forge_next(s_b2)
    chain_b = anchor_chain ++ [e1_b1, e1_b2, e1_b3]

    MockPeer.set_chain(env.peer_b, chain_b)
    {ot, tt} = wait_both_at_hash!(env, e1_b3.hash, 15_000)
    MockPeer.set_chain(env.peer_a, chain_b)

    ok? = ot["hash"] == tt["hash"] and ot["epoch"] >= cur_ep + 1
    acc = record_3a(acc, "epoch_boundary_rollback_reorg", ot, tt, ok?, env.repros_dir)
    {acc, chain_b, s_b3}
  end

  defp scenario_chaos_forks(env, acc, cur_chain, cur_state, seed, fork_steps) do
    rand0 = :rand.seed(:exsss, {seed, 31, 77})
    history = [{cur_chain, cur_state}]
    sigkill_step = if fork_steps >= 10, do: div(fork_steps, 2), else: -1
    peers = [env.peer_a, env.peer_b, env.peer_c, env.peer_d]
    init_best = {cur_chain, cur_state}

    {final_acc, final_env, final_hist, final_best, _r} =
      Enum.reduce(1..max(fork_steps, 0)//1, {acc, env, history, init_best, rand0}, fn step_idx,
                                                                                      {c_acc,
                                                                                       c_env,
                                                                                       hist,
                                                                                       {best_c,
                                                                                        best_s},
                                                                                       r} ->
        if fork_steps == 0 do
          {c_acc, c_env, hist, {best_c, best_s}, r}
        else
          max_back = min(length(hist) - 1, 3)
          {back_idx, r1} = :rand.uniform_s(max_back + 1, r)
          {anc_chain, anc_state} = Enum.at(hist, back_idx - 1)
          {len, r2} = :rand.uniform_s(3, r1)

          hot_peers =
            case Enum.filter(peers, &(MockPeer.stats(&1).subscribers >= 2)) do
              [] -> peers
              list -> list
            end

          {peer_pick, r3} = :rand.uniform_s(length(hot_peers), r2)
          {slot_bump, r4} = :rand.uniform_s(2, r3)

          min_s = anc_state.tip.slot + slot_bump
          {new_blks, next_st} = ChainForge.forge_chain(anc_state, len, min_slot: min_s)
          new_chain = anc_chain ++ new_blks

          target_peer = Enum.at(hot_peers, peer_pick - 1)
          MockPeer.set_chain(target_peer, new_chain)
          {ot, tt} = settle_and_converge_tips(c_env, 600, 5_000)

          step_ok? = ot["hash"] == tt["hash"]

          c_acc =
            record_3a(
              c_acc,
              "chaos_fork_step_#{step_idx}",
              ot,
              tt,
              step_ok?,
              c_env.repros_dir
            )

          {c_acc, next_env} =
            if step_idx == sigkill_step do
              restarted_env = sigkill_and_restart_tonic!(c_env)
              {ot_r, tt_r} = wait_tips_converge!(restarted_env, 30_000)

              r_acc =
                record_3a(
                  c_acc,
                  "chaos_sigkill_recovery",
                  ot_r,
                  tt_r,
                  ot_r["hash"] == tt_r["hash"],
                  restarted_env.repros_dir
                )

              {r_acc, restarted_env}
            else
              {c_acc, c_env}
            end

          candidates = [{new_chain, next_st} | hist]

          {next_best_c, next_best_s} =
            Enum.find(candidates, fn {c, _} -> to_hex(List.last(c).hash) == ot["hash"] end) ||
              if(length(new_chain) > length(best_c),
                do: {new_chain, next_st},
                else: {best_c, best_s}
              )

          next_hist =
            candidates
            |> Enum.filter(fn {c, _} -> shares_recent_anchor?(c, next_best_c, 7) end)
            |> Enum.uniq_by(fn {c, _} -> List.last(c).hash end)
            |> Enum.take(32)

          next_hist =
            if next_hist == [], do: [{next_best_c, next_best_s}], else: next_hist

          {c_acc, next_env, next_hist, {next_best_c, next_best_s}, r4}
        end
      end)

    {ot, _tt} = settle_and_converge_tips(final_env, 800, 2_500)

    {win_chain, win_state} =
      Enum.find(final_hist, fn {c, _} -> to_hex(List.last(c).hash) == ot["hash"] end) ||
        final_best

    set_all_peers(final_env, win_chain)
    wait_both_at_hash!(final_env, List.last(win_chain).hash, 15_000)
    {final_acc, final_env, win_chain, win_state}
  end

  defp shares_recent_anchor?(chain, best_chain, max_depth) do
    anchor_idx = max(length(best_chain) - max_depth - 1, 0)

    case {Enum.at(chain, anchor_idx), Enum.at(best_chain, anchor_idx)} do
      {%{hash: h1}, %{hash: h2}} -> h1 == h2
      _ -> false
    end
  end

  defp settle_and_converge_tips(env, min_wait_ms, max_wait_ms) do
    Process.sleep(min_wait_ms)
    deadline = System.monotonic_time(:millisecond) + max(max_wait_ms - min_wait_ms, 0)
    do_settle_converge_tips(env, deadline)
  end

  defp do_settle_converge_tips(env, deadline) do
    ot = Devnet.query_tip!(env.cli_bin, env.cnode_sock)
    tt = Devnet.query_tip!(env.cli_bin, env.tonic_sock)

    if (ot["hash"] != nil and ot["hash"] == tt["hash"]) or
         System.monotonic_time(:millisecond) >= deadline do
      {ot, tt}
    else
      Process.sleep(150)
      do_settle_converge_tips(env, deadline)
    end
  end

  defp scenario_equal_length_depth_k_vrf_tie(env, acc, base_chain, base_state) do
    {anchor_chain, _anchor_state, ext_a0, _st_a0, ext_b0, _st_b0, b_a, next_a, b_b, next_b} =
      build_dense_depth_k_tie_pair(base_chain, base_state, 0)

    if length(anchor_chain) > length(base_chain) do
      set_all_peers(env, anchor_chain)
      wait_both_at_hash!(env, List.last(anchor_chain).hash, 15_000)
    end

    chain_a = anchor_chain ++ ext_a0 ++ [b_a]
    chain_b = anchor_chain ++ ext_b0 ++ [b_b]
    {vrf_a_out, _} = b_a.header_body.vrf_result
    {vrf_b_out, _} = b_b.header_body.vrf_result

    {first_chain, second_chain, win_chain, win_state} =
      if vrf_b_out < vrf_a_out do
        {chain_a, chain_b, chain_b, next_b}
      else
        {chain_b, chain_a, chain_a, next_a}
      end

    MockPeer.set_chain(env.peer_a, first_chain)
    wait_both_at_hash!(env, List.last(first_chain).hash, 15_000)

    MockPeer.set_chain(env.peer_b, second_chain)
    {ot, tt} = wait_both_at_hash!(env, List.last(win_chain).hash, 15_000)
    set_all_peers(env, win_chain)

    acc =
      record_3a(
        acc,
        "equal_length_depth_k10_vrf_tiebreaker",
        ot,
        tt,
        ot["hash"] == tt["hash"],
        env.repros_dir
      )

    {acc, win_chain, win_state}
  end

  defp build_dense_depth_k_tie_pair(cur_chain, cur_state, attempt) do
    sw = SlotClock.stability_window(cur_state.clock)
    max_for = cur_state.tip.slot + 1 + sw
    {:ok, a1, sa1} = ChainForge.forge_next(cur_state, pool: :pool1)
    {a_mid, st_a0} = ChainForge.forge_chain(sa1, 8, pool: :any)
    ext_a0 = [a1 | a_mid]

    {:ok, b1, sb1} = ChainForge.forge_next(cur_state, pool: :pool2)
    min_b2 = if b1.slot == a1.slot, do: b1.slot + 2, else: b1.slot + 1
    {:ok, b2, sb2} = ChainForge.forge_next(sb1, pool: :any, min_slot: min_b2)
    {b_mid, st_b0} = ChainForge.forge_chain(sb2, 7, pool: :any)
    ext_b0 = [b1, b2 | b_mid]
    true = hd(ext_a0).hash != hd(ext_b0).hash

    tail_min = max(st_a0.tip.slot, st_b0.tip.slot) + 1

    same_slot =
      case ChainForge.find_same_slot_pair(st_a0, st_b0, tail_min) do
        {:ok, s, {vrf1, t1, ls1, pd1}, {vrf2, t2, ls2, pd2}} when s < max_for ->
          {:ok, t_a, s_a} =
            ChainForge.forge_at_slot(st_a0, :pool1, s, vrf1, t1, ls1, pd1, [], [])

          {:ok, t_b, s_b} =
            ChainForge.forge_at_slot(st_b0, :pool2, s, vrf2, t2, ls2, pd2, [], [])

          {:ok, t_a, s_a, t_b, s_b}

        _ ->
          :retry
      end

    case same_slot do
      {:ok, b_a, next_a, b_b, next_b} ->
        {cur_chain, cur_state, ext_a0, st_a0, ext_b0, st_b0, b_a, next_a, b_b, next_b}

      :retry when attempt < 16 ->
        {:ok, step_blk, step_st} = ChainForge.forge_next(cur_state, pool: :any)
        build_dense_depth_k_tie_pair(cur_chain ++ [step_blk], step_st, attempt + 1)
    end
  end

  defp scenario_candidate_too_sparse_fork(env, acc, base_chain, base_state) do
    {anchor_chain, _anchor_state, ext_a, st_a, ext_b0, _st_b0, b10_sparse} =
      build_sparse_depth_k_fork_pair(base_chain, base_state, 0)

    if length(anchor_chain) > length(base_chain) do
      set_all_peers(env, anchor_chain)
      wait_both_at_hash!(env, List.last(anchor_chain).hash, 15_000)
    end

    first_chain = anchor_chain ++ ext_a
    first_tip_hash = List.last(first_chain).hash
    first_tip_hex = Base.encode16(first_tip_hash, case: :lower)
    set_all_peers(env, first_chain)
    wait_both_at_hash!(env, first_tip_hash, 15_000)

    second_chain = anchor_chain ++ ext_b0 ++ [b10_sparse]
    MockPeer.set_chain(env.peer_b, second_chain)
    {ot, tt} = settle_and_read_tips(env, 3_500)

    set_all_peers(env, first_chain)
    wait_peer_subscribers!(env.peer_b, 2, 45_000)

    expected_ok? = ot["hash"] == tt["hash"] and ot["hash"] == first_tip_hex

    acc =
      record_3a(
        acc,
        "candidate_too_sparse_depth_k_fork_rejected",
        ot,
        tt,
        expected_ok?,
        env.repros_dir
      )

    {acc, first_chain, st_a}
  end

  defp build_sparse_depth_k_fork_pair(cur_chain, cur_state, attempt) do
    sw = SlotClock.stability_window(cur_state.clock)
    max_for = cur_state.tip.slot + 1 + sw
    {ext_a, st_a} = forge_dense_branch(cur_state, 10, :pool1)
    {ext_b0, st_b0} = forge_dense_branch(cur_state, 9, :pool2)
    true = hd(ext_a).hash != hd(ext_b0).hash

    if st_a.tip.slot < max_for and st_b0.tip.slot < max_for do
      {:ok, b10_sparse, _st_b10} = ChainForge.forge_next(st_b0, pool: :any, min_slot: max_for)
      {cur_chain, cur_state, ext_a, st_a, ext_b0, st_b0, b10_sparse}
    else
      if attempt < 16 do
        {:ok, step_blk, step_st} = ChainForge.forge_next(cur_state, pool: :any)
        build_sparse_depth_k_fork_pair(cur_chain ++ [step_blk], step_st, attempt + 1)
      else
        {:ok, b10_sparse, _st_b10} = ChainForge.forge_next(st_b0, pool: :any, min_slot: max_for)
        {cur_chain, cur_state, ext_a, st_a, ext_b0, st_b0, b10_sparse}
      end
    end
  end

  defp scenario_valid_prefix_invalid_leaf(env, acc, base_chain, base_state) do
    {a_blks, _st_a} = ChainForge.forge_chain(base_state, 3, pool: :pool1)
    chain_a = base_chain ++ a_blks
    set_all_peers(env, chain_a)
    wait_both_at_hash!(env, List.last(chain_a).hash, 15_000)

    {f_prefix, st_f3} = ChainForge.forge_chain(base_state, 3, pool: :pool2)
    {:ok, f4_good, st_f4} = ChainForge.forge_next(st_f3, pool: :pool2)
    {:ok, f5_good, st_f5} = ChainForge.forge_next(st_f4, pool: :pool1)

    <<b0, rest::binary>> = f4_good.header_body.block_body_hash
    bad_hash = <<Bitwise.bxor(b0, 1)>> <> rest

    {:ok, f4_bad, _} =
      ChainForge.forge_at_slot(
        st_f3,
        f4_good.pool_key,
        f4_good.slot,
        f4_good.header_body.vrf_result,
        st_f3.praos_state,
        st_f3.ledger_state,
        st_f3.pool_distrs,
        [],
        mutate_only: true,
        override_body_hash: bad_hash
      )

    MockPeer.set_chain(env.peer_b, base_chain ++ f_prefix ++ [f4_bad])
    {ot_mid, tt_mid} = settle_and_read_tips(env, 2_500)
    mid_ok? = ot_mid["hash"] == tt_mid["hash"]

    chain_b_good = base_chain ++ f_prefix ++ [f4_good, f5_good]
    MockPeer.set_chain(env.peer_b, chain_b_good)
    {ot, tt} = wait_both_at_hash!(env, f5_good.hash, 15_000)
    set_all_peers(env, chain_b_good)

    acc =
      record_3a(
        acc,
        "valid_prefix_invalid_leaf_not_poisoned",
        ot,
        tt,
        mid_ok? and ot["hash"] == tt["hash"],
        env.repros_dir
      )

    {acc, chain_b_good, st_f5}
  end

  defp scenario_blockfetch_interruption(env, acc, base_chain, base_state) do
    {ext_blks, next_st} = ChainForge.forge_chain(base_state, 4)
    full_chain = base_chain ++ ext_blks
    tip_hash = List.last(full_chain).hash

    MockPeer.set_fault_mode(env.peer_c, :truncate_one)
    MockPeer.set_chain(env.peer_c, full_chain)
    Process.sleep(800)

    MockPeer.set_fault_mode(env.peer_c, :none)
    MockPeer.set_chain(env.peer_d, full_chain)
    {ot, tt} = wait_both_at_hash!(env, tip_hash, 25_000)
    set_all_peers(env, full_chain)

    acc =
      record_3a(
        acc,
        "blockfetch_truncate_failover",
        ot,
        tt,
        ot["hash"] == tt["hash"],
        env.repros_dir
      )

    {acc, full_chain, next_st}
  end

  defp scenario_cross_epoch_ping_pong(env, acc, cur_chain, cur_state) do
    cur_slot = cur_state.tip.slot
    cur_ep = SlotClock.slot_to_epoch(cur_state.clock, cur_slot)
    target_boundary = SlotClock.epoch_first_slot(cur_state.clock, cur_ep + 1)

    pre_blocks = max(target_boundary - cur_slot, 1)
    {pre_blks, anchor_state} = forge_until_slot_lt(cur_state, target_boundary, pre_blocks)
    anchor_chain = cur_chain ++ pre_blks
    set_all_peers(env, anchor_chain)
    wait_both_at_hash!(env, List.last(anchor_chain).hash, 15_000)

    {:ok, a1, s_a1} = ChainForge.forge_next(anchor_state, min_slot: target_boundary, pool: :pool1)
    tx_a = ChainForge.build_signed_tx(s_a1, send_coin: 3_000_000, fee: 200_000)
    {:ok, a2, s_a2} = ChainForge.forge_next(s_a1, pool: :pool1, txs: [tx_a])
    {:ok, a3, s_a3} = ChainForge.forge_next(s_a2, pool: :pool1)
    chain_a = anchor_chain ++ [a1, a2, a3]

    MockPeer.set_chain(env.peer_a, chain_a)
    wait_both_at_hash!(env, a3.hash, 15_000)

    tx_b = ChainForge.build_signed_tx(anchor_state, send_coin: 4_500_000, fee: 220_000)

    {:ok, b1, s_b1} =
      ChainForge.forge_next(anchor_state,
        min_slot: target_boundary + 1,
        pool: :pool2,
        txs: [tx_b]
      )

    {b_rest, _s_b5} = ChainForge.forge_chain(s_b1, 4, pool: :pool2)
    chain_b = anchor_chain ++ [b1 | b_rest]

    MockPeer.set_chain(env.peer_b, chain_b)
    wait_both_at_hash!(env, List.last(chain_b).hash, 15_000)

    {a_ext, s_a7} = ChainForge.forge_chain(s_a3, 4, pool: :pool1)
    chain_a2 = chain_a ++ a_ext
    MockPeer.set_chain(env.peer_a, chain_a2)
    {ot, tt} = wait_both_at_hash!(env, List.last(chain_a2).hash, 15_000)
    set_all_peers(env, chain_a2)

    {lsq_ok?, lsq_diffs} = compare_lsq(env)

    acc =
      record_3a(
        acc,
        "cross_epoch_ping_pong_lsq_parity",
        ot,
        tt,
        ot["hash"] == tt["hash"] and lsq_ok?,
        env.repros_dir,
        lsq_diffs
      )

    {acc, chain_a2, s_a7}
  end

  defp scenario_4kf_empty_end_epoch(env, acc, cur_chain, cur_state) do
    cur_slot = cur_state.tip.slot
    cur_ep = SlotClock.slot_to_epoch(cur_state.clock, cur_slot)
    next_ep_start = SlotClock.epoch_first_slot(cur_state.clock, cur_ep + 1)
    rsw = SlotClock.randomness_stabilisation_window(cur_state.clock, cur_slot)
    freeze_slot = next_ep_start - rsw

    {pre_state, pre_chain} =
      if cur_slot < freeze_slot - 2 do
        need = max(freeze_slot - cur_slot, 1)
        {blks, st} = forge_until_slot_lt(cur_state, freeze_slot - 1, need)
        {st, cur_chain ++ blks}
      else
        ep2_start = SlotClock.epoch_first_slot(cur_state.clock, cur_ep + 2)
        ep1_rsw = SlotClock.randomness_stabilisation_window(cur_state.clock, next_ep_start)
        next_freeze = ep2_start - ep1_rsw

        {blks_to_e1, st1} =
          forge_until_slot_lt(cur_state, next_ep_start, max(next_ep_start - cur_slot, 1))

        {:ok, e1_0, st2} = ChainForge.forge_next(st1, min_slot: next_ep_start)

        {blks_pre_f, st3} =
          forge_until_slot_lt(st2, next_freeze - 1, max(next_freeze - e1_0.slot, 1))

        {st3, cur_chain ++ blks_to_e1 ++ [e1_0 | blks_pre_f]}
      end

    set_all_peers(env, pre_chain)
    wait_both_at_hash!(env, List.last(pre_chain).hash, 15_000)

    ep_here = SlotClock.slot_to_epoch(pre_state.clock, pre_state.tip.slot)
    ep_end_next = SlotClock.epoch_first_slot(pre_state.clock, ep_here + 1)
    rsw_here = SlotClock.randomness_stabilisation_window(pre_state.clock, pre_state.tip.slot)
    f_slot = ep_end_next - rsw_here

    {:ok, a_pre, sa1} =
      ChainForge.forge_next(pre_state, min_slot: max(pre_state.tip.slot + 1, f_slot - 4))

    {:ok, a_post, _sa2} = ChainForge.forge_next(sa1, min_slot: f_slot + 25)
    chain_a = pre_chain ++ [a_pre, a_post]

    MockPeer.set_chain(env.peer_a, chain_a)
    wait_both_at_hash!(env, a_post.hash, 15_000)

    {:ok, b_mid, sb1} = ChainForge.forge_next(pre_state, min_slot: f_slot + 2)
    {:ok, b_sparse1, sb2} = ChainForge.forge_next(sb1, min_slot: f_slot + 20)
    {:ok, b_sparse2, sb3} = ChainForge.forge_next(sb2, min_slot: f_slot + 35)
    chain_b = pre_chain ++ [b_mid, b_sparse1, b_sparse2]

    MockPeer.set_chain(env.peer_b, chain_b)
    wait_both_at_hash!(env, b_sparse2.hash, 15_000)
    set_all_peers(env, chain_b)

    {:ok, b_next1, sb4} = ChainForge.forge_next(sb3, min_slot: ep_end_next + 1)
    chain_b_ep6 = chain_b ++ [b_next1]
    set_all_peers(env, chain_b_ep6)
    {ot, tt} = wait_both_at_hash!(env, b_next1.hash, 15_000)

    acc =
      record_3a(
        acc,
        "4kf_nonce_freeze_and_empty_end_rollback",
        ot,
        tt,
        ot["hash"] == tt["hash"],
        env.repros_dir
      )

    {acc, chain_b_ep6, sb4}
  end

  defp sigkill_and_restart_tonic!(env) do
    peers = [env.peer_a, env.peer_b, env.peer_c, env.peer_d]
    pre_hot = Enum.count(peers, &(MockPeer.stats(&1).subscribers >= 2))
    {port, os_pid} = env.tonic_proc
    IO.puts("Injecting mid-chaos SIGKILL (pid=#{os_pid}) on Tonic and recovering from DB...")
    System.cmd("kill", ["-9", Integer.to_string(os_pid)], stderr_to_stdout: true)

    try do
      if Port.info(port) != nil, do: Port.close(port)
    catch
      _, _ -> :ok
    end

    Process.sleep(400)
    File.rm(env.tonic_sock)
    restarted = Devnet.start_tonic_process!(env, env.topo_path, nil, append_log?: true)
    next_env = %{env | tonic_proc: restarted}

    Devnet.wait_tonic_ready!(
      next_env.cli_bin,
      next_env.tonic_sock,
      next_env.tonic_metrics_port,
      next_env.tonic_log,
      60_000
    )

    wait_recovered_peers_subscribed!(next_env, max(1, min(2, pre_hot)), 30_000)
    next_env
  end

  defp wait_tips_converge!(env, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_tips_converge(env, deadline)
  end

  defp do_wait_tips_converge(env, deadline) do
    ot = Devnet.query_tip!(env.cli_bin, env.cnode_sock)
    tt = Devnet.query_tip!(env.cli_bin, env.tonic_sock)

    if ot["hash"] != nil and ot["hash"] == tt["hash"] do
      {ot, tt}
    else
      if System.monotonic_time(:millisecond) >= deadline do
        {ot, tt}
      else
        Process.sleep(250)
        do_wait_tips_converge(env, deadline)
      end
    end
  end

  defp compare_lsq(env) do
    cli = env.cli_bin
    cs = env.cnode_sock
    ts = env.tonic_sock

    queries = [
      {:tip, ["conway", "query", "tip"]},
      {:protocol_parameters, ["conway", "query", "protocol-parameters"]},
      {:stake_distribution, ["conway", "query", "stake-distribution"]},
      {:stake_snapshot, ["conway", "query", "stake-snapshot", "--all-stake-pools"]},
      {:gov_state, ["conway", "query", "gov-state"]},
      {:drep_state, ["conway", "query", "drep-state", "--all-dreps"]},
      {:utxo_whole, ["conway", "query", "utxo", "--whole-utxo", "--output-json"]}
    ]

    query_diffs =
      Enum.flat_map(queries, fn {q_name, args} ->
        o_val = query_cli_json!(cli, cs, args)
        t_val = query_cli_json!(cli, ts, args)

        case SoakRunner.diff_state_maps(q_name, o_val, t_val) do
          {:ok, _} -> []
          {:mismatch, diff} -> [%{query: q_name, oracle: diff.oracle, tonic: diff.tonic}]
        end
      end)

    o_treas = query_cli_text!(cli, cs, ["conway", "query", "treasury"])
    t_treas = query_cli_text!(cli, ts, ["conway", "query", "treasury"])

    treas_diffs =
      if o_treas == t_treas do
        []
      else
        [%{query: :treasury, oracle: o_treas, tonic: t_treas}]
      end

    diffs = query_diffs ++ treas_diffs
    {diffs == [], diffs}
  end

  defp query_cli_json!(cli_bin, sock_path, args) do
    query_cli_text!(cli_bin, sock_path, args) |> JSON.decode!()
  end

  defp query_cli_text!(cli_bin, sock_path, args) do
    {out, 0} =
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

    String.trim(out)
  end

  defp set_all_peers(env, chain) do
    Enum.each([env.peer_a, env.peer_b, env.peer_c, env.peer_d], fn peer ->
      MockPeer.set_chain(peer, chain)
    end)
  end

  defp wait_all_peers_subscribed!(env, timeout_ms) do
    Enum.each([env.peer_a, env.peer_b, env.peer_c, env.peer_d], fn peer ->
      wait_peer_subscribers!(peer, 2, timeout_ms)
    end)
  end

  defp wait_recovered_peers_subscribed!(env, min_shared, timeout_ms) do
    peers = [env.peer_a, env.peer_b, env.peer_c, env.peer_d]
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_recovered_peers_subscribed(peers, min_shared, deadline)
  end

  defp do_wait_recovered_peers_subscribed(peers, min_shared, deadline) do
    counts = Enum.map(peers, &MockPeer.stats(&1).subscribers)
    all_connected? = Enum.all?(counts, &(&1 >= 1))
    shared_count = Enum.count(counts, &(&1 >= 2))

    if all_connected? and shared_count >= min_shared do
      :ok
    else
      if System.monotonic_time(:millisecond) > deadline do
        Mix.raise(
          "Timed out waiting for recovery subscriptions (counts=#{inspect(counts)}, min_shared=#{min_shared})"
        )
      else
        Process.sleep(150)
        do_wait_recovered_peers_subscribed(peers, min_shared, deadline)
      end
    end
  end

  defp refresh_pool_kes_for_3a(env, chain, state, max_age \\ 58) do
    Enum.reduce([:pool1, :pool2], {chain, state}, fn pkey, {cur_chain, cur_state} ->
      creds = cur_state.pools[pkey].base_creds
      abs_kp = Consensus.SlotClock.slot_to_kes_period(cur_state.clock, cur_state.tip.slot)

      if abs_kp >= creds.start_kes_period + max_age do
        {:ok, blk, next_st} = ChainForge.forge_next(cur_state, pool: pkey, force_rotate: true)
        next_chain = cur_chain ++ [blk]
        set_all_peers(env, next_chain)
        wait_both_at_hash!(env, blk.hash, 15_000)
        {next_chain, next_st}
      else
        {cur_chain, cur_state}
      end
    end)
  end

  defp forge_until_slot_lt(state, max_slot, max_blocks) do
    Enum.reduce_while(1..max_blocks, {[], state}, fn _i, {acc, st} ->
      case ChainForge.forge_next(st) do
        {:ok, cand, next_st} when cand.slot < max_slot ->
          {:cont, {acc ++ [cand], next_st}}

        _ ->
          {:halt, {acc, st}}
      end
    end)
  end

  defp wait_peer_subscribers!(peer, min_count, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_peer_subscribers(peer, min_count, deadline)
  end

  defp do_wait_peer_subscribers(peer, min_count, deadline) do
    st = MockPeer.stats(peer)

    if st.subscribers >= min_count do
      :ok
    else
      if System.monotonic_time(:millisecond) > deadline do
        Mix.raise(
          "Timed out waiting for >= #{min_count} peer subscribers (got #{st.subscribers})"
        )
      else
        Process.sleep(150)
        do_wait_peer_subscribers(peer, min_count, deadline)
      end
    end
  end

  defp wait_both_at_hash!(env, target_hash, timeout_ms) do
    target_hex = to_hex(target_hash)
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_both_at_hash(env, target_hex, deadline)
  end

  defp do_wait_both_at_hash(env, target_hex, deadline) do
    ot = Devnet.query_tip!(env.cli_bin, env.cnode_sock)
    tt = Devnet.query_tip!(env.cli_bin, env.tonic_sock)

    if ot["hash"] == target_hex and tt["hash"] == target_hex do
      {ot, tt}
    else
      if System.monotonic_time(:millisecond) > deadline do
        Mix.raise(
          "Timed out waiting for both tips at #{target_hex}: oracle=#{inspect(ot)} tonic=#{inspect(tt)}"
        )
      else
        Process.sleep(150)
        do_wait_both_at_hash(env, target_hex, deadline)
      end
    end
  end

  defp wait_mutation_outcome(env, base_hash, mut_hash, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_mutation_outcome(env, to_hex(base_hash), to_hex(mut_hash), deadline)
  end

  defp to_hex(bin) when is_binary(bin) and byte_size(bin) == 32,
    do: Base.encode16(bin, case: :lower)

  defp to_hex(hex) when is_binary(hex), do: hex

  defp do_wait_mutation_outcome(env, base_hex, mut_hex, deadline) do
    ot = Devnet.query_tip!(env.cli_bin, env.cnode_sock)
    tt = Devnet.query_tip!(env.cli_bin, env.tonic_sock)
    oh = ot["hash"]
    th = tt["hash"]

    cond do
      oh == mut_hex and th == mut_hex ->
        {:both_adopt, ot, tt}

      System.monotonic_time(:millisecond) >= deadline ->
        cond do
          oh == base_hex and th == base_hex -> {:both_reject, ot, tt}
          true -> {:divergence, ot, tt}
        end

      true ->
        Process.sleep(150)
        do_wait_mutation_outcome(env, base_hex, mut_hex, deadline)
    end
  end

  defp settle_and_read_tips(env, wait_ms) do
    deadline = System.monotonic_time(:millisecond) + wait_ms
    do_settle_tips(env, deadline)
  end

  defp do_settle_tips(env, deadline) do
    ot = Devnet.query_tip!(env.cli_bin, env.cnode_sock)
    tt = Devnet.query_tip!(env.cli_bin, env.tonic_sock)

    if System.monotonic_time(:millisecond) >= deadline do
      {ot, tt}
    else
      Process.sleep(200)
      do_settle_tips(env, deadline)
    end
  end

  defp record_2a(acc, name, status, ot, tt, mut_entry, div?, repros_dir) do
    counts = Map.update(acc.counts, status, 1, &(&1 + 1))

    entry = %{
      name: name,
      status: status,
      block_hash: Base.encode16(mut_entry.hash, case: :lower),
      slot: mut_entry.slot,
      oracle_tip: ot,
      tonic_tip: tt
    }

    divs =
      if div? do
        save_block_repro!(repros_dir, entry, mut_entry)
        [entry | acc.divergences]
      else
        acc.divergences
      end

    %{acc | counts: counts, divergences: divs, cases: [entry | acc.cases]}
  end

  defp record_3a(acc, name, ot, tt, ok?, repros_dir, lsq_diffs \\ []) do
    entry =
      %{
        name: name,
        matched: ok?,
        oracle_tip: ot,
        tonic_tip: tt
      }
      |> then(fn m ->
        if lsq_diffs == [], do: m, else: Map.put(m, :lsq_diffs, lsq_diffs)
      end)

    divs =
      if ok? do
        acc.divergences
      else
        dir = Path.join(repros_dir, "fork_#{name}")
        File.mkdir_p!(dir)
        File.write!(Path.join(dir, "meta.json"), JSON.encode!(entry))

        ReproBundle.dump!(
          suite: "fuzz_chain_3a",
          case_name: name,
          genesis_dir: Path.join(Path.dirname(repros_dir), "genesis"),
          cnode_result: ot,
          tonic_result: tt,
          repro_command: "nix develop --command mix conformance.fuzz_chain"
        )

        [entry | acc.divergences]
      end

    %{acc | scenarios: [entry | acc.scenarios], divergences: divs}
  end

  defp save_block_repro!(repros_dir, entry, mut_entry) do
    dir = Path.join(repros_dir, "block_#{entry.name}")
    File.mkdir_p!(dir)
    File.write!(Path.join(dir, "block.cbor"), mut_entry.raw_wrapped)
    File.write!(Path.join(dir, "header.cbor"), mut_entry.raw_header)
    File.write!(Path.join(dir, "meta.json"), JSON.encode!(entry))

    ReproBundle.dump!(
      suite: "fuzz_chain_2a",
      case_name: entry.name,
      input_cbor: mut_entry.raw_wrapped,
      sequence: [{"header", mut_entry.raw_header}, {"block", mut_entry.raw_wrapped}],
      genesis_dir: Path.join(Path.dirname(repros_dir), "genesis"),
      cnode_result: entry.oracle_tip,
      tonic_result: entry.tonic_tip,
      repro_command: "nix develop --command mix conformance.fuzz_chain"
    )
  end

  defp base_hash_short(blk), do: Base.encode16(blk.hash, case: :lower) |> String.slice(0, 12)

  defp print_scoreboard(report, report_path) do
    IO.puts("\n=== PHASE 2 DIFFERENTIAL CHAIN & FORK SCOREBOARD ===")
    IO.puts("Seed: #{report.seed} | Fork steps: #{report.fork_steps}")

    IO.puts(
      "Suite 2A (Block mutations): #{inspect(report.suite_2a_block_mutations.counts)} (divergences=#{length(report.suite_2a_block_mutations.divergences)})"
    )

    IO.puts(
      "Suite 3A (Fork consensus):  scenarios=#{length(report.suite_3a_fork_consensus.scenarios)} (divergences=#{length(report.suite_3a_fork_consensus.divergences)})"
    )

    IO.puts(
      "Suite 3B (Mempool reorg):   scenarios=#{length(report.suite_3b_mempool_rollback.scenarios)} (divergences=#{length(report.suite_3b_mempool_rollback.divergences)})"
    )

    IO.puts("TOTAL DIVERGENCES: #{report.total_divergences}")
    IO.puts("Report: #{report_path}")
  end

  defp scenario_vrf_tiebreaker_within_5_slots(env, acc, base_chain, base_state) do
    {base_chain, base_state} = refresh_pool_kes_for_3a(env, base_chain, base_state, 40)

    {chain_high, _st_high, chain_low, st_low} =
      case find_two_slot_leaders(base_state, base_state.tip.slot + 1, 1..5, fn o1, o2 ->
             o1 != o2
           end) do
        {:ok, c1, s1, c2, s2} ->
          {v1, _} = c1.header_body.vrf_result
          {v2, _} = c2.header_body.vrf_result

          if v1 < v2 do
            {base_chain ++ [c2], s2, base_chain ++ [c1], s1}
          else
            {base_chain ++ [c1], s1, base_chain ++ [c2], s2}
          end

        :none ->
          {:ok, b1, s1} = ChainForge.forge_next(base_state, pool: :pool1)
          {:ok, b2, s2} = ChainForge.forge_next(base_state, pool: :pool2)
          {base_chain ++ [b1], s1, base_chain ++ [b2], s2}
      end

    set_all_peers(env, chain_high)
    wait_both_at_hash!(env, List.last(chain_high).hash, 15_000)

    MockPeer.set_chain(env.peer_b, chain_low)
    {ot, tt} = wait_both_at_hash!(env, List.last(chain_low).hash, 15_000)
    set_all_peers(env, chain_low)

    acc =
      record_3a(
        acc,
        "vrf_tiebreaker_within_5_slots",
        ot,
        tt,
        ot["hash"] == tt["hash"],
        env.repros_dir
      )

    {acc, chain_low, st_low}
  end

  defp scenario_vrf_tiebreaker_beyond_5_slots(env, acc, base_chain, base_state) do
    {base_chain, base_state} = refresh_pool_kes_for_3a(env, base_chain, base_state, 40)

    {chain_first, st_first, chain_second} =
      case find_two_slot_leaders(base_state, base_state.tip.slot + 1, 6..25, fn o1, o2 ->
             o2 < o1
           end) do
        {:ok, c1, s1, c2, _s2} ->
          {base_chain ++ [c1], s1, base_chain ++ [c2]}

        :none ->
          {:ok, c1, s1} = ChainForge.forge_next(base_state, pool: :pool1)
          {:ok, c2, _s2} = ChainForge.forge_next(base_state, pool: :pool2, min_slot: c1.slot + 6)
          {base_chain ++ [c1], s1, base_chain ++ [c2]}
      end

    set_all_peers(env, chain_first)
    wait_both_at_hash!(env, List.last(chain_first).hash, 15_000)

    MockPeer.set_chain(env.peer_b, chain_second)
    {ot, tt} = settle_and_read_tips(env, 3_500)
    set_all_peers(env, chain_first)

    acc =
      record_3a(
        acc,
        "vrf_tiebreaker_beyond_5_slots",
        ot,
        tt,
        ot["hash"] == tt["hash"],
        env.repros_dir
      )

    {acc, chain_first, st_first}
  end

  defp scenario_ocert_diff_slot_vs_same_slot(env, acc, base_chain, base_state) do
    {base_chain, base_state} = refresh_pool_kes_for_3a(env, base_chain, base_state, 40)
    seq_cur = base_state.pools.pool1.base_creds.ocert_seq_no

    case find_two_slot_leaders(
           base_state,
           base_state.tip.slot + 1,
           1..5,
           fn o1, o2 -> o1 != o2 end,
           same_pool: :pool1,
           seq_first: seq_cur,
           seq_second: seq_cur + 1
         ) do
      {:ok, b1, s1, b2, s2} ->
        {v1, _} = b1.header_body.vrf_result
        {v2, _} = b2.header_body.vrf_result
        chain1 = base_chain ++ [b1]
        chain2 = base_chain ++ [b2]
        {win_chain, win_st} = if v2 < v1, do: {chain2, s2}, else: {chain1, s1}

        set_all_peers(env, chain1)
        wait_both_at_hash!(env, b1.hash, 15_000)

        MockPeer.set_chain(env.peer_b, chain2)
        {ot, tt} = settle_and_read_tips(env, 3_500)
        set_all_peers(env, win_chain)
        wait_both_at_hash!(env, List.last(win_chain).hash, 15_000)

        ok? = ot["hash"] == tt["hash"] and ot["hash"] == to_hex(List.last(win_chain).hash)

        acc =
          record_3a(acc, "ocert_diff_slot_within_5_slots", ot, tt, ok?, env.repros_dir)

        {acc, win_chain, win_st}

      :none ->
        {ot, tt} = settle_and_read_tips(env, 300)

        acc =
          record_3a(
            acc,
            "ocert_diff_slot_within_5_slots",
            ot,
            tt,
            ot["hash"] == tt["hash"],
            env.repros_dir
          )

        {acc, base_chain, base_state}
    end
  end

  defp find_two_slot_leaders(base_state, start_slot, dist_range, vrf_pred, opts \\ []) do
    same_pool = Keyword.get(opts, :same_pool)
    seq1 = Keyword.get(opts, :seq_first)
    seq2 = Keyword.get(opts, :seq_second)

    Enum.find_value(start_slot..(start_slot + 180), fn s1 ->
      opts1 =
        [min_slot: s1, max_search: 0] ++
          if(same_pool, do: [pool: same_pool], else: []) ++
          if(seq1, do: [ocert_seq_no: seq1], else: [])

      case ChainForge.forge_next(base_state, opts1) do
        {:ok, b1, st1} ->
          opts_base2 =
            if(same_pool, do: [pool: same_pool], else: []) ++
              if(seq2, do: [ocert_seq_no: seq2], else: [])

          Enum.find_value(dist_range, fn d ->
            s2 = b1.slot + d

            case ChainForge.forge_next(base_state, [
                   {:min_slot, s2},
                   {:max_search, 0} | opts_base2
                 ]) do
              {:ok, b2, st2} ->
                {o1, _} = b1.header_body.vrf_result
                {o2, _} = b2.header_body.vrf_result
                if vrf_pred.(o1, o2), do: {:ok, b1, st1, b2, st2}, else: nil

              _ ->
                nil
            end
          end)

        _ ->
          nil
      end
    end) || :none
  end

  defp run_suite_3b_mempool_rollback(env, cur_chain, cur_state) do
    IO.puts("Running Suite 3B (mempool chaining + fork rollback parity)...")
    {cur_chain, cur_state} = refresh_pool_kes_for_3a(env, cur_chain, cur_state, 40)

    prep =
      ChainForge.build_signed_tx(cur_state,
        send_coin: 10_000_000,
        fee: 250_000,
        extra_outputs: [
          {cur_state.utxo1_addr, 20_000_000},
          {cur_state.utxo1_addr, 20_000_000},
          {cur_state.utxo2_addr, 20_000_000},
          {cur_state.utxo2_addr, 15_000_000}
        ]
      )

    [o_a, o_d, o_p, o_coll] = prep.extra_outputs
    {:ok, anchor_blk, anchor_state} = ChainForge.forge_next(cur_state, txs: [prep])
    anchor_chain = cur_chain ++ [anchor_blk]
    set_all_peers(env, anchor_chain)
    wait_both_at_hash!(env, anchor_blk.hash, 15_000)
    Process.sleep(300)

    tx_a =
      ChainForge.build_signed_tx(anchor_state,
        input: o_a,
        send_coin: 15_000_000,
        send_addr: anchor_state.utxo1_addr,
        change_addr: anchor_state.utxo1_addr,
        fee: 200_000
      )

    tx_b =
      ChainForge.build_signed_tx(anchor_state,
        input: tx_a.send_output,
        send_coin: 10_000_000,
        send_addr: anchor_state.utxo1_addr,
        change_addr: anchor_state.utxo1_addr,
        fee: 200_000
      )

    tx_c =
      ChainForge.build_signed_tx(anchor_state,
        input: tx_b.send_output,
        send_coin: 5_000_000,
        send_addr: anchor_state.utxo1_addr,
        change_addr: anchor_state.utxo1_addr,
        fee: 200_000
      )

    tx_d =
      ChainForge.build_signed_tx(anchor_state,
        input: o_d,
        send_coin: 12_000_000,
        send_addr: anchor_state.utxo1_addr,
        change_addr: anchor_state.utxo1_addr,
        fee: 200_000
      )

    tx_p =
      ChainForge.build_phase2_mint_tx(anchor_state, anchor_state.ledger_state.pparams,
        input: o_p,
        collateral: o_coll,
        fail_script?: false,
        mark_is_valid?: true,
        ex_units: {200_000, 100_000_000}
      )

    tx_a_conflict =
      ChainForge.build_signed_tx(anchor_state,
        input: o_a,
        send_coin: 14_000_000,
        send_addr: anchor_state.utxo2_addr,
        change_addr: anchor_state.utxo2_addr,
        fee: 210_000
      )

    magic = Devnet.testnet_magic()
    oc0 = N2CClient.new("3b_oracle", env.cnode_sock, network_magic: magic)
    tc0 = N2CClient.new("3b_tonic", env.tonic_sock, network_magic: magic)
    oltm0 = LtmClient.new("3b_o_ltm", env.cnode_sock, network_magic: magic)
    tltm0 = LtmClient.new("3b_t_ltm", env.tonic_sock, network_magic: magic)

    acc = %{scenarios: [], divergences: []}

    try do
      batch = [
        {"tx_a", tx_a},
        {"tx_b", tx_b},
        {"tx_c", tx_c},
        {"tx_d", tx_d},
        {"tx_p", tx_p}
      ]

      {sub_ok?, oc1, tc1, sub_details} =
        Enum.reduce(batch, {true, oc0, tc0, []}, fn {label, tx}, {ok_acc, o_c, t_c, dets} ->
          raw = wrap_forge_tx_raw(tx)
          {res, o_n, t_n} = N2CClient.submit_both(o_c, t_c, 6, raw, 15_000)

          pass? =
            not res.divergence? and res.oracle_outcome == :accept and res.tonic_outcome == :accept

          {ok_acc and pass?, o_n, t_n, dets ++ [%{tx: label, status: res.status}]}
        end)

      {o_pre, oltm1} = snapshot_mempool_txids!(oltm0)
      {t_pre, tltm1} = snapshot_mempool_txids!(tltm0)
      expected_pre = Enum.map(batch, fn {_, tx} -> to_hex(tx.tx_id) end) |> Enum.sort()
      pre_ok? = sub_ok? and o_pre == expected_pre and t_pre == expected_pre

      {ot0, tt0} = settle_and_read_tips(env, 100)

      acc =
        record_3b(
          acc,
          "mempool_chain_submit_and_ltm_pre_reorg",
          pre_ok?,
          %{oracle_ids: o_pre, subs: sub_details, tip: ot0},
          %{tonic_ids: t_pre, subs: sub_details, tip: tt0},
          env.repros_dir
        )

      {:ok, a1, _st_a1} = ChainForge.forge_next(anchor_state, pool: :pool1, txs: [tx_a])
      fork_a = anchor_chain ++ [a1]
      set_all_peers(env, fork_a)
      wait_both_at_hash!(env, a1.hash, 15_000)
      Process.sleep(300)

      {:ok, b1, st_b1} = ChainForge.forge_next(anchor_state, pool: :pool2, txs: [tx_a_conflict])
      {:ok, b2, _st_b2} = ChainForge.forge_next(st_b1, pool: :pool2)
      fork_b = anchor_chain ++ [b1, b2]
      set_all_peers(env, fork_b)
      {ot_reorg, tt_reorg} = wait_both_at_hash!(env, b2.hash, 15_000)
      Process.sleep(500)

      {o_post, _oltm2} = snapshot_mempool_txids!(oltm1)
      {t_post, _tltm2} = snapshot_mempool_txids!(tltm1)
      expected_post = Enum.sort([to_hex(tx_d.tx_id), to_hex(tx_p.tx_id)])

      tx_d2 =
        ChainForge.build_signed_tx(anchor_state,
          input: tx_d.send_output,
          send_coin: 8_000_000,
          send_addr: anchor_state.utxo1_addr,
          change_addr: anchor_state.utxo1_addr,
          fee: 200_000
        )

      {res_d2, _oc2, _tc2} = N2CClient.submit_both(oc1, tc1, 6, wrap_forge_tx_raw(tx_d2), 15_000)
      d2_ok? = not res_d2.divergence? and res_d2.oracle_outcome == :accept

      post_ok? =
        ot_reorg["hash"] == tt_reorg["hash"] and o_post == expected_post and
          t_post == expected_post and d2_ok?

      acc =
        record_3b(
          acc,
          "mempool_rollback_survivors_and_followup_spend",
          post_ok?,
          %{
            oracle_ids: o_post,
            expected: expected_post,
            followup: res_d2.oracle_outcome,
            tip: ot_reorg
          },
          %{
            tonic_ids: t_post,
            expected: expected_post,
            followup: res_d2.tonic_outcome,
            tip: tt_reorg
          },
          env.repros_dir
        )

      %{scenarios: Enum.reverse(acc.scenarios), divergences: Enum.reverse(acc.divergences)}
    after
      LtmClient.close(oltm0)
      LtmClient.close(tltm0)
      N2CClient.close(oc0)
      N2CClient.close(tc0)
    end
  end

  defp wrap_forge_tx_raw(tx) do
    aux_term = if tx.aux_raw == nil, do: nil, else: {:raw, tx.aux_raw}
    Cbor.encode({:array, [{:raw, tx.body_raw}, {:raw, tx.wits_raw}, tx.is_valid, aux_term]})
  end

  defp snapshot_mempool_txids!(ltm) do
    {:ok, _slot, ltm1} = LtmClient.acquire(ltm, 15_000)
    {:ok, entries, ltm2} = LtmClient.drain_snapshot(ltm1, 15_000)
    {:ok, ltm3} = LtmClient.release(ltm2, 15_000)

    ids =
      entries
      |> Enum.map(fn entry ->
        case Cbor.decode(entry.raw_tx, max_depth: Cbor.block_max_depth()) do
          {:ok, %Cbor.Annotated{term: {:array, [body_ann | _]}}} ->
            Crypto.blake2b_256(body_ann.raw) |> to_hex()

          _ ->
            Crypto.blake2b_256(entry.raw_tx) |> to_hex()
        end
      end)
      |> Enum.sort()

    {ids, ltm3}
  end

  defp record_3b(acc, name, ok?, oracle_res, tonic_res, repros_dir) do
    entry = %{
      name: name,
      matched: ok?,
      oracle: oracle_res,
      tonic: tonic_res
    }

    divs =
      if ok? do
        acc.divergences
      else
        dir = Path.join(repros_dir, "suite3b_#{name}")
        File.mkdir_p!(dir)
        File.write!(Path.join(dir, "meta.json"), JSON.encode!(entry))
        [entry | acc.divergences]
      end

    %{acc | scenarios: [entry | acc.scenarios], divergences: divs}
  end
end
