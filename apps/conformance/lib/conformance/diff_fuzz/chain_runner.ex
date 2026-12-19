defmodule Conformance.DiffFuzz.ChainRunner do
  alias Conformance.DiffFuzz.{BlockMutators, ChainForge, Devnet, MockPeer, ReproBundle}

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
      |> DateTime.add(-650, :second)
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
    peer_a_port = MockPeer.port(peer_a)
    peer_b_port = MockPeer.port(peer_b)

    cnode_cfg_path = Path.join(work_dir, "cnode-config.json")
    topo_path = Path.join(work_dir, "dual-peer-topology.json")
    Devnet.write_cnode_config!(config_dir, genesis_dir, cnode_cfg_path)
    Devnet.write_multi_peer_topology!([peer_a_port, peer_b_port], topo_path)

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
      cnode_port: cnode_port,
      tonic_port: tonic_port,
      tonic_metrics_port: tonic_metrics_port,
      peer_a: peer_a,
      peer_b: peer_b,
      cnode_proc: nil,
      tonic_proc: nil
    }

    try do
      IO.puts("Booting Phase 2 dual-feed MockPeer harness in #{work_dir} (seed=#{seed})...")
      cnode_proc = Devnet.start_cnode_process!(env, topo_path, nil)
      tonic_proc = Devnet.start_tonic_process!(env, topo_path, nil, append_log?: false)
      env = %{env | cnode_proc: cnode_proc, tonic_proc: tonic_proc}

      Devnet.wait_cnode_ready!(cli_bin, cnode_sock, 60_000)
      Devnet.wait_tonic_ready!(cli_bin, tonic_sock, tonic_metrics_port, tonic_log, 60_000)
      wait_peers_subscribed!(peer_a, peer_b, 30_000)

      forge0 = ChainForge.init!(genesis_dir)
      {base_chain, base_state} = ChainForge.forge_chain(forge0, 5)
      MockPeer.set_chain(peer_a, base_chain)
      MockPeer.set_chain(peer_b, base_chain)

      base_tip = List.last(base_chain)
      wait_both_at_hash!(env, base_tip.hash, 30_000)

      IO.puts(
        "Synced base chain to block=#{base_tip.block_no} slot=#{base_tip.slot} hash=#{base_hash_short(base_tip)}"
      )

      {suite_2a, chain_after_2a, state_after_2a} =
        run_suite_2a(env, base_chain, base_state)

      {suite_3a, final_oracle_tip, final_tonic_tip} =
        if suite_2a.divergences == [] do
          run_suite_3a(env, chain_after_2a, state_after_2a, seed, fork_steps)
        else
          {ot, tt} = settle_and_read_tips(env, 500)
          {%{scenarios: [], divergences: [], skipped_due_to_2a_divergence: true}, ot, tt}
        end

      total_divergences =
        length(suite_2a.divergences) + length(suite_3a.divergences)

      report = %{
        seed: seed,
        fork_steps: fork_steps,
        suite_2a_block_mutations: suite_2a,
        suite_3a_fork_consensus: suite_3a,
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
    MockPeer.stop(env.peer_a)
    MockPeer.stop(env.peer_b)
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
        outcome = wait_mutation_outcome(env, base_tip.hash, mut_entry.hash, 3_500)

        case outcome do
          {:both_adopt, ot, tt} ->
            MockPeer.set_chain(env.peer_b, cur_chain ++ [mut_entry])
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
            MockPeer.set_chain(env.peer_a, cur_chain)
            MockPeer.set_chain(env.peer_b, cur_chain)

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
    MockPeer.set_chain(env.peer_a, base_chain)
    MockPeer.set_chain(env.peer_b, base_chain)
    base_tip = List.last(base_chain)
    wait_both_at_hash!(env, base_tip.hash, 15_000)

    acc = %{scenarios: [], divergences: []}

    {acc, cur_chain, cur_state} = scenario_longer_reorg(env, acc, base_chain, base_state)
    {acc, cur_chain, cur_state} = scenario_equal_length_vrf_tie(env, acc, cur_chain, cur_state)
    {acc, cur_chain, cur_state} = scenario_ocert_tiebreaker(env, acc, cur_chain, cur_state)
    {acc, cur_chain, cur_state} = scenario_k_exact(env, acc, cur_chain, cur_state)
    {acc, cur_chain, cur_state} = scenario_epoch_rollback(env, acc, cur_chain, cur_state)

    {acc, cur_chain, cur_state} =
      scenario_chaos_forks(env, acc, cur_chain, cur_state, seed, fork_steps)

    {acc, _cur_chain, _cur_state} =
      scenario_k_over_refused(env, acc, cur_chain, cur_state)

    {ot, tt} = settle_and_read_tips(env, 3_000)

    res = %{
      scenarios: Enum.reverse(acc.scenarios),
      divergences: Enum.reverse(acc.divergences)
    }

    {res, ot, tt}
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
    {:ok, cand, _} = ChainForge.forge_next(base_state, pool: :pool1, mutate_only: true)
    seq_cur = cand.ocert_seq_no
    {:ok, b_low, _s_low} = ChainForge.forge_next(base_state, pool: :pool1, ocert_seq_no: seq_cur)
    chain_low = base_chain ++ [b_low]

    MockPeer.set_chain(env.peer_a, chain_low)
    MockPeer.set_chain(env.peer_b, chain_low)
    wait_both_at_hash!(env, b_low.hash, 15_000)

    {:ok, b_high, st_high} =
      ChainForge.forge_next(base_state, pool: :pool1, ocert_seq_no: seq_cur + 1)

    chain_high = base_chain ++ [b_high]
    MockPeer.set_chain(env.peer_b, chain_high)
    {ot, tt} = settle_and_read_tips(env, 3_500)

    MockPeer.set_chain(env.peer_a, chain_high)
    b_high_hex = Base.encode16(b_high.hash, case: :lower)
    expected_ok? = ot["hash"] == tt["hash"] and ot["hash"] == b_high_hex
    acc = record_3a(acc, "same_slot_ocert_seq_tiebreaker", ot, tt, expected_ok?, env.repros_dir)
    {acc, chain_high, st_high}
  end

  defp scenario_k_exact(env, acc, anchor_chain, anchor_state) do
    {ext_10, _} = ChainForge.forge_chain(anchor_state, 10, pool: :pool1)
    chain_10 = anchor_chain ++ ext_10
    MockPeer.set_chain(env.peer_a, chain_10)
    MockPeer.set_chain(env.peer_b, chain_10)
    wait_both_at_hash!(env, List.last(chain_10).hash, 15_000)

    {ext_11, st_11} = ChainForge.forge_chain(anchor_state, 11, pool: :pool2)
    true = hd(ext_10).hash != hd(ext_11).hash

    chain_11 = anchor_chain ++ ext_11
    MockPeer.set_chain(env.peer_b, chain_11)
    {ot_k, tt_k} = wait_both_at_hash!(env, List.last(chain_11).hash, 15_000)
    MockPeer.set_chain(env.peer_a, chain_11)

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
    {deep_12, deep_state_12} = ChainForge.forge_chain(st_11, 12, pool: :pool1)
    chain_deep = base2 ++ deep_12
    MockPeer.set_chain(env.peer_a, chain_deep)
    MockPeer.set_chain(env.peer_b, chain_deep)
    deep_hash = List.last(chain_deep).hash
    wait_both_at_hash!(env, deep_hash, 15_000)

    {illegal_14, _} = ChainForge.forge_chain(st_11, 14, pool: :pool2)
    true = hd(deep_12).hash != hd(illegal_14).hash
    MockPeer.set_chain(env.peer_b, base2 ++ illegal_14)
    {ot_gt, tt_gt} = settle_and_read_tips(env, 3_500)
    MockPeer.set_chain(env.peer_b, chain_deep)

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

    {final_acc, final_hist, _r} =
      Enum.reduce(1..max(fork_steps, 0)//1, {acc, history, rand0}, fn step_idx,
                                                                      {c_acc, hist, r} ->
        if fork_steps == 0 do
          {c_acc, hist, r}
        else
          max_back = min(length(hist) - 1, 3)
          {back_idx, r1} = :rand.uniform_s(max_back + 1, r)
          {anc_chain, anc_state} = Enum.at(hist, back_idx - 1)
          {len, r2} = :rand.uniform_s(3, r1)
          {peer_pick, r3} = :rand.uniform_s(2, r2)
          {slot_bump, r4} = :rand.uniform_s(2, r3)

          min_s = anc_state.tip.slot + slot_bump
          {new_blks, next_st} = ChainForge.forge_chain(anc_state, len, min_slot: min_s)
          new_chain = anc_chain ++ new_blks

          target_peer = if peer_pick == 1, do: env.peer_a, else: env.peer_b
          MockPeer.set_chain(target_peer, new_chain)
          {ot, tt} = settle_and_read_tips(env, 2_500)

          step_ok? = ot["hash"] == tt["hash"]

          next_acc =
            record_3a(
              c_acc,
              "chaos_fork_step_#{step_idx}",
              ot,
              tt,
              step_ok?,
              env.repros_dir
            )

          next_hist = [{new_chain, next_st} | Enum.take(hist, 16)]
          {next_acc, next_hist, r4}
        end
      end)

    {ot, _tt} = settle_and_read_tips(env, 1_500)

    {win_chain, win_state} =
      Enum.find(final_hist, fn {c, _} -> to_hex(List.last(c).hash) == ot["hash"] end) ||
        Enum.max_by(final_hist, fn {c, _} -> length(c) end)

    MockPeer.set_chain(env.peer_a, win_chain)
    MockPeer.set_chain(env.peer_b, win_chain)
    wait_both_at_hash!(env, List.last(win_chain).hash, 15_000)
    {final_acc, win_chain, win_state}
  end

  defp refresh_pool_kes_for_3a(env, chain, state) do
    Enum.reduce([:pool1, :pool2], {chain, state}, fn pkey, {cur_chain, cur_state} ->
      creds = cur_state.pools[pkey].base_creds
      abs_kp = Consensus.SlotClock.slot_to_kes_period(cur_state.clock, cur_state.tip.slot)

      if abs_kp >= creds.start_kes_period + 58 do
        {:ok, blk, next_st} = ChainForge.forge_next(cur_state, pool: pkey)
        next_chain = cur_chain ++ [blk]
        MockPeer.set_chain(env.peer_a, next_chain)
        MockPeer.set_chain(env.peer_b, next_chain)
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

  defp wait_peers_subscribed!(peer_a, peer_b, timeout_ms) do
    wait_peer_subscribers!(peer_a, 2, timeout_ms)
    wait_peer_subscribers!(peer_b, 2, timeout_ms)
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

  defp record_3a(acc, name, ot, tt, ok?, repros_dir) do
    entry = %{
      name: name,
      matched: ok?,
      oracle_tip: ot,
      tonic_tip: tt
    }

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

    IO.puts("TOTAL DIVERGENCES: #{report.total_divergences}")
    IO.puts("Report: #{report_path}")
  end
end
