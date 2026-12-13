defmodule Conformance.GateTest do
  use ExUnit.Case, async: false

  @moduletag timeout: 300_000

  alias Conformance.{Gate, Runner, Sources}
  alias Conformance.Scenarios.UplcTurbo

  setup_all do
    shared =
      Path.join(
        System.tmp_dir!(),
        "tonic_gate_shared_#{System.unique_integer([:positive, :monotonic])}"
      )

    results = Runner.run_all(reports_dir: shared, iterations: 10, keep: 6)
    on_exit(fn -> File.rm_rf(shared) end)
    {:ok, shared_reports: shared, run_results: results}
  end

  defp copy_reports!(src, dst) do
    File.mkdir_p!(dst)

    src
    |> File.ls!()
    |> Enum.each(fn name ->
      File.cp!(Path.join(src, name), Path.join(dst, name))
    end)
  end

  defp init_clean_repo(base_dir) do
    repo_dir = Path.join(base_dir, "clean_repo")
    File.mkdir_p!(repo_dir)
    {_, 0} = System.cmd("git", ["init", "-q"], cd: repo_dir)
    {_, 0} = System.cmd("git", ["config", "user.email", "test@tonic.local"], cd: repo_dir)
    {_, 0} = System.cmd("git", ["config", "user.name", "Tonic Test"], cd: repo_dir)
    repo_dir
  end

  @tag :tmp_dir
  test "m0 and m1 gates pass on clean repo and only write output when explicit path is given", %{
    tmp_dir: dir,
    shared_reports: shared,
    run_results: results
  } do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    copy_reports!(shared, reports_dir)
    assert length(results) == 4

    assert {:ok, summary} = Gate.check("m0", reports_dir: reports_dir, repo_dir: repo_dir)
    assert summary["passed"] == true
    refute File.exists?(Path.join(reports_dir, "gate-m0.json"))

    m0_out = Path.join(dir, "out/gate-m0.json")

    assert {:ok, _} =
             Gate.check("m0", reports_dir: reports_dir, repo_dir: repo_dir, output: m0_out)

    assert File.regular?(m0_out)
    refute String.contains?(File.read!(m0_out), Conformance.root_dir())

    m1_out = Path.join(dir, "out/gate-m1.json")
    assert {:ok, m1_summary} = Gate.check("m1", repo_dir: repo_dir, output: m1_out)
    assert m1_summary["passed"] == true
    assert File.regular?(m1_out)
  end

  @tag :tmp_dir
  test "m1 gate rejects dirty worktree", %{tmp_dir: dir} do
    repo_dir = init_clean_repo(dir)
    File.write!(Path.join(repo_dir, "uncommitted.txt"), "dirty")

    assert {:error, summary} = Gate.check("m1", repo_dir: repo_dir)
    assert summary["passed"] == false
    wt_check = Enum.find(summary["checks"], &(&1["name"] == "tonic-worktree-clean"))
    assert wt_check["passed"] == false
  end

  @tag :tmp_dir
  test "m1 gate rejects tampered sources.lock dataset commit floor", %{tmp_dir: dir} do
    repo_dir = init_clean_repo(dir)
    sources = Sources.load!()

    tampered_repos =
      Enum.map(sources["repositories"], fn entry ->
        if entry["name"] == "cardano-cbor-dataset" do
          Map.put(entry, "commit", String.duplicate("a", 40))
        else
          entry
        end
      end)

    tampered_lock = Path.join(dir, "sources.lock")

    File.write!(
      tampered_lock,
      JSON.encode!(Map.put(sources, "repositories", tampered_repos))
    )

    assert {:error, summary} =
             Gate.check("m1", sources_lock: tampered_lock, repo_dir: repo_dir)

    assert summary["passed"] == false
    cbor_check = Enum.find(summary["checks"], &(&1["name"] == "cbor-decoding"))
    assert cbor_check["passed"] == false
    assert String.contains?(cbor_check["error"], "ADR 0001")
  end

  @tag :tmp_dir
  test "m1 gate recomputes cbor live and ignores fabricated disk report", %{tmp_dir: dir} do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    File.mkdir_p!(reports_dir)

    File.write!(Path.join(reports_dir, "cbor-decoding.json"), JSON.encode!(%{"fake" => true}))
    File.write!(Path.join(reports_dir, "crypto-vectors.json"), JSON.encode!(%{"passed" => false}))

    assert {:ok, summary} = Gate.check("m1", reports_dir: reports_dir, repo_dir: repo_dir)
    cbor_check = Enum.find(summary["checks"], &(&1["name"] == "cbor-decoding"))
    assert cbor_check["passed"] == true
    assert cbor_check["score"]["passed"] == 50_644
    assert cbor_check["score"]["total"] == 50_644
  end

  @tag :tmp_dir
  test "m0 gate fails when reports are missing", %{tmp_dir: dir} do
    repo_dir = init_clean_repo(dir)
    assert {:error, summary} = Gate.check("m0", reports_dir: dir, repo_dir: repo_dir)
    assert summary["passed"] == false
  end

  @tag :tmp_dir
  test "m0 gate rejects empty cbor results and stale commits", %{
    tmp_dir: dir,
    shared_reports: shared
  } do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    copy_reports!(shared, reports_dir)
    cbor_path = Path.join(reports_dir, "cbor-decoding.json")
    report = cbor_path |> File.read!() |> JSON.decode!()

    File.write!(cbor_path, JSON.encode!(Map.put(report, "results", %{})))

    assert {:error, %{"passed" => false}} =
             Gate.check("m0", reports_dir: reports_dir, repo_dir: repo_dir)

    stale = Map.put(report, "implementation_commit", String.duplicate("a", 40))
    File.write!(cbor_path, JSON.encode!(stale))

    assert {:error, %{"passed" => false}} =
             Gate.check("m0", reports_dir: reports_dir, repo_dir: repo_dir)

    wrong_dataset = Map.put(report, "dataset_commit", String.duplicate("b", 40))
    File.write!(cbor_path, JSON.encode!(wrong_dataset))

    assert {:error, %{"passed" => false}} =
             Gate.check("m0", reports_dir: reports_dir, repo_dir: repo_dir)
  end

  @tag :tmp_dir
  test "m2 through m8 reject fabricated passed evidence files", %{
    tmp_dir: dir,
    shared_reports: shared
  } do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    copy_reports!(shared, reports_dir)

    for m <- ~w(m2 m3 m7 m8) do
      File.write!(Path.join(reports_dir, "#{m}-evidence.json"), JSON.encode!(%{"passed" => true}))

      assert {:error, %{"passed" => false}} =
               Gate.check(m, reports_dir: reports_dir, repo_dir: repo_dir, m3_kill9_runs: 5)
    end

    h1 = String.duplicate("11", 32)
    h2 = String.duplicate("22", 32)
    h3 = String.duplicate("33", 32)

    valid_soak = %{
      "milestone" => "m2",
      "started_at" => "2026-12-07T10:00:00Z",
      "ended_at" => "2026-12-08T10:01:00Z",
      "duration_seconds" => 86_460,
      "implementation_commit" => Sources.implementation_commit(),
      "peer" => %{"host" => "127.0.0.1", "port" => 3001, "network_magic" => 1},
      "oracle" => nil,
      "negotiated_version" => 15,
      "first_tip" => %{"block_no" => 5_500_000, "slot" => 141_000_000, "hash" => h1},
      "last_tip" => %{"block_no" => 5_504_300, "slot" => 141_086_500, "hash" => h3},
      "headers_seen" => 4_250,
      "blocks_fetched" => 4_250,
      "hash_mismatches" => 0,
      "decode_errors" => 0,
      "oracle_checks" => 200,
      "oracle_mismatches" => 0,
      "reconnect_count" => 1,
      "peer_crashed" => false,
      "peer_restarts" => [
        %{
          "disconnected_at" => "2026-12-07T18:00:00Z",
          "reconnected_at" => "2026-12-07T18:00:05Z",
          "resumed_point" => %{"slot" => 141_040_000, "hash" => h2}
        }
      ],
      "sampled_points" => [
        %{"slot" => 141_000_000, "block_no" => 5_500_000, "hash" => h1},
        %{"slot" => 141_086_500, "block_no" => 5_504_300, "hash" => h3}
      ]
    }

    File.write!(
      Path.join(reports_dir, "m2-soak.json"),
      JSON.encode!(Map.put(valid_soak, "duration_seconds", 60))
    )

    assert {:error, %{"passed" => false}} =
             Gate.check("m2", reports_dir: reports_dir, repo_dir: repo_dir)

    File.write!(
      Path.join(reports_dir, "m2-soak.json"),
      JSON.encode!(Map.put(valid_soak, "hash_mismatches", 0.0))
    )

    assert {:error, %{"passed" => false}} =
             Gate.check("m2", reports_dir: reports_dir, repo_dir: repo_dir)

    File.write!(Path.join(reports_dir, "m2-soak.json"), JSON.encode!(valid_soak))

    failing_verifier = fn _h, _p, _m, _pts -> {:ok, %{matched: 0, not_found: 3, ahead: 0}} end

    assert {:error, %{"passed" => false}} =
             Gate.check("m2",
               reports_dir: reports_dir,
               repo_dir: repo_dir,
               verify_points_fn: failing_verifier
             )

    passing_verifier = fn _h, _p, _m, pts ->
      {:ok, %{matched: length(pts), not_found: 0, ahead: 0}}
    end

    assert {:ok, %{"passed" => true}} =
             Gate.check("m2",
               reports_dir: reports_dir,
               repo_dir: repo_dir,
               verify_points_fn: passing_verifier
             )

    File.write!(
      Path.join(reports_dir, "ledger-oracle-parity.json"),
      JSON.encode!(%{"passed" => true})
    )

    assert {:error, %{"passed" => false}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)
  end

  @tag :tmp_dir
  test "m6 gate rejects inflated turbo budgets and copied expectations", %{
    tmp_dir: dir,
    shared_reports: shared
  } do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    copy_reports!(shared, reports_dir)
    sources = Sources.load!()
    ids = UplcTurbo.load_benchmark_ids(sources)

    inflated =
      Enum.map(ids, fn bench ->
        %{
          "bench" => bench,
          "plutus_version" => "V2",
          "protocol_version" => "10.0",
          "budget_cpu" => 1_000_000_000_000_000,
          "budget_mem" => 1_000_000_000_000,
          "cpu_us" => 1,
          "mem_bytes" => 1
        }
      end)

    turbo_report = %{
      "version" => "1",
      "scenario" => "uplc-turbo",
      "generated_at" => "2026-12-08T13:00:00Z",
      "implementation" => %{"name" => "tonic", "language" => "Elixir"},
      "benchmarks" => inflated
    }

    File.write!(Path.join(reports_dir, "uplc-turbo.json"), JSON.encode!(turbo_report))
    assert UplcTurbo.score(turbo_report, sources: sources).passed == 0
    assert UplcTurbo.budget_parity(turbo_report, sources: sources).matched == 0

    assert {:ok, m6_summary} =
             Gate.check("m6", reports_dir: reports_dir, repo_dir: repo_dir)

    assert m6_summary["passed"] == true
    uplc = Enum.find(m6_summary["checks"], &(&1["name"] == "uplc-conformance"))
    turbo = Enum.find(m6_summary["checks"], &(&1["name"] == "uplc-turbo"))
    assert uplc["score"] == %{"passed" => 1064, "total" => 1064}
    assert turbo["score"]["budget_matched"] == 3997
    assert turbo["score"]["timings_recorded"] == 3997
    assert turbo["score"]["mean_cpu_us"] <= 2_500.0
  end

  test "mix gate rejects --no-schema-check and --allow-dirty flags" do
    assert_raise Mix.Error, ~r/invalid options/, fn ->
      Mix.Tasks.Gate.run(["m0", "--no-schema-check"])
    end

    assert_raise Mix.Error, ~r/invalid options/, fn ->
      Mix.Tasks.Gate.run(["m1", "--allow-dirty"])
    end
  end

  @tag :tmp_dir
  test "m3 gate enforces Storage.Engine encapsulation, benchmark, snapshot parity, and kill-9 suite",
       %{
         tmp_dir: dir
       } do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    File.mkdir_p!(reports_dir)

    assert {:error, %{"passed" => false}} =
             Gate.check("m3", reports_dir: reports_dir, repo_dir: repo_dir, m3_kill9_runs: 5)

    bench = %{
      "engine" => "Storage.Engine.RocksDB",
      "parameters" => %{"k" => 2160},
      "metrics" => %{
        "a_apply_blocks_per_sec" => 1000.0,
        "a_apply_blocks_per_sec_sync" => 200.0,
        "b_utxo_lookup_p50_us" => 5,
        "b_utxo_lookup_p99_us" => 10,
        "c_checkpoint_ms" => 20.0,
        "d_rollback_k_ms" => 50.0,
        "e_disk_size_bytes" => 1024,
        "e_peak_rss_bytes" => 4096,
        "f_reopen_after_kill9_ms" => 15.0
      }
    }

    File.write!(Path.join(reports_dir, "storage-benchmark-rocksdb.json"), JSON.encode!(bench))

    assert {:ok, %{"passed" => true}} =
             Gate.check("m3", reports_dir: reports_dir, repo_dir: repo_dir, m3_kill9_runs: 5)

    leak_path = Path.join([repo_dir, "apps", "network", "lib", "leak.ex"])
    File.mkdir_p!(Path.dirname(leak_path))
    File.write!(leak_path, "defmodule Leak do def f, do: :\"rocksdb\".open(~c\"x\", []) end\n")
    System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)
    System.cmd("git", ["-C", repo_dir, "commit", "-m", "leak"], stderr_to_stdout: true)

    assert {:error, %{"passed" => false, "checks" => checks}} =
             Gate.check("m3", reports_dir: reports_dir, repo_dir: repo_dir, m3_kill9_runs: 5)

    encap = Enum.find(checks, &(&1["name"] == "storage-engine-encapsulation"))
    assert encap["passed"] == false
  end

  @tag :tmp_dir
  test "m4 gate requires oracle validation evidence, enforces fixture regression + exact corpus, and checks encapsulation",
       %{tmp_dir: dir} do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    File.mkdir_p!(reports_dir)

    assert {:error, %{"passed" => false, "checks" => missing_checks}} =
             Gate.check("m4", reports_dir: reports_dir, repo_dir: repo_dir)

    oracle_missing = Enum.find(missing_checks, &(&1["name"] == "m4-preprod-oracle-validation"))
    assert oracle_missing["passed"] == false

    fixture_ok = Enum.find(missing_checks, &(&1["name"] == "m4-fixture-regression"))
    assert fixture_ok["passed"] == true
    assert fixture_ok["validated_headers"] == 60
    assert fixture_ok["invalid_corpus_rejected"] == 35
    assert fixture_ok["invalid_corpus_total"] == 35

    evidence = %{
      "milestone" => "m4",
      "network" => "preprod",
      "snapshot_slot" => 140_140_795,
      "tip_slot" => 141_134_465,
      "tip_block_no" => 5_508_773,
      "tip_hash" => String.duplicate("aa", 32),
      "validated_headers" => 44_929,
      "disagreements" => 0,
      "epoch_transitions" => 2,
      "oracle_nonce_parity" => true,
      "oracle_ocert_counter_parity" => true,
      "ocert_counters_matched" => 290,
      "validation_headers_per_sec" => 2_500.0,
      "wall_headers_per_sec" => 2_000.0,
      "ledger_view" => %{
        "max_header_size" => 1_100,
        "max_body_size" => 90_112,
        "protocol_version_major" => 11
      },
      "final_nonces" => %{
        "epoch_nonce" => String.duplicate("11", 32),
        "candidate_nonce" => String.duplicate("22", 32),
        "evolving_nonce" => String.duplicate("33", 32),
        "lab_nonce" => String.duplicate("44", 32),
        "last_epoch_block_nonce" => String.duplicate("55", 32)
      }
    }

    File.write!(
      Path.join(reports_dir, "m4-oracle-validation.json"),
      JSON.encode!(Map.put(evidence, "oracle_ocert_counter_parity", false))
    )

    assert {:error, %{"passed" => false}} =
             Gate.check("m4", reports_dir: reports_dir, repo_dir: repo_dir)

    File.write!(Path.join(reports_dir, "m4-oracle-validation.json"), JSON.encode!(evidence))

    assert {:ok, %{"passed" => true, "checks" => checks}} =
             Gate.check("m4", reports_dir: reports_dir, repo_dir: repo_dir)

    vectors = Enum.find(checks, &(&1["name"] == "m4-leader-threshold-vectors"))
    assert vectors["passed"] == true
    assert vectors["score"] == %{"passed" => 16, "total" => 16}

    leak_path = Path.join([repo_dir, "apps", "consensus", "lib", "leak.ex"])
    File.mkdir_p!(Path.dirname(leak_path))

    File.write!(
      leak_path,
      "defmodule Consensus.Leak do def f, do: :crypto.hash(:sha256, <<>>) end\n"
    )

    System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)
    System.cmd("git", ["-C", repo_dir, "commit", "-m", "leak"], stderr_to_stdout: true)

    assert {:error, %{"passed" => false, "checks" => fail_checks}} =
             Gate.check("m4", reports_dir: reports_dir, repo_dir: repo_dir)

    encap = Enum.find(fail_checks, &(&1["name"] == "m4-boundary-encapsulation"))
    assert encap["passed"] == false
  end

  @tag :tmp_dir
  test "m5 gate enforces 368/368 ledger-rules, zero-float encapsulation, and oracle parity evidence",
       %{tmp_dir: dir} do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    File.mkdir_p!(reports_dir)

    assert {:error, %{"passed" => false, "checks" => missing_checks}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    ledger_ok = Enum.find(missing_checks, &(&1["name"] == "ledger-rules"))
    assert ledger_ok["passed"] == true
    assert ledger_ok["score"] == %{"passed" => 368, "total" => 368}

    parity_missing = Enum.find(missing_checks, &(&1["name"] == "m5-oracle-parity"))
    assert parity_missing["passed"] == false

    File.write!(Path.join(repo_dir, "README.md"), "test\n")
    File.mkdir_p!(Path.join([repo_dir, "apps", "ledger"]))
    File.write!(Path.join([repo_dir, "apps", "ledger", "README.md"]), "ledger\n")
    {_, 0} = System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)
    {_, 0} = System.cmd("git", ["-C", repo_dir, "commit", "-m", "init"], stderr_to_stdout: true)

    {head_out, 0} =
      System.cmd("git", ["-C", repo_dir, "rev-parse", "HEAD"], stderr_to_stdout: true)

    repo_head = String.trim(head_out)
    {:ok, repo_digest} = Ledger.Provenance.tree_digest(repo_dir)

    all_checks =
      Map.new(
        ~w(
          utxo_exact scalars_exact accounts_exact pools_exact future_pools_exact retiring_exact
          vrf_key_hashes_exact dreps_exact committee_exact committee_state_exact constitution_exact
          proposals_roots_exact proposals_exact pparams_exact prev_pparams_exact snapshots_exact
          blocks_prev_exact blocks_cur_exact stake_distr_exact reward_update_exact drep_pulser_exact
          ledger_state_hash_exact
          epoch treasury reserves fees deposited donation snap_fee
          blocks_prev blocks_cur pools_count accounts_count proposals_count
          account_rewards_exact mark_stake_exact set_stake_exact go_stake_exact
        ),
        &{&1, true}
      )

    zero_diffs = %{
      "account_rewards" => 0,
      "mark_stake" => 0,
      "set_stake" => 0,
      "go_stake" => 0,
      "stake_distr" => 0
    }

    mk_cp = fn slot, epoch, rupd?, meta_cs, tip, h, lsh ->
      %{
        "slot" => slot,
        "epoch" => epoch,
        "tip_hash" => tip,
        "oracle_meta_checksum" => meta_cs,
        "blocks_applied" => 20_000,
        "txs_applied" => 100_000,
        "reward_update_present" => rupd?,
        "utxo_parity" => %{
          "verified" => true,
          "matched" => true,
          "replayed_count" => 4_606_865,
          "oracle_count" => 4_606_865,
          "replayed_hash" => h,
          "oracle_hash" => h
        },
        "ledger_state_hash" => %{
          "matched" => true,
          "replayed_hash" => lsh,
          "oracle_hash" => lsh
        },
        "state_comparison" => %{
          "all_matched" => true,
          "checks" => all_checks,
          "diff_counts" => zero_diffs
        },
        "passed" => true
      }
    end

    cp1 =
      mk_cp.(
        140_140_795,
        328,
        false,
        3_554_054_806,
        "42c085cbb668ec9ea4e9807e0e0589c3acb61e56f220596b8fcce5f649a9f697",
        "efbac550977778fca8fe3432b843863d13bdc6a1473ea31a1064274de861f530",
        "0cfafbc8357531fb91419eca9f1b05c68f2854ef0a8d642dfc15aa27f2c197f3"
      )

    cp2 =
      mk_cp.(
        140_486_500,
        329,
        false,
        1_597_845_759,
        "e0cff624d87ed7b32fb77aa9aecec4de199ae7e7eaeb2b0960c6ac8f0ef9fa65",
        "480613186e98173652c64ff49e42a306059c5957c868bdb9cc958d03092146dd",
        "bc57eed6dd354db6bffaa73b0b81ae59e900d8c5147376df05a4359f33e4fe14"
      )

    cp3 =
      mk_cp.(
        140_850_012,
        329,
        true,
        3_320_607_609,
        "0b63c096287221178142a65641e0c8f45c989a57dd7b661bc825532b9e908eab",
        "7d8dd7b5a4a0e2679f53bf1d80d402cdc082d84f01311be6e82ce9e1a075a463",
        "530b4fb8c2988548f0f87ba030b75d12114c894f1c2a627e2ae6d78672a0bec4"
      )

    cp4 =
      mk_cp.(
        140_918_523,
        330,
        false,
        726_948_896,
        "9077f5dc700a1dc6c6a57e1c794b718e68c273de6138d31e5af7f1b3c7dac743",
        "e81eeca7e89d69d5dfbc2a7f14e1a044d3841551d4ab508cb8d866e1a13e1b9e",
        "863a18879c74d734c77c75f7249ba0e01a2b9c0cb61c3d747c12d8f19a987e38"
      )

    evidence = %{
      "milestone" => "m5",
      "network" => "preprod",
      "implementation_commit" => repo_head,
      "implementation_tree_digest" => repo_digest,
      "worktree_clean" => true,
      "chain_continuity_verified" => true,
      "meta_checksums_verified" => true,
      "start_snapshot_slot" => 139_700_047,
      "start_snapshot_tip_hash" =>
        "d4e771da7ae9949596f5ef6fb84a110564b6c59deca19913531063ba27716512",
      "start_epoch" => 327,
      "start_meta_checksum" => 173_148_426,
      "end_snapshot_slot" => 140_918_523,
      "end_snapshot_tip_hash" => cp4["tip_hash"],
      "end_epoch" => 330,
      "end_meta_checksum" => cp4["oracle_meta_checksum"],
      "blocks_applied" => 54_902,
      "txs_applied" => 268_441,
      "epoch_boundaries_crossed" => 3,
      "epoch_boundaries" => [%{"epoch" => 328}, %{"epoch" => 329}, %{"epoch" => 330}],
      "checkpoints" => [cp1, cp2, cp3, cp4],
      "utxo_parity" => cp4["utxo_parity"],
      "ledger_state_hash" => cp4["ledger_state_hash"],
      "state_comparison" => cp4["state_comparison"],
      "passed" => true
    }

    forged_hash = String.duplicate("ab", 32)

    forged_cp4 =
      put_in(cp4, ["ledger_state_hash", "replayed_hash"], forged_hash)
      |> put_in(["ledger_state_hash", "oracle_hash"], forged_hash)

    forged_lsh =
      Map.merge(evidence, %{
        "checkpoints" => [cp1, cp2, cp3, forged_cp4],
        "ledger_state_hash" => forged_cp4["ledger_state_hash"]
      })

    File.write!(Path.join(reports_dir, "m5-oracle-parity.json"), JSON.encode!(forged_lsh))

    assert {:error, %{"passed" => false}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    forged_digest = Map.put(evidence, "implementation_tree_digest", String.duplicate("cd", 32))
    File.write!(Path.join(reports_dir, "m5-oracle-parity.json"), JSON.encode!(forged_digest))

    assert {:error, %{"passed" => false}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    forged_commit = Map.put(evidence, "implementation_commit", "deadbeef")
    File.write!(Path.join(reports_dir, "m5-oracle-parity.json"), JSON.encode!(forged_commit))

    assert {:error, %{"passed" => false}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    two_bounds =
      Map.merge(evidence, %{
        "epoch_boundaries_crossed" => 2,
        "epoch_boundaries" => [%{"epoch" => 329}, %{"epoch" => 330}]
      })

    File.write!(Path.join(reports_dir, "m5-oracle-parity.json"), JSON.encode!(two_bounds))

    assert {:error, %{"passed" => false}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    zero_hash = String.duplicate("00", 32)

    trivial_cp4 =
      put_in(cp4, ["utxo_parity", "replayed_hash"], zero_hash)
      |> put_in(["utxo_parity", "oracle_hash"], zero_hash)

    trivial_ev =
      Map.merge(evidence, %{
        "checkpoints" => [cp1, cp2, cp3, trivial_cp4],
        "utxo_parity" => trivial_cp4["utxo_parity"]
      })

    File.write!(Path.join(reports_dir, "m5-oracle-parity.json"), JSON.encode!(trivial_ev))

    assert {:error, %{"passed" => false}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    no_rupd = Map.put(evidence, "checkpoints", [cp1, cp2, cp4])
    File.write!(Path.join(reports_dir, "m5-oracle-parity.json"), JSON.encode!(no_rupd))

    assert {:error, %{"passed" => false}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    tampered = put_in(evidence, ["state_comparison", "checks", "drep_pulser_exact"], false)
    File.write!(Path.join(reports_dir, "m5-oracle-parity.json"), JSON.encode!(tampered))

    assert {:error, %{"passed" => false}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    File.write!(Path.join(reports_dir, "m5-oracle-parity.json"), JSON.encode!(evidence))

    assert {:ok, %{"passed" => true, "checks" => pass_checks}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    assert Enum.find(pass_checks, &(&1["name"] == "m5-boundary-encapsulation"))["passed"] == true
    assert Enum.find(pass_checks, &(&1["name"] == "m5-oracle-parity"))["passed"] == true

    File.write!(Path.join(repo_dir, "NOTES.md"), "docs only\n")
    {_, 0} = System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)
    {_, 0} = System.cmd("git", ["-C", repo_dir, "commit", "-m", "docs"], stderr_to_stdout: true)

    assert {:ok, %{"passed" => true}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

    shallow_dir = Path.join(dir, "shallow_repo")

    {_, 0} =
      System.cmd("git", ["clone", "-q", "--depth", "1", "file://" <> repo_dir, shallow_dir],
        stderr_to_stdout: true
      )

    assert Ledger.Provenance.shallow?(shallow_dir)
    refute Ledger.Provenance.code_commit(shallow_dir) == repo_head

    assert {:ok, %{"passed" => true}} =
             Gate.check("m5", reports_dir: reports_dir, repo_dir: shallow_dir)

    for bad_code <- [
          "defmodule Ledger.Leak do def f(x), do: Float.floor(x) end\n",
          "defmodule Ledger.Leak do def f, do: 0.5 end\n",
          "defmodule Ledger.Leak do def f(x), do: :erlang.float(x) end\n",
          "defmodule Ledger.Leak do def f(x), do: :erlang.binary_to_atom(x, :utf8) end\n",
          "defmodule Ledger.Leak do def f(x), do: List.to_atom(x) end\n"
        ] do
      leak_path = Path.join([repo_dir, "apps", "ledger", "lib", "leak.ex"])
      File.mkdir_p!(Path.dirname(leak_path))
      File.write!(leak_path, bad_code)
      System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)
      System.cmd("git", ["-C", repo_dir, "commit", "-m", "leak"], stderr_to_stdout: true)

      assert {:error, %{"passed" => false, "checks" => fail_checks}} =
               Gate.check("m5", reports_dir: reports_dir, repo_dir: repo_dir)

      assert Enum.find(fail_checks, &(&1["name"] == "m5-boundary-encapsulation"))["passed"] ==
               false
    end
  end

  @tag :tmp_dir
  test "m7 gate validates encapsulation, rejects missing or forged soak reports, and accepts valid 14-day soak",
       %{
         tmp_dir: dir,
         shared_reports: shared
       } do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    copy_reports!(shared, reports_dir)

    mempool_stub = Path.join([repo_dir, "apps", "mempool", "lib", "mempool_clean.ex"])
    node_stub = Path.join([repo_dir, "apps", "node", "lib", "node_clean.ex"])
    File.mkdir_p!(Path.dirname(mempool_stub))
    File.mkdir_p!(Path.dirname(node_stub))
    File.write!(mempool_stub, "defmodule M7CleanMempool do def ok, do: 1 end\n")
    File.write!(node_stub, "defmodule M7CleanNode do def ok, do: 1 end\n")
    {_, 0} = System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)

    {_, 0} =
      System.cmd("git", ["-C", repo_dir, "commit", "-m", "clean m7"], stderr_to_stdout: true)

    assert {:error, %{"passed" => false, "checks" => missing_checks}} =
             Gate.check("m7", reports_dir: reports_dir, repo_dir: repo_dir)

    assert Enum.find(missing_checks, &(&1["name"] == "m7-apps"))["passed"] == true

    assert Enum.find(missing_checks, &(&1["name"] == "m7-boundary-encapsulation"))["passed"] ==
             true

    assert Enum.find(missing_checks, &(&1["name"] == "m7-relay-soak"))["passed"] == false

    {:ok, digest} = Gate.m7_tree_digest(repo_dir)
    commit = Gate.m7_code_commit(repo_dir)
    h1 = String.duplicate("11", 32)
    h2 = String.duplicate("22", 32)

    mock_verify_points = fn _host, _port, _magic, pts ->
      {:ok, %{matched: length(pts), not_found: 0, ahead: 0}}
    end

    valid_soak = %{
      "milestone" => "m7",
      "network" => "preprod",
      "passed" => true,
      "worktree_clean" => true,
      "implementation_commit" => commit,
      "implementation_tree_digest" => digest,
      "started_at" => "2026-12-01T00:00:00Z",
      "ended_at" => "2026-12-15T00:00:00Z",
      "soak_duration_seconds" => 1_209_600,
      "start_tip" => %{"slot" => 140_000_000, "block_no" => 5_000_000, "hash" => h1},
      "end_tip" => %{"slot" => 141_209_600, "block_no" => 5_060_000, "hash" => h2},
      "sampled_points" => [
        %{"slot" => 140_000_000, "hash" => h1},
        %{"slot" => 141_209_600, "hash" => h2}
      ],
      "peer" => %{"host" => "127.0.0.1", "port" => 3001},
      "boot_count" => 1,
      "restarts" => 0,
      "blocks_adopted" => 60_000,
      "haskell_peer_blocks_served" => 12_345,
      "cardano_cli_query_tip_passed" => true,
      "cardano_cli_tx_submit_passed" => true
    }

    for bad_soak <- [
          Map.put(valid_soak, "soak_duration_seconds", 1_209_599),
          Map.put(valid_soak, "restarts", 1),
          Map.put(valid_soak, "boot_count", 2),
          Map.put(valid_soak, "haskell_peer_blocks_served", 0),
          Map.put(valid_soak, "cardano_cli_tx_submit_passed", false),
          Map.put(valid_soak, "cardano_cli_query_tip_passed", false),
          Map.put(valid_soak, "blocks_adopted", 1),
          Map.put(valid_soak, "end_tip", %{
            "slot" => 140_500_000,
            "block_no" => 5_060_000,
            "hash" => h2
          }),
          Map.put(valid_soak, "implementation_tree_digest", String.duplicate("0", 64))
        ] do
      File.write!(Path.join(reports_dir, "m7-relay-soak.json"), JSON.encode!(bad_soak))

      assert {:error, %{"passed" => false, "checks" => forged_checks}} =
               Gate.check("m7",
                 reports_dir: reports_dir,
                 repo_dir: repo_dir,
                 verify_points_fn: mock_verify_points
               )

      assert Enum.find(forged_checks, &(&1["name"] == "m7-relay-soak"))["passed"] == false
    end

    File.write!(Path.join(reports_dir, "m7-relay-soak.json"), JSON.encode!(valid_soak))

    bad_verify_points = fn _host, _port, _magic, pts ->
      {:ok, %{matched: length(pts) - 1, not_found: 1, ahead: 0}}
    end

    assert {:error, %{"passed" => false, "checks" => unverified_checks}} =
             Gate.check("m7",
               reports_dir: reports_dir,
               repo_dir: repo_dir,
               verify_points_fn: bad_verify_points
             )

    assert Enum.find(unverified_checks, &(&1["name"] == "m7-relay-soak"))["passed"] == false

    assert {:ok, %{"passed" => true, "checks" => pass_checks}} =
             Gate.check("m7",
               reports_dir: reports_dir,
               repo_dir: repo_dir,
               verify_points_fn: mock_verify_points
             )

    assert Enum.find(pass_checks, &(&1["name"] == "m7-relay-soak"))["passed"] == true

    topo_path = Path.join([repo_dir, "config", "preprod-topology.json"])
    File.mkdir_p!(Path.dirname(topo_path))
    File.write!(topo_path, "{}\n")
    {_, 0} = System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)

    {_, 0} =
      System.cmd("git", ["-C", repo_dir, "commit", "-m", "touch topology"],
        stderr_to_stdout: true
      )

    {:ok, digest_after_topo} = Gate.m7_tree_digest(repo_dir)
    assert digest_after_topo != digest

    File.write!(Path.join(reports_dir, "m7-relay-soak.json"), JSON.encode!(valid_soak))

    assert {:error, %{"passed" => false, "checks" => stale_topo_checks}} =
             Gate.check("m7",
               reports_dir: reports_dir,
               repo_dir: repo_dir,
               verify_points_fn: mock_verify_points
             )

    assert Enum.find(stale_topo_checks, &(&1["name"] == "m7-relay-soak"))["passed"] == false

    shallow_dir = Path.join(dir, "shallow_m7_repo")

    {_, 0} =
      System.cmd("git", ["clone", "-q", "--depth", "1", "file://" <> repo_dir, shallow_dir],
        stderr_to_stdout: true
      )

    assert {:error, %{"passed" => false, "checks" => shallow_checks}} =
             Gate.check("m7",
               reports_dir: reports_dir,
               repo_dir: shallow_dir,
               verify_points_fn: mock_verify_points
             )

    assert Enum.find(shallow_checks, &(&1["name"] == "m7-relay-soak"))["passed"] == false

    for {target_path, bad_code} <- [
          {Path.join([repo_dir, "apps", "node", "lib", "leak.ex"]),
           "defmodule NodeLeak do def f(db), do: :rocksdb.get(db, \"k\", []) end\n"},
          {Path.join([repo_dir, "apps", "node", "lib", "leak_concat.ex"]),
           "defmodule NodeLeakConcat do def f, do: String.to_existing_atom(\"rock\" <> \"sdb\") end\n"},
          {Path.join([repo_dir, "apps", "mempool", "lib", "leak.ex"]),
           "defmodule MempoolLeak do def f, do: 0.5 end\n"}
        ] do
      File.write!(target_path, bad_code)
      {_, 0} = System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)
      {_, 0} = System.cmd("git", ["-C", repo_dir, "commit", "-m", "leak"], stderr_to_stdout: true)

      {:ok, bad_digest} = Gate.m7_tree_digest(repo_dir)
      bad_commit = Gate.m7_code_commit(repo_dir)

      File.write!(
        Path.join(reports_dir, "m7-relay-soak.json"),
        JSON.encode!(%{
          valid_soak
          | "implementation_tree_digest" => bad_digest,
            "implementation_commit" => bad_commit
        })
      )

      assert {:error, %{"passed" => false, "checks" => fail_checks}} =
               Gate.check("m7",
                 reports_dir: reports_dir,
                 repo_dir: repo_dir,
                 verify_points_fn: mock_verify_points
               )

      assert Enum.find(fail_checks, &(&1["name"] == "m7-boundary-encapsulation"))["passed"] ==
               false

      File.rm!(target_path)
      {_, 0} = System.cmd("git", ["-C", repo_dir, "add", "-A"], stderr_to_stdout: true)

      {_, 0} =
        System.cmd("git", ["-C", repo_dir, "commit", "-m", "revert leak"], stderr_to_stdout: true)
    end
  end

  @tag :tmp_dir
  test "m8 gate validates Stage 1 local devnet forging report, provenance, and encapsulation", %{
    tmp_dir: dir,
    shared_reports: shared
  } do
    repo_dir = init_clean_repo(dir)
    reports_dir = Path.join(dir, "reports")
    copy_reports!(shared, reports_dir)

    consensus_stub = Path.join([repo_dir, "apps", "consensus", "lib", "m8_clean_consensus.ex"])
    mempool_stub = Path.join([repo_dir, "apps", "mempool", "lib", "m8_clean_mempool.ex"])
    node_stub = Path.join([repo_dir, "apps", "node", "lib", "m8_clean_node.ex"])
    File.mkdir_p!(Path.dirname(consensus_stub))
    File.mkdir_p!(Path.dirname(mempool_stub))
    File.mkdir_p!(Path.dirname(node_stub))
    File.write!(consensus_stub, "defmodule M8CleanConsensus do def ok, do: 1 end\n")
    File.write!(mempool_stub, "defmodule M8CleanMempool do def ok, do: 1 end\n")
    File.write!(node_stub, "defmodule M8CleanNode do def ok, do: 1 end\n")
    {_, 0} = System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)

    {_, 0} =
      System.cmd("git", ["-C", repo_dir, "commit", "-m", "clean m8"], stderr_to_stdout: true)

    assert {:error, %{"passed" => false, "checks" => missing_checks}} =
             Gate.check("m8", reports_dir: reports_dir, repo_dir: repo_dir)

    assert Enum.find(missing_checks, &(&1["name"] == "m8-apps"))["passed"] == true

    assert Enum.find(missing_checks, &(&1["name"] == "m8-boundary-encapsulation"))["passed"] ==
             true

    assert Enum.find(missing_checks, &(&1["name"] == "m8-devnet-forging"))["passed"] == false

    {:ok, digest} = Gate.m8_tree_digest(repo_dir)
    commit = Gate.m8_code_commit(repo_dir)
    t_vkey_raw = :binary.copy(<<1>>, 32)
    p_vkey_raw = :binary.copy(<<2>>, 32)
    t_vkey = Base.encode16(t_vkey_raw, case: :lower)
    p_vkey = Base.encode16(p_vkey_raw, case: :lower)
    t_pool = Base.encode16(Crypto.blake2b_224(t_vkey_raw), case: :lower)
    p_pool = Base.encode16(Crypto.blake2b_224(p_vkey_raw), case: :lower)
    v3_txid = String.duplicate("11", 32)
    v2_txid = String.duplicate("22", 32)
    plain_txid = String.duplicate("33", 32)
    now_iso = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()

    {evidence_rev, _} =
      Enum.reduce(0..19, {[], nil}, fn idx, {acc, prev_h} ->
        blk_h = Base.encode16(Crypto.blake2b_256(<<"blk", idx::32>>), case: :lower)
        slot = if idx == 19, do: 365, else: idx * 18 + 2
        tonic? = rem(idx, 2) == 0
        ivk = if tonic?, do: t_vkey, else: p_vkey
        kes_p = div(slot, 120)

        {tx_ids, plutus_tx_ids} =
          cond do
            idx == 2 -> {[v3_txid], [v3_txid]}
            idx == 4 -> {[v2_txid], [v2_txid]}
            idx == 6 -> {[plain_txid], []}
            true -> {[], []}
          end

        blk = %{
          "block_no" => idx,
          "slot" => slot,
          "hash" => blk_h,
          "prev_hash" => prev_h,
          "issuer_vkey" => ivk,
          "kes_period" => kes_p,
          "tx_ids" => tx_ids,
          "plutus_tx_ids" => plutus_tx_ids
        }

        {[blk | acc], blk_h}
      end)

    evidence = Enum.reverse(evidence_rev)
    tip_h = List.last(evidence)["hash"]

    shallow_evidence =
      List.update_at(evidence, 4, &Map.put(&1, "plutus_tx_ids", []))
      |> List.update_at(
        18,
        &Map.merge(&1, %{"tx_ids" => [v2_txid], "plutus_tx_ids" => [v2_txid]})
      )

    valid_report = %{
      "milestone" => "m8",
      "stage" => "stage1_local_devnet",
      "network" => "devnet",
      "passed" => true,
      "worktree_clean" => true,
      "started_at" => now_iso,
      "generated_at" => now_iso,
      "implementation_commit" => commit,
      "implementation_tree_digest" => digest,
      "cardano_node_version" => "cardano-node 11.1.3 - linux-aarch64 - ghc-9.6",
      "security_param" => 12,
      "epoch_length" => 120,
      "epochs_completed" => 3,
      "final_slot" => 365,
      "final_block_no" => 19,
      "tonic_pool_id" => t_pool,
      "peer_pool_id" => p_pool,
      "tonic_issuer_vkey" => t_vkey,
      "peer_issuer_vkey" => p_vkey,
      "tonic_blocks_forged" => 12,
      "tonic_blocks_adopted_by_peer" => 10,
      "peer_blocks_adopted_by_tonic" => 10,
      "tonic_blocks_forged_after_restart" => 3,
      "txs_confirmed_in_tonic_blocks" => 3,
      "plutus_txs_confirmed_in_tonic_blocks" => 2,
      "plutus_v3_txid" => v3_txid,
      "plutus_v2_ref_txid" => v2_txid,
      "tonic_pparams_match_peer" => true,
      "peer_tx_adopted_by_tonic" => true,
      "invalid_plutus_tx_rejected" => true,
      "invalid_plutus_rejected_by_tonic_phase2" => true,
      "invalid_plutus_rejected_by_peer_phase2" => true,
      "tonic_forged_after_invalid_plutus" => true,
      "plutus_v3_tx_confirmed_in_tonic_block" => true,
      "plutus_v2_ref_script_tx_confirmed_in_tonic_block" => true,
      "kes_evolutions_observed" => 2,
      "double_sign_refused_after_restart" => true,
      "kill9_double_sign_refused_via_scheduler" => true,
      "restart_window_disconnects" => 1,
      "unexpected_peer_disconnects" => 0,
      "invalid_blocks" => 0,
      "tonic_blocks_rejected" => 0,
      "missed_leader_slots" => 0,
      "tip_hashes_match" => true,
      "tonic_tip_hash" => tip_h,
      "peer_tip_hash" => tip_h,
      "chain_evidence" => evidence
    }

    File.write!(Path.join(reports_dir, "m8-devnet-forging.json"), JSON.encode!(valid_report))

    assert {:ok, %{"passed" => true, "checks" => pass_checks}} =
             Gate.check("m8", reports_dir: reports_dir, repo_dir: repo_dir)

    assert Enum.find(pass_checks, &(&1["name"] == "m8-devnet-forging"))["passed"] == true

    for bad <- [
          Map.put(valid_report, "network", "preview"),
          Map.put(valid_report, "network", "preprod"),
          Map.put(valid_report, "epochs_completed", 2),
          Map.put(valid_report, "peer_pool_id", t_pool),
          Map.put(valid_report, "started_at", "2020-01-01T00:00:00Z"),
          Map.put(valid_report, "tonic_blocks_forged", 8),
          Map.put(valid_report, "peer_blocks_adopted_by_tonic", 11),
          Map.put(valid_report, "plutus_txs_confirmed_in_tonic_blocks", 1),
          Map.put(valid_report, "invalid_plutus_tx_rejected", false),
          Map.put(valid_report, "invalid_plutus_rejected_by_peer_phase2", false),
          Map.put(valid_report, "plutus_v3_tx_confirmed_in_tonic_block", false),
          Map.put(valid_report, "plutus_v2_ref_script_tx_confirmed_in_tonic_block", false),
          Map.put(valid_report, "double_sign_refused_after_restart", false),
          Map.put(valid_report, "kill9_double_sign_refused_via_scheduler", false),
          Map.put(valid_report, "restart_window_disconnects", 0),
          Map.put(valid_report, "unexpected_peer_disconnects", 1),
          Map.put(valid_report, "invalid_blocks", 1),
          Map.put(valid_report, "tonic_blocks_rejected", 1),
          Map.put(valid_report, "missed_leader_slots", 1),
          Map.put(valid_report, "tip_hashes_match", false),
          Map.put(valid_report, "implementation_tree_digest", String.duplicate("0", 64)),
          Map.put(
            valid_report,
            "chain_evidence",
            List.update_at(evidence, 5, &Map.put(&1, "prev_hash", tip_h))
          ),
          Map.put(valid_report, "chain_evidence", shallow_evidence)
        ] do
      File.write!(Path.join(reports_dir, "m8-devnet-forging.json"), JSON.encode!(bad))

      assert {:error, %{"passed" => false, "checks" => bad_checks}} =
               Gate.check("m8", reports_dir: reports_dir, repo_dir: repo_dir)

      assert Enum.find(bad_checks, &(&1["name"] == "m8-devnet-forging"))["passed"] == false
    end

    File.write!(Path.join(reports_dir, "m8-devnet-forging.json"), JSON.encode!(valid_report))
    leak_path = Path.join([repo_dir, "apps", "consensus", "lib", "leak_float.ex"])
    File.write!(leak_path, "defmodule ConsensusFloatLeak do def f, do: 0.25 end\n")
    {_, 0} = System.cmd("git", ["-C", repo_dir, "add", "."], stderr_to_stdout: true)

    {_, 0} =
      System.cmd("git", ["-C", repo_dir, "commit", "-m", "m8 leak"], stderr_to_stdout: true)

    assert {:error, %{"passed" => false, "checks" => leak_checks}} =
             Gate.check("m8", reports_dir: reports_dir, repo_dir: repo_dir)

    assert Enum.find(leak_checks, &(&1["name"] == "m8-boundary-encapsulation"))["passed"] ==
             false
  end

  test "unknown milestone fails" do
    assert {:error, %{"passed" => false}} = Gate.check("m99")
  end
end
