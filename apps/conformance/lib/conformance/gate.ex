defmodule Conformance.Gate do
  alias Conformance.Scenarios.{
    CborDecoding,
    LedgerRules,
    UplcConformance,
    UplcTurbo
  }

  alias Conformance.Sources

  @milestones ~w(m0 m1 m2 m3 m4 m5 m6 m7 m8)
  @m1_cbor_dataset_commit "f8b238b45f1b9465e1c6bbf1212562f3e021dee7"
  @m1_cbor_protocol_version "11.0"
  @m1_cbor_min_samples 50_644
  @m2_min_soak_seconds 86_400
  @m7_min_soak_seconds 1_209_600

  def milestones, do: @milestones

  def check(milestone, opts \\ []) when is_binary(milestone) do
    normalized = String.downcase(milestone)

    if normalized in @milestones do
      reports_dir = Keyword.get_lazy(opts, :reports_dir, &Conformance.reports_dir/0)
      sources_path = Keyword.get_lazy(opts, :sources_lock, &Conformance.sources_lock_path/0)
      repo_dir = Keyword.get_lazy(opts, :repo_dir, &Conformance.root_dir/0)
      output_path = Keyword.get(opts, :output)

      verify_points_fn =
        Keyword.get(opts, :verify_points_fn, &Network.OracleCheck.verify_points/4)

      m3_kill9_runs = Keyword.get(opts, :m3_kill9_runs, 100)

      result =
        evaluate(normalized, reports_dir, sources_path, repo_dir, verify_points_fn, m3_kill9_runs)

      if is_binary(output_path) do
        File.mkdir_p!(Path.dirname(output_path))
        File.write!(output_path, JSON.encode!(result))
      end

      if result["passed"] do
        {:ok, result}
      else
        {:error, result}
      end
    else
      {:error,
       %{
         "milestone" => normalized,
         "passed" => false,
         "errors" => [
           "unknown milestone #{inspect(milestone)}, expected one of #{Enum.join(@milestones, ", ")}"
         ]
       }}
    end
  end

  defp evaluate("m0", reports_dir, sources_path, repo_dir, _verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    schema_check = validate_schemas(reports_dir)
    head = Sources.implementation_commit()
    scenario_checks = check_all_scenario_reports(reports_dir, sources, head)

    checks = [worktree_check, sources_check, vendor_check, schema_check | scenario_checks]

    build_summary("m0", head, checks)
  end

  defp evaluate("m1", _reports_dir, sources_path, repo_dir, _verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    head = Sources.implementation_commit()
    apps_check = check_modules_loaded("m1-apps", [Cbor, Codec, Crypto])
    {schema_check, cbor_check} = check_live_cbor(sources, head)
    crypto_check = check_crypto_vectors()

    checks = [
      worktree_check,
      sources_check,
      vendor_check,
      apps_check,
      schema_check,
      cbor_check,
      crypto_check
    ]

    build_summary("m1", head, checks)
  end

  defp evaluate("m2", reports_dir, sources_path, repo_dir, verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    head = Sources.implementation_commit()

    apps_check =
      check_modules_loaded("m2-apps", [
        Network,
        Network.Mux,
        Network.Peer,
        Network.Topology,
        Network.OracleCheck,
        Network.Protocol.Handshake,
        Network.Protocol.KeepAlive,
        Network.Protocol.ChainSync,
        Network.Protocol.BlockFetch
      ])

    soak_check = check_m2_soak(reports_dir, head, verify_points_fn)

    checks = [worktree_check, sources_check, vendor_check, apps_check, soak_check]
    build_summary("m2", head, checks)
  end

  defp evaluate("m3", reports_dir, sources_path, repo_dir, _verify_points_fn, kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    head = Sources.implementation_commit()

    apps_check =
      check_modules_loaded("m3-apps", [
        Storage.Engine,
        Storage.Engine.RocksDB,
        Storage.Immutable,
        Storage.Volatile,
        Storage.LedgerStore,
        Storage.Snapshot,
        Storage.Mithril,
        Storage.Benchmark,
        Storage.CrashWorker
      ])

    encap_check = check_storage_encapsulation(repo_dir)
    bench_check = check_storage_benchmark_baseline(reports_dir)
    snapshot_check = check_m3_snapshot_parity(repo_dir)
    kill9_check = check_m3_kill9_suite(kill9_runs)

    checks = [
      worktree_check,
      sources_check,
      vendor_check,
      apps_check,
      encap_check,
      bench_check,
      snapshot_check,
      kill9_check
    ]

    build_summary("m3", head, checks)
  end

  defp evaluate("m4", reports_dir, sources_path, repo_dir, _verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    head = Sources.implementation_commit()

    apps_check =
      check_modules_loaded("m4-apps", [
        Consensus,
        Consensus.SlotClock,
        Consensus.Praos.Vrf,
        Consensus.Praos.LeaderThreshold,
        Consensus.Praos.Nonce,
        Consensus.Praos.State,
        Consensus.Praos.HeaderValidator,
        Consensus.Praos.InvalidHeaderCorpus,
        Consensus.Praos.SnapshotExtractor,
        Consensus.ChainSelection,
        Consensus.OracleAudit
      ])

    encap_check = check_m4_encapsulation(repo_dir)
    vectors_check = check_m4_leader_vectors(sources)
    fixture_check = check_m4_fixture_regression()
    oracle_check = check_m4_preprod_oracle_validation(repo_dir, reports_dir)

    checks = [
      worktree_check,
      sources_check,
      vendor_check,
      apps_check,
      encap_check,
      vectors_check,
      fixture_check,
      oracle_check
    ]

    build_summary("m4", head, checks)
  end

  defp evaluate("m5", reports_dir, sources_path, repo_dir, _verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    head = Sources.implementation_commit()

    apps_check =
      check_modules_loaded("m5-apps", [
        Ledger,
        Ledger.Rational,
        Ledger.Value,
        Ledger.PParams,
        Ledger.State,
        Ledger.Fee,
        Ledger.NativeScript,
        Ledger.ScriptIntegrity,
        Ledger.TxDecoder,
        Ledger.PlutusEval,
        Ledger.Rules.Utxo,
        Ledger.Rules.Utxow,
        Ledger.Rules.Certs,
        Ledger.Rules.Gov,
        Ledger.Rules.Ledger,
        Ledger.Rules.Bbody,
        Ledger.EpochBoundary,
        Ledger.MemPackTxOut,
        Ledger.SnapshotLoader,
        Ledger.StateHash,
        Ledger.OracleReplay,
        Ledger.FixtureRunner
      ])

    encap_check = check_m5_encapsulation(repo_dir)
    {schema_check, ledger_check} = check_live_ledger(sources)
    parity_check = check_m5_oracle_parity(repo_dir, reports_dir)

    checks = [
      worktree_check,
      sources_check,
      vendor_check,
      apps_check,
      encap_check,
      schema_check,
      ledger_check,
      parity_check
    ]

    build_summary("m5", head, checks)
  end

  defp evaluate("m6", _reports_dir, sources_path, repo_dir, _verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    head = Sources.implementation_commit()
    apps_check = check_modules_loaded("m6-apps", [Plutus])
    {uplc_schema, uplc_check} = check_live_uplc_conformance(sources)
    {turbo_schema, turbo_check} = check_live_uplc_turbo(sources)

    checks = [
      worktree_check,
      sources_check,
      vendor_check,
      apps_check,
      uplc_schema,
      uplc_check,
      turbo_schema,
      turbo_check
    ]

    build_summary("m6", head, checks)
  end

  defp evaluate("m7", reports_dir, sources_path, repo_dir, verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    head = Sources.implementation_commit()

    apps_check =
      check_modules_loaded("m7-apps", [
        Mempool,
        Mempool.Measure,
        Mempool.Entry,
        Mempool.Server,
        Network.Mux,
        Network.N2N.Server,
        Network.N2N.InboundConnection,
        Network.N2C.Server,
        Network.N2C.Connection,
        Network.Protocol.KeepAliveServer,
        Network.Protocol.ChainSyncServer,
        Network.Protocol.BlockFetchServer,
        Network.Protocol.TxSubmission2,
        Network.Protocol.TxSubmission2.Client,
        Network.Protocol.TxSubmission2.Server,
        Network.Protocol.HandshakeN2C,
        Network.Protocol.LocalStateQuery,
        Network.Protocol.LocalStateQueryServer,
        Network.Protocol.LocalTxSubmissionServer,
        Network.Protocol.LocalTxMonitorServer,
        TonicNode,
        TonicNode.Config,
        TonicNode.ChainDB,
        TonicNode.SyncManager,
        TonicNode.Supervisor,
        TonicNode.Metrics,
        TonicNode.Log,
        TonicNode.StoreAccess,
        TonicNode.SnapshotUtil,
        TonicNode.SoakRecorder
      ])

    encap_check = check_m7_encapsulation(repo_dir)
    soak_check = check_m7_relay_soak(repo_dir, reports_dir, verify_points_fn)

    checks = [
      worktree_check,
      sources_check,
      vendor_check,
      apps_check,
      encap_check,
      soak_check
    ]

    build_summary("m7", head, checks)
  end

  defp evaluate("m8", reports_dir, sources_path, repo_dir, _verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    head = Sources.implementation_commit()

    apps_check =
      check_modules_loaded("m8-apps", [
        Consensus,
        Consensus.Praos.Vrf,
        Consensus.Praos.LeaderSchedule,
        Consensus.SlotClock,
        TonicNode.DevnetGenesis,
        TonicNode.Forge.Credentials,
        TonicNode.Forge.DoubleSignGuard,
        TonicNode.Forge.BlockBuilder,
        TonicNode.Forge.Scheduler
      ])

    encap_check = check_m8_encapsulation(repo_dir)
    forging_check = check_m8_devnet_forging(repo_dir, reports_dir)

    checks = [
      worktree_check,
      sources_check,
      vendor_check,
      apps_check,
      encap_check,
      forging_check
    ]

    build_summary("m8", head, checks)
  end

  defp evaluate(milestone, _reports_dir, sources_path, repo_dir, _verify_points_fn, _kill9_runs) do
    worktree_check = check_worktree_clean(repo_dir)
    {sources_check, sources} = check_sources_lock(sources_path)
    vendor_check = check_vendor_integrity(sources)
    verifier = unimplemented_verifier("#{milestone}-verifier", milestone)
    checks = [worktree_check, sources_check, vendor_check, verifier]

    %{
      "milestone" => milestone,
      "generated_at" => iso_now(),
      "implementation_commit" => Sources.implementation_commit(),
      "passed" => false,
      "checks" => checks
    }
  end

  defp build_summary(milestone, head, checks) do
    %{
      "milestone" => milestone,
      "generated_at" => iso_now(),
      "implementation_commit" => head,
      "passed" => Enum.all?(checks, & &1["passed"]),
      "checks" => checks
    }
  end

  defp check_worktree_clean(repo_dir) do
    case Sources.verify_worktree_clean(repo_dir) do
      :ok ->
        %{"name" => "tonic-worktree-clean", "passed" => true}

      {:error, reason} ->
        %{"name" => "tonic-worktree-clean", "passed" => false, "error" => reason}
    end
  end

  defp check_live_cbor(nil, _head) do
    err = %{
      "name" => "json-schema-validation",
      "passed" => false,
      "error" => "sources.lock unavailable"
    }

    cbor = %{
      "name" => CborDecoding.scenario_id(),
      "passed" => false,
      "error" => "sources.lock unavailable"
    }

    {err, cbor}
  end

  defp check_live_cbor(sources, head) do
    pinned_commit = Sources.repo_commit(sources, "cardano-cbor-dataset")

    if pinned_commit != @m1_cbor_dataset_commit do
      schema = %{
        "name" => "json-schema-validation",
        "passed" => false,
        "error" => "skipped due to dataset pin mismatch"
      }

      cbor = %{
        "name" => CborDecoding.scenario_id(),
        "passed" => false,
        "error" =>
          "cardano-cbor-dataset commit #{inspect(pinned_commit)} != ADR 0001 pin #{@m1_cbor_dataset_commit}"
      }

      {schema, cbor}
    else
      report = CborDecoding.run(sources: sources, implementation_commit: head)
      schema_check = validate_single_report_schema(CborDecoding, report)

      cbor_check =
        with :ok <- validate_structure(CborDecoding, report),
             :ok <- validate_provenance(CborDecoding, report, sources, head),
             :ok <- validate_m1_protocol_version(report) do
          score = CborDecoding.score(report, sources: sources)

          passed =
            score.complete and score.total >= @m1_cbor_min_samples and score.passed == score.total

          %{
            "name" => CborDecoding.scenario_id(),
            "passed" => passed,
            "report" => CborDecoding.report_filename(),
            "score" => %{
              "passed" => score.passed,
              "total" => score.total,
              "reported" => score.reported,
              "complete" => score.complete
            }
          }
        else
          {:error, reason} ->
            %{
              "name" => CborDecoding.scenario_id(),
              "passed" => false,
              "report" => CborDecoding.report_filename(),
              "error" => reason
            }
        end

      {schema_check, cbor_check}
    end
  end

  defp validate_m1_protocol_version(%{"protocol_version" => @m1_cbor_protocol_version}), do: :ok

  defp validate_m1_protocol_version(%{"protocol_version" => pv}) do
    {:error, "protocol_version #{inspect(pv)} != #{@m1_cbor_protocol_version}"}
  end

  defp validate_m1_protocol_version(_), do: {:error, "missing protocol_version"}

  defp check_live_ledger(nil) do
    {
      %{
        "name" => "json-schema-validation",
        "passed" => false,
        "error" => "sources.lock unavailable"
      },
      %{
        "name" => LedgerRules.scenario_id(),
        "passed" => false,
        "error" => "sources.lock unavailable"
      }
    }
  end

  defp check_live_ledger(sources) do
    report = LedgerRules.run(sources: sources)
    schema_check = validate_single_report_schema(LedgerRules, report)

    ledger_check =
      with :ok <- validate_structure(LedgerRules, report),
           :ok <- validate_provenance(LedgerRules, report, sources, nil) do
        score = LedgerRules.score(report, sources: sources)
        passed = score.total > 0 and score.passed == score.total

        %{
          "name" => LedgerRules.scenario_id(),
          "passed" => passed,
          "report" => LedgerRules.report_filename(),
          "score" => %{"passed" => score.passed, "total" => score.total}
        }
      else
        {:error, reason} ->
          %{
            "name" => LedgerRules.scenario_id(),
            "passed" => false,
            "report" => LedgerRules.report_filename(),
            "error" => reason
          }
      end

    {schema_check, ledger_check}
  end

  defp check_live_uplc_conformance(nil) do
    {
      %{
        "name" => "json-schema-validation-uplc-conformance",
        "passed" => false,
        "error" => "sources.lock unavailable"
      },
      %{
        "name" => UplcConformance.scenario_id(),
        "passed" => false,
        "error" => "sources.lock unavailable"
      }
    }
  end

  defp check_live_uplc_conformance(sources) do
    report = UplcConformance.run(sources: sources)

    schema_check =
      validate_single_report_schema(
        UplcConformance,
        report,
        "json-schema-validation-uplc-conformance"
      )

    uplc_check =
      with :ok <- validate_structure(UplcConformance, report) do
        score = UplcConformance.score(report, sources: sources)
        passed = score.total > 0 and score.passed == score.total

        %{
          "name" => UplcConformance.scenario_id(),
          "passed" => passed,
          "report" => UplcConformance.report_filename(),
          "score" => %{"passed" => score.passed, "total" => score.total}
        }
      else
        {:error, reason} ->
          %{
            "name" => UplcConformance.scenario_id(),
            "passed" => false,
            "report" => UplcConformance.report_filename(),
            "error" => reason
          }
      end

    {schema_check, uplc_check}
  end

  defp check_live_uplc_turbo(nil) do
    {
      %{
        "name" => "json-schema-validation-uplc-turbo",
        "passed" => false,
        "error" => "sources.lock unavailable"
      },
      %{
        "name" => UplcTurbo.scenario_id(),
        "passed" => false,
        "error" => "sources.lock unavailable"
      }
    }
  end

  defp check_live_uplc_turbo(sources) do
    report = UplcTurbo.run(sources: sources)

    schema_check =
      validate_single_report_schema(UplcTurbo, report, "json-schema-validation-uplc-turbo")

    turbo_check =
      with :ok <- validate_structure(UplcTurbo, report) do
        score = UplcTurbo.score(report, sources: sources)
        budget = UplcTurbo.budget_parity(report, sources: sources)
        ref = UplcTurbo.reference_score(sources)
        benchmarks = Map.get(report, "benchmarks", [])

        timings_recorded =
          Enum.count(benchmarks, fn item ->
            is_number(item["cpu_us"]) and item["cpu_us"] >= 0 and
              is_number(item["mem_bytes"]) and item["mem_bytes"] >= 0
          end)

        mean_cpu_us =
          if benchmarks == [] do
            0.0
          else
            total_us =
              Enum.reduce(benchmarks, 0.0, fn item, acc -> acc + (item["cpu_us"] || 0.0) end)

            Float.round(total_us / length(benchmarks), 2)
          end

        passed =
          score.total > 0 and
            score.reported == score.total and
            budget.matched == budget.total and
            timings_recorded == score.total and
            mean_cpu_us <= 2_500.0

        %{
          "name" => UplcTurbo.scenario_id(),
          "passed" => passed,
          "report" => UplcTurbo.report_filename(),
          "score" => %{
            "passed" => score.passed,
            "total" => score.total,
            "reported" => score.reported,
            "budget_matched" => budget.matched,
            "timings_recorded" => timings_recorded,
            "mean_cpu_us" => mean_cpu_us,
            "reference_passed" => ref.passed
          }
        }
      else
        {:error, reason} ->
          %{
            "name" => UplcTurbo.scenario_id(),
            "passed" => false,
            "report" => UplcTurbo.report_filename(),
            "error" => reason
          }
      end

    {schema_check, turbo_check}
  end

  defp validate_single_report_schema(mod, report, check_name \\ "json-schema-validation") do
    tmp_dir =
      Path.join(
        System.tmp_dir!(),
        "tonic-gate-#{mod.scenario_id()}-#{System.unique_integer([:positive])}"
      )

    try do
      File.mkdir_p!(tmp_dir)
      File.write!(Path.join(tmp_dir, mod.report_filename()), JSON.encode!(report))
      validate_schemas(tmp_dir, scenarios: [mod.scenario_id()], check_name: check_name)
    after
      File.rm_rf(tmp_dir)
    end
  end

  defp check_m2_soak(reports_dir, head, verify_points_fn) do
    path = Path.join(reports_dir, "m2-soak.json")

    with {:ok, report} <- read_json(path),
         {:ok, verified_points} <- validate_m2_soak_report(report, head),
         {:ok, live_check} <- verify_m2_points_live(report, verified_points, verify_points_fn) do
      %{
        "name" => "m2-soak-24h",
        "passed" => true,
        "report" => "m2-soak.json",
        "duration_seconds" => report["duration_seconds"],
        "headers_seen" => report["headers_seen"],
        "blocks_fetched" => report["blocks_fetched"],
        "oracle_checks" => report["oracle_checks"],
        "reconnect_count" => report["reconnect_count"],
        "live_verified_points" => live_check.verified
      }
    else
      {:error, reason} ->
        %{
          "name" => "m2-soak-24h",
          "passed" => false,
          "report" => "m2-soak.json",
          "error" => reason
        }
    end
  end

  defp validate_m2_soak_report(report, head) when is_map(report) do
    with {:ok, started, 0} <- parse_iso8601(report["started_at"]),
         {:ok, ended, 0} <- parse_iso8601(report["ended_at"]),
         {:ok, first_tip} <- parse_tip_point(report["first_tip"], "first_tip"),
         {:ok, last_tip} <- parse_tip_point(report["last_tip"], "last_tip"),
         {:ok, sampled_points} <- parse_sampled_points(report["sampled_points"]),
         {:ok, resumed_points} <- parse_peer_restarts(report["peer_restarts"]) do
      span = DateTime.diff(ended, started, :second)
      slot_span = last_tip.slot - first_tip.slot
      block_span = last_tip.block_no - first_tip.block_no
      min_headers = max(trunc(block_span * 0.9), 1)
      dur = report["duration_seconds"]
      peer = report["peer"]

      cond do
        report["milestone"] != "m2" ->
          {:error, "unexpected milestone #{inspect(report["milestone"])}"}

        report["implementation_commit"] != head ->
          {:error, "implementation_commit #{inspect(report["implementation_commit"])} != #{head}"}

        not is_map(peer) or not is_binary(peer["host"]) or peer["host"] == "" or
          not is_integer(peer["port"]) or peer["port"] < 1 or peer["port"] > 65_535 ->
          {:error, "invalid peer host/port in m2-soak.json"}

        not is_integer(peer["network_magic"]) or peer["network_magic"] !== 1 ->
          {:error, "expected integer preprod network_magic 1"}

        not is_integer(report["negotiated_version"]) or report["negotiated_version"] !== 15 ->
          {:error, "expected negotiated_version 15, got #{inspect(report["negotiated_version"])}"}

        report["peer_crashed"] !== false ->
          {:error, "peer crashed during soak: #{inspect(report["peer_crash_reason"])}"}

        not is_integer(dur) or dur < @m2_min_soak_seconds or span < @m2_min_soak_seconds ->
          {:error,
           "soak duration #{inspect(dur)}s (span #{span}s) < required #{@m2_min_soak_seconds}s"}

        slot_span < @m2_min_soak_seconds ->
          {:error, "chain slot span #{slot_span} < required #{@m2_min_soak_seconds}"}

        not is_integer(report["headers_seen"]) or report["headers_seen"] < min_headers ->
          {:error,
           "headers_seen #{inspect(report["headers_seen"])} < minimum #{min_headers} for block span #{block_span}"}

        not is_integer(report["blocks_fetched"]) or report["blocks_fetched"] <= 0 ->
          {:error, "blocks_fetched must be a positive integer"}

        not is_integer(report["hash_mismatches"]) or report["hash_mismatches"] !== 0 ->
          {:error, "hash_mismatches #{inspect(report["hash_mismatches"])} != 0"}

        not is_integer(report["decode_errors"]) or report["decode_errors"] !== 0 ->
          {:error, "decode_errors #{inspect(report["decode_errors"])} != 0"}

        not is_integer(report["oracle_checks"]) or report["oracle_checks"] <= 0 ->
          {:error, "oracle_checks must be a positive integer"}

        not is_integer(report["oracle_mismatches"]) or report["oracle_mismatches"] !== 0 ->
          {:error, "oracle_mismatches #{inspect(report["oracle_mismatches"])} != 0"}

        not is_integer(report["reconnect_count"]) or report["reconnect_count"] < 1 ->
          {:error, "reconnect_count must be an integer >= 1"}

        length(sampled_points) < 2 ->
          {:error, "sampled_points must contain at least 2 points"}

        elem(List.last(sampled_points), 0) - elem(hd(sampled_points), 0) < @m2_min_soak_seconds ->
          {:error, "sampled_points slot span < required #{@m2_min_soak_seconds}"}

        true ->
          all_points =
            ([{first_tip.slot, first_tip.hash}, {last_tip.slot, last_tip.hash}] ++
               sampled_points ++ resumed_points)
            |> Enum.uniq()

          {:ok, all_points}
      end
    end
  end

  defp validate_m2_soak_report(_, _head), do: {:error, "m2-soak.json must be a JSON object"}

  defp verify_m2_points_live(report, points, verify_points_fn) do
    peer = report["peer"]
    oracle = report["oracle"]

    with {:ok, peer_res} <-
           run_live_point_check("peer", peer["host"], peer["port"], 1, points, verify_points_fn),
         :ok <- verify_oracle_live(oracle, points, verify_points_fn) do
      {:ok, %{verified: peer_res.matched}}
    end
  end

  defp verify_oracle_live(nil, _points, _verify_points_fn), do: :ok

  defp verify_oracle_live(%{"host" => h, "port" => p}, points, verify_points_fn)
       when is_binary(h) and is_integer(p) do
    case run_live_point_check("oracle", h, p, 1, points, verify_points_fn) do
      {:ok, _} -> :ok
      {:error, _} = err -> err
    end
  end

  defp verify_oracle_live(_, _points, _verify_points_fn), do: {:error, "invalid oracle endpoint"}

  defp run_live_point_check(label, host, port, magic, points, verify_points_fn) do
    case verify_points_fn.(host, port, magic, points) do
      {:ok, %{matched: m, not_found: 0, ahead: 0}} when m == length(points) ->
        {:ok, %{matched: m}}

      {:ok, res} ->
        {:error,
         "live #{label} intersect verification failed: matched=#{res.matched}/#{length(points)} not_found=#{res.not_found} ahead=#{res.ahead}"}

      {:error, reason} ->
        {:error, "live #{label} verification error: #{inspect(reason)}"}
    end
  end

  defp parse_tip_point(%{"slot" => s, "block_no" => b, "hash" => h}, _label)
       when is_integer(s) and s > 0 and is_integer(b) and b > 0 and is_binary(h) do
    case decode_hash32(h) do
      {:ok, bin} -> {:ok, %{slot: s, block_no: b, hash: bin}}
      {:error, _} -> {:error, "invalid tip hash #{inspect(h)}"}
    end
  end

  defp parse_tip_point(_, label), do: {:error, "missing or invalid #{label}"}

  defp parse_sampled_points(list) when is_list(list) and length(list) >= 2 do
    Enum.reduce_while(list, {:ok, []}, fn
      %{"slot" => s, "hash" => h}, {:ok, acc} when is_integer(s) and s > 0 and is_binary(h) ->
        case decode_hash32(h) do
          {:ok, bin} -> {:cont, {:ok, [{s, bin} | acc]}}
          {:error, _} -> {:halt, {:error, "invalid sampled point hash"}}
        end

      _, _ ->
        {:halt, {:error, "invalid entry in sampled_points"}}
    end)
    |> case do
      {:ok, pts} -> {:ok, Enum.reverse(pts)}
      err -> err
    end
  end

  defp parse_sampled_points(_), do: {:error, "sampled_points must be a list of at least 2 points"}

  defp parse_peer_restarts(list) when is_list(list) and list != [] do
    Enum.reduce_while(list, {:ok, []}, fn
      %{
        "disconnected_at" => d_at,
        "reconnected_at" => r_at,
        "resumed_point" => %{"slot" => s, "hash" => h}
      },
      {:ok, acc}
      when is_integer(s) and s > 0 and is_binary(h) ->
        with {:ok, _, 0} <- parse_iso8601(d_at),
             {:ok, _, 0} <- parse_iso8601(r_at),
             {:ok, bin} <- decode_hash32(h) do
          {:cont, {:ok, [{s, bin} | acc]}}
        else
          _ -> {:halt, {:error, "invalid peer_restarts entry"}}
        end

      _, _ ->
        {:halt, {:error, "peer_restarts must record non-origin resumed_point with timestamps"}}
    end)
    |> case do
      {:ok, pts} -> {:ok, Enum.reverse(pts)}
      err -> err
    end
  end

  defp parse_peer_restarts(_), do: {:error, "peer_restarts must be a non-empty list"}

  defp decode_hash32(hex) when is_binary(hex) and byte_size(hex) == 64 do
    case Base.decode16(hex, case: :lower) do
      {:ok, bin} when byte_size(bin) == 32 -> {:ok, bin}
      _ -> {:error, :invalid_hex}
    end
  end

  defp decode_hash32(_), do: {:error, :invalid_hash_length}

  defp parse_iso8601(str) when is_binary(str) do
    case DateTime.from_iso8601(str) do
      {:ok, dt, 0} -> {:ok, dt, 0}
      _ -> {:error, "invalid UTC ISO8601 timestamp #{inspect(str)}"}
    end
  end

  defp parse_iso8601(_), do: {:error, "missing UTC ISO8601 timestamp"}

  defp check_storage_encapsulation(repo_dir) do
    apps_dir = Path.join(repo_dir, "apps")

    allowed_file =
      Path.join([repo_dir, "apps", "storage", "lib", "storage", "engine", "rocksdb.ex"])

    source_violations =
      Path.wildcard(Path.join([apps_dir, "*", "{lib,test}", "**", "*.{ex,exs,erl}"]))
      |> Enum.reject(fn path ->
        path == allowed_file or
          String.ends_with?(path, "apps/conformance/lib/conformance/gate.ex") or
          String.ends_with?(path, "apps/conformance/test/conformance/gate_test.exs")
      end)
      |> Enum.filter(fn path ->
        case File.read(path) do
          {:ok, content} ->
            Regex.match?(~r/(?:^|[^A-Za-z0-9_])(?::rocksdb|:"rocksdb"|rocksdb:)/, content)

          _ ->
            false
        end
      end)
      |> Enum.map(&Path.relative_to(&1, repo_dir))

    beam_violations = check_compiled_beam_rocksdb_imports()
    violations = Enum.uniq(source_violations ++ beam_violations)

    if violations == [] do
      %{"name" => "storage-engine-encapsulation", "passed" => true}
    else
      %{
        "name" => "storage-engine-encapsulation",
        "passed" => false,
        "error" =>
          "direct :rocksdb usage outside Storage.Engine.RocksDB: #{Enum.join(violations, ", ")}"
      }
    end
  end

  defp check_compiled_beam_rocksdb_imports do
    umbrella_apps = [:cbor, :codec, :conformance, :network, :plutus, :storage, :tonic_crypto]

    umbrella_apps
    |> Enum.flat_map(fn app ->
      case :code.lib_dir(app) do
        {:error, _} ->
          []

        app_dir ->
          app_dir
          |> to_string()
          |> Path.join("ebin/*.beam")
          |> Path.wildcard()
      end
    end)
    |> Enum.reject(fn beam_path ->
      Path.basename(beam_path) == "Elixir.Storage.Engine.RocksDB.beam"
    end)
    |> Enum.filter(fn beam_path ->
      case :beam_lib.chunks(String.to_charlist(beam_path), [:imports]) do
        {:ok, {_mod, [{:imports, imports}]}} ->
          Enum.any?(imports, fn {mod, _fun, _arity} -> mod == :rocksdb end)

        _ ->
          false
      end
    end)
    |> Enum.map(&Path.basename/1)
  end

  defp check_m3_kill9_suite(runs) do
    case Storage.CrashWorker.run_suite(runs, max_concurrency: 10) do
      {:ok, stats} ->
        passed =
          stats.runs == runs and
            stats.min_blocks >= 6 and
            stats.multi_chunk_runs > 0 and
            stats.multi_volatile_file_runs > 0 and
            (runs < 5 or stats.double_crash_runs > 0)

        %{
          "name" => "m3-kill9-crash-safety",
          "passed" => passed,
          "runs" => stats.runs,
          "min_blocks" => stats.min_blocks,
          "max_blocks" => stats.max_blocks,
          "multi_chunk_runs" => stats.multi_chunk_runs,
          "multi_volatile_file_runs" => stats.multi_volatile_file_runs,
          "double_crash_runs" => stats.double_crash_runs
        }

      {:error, reason} ->
        %{
          "name" => "m3-kill9-crash-safety",
          "passed" => false,
          "error" => inspect(reason)
        }
    end
  end

  defp check_m3_snapshot_parity(repo_dir) do
    oracle_db = Path.join([repo_dir, "oracle", "data", "preprod", "db"])
    oracle_ledger = Path.join(oracle_db, "ledger")

    case pick_completed_oracle_snapshot(oracle_ledger) do
      {:ok, {dir_slot, snap_dir}} ->
        run_live_oracle_snapshot_check(oracle_db, dir_slot, snap_dir)

      :none ->
        run_ci_fixture_snapshot_check()
    end
  end

  defp pick_completed_oracle_snapshot(oracle_ledger) do
    if File.dir?(oracle_ledger) do
      snaps =
        oracle_ledger
        |> File.ls!()
        |> Enum.flat_map(fn name ->
          case Integer.parse(name) do
            {slot, ""} -> [{slot, Path.join(oracle_ledger, name)}]
            _ -> []
          end
        end)
        |> Enum.filter(fn {_slot, p} ->
          File.regular?(Path.join(p, "meta")) and File.regular?(Path.join(p, "state"))
        end)
        |> Enum.sort_by(&elem(&1, 0))

      case snaps do
        [_, _ | _] -> {:ok, Enum.at(snaps, -2)}
        [single] -> {:ok, single}
        [] -> :none
      end
    else
      :none
    end
  end

  defp run_live_oracle_snapshot_check(oracle_db, dir_slot, snap_dir) do
    tmp =
      Path.join(
        System.tmp_dir!(),
        "tonic_m3_snap_#{System.unique_integer([:positive, :monotonic])}"
      )

    File.mkdir_p!(tmp)

    try do
      with {:ok, store} <- Storage.LedgerStore.open(Path.join(tmp, "ledger")),
           {:ok, stats} <- Storage.Snapshot.import_snapshot(store, snap_dir),
           {:ok, {db_hash, db_count}} <- Storage.LedgerStore.utxo_set_hash(store),
           {:ok, state_bin} <- Storage.LedgerStore.state_cbor(store),
           :ok <- Storage.LedgerStore.close(store),
           :ok <- verify_oracle_immutable_tip(Path.join(oracle_db, "immutable"), stats.tip),
           :ok <- verify_incomplete_import_refused(Path.join(tmp, "incomplete")) do
        passed =
          stats.tip.slot == dir_slot and
            db_count == stats.utxo_count and
            db_count > 0 and
            db_hash == stats.utxo_hash and
            byte_size(state_bin) > 0

        %{
          "name" => "m3-snapshot-parity",
          "passed" => passed,
          "mode" => "live_preprod_oracle",
          "slot" => stats.tip.slot,
          "utxo_count" => db_count,
          "utxo_hash" => Base.encode16(db_hash, case: :lower)
        }
      else
        {:error, reason} ->
          %{
            "name" => "m3-snapshot-parity",
            "passed" => false,
            "mode" => "live_preprod_oracle",
            "error" => inspect(reason)
          }
      end
    after
      File.rm_rf(tmp)
    end
  end

  defp verify_oracle_immutable_tip(oracle_imm, %{slot: slot, hash: hash}) do
    if File.dir?(oracle_imm) do
      with {:ok, imm} <- Storage.Immutable.open(oracle_imm) do
        case Storage.Immutable.get_by_slot(imm, slot) do
          {:ok, _raw, %{header_hash: ^hash}} -> :ok
          {:ok, _raw, %{header_hash: other}} -> {:error, {:oracle_tip_hash_mismatch, hash, other}}
          :not_found -> :ok
          {:error, reason} -> {:error, reason}
        end
      end
    else
      :ok
    end
  end

  defp run_ci_fixture_snapshot_check do
    tmp =
      Path.join(
        System.tmp_dir!(),
        "tonic_m3_ci_snap_#{System.unique_integer([:positive, :monotonic])}"
      )

    snap_slot = 500
    snap_dir = Path.join(tmp, Integer.to_string(snap_slot))
    File.mkdir_p!(snap_dir)

    try do
      tip_hash = Crypto.blake2b_256("ci-snapshot-tip-500")
      state_bin = build_minimal_conway_state(snap_slot, 42, tip_hash, 12)
      tx1 = <<1::256, 0::16-big>>
      tx2 = <<2::256, 1::16-big>>

      tables_bin =
        <<0x81, 0xBF, 0x58, 34, tx1::binary, 0x44, 1, 2, 3, 4, 0x58, 34, tx2::binary, 0x44, 5, 6,
          7, 8, 0xFF>>

      checksum =
        Storage.Snapshot.compute_snapshot_checksum(
          :erlang.crc32(state_bin),
          :erlang.crc32(tables_bin)
        )

      File.write!(Path.join(snap_dir, "state"), state_bin)
      File.write!(Path.join(snap_dir, "tables"), tables_bin)

      File.write!(
        Path.join(snap_dir, "meta"),
        JSON.encode!(%{
          "backend" => "utxohd-mem",
          "tablesCodecVersion" => 1,
          "checksum" => checksum
        })
      )

      with {:ok, store} <- Storage.LedgerStore.open(Path.join(tmp, "ledger")),
           {:ok, stats} <- Storage.Snapshot.import_snapshot(store, snap_dir),
           {:ok, {db_hash, 2}} <- Storage.LedgerStore.utxo_set_hash(store),
           {:ok, ^state_bin} <- Storage.LedgerStore.state_cbor(store),
           :ok <- Storage.LedgerStore.close(store),
           :ok <- verify_incomplete_import_refused(Path.join(tmp, "incomplete")) do
        passed =
          stats.tip == %{slot: snap_slot, block_no: 42, hash: tip_hash} and
            db_hash == stats.utxo_hash

        %{
          "name" => "m3-snapshot-parity",
          "passed" => passed,
          "mode" => "ci_fixture",
          "slot" => snap_slot,
          "utxo_count" => 2,
          "utxo_hash" => Base.encode16(db_hash, case: :lower)
        }
      else
        {:error, reason} ->
          %{
            "name" => "m3-snapshot-parity",
            "passed" => false,
            "mode" => "ci_fixture",
            "error" => inspect(reason)
          }
      end
    after
      File.rm_rf(tmp)
    end
  end

  defp build_minimal_conway_state(slot, block_no, hash, epoch) do
    tip = {:array, [{:array, [{:uint, slot}, {:uint, block_no}, {:bytes, hash}]}]}
    account = {:array, [{:uint, 1_000_000}, {:uint, 9_000_000}]}
    vstate = {:array, [{:map, []}, {:map, []}, {:uint, 0}]}
    pstate = {:array, [{:map, []}, {:map, []}, {:map, []}, {:map, []}]}
    dstate = {:array, [{:map, []}, {:map, []}, {:map, []}, {:array, []}]}
    cert_state = {:array, [vstate, pstate, dstate]}

    utxo_state =
      {:array, [{:map, []}, {:uint, 0}, {:uint, 0}, {:array, []}, {:map, []}, {:uint, 0}]}

    ls = {:array, [cert_state, utxo_state]}
    empty_snap = {:array, [{:map, []}, {:map, []}]}
    snaps = {:array, [empty_snap, empty_snap, empty_snap, {:uint, 0}]}
    es = {:array, [account, ls, snaps, {:array, []}]}

    nes =
      {:array,
       [{:uint, epoch}, {:map, []}, {:map, []}, es, {:array, []}, {:array, []}, {:simple, 22}]}

    era_state = {:array, [tip, nes, {:uint, 0}, {:array, []}]}
    era_wrap = {:array, [{:uint, 2}, era_state]}
    telescope = {:array, [{:array, [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, era_wrap]}]}
    Cbor.encode({:array, [{:uint, 1}, {:array, [telescope, {:array, []}]}]})
  end

  defp verify_incomplete_import_refused(path) do
    with {:ok, s} <- Storage.LedgerStore.open(path),
         :ok <- Storage.LedgerStore.begin_import(s),
         :ok <- Storage.LedgerStore.close(s),
         {:error, :incomplete_snapshot_import} <- Storage.LedgerStore.open(path) do
      :ok
    else
      other -> {:error, {:incomplete_import_not_refused, other}}
    end
  end

  defp check_storage_benchmark_baseline(reports_dir) do
    path = Path.join(reports_dir, "storage-benchmark-rocksdb.json")

    with {:ok, report} <- read_json(path),
         engine when engine == "Storage.Engine.RocksDB" <- report["engine"],
         %{"k" => k} when is_integer(k) and k >= 2_160 <- report["parameters"],
         metrics when is_map(metrics) <- report["metrics"],
         true <- valid_storage_metrics?(metrics) do
      %{
        "name" => "storage-benchmark-rocksdb",
        "passed" => true,
        "report" => "storage-benchmark-rocksdb.json",
        "metrics" => metrics
      }
    else
      {:error, reason} ->
        %{
          "name" => "storage-benchmark-rocksdb",
          "passed" => false,
          "report" => "storage-benchmark-rocksdb.json",
          "error" => reason
        }

      _ ->
        %{
          "name" => "storage-benchmark-rocksdb",
          "passed" => false,
          "report" => "storage-benchmark-rocksdb.json",
          "error" => "invalid or incomplete storage benchmark baseline report"
        }
    end
  end

  defp valid_storage_metrics?(m) do
    required_pos = [
      "a_apply_blocks_per_sec",
      "a_apply_blocks_per_sec_sync",
      "b_utxo_lookup_p50_us",
      "b_utxo_lookup_p99_us",
      "c_checkpoint_ms",
      "d_rollback_k_ms",
      "e_disk_size_bytes",
      "e_peak_rss_bytes",
      "f_reopen_after_kill9_ms"
    ]

    Enum.all?(required_pos, fn key ->
      val = Map.get(m, key)
      is_number(val) and val > 0
    end)
  end

  @m4_fixture_sha256 "1662c38ced34381b772cdca7c6c4737a7968df6436eeea0ee2c0a791e6bd1150"

  defp check_m5_encapsulation(repo_dir) do
    source_files =
      Path.wildcard(Path.join([repo_dir, "apps", "ledger", "lib", "**", "*.{ex,erl}"]))

    source_offenders =
      Enum.filter(source_files, fn path ->
        content = File.read!(path)
        stripped = strip_double_quoted_strings(content)

        Regex.match?(~r/\bCrypto\.Nif\b/, content) or
          Regex.match?(~r/:crypto\b|:"crypto"|:'crypto'/, content) or
          Regex.match?(~r/:rocksdb\b|:"rocksdb"|:'rocksdb'/, content) or
          Regex.match?(~r/\bFloat\b|:math\b/, content) or
          Regex.match?(~r/\bapply\s*\(|\bString\.to_atom\b|\bList\.to_atom\b/, content) or
          Regex.match?(~r/:erlang\.(float|binary_to_atom|list_to_atom)\b/, content) or
          Regex.match?(~r/(?<![\w.])\d+\.\d+(?![\w.])/, stripped)
      end)
      |> Enum.map(&Path.relative_to(&1, repo_dir))

    beam_offenders = ledger_beam_violations()
    offenders = Enum.uniq(source_offenders ++ beam_offenders)

    if offenders == [] do
      %{"name" => "m5-boundary-encapsulation", "passed" => true}
    else
      %{
        "name" => "m5-boundary-encapsulation",
        "passed" => false,
        "offenders" => offenders
      }
    end
  end

  defp strip_double_quoted_strings(content) do
    Regex.replace(~r/"(?:\\.|[^"\\])*"/, content, "\"\"")
  end

  defp ledger_beam_violations do
    banned_mods = MapSet.new([Crypto.Nif, :crypto, :rocksdb, Float, :math])

    banned_mfas =
      MapSet.new([
        {:erlang, :/},
        {:erlang, :float},
        {:erlang, :binary_to_atom},
        {:erlang, :list_to_atom},
        {List, :to_atom},
        {String, :to_atom}
      ])

    case :code.lib_dir(:ledger) do
      {:error, _} ->
        []

      lib_dir ->
        lib_dir
        |> to_string()
        |> Path.join("ebin/*.beam")
        |> Path.wildcard()
        |> Enum.filter(fn beam_path ->
          case :beam_lib.chunks(String.to_charlist(beam_path), [:imports, :literals]) do
            {:ok, {_mod, chunks}} ->
              imports = Keyword.get(chunks, :imports, [])
              literals = Keyword.get(chunks, :literals, [])

              bad_import? =
                Enum.any?(imports, fn {m, f, _a} ->
                  MapSet.member?(banned_mods, m) or MapSet.member?(banned_mfas, {m, f})
                end)

              bad_literal? =
                Enum.any?(literals, fn {_idx, term} -> term_contains_float?(term) end)

              bad_import? or bad_literal?

            _ ->
              false
          end
        end)
        |> Enum.map(&Path.basename/1)
    end
  end

  defp term_contains_float?(t) when is_float(t), do: true
  defp term_contains_float?(t) when is_list(t), do: Enum.any?(t, &term_contains_float?/1)

  defp term_contains_float?(t) when is_tuple(t),
    do: t |> Tuple.to_list() |> Enum.any?(&term_contains_float?/1)

  defp term_contains_float?(t) when is_map(t) do
    t
    |> Map.to_list()
    |> Enum.any?(fn {k, v} -> term_contains_float?(k) or term_contains_float?(v) end)
  end

  defp term_contains_float?(_), do: false

  @m5_required_section_checks ~w(
    utxo_exact scalars_exact accounts_exact pools_exact future_pools_exact retiring_exact
    vrf_key_hashes_exact dreps_exact committee_exact committee_state_exact constitution_exact
    proposals_roots_exact proposals_exact pparams_exact prev_pparams_exact snapshots_exact
    blocks_prev_exact blocks_cur_exact stake_distr_exact reward_update_exact drep_pulser_exact
    ledger_state_hash_exact
    epoch treasury reserves fees deposited donation snap_fee
    blocks_prev blocks_cur pools_count accounts_count proposals_count
    account_rewards_exact mark_stake_exact set_stake_exact go_stake_exact
  )

  @m5_pinned_start_snapshot %{
    slot: 139_700_047,
    meta_checksum: 173_148_426,
    tip_hash: "d4e771da7ae9949596f5ef6fb84a110564b6c59deca19913531063ba27716512"
  }

  @m5_pinned_oracle_checkpoints %{
    140_140_795 => %{
      meta_checksum: 3_554_054_806,
      tip_hash: "42c085cbb668ec9ea4e9807e0e0589c3acb61e56f220596b8fcce5f649a9f697",
      utxo_hash: "efbac550977778fca8fe3432b843863d13bdc6a1473ea31a1064274de861f530",
      ledger_state_hash: "0cfafbc8357531fb91419eca9f1b05c68f2854ef0a8d642dfc15aa27f2c197f3"
    },
    140_486_500 => %{
      meta_checksum: 1_597_845_759,
      tip_hash: "e0cff624d87ed7b32fb77aa9aecec4de199ae7e7eaeb2b0960c6ac8f0ef9fa65",
      utxo_hash: "480613186e98173652c64ff49e42a306059c5957c868bdb9cc958d03092146dd",
      ledger_state_hash: "bc57eed6dd354db6bffaa73b0b81ae59e900d8c5147376df05a4359f33e4fe14"
    },
    140_850_012 => %{
      meta_checksum: 3_320_607_609,
      tip_hash: "0b63c096287221178142a65641e0c8f45c989a57dd7b661bc825532b9e908eab",
      utxo_hash: "7d8dd7b5a4a0e2679f53bf1d80d402cdc082d84f01311be6e82ce9e1a075a463",
      ledger_state_hash: "530b4fb8c2988548f0f87ba030b75d12114c894f1c2a627e2ae6d78672a0bec4"
    },
    140_918_523 => %{
      meta_checksum: 726_948_896,
      tip_hash: "9077f5dc700a1dc6c6a57e1c794b718e68c273de6138d31e5af7f1b3c7dac743",
      utxo_hash: "e81eeca7e89d69d5dfbc2a7f14e1a044d3841551d4ab508cb8d866e1a13e1b9e",
      ledger_state_hash: "863a18879c74d734c77c75f7249ba0e01a2b9c0cb61c3d747c12d8f19a987e38"
    }
  }

  defp check_m5_oracle_parity(repo_dir, reports_dir) do
    path = Path.join(reports_dir, "m5-oracle-parity.json")

    with {:ok, report} <- read_json(path),
         :ok <- verify_m5_provenance(repo_dir, report),
         true <- valid_m5_oracle_evidence?(report),
         :ok <- verify_m5_pinned_checkpoints(report),
         :ok <- verify_m5_on_disk_snapshots(repo_dir, report) do
      %{
        "name" => "m5-oracle-parity",
        "passed" => true,
        "report" => "m5-oracle-parity.json",
        "implementation_commit" => report["implementation_commit"],
        "start_epoch" => report["start_epoch"],
        "end_epoch" => report["end_epoch"],
        "epoch_boundaries_crossed" => report["epoch_boundaries_crossed"],
        "checkpoints_verified" => length(report["checkpoints"]),
        "blocks_applied" => report["blocks_applied"],
        "txs_applied" => report["txs_applied"],
        "utxo_count" => get_in(report, ["utxo_parity", "replayed_count"]),
        "utxo_hash" => get_in(report, ["utxo_parity", "replayed_hash"]),
        "ledger_state_hash" => get_in(report, ["ledger_state_hash", "replayed_hash"])
      }
    else
      {:error, reason} ->
        %{
          "name" => "m5-oracle-parity",
          "passed" => false,
          "report" => "m5-oracle-parity.json",
          "error" => reason
        }

      false ->
        %{
          "name" => "m5-oracle-parity",
          "passed" => false,
          "report" => "m5-oracle-parity.json",
          "error" => "invalid, stale, or incomplete m5 oracle parity evidence"
        }
    end
  end

  defp verify_m5_provenance(repo_dir, report) when is_map(report) do
    case Ledger.Provenance.tree_digest(repo_dir) do
      {:ok, digest} ->
        cond do
          report["implementation_tree_digest"] != digest ->
            {:error,
             "stale m5 oracle parity evidence: implementation_tree_digest #{inspect(report["implementation_tree_digest"])} != #{digest}"}

          Ledger.Provenance.shallow?(repo_dir) ->
            :ok

          report["implementation_commit"] != Ledger.Provenance.code_commit(repo_dir) ->
            {:error,
             "stale m5 oracle parity evidence: implementation_commit #{inspect(report["implementation_commit"])} != #{Ledger.Provenance.code_commit(repo_dir)}"}

          true ->
            :ok
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp verify_m5_provenance(_repo_dir, _report), do: {:error, "invalid m5 oracle parity report"}

  defp valid_m5_oracle_evidence?(r) when is_map(r) do
    cps = Map.get(r, "checkpoints", [])
    cp_epochs = cps |> Enum.map(& &1["epoch"]) |> Enum.uniq() |> Enum.sort()

    r["milestone"] == "m5" and
      r["network"] == "preprod" and
      r["passed"] == true and
      r["worktree_clean"] == true and
      valid_hex_bytes?(r["implementation_tree_digest"], 32) and
      is_binary(r["implementation_commit"]) and byte_size(r["implementation_commit"]) == 40 and
      r["chain_continuity_verified"] == true and
      r["meta_checksums_verified"] == true and
      is_integer(r["start_meta_checksum"]) and r["start_meta_checksum"] > 0 and
      is_integer(r["end_meta_checksum"]) and r["end_meta_checksum"] > 0 and
      valid_hex_bytes?(r["start_snapshot_tip_hash"], 32) and
      valid_hex_bytes?(r["end_snapshot_tip_hash"], 32) and
      is_integer(r["blocks_applied"]) and r["blocks_applied"] >= 40_000 and
      is_integer(r["txs_applied"]) and r["txs_applied"] >= 100_000 and
      is_integer(r["epoch_boundaries_crossed"]) and r["epoch_boundaries_crossed"] >= 3 and
      is_list(r["epoch_boundaries"]) and
      length(r["epoch_boundaries"]) == r["epoch_boundaries_crossed"] and
      is_list(cps) and length(cps) >= 3 and
      has_consecutive_epochs?(cp_epochs, 3) and
      Enum.any?(cps, &(&1["reward_update_present"] == true)) and
      Enum.all?(cps, &valid_m5_checkpoint?/1) and
      valid_m5_utxo_parity?(Map.get(r, "utxo_parity")) and
      valid_m5_ledger_state_hash?(Map.get(r, "ledger_state_hash")) and
      valid_m5_state_comparison?(Map.get(r, "state_comparison"))
  end

  defp valid_m5_oracle_evidence?(_), do: false

  defp valid_m5_checkpoint?(cp) when is_map(cp) do
    cp["passed"] == true and
      is_integer(cp["slot"]) and cp["slot"] > 0 and
      is_integer(cp["epoch"]) and cp["epoch"] > 0 and
      is_integer(cp["oracle_meta_checksum"]) and cp["oracle_meta_checksum"] > 0 and
      valid_hex_bytes?(cp["tip_hash"], 32) and
      valid_m5_utxo_parity?(Map.get(cp, "utxo_parity")) and
      valid_m5_ledger_state_hash?(Map.get(cp, "ledger_state_hash")) and
      valid_m5_state_comparison?(Map.get(cp, "state_comparison"))
  end

  defp valid_m5_checkpoint?(_), do: false

  defp valid_m5_utxo_parity?(u) when is_map(u) do
    u["verified"] == true and
      u["matched"] == true and
      is_integer(u["replayed_count"]) and u["replayed_count"] >= 1_000_000 and
      u["replayed_count"] == u["oracle_count"] and
      valid_hex_bytes?(u["replayed_hash"], 32) and
      u["replayed_hash"] == u["oracle_hash"] and
      not trivial_hash?(u["replayed_hash"])
  end

  defp valid_m5_utxo_parity?(_), do: false

  defp valid_m5_ledger_state_hash?(h) when is_map(h) do
    h["matched"] == true and
      valid_hex_bytes?(h["replayed_hash"], 32) and
      h["replayed_hash"] == h["oracle_hash"] and
      not trivial_hash?(h["replayed_hash"])
  end

  defp valid_m5_ledger_state_hash?(_), do: false

  defp valid_m5_state_comparison?(comp) when is_map(comp) do
    checks = Map.get(comp, "checks", %{})
    diffs = Map.get(comp, "diff_counts", %{})
    required_diffs = ~w(account_rewards mark_stake set_stake go_stake stake_distr)

    comp["all_matched"] == true and
      Enum.all?(@m5_required_section_checks, &(Map.get(checks, &1) == true)) and
      Enum.all?(required_diffs, &(Map.get(diffs, &1) == 0))
  end

  defp valid_m5_state_comparison?(_), do: false

  defp trivial_hash?(hex) when is_binary(hex) do
    hex |> String.graphemes() |> Enum.uniq() |> length() <= 2
  end

  defp has_consecutive_epochs?(epochs, needed) when length(epochs) < needed, do: false

  defp has_consecutive_epochs?(epochs, needed) do
    epochs
    |> Enum.chunk_every(needed, 1, :discard)
    |> Enum.any?(fn chunk ->
      first = hd(chunk)
      chunk == Enum.to_list(first..(first + needed - 1))
    end)
  end

  defp verify_m5_pinned_checkpoints(report) do
    start_ok? =
      report["start_snapshot_slot"] == @m5_pinned_start_snapshot.slot and
        report["start_meta_checksum"] == @m5_pinned_start_snapshot.meta_checksum and
        report["start_snapshot_tip_hash"] == @m5_pinned_start_snapshot.tip_hash

    if not start_ok? do
      {:error, "pinned preprod start snapshot mismatch"}
    else
      cps_by_slot = Map.new(report["checkpoints"], fn cp -> {cp["slot"], cp} end)

      Enum.reduce_while(@m5_pinned_oracle_checkpoints, :ok, fn {slot, pinned}, :ok ->
        case Map.get(cps_by_slot, slot) do
          nil ->
            {:halt, {:error, "missing pinned preprod oracle checkpoint at slot #{slot}"}}

          cp ->
            ok? =
              cp["oracle_meta_checksum"] == pinned.meta_checksum and
                cp["tip_hash"] == pinned.tip_hash and
                get_in(cp, ["utxo_parity", "replayed_hash"]) == pinned.utxo_hash and
                get_in(cp, ["ledger_state_hash", "replayed_hash"]) == pinned.ledger_state_hash

            if ok?,
              do: {:cont, :ok},
              else: {:halt, {:error, "pinned preprod oracle checkpoint mismatch at slot #{slot}"}}
        end
      end)
    end
  end

  defp verify_m5_on_disk_snapshots(repo_dir, report) do
    snaps_root = Path.join([repo_dir, "oracle", "data", "preprod", "saved_snapshots"])

    if File.dir?(snaps_root) do
      start_dir = Path.join(snaps_root, Integer.to_string(report["start_snapshot_slot"]))

      with :ok <-
             verify_one_disk_snapshot(
               start_dir,
               report["start_meta_checksum"],
               report["start_snapshot_tip_hash"]
             ) do
        Enum.reduce_while(report["checkpoints"], :ok, fn cp, :ok ->
          cp_dir = Path.join(snaps_root, Integer.to_string(cp["slot"]))

          case verify_one_disk_snapshot(cp_dir, cp["oracle_meta_checksum"], cp["tip_hash"]) do
            :ok -> {:cont, :ok}
            err -> {:halt, err}
          end
        end)
      end
    else
      :ok
    end
  end

  defp verify_one_disk_snapshot(dir, expected_checksum, expected_tip_hash) do
    meta_path = Path.join(dir, "meta")
    state_path = Path.join(dir, "state")

    if File.exists?(meta_path) and File.exists?(state_path) do
      with {:ok, meta} <- Storage.Snapshot.parse_meta_file(meta_path),
           {:ok, parsed} <- Storage.Snapshot.parse_state_file(state_path) do
        actual_tip = Base.encode16(parsed.tip.hash, case: :lower)

        cond do
          meta.checksum != expected_checksum ->
            {:error, "on-disk snapshot meta checksum mismatch for #{dir}"}

          actual_tip != expected_tip_hash ->
            {:error, "on-disk snapshot tip hash mismatch for #{dir}"}

          true ->
            :ok
        end
      else
        {:error, reason} ->
          {:error, "failed to verify on-disk snapshot #{dir}: #{inspect(reason)}"}
      end
    else
      :ok
    end
  end

  defp check_m4_encapsulation(repo_dir) do
    source_files =
      Path.wildcard(Path.join([repo_dir, "apps", "consensus", "lib", "**", "*.{ex,erl}"]))

    source_offenders =
      Enum.filter(source_files, fn path ->
        content = File.read!(path)

        Regex.match?(~r/\bCrypto\.Nif\b/, content) or
          Regex.match?(~r/:crypto\b|:"crypto"|:'crypto'/, content) or
          Regex.match?(~r/:rocksdb\b|:"rocksdb"|:'rocksdb'/, content) or
          Regex.match?(~r/\bapply\s*\(|\bString\.to_atom\b/, content)
      end)
      |> Enum.map(&Path.relative_to(&1, repo_dir))

    beam_offenders = consensus_beam_violations()
    offenders = Enum.uniq(source_offenders ++ beam_offenders)

    if offenders == [] do
      %{"name" => "m4-boundary-encapsulation", "passed" => true}
    else
      %{
        "name" => "m4-boundary-encapsulation",
        "passed" => false,
        "offenders" => offenders
      }
    end
  end

  defp consensus_beam_violations do
    banned = MapSet.new([Crypto.Nif, :crypto, :rocksdb])

    case :code.lib_dir(:consensus) do
      {:error, _} ->
        []

      lib_dir ->
        lib_dir
        |> to_string()
        |> Path.join("ebin/*.beam")
        |> Path.wildcard()
        |> Enum.filter(fn beam_path ->
          case :beam_lib.chunks(String.to_charlist(beam_path), [:imports]) do
            {:ok, {_mod, [imports: imports]}} ->
              Enum.any?(imports, fn {m, _f, _a} -> MapSet.member?(banned, m) end)

            _ ->
              false
          end
        end)
        |> Enum.map(&Path.basename/1)
    end
  end

  defp check_m4_leader_vectors(nil) do
    %{
      "name" => "m4-leader-threshold-vectors",
      "passed" => false,
      "error" => "sources.lock unavailable"
    }
  end

  defp check_m4_leader_vectors(sources) do
    amaru_root = Sources.repo_path(sources, "amaru")

    tsv_path =
      Path.join([
        amaru_root,
        "crates",
        "amaru-ouroboros",
        "tests",
        "data",
        "leader-thresholds.tsv"
      ])

    if not File.regular?(tsv_path) do
      %{
        "name" => "m4-leader-threshold-vectors",
        "passed" => false,
        "error" => "leader-thresholds.tsv not found"
      }
    else
      lines =
        tsv_path
        |> File.read!()
        |> String.split("\n", trim: true)
        |> Enum.reject(&String.starts_with?(&1, "#"))

      passed_count =
        Enum.count(lines, fn line ->
          [sn, sd, cn, elig, sig_r, log_r, rec_r, exp_r, ord_s, it_s] = String.split(line, "\t")
          stake_num = String.to_integer(sn)
          stake_den = String.to_integer(sd)
          cert_nat = String.to_integer(cn)
          expected_elig = elig == "true"
          expected_ord = if ord_s == "BELOW", do: :below, else: :above

          sigma_fp = Consensus.Praos.LeaderThreshold.fp_from_rational(stake_num, stake_den)
          log_fp = Consensus.Praos.LeaderThreshold.active_slot_log({1, 20})

          recip_fp =
            Consensus.Praos.LeaderThreshold.fp_from_rational(
              Consensus.Praos.LeaderThreshold.cert_max(),
              Consensus.Praos.LeaderThreshold.cert_max() - cert_nat
            )

          exp_fp = -Consensus.Praos.LeaderThreshold.fp_mul(sigma_fp, log_fp)

          {ord, _acc, iters} =
            Consensus.Praos.LeaderThreshold.evaluate(cert_nat, {stake_num, stake_den}, {1, 20})

          actual_elig =
            Consensus.Praos.LeaderThreshold.check_leader_nat_value(
              cert_nat,
              {stake_num, stake_den},
              {1, 20}
            )

          sigma_fp == String.to_integer(sig_r) and
            log_fp == String.to_integer(log_r) and
            recip_fp == String.to_integer(rec_r) and
            exp_fp == String.to_integer(exp_r) and
            ord == expected_ord and
            iters == String.to_integer(it_s) and
            actual_elig == expected_elig
        end)

      total = length(lines)

      %{
        "name" => "m4-leader-threshold-vectors",
        "passed" => total == 16 and passed_count == total,
        "score" => %{"passed" => passed_count, "total" => total}
      }
    end
  end

  defp check_m4_fixture_regression do
    fixture_path =
      Path.join([
        Conformance.root_dir(),
        "apps",
        "consensus",
        "test",
        "fixtures",
        "preprod_epoch_boundary.json"
      ])

    with {:ok, raw_bin} <- File.read(fixture_path),
         actual_sha = :crypto.hash(:sha256, raw_bin) |> Base.encode16(case: :lower),
         true <- actual_sha == @m4_fixture_sha256,
         {:ok, fix} <- Consensus.OracleAudit.validate_fixture(fixture_path),
         true <-
           fix.validated_count == 60 and fix.epoch_transitions == 1 and
             fix.validation_headers_per_sec > 1.0 and
             fix.synthetic_corpus_rejected == 20 and fix.synthetic_corpus_total == 20 and
             fix.real_corpus_rejected == 15 and fix.real_corpus_total == 15 and
             fix.invalid_corpus_rejected == 35 and fix.invalid_corpus_total == 35 do
      %{
        "name" => "m4-fixture-regression",
        "passed" => true,
        "fixture_sha256" => actual_sha,
        "validated_headers" => fix.validated_count,
        "epoch_transitions" => fix.epoch_transitions,
        "validation_headers_per_sec" => fix.validation_headers_per_sec,
        "invalid_corpus_rejected" => fix.invalid_corpus_rejected,
        "invalid_corpus_total" => fix.invalid_corpus_total
      }
    else
      {:error, reason} ->
        %{
          "name" => "m4-fixture-regression",
          "passed" => false,
          "error" => inspect(reason)
        }

      false ->
        %{
          "name" => "m4-fixture-regression",
          "passed" => false,
          "error" => "fixture checksum or validation thresholds not met"
        }
    end
  end

  defp check_m4_preprod_oracle_validation(repo_dir, reports_dir) do
    oracle_db = Path.join([repo_dir, "oracle", "data", "preprod", "db"])
    oracle_socket = Path.join([repo_dir, "oracle", "socket", "preprod.socket"])

    if File.dir?(Path.join(oracle_db, "immutable")) and File.dir?(Path.join(oracle_db, "ledger")) do
      case Consensus.OracleAudit.validate_from_snapshot_to_live_tip(oracle_db,
             socket_path: oracle_socket
           ) do
        {:ok, live} ->
          live_ok =
            live.validated_count >= 10_000 and
              live.epoch_transitions >= 1 and
              live.validation_headers_per_sec > 10.0 and
              live.wall_headers_per_sec > 10.0 and
              live.oracle_nonce_parity == true and
              live.oracle_ocert_counter_parity == true and
              live.ocert_counters_matched >= 200 and
              live.last_hash == live.oracle_tip_hash and
              live.last_slot == live.oracle_tip_slot

          %{
            "name" => "m4-preprod-oracle-validation",
            "passed" => live_ok,
            "mode" => "live_preprod_oracle",
            "snapshot_slot" => live.snapshot_slot,
            "tip_slot" => live.oracle_tip_slot,
            "tip_block_no" => live.oracle_tip_block_no,
            "tip_hash" => Base.encode16(live.oracle_tip_hash, case: :lower),
            "validated_headers" => live.validated_count,
            "disagreements" => 0,
            "epoch_transitions" => live.epoch_transitions,
            "oracle_nonce_parity" => live.oracle_nonce_parity,
            "oracle_ocert_counter_parity" => live.oracle_ocert_counter_parity,
            "ocert_counters_matched" => live.ocert_counters_matched,
            "validation_headers_per_sec" => live.validation_headers_per_sec,
            "wall_headers_per_sec" => live.wall_headers_per_sec
          }

        {:error, reason} ->
          %{
            "name" => "m4-preprod-oracle-validation",
            "passed" => false,
            "mode" => "live_preprod_oracle",
            "error" => inspect(reason)
          }
      end
    else
      check_m4_oracle_evidence_report(reports_dir)
    end
  end

  defp check_m4_oracle_evidence_report(reports_dir) do
    path = Path.join(reports_dir, "m4-oracle-validation.json")

    with {:ok, report} <- read_json(path),
         true <- valid_m4_oracle_evidence?(report) do
      %{
        "name" => "m4-preprod-oracle-validation",
        "passed" => true,
        "mode" => "committed_oracle_evidence",
        "report" => "m4-oracle-validation.json",
        "snapshot_slot" => report["snapshot_slot"],
        "tip_slot" => report["tip_slot"],
        "tip_hash" => report["tip_hash"],
        "validated_headers" => report["validated_headers"],
        "epoch_transitions" => report["epoch_transitions"],
        "oracle_nonce_parity" => report["oracle_nonce_parity"],
        "oracle_ocert_counter_parity" => report["oracle_ocert_counter_parity"],
        "ocert_counters_matched" => report["ocert_counters_matched"],
        "validation_headers_per_sec" => report["validation_headers_per_sec"],
        "wall_headers_per_sec" => report["wall_headers_per_sec"]
      }
    else
      {:error, reason} ->
        %{
          "name" => "m4-preprod-oracle-validation",
          "passed" => false,
          "mode" => "committed_oracle_evidence",
          "report" => "m4-oracle-validation.json",
          "error" => reason
        }

      false ->
        %{
          "name" => "m4-preprod-oracle-validation",
          "passed" => false,
          "mode" => "committed_oracle_evidence",
          "report" => "m4-oracle-validation.json",
          "error" => "invalid or incomplete m4 oracle validation evidence"
        }
    end
  end

  defp valid_m4_oracle_evidence?(r) when is_map(r) do
    r["milestone"] == "m4" and
      r["network"] == "preprod" and
      r["disagreements"] == 0 and
      is_integer(r["snapshot_slot"]) and r["snapshot_slot"] > 0 and
      is_integer(r["tip_slot"]) and r["tip_slot"] > r["snapshot_slot"] and
      is_integer(r["tip_block_no"]) and r["tip_block_no"] > 0 and
      valid_hex_bytes?(r["tip_hash"], 32) and
      is_integer(r["validated_headers"]) and r["validated_headers"] >= 10_000 and
      is_integer(r["epoch_transitions"]) and r["epoch_transitions"] >= 1 and
      r["oracle_nonce_parity"] == true and
      r["oracle_ocert_counter_parity"] == true and
      is_integer(r["ocert_counters_matched"]) and r["ocert_counters_matched"] >= 200 and
      is_number(r["validation_headers_per_sec"]) and r["validation_headers_per_sec"] > 10.0 and
      is_number(r["wall_headers_per_sec"]) and r["wall_headers_per_sec"] > 10.0 and
      valid_m4_ledger_view?(r["ledger_view"]) and
      valid_m4_final_nonces?(r["final_nonces"])
  end

  defp valid_m4_oracle_evidence?(_), do: false

  defp valid_m4_ledger_view?(%{
         "max_header_size" => mhs,
         "max_body_size" => mbs,
         "protocol_version_major" => pv
       }) do
    is_integer(mhs) and mhs > 0 and is_integer(mbs) and mbs > 0 and is_integer(pv) and pv >= 9
  end

  defp valid_m4_ledger_view?(_), do: false

  defp valid_m4_final_nonces?(nonces) when is_map(nonces) do
    Enum.all?(
      ~w(epoch_nonce candidate_nonce evolving_nonce lab_nonce last_epoch_block_nonce),
      fn k -> valid_hex_bytes?(nonces[k], 32) end
    )
  end

  defp valid_m4_final_nonces?(_), do: false

  defp valid_hex_bytes?(hex, byte_len) when is_binary(hex) do
    byte_size(hex) == byte_len * 2 and match?({:ok, _}, Base.decode16(hex, case: :mixed))
  end

  defp valid_hex_bytes?(_, _), do: false

  defp check_crypto_vectors do
    result = Crypto.Vectors.verify(Conformance.root_dir())

    %{
      "name" => "crypto-vectors",
      "passed" => result.passed,
      "score" => %{
        "passed" => result.vectors_passed,
        "total" => result.vectors_total
      },
      "suites" =>
        Enum.map(result.suites, fn s ->
          %{
            "name" => s.name,
            "passed" => s.ok,
            "vectors_passed" => s.passed,
            "vectors_total" => s.total
          }
        end)
    }
  rescue
    e ->
      %{
        "name" => "crypto-vectors",
        "passed" => false,
        "error" => Exception.message(e)
      }
  end

  defp unimplemented_verifier(name, milestone) do
    %{
      "name" => name,
      "passed" => false,
      "error" => "verifier not implemented for #{String.upcase(milestone)}"
    }
  end

  defp check_modules_loaded(name, modules) do
    missing = Enum.reject(modules, &Code.ensure_loaded?/1)

    if missing == [] do
      %{"name" => name, "passed" => true}
    else
      %{
        "name" => name,
        "passed" => false,
        "error" => "missing modules: #{Enum.map_join(missing, ", ", &inspect/1)}"
      }
    end
  end

  defp check_sources_lock(path) do
    case Sources.load(path) do
      {:ok, sources} ->
        case Sources.validate_lock(sources) do
          :ok ->
            {%{
               "name" => "sources.lock",
               "passed" => true,
               "repositories" => length(Map.get(sources, "repositories", [])),
               "corpora" => length(Map.get(sources, "corpora", []))
             }, sources}

          {:error, reasons} ->
            {%{
               "name" => "sources.lock",
               "passed" => false,
               "errors" => reasons
             }, nil}
        end

      {:error, reason} ->
        {%{
           "name" => "sources.lock",
           "passed" => false,
           "errors" => [inspect(reason)]
         }, nil}
    end
  end

  defp check_vendor_integrity(nil) do
    %{"name" => "vendor-integrity", "passed" => false, "error" => "sources.lock unavailable"}
  end

  defp check_vendor_integrity(sources) do
    case Sources.verify_vendor(sources) do
      :ok ->
        %{"name" => "vendor-integrity", "passed" => true}

      {:error, errors} ->
        %{"name" => "vendor-integrity", "passed" => false, "errors" => errors}
    end
  end

  defp check_all_scenario_reports(reports_dir, sources, head) do
    [CborDecoding, LedgerRules, UplcConformance, UplcTurbo]
    |> Enum.map(fn mod ->
      path = Path.join(reports_dir, mod.report_filename())

      with {:ok, report} <- read_json(path),
           :ok <- validate_structure(mod, report),
           :ok <- validate_provenance(mod, report, sources, head),
           score = score_report(mod, report, sources),
           :ok <- validate_m0_completeness(mod, score) do
        %{
          "name" => mod.scenario_id(),
          "passed" => true,
          "report" => mod.report_filename(),
          "score" => %{
            "passed" => score.passed,
            "total" => score.total
          }
        }
      else
        {:error, reason} ->
          %{
            "name" => mod.scenario_id(),
            "passed" => false,
            "report" => mod.report_filename(),
            "error" => reason
          }
      end
    end)
  end

  defp validate_schemas(reports_dir, opts \\ []) do
    script = Path.join([Conformance.root_dir(), "scripts", "validate_reports.py"])
    python = System.find_executable("python3")
    scenarios = Keyword.get(opts, :scenarios, [])
    check_name = Keyword.get(opts, :check_name, "json-schema-validation")

    cond do
      not File.regular?(script) ->
        %{
          "name" => check_name,
          "passed" => false,
          "error" => "missing scripts/validate_reports.py"
        }

      is_nil(python) ->
        %{
          "name" => check_name,
          "passed" => false,
          "error" => "python3 not found in PATH"
        }

      true ->
        scenario_args = Enum.flat_map(scenarios, fn s -> ["--scenario", s] end)
        args = [script, reports_dir | scenario_args]

        case System.cmd(python, args,
               cd: Conformance.root_dir(),
               stderr_to_stdout: true
             ) do
          {output, 0} ->
            %{
              "name" => check_name,
              "passed" => true,
              "output" => String.trim(output)
            }

          {output, code} ->
            %{
              "name" => check_name,
              "passed" => false,
              "exit_code" => code,
              "output" => String.trim(output)
            }
        end
    end
  end

  defp validate_provenance(_mod, _report, nil, _head), do: {:error, "sources.lock unavailable"}

  defp validate_provenance(CborDecoding, report, sources, head) do
    expected_dataset = Sources.repo_commit(sources, "cardano-cbor-dataset")

    cond do
      report["dataset_commit"] != expected_dataset ->
        {:error, "dataset_commit #{inspect(report["dataset_commit"])} != #{expected_dataset}"}

      report["implementation_commit"] != head ->
        {:error, "implementation_commit #{inspect(report["implementation_commit"])} != #{head}"}

      true ->
        :ok
    end
  end

  defp validate_provenance(LedgerRules, report, sources, _head) do
    amaru = Sources.repo(sources, "amaru") || %{}
    expected_dataset = amaru["ledger_scenarios_commit"] || amaru["commit"]

    if report["dataset_commit"] == expected_dataset do
      :ok
    else
      {:error, "dataset_commit #{inspect(report["dataset_commit"])} != #{expected_dataset}"}
    end
  end

  defp validate_provenance(_mod, _report, _sources, _head), do: :ok

  defp validate_m0_completeness(CborDecoding, %{complete: true}), do: :ok

  defp validate_m0_completeness(CborDecoding, %{reported: reported, total: total}) do
    {:error, "incomplete CBOR corpus coverage (#{reported}/#{total})"}
  end

  defp validate_m0_completeness(_mod, _score), do: :ok

  defp validate_structure(CborDecoding, report) do
    required =
      ~w(version generated_at protocol_version dataset_commit implementation_commit results)

    cond do
      report["version"] != "2" -> {:error, "expected version 2"}
      Enum.any?(required, &(not Map.has_key?(report, &1))) -> {:error, "missing required fields"}
      not is_map(report["results"]) -> {:error, "results must be an object"}
      true -> :ok
    end
  end

  defp validate_structure(LedgerRules, report) do
    cond do
      report["version"] != "1" -> {:error, "expected version 1"}
      report["scenario"] != "ledger-rules" -> {:error, "unexpected scenario"}
      not is_list(report["scenarios"]) -> {:error, "scenarios must be a list"}
      true -> :ok
    end
  end

  defp validate_structure(UplcConformance, report) do
    cond do
      report["version"] != "1" -> {:error, "expected version 1"}
      report["scenario"] != "uplc-conformance" -> {:error, "unexpected scenario"}
      not is_list(report["scenarios"]) -> {:error, "scenarios must be a list"}
      true -> :ok
    end
  end

  defp validate_structure(UplcTurbo, report) do
    cond do
      report["version"] != "1" -> {:error, "expected version 1"}
      report["scenario"] != "uplc-turbo" -> {:error, "unexpected scenario"}
      not is_list(report["benchmarks"]) -> {:error, "benchmarks must be a list"}
      true -> :ok
    end
  end

  defp score_report(_mod, _report, nil), do: %{passed: 0, total: 0}
  defp score_report(mod, report, sources), do: mod.score(report, sources: sources)

  defp read_json(path) do
    with {:ok, raw} <- File.read(path) do
      {:ok, JSON.decode!(raw)}
    else
      {:error, reason} -> {:error, "cannot read #{Path.basename(path)}: #{inspect(reason)}"}
    end
  rescue
    e -> {:error, "invalid json in #{Path.basename(path)}: #{Exception.message(e)}"}
  end

  defp iso_now do
    DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
  end

  def m7_code_commit(repo_dir \\ Conformance.root_dir()) do
    case TonicNode.SoakRecorder.code_commit(repo_dir) do
      {:ok, commit} -> commit
      _ -> nil
    end
  end

  def m7_tree_digest(repo_dir \\ Conformance.root_dir()) do
    TonicNode.SoakRecorder.tree_digest(repo_dir)
  end

  defp check_m7_encapsulation(repo_dir) do
    mempool_files =
      Path.wildcard(Path.join([repo_dir, "apps", "mempool", "lib", "**", "*.{ex,erl}"]))

    node_files =
      Path.wildcard(Path.join([repo_dir, "apps", "node", "lib", "**", "*.{ex,erl}"]))

    mempool_offenders =
      mempool_files
      |> Enum.filter(fn path ->
        content = File.read!(path)
        stripped = strip_double_quoted_strings(content)

        m7_common_violation?(content) or
          Regex.match?(~r/\bFloat\b|:math\b/, content) or
          Regex.match?(~r/:erlang\.float\b/, content) or
          Regex.match?(~r/(?<![\w.])\d+\.\d+(?![\w.])/, stripped)
      end)
      |> Enum.map(&Path.relative_to(&1, repo_dir))

    node_offenders =
      node_files
      |> Enum.filter(fn path ->
        content = File.read!(path)
        m7_common_violation?(content)
      end)
      |> Enum.map(&Path.relative_to(&1, repo_dir))

    beam_offenders = m7_beam_violations()
    offenders = Enum.uniq(mempool_offenders ++ node_offenders ++ beam_offenders)

    if offenders == [] do
      %{"name" => "m7-boundary-encapsulation", "passed" => true}
    else
      %{
        "name" => "m7-boundary-encapsulation",
        "passed" => false,
        "offenders" => offenders
      }
    end
  end

  defp m7_common_violation?(content) do
    Regex.match?(~r/\bCrypto\.Nif\b/, content) or
      Regex.match?(~r/:crypto\b|:"crypto"|:'crypto'/, content) or
      Regex.match?(~r/:rocksdb\b|:"rocksdb"|:'rocksdb'/, content) or
      Regex.match?(
        ~r/\bapply\s*\(|\bString\.to_atom\b|\bList\.to_atom\b|\bString\.to_existing_atom\b|\bList\.to_existing_atom\b|\bModule\.concat\b/,
        content
      ) or
      Regex.match?(
        ~r/:erlang\.(binary_to_atom|list_to_atom|binary_to_existing_atom|list_to_existing_atom|apply)\b/,
        content
      )
  end

  defp m7_beam_violations do
    mempool_banned_mods = MapSet.new([Crypto.Nif, :crypto, :rocksdb, Float, :math])

    node_banned_mods = MapSet.new([Crypto.Nif, :crypto, :rocksdb])

    mempool_banned_mfas =
      MapSet.new([
        {:erlang, :/},
        {:erlang, :float},
        {:erlang, :binary_to_atom},
        {:erlang, :list_to_atom},
        {:erlang, :binary_to_existing_atom},
        {:erlang, :list_to_existing_atom},
        {:erlang, :apply},
        {List, :to_atom},
        {String, :to_atom},
        {List, :to_existing_atom},
        {String, :to_existing_atom},
        {Module, :concat}
      ])

    node_banned_mfas =
      MapSet.new([
        {:erlang, :binary_to_atom},
        {:erlang, :list_to_atom},
        {:erlang, :binary_to_existing_atom},
        {:erlang, :list_to_existing_atom},
        {:erlang, :apply},
        {List, :to_atom},
        {String, :to_atom},
        {List, :to_existing_atom},
        {String, :to_existing_atom},
        {Module, :concat}
      ])

    check_app_beams(:mempool, mempool_banned_mods, mempool_banned_mfas, true) ++
      check_app_beams(:node, node_banned_mods, node_banned_mfas, false)
  end

  defp check_app_beams(app, banned_mods, banned_mfas, check_floats?) do
    case :code.lib_dir(app) do
      {:error, _} ->
        []

      lib_dir ->
        chunks_to_read =
          if check_floats?, do: [:imports, :literals, :atoms], else: [:imports, :atoms]

        lib_dir
        |> to_string()
        |> Path.join("ebin/*.beam")
        |> Path.wildcard()
        |> Enum.filter(fn beam_path ->
          case :beam_lib.chunks(String.to_charlist(beam_path), chunks_to_read) do
            {:ok, {_mod, chunks}} ->
              imports = Keyword.get(chunks, :imports, [])
              literals = Keyword.get(chunks, :literals, [])
              atoms = Keyword.get(chunks, :atoms, [])

              bad_import? =
                Enum.any?(imports, fn {m, f, _a} ->
                  MapSet.member?(banned_mods, m) or MapSet.member?(banned_mfas, {m, f})
                end)

              bad_atom? =
                Enum.any?(atoms, fn {_idx, atom} ->
                  MapSet.member?(banned_mods, atom)
                end)

              bad_literal? =
                check_floats? and
                  Enum.any?(literals, fn {_idx, term} -> term_contains_float?(term) end)

              bad_import? or bad_atom? or bad_literal?

            _ ->
              false
          end
        end)
        |> Enum.map(&Path.basename/1)
    end
  end

  defp check_m7_relay_soak(repo_dir, reports_dir, verify_points_fn) do
    path = Path.join(reports_dir, "m7-relay-soak.json")

    with {:ok, report} <- read_json(path),
         :ok <- verify_m7_provenance(repo_dir, report),
         {:ok, peer, points} <- validate_m7_relay_soak(report),
         {:ok, live_res} <-
           run_live_point_check("peer", peer["host"], peer["port"], 1, points, verify_points_fn) do
      %{
        "name" => "m7-relay-soak",
        "passed" => true,
        "report" => "m7-relay-soak.json",
        "implementation_commit" => report["implementation_commit"],
        "soak_duration_seconds" => report["soak_duration_seconds"],
        "restarts" => report["restarts"],
        "boot_count" => report["boot_count"],
        "blocks_adopted" => report["blocks_adopted"],
        "haskell_peer_blocks_served" => report["haskell_peer_blocks_served"],
        "cardano_cli_query_tip_passed" => report["cardano_cli_query_tip_passed"],
        "cardano_cli_tx_submit_passed" => report["cardano_cli_tx_submit_passed"],
        "verified_points" => live_res.matched
      }
    else
      {:error, reason} ->
        %{
          "name" => "m7-relay-soak",
          "passed" => false,
          "report" => "m7-relay-soak.json",
          "error" => reason
        }
    end
  end

  defp verify_m7_provenance(repo_dir, report) when is_map(report) do
    cond do
      Ledger.Provenance.shallow?(repo_dir) ->
        {:error, "shallow clone cannot verify m7 implementation_commit; fetch full history"}

      true ->
        case m7_tree_digest(repo_dir) do
          {:ok, digest} ->
            expected_commit = m7_code_commit(repo_dir)

            cond do
              report["implementation_tree_digest"] != digest ->
                {:error,
                 "stale m7 soak evidence: implementation_tree_digest #{inspect(report["implementation_tree_digest"])} != #{digest}"}

              not is_binary(expected_commit) or byte_size(expected_commit) != 40 ->
                {:error, "unable to determine m7 implementation_commit"}

              report["implementation_commit"] != expected_commit ->
                {:error,
                 "stale m7 soak evidence: implementation_commit #{inspect(report["implementation_commit"])} != #{expected_commit}"}

              true ->
                :ok
            end

          {:error, reason} ->
            {:error, reason}
        end
    end
  end

  defp verify_m7_provenance(_repo_dir, _report), do: {:error, "invalid m7 soak report"}

  defp validate_m7_relay_soak(r) when is_map(r) do
    with :ok <- check_m7_basic_fields(r),
         {:ok, dur} <- parse_m7_wall_duration(r),
         {:ok, start_tip} <- parse_tip_point(r["start_tip"], "start_tip"),
         {:ok, end_tip} <- parse_tip_point(r["end_tip"], "end_tip"),
         :ok <- check_m7_tip_consistency(start_tip, end_tip, dur, r["blocks_adopted"]),
         {:ok, sampled} <- parse_sampled_points(r["sampled_points"]),
         :ok <- check_m7_sampled_span(sampled),
         {:ok, peer} <- parse_m7_peer(r["peer"]) do
      points =
        ([{start_tip.slot, start_tip.hash}, {end_tip.slot, end_tip.hash}] ++ sampled)
        |> Enum.uniq()

      {:ok, peer, points}
    end
  end

  defp validate_m7_relay_soak(_), do: {:error, "m7-relay-soak.json must be a JSON object"}

  defp check_m7_basic_fields(r) do
    cond do
      r["milestone"] != "m7" or r["network"] != "preprod" ->
        {:error, "unexpected milestone or network in m7 soak report"}

      r["passed"] !== true or r["worktree_clean"] !== true ->
        {:error, "m7 soak report must have passed=true and worktree_clean=true"}

      not valid_hex_bytes?(r["implementation_tree_digest"], 32) ->
        {:error, "invalid implementation_tree_digest"}

      not is_binary(r["implementation_commit"]) or byte_size(r["implementation_commit"]) != 40 ->
        {:error, "invalid implementation_commit"}

      r["boot_count"] !== 1 or r["restarts"] !== 0 ->
        {:error, "m7 soak requires boot_count === 1 and restarts === 0"}

      r["cardano_cli_query_tip_passed"] !== true or r["cardano_cli_tx_submit_passed"] !== true ->
        {:error, "m7 soak requires cardano-cli tip and tx submit verification"}

      not (is_integer(r["haskell_peer_blocks_served"]) and r["haskell_peer_blocks_served"] > 0) ->
        {:error, "haskell_peer_blocks_served must be > 0"}

      true ->
        :ok
    end
  end

  defp parse_m7_wall_duration(r) do
    dur = r["soak_duration_seconds"]

    with true <- is_integer(dur) and dur >= @m7_min_soak_seconds,
         s_iso when is_binary(s_iso) <- r["started_at"],
         e_iso when is_binary(e_iso) <- r["ended_at"],
         {:ok, s_dt, _} <- DateTime.from_iso8601(s_iso),
         {:ok, e_dt, _} <- DateTime.from_iso8601(e_iso),
         wall_diff = DateTime.diff(e_dt, s_dt, :second),
         true <- wall_diff >= @m7_min_soak_seconds and abs(wall_diff - dur) <= 60 do
      {:ok, dur}
    else
      _ -> {:error, "invalid soak_duration_seconds or started_at/ended_at timestamps"}
    end
  end

  defp check_m7_tip_consistency(start_tip, end_tip, dur, blocks_adopted) do
    slot_span = end_tip.slot - start_tip.slot
    block_span = end_tip.block_no - start_tip.block_no
    min_slot_span = trunc(dur * 0.95)
    max_slot_span = trunc(dur * 1.05)

    cond do
      slot_span < min_slot_span or slot_span > max_slot_span ->
        {:error, "slot_span #{slot_span} inconsistent with duration #{dur}"}

      block_span <= 0 ->
        {:error, "end_tip block_no must exceed start_tip block_no"}

      not (is_integer(blocks_adopted) and blocks_adopted >= block_span and
               blocks_adopted >= div(dur, 40)) ->
        {:error, "blocks_adopted inconsistent with soak duration or block_span"}

      true ->
        :ok
    end
  end

  defp check_m7_sampled_span(sampled) do
    span = elem(List.last(sampled), 0) - elem(hd(sampled), 0)

    if span >= trunc(@m7_min_soak_seconds * 0.95) do
      :ok
    else
      {:error, "sampled_points slot span < required 95% of #{@m7_min_soak_seconds}"}
    end
  end

  defp parse_m7_peer(%{"host" => h, "port" => p} = peer)
       when is_binary(h) and byte_size(h) > 0 and is_integer(p) and p > 0 do
    {:ok, peer}
  end

  defp parse_m7_peer(_), do: {:error, "missing or invalid peer endpoint in m7 soak report"}

  def m8_code_commit(repo_dir \\ Conformance.root_dir()), do: m7_code_commit(repo_dir)
  def m8_tree_digest(repo_dir \\ Conformance.root_dir()), do: m7_tree_digest(repo_dir)

  defp check_m8_encapsulation(repo_dir) do
    mempool_files =
      Path.wildcard(Path.join([repo_dir, "apps", "mempool", "lib", "**", "*.{ex,erl}"]))

    consensus_files =
      Path.wildcard(Path.join([repo_dir, "apps", "consensus", "lib", "**", "*.{ex,erl}"]))

    node_files =
      Path.wildcard(Path.join([repo_dir, "apps", "node", "lib", "**", "*.{ex,erl}"]))

    consensus_float_files =
      Enum.reject(consensus_files, &(Path.basename(&1) == "oracle_audit.ex"))

    float_offenders =
      (mempool_files ++ consensus_float_files)
      |> Enum.filter(&has_float_violation?/1)
      |> Enum.map(&Path.relative_to(&1, repo_dir))

    common_offenders =
      (mempool_files ++ consensus_files ++ node_files)
      |> Enum.filter(fn path -> path |> File.read!() |> m7_common_violation?() end)
      |> Enum.map(&Path.relative_to(&1, repo_dir))

    beam_offenders = m8_beam_violations()
    offenders = Enum.uniq(float_offenders ++ common_offenders ++ beam_offenders)

    if offenders == [] do
      %{"name" => "m8-boundary-encapsulation", "passed" => true}
    else
      %{
        "name" => "m8-boundary-encapsulation",
        "passed" => false,
        "offenders" => offenders
      }
    end
  end

  defp has_float_violation?(path) do
    content = File.read!(path)
    stripped = strip_double_quoted_strings(content)

    Regex.match?(~r/\bFloat\b|:math\b/, content) or
      Regex.match?(~r/:erlang\.float\b/, content) or
      Regex.match?(~r/(?<![\w.])\d+\.\d+(?![\w.])/, stripped)
  end

  defp m8_beam_violations do
    float_banned_mods = MapSet.new([Crypto.Nif, :crypto, :rocksdb, Float, :math])
    common_banned_mods = MapSet.new([Crypto.Nif, :crypto, :rocksdb])

    float_banned_mfas =
      MapSet.new([
        {:erlang, :/},
        {:erlang, :float},
        {:erlang, :binary_to_atom},
        {:erlang, :list_to_atom},
        {:erlang, :binary_to_existing_atom},
        {:erlang, :list_to_existing_atom},
        {:erlang, :apply},
        {List, :to_atom},
        {String, :to_atom},
        {List, :to_existing_atom},
        {String, :to_existing_atom},
        {Module, :concat}
      ])

    common_banned_mfas =
      MapSet.new([
        {:erlang, :binary_to_atom},
        {:erlang, :list_to_atom},
        {:erlang, :binary_to_existing_atom},
        {:erlang, :list_to_existing_atom},
        {:erlang, :apply},
        {List, :to_atom},
        {String, :to_atom},
        {List, :to_existing_atom},
        {String, :to_existing_atom},
        {Module, :concat}
      ])

    consensus_float_offenders =
      check_app_beams(:consensus, float_banned_mods, float_banned_mfas, true)
      |> Enum.reject(&(&1 == "Elixir.Consensus.OracleAudit.beam"))

    consensus_common_offenders =
      check_app_beams(:consensus, common_banned_mods, common_banned_mfas, false)

    mempool_offenders = check_app_beams(:mempool, float_banned_mods, float_banned_mfas, true)
    node_offenders = check_app_beams(:node, common_banned_mods, common_banned_mfas, false)

    Enum.uniq(
      consensus_float_offenders ++
        consensus_common_offenders ++ mempool_offenders ++ node_offenders
    )
  end

  defp check_m8_devnet_forging(repo_dir, reports_dir) do
    path = Path.join(reports_dir, "m8-devnet-forging.json")

    with {:ok, report} <- read_json(path),
         :ok <- verify_m8_provenance(repo_dir, report),
         :ok <- validate_m8_devnet_forging(report, repo_dir) do
      %{
        "name" => "m8-devnet-forging",
        "passed" => true,
        "report" => "m8-devnet-forging.json",
        "stage" => report["stage"],
        "network" => report["network"],
        "implementation_commit" => report["implementation_commit"],
        "epochs_completed" => report["epochs_completed"],
        "tonic_blocks_forged" => report["tonic_blocks_forged"],
        "tonic_blocks_adopted_by_peer" => report["tonic_blocks_adopted_by_peer"],
        "peer_blocks_adopted_by_tonic" => report["peer_blocks_adopted_by_tonic"],
        "txs_confirmed_in_tonic_blocks" => report["txs_confirmed_in_tonic_blocks"],
        "plutus_txs_confirmed_in_tonic_blocks" => report["plutus_txs_confirmed_in_tonic_blocks"],
        "tonic_pparams_match_peer" => report["tonic_pparams_match_peer"],
        "peer_tx_adopted_by_tonic" => report["peer_tx_adopted_by_tonic"],
        "invalid_plutus_rejected_by_tonic_phase2" =>
          report["invalid_plutus_rejected_by_tonic_phase2"],
        "invalid_plutus_rejected_by_peer_phase2" =>
          report["invalid_plutus_rejected_by_peer_phase2"],
        "plutus_v3_tx_confirmed_in_tonic_block" =>
          report["plutus_v3_tx_confirmed_in_tonic_block"],
        "plutus_v2_ref_script_tx_confirmed_in_tonic_block" =>
          report["plutus_v2_ref_script_tx_confirmed_in_tonic_block"],
        "kes_evolutions_observed" => report["kes_evolutions_observed"],
        "double_sign_refused_after_restart" => report["double_sign_refused_after_restart"],
        "kill9_double_sign_refused_via_scheduler" =>
          report["kill9_double_sign_refused_via_scheduler"],
        "restart_window_disconnects" => report["restart_window_disconnects"],
        "unexpected_peer_disconnects" => report["unexpected_peer_disconnects"],
        "tonic_blocks_forged_after_restart" => report["tonic_blocks_forged_after_restart"]
      }
    else
      {:error, reason} ->
        %{
          "name" => "m8-devnet-forging",
          "passed" => false,
          "report" => "m8-devnet-forging.json",
          "error" => reason
        }
    end
  end

  defp verify_m8_provenance(repo_dir, report) when is_map(report) do
    cond do
      Ledger.Provenance.shallow?(repo_dir) ->
        {:error, "shallow clone cannot verify m8 implementation_commit; fetch full history"}

      true ->
        case m8_tree_digest(repo_dir) do
          {:ok, digest} ->
            expected_commit = m8_code_commit(repo_dir)

            cond do
              report["implementation_tree_digest"] != digest ->
                {:error,
                 "stale m8 evidence: implementation_tree_digest #{inspect(report["implementation_tree_digest"])} != #{digest}"}

              not is_binary(expected_commit) or byte_size(expected_commit) != 40 ->
                {:error, "unable to determine m8 implementation_commit"}

              report["implementation_commit"] != expected_commit ->
                {:error,
                 "stale m8 evidence: implementation_commit #{inspect(report["implementation_commit"])} != #{expected_commit}"}

              true ->
                :ok
            end

          {:error, reason} ->
            {:error, reason}
        end
    end
  end

  defp verify_m8_provenance(_repo_dir, _report), do: {:error, "invalid m8 forging report"}

  defp validate_m8_devnet_forging(r, repo_dir) when is_map(r) do
    cond do
      r["milestone"] != "m8" ->
        {:error, "unexpected milestone in m8 forging report"}

      r["stage"] != "stage1_local_devnet" or r["network"] != "devnet" ->
        {:error, "m8 Stage 1 gate requires stage=stage1_local_devnet and network=devnet"}

      r["passed"] !== true or r["worktree_clean"] !== true ->
        {:error, "m8 forging report must have passed=true and worktree_clean=true"}

      not valid_hex_bytes?(r["implementation_tree_digest"], 32) ->
        {:error, "invalid implementation_tree_digest"}

      not valid_m8_pool_identities?(r) ->
        {:error, "invalid or matching tonic/peer pool IDs or issuer vkeys"}

      not (is_binary(r["cardano_node_version"]) and
               String.starts_with?(r["cardano_node_version"], "cardano-node 11.")) ->
        {:error, "unexpected cardano_node_version"}

      not (is_integer(r["security_param"]) and r["security_param"] >= 12) ->
        {:error, "security_param must be >= 12"}

      not (is_integer(r["epoch_length"]) and r["epoch_length"] >= 100) ->
        {:error, "epoch_length must be >= 100"}

      not (is_integer(r["epochs_completed"]) and r["epochs_completed"] >= 3) ->
        {:error, "epochs_completed must be >= 3"}

      not (is_integer(r["final_slot"]) and
               r["final_slot"] >= r["epochs_completed"] * r["epoch_length"]) ->
        {:error, "final_slot must be >= epochs_completed * epoch_length"}

      not (is_integer(r["final_block_no"]) and r["final_block_no"] >= 0) ->
        {:error, "invalid final_block_no"}

      not (is_integer(r["tonic_blocks_forged"]) and r["tonic_blocks_forged"] > 0) ->
        {:error, "tonic_blocks_forged must be > 0"}

      not (is_integer(r["tonic_blocks_adopted_by_peer"]) and
             r["tonic_blocks_adopted_by_peer"] > 0 and
               r["tonic_blocks_adopted_by_peer"] <= r["tonic_blocks_forged"]) ->
        {:error, "tonic_blocks_adopted_by_peer must be in 1..tonic_blocks_forged"}

      not (is_integer(r["peer_blocks_adopted_by_tonic"]) and
               r["peer_blocks_adopted_by_tonic"] > 0) ->
        {:error, "peer_blocks_adopted_by_tonic must be > 0"}

      r["tonic_blocks_adopted_by_peer"] + r["peer_blocks_adopted_by_tonic"] !=
          r["final_block_no"] + 1 ->
        {:error, "adopted block counts do not sum to final_block_no + 1"}

      not (is_integer(r["txs_confirmed_in_tonic_blocks"]) and
               r["txs_confirmed_in_tonic_blocks"] >= 3) ->
        {:error, "txs_confirmed_in_tonic_blocks must be >= 3"}

      not (is_integer(r["plutus_txs_confirmed_in_tonic_blocks"]) and
               r["plutus_txs_confirmed_in_tonic_blocks"] >= 2) ->
        {:error, "plutus_txs_confirmed_in_tonic_blocks must be >= 2"}

      not valid_hex_bytes?(r["plutus_v3_txid"], 32) or
        not valid_hex_bytes?(r["plutus_v2_ref_txid"], 32) or
          r["plutus_v3_txid"] == r["plutus_v2_ref_txid"] ->
        {:error,
         "plutus_v3_txid and plutus_v2_ref_txid must be distinct valid 32-byte hex hashes"}

      r["tonic_pparams_match_peer"] !== true or
        r["peer_tx_adopted_by_tonic"] !== true or
        r["invalid_plutus_tx_rejected"] !== true or
        r["invalid_plutus_rejected_by_tonic_phase2"] !== true or
        r["invalid_plutus_rejected_by_peer_phase2"] !== true or
        r["tonic_forged_after_invalid_plutus"] !== true or
        r["plutus_v3_tx_confirmed_in_tonic_block"] !== true or
          r["plutus_v2_ref_script_tx_confirmed_in_tonic_block"] !== true ->
        {:error,
         "m8 devnet report must verify pparams parity, bidirectional tx sync, Phase-2 rejection on both nodes, continued forging, and Plutus V3 + V2 reference-script confirmation"}

      not (is_integer(r["kes_evolutions_observed"]) and r["kes_evolutions_observed"] >= 1) ->
        {:error, "kes_evolutions_observed must be >= 1"}

      r["double_sign_refused_after_restart"] !== true or
        r["kill9_double_sign_refused_via_scheduler"] !== true or
          not (is_integer(r["tonic_blocks_forged_after_restart"]) and
                   r["tonic_blocks_forged_after_restart"] > 0) ->
        {:error,
         "m8 devnet report must verify kill-9 Scheduler double-sign refusal and post-restart forging"}

      not (is_integer(r["restart_window_disconnects"]) and r["restart_window_disconnects"] >= 1) or
        r["unexpected_peer_disconnects"] !== 0 or
        r["invalid_blocks"] !== 0 or
        r["tonic_blocks_rejected"] !== 0 or
          r["missed_leader_slots"] !== 0 ->
        {:error,
         "m8 devnet requires restart_window_disconnects >= 1 and 0 unexpected disconnects, invalid blocks, rejected blocks, or missed leader slots"}

      r["tip_hashes_match"] !== true or
        not valid_hex_bytes?(r["tonic_tip_hash"], 32) or
          r["tonic_tip_hash"] != r["peer_tip_hash"] ->
        {:error, "tonic_tip_hash and peer_tip_hash must be valid matching 32-byte hex hashes"}

      true ->
        with :ok <- verify_m8_timestamps(repo_dir, r) do
          verify_m8_chain_evidence(r)
        end
    end
  end

  defp validate_m8_devnet_forging(_report, _repo_dir),
    do: {:error, "m8-devnet-forging.json must be a JSON object"}

  defp valid_m8_pool_identities?(r) do
    t_pool = r["tonic_pool_id"]
    p_pool = r["peer_pool_id"]
    t_vkey = r["tonic_issuer_vkey"]
    p_vkey = r["peer_issuer_vkey"]

    valid_hex_bytes?(t_pool, 28) and
      valid_hex_bytes?(p_pool, 28) and
      valid_hex_bytes?(t_vkey, 32) and
      valid_hex_bytes?(p_vkey, 32) and
      t_pool != p_pool and
      t_vkey != p_vkey and
      Base.encode16(Crypto.blake2b_224(Base.decode16!(t_vkey, case: :lower)), case: :lower) ==
        t_pool and
      Base.encode16(Crypto.blake2b_224(Base.decode16!(p_vkey, case: :lower)), case: :lower) ==
        p_pool
  end

  defp verify_m8_timestamps(repo_dir, r) do
    with {:ok, started_dt, _} <- DateTime.from_iso8601(r["started_at"] || ""),
         {:ok, gen_dt, _} <- DateTime.from_iso8601(r["generated_at"] || ""),
         {:ok, commit_ts} <- git_commit_timestamp(repo_dir, r["implementation_commit"]) do
      started_ts = DateTime.to_unix(started_dt, :second)
      gen_ts = DateTime.to_unix(gen_dt, :second)

      cond do
        started_ts < commit_ts ->
          {:error, "m8 started_at #{started_ts} precedes implementation_commit time #{commit_ts}"}

        gen_ts < started_ts ->
          {:error, "m8 generated_at #{gen_ts} precedes started_at #{started_ts}"}

        true ->
          :ok
      end
    else
      {:error, reason} when is_binary(reason) -> {:error, reason}
      _ -> {:error, "invalid started_at, generated_at, or implementation_commit timestamp"}
    end
  end

  defp git_commit_timestamp(repo_dir, commit) when is_binary(commit) do
    case System.cmd("git", ["-C", repo_dir, "show", "-s", "--format=%ct", commit],
           stderr_to_stdout: true
         ) do
      {out, 0} ->
        case Integer.parse(String.trim(out)) do
          {ts, ""} -> {:ok, ts}
          _ -> {:error, "unparseable git commit timestamp"}
        end

      _ ->
        {:error, "failed to query git commit timestamp"}
    end
  end

  defp verify_m8_chain_evidence(r) do
    evidence = r["chain_evidence"]
    expected_len = r["final_block_no"] + 1
    tonic_vkey = r["tonic_issuer_vkey"]
    peer_vkey = r["peer_issuer_vkey"]
    k = r["security_param"]

    cond do
      not is_list(evidence) or length(evidence) != expected_len ->
        {:error, "chain_evidence length must equal final_block_no + 1"}

      true ->
        walk_res =
          evidence
          |> Enum.with_index()
          |> Enum.reduce_while({:ok, {-1, nil, 0, 0, 0, 0, MapSet.new(), nil, nil}}, fn {blk, idx},
                                                                                        {:ok,
                                                                                         {prev_slot,
                                                                                          prev_hash,
                                                                                          t_blks,
                                                                                          p_blks,
                                                                                          t_txs,
                                                                                          t_plutus,
                                                                                          kes_set,
                                                                                          v3_bno,
                                                                                          v2_bno}} ->
            cond do
              not is_map(blk) ->
                {:halt, {:error, "chain_evidence entry #{idx} must be a JSON object"}}

              blk["block_no"] !== idx ->
                {:halt, {:error, "chain_evidence block_no mismatch at #{idx}"}}

              not (is_integer(blk["slot"]) and blk["slot"] > prev_slot) ->
                {:halt, {:error, "chain_evidence non-monotonic slot at #{idx}"}}

              not valid_hex_bytes?(blk["hash"], 32) ->
                {:halt, {:error, "chain_evidence invalid block hash at #{idx}"}}

              idx == 0 and blk["prev_hash"] != nil ->
                {:halt, {:error, "chain_evidence genesis block must have nil prev_hash"}}

              idx > 0 and blk["prev_hash"] !== prev_hash ->
                {:halt, {:error, "chain_evidence broken prev_hash linkage at #{idx}"}}

              blk["issuer_vkey"] not in [tonic_vkey, peer_vkey] ->
                {:halt, {:error, "chain_evidence unknown issuer_vkey at #{idx}"}}

              not (is_integer(blk["kes_period"]) and blk["kes_period"] >= 0) ->
                {:halt, {:error, "chain_evidence invalid kes_period at #{idx}"}}

              not (is_list(blk["tx_ids"]) and Enum.all?(blk["tx_ids"], &valid_hex_bytes?(&1, 32))) ->
                {:halt, {:error, "chain_evidence invalid tx_ids at #{idx}"}}

              not (is_list(blk["plutus_tx_ids"]) and
                       Enum.all?(blk["plutus_tx_ids"], &valid_hex_bytes?(&1, 32))) ->
                {:halt, {:error, "chain_evidence invalid plutus_tx_ids at #{idx}"}}

              blk["issuer_vkey"] == tonic_vkey ->
                plutus_set = MapSet.new(blk["plutus_tx_ids"])

                next_v3 =
                  if(MapSet.member?(plutus_set, r["plutus_v3_txid"]), do: idx, else: v3_bno)

                next_v2 =
                  if(MapSet.member?(plutus_set, r["plutus_v2_ref_txid"]), do: idx, else: v2_bno)

                {:cont,
                 {:ok,
                  {blk["slot"], blk["hash"], t_blks + 1, p_blks, t_txs + length(blk["tx_ids"]),
                   t_plutus + length(blk["plutus_tx_ids"]),
                   MapSet.put(kes_set, blk["kes_period"]), next_v3, next_v2}}}

              true ->
                {:cont,
                 {:ok,
                  {blk["slot"], blk["hash"], t_blks, p_blks + 1, t_txs, t_plutus, kes_set, v3_bno,
                   v2_bno}}}
            end
          end)

        case walk_res do
          {:error, _} = err ->
            err

          {:ok, {last_slot, last_hash, t_blks, p_blks, t_txs, t_plutus, kes_set, v3_bno, v2_bno}} ->
            kes_evos = max(MapSet.size(kes_set) - 1, 0)

            cond do
              last_slot != r["final_slot"] or last_hash != r["tonic_tip_hash"] ->
                {:error, "chain_evidence tip does not match final_slot / tonic_tip_hash"}

              t_blks != r["tonic_blocks_adopted_by_peer"] or
                p_blks != r["peer_blocks_adopted_by_tonic"] or
                t_txs != r["txs_confirmed_in_tonic_blocks"] or
                t_plutus != r["plutus_txs_confirmed_in_tonic_blocks"] or
                  kes_evos != r["kes_evolutions_observed"] ->
                {:error, "chain_evidence derived metrics do not match top-level report counters"}

              not is_integer(v3_bno) or r["final_block_no"] - v3_bno < k ->
                {:error, "plutus_v3_txid not confirmed in Tonic chain_evidence at depth >= #{k}"}

              not is_integer(v2_bno) or r["final_block_no"] - v2_bno < k ->
                {:error,
                 "plutus_v2_ref_txid not confirmed in Tonic chain_evidence at depth >= #{k}"}

              true ->
                :ok
            end
        end
    end
  end
end
