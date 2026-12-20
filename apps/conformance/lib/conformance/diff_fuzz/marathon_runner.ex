defmodule Conformance.DiffFuzz.MarathonRunner do
  alias Conformance.DiffFuzz.{ChainRunner, PlutusFuzzer, Runner, SoakRunner}

  @stage_order [:plutus, :fuzz_tx, :fuzz_chain, :fuzz_soak]

  def run(opts \\ []) do
    seed = Keyword.get(opts, :seed, 20_261_219)
    duration_minutes = Keyword.get(opts, :duration_minutes, 120)
    max_rounds = Keyword.get(opts, :max_rounds, nil)

    work_dir =
      opts
      |> Keyword.get(:work_dir, Path.join(File.cwd!(), "data/fuzz-marathon/run1"))
      |> Path.expand()

    repro_bundle_dir =
      opts
      |> Keyword.get(:repro_bundle_dir, Path.join(File.cwd!(), "tmp/bounty-repros"))
      |> Path.expand()

    plutus_iters = Keyword.get(opts, :plutus_iterations, 1500)
    chaos_iters = Keyword.get(opts, :chaos_iterations, 8000)
    semantic_iters = Keyword.get(opts, :semantic_iterations, 1500)
    fork_steps = Keyword.get(opts, :fork_steps, 100)
    soak_epochs = Keyword.get(opts, :soak_epochs, 12)
    soak_epoch_length = Keyword.get(opts, :soak_epoch_length, 160)
    runner_overrides = Keyword.get(opts, :runners, %{})

    File.mkdir_p!(work_dir)
    report_path = Path.join(work_dir, "marathon_report.json")
    started_at = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
    start_ms = System.monotonic_time(:millisecond)
    deadline_ms = start_ms + max(duration_minutes, 0) * 60_000

    config = %{
      seed: seed,
      duration_minutes: duration_minutes,
      max_rounds: max_rounds,
      plutus_iterations: plutus_iters,
      chaos_iterations: chaos_iters,
      semantic_iterations: semantic_iters,
      fork_steps: fork_steps,
      soak_epochs: soak_epochs,
      soak_epoch_length: soak_epoch_length
    }

    state = %{
      seed: seed,
      work_dir: work_dir,
      repro_bundle_dir: repro_bundle_dir,
      report_path: report_path,
      started_at: started_at,
      start_ms: start_ms,
      deadline_ms: deadline_ms,
      max_rounds: max_rounds,
      config: config,
      runners: default_runners(runner_overrides),
      rounds: [],
      total_divergences: 0,
      halted?: false,
      repro_bundle: nil
    }

    write_report!(state, "running", nil, nil)

    IO.puts(
      "Starting fuzz marathon in #{work_dir} (seed=#{seed}, target_minutes=#{duration_minutes}, max_rounds=#{inspect(max_rounds)})"
    )

    final_state = run_rounds(state, 1)

    status =
      if final_state.halted? or final_state.total_divergences > 0 do
        "halted_on_divergence"
      else
        "passed"
      end

    report = write_report!(final_state, status, nil, nil)
    print_scoreboard(report, report_path)
    report
  end

  defp default_runners(overrides) do
    %{
      plutus: Map.get(overrides, :plutus, &PlutusFuzzer.run/1),
      fuzz_tx: Map.get(overrides, :fuzz_tx, &Runner.run/1),
      fuzz_chain: Map.get(overrides, :fuzz_chain, &ChainRunner.run/1),
      fuzz_soak: Map.get(overrides, :fuzz_soak, &SoakRunner.run/1)
    }
  end

  defp run_rounds(state, round_idx) do
    now_ms = System.monotonic_time(:millisecond)
    under_round_cap? = is_nil(state.max_rounds) or round_idx <= state.max_rounds
    continue? = round_idx == 1 or now_ms < state.deadline_ms

    if not state.halted? and under_round_cap? and continue? do
      round_seed = state.seed + (round_idx - 1) * 1_000
      round_started_ms = System.monotonic_time(:millisecond)

      IO.puts("\n=== MARATHON ROUND #{round_idx} (base_seed=#{round_seed}) ===")

      {round_stages, next_state} =
        Enum.reduce_while(@stage_order, {[], state}, fn stage, {acc_stages, st} ->
          stage_opts = build_stage_opts(st, round_idx, round_seed, stage)
          stage_work_dir = Keyword.fetch!(stage_opts, :work_dir)
          File.rm_rf(stage_work_dir)
          File.mkdir_p!(stage_work_dir)

          interim_before =
            if acc_stages == [] do
              st.rounds
            else
              st.rounds ++
                [
                  %{
                    round: round_idx,
                    base_seed: round_seed,
                    status: "in_progress",
                    stages: Enum.reverse(acc_stages)
                  }
                ]
            end

          write_report!(
            %{st | rounds: interim_before},
            "running",
            round_idx,
            Atom.to_string(stage)
          )

          {stage_result, st2} = execute_stage(st, round_idx, stage, stage_opts)
          updated_acc = [stage_result | acc_stages]

          interim_round = %{
            round: round_idx,
            base_seed: round_seed,
            status: if(st2.halted?, do: "halted", else: "in_progress"),
            stages: Enum.reverse(updated_acc)
          }

          write_report!(%{st2 | rounds: st2.rounds ++ [interim_round]}, "running", round_idx, nil)

          if st2.halted? do
            {:halt, {Enum.reverse(updated_acc), st2}}
          else
            {:cont, {updated_acc, st2}}
          end
        end)

      round_duration_s =
        Float.round((System.monotonic_time(:millisecond) - round_started_ms) / 1000.0, 2)

      completed_round = %{
        round: round_idx,
        base_seed: round_seed,
        duration_seconds: round_duration_s,
        status: if(next_state.halted?, do: "halted", else: "passed"),
        stages: if(next_state.halted?, do: round_stages, else: Enum.reverse(round_stages))
      }

      next_state2 = %{next_state | rounds: next_state.rounds ++ [completed_round]}

      write_report!(
        next_state2,
        if(next_state2.halted?, do: "halted_on_divergence", else: "running"),
        nil,
        nil
      )

      if not next_state2.halted? do
        File.rm_rf(Path.join(state.work_dir, round_dir_name(round_idx)))
      end

      if next_state2.halted? do
        next_state2
      else
        run_rounds(next_state2, round_idx + 1)
      end
    else
      state
    end
  end

  defp execute_stage(state, round_idx, stage, stage_opts) do
    stage_fun = Map.fetch!(state.runners, stage)
    stage_seed = Keyword.fetch!(stage_opts, :seed)
    stage_work_dir = Keyword.fetch!(stage_opts, :work_dir)
    started_ms = System.monotonic_time(:millisecond)

    {outcome, report_or_err} =
      try do
        {:ok, stage_fun.(stage_opts)}
      rescue
        e -> {:error, Exception.format(:error, e, __STACKTRACE__)}
      end

    duration_s = Float.round((System.monotonic_time(:millisecond) - started_ms) / 1000.0, 2)

    case outcome do
      :ok when is_map(report_or_err) ->
        divs = Map.get(report_or_err, :total_divergences, 0)
        invariants_ok? = Map.get(report_or_err, :invariants_passed?, true)

        if divs > 0 or not invariants_ok? do
          bundle =
            bundle_repro!(state.repro_bundle_dir, round_idx, stage, stage_seed, stage_work_dir, %{
              reason: "divergence",
              total_divergences: divs,
              invariants_passed?: invariants_ok?,
              report: report_or_err
            })

          stage_entry = %{
            stage: Atom.to_string(stage),
            seed: stage_seed,
            duration_seconds: duration_s,
            total_divergences: max(divs, 1),
            invariants_passed?: invariants_ok?,
            status: "failed",
            repro_bundle: bundle
          }

          {stage_entry,
           %{
             state
             | halted?: true,
               total_divergences: state.total_divergences + max(divs, 1),
               repro_bundle: bundle
           }}
        else
          stage_entry = %{
            stage: Atom.to_string(stage),
            seed: stage_seed,
            duration_seconds: duration_s,
            total_divergences: 0,
            invariants_passed?: true,
            status: "passed",
            summary: summarize_stage(stage, report_or_err)
          }

          {stage_entry, state}
        end

      :error ->
        bundle =
          bundle_repro!(state.repro_bundle_dir, round_idx, stage, stage_seed, stage_work_dir, %{
            reason: "exception",
            error: report_or_err
          })

        stage_entry = %{
          stage: Atom.to_string(stage),
          seed: stage_seed,
          duration_seconds: duration_s,
          total_divergences: 1,
          invariants_passed?: false,
          status: "error",
          error: report_or_err,
          repro_bundle: bundle
        }

        {stage_entry,
         %{
           state
           | halted?: true,
             total_divergences: state.total_divergences + 1,
             repro_bundle: bundle
         }}
    end
  end

  defp build_stage_opts(state, round_idx, round_seed, stage) do
    round_dir = Path.join(state.work_dir, round_dir_name(round_idx))
    cfg = state.config

    case stage do
      :plutus ->
        [
          seed: round_seed + 1,
          iterations: cfg.plutus_iterations,
          work_dir: Path.join(round_dir, "plutus"),
          keep_work_dir: false
        ]

      :fuzz_tx ->
        [
          seed: round_seed + 2,
          chaos_iterations: cfg.chaos_iterations,
          semantic_iterations: cfg.semantic_iterations,
          work_dir: Path.join(round_dir, "fuzz_tx"),
          keep_work_dir: false
        ]

      :fuzz_chain ->
        [
          seed: round_seed + 3,
          fork_steps: cfg.fork_steps,
          work_dir: Path.join(round_dir, "fuzz_chain"),
          keep_work_dir: false
        ]

      :fuzz_soak ->
        [
          seed: round_seed + 4,
          epochs: cfg.soak_epochs,
          epoch_length: cfg.soak_epoch_length,
          enactment_mode: true,
          work_dir: Path.join(round_dir, "fuzz_soak"),
          keep_work_dir: false
        ]
    end
  end

  defp round_dir_name(round_idx) do
    "round_" <> String.pad_leading(Integer.to_string(round_idx), 3, "0")
  end

  defp summarize_stage(:plutus, report) do
    %{
      corpus_cases: Map.get(report, :corpus_cases, 0),
      random_cases: Map.get(report, :random_cases, 0),
      budget_edge_probes: Map.get(report, :budget_edge_probes, 0)
    }
  end

  defp summarize_stage(:fuzz_tx, report) do
    %{
      suite_b_chaos: get_in(report, [:suite_b_chaos, :counts]) || %{},
      suite_e_semantic: get_in(report, [:suite_e_semantic, :counts]) || %{}
    }
  end

  defp summarize_stage(:fuzz_chain, report) do
    %{
      suite_2a: Map.get(report, :suite_2a, %{}),
      suite_3a: Map.get(report, :suite_3a, %{})
    }
  end

  defp summarize_stage(:fuzz_soak, report) do
    %{
      target_epochs: Map.get(report, :target_epochs, 0),
      tx_divergences: Map.get(report, :tx_divergences, 0),
      state_divergences: Map.get(report, :state_divergences, 0),
      forged: get_in(report, [:tonic_metrics, :tonic_forge_blocks_forged_total]) || 0,
      rejected: get_in(report, [:tonic_metrics, :tonic_blocks_rejected_total]) || 0
    }
  end

  defp bundle_repro!(repro_bundle_dir, round_idx, stage, stage_seed, stage_work_dir, metadata) do
    bundle_name = "round_#{round_idx}_#{stage}_seed_#{stage_seed}"
    bundle_path = Path.join(repro_bundle_dir, bundle_name)
    File.rm_rf!(bundle_path)
    File.mkdir_p!(bundle_path)

    if File.dir?(stage_work_dir) do
      File.cp_r!(stage_work_dir, Path.join(bundle_path, "work_dir"))
    end

    File.write!(Path.join(bundle_path, "marathon_failure.json"), JSON.encode!(metadata))
    bundle_path
  end

  defp write_report!(state, status, current_round, current_stage) do
    elapsed_s = Float.round((System.monotonic_time(:millisecond) - state.start_ms) / 1000.0, 2)

    report = %{
      status: status,
      seed: state.seed,
      started_at: state.started_at,
      updated_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
      elapsed_seconds: elapsed_s,
      config: state.config,
      current_round: current_round,
      current_stage: current_stage,
      rounds_completed: Enum.count(state.rounds, &(&1.status == "passed")),
      rounds: state.rounds,
      total_divergences: state.total_divergences,
      repro_bundle: state.repro_bundle
    }

    File.write!(state.report_path, JSON.encode!(report))
    report
  end

  defp print_scoreboard(report, report_path) do
    IO.puts("\n=== FUZZ MARATHON SCOREBOARD ===")

    IO.puts(
      "Status: #{report.status} | Elapsed: #{report.elapsed_seconds}s | Rounds completed: #{report.rounds_completed}"
    )

    IO.puts("TOTAL DIVERGENCES: #{report.total_divergences}")
    IO.puts("Report: #{report_path}")

    if report.repro_bundle do
      IO.puts("Repro bundle: #{report.repro_bundle}")
    end
  end
end
