defmodule Mix.Tasks.Conformance.UpstreamPlutus do
  use Mix.Task

  alias Conformance.Scenarios.UplcConformance
  alias Plutus.{CostModel, Syntax}

  @shortdoc "Runs official IntersectMBO plutus-conformance UPLC evaluation vectors"

  @default_vectors_dir "data/upstream-conformance/plutus/plutus-conformance/test-cases/uplc/evaluation"
  @default_report_path "data/upstream-conformance/plutus_report.json"
  @i64_max 9_223_372_036_854_775_807
  @counting_budget {1_000_000_000_000_000_000_000_000_000_000,
                    1_000_000_000_000_000_000_000_000_000_000}
  @post_11_2_4_builtins ~w(
    dropPolicies
    keepPolicies
    multiIndexArray
    assetCount
    policies
  )

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _rest, _invalid} =
      OptionParser.parse(args,
        strict: [vectors_dir: :string, report_path: :string, protocol_version: :integer]
      )

    vectors_dir = Path.expand(opts[:vectors_dir] || @default_vectors_dir)
    report_path = Path.expand(opts[:report_path] || @default_report_path)
    pv = opts[:protocol_version] || 11

    unless File.dir?(vectors_dir) do
      Mix.raise("Upstream plutus-conformance vectors directory not found: #{vectors_dir}")
    end

    started_ms = System.monotonic_time(:millisecond)
    cost_model_v3 = patch_upstream_head_union_value(CostModel.default_for(:v3, pv))
    cost_model_v4 = patch_upstream_head_union_value(CostModel.default_for(:v4, max(pv, 12)))

    uplc_files =
      Path.wildcard(Path.join(vectors_dir, "**/*.uplc"))
      |> Enum.sort()

    results =
      uplc_files
      |> Task.async_stream(
        fn uplc_path ->
          evaluate_case(uplc_path, vectors_dir, pv, cost_model_v3, cost_model_v4)
        end,
        max_concurrency: System.schedulers_online(),
        timeout: 30_000,
        ordered: true
      )
      |> Enum.map(fn {:ok, res} -> res end)

    elapsed_ms = System.monotonic_time(:millisecond) - started_ms
    total = length(results)
    skipped = Enum.filter(results, &(&1["status"] == "skipped_post_11_2_4"))
    checked = Enum.reject(results, &(&1["status"] == "skipped_post_11_2_4"))
    passed = Enum.count(checked, & &1["matched"])
    checked_total = length(checked)
    eval_passed = Enum.count(checked, & &1["eval_matched"])
    budget_checked = Enum.count(checked, &(&1["expected_budget"] != nil))
    budget_passed = Enum.count(checked, &(&1["expected_budget"] != nil and &1["budget_matched"]))
    failures = Enum.reject(checked, & &1["matched"])

    report = %{
      "suite" => "upstream_plutus",
      "vectors_dir" => vectors_dir,
      "protocol_version" => pv,
      "passed" => passed,
      "checked_total" => checked_total,
      "skipped_post_11_2_4" => length(skipped),
      "total" => total,
      "failed" => length(failures),
      "eval_passed" => eval_passed,
      "budget_checked" => budget_checked,
      "budget_passed" => budget_passed,
      "elapsed_ms" => elapsed_ms,
      "failures" => failures
    }

    report_path |> Path.dirname() |> File.mkdir_p!()
    File.write!(report_path, JSON.encode!(report))

    Mix.shell().info(
      "upstream_plutus: #{passed}/#{checked_total} passed (skipped_post_11_2_4=#{length(skipped)}, total=#{total}, eval=#{eval_passed}/#{checked_total}, budget=#{budget_passed}/#{budget_checked}) in #{elapsed_ms} ms -> #{report_path}"
    )

    Enum.take(failures, 20)
    |> Enum.each(fn f ->
      Mix.shell().error(
        "  FAIL #{f["id"]}: eval=#{f["eval_matched"]} budget=#{f["budget_matched"]} expected=#{inspect(f["expected_eval"])} actual=#{inspect(f["actual_eval"])} exp_b=#{inspect(f["expected_budget"])} act_b=#{inspect(f["actual_budget"])}"
      )
    end)

    if failures != [] do
      Mix.raise("upstream_plutus failed: #{length(failures)}/#{checked_total} vectors mismatched")
    end
  end

  defp patch_upstream_head_union_value(%CostModel{builtins: builtins} = cm) do
    case Map.get(builtins, :union_value) do
      {_cpu, mem} ->
        updated =
          Map.put(builtins, :union_value, {{:with_interaction, 1000, 228_052, 228_052, 3}, mem})

        %{cm | builtins: updated}

      nil ->
        cm
    end
  end

  defp evaluate_case(uplc_path, vectors_dir, pv, cm_v3, cm_v4) do
    rel = Path.relative_to(uplc_path, vectors_dir) |> String.replace_suffix(".uplc", "")
    expected_path = uplc_path <> ".expected"
    budget_path = String.replace_suffix(uplc_path, ".uplc", ".budget.expected")

    source = File.read!(uplc_path)
    expected_raw = File.read!(expected_path) |> String.trim()

    if uses_post_11_2_4_builtin?(source) do
      %{
        "id" => rel,
        "status" => "skipped_post_11_2_4",
        "eval_matched" => true,
        "budget_matched" => true,
        "matched" => true
      }
    else
      {plutus_ver, proto_ver, cost_model} =
        if v1_2_0_program?(source) do
          {:v4, max(pv, 12), cm_v4}
        else
          {:v3, pv, cm_v3}
        end

      expected_eval = normalize_expected_eval(expected_raw, plutus_ver, proto_ver)

      expected_budget =
        if File.regular?(budget_path) do
          budget_path |> File.read!() |> String.trim() |> parse_expected_budget()
        else
          nil
        end

      {actual_eval_raw, actual_budget} =
        case Plutus.evaluate_text(source, plutus_ver, proto_ver,
               cost_model: cost_model,
               budget: @counting_budget
             ) do
          {:ok, result_program, %{cpu: cpu, mem: mem}, _logs} ->
            sat_budget = %{"cpu" => min(cpu, @i64_max), "mem" => min(mem, @i64_max)}
            {Syntax.format_program(result_program), sat_budget}

          {:error, {:parse_error, _}} ->
            {"parse/decode error", nil}

          {:error, :out_of_budget} ->
            {"evaluation failure", nil}

          {:error, {:evaluation_error, _}} ->
            {"evaluation failure", nil}
        end

      actual_eval = UplcConformance.normalize_evaluation(actual_eval_raw)
      eval_matched? = actual_eval == expected_eval

      budget_matched? =
        case expected_budget do
          nil -> true
          :failure -> actual_eval in ["evaluation failure", "parse/decode error"]
          %{"cpu" => _, "mem" => _} -> actual_budget == expected_budget
        end

      matched? = eval_matched? and budget_matched?

      %{
        "id" => rel,
        "status" => if(matched?, do: "passed", else: "failed"),
        "eval_matched" => eval_matched?,
        "budget_matched" => budget_matched?,
        "matched" => matched?,
        "expected_eval" => expected_eval,
        "actual_eval" => actual_eval,
        "expected_budget" => expected_budget,
        "actual_budget" => actual_budget
      }
    end
  end

  defp uses_post_11_2_4_builtin?(source) do
    Enum.any?(@post_11_2_4_builtins, fn name ->
      String.contains?(source, "(builtin #{name})")
    end)
  end

  defp v1_2_0_program?(source) do
    stripped =
      source
      |> String.split("\n")
      |> Enum.drop_while(fn line ->
        t = String.trim(line)
        t == "" or String.starts_with?(t, "--")
      end)
      |> Enum.join("\n")
      |> String.trim_leading()

    Regex.match?(~r/^\(\s*program\s+1\.2\.0\b/, stripped)
  end

  defp parse_expected_budget("evaluation failure"), do: :failure
  defp parse_expected_budget("parse/decode error"), do: :failure

  defp parse_expected_budget(raw) do
    UplcConformance.budget_value(raw)
  end

  defp normalize_expected_eval(raw, plutus_ver, proto_ver) do
    case Syntax.parse(raw, plutus_version: plutus_ver, protocol_version: proto_ver) do
      {:ok, prog} ->
        prog |> Syntax.format_program() |> UplcConformance.normalize_evaluation()

      _ ->
        UplcConformance.normalize_evaluation(raw)
    end
  end
end
