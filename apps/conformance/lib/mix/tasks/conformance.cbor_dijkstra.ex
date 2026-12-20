defmodule Mix.Tasks.Conformance.CborDijkstra do
  use Mix.Task

  @shortdoc "Run cardano-cbor-dataset Dijkstra CBOR conformance suite"

  @dataset_dir "vendor/reference/cardano-cbor-dataset/dataset/dijkstra"
  @report_path "data/upstream-conformance/cbor_dijkstra_report.json"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("compile")

    {opts, _, _} =
      OptionParser.parse(args,
        strict: [dataset_dir: :string, report_path: :string, rule: :string]
      )

    dataset_dir = Keyword.get(opts, :dataset_dir, @dataset_dir)
    report_path = Keyword.get(opts, :report_path, @report_path)
    rule_filter = Keyword.get(opts, :rule)

    if not File.dir?(dataset_dir) do
      Mix.raise("Dijkstra CBOR dataset directory not found: #{dataset_dir}")
    end

    divergences = load_divergences(Path.join(dataset_dir, "corpus.json"))

    rules =
      case rule_filter do
        nil -> Codec.Dijkstra.rules()
        single -> [single]
      end

    t0 = System.monotonic_time(:millisecond)

    per_rule =
      Enum.map(rules, fn rule ->
        run_rule(dataset_dir, rule, divergences)
      end)

    elapsed_ms = System.monotonic_time(:millisecond) - t0

    totals =
      Enum.reduce(per_rule, %{passed: 0, skipped: 0, failed: 0, vectors: 0}, fn r, acc ->
        %{
          passed: acc.passed + r.passed,
          skipped: acc.skipped + r.skipped,
          failed: acc.failed + r.failed,
          vectors: acc.vectors + r.vectors
        }
      end)

    failed_rules = Enum.filter(per_rule, &(&1.failed > 0))

    report = %{
      suite: "cardano-cbor-dataset/dijkstra",
      elapsed_ms: elapsed_ms,
      rules_tested: length(rules),
      vectors: totals.vectors,
      passed: totals.passed,
      skipped_divergences: totals.skipped,
      failed: totals.failed,
      failing_rules:
        Enum.map(failed_rules, fn r ->
          %{
            rule: r.rule,
            passed: r.passed,
            failed: r.failed,
            samples: Enum.take(r.failures, 10)
          }
        end)
    }

    File.mkdir_p!(Path.dirname(report_path))
    File.write!(report_path, :json.encode(report) |> IO.iodata_to_binary())

    Mix.shell().info(
      "Dijkstra CBOR conformance: #{totals.passed}/#{totals.passed + totals.failed} passed " <>
        "(skipped_divergences=#{totals.skipped}, total_vectors=#{totals.vectors}, " <>
        "failing_rules=#{length(failed_rules)}) in #{elapsed_ms} ms"
    )

    for r <- failed_rules do
      sample_msgs =
        Enum.take(r.failures, 3)
        |> Enum.map_join("; ", fn f -> "#{f.sample} (#{f.reason})" end)

      Mix.shell().error("FAIL [#{r.rule}] passed=#{r.passed} failed=#{r.failed}: #{sample_msgs}")
    end

    if totals.failed > 0 do
      Mix.raise("Dijkstra CBOR conformance failed: #{totals.failed} vector failures")
    end
  end

  defp load_divergences(corpus_path) do
    case File.read(corpus_path) do
      {:ok, raw} ->
        data = :json.decode(raw)
        entries = Map.get(data, "divergences", [])

        entries
        |> Enum.flat_map(&Map.get(&1, "samples", []))
        |> MapSet.new()

      {:error, _} ->
        MapSet.new()
    end
  end

  defp run_rule(dataset_dir, rule, divergences) do
    rule_dir = Path.join(dataset_dir, rule)

    subdirs =
      if File.dir?(rule_dir) do
        File.ls!(rule_dir)
        |> Enum.filter(&File.dir?(Path.join(rule_dir, &1)))
        |> Enum.sort()
      else
        []
      end

    results =
      Enum.flat_map(subdirs, fn sub ->
        kind = classify_subdir(sub)
        sub_path = Path.join(rule_dir, sub)

        sub_path
        |> File.ls!()
        |> Enum.filter(&String.ends_with?(&1, ".input.cbor"))
        |> Enum.sort()
        |> Enum.map(fn fname ->
          base = String.replace_suffix(fname, ".input.cbor", "")
          sample_id = "#{rule}/#{sub}/#{base}"

          if MapSet.member?(divergences, sample_id) do
            {:skipped, sample_id}
          else
            input_path = Path.join(sub_path, fname)
            expected_path = Path.join(sub_path, "#{base}.expected.cbor")
            check_vector(rule, kind, sample_id, input_path, expected_path)
          end
        end)
      end)

    passed = Enum.count(results, &(&1 == :ok))
    skipped = Enum.count(results, &match?({:skipped, _}, &1))

    failures =
      Enum.flat_map(results, fn
        {:error, info} -> [info]
        _ -> []
      end)

    %{
      rule: rule,
      vectors: length(results),
      passed: passed,
      skipped: skipped,
      failed: length(failures),
      failures: failures
    }
  end

  defp classify_subdir("valid"), do: :valid
  defp classify_subdir("manual-valid"), do: :valid
  defp classify_subdir(_), do: :invalid

  defp check_vector(rule, :valid, sample_id, input_path, expected_path) do
    bin = File.read!(input_path)

    case Codec.Dijkstra.decode(rule, bin) do
      {:ok, decoded} ->
        verify_roundtrip(rule, sample_id, bin, expected_path, decoded)

      {:error, reason} ->
        {:error, %{sample: sample_id, reason: "expected_valid_got_error: #{inspect(reason)}"}}
    end
  end

  defp check_vector(rule, :invalid, sample_id, input_path, _expected_path) do
    bin = File.read!(input_path)

    case Codec.Dijkstra.decode(rule, bin) do
      {:error, _reason} ->
        :ok

      {:ok, _decoded} ->
        {:error, %{sample: sample_id, reason: "expected_invalid_got_ok"}}
    end
  end

  defp verify_roundtrip(rule, sample_id, bin, expected_path, decoded) do
    encoded = Codec.Dijkstra.encode(rule, decoded)
    expected_bin = if File.exists?(expected_path), do: File.read!(expected_path), else: bin

    if Codec.Dijkstra.byte_exact?(rule) do
      if encoded == expected_bin do
        :ok
      else
        {:error, %{sample: sample_id, reason: "byte_exact_mismatch"}}
      end
    else
      case Codec.Dijkstra.decode(rule, encoded) do
        {:ok, _} ->
          :ok

        {:error, reason} ->
          {:error, %{sample: sample_id, reason: "roundtrip_decode_error: #{inspect(reason)}"}}
      end
    end
  end
end
