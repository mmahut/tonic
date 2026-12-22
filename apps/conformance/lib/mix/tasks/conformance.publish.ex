defmodule Mix.Tasks.Conformance.Publish do
  use Mix.Task

  @shortdoc "Builds compressed node-diversity-conformance reports under reports/conformance"

  @default_output_dir "reports/conformance"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _rest, _invalid} =
      OptionParser.parse(args,
        strict: [output_dir: :string, reuse_turbo: :boolean]
      )

    output_dir = Keyword.get(opts, :output_dir, @default_output_dir)
    reuse_turbo? = Keyword.get(opts, :reuse_turbo, false)
    sources = Conformance.Sources.load!()

    File.mkdir_p!(output_dir)

    outputs = [
      {"cbor-decoding-conway.json.gz",
       fn -> Conformance.Scenarios.CborDecoding.run(sources: sources) end},
      {"cbor-decoding-dijkstra.json.gz",
       fn -> Conformance.Scenarios.CborDecoding.run_dijkstra(sources: sources) end},
      {"ledger-rules.json.gz", fn -> Conformance.Scenarios.LedgerRules.run(sources: sources) end},
      {"uplc-conformance.json.gz",
       fn -> Conformance.Scenarios.UplcConformance.run(sources: sources) end},
      {"uplc-turbo.json.gz", fn -> build_or_reuse_turbo(sources, reuse_turbo?) end}
    ]

    Enum.each(outputs, fn {filename, builder} ->
      t0 = System.monotonic_time(:millisecond)
      payload = builder.()
      encoded = encode_json(payload)
      out_path = Path.join(output_dir, filename)
      File.write!(out_path, :zlib.gzip(encoded))
      elapsed_ms = System.monotonic_time(:millisecond) - t0
      summary = summarize_payload(filename, payload)
      Mix.shell().info("#{filename}: #{summary} (#{elapsed_ms} ms) -> #{out_path}")
    end)
  end

  defp build_or_reuse_turbo(sources, true) do
    turbo_path = Path.join(Conformance.reports_dir(), "uplc-turbo.json")

    if File.exists?(turbo_path) do
      File.read!(turbo_path)
    else
      Conformance.Scenarios.UplcTurbo.run(sources: sources)
    end
  end

  defp build_or_reuse_turbo(sources, false) do
    Conformance.Scenarios.UplcTurbo.run(sources: sources)
  end

  defp encode_json(bin) when is_binary(bin), do: bin
  defp encode_json(term), do: JSON.encode!(term)

  defp summarize_payload("cbor-decoding-" <> _, %{"results" => results}) do
    total = map_size(results)
    passed = Enum.count(results, fn {_k, v} -> v == true end)
    "#{passed}/#{total}"
  end

  defp summarize_payload("ledger-rules.json.gz", %{"scenarios" => scenarios}) do
    "#{length(scenarios)} scenarios"
  end

  defp summarize_payload("uplc-conformance.json.gz", %{"scenarios" => scenarios}) do
    "#{length(scenarios)} scenarios"
  end

  defp summarize_payload("uplc-turbo.json.gz", bin) when is_binary(bin) do
    case JSON.decode(bin) do
      {:ok, %{"benchmarks" => benchmarks}} -> "#{length(benchmarks)} benchmarks (reused)"
      _ -> "reused"
    end
  end

  defp summarize_payload("uplc-turbo.json.gz", %{"benchmarks" => benchmarks}) do
    "#{length(benchmarks)} benchmarks"
  end

  defp summarize_payload(_filename, _payload), do: "ok"
end
