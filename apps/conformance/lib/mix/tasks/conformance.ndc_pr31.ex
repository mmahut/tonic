defmodule Mix.Tasks.Conformance.NdcPr31 do
  use Mix.Task

  @shortdoc "Runs node-diversity-conformance PR #31 ledger-rules scenarios"

  @default_fixtures_dir "data/upstream-conformance/node-diversity-conformance-pr31/scenarios/ledger-rules/fixtures"
  @default_amaru_dir "vendor/reference/amaru/crates/amaru-ledger/tests/data/transaction"
  @default_report_path "data/upstream-conformance/ndc_pr31_report.json"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _rest, _invalid} =
      OptionParser.parse(args,
        strict: [fixtures_dir: :string, amaru_dir: :string, report_path: :string]
      )

    fixtures_dir = Path.expand(opts[:fixtures_dir] || @default_fixtures_dir)
    amaru_dir = Path.expand(opts[:amaru_dir] || @default_amaru_dir)
    report_path = Path.expand(opts[:report_path] || @default_report_path)

    started_ms = System.monotonic_time(:millisecond)

    %{results: results, passed: passed, total: total} =
      Ledger.FixtureRunner.run_all(fixtures_dir: fixtures_dir, amaru_dir: amaru_dir)

    elapsed_ms = System.monotonic_time(:millisecond) - started_ms

    pr31_results = Enum.filter(results, &(&1.id >= "00383"))
    pr31_passed = Enum.count(pr31_results, & &1.matched)
    pr31_total = length(pr31_results)

    failures =
      results
      |> Enum.reject(& &1.matched)
      |> Enum.map(fn entry ->
        %{
          "id" => entry.id,
          "filename" => entry.filename,
          "expected" => entry.expected,
          "actual" => entry.result
        }
      end)

    report = %{
      "suite" => "node-diversity-conformance-pr31",
      "fixtures_dir" => fixtures_dir,
      "passed" => passed,
      "total" => total,
      "failed" => total - passed,
      "pr31_new_passed" => pr31_passed,
      "pr31_new_total" => pr31_total,
      "elapsed_ms" => elapsed_ms,
      "failures" => failures,
      "scenarios" =>
        Enum.map(results, fn entry ->
          %{
            "id" => entry.id,
            "filename" => entry.filename,
            "expected" => entry.expected,
            "actual" => entry.result,
            "matched" => entry.matched
          }
        end)
    }

    report_path |> Path.dirname() |> File.mkdir_p!()
    File.write!(report_path, JSON.encode!(report))

    Mix.shell().info(
      "ndc_pr31: #{passed}/#{total} passed (PR #31 new >=00383: #{pr31_passed}/#{pr31_total}) in #{elapsed_ms} ms -> #{report_path}"
    )

    Enum.each(failures, fn f ->
      Mix.shell().error(
        "  FAIL #{f["filename"]}: expected=#{f["expected"]} actual=#{f["actual"]}"
      )
    end)

    if passed < total do
      Mix.raise("ndc_pr31 failed: #{total - passed}/#{total} scenarios mismatched")
    end
  end
end
