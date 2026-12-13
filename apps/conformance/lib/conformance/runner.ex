defmodule Conformance.Runner do
  alias Conformance.Scenarios.{
    CborDecoding,
    LedgerRules,
    UplcConformance,
    UplcTurbo
  }

  alias Conformance.Sources

  @scenarios [
    CborDecoding,
    LedgerRules,
    UplcConformance,
    UplcTurbo
  ]

  def scenarios, do: @scenarios

  def run_all(opts \\ []) do
    reports_dir = Keyword.get_lazy(opts, :reports_dir, &Conformance.reports_dir/0)
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    selected = Keyword.get(opts, :scenarios, Enum.map(@scenarios, & &1.scenario_id()))
    selected_set = MapSet.new(selected)

    File.mkdir_p!(reports_dir)

    @scenarios
    |> Enum.filter(&MapSet.member?(selected_set, &1.scenario_id()))
    |> Enum.map(fn mod ->
      started_ms = System.monotonic_time(:millisecond)
      report = mod.run(Keyword.put(opts, :sources, sources))
      elapsed_ms = System.monotonic_time(:millisecond) - started_ms
      out_path = Path.join(reports_dir, mod.report_filename())
      File.write!(out_path, JSON.encode!(report))
      score = mod.score(report, sources: sources)

      %{
        scenario: mod.scenario_id(),
        path: out_path,
        elapsed_ms: elapsed_ms,
        score: score
      }
    end)
  end
end
