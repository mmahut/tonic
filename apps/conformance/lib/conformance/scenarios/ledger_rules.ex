defmodule Conformance.Scenarios.LedgerRules do
  alias Conformance.Sources

  def scenario_id, do: "ledger-rules"

  def report_filename, do: "ledger-rules.json"

  def run(opts \\ []) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    amaru = Sources.repo(sources, "amaru") || %{}
    dataset_commit = amaru["ledger_scenarios_commit"] || amaru["commit"]
    conformance_root = Sources.repo_path(sources, "node-diversity-conformance")
    amaru_root = Sources.repo_path(sources, "amaru")

    fixtures_dir = Path.join([conformance_root, "scenarios", "ledger-rules", "fixtures"])
    amaru_dir = Path.join([amaru_root, "crates", "amaru-ledger", "tests", "data", "transaction"])

    scenarios =
      if File.dir?(Path.join(fixtures_dir, "scenarios")) do
        %{results: results} =
          Ledger.FixtureRunner.run_all(fixtures_dir: fixtures_dir, amaru_dir: amaru_dir)

        Enum.map(results, fn entry ->
          %{"id" => entry.id, "result" => entry.result}
        end)
      else
        []
      end

    %{
      "version" => "1",
      "scenario" => "ledger-rules",
      "generated_at" => iso_now(),
      "dataset_commit" => dataset_commit,
      "implementation" => %{"name" => "tonic"},
      "scenarios" => scenarios
    }
  end

  def score(report, opts \\ []) when is_map(report) do
    sources = Keyword.get_lazy(opts, :sources, &Sources.load!/0)
    definitions = load_definitions(sources)

    reported =
      report
      |> Map.get("scenarios", [])
      |> Enum.reduce(%{}, fn item, acc ->
        id = item |> Map.get("id", "") |> to_string() |> String.slice(0, 5)
        if Map.has_key?(definitions, id), do: Map.put(acc, id, item["result"]), else: acc
      end)

    passed =
      Enum.count(definitions, fn {id, expected} ->
        Map.get(reported, id) == expected
      end)

    %{passed: passed, total: map_size(definitions)}
  end

  def load_definitions(sources) do
    conformance_root = Sources.repo_path(sources, "node-diversity-conformance")

    scenarios_dir =
      Path.join([conformance_root, "scenarios", "ledger-rules", "fixtures", "scenarios"])

    if File.dir?(scenarios_dir) do
      scenarios_dir
      |> File.ls!()
      |> Enum.filter(&String.ends_with?(&1, ".json"))
      |> Enum.sort()
      |> Map.new(fn filename ->
        id = String.slice(filename, 0, 5)
        doc = scenarios_dir |> Path.join(filename) |> File.read!() |> JSON.decode!()
        {id, expected_result(doc["expected"])}
      end)
    else
      %{}
    end
  end

  defp expected_result(nil), do: "pass"
  defp expected_result("Pass"), do: "pass"
  defp expected_result(%{"decoding_failure" => true}), do: "DecodingFailure"
  defp expected_result(%{"predicate" => predicate}) when is_binary(predicate), do: predicate
  defp expected_result(_), do: "failed"

  defp iso_now do
    DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
  end
end
