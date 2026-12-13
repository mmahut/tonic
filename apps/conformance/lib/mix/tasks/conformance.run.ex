defmodule Mix.Tasks.Conformance.Run do
  use Mix.Task

  @shortdoc "Runs conformance scenarios and writes JSON reports"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _rest, _invalid} =
      OptionParser.parse(args,
        strict: [scenario: :keep, reports_dir: :string]
      )

    runner_opts =
      []
      |> maybe_put_scenarios(Keyword.get_values(opts, :scenario))
      |> maybe_put(:reports_dir, opts[:reports_dir])

    results = Conformance.Runner.run_all(runner_opts)

    Enum.each(results, fn %{scenario: name, score: score, elapsed_ms: elapsed_ms, path: path} ->
      Mix.shell().info("#{name}: #{score.passed}/#{score.total} (#{elapsed_ms} ms) -> #{path}")
    end)
  end

  defp maybe_put_scenarios(opts, []), do: opts
  defp maybe_put_scenarios(opts, list), do: Keyword.put(opts, :scenarios, list)

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, value), do: Keyword.put(opts, key, value)
end
