defmodule Mix.Tasks.Gate do
  use Mix.Task

  @shortdoc "Evaluates a milestone gate from conformance checks"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, positional, invalid} =
      OptionParser.parse(args,
        strict: [reports_dir: :string, output: :string]
      )

    if invalid != [] do
      Mix.raise("invalid options: #{inspect(invalid)}")
    end

    case positional do
      [milestone] ->
        gate_opts =
          []
          |> maybe_put(:reports_dir, opts[:reports_dir])
          |> maybe_put(:output, opts[:output])

        case Conformance.Gate.check(milestone, gate_opts) do
          {:ok, summary} ->
            print_summary(summary)
            Mix.shell().info("GATE #{String.upcase(summary["milestone"])}: PASSED")

          {:error, summary} ->
            print_summary(summary)
            Mix.raise("GATE #{String.upcase(to_string(summary["milestone"]))}: FAILED")
        end

      _ ->
        Mix.raise(
          "usage: mix gate <milestone> (one of #{Enum.join(Conformance.Gate.milestones(), ", ")})"
        )
    end
  end

  defp print_summary(%{"checks" => checks}) do
    Enum.each(checks, fn check ->
      status = if check["passed"], do: "PASS", else: "FAIL"
      extra = format_extra(check)
      Mix.shell().info("  [#{status}] #{check["name"]}#{extra}")
    end)
  end

  defp print_summary(%{"errors" => errors}) do
    Enum.each(errors, fn err ->
      Mix.shell().error("  [FAIL] #{err}")
    end)
  end

  defp format_extra(%{"score" => %{"passed" => p, "total" => t}}), do: " (#{p}/#{t})"
  defp format_extra(%{"error" => err}), do: " - #{err}"
  defp format_extra(%{"errors" => [first | _]}), do: " - #{first}"
  defp format_extra(_), do: ""

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, value), do: Keyword.put(opts, key, value)
end
