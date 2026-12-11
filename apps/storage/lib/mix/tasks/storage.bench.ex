defmodule Mix.Tasks.Storage.Bench do
  use Mix.Task

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _rest, _invalid} =
      OptionParser.parse(args,
        strict: [
          output: :string,
          k: :integer,
          apply_blocks: :integer,
          lookup_count: :integer
        ]
      )

    bench_opts =
      opts
      |> Keyword.take([:k, :apply_blocks, :lookup_count])

    {:ok, report} = Storage.Benchmark.run(bench_opts)
    json = JSON.encode!(report)

    case Keyword.get(opts, :output) do
      nil ->
        IO.puts(json)

      out_path ->
        File.mkdir_p!(Path.dirname(out_path))
        File.write!(out_path, json <> "\n")
        Mix.shell().info("Wrote storage benchmark report to #{out_path}")
    end
  end
end
