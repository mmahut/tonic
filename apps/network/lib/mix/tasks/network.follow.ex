defmodule Mix.Tasks.Network.Follow do
  use Mix.Task

  @shortdoc "Connects to a Cardano peer from static topology and follows the live tip"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _pos, invalid} =
      OptionParser.parse(args,
        strict: [
          topology: :string,
          host: :string,
          port: :integer,
          magic: :integer,
          duration_seconds: :integer,
          oracle_host: :string,
          oracle_port: :integer,
          report: :string,
          quiet: :boolean
        ]
      )

    if invalid != [] do
      Mix.raise("invalid options: #{inspect(invalid)}")
    end

    soak_opts =
      [
        topology: opts[:topology] || "config/preprod-topology.json",
        host: opts[:host],
        port: opts[:port],
        network_magic: opts[:magic] || 1,
        duration_seconds: opts[:duration_seconds] || :infinity,
        oracle_host: opts[:oracle_host],
        oracle_port: opts[:oracle_port],
        report_path: opts[:report],
        quiet: opts[:quiet] || false
      ]
      |> Enum.reject(fn {_k, v} -> is_nil(v) end)

    {:ok, report} = Network.Soak.run(soak_opts)

    if opts[:report] do
      Mix.shell().info("wrote M2 soak report to #{opts[:report]}")
    else
      Mix.shell().info(JSON.encode!(report))
    end
  end
end
