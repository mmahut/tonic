defmodule Mix.Tasks.Conformance.MempoolMirror do
  use Mix.Task

  alias Conformance.DiffFuzz.MempoolMirror

  @shortdoc "Live shadow-mempool differential tap between cardano-node and Tonic"

  @switches [
    network: :string,
    network_magic: :integer,
    cnode_socket: :string,
    tonic_socket: :string,
    duration_minutes: :integer,
    max_txs: :integer,
    mutate: :boolean,
    repro_dir: :string,
    report_path: :string,
    replay_volatile_dir: :string,
    replay_max_txs: :integer
  ]

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")
    run_opts = parse_run_opts(args)

    report =
      if run_opts[:replay_volatile_dir] do
        MempoolMirror.replay_volatile_dir(run_opts)
      else
        MempoolMirror.run(run_opts)
      end

    IO.puts("Report: #{run_opts[:report_path] || Path.expand("data/mempool-mirror/report.json")}")

    if report.total_divergences > 0 do
      Mix.raise("MempoolMirror found #{report.total_divergences} divergences")
    end
  end

  def parse_run_opts(args) do
    {opts, _rest, invalid} = OptionParser.parse(args, strict: @switches)

    if invalid != [] do
      Mix.raise("Invalid options: #{inspect(invalid)}")
    end

    cnode_socket = opts[:cnode_socket] || Mix.raise("--cnode-socket is required")
    tonic_socket = opts[:tonic_socket] || Mix.raise("--tonic-socket is required")

    [
      network: opts[:network] || "mainnet",
      cnode_socket: cnode_socket,
      tonic_socket: tonic_socket,
      duration_minutes: opts[:duration_minutes] || 15,
      mutate: Keyword.get(opts, :mutate, true)
    ]
    |> maybe_put(:network_magic, opts[:network_magic])
    |> maybe_put(:max_txs, normalize_max_txs(opts[:max_txs]))
    |> maybe_put(:repro_dir, opts[:repro_dir])
    |> maybe_put(:report_path, opts[:report_path])
    |> maybe_put(:replay_volatile_dir, opts[:replay_volatile_dir])
    |> maybe_put(:replay_max_txs, opts[:replay_max_txs])
  end

  defp normalize_max_txs(0), do: :infinity
  defp normalize_max_txs(val), do: val

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, val), do: Keyword.put(opts, key, val)
end
