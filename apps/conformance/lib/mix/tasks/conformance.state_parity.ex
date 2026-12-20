defmodule Mix.Tasks.Conformance.StateParity do
  use Mix.Task

  @shortdoc "Runs bit-for-bit N2C state parity diff against cardano-node"

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _rest, _invalid} =
      OptionParser.parse(args,
        strict: [
          network: :string,
          cnode_socket: :string,
          tonic_socket: :string,
          report_path: :string,
          utxo_mode: :string,
          sample_count: :integer,
          wait_sync_seconds: :integer,
          max_tip_retries: :integer,
          allow_behind: :boolean,
          tx_in: :keep,
          address: :keep
        ]
      )

    cnode_socket = opts[:cnode_socket] || Mix.raise("--cnode-socket is required")
    tonic_socket = opts[:tonic_socket] || Mix.raise("--tonic-socket is required")
    network = opts[:network] || "mainnet"

    utxo_mode =
      case opts[:utxo_mode] do
        "full" -> :full
        "sample" -> :sample
        "none" -> :none
        nil -> if(network == "mainnet", do: :sample, else: :full)
        other -> Mix.raise("Invalid --utxo-mode: #{inspect(other)}")
      end

    report_path =
      opts[:report_path] || "data/upstream-conformance/state_parity_#{network}_report.json"

    run_opts = [
      network: network,
      cnode_socket: cnode_socket,
      tonic_socket: tonic_socket,
      report_path: report_path,
      utxo_mode: utxo_mode,
      sample_count: opts[:sample_count] || 20,
      wait_sync_seconds: opts[:wait_sync_seconds] || 300,
      max_tip_retries: opts[:max_tip_retries] || 15,
      allow_behind: opts[:allow_behind] || false,
      tx_ins: Keyword.get_values(opts, :tx_in),
      addresses: Keyword.get_values(opts, :address)
    ]

    report = Conformance.StateParity.run(run_opts)

    if report["total_divergences"] > 0 do
      Mix.raise("state_parity failed with #{report["total_divergences"]} divergences")
    end
  end
end
