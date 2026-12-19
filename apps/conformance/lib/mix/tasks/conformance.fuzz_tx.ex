defmodule Mix.Tasks.Conformance.FuzzTx do
  use Mix.Task

  @shortdoc "Run live devnet differential transaction fuzzing against cardano-node"

  @impl Mix.Task
  def run(args) do
    {opts, _rest, invalid} =
      OptionParser.parse(args,
        strict: [
          seed: :integer,
          chaos_iterations: :integer,
          semantic_iterations: :integer,
          work_dir: :string,
          skip_live_phase: :boolean,
          keep_work_dir: :boolean
        ]
      )

    if invalid != [] do
      Mix.raise("Invalid options: #{inspect(invalid)}")
    end

    Mix.Task.run("compile")

    Application.ensure_all_started(:tonic_crypto)
    Application.ensure_all_started(:cbor)
    Application.ensure_all_started(:codec)
    Application.ensure_all_started(:plutus)
    Application.ensure_all_started(:ledger)
    Application.ensure_all_started(:network)

    report = Conformance.DiffFuzz.Runner.run(opts)

    if report.total_divergences > 0 do
      Mix.raise("Differential fuzzing found #{report.total_divergences} divergences")
    end
  end
end
