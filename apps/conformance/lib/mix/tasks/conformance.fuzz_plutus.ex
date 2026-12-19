defmodule Mix.Tasks.Conformance.FuzzPlutus do
  use Mix.Task

  @shortdoc "Run Plutus UPLC/builtins CEK and budget boundary differential fuzzer against cardano-node"

  @impl Mix.Task
  def run(args) do
    {opts, _rest, invalid} =
      OptionParser.parse(args,
        strict: [
          seed: :integer,
          iterations: :integer,
          work_dir: :string,
          keep_work_dir: :boolean,
          skip_tight_budget: :boolean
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

    report = Conformance.DiffFuzz.PlutusFuzzer.run(opts)

    if report.total_divergences > 0 do
      Mix.raise("Plutus differential fuzzing found #{report.total_divergences} divergences")
    end
  end
end
