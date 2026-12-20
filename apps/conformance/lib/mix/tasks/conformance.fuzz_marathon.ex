defmodule Mix.Tasks.Conformance.FuzzMarathon do
  use Mix.Task

  @shortdoc "Run continuous multi-hour rotating Plutus, Tx, Chain, and Enactment Soak differential fuzzing"

  @impl Mix.Task
  def run(args) do
    {opts, _rest, invalid} =
      OptionParser.parse(args,
        strict: [
          seed: :integer,
          duration_minutes: :integer,
          max_rounds: :integer,
          work_dir: :string,
          repro_bundle_dir: :string,
          plutus_iterations: :integer,
          chaos_iterations: :integer,
          semantic_iterations: :integer,
          fork_steps: :integer,
          soak_epochs: :integer,
          soak_epoch_length: :integer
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
    Application.ensure_all_started(:consensus)
    Application.ensure_all_started(:network)

    report = Conformance.DiffFuzz.MarathonRunner.run(opts)

    if report.total_divergences > 0 or report.status != "passed" do
      Mix.raise(
        "Fuzz marathon halted with #{report.total_divergences} divergences (repro=#{inspect(report.repro_bundle)})"
      )
    end
  end
end
