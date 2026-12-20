defmodule Mix.Tasks.Conformance.FuzzSoak do
  use Mix.Task

  @shortdoc "Run multi-epoch live cross-forging soak and N2C state parity verification"

  @impl Mix.Task
  def run(args) do
    {opts, _rest, invalid} =
      OptionParser.parse(args,
        strict: [
          seed: :integer,
          epochs: :integer,
          work_dir: :string,
          keep_work_dir: :boolean,
          slot_length: :float,
          epoch_length: :integer,
          security_param: :integer,
          slots_per_kes_period: :integer,
          enactment_mode: :boolean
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

    report = Conformance.DiffFuzz.SoakRunner.run(opts)

    if report.total_divergences > 0 or not report.invariants_passed? do
      Mix.raise(
        "Multi-epoch soak failed: total_divergences=#{report.total_divergences}, failed_invariants=#{inspect(report.failed_invariants)}"
      )
    end
  end
end
