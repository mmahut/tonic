defmodule Mix.Tasks.Conformance.FuzzDugite do
  use Mix.Task

  @shortdoc "Run Pi-style 3-node bidirectional forging & N2C/N2N Dugite attack cluster test"

  @impl Mix.Task
  def run(args) do
    {opts, _rest, invalid} =
      OptionParser.parse(args,
        strict: [
          seed: :integer,
          slot_length: :float,
          epoch_length: :integer,
          slots_per_kes_period: :integer,
          work_dir: :string,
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
    Application.ensure_all_started(:consensus)
    Application.ensure_all_started(:network)

    report = Conformance.DiffFuzz.DugiteCluster.run(opts)

    if report.total_divergences > 0 do
      Mix.raise(
        "3-node Dugite cluster test found #{report.total_divergences} divergences: #{inspect(report.divergences)}"
      )
    end
  end
end
