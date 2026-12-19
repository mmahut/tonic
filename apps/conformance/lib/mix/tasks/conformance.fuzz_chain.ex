defmodule Mix.Tasks.Conformance.FuzzChain do
  use Mix.Task

  @shortdoc "Run Phase 2 dual-feed MockPeer block mutation and fork/rollback differential fuzzer"

  @impl Mix.Task
  def run(args) do
    {opts, _rest, invalid} =
      OptionParser.parse(args,
        strict: [
          seed: :integer,
          fork_steps: :integer,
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

    report = Conformance.DiffFuzz.ChainRunner.run(opts)

    if report.total_divergences > 0 do
      Mix.raise(
        "Phase 2 differential chain fuzzing found #{report.total_divergences} divergences"
      )
    end
  end
end
