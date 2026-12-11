defmodule Mix.Tasks.Storage.FetchSnapshot do
  use Mix.Task

  alias Storage.Mithril

  @impl Mix.Task
  def run(args) do
    Mix.Task.run("app.start")

    {opts, _rest, invalid} =
      OptionParser.parse(args,
        strict: [
          network: :string,
          out: :string,
          aggregator: :string
        ]
      )

    if invalid != [] do
      Mix.raise("Invalid options: #{inspect(invalid)}")
    end

    network =
      case Keyword.get(opts, :network) do
        "mainnet" -> :mainnet
        "preview" -> :preview
        "preprod" -> :preprod
        other -> Mix.raise("Unsupported or missing --network: #{inspect(other)}")
      end

    out_root =
      Keyword.get_lazy(opts, :out, fn ->
        Path.join(["oracle", "data", Atom.to_string(network), "saved_snapshots"])
      end)

    fetch_opts =
      case Keyword.get(opts, :aggregator) do
        url when is_binary(url) and url != "" -> [aggregator_url: url]
        _ -> []
      end

    case Mithril.fetch_and_verify_ancillary(network, out_root, fetch_opts) do
      {:ok, dest_dir, _meta} ->
        IO.puts(dest_dir)

      {:error, reason} ->
        Mix.raise("Mithril snapshot verification failed: #{inspect(reason)}")
    end
  end
end
