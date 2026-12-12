defmodule Ledger.MixProject do
  use Mix.Project

  def project do
    [
      app: :ledger,
      version: "0.1.0",
      build_path: "../../_build",
      config_path: "../../config/config.exs",
      deps_path: "../../deps",
      lockfile: "../../mix.lock",
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: deps()
    ]
  end

  def application do
    [
      mod: {Ledger.Application, []},
      extra_applications: [:logger]
    ]
  end

  defp deps do
    [
      {:cbor, in_umbrella: true},
      {:codec, in_umbrella: true},
      {:consensus, in_umbrella: true},
      {:plutus, in_umbrella: true},
      {:storage, in_umbrella: true},
      {:tonic_crypto, in_umbrella: true}
    ]
  end
end
