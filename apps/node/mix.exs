defmodule TonicNode.MixProject do
  use Mix.Project

  def project do
    [
      app: :node,
      version: "0.1.0",
      build_path: "../../_build",
      config_path: "../../config/config.exs",
      deps_path: "../../deps",
      lockfile: "../../mix.lock",
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      releases: releases()
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  def application do
    [
      extra_applications: [:logger],
      mod: {TonicNode.Application, []}
    ]
  end

  defp deps do
    [
      {:cbor, in_umbrella: true},
      {:codec, in_umbrella: true},
      {:consensus, in_umbrella: true},
      {:ledger, in_umbrella: true},
      {:mempool, in_umbrella: true},
      {:network, in_umbrella: true},
      {:plutus, in_umbrella: true},
      {:storage, in_umbrella: true},
      {:tonic_crypto, in_umbrella: true}
    ]
  end

  defp releases do
    [
      tonic: [
        applications: [
          runtime_tools: :permanent,
          node: :permanent
        ],
        include_executables_for: [:unix],
        include_erts: true,
        strip_beams: true
      ]
    ]
  end
end
