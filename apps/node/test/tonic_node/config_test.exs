defmodule TonicNode.ConfigTest do
  use ExUnit.Case, async: true

  alias TonicNode.Config

  test "loads preprod config.json, shelley-genesis.json, and topology.json" do
    tmp = Path.join(System.tmp_dir!(), "tonic-cfg-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    shelley_path = Path.join(tmp, "shelley-genesis.json")
    config_path = Path.join(tmp, "config.json")
    topo_path = Path.join(tmp, "topology.json")

    File.write!(
      shelley_path,
      JSON.encode!(%{
        "networkMagic" => 1,
        "networkId" => "Testnet",
        "systemStart" => "2022-06-01T00:00:00Z",
        "securityParam" => 2160,
        "epochLength" => 432_000,
        "slotsPerKESPeriod" => 129_600,
        "maxKESEvolutions" => 62,
        "updateQuorum" => 5,
        "maxLovelaceSupply" => 45_000_000_000_000_000
      })
    )

    File.write!(
      config_path,
      JSON.encode!(%{
        "Protocol" => "Cardano",
        "ShelleyGenesisFile" => "shelley-genesis.json"
      })
    )

    File.write!(
      topo_path,
      JSON.encode!(%{
        "localRoots" => [
          %{"accessPoints" => [%{"address" => "127.0.0.1", "port" => 3001}], "trustable" => true}
        ]
      })
    )

    assert {:ok, cfg} =
             Config.load(
               config_path: config_path,
               topology_path: topo_path,
               data_dir: Path.join(tmp, "db"),
               socket_path: Path.join(tmp, "node.socket"),
               listen_port: 3002
             )

    assert cfg.network == :preprod
    assert cfg.network_magic == 1
    assert cfg.network_id == 0
    assert cfg.clock.network_magic == 1
    assert cfg.clock.security_param == 2160
    assert cfg.rupd_offset == 172_800
    assert length(cfg.peers) == 1
    assert hd(cfg.peers).host == "127.0.0.1"
    assert hd(cfg.peers).port == 3001
    assert hd(cfg.peers).trusted == true
    assert cfg.listen_port == 3002
  end

  test "shadow_forge defaults to loopback, rejects non-loopback hosts, allows preview forging, and forbids mainnet" do
    assert {:ok, cfg} =
             Config.load(
               network: :preview,
               shadow_forge: true,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert",
               listen_port: 3013
             )

    assert cfg.shadow_forge == true
    assert cfg.listen_host == {127, 0, 0, 1}
    assert :ok = Config.validate_config_forging(cfg)

    assert {:ok, str_cfg} =
             Config.load(
               network: :preview,
               shadow_forge: true,
               listen_host: "127.0.0.1",
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    assert str_cfg.listen_host == "127.0.0.1"

    assert {:error, :shadow_forge_requires_loopback_host} =
             Config.load(
               network: :preview,
               shadow_forge: true,
               listen_host: {0, 0, 0, 0}
             )

    assert {:error, :shadow_forge_requires_loopback_host} =
             Config.load(
               network: :preview,
               shadow_forge: true,
               listen_host: "0.0.0.0"
             )

    assert {:error, :mainnet_forging_forbidden} =
             Config.load(
               network: :mainnet,
               shadow_forge: true,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )
  end

  test "mainnet forging requires explicit allow_mainnet_forging opt-in and matching network magic/id" do
    assert {:error, :mainnet_forging_forbidden} =
             Config.load(
               network: :mainnet,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    assert {:error, :mainnet_forging_forbidden} =
             Config.load(
               network: :mainnet,
               allow_preview_forging: true,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    assert {:error, :mainnet_forging_forbidden} =
             Config.validate_forge_allowed(:mainnet, 1, 1, true, allow_mainnet_forging: true)

    assert {:ok, default_cfg} = Config.load([])
    assert default_cfg.producer_id == 66
    assert default_cfg.header_minor_version == 66

    assert {:ok, disabled_cfg} = Config.load(producer_id: 0)
    assert disabled_cfg.producer_id == 0
    assert disabled_cfg.header_minor_version == 0

    assert {:ok, cfg} =
             Config.load(
               network: :mainnet,
               allow_mainnet_forging: true,
               producer_id: 66,
               cip0203_payload: true,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    assert cfg.network == :mainnet
    assert cfg.network_magic == 764_824_073
    assert cfg.network_id == 1
    assert cfg.listen_host == {127, 0, 0, 1}
    assert cfg.allow_mainnet_forging == true
    assert cfg.header_minor_version == 264_514
    assert :ok = Config.validate_config_forging(cfg)
  end

  test "F11: devnet rupd_offset uses full 4k/f randomness stabilisation window" do
    tmp = Path.join(System.tmp_dir!(), "tonic-cfg-devnet-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    File.write!(
      Path.join(tmp, "shelley-genesis.json"),
      JSON.encode!(%{
        "networkMagic" => 42,
        "networkId" => "Testnet",
        "systemStart" => "2026-01-01T00:00:00Z",
        "activeSlotsCoeff" => 0.5,
        "securityParam" => 2,
        "epochLength" => 40,
        "slotLength" => 0.1
      })
    )

    assert {:ok, cfg} = Config.load(network: :devnet, genesis_dir: tmp)
    assert cfg.rupd_offset == 16
    assert cfg.rupd_offset == Consensus.SlotClock.randomness_stabilisation_window(cfg.clock, 0)

    assert {:ok, cfg_k} = Config.load(network: :devnet, genesis_dir: tmp, k: 3)
    assert cfg_k.rupd_offset == 24

    assert cfg_k.rupd_offset ==
             Consensus.SlotClock.randomness_stabilisation_window(cfg_k.clock, 0)
  end

  test "Config rejects invalid listen_host and unsafe no-validate-headers configurations" do
    assert {:error, {:invalid_listen_host, "999.999.999.999"}} =
             Config.load(network: :devnet, listen_host: "999.999.999.999")

    assert {:error, {:invalid_listen_host, 123}} =
             Config.load(network: :devnet, listen_host: 123)

    assert {:error, :header_validation_required_on_mainnet} =
             Config.load(network: :mainnet, validate_headers: false)

    assert {:error, :header_validation_required_for_public_forging} =
             Config.load(
               network: :preview,
               allow_preview_forging: true,
               validate_headers: false,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    assert {:ok, mainnet_cfg} = Config.load(network: :mainnet)
    assert :ok = Config.validate_config_forging(mainnet_cfg)

    assert {:error, :header_validation_required_on_mainnet} =
             Config.validate_config_forging(%{mainnet_cfg | validate_headers: false})

    assert_raise Mix.Error, ~r/--no-validate-headers/, fn ->
      Mix.Tasks.Node.Run.run(["--network", "mainnet", "--no-validate-headers"])
    end
  end

  test "TonicNode.CLI handles version, help, and error callbacks without halting when embedded" do
    assert is_binary(TonicNode.CLI.version()) and TonicNode.CLI.version() != ""

    out =
      ExUnit.CaptureIO.capture_io(fn ->
        assert :ok = TonicNode.CLI.main(["version"])
        assert :ok = TonicNode.CLI.main(["help"])
        assert :ok = TonicNode.CLI.main(["run", "--help"])
        assert :ok = TonicNode.CLI.main(["leader-schedule", "--help"])
      end)

    assert out =~ "tonic "
    assert out =~ "tonic run [options]"
    assert out =~ "tonic leader-schedule [options]"

    err_pid = self()

    TonicNode.CLI.run_node(["--network", "mainnet", "--no-validate-headers"],
      on_error: fn msg -> send(err_pid, {:cli_err, msg}) end
    )

    assert_receive {:cli_err, "--no-validate-headers is only allowed on devnet"}
  end

  test "sanchonet clock filters unstarted eras in era_history and loads v2 config envelope" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_sanchonet_cfg_#{System.unique_integer([:positive])}")

    File.mkdir_p!(tmp)

    shelley = %{
      "networkMagic" => 4,
      "networkId" => "Testnet",
      "systemStart" => "2023-06-15T00:30:00Z",
      "epochLength" => 86_400,
      "securityParam" => 432,
      "activeSlotsCoeff" => 0.05,
      "slotsPerKESPeriod" => 129_600,
      "maxKESEvolutions" => 62
    }

    File.write!(Path.join(tmp, "shelley-genesis.json"), JSON.encode!(shelley))

    v2_cfg = %{
      "Version" => 2,
      "Configuration" => %{
        "Protocol" => %{
          "ShelleyGenesisFile" => "shelley-genesis.json",
          "TestAlonzoHardForkAtEpoch" => 0
        },
        "Testing" => %{
          "ExperimentalHardForksEnabled" => true
        }
      }
    }

    cfg_path = Path.join(tmp, "config.json")
    File.write!(cfg_path, JSON.encode!(v2_cfg))

    on_exit(fn -> File.rm_rf!(tmp) end)

    assert {:ok, cfg} = Config.load(config_path: cfg_path, network: :sanchonet)
    assert cfg.clock.network_magic == 4
    assert cfg.config_json["TestAlonzoHardForkAtEpoch"] == 0
    assert cfg.config_json["ExperimentalHardForksEnabled"] == true
    assert length(cfg.era_history.eras) == 5
    assert Enum.all?(cfg.era_history.eras, &(&1.start_slot != nil))
  end

  test "loads cardano-node 11.2.4 v2 enveloped Network, Consensus, Storage, and HermodTracing sections" do
    tmp = Path.join(System.tmp_dir!(), "tonic-v2-11-2-4-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    shelley = %{
      "networkMagic" => 2,
      "networkId" => "Testnet",
      "systemStart" => "2022-10-25T00:00:00Z",
      "securityParam" => 432,
      "epochLength" => 86_400,
      "slotLength" => 1,
      "activeSlotsCoeff" => 0.05,
      "slotsPerKESPeriod" => 129_600,
      "maxKESEvolutions" => 62
    }

    File.write!(Path.join(tmp, "shelley-genesis.json"), JSON.encode!(shelley))

    v2_cfg = %{
      "$schema" =>
        "https://raw.githubusercontent.com/IntersectMBO/cardano-config/v2/schemas/config.schema.json",
      "Version" => 2,
      "MinNodeVersion" => "11.2.0",
      "Configuration" => %{
        "Consensus" => %{"ConsensusMode" => "GenesisMode"},
        "HermodTracing" => %{
          "TraceOptions" => %{"" => %{"severity" => "Notice"}}
        },
        "Network" => %{
          "PeerSharing" => true,
          "SyncTargetNumberOfActivePeers" => 7,
          "DeadlineTargetNumberOfActivePeers" => 9
        },
        "Protocol" => %{
          "ShelleyGenesisFile" => "shelley-genesis.json",
          "RequiresNetworkMagic" => "RequiresMagic"
        },
        "Storage" => %{
          "LedgerDB" => %{"Backend" => "V2InMemory"}
        }
      }
    }

    cfg_path = Path.join(tmp, "config.json")
    File.write!(cfg_path, JSON.encode!(v2_cfg))

    assert {:ok, cfg} = Config.load(config_path: cfg_path, network: :preview)
    assert cfg.network == :preview
    assert cfg.network_magic == 2
    assert cfg.peer_sharing == true
    assert cfg.target_dynamic_peers == 7
    assert cfg.config_json["ConsensusMode"] == "GenesisMode"
    assert cfg.config_json["LedgerDB"]["Backend"] == "V2InMemory"
    assert cfg.config_json["TraceOptions"][""]["severity"] == "Notice"
  end

  test "loads musashi config, dijkstra genesis, and leios params" do
    tmp = Path.join(System.tmp_dir!(), "tonic-musashi-cfg-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    shelley_path = Path.join(tmp, "shelley-genesis.json")
    dijkstra_path = Path.join(tmp, "dijkstra-genesis.json")
    config_path = Path.join(tmp, "config.json")

    File.write!(
      shelley_path,
      JSON.encode!(%{
        "networkMagic" => 164,
        "networkId" => "Testnet",
        "systemStart" => "2026-12-03T00:00:00Z",
        "securityParam" => 108,
        "epochLength" => 21_600,
        "slotsPerKESPeriod" => 129_600,
        "maxKESEvolutions" => 62
      })
    )

    File.write!(
      dijkstra_path,
      JSON.encode!(%{
        "leiosAnnouncementPeriodLength" => 1_000,
        "leiosVotePeriodLength" => 4_000,
        "leiosDiffusionPeriodLength" => 7_000,
        "leiosCommitteeSize" => 900,
        "leiosQuorumStakeThreshold" => 0.75,
        "maxEndorserBlockTxsSize" => 260_000,
        "maxEndorserBlockReferencesSize" => 40_000
      })
    )

    File.write!(
      config_path,
      JSON.encode!(%{
        "Protocol" => "Cardano",
        "ShelleyGenesisFile" => "shelley-genesis.json",
        "DijkstraGenesisFile" => "dijkstra-genesis.json"
      })
    )

    assert {:ok, cfg} = Config.load(config_path: config_path, data_dir: Path.join(tmp, "db"))
    assert cfg.network == :musashi
    assert cfg.network_magic == 164
    assert cfg.network_id == 0
    assert cfg.rupd_offset == 8_640
    assert cfg.leios_params.committee_size == 900
    assert cfg.leios_params.max_eb_txs_size == 260_000

    assert {:error, {:public_network_forging_forbidden, 164}} =
             Config.load(
               network: :musashi,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    assert {:ok, forge_cfg} =
             Config.load(
               network: :musashi,
               allow_musashi_forging: true,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    assert forge_cfg.network == :musashi
  end

  test "loads dijkstra v2 config, infers network, forbids forging for magic 6, and filters nil era" do
    tmp = Path.join(System.tmp_dir!(), "tonic-dijkstra-cfg-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    shelley_path = Path.join(tmp, "shelley-genesis.json")
    dijkstra_path = Path.join(tmp, "dijkstra-genesis.json")
    config_path = Path.join(tmp, "config.json")

    File.write!(
      shelley_path,
      JSON.encode!(%{
        "networkMagic" => 6,
        "networkId" => "Testnet",
        "systemStart" => "2026-10-18T00:00:00Z",
        "securityParam" => 432,
        "epochLength" => 86_400,
        "slotsPerKESPeriod" => 129_600,
        "maxKESEvolutions" => 62
      })
    )

    File.write!(
      dijkstra_path,
      JSON.encode!(%{
        "leiosCommitteeSize" => 900,
        "plutusV4CostModel" => [1, 2, 3]
      })
    )

    File.write!(
      config_path,
      JSON.encode!(%{
        "Version" => 2,
        "Configuration" => %{
          "Protocol" => %{
            "ShelleyGenesisFile" => "shelley-genesis.json"
          },
          "Testing" => %{
            "DijkstraGenesisFile" => "dijkstra-genesis.json"
          }
        }
      })
    )

    assert {:ok, cfg} = Config.load(config_path: config_path, data_dir: Path.join(tmp, "db"))
    assert cfg.network == :dijkstra
    assert cfg.network_magic == 6
    assert cfg.config_dir == tmp
    assert cfg.rupd_offset == 34_560
    assert cfg.leios_params.plutus_v4_cost_model == [1, 2, 3]
    assert length(cfg.era_history.eras) == 7
    assert Enum.all?(cfg.era_history.eras, &(&1.start_slot != nil))

    assert {:error, {:public_network_forging_forbidden, 6}} =
             Config.load(
               network: :dijkstra,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )
  end

  test "loads Format v5 preview config and enables dijkstra/leios from DijkstraGenesisFile" do
    tmp = Path.join(System.tmp_dir!(), "tonic-preview-v5-cfg-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    shelley_path = Path.join(tmp, "shelley-genesis.json")
    dijkstra_path = Path.join(tmp, "dijkstra-genesis.json")
    config_path = Path.join(tmp, "config.json")

    File.write!(
      shelley_path,
      JSON.encode!(%{
        "networkMagic" => 2,
        "networkId" => "Testnet",
        "systemStart" => "2022-10-25T00:00:00Z",
        "securityParam" => 432,
        "epochLength" => 86_400,
        "slotsPerKESPeriod" => 129_600,
        "maxKESEvolutions" => 62
      })
    )

    File.write!(
      dijkstra_path,
      JSON.encode!(%{
        "leiosCommitteeSize" => 600,
        "leiosQuorumStakeThreshold" => 0.75
      })
    )

    File.write!(
      config_path,
      JSON.encode!(%{
        "Version" => 5,
        "Configuration" => %{
          "Protocol" => %{
            "ShelleyGenesisFile" => "shelley-genesis.json",
            "DijkstraGenesisFile" => "dijkstra-genesis.json"
          }
        }
      })
    )

    assert {:ok, cfg} = Config.load(config_path: config_path, data_dir: Path.join(tmp, "db"))
    assert cfg.network == :preview
    assert cfg.network_magic == 2
    assert cfg.clock.max_major_pv == 12
    assert cfg.leios_params.committee_size == 600
    assert cfg.leios_params.quorum_threshold == 0.75
    assert Config.dijkstra_enabled?(cfg) == true
    assert length(cfg.era_history.eras) == 7
    assert Enum.all?(cfg.era_history.eras, &(&1.start_slot != nil))
  end

  test "Config.load treats missing DijkstraGenesisFile referenced by config as empty map" do
    tmp = Path.join(System.tmp_dir!(), "tonic_opt_dijk_#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    File.write!(
      Path.join(tmp, "shelley-genesis.json"),
      JSON.encode!(%{
        "networkMagic" => 4,
        "networkId" => "Testnet",
        "systemStart" => "2023-06-15T00:00:00Z",
        "activeSlotsCoeff" => 0.05,
        "securityParam" => 2160,
        "epochLength" => 86400,
        "slotLength" => 1.0
      })
    )

    config_path = Path.join(tmp, "config.json")

    File.write!(
      config_path,
      JSON.encode!(%{
        "Protocol" => "Cardano",
        "ShelleyGenesisFile" => "shelley-genesis.json",
        "DijkstraGenesisFile" => "dijkstra-genesis.json",
        "ExperimentalHardForksEnabled" => false
      })
    )

    assert {:ok, cfg} = Config.load(config_path: config_path, data_dir: Path.join(tmp, "db"))
    assert cfg.dijkstra_genesis == %{}
  end

  test "Config and ChainDB support empty static topology and auto-resolve custom devnet genesis filenames from config" do
    tmp = Path.join(System.tmp_dir!(), "tonic_devnet_cfg_auto_#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    del_kh = :binary.copy(<<0x44>>, 28) |> Base.encode16(case: :lower)

    File.write!(
      Path.join(tmp, "custom-shelley.json"),
      JSON.encode!(%{
        "networkMagic" => 1337,
        "networkId" => "Testnet",
        "systemStart" => "2026-01-01T00:00:00Z",
        "activeSlotsCoeff" => 0.5,
        "securityParam" => 12,
        "epochLength" => 120,
        "slotLength" => 1,
        "initialFunds" => %{
          Base.encode16(<<0::4, 0::4, :binary.copy(<<0x44>>, 28)::binary, :binary.copy(<<0x44>>, 28)::binary>>,
            case: :lower
          ) => 50_000_000_000
        },
        "staking" => %{"pools" => %{}, "stake" => %{}}
      })
    )

    File.write!(
      Path.join(tmp, "custom-conway.json"),
      JSON.encode!(%{
        "constitution" => %{
          "anchor" => %{
            "url" => "ipfs://custom-devnet",
            "dataHash" => Base.encode16(:binary.copy(<<0x11>>, 32), case: :lower)
          }
        },
        "dRepDeposit" => 500_000_000,
        "initialDReps" => %{
          "keyHash-#{del_kh}" => %{"expiry" => 99, "deposit" => 500_000_000}
        }
      })
    )

    topo_path = Path.join(tmp, "topology.json")

    File.write!(
      topo_path,
      JSON.encode!(%{
        "localRoots" => [],
        "publicRoots" => [],
        "useLedgerAfterSlot" => 0
      })
    )

    cfg_path = Path.join(tmp, "config.json")

    File.write!(
      cfg_path,
      JSON.encode!(%{
        "Protocol" => "Cardano",
        "ShelleyGenesisFile" => "custom-shelley.json",
        "ConwayGenesisFile" => "custom-conway.json"
      })
    )

    db_dir = Path.join(tmp, "db")

    assert {:ok, cfg} =
             Config.load(config_path: cfg_path, topology_path: topo_path, data_dir: db_dir)

    assert cfg.network == :devnet
    assert cfg.network_magic == 1337
    assert cfg.peers == []
    assert cfg.use_ledger_after_slot == 0
    assert cfg.genesis_dir == nil

    {:ok, db} = TonicNode.ChainDB.start_link(config: cfg)
    ls = TonicNode.ChainDB.ledger_state(db)
    assert {"ipfs://custom-devnet", _} = ls.constitution.anchor
    assert Map.has_key?(ls.dreps, {0, :binary.copy(<<0x44>>, 28)})

    addr_raw =
      <<0::4, 0::4, :binary.copy(<<0x44>>, 28)::binary, :binary.copy(<<0x44>>, 28)::binary>>

    assert {:ok, _} = TonicNode.ChainDB.get_utxo(db, {Crypto.blake2b_256(addr_raw), 0})
    GenServer.stop(db, :normal)
  end

  test "devnet_cnode_config sets TxSubmissionInitDelay 0 in Configuration.Network" do
    tmp = Path.join(System.tmp_dir!(), "tonic-devnet-cnode-cfg-#{System.unique_integer([:positive])}")
    genesis_dir = Path.join(tmp, "genesis")
    File.mkdir_p!(genesis_dir)
    on_exit(fn -> File.rm_rf!(tmp) end)

    byron_file = Path.join(genesis_dir, "byron-genesis.json")
    shelley_file = Path.join(genesis_dir, "shelley-genesis.json")
    alonzo_file = Path.join(genesis_dir, "alonzo-genesis.json")
    conway_file = Path.join(genesis_dir, "conway-genesis.json")

    File.write!(shelley_file, ~s({"networkMagic":42}))
    File.write!(alonzo_file, ~s({}))
    File.write!(conway_file, ~s({}))

    base = %{
      "Version" => 2,
      "Configuration" => %{
        "HermodTracing" => %{"TraceOptions" => %{"" => %{"severity" => "Notice"}}},
        "Storage" => %{}
      }
    }

    cli_bin = System.find_executable("cardano-cli")

    if cli_bin do
      preprod_byron =
        cli_bin
        |> Path.dirname()
        |> Path.join("../share/cardano-node/preprod/byron-genesis.json")
        |> Path.expand()

      if File.exists?(preprod_byron) do
        File.cp!(preprod_byron, byron_file)
        cfg = Config.devnet_cnode_config(base, genesis_dir, cli_bin: cli_bin)
        assert get_in(cfg, ["Configuration", "Network", "TxSubmissionInitDelay"]) == 0
        assert get_in(cfg, ["Configuration", "Network", "PeerSharing"]) == false
      end
    end
  end
end
