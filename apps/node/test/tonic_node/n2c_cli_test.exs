defmodule TonicNode.N2CCliTest do
  use ExUnit.Case, async: true

  alias TonicNode.{ChainDB, Config, DevnetGenesis}

  setup do
    tmp = Path.join(System.tmp_dir!(), "tonic-n2c-cli-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)
    %{tmp: tmp}
  end

  test "F5: cardano-cli queries stake-distribution, stake-pools, gov-state, and protocol-parameters against N2C server",
       %{tmp: tmp} do
    cli_bin = System.find_executable("cardano-cli")

    if cli_bin == nil do
      :ok
    else
      gen_dir = Path.join(tmp, "genesis")
      db_dir = Path.join(tmp, "db")
      sock_path = Path.join(tmp, "node.socket")
      File.mkdir_p!(gen_dir)

      pool_id = :binary.copy(<<0x11>>, 28)
      vrf_hash = :binary.copy(<<0x22>>, 32)
      reward_kh = :binary.copy(<<0x33>>, 28)
      del_kh = :binary.copy(<<0x44>>, 28)
      cc_kh = :binary.copy(<<0x55>>, 28)
      drep_kh = :binary.copy(<<0x66>>, 28)
      const_hash = :binary.copy(<<0x77>>, 32)

      pool_hex = Base.encode16(pool_id, case: :lower)
      del_hex = Base.encode16(del_kh, case: :lower)
      cc_hex = Base.encode16(cc_kh, case: :lower)
      drep_hex = Base.encode16(drep_kh, case: :lower)

      shelley = %{
        "activeSlotsCoeff" => 0.5,
        "epochLength" => 120,
        "networkId" => "Testnet",
        "networkMagic" => 42,
        "protocolParams" => %{
          "a0" => 0.3,
          "eMax" => 18,
          "keyDeposit" => 2_000_000,
          "maxBlockBodySize" => 90_112,
          "maxBlockHeaderSize" => 1_100,
          "maxTxSize" => 16_384,
          "minFeeA" => 44,
          "minFeeB" => 155_381,
          "minPoolCost" => 340_000_000,
          "nOpt" => 100,
          "poolDeposit" => 500_000_000,
          "protocolVersion" => %{"major" => 10, "minor" => 0},
          "rho" => 0.003,
          "tau" => 0.2
        },
        "securityParam" => 12,
        "slotLength" => 1,
        "slotsPerKESPeriod" => 30,
        "systemStart" => "2026-01-01T00:00:00Z",
        "initialFunds" => %{
          Base.encode16(<<0::4, 0::4, del_kh::binary, del_kh::binary>>, case: :lower) =>
            100_000_000_000,
          Base.encode16(<<0::4, 0::4, reward_kh::binary, reward_kh::binary>>, case: :lower) =>
            300_000_000_000
        },
        "staking" => %{
          "pools" => %{
            pool_hex => %{
              "vrf" => Base.encode16(vrf_hash, case: :lower),
              "pledge" => 0,
              "cost" => 340_000_000,
              "margin" => 0,
              "owners" => [],
              "accountAddress" => %{
                "credential" => %{"keyHash" => Base.encode16(reward_kh, case: :lower)}
              }
            }
          },
          "stake" => %{del_hex => pool_hex}
        }
      }

      v1_model = List.duplicate(100, 166)
      v2_model = List.duplicate(100, 175)
      v3_model = List.duplicate(100, 251)

      alonzo = %{
        "collateralPercentage" => 150,
        "lovelacePerUTxOWord" => 34_482,
        "maxCollateralInputs" => 3,
        "maxValueSize" => 5_000,
        "executionPrices" => %{"priceMemory" => 0.0577, "priceSteps" => 0.0000721},
        "maxTxExUnits" => %{"memory" => 14_000_000, "steps" => 10_000_000_000},
        "maxBlockExUnits" => %{"memory" => 62_000_000, "steps" => 20_000_000_000},
        "costModels" => %{"PlutusV1" => v1_model, "PlutusV2" => v2_model}
      }

      conway = %{
        "poolVotingThresholds" => %{
          "committeeNormal" => 0.51,
          "committeeNoConfidence" => 0.51,
          "hardForkInitiation" => 0.51,
          "motionNoConfidence" => 0.51,
          "ppSecurityGroup" => 0.51
        },
        "dRepVotingThresholds" => %{
          "motionNoConfidence" => 0.67,
          "committeeNormal" => 0.67,
          "committeeNoConfidence" => 0.6,
          "updateToConstitution" => 0.75,
          "hardForkInitiation" => 0.6,
          "ppNetworkGroup" => 0.67,
          "ppEconomicGroup" => 0.67,
          "ppTechnicalGroup" => 0.67,
          "ppGovGroup" => 0.75,
          "treasuryWithdrawal" => 0.67
        },
        "committeeMinSize" => 1,
        "committeeMaxTermLength" => 365,
        "govActionLifetime" => 30,
        "govActionDeposit" => 100_000_000_000,
        "dRepDeposit" => 500_000_000,
        "dRepActivity" => 20,
        "minFeeRefScriptCostPerByte" => 15,
        "plutusV3CostModel" => v3_model,
        "committee" => %{
          "members" => %{"keyHash-#{cc_hex}" => "__EXPIRY_TOKEN__"},
          "threshold" => %{"numerator" => 2, "denominator" => 3}
        },
        "constitution" => %{
          "anchor" => %{
            "url" => "ipfs://test-const",
            "dataHash" => Base.encode16(const_hash, case: :lower)
          }
        },
        "initialDReps" => %{
          "keyHash-#{drep_hex}" => %{"expiry" => 500, "deposit" => 500_000_000}
        },
        "delegs" => %{
          "keyHash-#{del_hex}" => %{"poolId" => pool_hex, "dRep" => "drep-keyHash-#{drep_hex}"}
        }
      }

      conway_raw =
        conway
        |> JSON.encode!()
        |> String.replace("\"__EXPIRY_TOKEN__\"", "1.8446744073709551615e19")

      File.write!(Path.join(gen_dir, "shelley-genesis.json"), JSON.encode!(shelley))
      File.write!(Path.join(gen_dir, "alonzo-genesis.json"), JSON.encode!(alonzo))
      File.write!(Path.join(gen_dir, "conway-genesis.json"), conway_raw)

      {:ok, gen} = DevnetGenesis.load(gen_dir)

      cfg = %Config{
        network: :devnet,
        network_magic: 42,
        network_id: 0,
        data_dir: db_dir,
        socket_path: sock_path,
        genesis_dir: gen_dir,
        genesis_config: %{
          system_start_ms: gen.clock.system_start_ms,
          network_magic: 42,
          network_id: 0,
          active_slot_coeff: gen.clock.active_slot_coeff,
          security_param: gen.clock.security_param,
          epoch_length: 120,
          slots_per_kes_period: gen.clock.slots_per_kes_period,
          max_kes_evolutions: gen.clock.max_kes_evolutions,
          slot_length_ms: 1_000,
          update_quorum: 5,
          max_lovelace_supply: gen.ledger_state.max_lovelace_supply,
          protocol_params: %{}
        },
        clock: gen.clock,
        era_history: Config.build_era_history(gen.clock),
        k: 12,
        rupd_offset: 60,
        validate_headers: false,
        peers: []
      }

      {:ok, db} =
        ChainDB.start_link(
          config: cfg,
          initial_ledger_state: gen.ledger_state,
          initial_pool_distrs: gen.pool_distrs
        )

      {:ok, mp} =
        Mempool.Server.start_link(
          clock: cfg.clock,
          network_id: cfg.network_id,
          era_history: cfg.era_history,
          utxo_lookup: fn tx_in -> ChainDB.get_utxo(db, tx_in) end
        )

      {:ok, _} =
        Mempool.Server.sync_with_tip(
          mp,
          :origin,
          ChainDB.ledger_state(db),
          fn tx_in -> ChainDB.get_utxo(db, tx_in) end
        )

      {:ok, n2c} =
        Network.N2C.Server.start_link(
          socket_path: sock_path,
          network_magic: 42,
          chain_provider: {ChainDB, db},
          state_provider: {ChainDB, db},
          mempool_provider: {Mempool.Server, mp}
        )

      {pools_out, 0} =
        System.cmd(
          cli_bin,
          [
            "query",
            "stake-pools",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path,
            "--output-json"
          ],
          stderr_to_stdout: true
        )

      assert {:ok, [pool_bech32]} = JSON.decode(pools_out)
      assert String.starts_with?(pool_bech32, "pool1")

      {dist_out, 0} =
        System.cmd(
          cli_bin,
          [
            "query",
            "stake-distribution",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path,
            "--output-json"
          ],
          stderr_to_stdout: true
        )

      assert {:ok, %{^pool_bech32 => %{"numerator" => 1, "denominator" => 4}}} =
               JSON.decode(dist_out)

      {gov_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "gov-state",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert {:ok, gov} = JSON.decode(gov_out)
      assert gov["constitution"]["anchor"]["url"] == "ipfs://test-const"

      assert String.contains?(gov_out, "1.8446744073709551615e19") or
               String.contains?(gov_out, "18446744073709551615")

      {const_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "constitution",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert {:ok, const_json} = JSON.decode(const_out)
      assert const_json["anchor"]["url"] == "ipfs://test-const"

      {cm_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "committee-state",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert {:ok, cm_json} = JSON.decode(cm_out)

      assert String.contains?(cm_out, "1.8446744073709551615e19") or
               String.contains?(cm_out, "18446744073709551615")

      assert cm_json["committee"]["keyHash-#{cc_hex}"]["status"] == "Active"

      {snap_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "stake-snapshot",
            "--all-stake-pools",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert {:ok, snap_json} = JSON.decode(snap_out)
      assert snap_json["total"]["stakeMark"] == 100_000_000_000
      assert snap_json["total"]["stakeSet"] == 100_000_000_000
      assert snap_json["total"]["stakeGo"] == 100_000_000_000

      {treasury_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "treasury",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert String.trim(treasury_out) == "0"

      {drep_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "drep-state",
            "--all-dreps",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert {:ok, [[%{"keyHash" => ^drep_hex}, %{"expiry" => 500}]]} = JSON.decode(drep_out)

      :sys.replace_state(db, fn st ->
        %{st | ledger_state: %{st.ledger_state | drep_dormant_epochs: 4, epoch: 5}}
      end)

      {drep_dormant_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "drep-state",
            "--all-dreps",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert {:ok, [[%{"keyHash" => ^drep_hex}, %{"expiry" => 504}]]} =
               JSON.decode(drep_dormant_out)

      :sys.replace_state(db, fn st ->
        %{st | ledger_state: %{st.ledger_state | drep_dormant_epochs: 4, epoch: 600}}
      end)

      {drep_expired_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "drep-state",
            "--all-dreps",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert {:ok, [[%{"keyHash" => ^drep_hex}, %{"expiry" => 500}]]} =
               JSON.decode(drep_expired_out)

      {pp_out, 0} =
        System.cmd(
          cli_bin,
          [
            "query",
            "protocol-parameters",
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path,
            "--output-json"
          ],
          stderr_to_stdout: true
        )

      assert {:ok, pp} = JSON.decode(pp_out)
      assert pp["dRepVotingThresholds"]["ppEconomicGroup"] == 0.67

      vkey_path = Path.join(tmp, "pay.vkey")
      skey_path = Path.join(tmp, "pay.skey")

      {_kg_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "address",
            "key-gen",
            "--verification-key-file",
            vkey_path,
            "--signing-key-file",
            skey_path
          ],
          stderr_to_stdout: true
        )

      {addr_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "address",
            "build",
            "--payment-verification-key-file",
            vkey_path,
            "--testnet-magic",
            "42"
          ],
          stderr_to_stdout: true
        )

      addr = String.trim(addr_out)
      tx_raw = Path.join(tmp, "bad.tx")

      {_build_out, 0} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "transaction",
            "build-raw",
            "--tx-in",
            "#{String.duplicate("00", 32)}#0",
            "--tx-out",
            "#{addr}+1000000",
            "--fee",
            "200000",
            "--out-file",
            tx_raw
          ],
          stderr_to_stdout: true
        )

      {submit_out, submit_code} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "transaction",
            "submit",
            "--tx-file",
            tx_raw,
            "--testnet-magic",
            "42",
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      assert submit_code != 0
      assert String.contains?(submit_out, "ConwayMempoolFailure")
      refute String.contains?(submit_out, "DeserialiseFailure")
      refute String.contains?(submit_out, "DecoderFailure")

      GenServer.stop(n2c)
      GenServer.stop(mp)
      GenServer.stop(db)
    end
  end
end
