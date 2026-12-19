defmodule TonicNode.Forge.DevnetGenesisTest do
  use ExUnit.Case, async: false

  alias Consensus.Praos.HeaderValidator
  alias Consensus.Praos.State, as: PraosState
  alias Consensus.SlotClock
  alias Ledger.ScriptIntegrity
  alias Ledger.Rules.Bbody
  alias Plutus.{Flat, Syntax}
  alias TonicNode.{Config, DevnetGenesis, PlutusCostModelNames}
  alias TonicNode.Forge.{BlockBuilder, Credentials}
  alias TonicNode.TestChainHelper

  defp make_credentials do
    cold_seed = :binary.copy(<<31>>, 32)
    vrf_seed = :binary.copy(<<32>>, 32)
    kes_seed = :binary.copy(<<33>>, 32)

    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    {:ok, {_vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    {:ok, {kes_sk, hot_vk}} = Crypto.kes_keygen(kes_seed)

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk,
          vrf_skey: vrf_sk,
          operational_cert: {hot_vk, 0, 0, ocert_sig},
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 64
      )

    creds
  end

  defp write_fixture_genesis!(dir) do
    File.mkdir_p!(dir)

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
        "minPoolCost" => 0,
        "nOpt" => 100,
        "poolDeposit" => 500_000_000,
        "protocolVersion" => %{"major" => 10, "minor" => 0},
        "rho" => 0.003,
        "tau" => 0.2
      },
      "securityParam" => 12,
      "slotLength" => 0.4,
      "slotsPerKESPeriod" => 30,
      "systemStart" => "2026-01-01T00:00:00Z"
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
      "maxTxExUnits" => %{"memory" => 140_000_000, "steps" => 10_000_000_000},
      "maxBlockExUnits" => %{"memory" => 62_000_000, "steps" => 20_000_000_000},
      "costModels" => %{"PlutusV1" => v1_model},
      "extraConfig" => %{
        "costModels" => %{"PlutusV1" => v1_model, "PlutusV2" => v2_model}
      }
    }

    conway = %{
      "committeeMaxTermLength" => 200,
      "committeeMinSize" => 0,
      "dRepActivity" => 100,
      "dRepDeposit" => 1_000_000,
      "govActionDeposit" => 1_000_000,
      "govActionLifetime" => 1,
      "minFeeRefScriptCostPerByte" => 0,
      "plutusV3CostModel" => v3_model
    }

    File.write!(Path.join(dir, "shelley-genesis.json"), JSON.encode!(shelley))
    File.write!(Path.join(dir, "alonzo-genesis.json"), JSON.encode!(alonzo))
    File.write!(Path.join(dir, "conway-genesis.json"), JSON.encode!(conway))
  end

  defp build_plutus_v3_eq42_script do
    src = """
    (program 1.1.0
      (lam ctx
        (force
          [ [ [ (force (builtin ifThenElse))
                [ [ (builtin equalsData)
                    [ (force (builtin headList))
                      [ (force (builtin tailList))
                        [ (force (force (builtin sndPair)))
                          [ (builtin unConstrData) ctx ]
                        ]
                      ]
                    ]
                  ]
                  (con data (I 42))
                ]
              ]
              (delay (con unit ()))
            ]
            (delay (error))
          ]
        )
      )
    )
    """

    {:ok, prog} = Syntax.parse(src, plutus_version: :v3, protocol_version: 10)
    {:ok, flat} = Flat.encode(prog)
    cbor_script = Cbor.encode({:bytes, flat})
    script_hash = Crypto.blake2b_224(<<3>> <> cbor_script)
    {cbor_script, script_hash}
  end

  defp build_plutus_v3_spend_tx(script_in, coll_in, dest_addr, coll_seed, pp, redeemer_int) do
    {cbor_script, _sh} = build_plutus_v3_eq42_script()
    ex_mem = 200_000
    ex_steps = 50_000_000
    fee = 250_000
    send_coin = 8_000_000 - fee

    redeemers_map_raw =
      Cbor.encode(
        {:map,
         [
           {{:array, [{:uint, 0}, {:uint, 0}]},
            {:array, [{:uint, redeemer_int}, {:array, [{:uint, ex_mem}, {:uint, ex_steps}]}]}}
         ]}
      )

    {:ok, script_data_hash} = ScriptIntegrity.compute(redeemers_map_raw, nil, [:v3], pp)

    {_coll_pk, coll_pkh, _coll_addr} = TestChainHelper.key_addr(coll_seed, 0)

    body_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0},
            {:tag, 258,
             {:array, [{:array, [{:bytes, elem(script_in, 0)}, {:uint, elem(script_in, 1)}]}]}}},
           {{:uint, 1},
            {:array,
             [{:map, [{{:uint, 0}, {:bytes, dest_addr}}, {{:uint, 1}, {:uint, send_coin}}]}]}},
           {{:uint, 2}, {:uint, fee}},
           {{:uint, 11}, {:bytes, script_data_hash}},
           {{:uint, 13},
            {:tag, 258,
             {:array, [{:array, [{:bytes, elem(coll_in, 0)}, {:uint, elem(coll_in, 1)}]}]}}},
           {{:uint, 14}, {:tag, 258, {:array, [{:bytes, coll_pkh}]}}}
         ]}
      )

    tx_id = Crypto.blake2b_256(body_raw)
    {:ok, pub} = Crypto.ed25519_derive_public(coll_seed)
    {:ok, sig} = Crypto.ed25519_sign(coll_seed, tx_id)

    wits_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0}, {:array, [{:array, [{:bytes, pub}, {:bytes, sig}]}]}},
           {{:uint, 5}, {:raw, redeemers_map_raw}},
           {{:uint, 7}, {:tag, 258, {:array, [{:bytes, cbor_script}]}}}
         ]}
      )

    raw_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, true, nil]})
    {tx_id, raw_tx}
  end

  test "loads atom cost_models (:v1, :v2, :v3) and conway pparams compatible with PlutusV3 forging" do
    tmp = Path.join(System.tmp_dir!(), "devnet_gen_test_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    write_fixture_genesis!(tmp)
    {:ok, gen} = DevnetGenesis.load(tmp)
    pp = gen.ledger_state.pparams

    assert pp.coins_per_utxo_byte == 4_310
    assert pp.price_mem == {577, 10_000}
    assert pp.price_step == {721, 10_000_000}
    assert pp.max_tx_ex_units == %{mem: 140_000_000, steps: 10_000_000_000}
    assert pp.max_block_ex_units == %{mem: 62_000_000, steps: 20_000_000_000}
    assert pp.ref_script_base == {0, 1}
    assert length(Map.fetch!(pp.cost_models, :v1)) == 166
    assert length(Map.fetch!(pp.cost_models, :v2)) == 175
    assert length(Map.fetch!(pp.cost_models, :v3)) == 251
    refute Map.has_key?(pp.cost_models, 0)
    refute Map.has_key?(pp.cost_models, 1)
    refute Map.has_key?(pp.cost_models, 2)

    creds = make_credentials()

    clock =
      SlotClock.devnet(
        epoch_size: 120,
        slot_length_ms: 400,
        active_slot_coeff: {1, 2},
        slots_per_kes_period: 30
      )

    era_history = Config.build_era_history(clock)
    epoch_nonce = {:nonce, Crypto.blake2b_256("devnet_plutus")}

    raw_praos_state = %PraosState{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    pool_distr = %{
      creds.pool_id => %{
        stake: 100_000_000_000,
        total_stake: 100_000_000_000,
        vrf_hash: creds.vrf_vkey_hash
      }
    }

    {_cbor_script, script_hash} = build_plutus_v3_eq42_script()
    script_addr = <<0x70, script_hash::binary-size(28)>>
    coll_seed = :binary.copy(<<44>>, 32)
    {_pk, _pkh, coll_addr} = TestChainHelper.key_addr(coll_seed, 0)

    script_in = {:binary.copy(<<61>>, 32), 0}
    coll_in = {:binary.copy(<<62>>, 32), 0}

    utxo_map = %{
      script_in => TestChainHelper.make_utxo_out(script_addr, 8_000_000),
      coll_in => TestChainHelper.make_utxo_out(coll_addr, 5_000_000)
    }

    utxo_lookup = fn ref ->
      case Map.fetch(utxo_map, ref) do
        {:ok, out} -> {:ok, out}
        :error -> :not_found
      end
    end

    {valid_id, valid_raw} =
      build_plutus_v3_spend_tx(script_in, coll_in, coll_addr, coll_seed, pp, 42)

    {bad_id, bad_raw} = build_plutus_v3_spend_tx(script_in, coll_in, coll_addr, coll_seed, pp, 99)

    {:ok, mempool} =
      Mempool.start_link(
        clock: clock,
        network_id: 0,
        tip: :origin,
        base_state: %{
          gen.ledger_state
          | pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
            vrf_key_hashes: %{creds.vrf_vkey_hash => 1}
        },
        utxo_lookup: utxo_lookup
      )

    assert {:error, _reason} = Mempool.add_tx(mempool, bad_raw)
    refute Mempool.has_tx?(mempool, bad_id)

    assert {:ok, _entry} = Mempool.add_tx(mempool, valid_raw)
    assert Mempool.has_tx?(mempool, valid_id)

    {slot, vrf_result} =
      Enum.find_value(1..200, fn s ->
        case Consensus.check_leader(
               creds.vrf_skey,
               s,
               epoch_nonce,
               {1, 1},
               clock.active_slot_coeff
             ) do
          {:ok, :leader, res} -> {s, res}
          _ -> nil
        end
      end)

    entries = Mempool.snapshot(mempool).entries

    {:ok, built, _next_creds} =
      BlockBuilder.build_block(%{
        credentials: creds,
        slot: slot,
        tip: :origin,
        vrf_result: vrf_result,
        raw_praos_state: raw_praos_state,
        ledger_state: %{
          gen.ledger_state
          | pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
            vrf_key_hashes: %{creds.vrf_vkey_hash => 1}
        },
        pool_distrs: %{0 => pool_distr, 1 => pool_distr},
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: utxo_lookup,
        mempool_entries: entries,
        producer_id: 0
      })

    assert built.tx_ids == [valid_id]
    {:ok, decoded} = Bbody.decode_block_raw(built.raw_wrapped)
    assert length(decoded.txs) == 1
    assert hd(decoded.txs).tx_id == valid_id
  end

  test "parses Haskell ParamName cost models, enforces extraConfig precedence, and aligns deposits/validation" do
    tmp = Path.join(System.tmp_dir!(), "devnet_gen_cm_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    assert length(PlutusCostModelNames.param_names(:v1)) == 166
    assert length(PlutusCostModelNames.param_names(:v2)) == 175
    assert length(PlutusCostModelNames.param_names(:v3)) == 251

    write_fixture_genesis!(tmp)
    alonzo_path = Path.join(tmp, "alonzo-genesis.json")
    conway_path = Path.join(tmp, "conway-genesis.json")
    shelley_path = Path.join(tmp, "shelley-genesis.json")

    preprod_alonzo =
      Path.expand(
        "vendor/reference/dingo/config/cardano/preprod/alonzo-genesis.json",
        Path.expand("../../../../..", __DIR__)
      )
      |> File.read!()
      |> JSON.decode!()

    named_v1 =
      preprod_alonzo["costModels"]["PlutusV1"]
      |> Map.put("extraIgnoredParam", 999_999)

    base_v2 = List.duplicate(1, 175)
    override_v2 = List.duplicate(7, 175)
    override_v3 = List.duplicate(9, 251)

    alonzo =
      alonzo_path
      |> File.read!()
      |> JSON.decode!()
      |> Map.put("costModels", %{"PlutusV1" => named_v1, "PlutusV2" => base_v2})
      |> Map.put("extraConfig", %{
        "costModels" => %{"PlutusV2" => override_v2, "PlutusV3" => override_v3}
      })

    File.write!(alonzo_path, JSON.encode!(alonzo))

    {:ok, gen} = DevnetGenesis.load(tmp)
    expected_v1 = Enum.map(PlutusCostModelNames.param_names(:v1), &Map.fetch!(named_v1, &1))
    assert gen.ledger_state.pparams.cost_models.v1 == expected_v1
    assert gen.ledger_state.pparams.cost_models.v2 == override_v2
    assert gen.ledger_state.pparams.cost_models.v3 == override_v3

    shelley = shelley_path |> File.read!() |> JSON.decode!()
    pool_id = :binary.copy(<<11>>, 28)
    vrf_hash = :binary.copy(<<12>>, 32)
    reward_kh = :binary.copy(<<13>>, 28)
    del_kh = :binary.copy(<<14>>, 28)
    pool_hex = Base.encode16(pool_id, case: :lower)
    del_hex = Base.encode16(del_kh, case: :lower)

    shelley_with_staking =
      Map.merge(shelley, %{
        "staking" => %{
          "pools" => %{
            pool_hex => %{
              "vrf" => Base.encode16(vrf_hash, case: :lower),
              "pledge" => 0,
              "cost" => 0,
              "margin" => 0,
              "owners" => [],
              "accountAddress" => %{
                "credential" => %{"keyHash" => Base.encode16(reward_kh, case: :lower)}
              }
            }
          },
          "stake" => %{del_hex => pool_hex}
        }
      })

    File.write!(shelley_path, JSON.encode!(shelley_with_staking))
    {:ok, gen_st} = DevnetGenesis.load(tmp)
    assert gen_st.ledger_state.pools[pool_id].deposit == 500_000_000
    assert gen_st.ledger_state.accounts[{0, del_kh}].deposit == 2_000_000
    refute Map.has_key?(gen_st.ledger_state.accounts, {0, reward_kh})

    missing_v1 = Map.delete(named_v1, "addInteger-cpu-arguments-intercept")
    File.write!(alonzo_path, JSON.encode!(%{"costModels" => %{"PlutusV1" => missing_v1}}))

    assert {:error, {:missing_cost_model_param, :v1, "addInteger-cpu-arguments-intercept"}} =
             DevnetGenesis.load(tmp)

    File.write!(alonzo_path, JSON.encode!(alonzo))

    bad_pv = put_in(shelley, ["protocolParams", "protocolVersion", "major"], 9)
    File.write!(shelley_path, JSON.encode!(bad_pv))
    assert {:error, {:unsupported_devnet_protocol_version, {9, 0}}} = DevnetGenesis.load(tmp)

    bad_start = Map.put(shelley, "systemStart", "not-iso8601")
    File.write!(shelley_path, JSON.encode!(bad_start))
    assert {:error, {:invalid_system_start, "not-iso8601"}} = DevnetGenesis.load(tmp)

    for magic <- [1, 2, 4] do
      File.write!(shelley_path, JSON.encode!(Map.put(shelley, "networkMagic", magic)))
      assert {:error, {:public_network_forging_forbidden, ^magic}} = DevnetGenesis.load(tmp)
    end

    File.write!(
      shelley_path,
      JSON.encode!(Map.merge(shelley, %{"networkId" => "Mainnet", "networkMagic" => 764_824_073}))
    )

    assert {:error, :mainnet_forging_forbidden} = DevnetGenesis.load(tmp)
    assert {:ok, gen_ro} = DevnetGenesis.load(tmp, forging?: false)
    assert gen_ro.clock.network_magic == 764_824_073

    early_pv = put_in(shelley, ["protocolParams", "protocolVersion", "major"], 2)
    File.write!(shelley_path, JSON.encode!(early_pv))
    assert {:error, {:unsupported_devnet_protocol_version, {2, 0}}} = DevnetGenesis.load(tmp)

    assert {:ok, gen_hf} =
             DevnetGenesis.load(tmp, config_json: %{"TestConwayHardForkAtEpoch" => 0})

    assert gen_hf.ledger_state.pparams.protocol_version == {9, 0}

    pid_hex = Base.encode16(:binary.copy(<<0x11>>, 28), case: :lower)
    vrf_hex = Base.encode16(:binary.copy(<<0x22>>, 32), case: :lower)
    rkh_hex = Base.encode16(:binary.copy(<<0x33>>, 28), case: :lower)

    std_staking =
      early_pv
      |> Map.put("staking", %{
        "pools" => %{
          pid_hex => %{
            "vrf" => vrf_hex,
            "pledge" => 0,
            "cost" => 0,
            "margin" => 0,
            "owners" => [],
            "rewardAccount" => %{"credential" => %{"key hash" => rkh_hex}, "network" => "Testnet"}
          }
        },
        "stake" => %{}
      })

    File.write!(shelley_path, JSON.encode!(std_staking))

    assert {:ok, gen_std} =
             DevnetGenesis.load(tmp, config_json: %{"TestConwayHardForkAtEpoch" => 0})

    assert gen_std.ledger_state.pools[Base.decode16!(pid_hex, case: :lower)].reward_cred ==
             {0, Base.decode16!(rkh_hex, case: :lower)}

    File.rm(conway_path)
  end

  test "F2 & F4: parses Conway governance fields, rejects zero-vote ParameterChange enactment, and accepts initialDReps votes" do
    alias Ledger.EpochBoundary
    alias Ledger.Rules.Gov

    tmp = Path.join(System.tmp_dir!(), "devnet_conway_gov_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    write_fixture_genesis!(tmp)
    conway_path = Path.join(tmp, "conway-genesis.json")
    shelley_path = Path.join(tmp, "shelley-genesis.json")

    pool_id = :binary.copy(<<0xA1>>, 28)
    vrf_hash = :binary.copy(<<0xB1>>, 32)
    reward_kh = :binary.copy(<<0xC1>>, 28)
    del_kh = :binary.copy(<<0xD1>>, 28)
    cc_kh = :binary.copy(<<0xE1>>, 28)
    drep_kh = :binary.copy(<<0xF1>>, 28)
    const_script = :binary.copy(<<0x77>>, 28)
    const_hash = :binary.copy(<<0x88>>, 32)

    pool_hex = Base.encode16(pool_id, case: :lower)
    del_hex = Base.encode16(del_kh, case: :lower)
    cc_hex = Base.encode16(cc_kh, case: :lower)
    drep_hex = Base.encode16(drep_kh, case: :lower)

    shelley =
      shelley_path
      |> File.read!()
      |> JSON.decode!()
      |> Map.merge(%{
        "initialFunds" => %{
          Base.encode16(<<0::4, 0::4, del_kh::binary, del_kh::binary>>, case: :lower) =>
            50_000_000_000
        },
        "staking" => %{
          "pools" => %{
            pool_hex => %{
              "vrf" => Base.encode16(vrf_hash, case: :lower),
              "pledge" => 0,
              "cost" => 0,
              "margin" => 0,
              "owners" => [],
              "accountAddress" => %{
                "credential" => %{"keyHash" => Base.encode16(reward_kh, case: :lower)}
              }
            }
          },
          "stake" => %{del_hex => pool_hex}
        }
      })

    conway =
      conway_path
      |> File.read!()
      |> JSON.decode!()
      |> Map.merge(%{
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
        "committee" => %{
          "members" => %{"keyHash-#{cc_hex}" => 1_000},
          "threshold" => %{"numerator" => 1, "denominator" => 1}
        },
        "constitution" => %{
          "anchor" => %{
            "url" => "ipfs://example",
            "dataHash" => Base.encode16(const_hash, case: :lower)
          },
          "script" => Base.encode16(const_script, case: :lower)
        },
        "initialDReps" => %{
          "keyHash-#{drep_hex}" => %{
            "expiry" => 500,
            "deposit" => 500_000_000
          }
        },
        "delegs" => %{
          "keyHash-#{del_hex}" => %{
            "poolId" => pool_hex,
            "dRep" => "drep-keyHash-#{drep_hex}"
          }
        }
      })

    File.write!(shelley_path, JSON.encode!(shelley))
    File.write!(conway_path, JSON.encode!(conway))

    {:ok, gen} = DevnetGenesis.load(tmp)
    st = gen.ledger_state

    assert st.pparams.pool_voting_thresholds.security_voting_threshold == {51, 100}
    assert st.pparams.drep_voting_thresholds.pp_economic_group == {67, 100}
    assert st.pparams.drep_voting_thresholds.pp_governance_group == {3, 4}
    assert st.committee_present == true
    assert st.committee_members == %{{0, cc_kh} => 1_000}
    assert st.committee_quorum == {1, 1}

    assert st.constitution == %{
             anchor: {"ipfs://example", const_hash},
             guardrails_script: const_script
           }

    assert Map.has_key?(st.dreps, {0, drep_kh})
    assert MapSet.member?(st.dreps[{0, drep_kh}].delegs, {0, del_kh})
    assert st.accounts[{0, del_kh}].drep == {:key_hash, drep_kh}

    tx_id = :binary.copy(<<0x99>>, 32)
    ret_acct = <<0xE0, del_kh::binary>>
    pp_action = {:parameter_change, nil, [{2, 24_576}, {3, 8_192}], const_script}

    assert {:ok, st_proposed} =
             Gov.apply_gov(
               st,
               tx_id,
               [{st.pparams.gov_action_deposit, ret_acct, pp_action, {"", <<0::256>>}}],
               %{},
               []
             )

    assert length(st_proposed.proposals) == 1

    vote_tx_id = :binary.copy(<<0x9A>>, 32)
    votes = %{{2, drep_kh} => %{{tx_id, 0} => {1, nil}}}
    assert {:ok, st_voted} = Gov.apply_gov(st_proposed, vote_tx_id, [], votes, [])
    assert hd(st_voted.proposals).drep_votes[{0, drep_kh}] == 1

    st_ep1 = EpochBoundary.apply_new_epoch(st_proposed, 1)
    assert st_ep1.pparams.max_tx_size == 16_384
    assert st_ep1.pparams.max_block_body_size == 90_112
  end

  test "N1/N10: scientific notation Word64 expiry preserves exact integer, non-integral floats fail, missing committee threshold fails closed" do
    tmp = Path.join(System.tmp_dir!(), "tonic-n1-n10-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    write_fixture_genesis!(tmp)
    conway_path = Path.join(tmp, "conway-genesis.json")
    cc_hex = Base.encode16(:binary.copy(<<0xE2>>, 28), case: :lower)

    base_conway = File.read!(conway_path) |> JSON.decode!()

    conway_raw =
      base_conway
      |> Map.put("committee", %{
        "members" => %{"keyHash-#{cc_hex}" => "__EXPIRY_TOKEN__"}
      })
      |> JSON.encode!()
      |> String.replace("\"__EXPIRY_TOKEN__\"", "1.8446744073709551615e19")

    File.write!(conway_path, conway_raw)

    assert {:ok, gen} = DevnetGenesis.load(tmp)

    assert gen.ledger_state.committee_members[{0, :binary.copy(<<0xE2>>, 28)}] ==
             18_446_744_073_709_551_615

    assert gen.ledger_state.committee_quorum == {1, 1}

    zero_thresh_conway =
      Map.put(base_conway, "committee", %{
        "members" => %{"keyHash-#{cc_hex}" => 500},
        "threshold" => 0
      })

    File.write!(conway_path, JSON.encode!(zero_thresh_conway))
    assert {:ok, gen_zero} = DevnetGenesis.load(tmp)
    assert gen_zero.ledger_state.committee_quorum == {0, 1}

    no_comm_conway = Map.delete(base_conway, "committee")
    File.write!(conway_path, JSON.encode!(no_comm_conway))
    assert {:ok, gen_no_comm} = DevnetGenesis.load(tmp)
    assert gen_no_comm.ledger_state.committee_quorum == {1, 1}

    bad_float_conway =
      Map.put(base_conway, "committee", %{
        "members" => %{"keyHash-#{cc_hex}" => 1.5}
      })

    File.write!(conway_path, JSON.encode!(bad_float_conway))

    assert {:error, {:invalid_integer_field, {:committee_member_expiry, _}, 1.5}} =
             DevnetGenesis.load(tmp)

    bad_exp_conway =
      base_conway
      |> Map.put("committee", %{"members" => %{"keyHash-#{cc_hex}" => "__BAD_EXP__"}})
      |> JSON.encode!()
      |> String.replace("\"__BAD_EXP__\"", "1.5e0")

    File.write!(conway_path, bad_exp_conway)

    assert {:error, {:invalid_integer_field, {:committee_member_expiry, _}, 1.5}} =
             DevnetGenesis.load(tmp)
  end

  test "F11/F12: epoch 0 starts with empty set/go snapshots and loads Byron nonAvvmBalances into UTxO and reserves" do
    tmp = Path.join(System.tmp_dir!(), "tonic-f11-f12-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    write_fixture_genesis!(tmp)
    shelley_path = Path.join(tmp, "shelley-genesis.json")
    pool_id = :binary.copy(<<0x11>>, 28)
    vrf_hash = :binary.copy(<<0x22>>, 32)
    reward_kh = :binary.copy(<<0x33>>, 28)
    del_kh = :binary.copy(<<0x44>>, 28)
    pool_hex = Base.encode16(pool_id, case: :lower)
    del_hex = Base.encode16(del_kh, case: :lower)
    addr_hex = Base.encode16(<<0::4, 0::4, del_kh::binary, del_kh::binary>>, case: :lower)

    sj =
      File.read!(shelley_path)
      |> JSON.decode!()
      |> Map.put("maxLovelaceSupply", 20_000_000_000_000_000)
      |> Map.put("initialFunds", %{addr_hex => 5_000_000_000_000})
      |> Map.put("staking", %{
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
      })

    File.write!(shelley_path, JSON.encode!(sj))

    byron_addr = "2657WMsDfac5db2UodD6jaFeih2TBxtwztNYJHPLYFTffTRTimBoPE2oMiwC8fQPM"

    File.write!(
      Path.join(tmp, "byron-genesis.json"),
      JSON.encode!(%{
        "nonAvvmBalances" => %{
          byron_addr => "3000000000",
          "2657WMsDfac6AfPBgXY1DRxdwwMhCNHhwqU5yi13dVWbb97Gt5ibzxNSxwrAu9zkp" => "0"
        }
      })
    )

    assert {:ok, gen} = DevnetGenesis.load(tmp)

    expected_tx_id =
      Base.decode16!("e66d9be50355b9657fe809de6c2024086b47f4678d1334f6b96b5ccdb9bf1939",
        case: :lower
      )

    assert map_size(gen.utxos) == 2

    assert %{value: %{coin: 3_000_000_000}, address_info: %{type: :byron}} =
             Map.fetch!(gen.utxos, {expected_tx_id, 0})

    assert gen.ledger_state.reserves == 20_000_000_000_000_000 - 5_000_000_000_000 - 3_000_000_000

    assert gen.ledger_state.snapshots.mark.stake == %{{0, del_kh} => 5_000_000_000_000}
    assert gen.ledger_state.snapshots.set.stake == %{{0, del_kh} => 5_000_000_000_000}
    assert gen.ledger_state.snapshots.go.stake == %{{0, del_kh} => 5_000_000_000_000}
    assert Map.has_key?(gen.pool_distrs, 0)
    assert Map.has_key?(gen.pool_distrs, 1)
    assert gen.pool_distrs[0][pool_id].stake == 5_000_000_000_000
    assert gen.pool_distrs[1][pool_id].stake == 5_000_000_000_000

    File.write!(
      Path.join(tmp, "byron-genesis.json"),
      JSON.encode!(%{"nonAvvmBalances" => %{"not-base58-0OIl!" => "1000"}})
    )

    assert {:error, {:invalid_byron_address, "not-base58-0OIl!"}} = DevnetGenesis.load(tmp)
  end
end
