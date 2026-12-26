defmodule Ledger.TxRulesTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.Plutus, as: CodecPlutus
  alias Ledger.{MemPackTxOut, NativeScript, PParams, PlutusEval, State, TxDecoder}
  alias Ledger.Rules.{Certs, Gov, Ledger, Utxo}
  alias Plutus.Flat

  defp base_pparams(overrides \\ %{}) do
    Map.merge(%PParams{protocol_version: {10, 0}}, overrides)
  end

  defp key_addr(net, pay_hash, stake_hash \\ nil) do
    if stake_hash do
      <<net::4, 0::4>>
      raw = <<0::4, net::4, pay_hash::binary-size(28), stake_hash::binary-size(28)>>

      %{
        type: :base,
        network_id: net,
        payment_cred: {0, pay_hash},
        stake_cred: {0, stake_hash},
        raw: raw,
        byron_attrs_size: 0
      }
    else
      raw = <<6::4, net::4, pay_hash::binary-size(28)>>

      %{
        type: :enterprise,
        network_id: net,
        payment_cred: {0, pay_hash},
        stake_cred: nil,
        raw: raw,
        byron_attrs_size: 0
      }
    end
  end

  defp mk_out(addr_info, coin, extra \\ %{}) do
    Map.merge(
      %{
        address_info: addr_info,
        address: addr_info.raw,
        value: %{coin: coin, multiasset: %{}},
        value_raw: Cbor.encode({:uint, coin}),
        datum: nil,
        script_ref: nil,
        raw:
          Cbor.encode(
            {:map, [{{:uint, 0}, {:bytes, addr_info.raw}}, {{:uint, 1}, {:uint, coin}}]}
          )
      },
      extra
    )
  end

  defp mk_signed_tx(body_overrides, wit_overrides \\ %{}, is_valid \\ true, aux_data \\ nil) do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)

    body =
      Map.merge(
        %{
          inputs: [{:binary.copy(<<1>>, 32), 0}],
          outputs_norm: [mk_out(key_addr(0, pkh), 4_800_000)],
          fee: 200_000,
          ttl: nil,
          certs: nil,
          withdrawals: nil,
          aux_data_hash: nil,
          validity_start: nil,
          mint: nil,
          script_data_hash: nil,
          collateral: nil,
          required_signers: nil,
          network_id: nil,
          collateral_return_norm: nil,
          total_collateral: nil,
          reference_inputs: nil,
          voting_procedures: nil,
          proposal_procedures: nil,
          current_treasury: nil,
          donation: nil
        },
        body_overrides
      )

    body_raw = :binary.copy(<<0xA0>>, 40)
    tx_id = Crypto.blake2b_256(body_raw)
    {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)

    body = Map.put(body, :raw, body_raw)

    wits =
      Map.merge(
        %{
          raw: <<0xA0>>,
          vkeys: [{pub, sig}],
          native_scripts: [],
          bootstrap_witnesses: [],
          plutus_v1: [],
          plutus_data: [],
          datums_raw: nil,
          redeemers: nil,
          redeemers_raw: nil,
          plutus_v2: [],
          plutus_v3: []
        },
        wit_overrides
      )

    %{
      tx_id: tx_id,
      body: body,
      body_raw: body_raw,
      witness_set: wits,
      witness_raw: <<0xA0>>,
      witness_datums_raw: %{},
      is_valid: is_valid,
      auxiliary_data: aux_data,
      aux_raw: if(aux_data, do: <<0xA0>>, else: nil),
      raw_size: 200,
      pkh: pkh,
      seed: seed,
      pub: pub
    }
  end

  test "B6: voting refreshes DRep expiry and proposal bumps all DReps and resets dormant counter" do
    drep_seed = :binary.copy(<<0x22>>, 32)
    {:ok, drep_pub} = Crypto.ed25519_derive_public(drep_seed)
    drep_kh = Crypto.blake2b_224(drep_pub)
    drep_cred = {0, drep_kh}
    other_cred = {0, :binary.copy(<<0x33>>, 28)}
    gaid = {:binary.copy(<<0xAA>>, 32), 0}

    tx =
      mk_signed_tx(
        %{
          voting_procedures: [{{2, drep_kh}, [{gaid, {1, nil}}]}]
        },
        %{}
      )

    {:ok, drep_sig} = Crypto.ed25519_sign(drep_seed, tx.tx_id)
    tx = put_in(tx.witness_set.vkeys, [{drep_pub, drep_sig} | tx.witness_set.vkeys])

    in_ref = {:binary.copy(<<1>>, 32), 0}
    in_out = mk_out(key_addr(0, tx.pkh), 5_000_000)

    state = %State{
      epoch: 10,
      network_id: 0,
      utxo: %{in_ref => in_out},
      dreps: %{
        drep_cred => %{deposit: 500_000_000, expiry: 12, anchor: nil, delegs: MapSet.new()},
        other_cred => %{deposit: 500_000_000, expiry: 5, anchor: nil, delegs: MapSet.new()}
      },
      drep_dormant_epochs: 3,
      proposals: [
        %{
          id: gaid,
          action: :info_action,
          deposit: 100_000_000_000,
          return_account: <<0xE0, drep_kh::binary>>,
          anchor: {"", <<0::256>>},
          expires_after: 16,
          proposed_in: 10,
          committee_votes: %{},
          drep_votes: %{},
          spo_votes: %{}
        }
      ],
      pparams: base_pparams(%{drep_activity: 20})
    }

    assert {:ok, st_after_vote} = Ledger.apply_tx(tx, state, %{slot: 0, epoch: 10, network_id: 0})
    assert st_after_vote.dreps[drep_cred].expiry == 27
    assert st_after_vote.dreps[other_cred].expiry == 5
    assert st_after_vote.drep_dormant_epochs == 3

    ret_acct = <<0xE0, drep_kh::binary>>

    prop_tx =
      mk_signed_tx(%{
        outputs_norm: [mk_out(key_addr(0, tx.pkh), 4_800_000)],
        proposal_procedures: [{100_000_000_000, ret_acct, :info_action, {"", <<0::256>>}}]
      })

    prop_in_out = mk_out(key_addr(0, prop_tx.pkh), 100_005_000_000)

    prop_state = %{
      state
      | utxo: %{in_ref => prop_in_out},
        accounts: %{drep_cred => %{deposit: 2_000_000, rewards: 0, pool: nil, drep: nil}}
    }

    assert {:ok, st_after_prop} =
             Ledger.apply_tx(prop_tx, prop_state, %{slot: 0, epoch: 10, network_id: 0})

    assert st_after_prop.drep_dormant_epochs == 0
    assert st_after_prop.dreps[drep_cred].expiry == 15
    assert st_after_prop.dreps[other_cred].expiry == 5
  end

  test "B7: is_valid=false skips treasury value and ref script size checks and collects collateral" do
    {:ok, flat_err} = Flat.encode({:program, {1, 1, 0}, :error})
    script_bytes = Cbor.encode({:bytes, flat_err})
    script_hash = Crypto.blake2b_224(<<3>> <> script_bytes)
    huge_ref_script = {:plutus_v3, :binary.copy(<<0xAA>>, 210_000)}

    tx_base = mk_signed_tx(%{})
    pkh = tx_base.pkh
    in_ref = {:binary.copy(<<1>>, 32), 0}
    coll_ref = {:binary.copy(<<2>>, 32), 0}
    ref_in = {:binary.copy(<<3>>, 32), 0}

    script_addr = %{
      type: :enterprise,
      network: 0,
      payment_cred: {1, script_hash},
      stake_cred: nil,
      raw: <<7::4, 0::4, script_hash::binary>>,
      byron_attrs_size: 0
    }

    redeemers_cbor =
      Cbor.encode(
        {:array,
         [
           {:array,
            [
              {:uint, 0},
              {:uint, 0},
              {:uint, 0},
              {:array, [{:uint, 1_000_000}, {:uint, 10_000_000}]}
            ]}
         ]}
      )

    redeemers = %{
      format: :map,
      entries: [{{0, 0}, {%{value: {:int, 0}, raw: <<0>>}, {1_000_000, 10_000_000}}}],
      raw: redeemers_cbor
    }

    cms = %{v3: List.duplicate(1, 300)}
    pp = base_pparams(%{cost_models: cms, max_ref_scripts_size_per_tx: 204_800})

    cm_cbor =
      Cbor.encode({:map, [{{:uint, 2}, {:array, Enum.map(cms.v3, &{:uint, &1})}}]})

    sdh = Crypto.blake2b_256(redeemers_cbor <> <<>> <> cm_cbor)

    tx =
      mk_signed_tx(
        %{
          inputs: [in_ref],
          reference_inputs: [ref_in],
          collateral: [coll_ref],
          outputs_norm: [mk_out(key_addr(0, pkh), 5_000_000)],
          fee: 10_000_000,
          script_data_hash: sdh,
          current_treasury: 999_999
        },
        %{
          plutus_v3: [script_bytes],
          redeemers: redeemers,
          redeemers_raw: redeemers_cbor
        },
        false
      )

    tx = Map.put(tx, :witness_redeemers_raw, redeemers_cbor)

    state = %State{
      epoch: 10,
      network_id: 0,
      treasury: 100,
      utxo: %{
        in_ref => mk_out(script_addr, 15_000_000),
        coll_ref => mk_out(key_addr(0, pkh), 15_000_000),
        ref_in =>
          mk_out(key_addr(0, pkh), 2_000_000, %{
            script_ref: {huge_ref_script, :binary.copy(<<0>>, 210_000)}
          })
      },
      pparams: pp
    }

    assert {:ok, next_state} = Ledger.apply_tx(tx, state, %{slot: 0, epoch: 10, network_id: 0})
    refute Map.has_key?(next_state.utxo, coll_ref)
    assert Map.has_key?(next_state.utxo, in_ref)
    assert next_state.fees == 15_000_000
  end

  test "B11: Byron address attributes measure HD payload length and report OutputBootAddrAttrsTooBig" do
    build_byron_raw = fn payload_len ->
      hd_payload = :binary.copy(<<0x42>>, payload_len)
      hd_cbor = Cbor.encode({:bytes, hd_payload})
      attrs_term = {:map, [{{:uint, 1}, {:bytes, hd_cbor}}, {{:uint, 2}, {:bytes, <<1>>}}]}
      root = :binary.copy(<<0x10>>, 28)
      inner = Cbor.encode({:array, [{:bytes, root}, attrs_term, {:uint, 0}]})
      crc = :erlang.crc32(inner)
      Cbor.encode({:array, [{:tag, 24, {:bytes, inner}}, {:uint, crc}]})
    end

    for ok_len <- [59, 60, 64] do
      raw = build_byron_raw.(ok_len)
      info = TxDecoder.parse_address({:byron, raw, raw})
      assert info.type == :byron
      assert info.byron_attrs_size == ok_len
    end

    raw_65 = build_byron_raw.(65)
    info_65 = TxDecoder.parse_address({:byron, raw_65, raw_65})
    assert info_65.byron_attrs_size == 65

    tx = mk_signed_tx(%{outputs_norm: [mk_out(info_65, 4_800_000)]})
    in_ref = {:binary.copy(<<1>>, 32), 0}

    state = %State{
      utxo: %{in_ref => mk_out(key_addr(0, tx.pkh), 5_000_000)},
      pparams: base_pparams()
    }

    assert {:error, "OutputBootAddrAttrsTooBig"} =
             Utxo.validate(tx, state, %{slot: 0, epoch: 10, network_id: 0})
  end

  test "B12: duplicate keys in map-form redeemers use last-wins semantics" do
    raw_map =
      <<0xA2, 0x82, 0x00, 0x00, 0x82, 0x01, 0x82, 0x19, 0x03, 0xE8, 0x19, 0x03, 0xE8, 0x82, 0x00,
        0x00, 0x82, 0x02, 0x82, 0x19, 0x07, 0xD0, 0x19, 0x0B, 0xB8>>

    {:ok, ann} = Cbor.decode(raw_map)

    assert {:ok, %{format: :map, entries: [{{0, 0}, {%{value: {:int, 2}}, {2000, 3000}}}]}} =
             CodecPlutus.decode_redeemers(ann)
  end

  test "M1: unsupported UPLC version passes phase-1 check_well_formed(false) and fails phase-2" do
    {:ok, flat_v110} = Flat.encode({:program, {1, 1, 0}, {:con, :integer, 1}})
    cbor_script = Cbor.encode({:bytes, flat_v110})

    assert :ok = PlutusEval.check_well_formed(:v2, cbor_script, 10, false)
    assert {:error, _} = PlutusEval.check_well_formed(:v2, cbor_script, 10, true)

    sh = Crypto.blake2b_224(<<2>> <> cbor_script)
    in_ref = {:binary.copy(<<1>>, 32), 0}

    script_addr = %{
      type: :enterprise,
      network: 0,
      payment_cred: {1, sh},
      stake_cred: nil,
      raw: <<7::4, 0::4, sh::binary>>,
      byron_attrs_size: 0
    }

    tx = mk_signed_tx(%{inputs: [in_ref]})

    state = %State{
      utxo: %{in_ref => mk_out(script_addr, 5_000_000, %{datum: {:inline, %{value: {:int, 0}}}})},
      pparams: base_pparams(%{cost_models: %{v2: List.duplicate(1, 175)}})
    }

    purposes = [{{0, 0}, sh, {:spending, in_ref, {:i, 0}}}]
    scripts = %{sh => {:plutus_v2, cbor_script}}
    redeemers = %{{0, 0} => {%{value: {:int, 0}}, {1_000_000, 10_000_000}}}

    assert {:ok, false} =
             PlutusEval.evaluate_scripts(tx, state, %{slot: 0}, purposes, scripts, %{}, redeemers)
  end

  test "free de Bruijn variables pass phase-1 check_well_formed(false) and fail phase-2" do
    for free_term <- [{:var, 0}, {:delay, {:var, 1}}] do
      {:ok, flat_open} = Flat.encode({:program, {1, 0, 0}, free_term})
      cbor_script = Cbor.encode({:bytes, flat_open})

      assert :ok = PlutusEval.check_well_formed(:v2, cbor_script, 8, false)

      assert {:error, {:free_variable, _, _}} =
               PlutusEval.check_well_formed(:v2, cbor_script, 8, true)

      sh = Crypto.blake2b_224(<<2>> <> cbor_script)
      in_ref = {:binary.copy(<<1>>, 32), 0}

      script_addr = %{
        type: :enterprise,
        network: 0,
        payment_cred: {1, sh},
        stake_cred: nil,
        raw: <<7::4, 0::4, sh::binary>>,
        byron_attrs_size: 0
      }

      tx = mk_signed_tx(%{inputs: [in_ref]})

      state = %State{
        utxo: %{
          in_ref => mk_out(script_addr, 5_000_000, %{datum: {:inline, %{value: {:int, 0}}}})
        },
        pparams: base_pparams(%{cost_models: %{v2: List.duplicate(1, 175)}})
      }

      purposes = [{{0, 0}, sh, {:spending, in_ref, {:i, 0}}}]
      scripts = %{sh => {:plutus_v2, cbor_script}}
      redeemers = %{{0, 0} => {%{value: {:int, 0}}, {1_000_000, 10_000_000}}}

      assert {:ok, false} =
               PlutusEval.evaluate_scripts(
                 tx,
                 state,
                 %{slot: 0},
                 purposes,
                 scripts,
                 %{},
                 redeemers
               )
    end
  end

  test "M2: forecast horizon uses forecast_slot, ceil epoch, and exclusive upper bound" do
    era_history = %{
      stability_window: 129_600,
      system_start_ms: 0,
      eras: [
        %{
          start_slot: 0,
          start_epoch: 0,
          start_time_ms: 0,
          end_slot: 86_400,
          epoch_size: 21_600,
          slot_length_ms: 20_000
        },
        %{
          start_slot: 86_400,
          start_epoch: 4,
          start_time_ms: 1_728_000_000,
          end_slot: nil,
          epoch_size: 432_000,
          slot_length_ms: 1_000
        }
      ]
    }

    {:ok, flat_ok} = Flat.encode({:program, {1, 1, 0}, {:lam, {:con, :unit, :unit}}})
    cbor_script = Cbor.encode({:bytes, flat_ok})
    sh = Crypto.blake2b_224(<<3>> <> cbor_script)
    in_ref = {:binary.copy(<<1>>, 32), 0}

    script_addr = %{
      type: :enterprise,
      network: 0,
      payment_cred: {1, sh},
      stake_cred: nil,
      raw: <<7::4, 0::4, sh::binary>>,
      byron_attrs_size: 0
    }

    state = %State{
      utxo: %{in_ref => mk_out(script_addr, 5_000_000)},
      pparams: base_pparams(%{cost_models: %{v3: List.duplicate(1, 300)}})
    }

    purposes = [{{0, 0}, sh, {:spending, in_ref, nil}}]
    scripts = %{sh => {:plutus_v3, cbor_script}}
    redeemers = %{{0, 0} => {%{value: {:int, 0}}, {1_000_000, 10_000_000}}}

    ctx = %{slot: 141_220_800, forecast_slot: 141_220_790, era_history: era_history}

    tx_at_horizon = mk_signed_tx(%{inputs: [in_ref], ttl: 141_350_400})

    assert {:error, "OutsideForecast"} =
             PlutusEval.evaluate_scripts(
               tx_at_horizon,
               state,
               ctx,
               purposes,
               scripts,
               %{},
               redeemers
             )

    tx_before_horizon = mk_signed_tx(%{inputs: [in_ref], ttl: 141_350_399})

    assert {:ok, true} =
             PlutusEval.evaluate_scripts(
               tx_before_horizon,
               state,
               ctx,
               purposes,
               scripts,
               %{},
               redeemers
             )

    ctx_at_302399 = %{slot: 141_220_799, forecast_slot: 141_220_799, era_history: era_history}

    assert {:error, "OutsideForecast"} =
             PlutusEval.evaluate_scripts(
               tx_at_horizon,
               state,
               ctx_at_302399,
               purposes,
               scripts,
               %{},
               redeemers
             )

    ctx_exact_boundary = %{
      slot: 141_220_800,
      forecast_slot: 141_220_800,
      era_history: era_history
    }

    assert {:ok, true} =
             PlutusEval.evaluate_scripts(
               tx_at_horizon,
               state,
               ctx_exact_boundary,
               purposes,
               scripts,
               %{},
               redeemers
             )

    tx_next_epoch_horizon = mk_signed_tx(%{inputs: [in_ref], ttl: 141_782_400})

    assert {:error, "OutsideForecast"} =
             PlutusEval.evaluate_scripts(
               tx_next_epoch_horizon,
               state,
               ctx_exact_boundary,
               purposes,
               scripts,
               %{},
               redeemers
             )
  end

  test "M4: supplemental datum on key-locked input is rejected" do
    dh = Crypto.blake2b_256(<<0x01>>)
    tx = mk_signed_tx(%{}, %{plutus_data: [%{value: {:int, 1}, raw: <<0x01>>}]})
    tx = Map.put(tx, :witness_datums_raw, %{dh => <<0x01>>})
    in_ref = {:binary.copy(<<1>>, 32), 0}
    in_out = mk_out(key_addr(0, tx.pkh), 5_000_000, %{datum: {:hash, dh}})
    state = %State{utxo: %{in_ref => in_out}, pparams: base_pparams()}

    assert {:error, "NotAllowedSupplementalDatums"} =
             Ledger.apply_tx(tx, state, %{slot: 0, epoch: 10, network_id: 0})
  end

  test "M6: malformed Plutus script in auxiliary data fails with InvalidMetadata" do
    aux = %{
      format: :map,
      value: %{
        metadata: nil,
        native_scripts: nil,
        plutus_v1: [<<1, 2, 3>>],
        plutus_v2: nil,
        plutus_v3: nil
      },
      raw: <<0xA0>>
    }

    tx = mk_signed_tx(%{aux_data_hash: Crypto.blake2b_256(<<0xA0>>)}, %{}, true, aux)
    in_ref = {:binary.copy(<<1>>, 32), 0}

    state = %State{
      utxo: %{in_ref => mk_out(key_addr(0, tx.pkh), 5_000_000)},
      pparams: base_pparams()
    }

    assert {:error, "InvalidMetadata"} =
             Ledger.apply_tx(tx, state, %{slot: 0, epoch: 10, network_id: 0})
  end

  test "Finding #1: decodes deeply nested >256 Plutus data inside transactions" do
    deep_pd = Enum.reduce(1..300, {:i, 7}, fn _, acc -> {:list, [acc]} end)
    deep_raw = Enum.reduce(1..300, <<0x07>>, fn _, acc -> <<0x81, acc::binary>> end)
    assert {:error, :max_depth_exceeded} = Cbor.decode(deep_raw)

    addr_kh = :binary.copy(<<0x11>>, 28)
    addr = <<6::4, 0::4, addr_kh::binary>>

    tx_out =
      {:map,
       [
         {{:uint, 0}, {:bytes, addr}},
         {{:uint, 1}, {:uint, 1_000_000}},
         {{:uint, 2}, {:array, [{:uint, 1}, {:tag, 24, {:bytes, deep_raw}}]}}
       ]}

    tx_body =
      {:map,
       [{{:uint, 0}, {:array, []}}, {{:uint, 1}, {:array, [tx_out]}}, {{:uint, 2}, {:uint, 100}}]}

    tx_raw = Cbor.encode({:array, [tx_body, {:map, []}, {:simple, 21}, {:simple, 22}]})

    assert {:ok, tx} = TxDecoder.decode_tx(tx_raw)
    [out] = tx.body.outputs_norm
    assert {:inline, pd} = out.datum
    assert PlutusEval.codec_data_to_plutus(pd) == deep_pd
  end

  test "Finding #5: Byron unknown attribute size counts payload bytes rather than CBOR length prefix" do
    root = :binary.copy(<<0x22>>, 28)
    attr_payload = :binary.copy(<<0xAB>>, 127)
    attrs = {:map, [{{:uint, 99}, {:bytes, attr_payload}}]}
    payload = Cbor.encode({:array, [{:bytes, root}, attrs, {:uint, 0}]})

    byron_wire =
      Cbor.encode({:array, [{:tag, 24, {:bytes, payload}}, {:uint, :erlang.crc32(payload)}]})

    tx_out = {:array, [{:bytes, byron_wire}, {:uint, 1_000_000}]}
    assert {:ok, decoded_out} = TxDecoder.decode_utxo_output(Cbor.encode(tx_out))
    assert decoded_out.address_info.byron_attrs_size == 127
  end

  test "Finding #7: failed-script value conservation uses pparams deposits and Haskell unreg rules" do
    cred_unreg = {0, :binary.copy(<<0x31>>, 28)}
    cred_reg = {0, :binary.copy(<<0x32>>, 28)}
    in_ref = {:binary.copy(<<1>>, 32), 0}
    pkh = :binary.copy(<<0x11>>, 28)

    state = %State{
      utxo: %{in_ref => mk_out(key_addr(0, pkh), 5_000_000)},
      accounts: %{cred_reg => %{deposit: 2_000_000, rewards: 0, pool: nil, drep: nil}},
      pparams:
        base_pparams(%{
          key_deposit: 2_000_000,
          drep_deposit: 500_000_000,
          gov_action_deposit: 100_000_000_000
        })
    }

    certs = [
      {:reg_deposit, cred_unreg, 999},
      {:unreg_deposit, cred_unreg, 999},
      {:unreg_deposit, {:stake_key, :binary.copy(<<0x44>>, 28)}, 5_000_000}
    ]

    assert {2_000_000, 2_000_000} = Certs.cert_deposits_and_refunds(state, certs)

    assert {0, 777_777} =
             Certs.cert_deposits_and_refunds(state, [{:unreg_drep, {0, pkh}, 777_777}])

    bad_prop = {999, <<0xE0, pkh::binary>>, :info_action, {"", <<0::256>>}}

    tx =
      mk_signed_tx(
        %{
          inputs: [in_ref],
          proposal_procedures: [bad_prop],
          outputs_norm: [mk_out(key_addr(0, pkh), 4_800_000)]
        },
        %{},
        false
      )

    assert {:error, "ValueNotConservedUTxO"} = Utxo.validate(tx, state, 0, %{})
  end

  test "M8 & M9: PV11 VRF uniqueness and pool metadata hash <= 32 bytes" do
    p1 = :binary.copy(<<0x11>>, 28)
    p2 = :binary.copy(<<0x22>>, 28)
    vrf1 = :binary.copy(<<0xA1>>, 32)
    vrf2 = :binary.copy(<<0xA2>>, 32)
    rew = <<0xE0, p1::binary>>

    state = %State{epoch: 10, network_id: 0, pparams: base_pparams(%{protocol_version: {11, 0}})}

    bad_meta_cert =
      {:pool_reg, p1, vrf1, 0, 340_000_000, {1, 100}, rew, [], [],
       {"https://x", :binary.copy(<<9>>, 64)}}

    assert {:error, "PoolMetadataHashTooBig"} = Certs.apply_certs(state, [bad_meta_cert])

    reg1 = {:pool_reg, p1, vrf1, 0, 340_000_000, {1, 100}, rew, [], [], nil}
    assert {:ok, st1, _} = Certs.apply_certs(state, [reg1])
    assert st1.vrf_key_hashes[vrf1] == 1

    dup_p2 = {:pool_reg, p2, vrf1, 0, 340_000_000, {1, 100}, rew, [], [], nil}
    assert {:error, "VRFKeyHashAlreadyRegistered"} = Certs.apply_certs(st1, [dup_p2])

    rereg_same = {:pool_reg, p1, vrf1, 100, 340_000_000, {1, 100}, rew, [], [], nil}
    assert {:ok, st2, _} = Certs.apply_certs(st1, [rereg_same])
    assert Map.has_key?(st2.future_pools, p1)

    rereg_new = {:pool_reg, p1, vrf2, 200, 340_000_000, {1, 100}, rew, [], [], nil}
    assert {:ok, st3, _} = Certs.apply_certs(st1, [rereg_new])
    assert st3.vrf_key_hashes[vrf1] == 1
    assert st3.vrf_key_hashes[vrf2] == 1
  end

  test "Shelley WrongNetworkPOOL activates at PV 5 and PoolMetadataHashTooBig at PV > 4.0" do
    pool = :binary.copy(<<0x33>>, 28)
    vrf = :binary.copy(<<0xB1>>, 32)
    testnet_rew = <<0xE0, pool::binary>>
    big_meta = {"https://x", :binary.copy(<<9>>, 64)}
    cert = {:pool_reg, pool, vrf, 0, 340_000_000, {1, 100}, testnet_rew, [], [], big_meta}

    st_pv2 = %State{epoch: 208, network_id: 1, pparams: base_pparams(%{protocol_version: {2, 0}})}
    assert {:ok, _, _} = Certs.apply_certs(st_pv2, [cert])

    st_pv4_0 = %State{
      epoch: 250,
      network_id: 1,
      pparams: base_pparams(%{protocol_version: {4, 0}})
    }

    assert {:ok, _, _} = Certs.apply_certs(st_pv4_0, [cert])

    st_pv4_1 = %State{
      epoch: 251,
      network_id: 1,
      pparams: base_pparams(%{protocol_version: {4, 1}})
    }

    assert {:error, "PoolMetadataHashTooBig"} = Certs.apply_certs(st_pv4_1, [cert])

    st_pv5 = %State{epoch: 290, network_id: 1, pparams: base_pparams(%{protocol_version: {5, 0}})}
    assert {:error, "WrongNetworkPOOL"} = Certs.apply_certs(st_pv5, [cert])
  end

  test "B4, M10 & m8: security group SPO voting, PV9 bootstrap restrictions, and multi-cold committee hot key" do
    pool = :binary.copy(<<0x44>>, 28)
    ret_cred = {0, :binary.copy(<<0x55>>, 28)}
    ret_acct = <<0xE0, elem(ret_cred, 1)::binary>>
    tx_id = :binary.copy(<<0x66>>, 32)
    gaid_17 = {:binary.copy(<<0x71>>, 32), 0}
    gaid_33 = {:binary.copy(<<0x72>>, 32), 0}
    gaid_20 = {:binary.copy(<<0x73>>, 32), 0}
    gaid_27 = {:binary.copy(<<0x74>>, 32), 0}
    gaid_29 = {:binary.copy(<<0x75>>, 32), 0}

    mk_prop = fn id, ppu ->
      %{
        id: id,
        action: {:parameter_change, nil, ppu, nil},
        deposit: 100_000_000_000,
        return_account: ret_acct,
        anchor: {"", <<0::256>>},
        expires_after: 20,
        proposed_in: 10,
        committee_votes: %{},
        drep_votes: %{},
        spo_votes: %{}
      }
    end

    st10 = %State{
      epoch: 10,
      network_id: 0,
      pools: %{pool => %{id: pool}},
      proposals: [
        mk_prop.(gaid_17, [{17, 5000}]),
        mk_prop.(gaid_33, [{33, {20, 1}}]),
        mk_prop.(gaid_20, [{20, {14_000_000, 10_000_000_000}}]),
        mk_prop.(gaid_27, [{27, 5}]),
        mk_prop.(gaid_29, [{29, 8}])
      ],
      pparams: base_pparams(%{protocol_version: {10, 0}})
    }

    assert {:ok, _} =
             Gov.apply_gov(
               st10,
               tx_id,
               [],
               [{{4, pool}, [{gaid_17, {1, nil}}, {gaid_33, {1, nil}}]}],
               []
             )

    for bad_gaid <- [gaid_20, gaid_27, gaid_29] do
      assert {:error, "DisallowedVoters"} =
               Gov.apply_gov(st10, tx_id, [], [{{4, pool}, [{bad_gaid, {1, nil}}]}], [])
    end

    st9 = %State{
      epoch: 10,
      network_id: 0,
      accounts: %{ret_cred => %{deposit: 2_000_000, rewards: 0, pool: nil, drep: nil}},
      pparams: base_pparams(%{protocol_version: {9, 0}})
    }

    for disallowed <- [
          {:treasury_withdrawals, [{ret_acct, 100}], nil},
          {:no_confidence, nil},
          {:new_constitution, nil, {{"", <<0::256>>}, nil}},
          {:update_committee, nil, [], [], {1, 2}}
        ] do
      assert {:error, "DisallowedProposalDuringBootstrap"} =
               Gov.apply_gov(
                 st9,
                 tx_id,
                 [{100_000_000_000, ret_acct, disallowed, {"", <<0::256>>}}],
                 [],
                 []
               )
    end

    assert {:ok, _} =
             Gov.apply_gov(
               st9,
               tx_id,
               [{100_000_000_000, ret_acct, :info_action, {"", <<0::256>>}}],
               [],
               []
             )

    cold_unelected = {0, :binary.copy(<<0x01>>, 28)}
    cold_elected = {0, :binary.copy(<<0x02>>, 28)}
    hot_kh = :binary.copy(<<0x09>>, 28)

    st11 = %State{
      epoch: 10,
      network_id: 0,
      committee_members: %{cold_elected => 50},
      committee_state: %{
        cold_unelected => {:authorized, {0, hot_kh}},
        cold_elected => {:authorized, {0, hot_kh}}
      },
      proposals: [mk_prop.(gaid_17, [{17, 5000}])],
      pparams: base_pparams(%{protocol_version: {11, 0}})
    }

    assert {:ok, _} = Gov.apply_gov(st11, tx_id, [], [{{0, hot_kh}, [{gaid_17, {1, nil}}]}], [])
  end

  test "Finding #14: Plutus program cache stays alive under Ledger.PlutusCache after temporary caller exits" do
    {:ok, flat_ok} = Flat.encode({:program, {1, 1, 0}, {:lam, {:con, :unit, :unit}}})
    cbor_script = Cbor.encode({:bytes, flat_ok})

    cache_owner_before = :ets.info(:ledger_plutus_program_cache, :owner)
    assert is_pid(cache_owner_before)
    assert cache_owner_before == Process.whereis(Elixir.Ledger.PlutusCache)

    {pid, ref} =
      spawn_monitor(fn ->
        assert :ok == PlutusEval.check_well_formed(:v3, cbor_script, 10)
      end)

    assert_receive {:DOWN, ^ref, :process, ^pid, :normal}, 1_000
    assert :ets.info(:ledger_plutus_program_cache, :owner) == cache_owner_before
    assert :ok == PlutusEval.check_well_formed(:v3, cbor_script, 10)
  end

  test "PlutusEval translates open-left ttl validity range inclusively before PV9 and exclusively otherwise" do
    ctx_field =
      {:apply, {:force, {:builtin, :head_list}},
       {:apply, {:force, {:force, {:builtin, :snd_pair}}},
        {:apply, {:builtin, :un_constr_data}, {:var, 1}}}}

    tx_info_fields =
      {:apply, {:force, {:force, {:builtin, :snd_pair}}},
       {:apply, {:builtin, :un_constr_data}, ctx_field}}

    drop_n = fn term, n ->
      Enum.reduce(1..n, term, fn _, acc -> {:apply, {:force, {:builtin, :tail_list}}, acc} end)
    end

    valid_range = {:apply, {:force, {:builtin, :head_list}}, drop_n.(tx_info_fields, 7)}

    range_fields =
      {:apply, {:force, {:force, {:builtin, :snd_pair}}},
       {:apply, {:builtin, :un_constr_data}, valid_range}}

    upper_bound =
      {:apply, {:force, {:builtin, :head_list}},
       {:apply, {:force, {:builtin, :tail_list}}, range_fields}}

    upper_fields =
      {:apply, {:force, {:force, {:builtin, :snd_pair}}},
       {:apply, {:builtin, :un_constr_data}, upper_bound}}

    upper_closure =
      {:apply, {:force, {:builtin, :head_list}},
       {:apply, {:force, {:builtin, :tail_list}}, upper_fields}}

    closure_tag =
      {:apply, {:force, {:force, {:builtin, :fst_pair}}},
       {:apply, {:builtin, :un_constr_data}, upper_closure}}

    expected_inclusive = {:con, :integer, 1}

    check_term =
      {:lam,
       {:lam,
        {:lam,
         {:force,
          {:apply,
           {:apply,
            {:apply, {:force, {:builtin, :if_then_else}},
             {:apply, {:apply, {:builtin, :equals_integer}, closure_tag}, expected_inclusive}},
            {:delay, {:con, :unit, :unit}}}, {:delay, :error}}}}}}

    {:ok, flat} = Flat.encode({:program, {1, 0, 0}, check_term})
    cbor_script = Cbor.encode({:bytes, flat})
    sh = Crypto.blake2b_224(<<2>> <> cbor_script)
    in_ref = {:binary.copy(<<1>>, 32), 0}

    script_addr = %{
      type: :enterprise,
      network: 0,
      payment_cred: {1, sh},
      stake_cred: nil,
      raw: <<7::4, 0::4, sh::binary>>,
      byron_attrs_size: 0
    }

    purposes = [{{0, 0}, sh, {:spending, in_ref, {:i, 0}}}]
    scripts = %{sh => {:plutus_v2, cbor_script}}
    redeemers = %{{0, 0} => {%{value: {:int, 0}}, {10_000_000, 100_000_000}}}

    base_state = fn pv ->
      %State{
        utxo: %{
          in_ref => mk_out(script_addr, 5_000_000, %{datum: {:inline, %{value: {:int, 0}}}})
        },
        pparams: base_pparams(%{protocol_version: pv, cost_models: %{v2: List.duplicate(1, 175)}})
      }
    end

    tx_ttl_only = mk_signed_tx(%{inputs: [in_ref], validity_start: nil, ttl: 100})
    tx_both_bounds = mk_signed_tx(%{inputs: [in_ref], validity_start: 10, ttl: 100})

    assert {:ok, true} =
             PlutusEval.evaluate_scripts(
               tx_ttl_only,
               base_state.({7, 0}),
               %{slot: 0},
               purposes,
               scripts,
               %{},
               redeemers
             )

    assert {:ok, false} =
             PlutusEval.evaluate_scripts(
               tx_both_bounds,
               base_state.({7, 0}),
               %{slot: 0},
               purposes,
               scripts,
               %{},
               redeemers
             )

    assert {:ok, false} =
             PlutusEval.evaluate_scripts(
               tx_ttl_only,
               base_state.({9, 0}),
               %{slot: 0},
               purposes,
               scripts,
               %{},
               redeemers
             )
  end

  test "Dijkstra RequireGuard native scripts validate against guards and round-trip through MemPackTxOut" do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    guard_kh = Crypto.blake2b_224(pub)
    guard_cred = {0, guard_kh}

    require_guard_raw =
      Cbor.encode({:array, [{:uint, 6}, {:array, [{:uint, 0}, {:bytes, guard_kh}]}]})

    native_script = %{script: {:require_guard, guard_cred}, raw: require_guard_raw}
    guard_sh = Crypto.blake2b_224(<<0>> <> require_guard_raw)

    assert NativeScript.evaluate(
             native_script,
             MapSet.new(),
             {nil, nil},
             MapSet.new([guard_cred])
           )

    refute NativeScript.evaluate(native_script, MapSet.new([guard_kh]), {nil, nil}, MapSet.new())

    script_cbor = Cbor.encode({:array, [{:uint, 0}, {:raw, require_guard_raw}]})
    guard_addr = key_addr(0, guard_kh)

    out_with_guard_ref =
      mk_out(guard_addr, 3_000_000, %{
        address_raw: guard_addr.raw,
        script_ref: {{:native, native_script}, script_cbor}
      })

    encoded = MemPackTxOut.encode(out_with_guard_ref)
    assert {:ok, decoded} = MemPackTxOut.decode(encoded)

    assert {{:native, %{script: {:require_guard, ^guard_cred}}}, ^script_cbor} =
             decoded.script_ref

    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    ref_in = {:binary.copy(<<2>>, 32), 0}
    in_ref = {:binary.copy(<<1>>, 32), 0}

    ref_out =
      mk_out(key_addr(0, guard_kh), 2_000_000, %{
        script_ref: {{:native, native_script}, script_cbor}
      })

    tx =
      mk_signed_tx(%{
        guards: {true, [{0, pkh}, {1, guard_sh}]},
        required_signers: {true, [pkh]},
        reference_inputs: [ref_in]
      })

    state = %State{
      utxo: %{
        in_ref => mk_out(key_addr(0, pkh), 5_000_000),
        ref_in => ref_out
      },
      pparams: base_pparams(%{protocol_version: {12, 0}})
    }

    assert {:ok, _next_state} = Ledger.apply_tx(tx, state, %{slot: 0, epoch: 10, network_id: 0})

    tx_missing_guard_cred =
      mk_signed_tx(
        %{
          guards: {true, [{1, guard_sh}]},
          required_signers: {true, []}
        },
        %{native_scripts: [native_script]}
      )

    assert {:error, "ScriptWitnessNotValidatingUTXOW"} =
             Ledger.apply_tx(tx_missing_guard_cred, state, %{slot: 0, epoch: 10, network_id: 0})
  end

  test "Dijkstra subtransactions execute before top tx, share batch value conservation, and check requiredTopLevelGuards" do
    seed1 = :binary.copy(<<0x11>>, 32)
    {:ok, pub1} = Crypto.ed25519_derive_public(seed1)
    pkh1 = Crypto.blake2b_224(pub1)

    seed2 = :binary.copy(<<0x22>>, 32)
    {:ok, pub2} = Crypto.ed25519_derive_public(seed2)
    pkh2 = Crypto.blake2b_224(pub2)

    guard_script_raw = Cbor.encode({:array, [{:uint, 0}, {:bytes, pkh2}]})
    guard_native = %{script: {:pubkey, pkh2}, raw: guard_script_raw}
    guard_sh = Crypto.blake2b_224(<<0>> <> guard_script_raw)

    in1 = {:binary.copy(<<1>>, 32), 0}
    in2 = {:binary.copy(<<2>>, 32), 0}
    policy = :binary.copy(<<0xCA>>, 28)
    token_val = %{coin: 3_000_000, multiasset: %{policy => %{"babel" => 10}}}

    sub_body_raw = :binary.copy(<<0xA1>>, 40)
    sub_id = Crypto.blake2b_256(sub_body_raw)
    {:ok, sub_sig} = Crypto.ed25519_sign(seed2, sub_id)

    sub_tx = %{
      tx_id: sub_id,
      raw: <<>>,
      body: %{
        inputs: [in2],
        outputs_norm: [mk_out(key_addr(0, pkh2), 3_000_000)],
        fee: 0,
        ttl: nil,
        certs: nil,
        withdrawals: nil,
        aux_data_hash: nil,
        validity_start: nil,
        mint: nil,
        script_data_hash: nil,
        collateral: nil,
        guards: nil,
        required_signers: nil,
        required_top_level_guards: [{{0, pkh1}, nil}, {{1, guard_sh}, nil}],
        direct_deposits: nil,
        network_id: nil,
        collateral_return_norm: nil,
        total_collateral: nil,
        reference_inputs: nil,
        voting_procedures: nil,
        proposal_procedures: nil,
        current_treasury: nil,
        donation: nil,
        sub_transactions_norm: [],
        raw: sub_body_raw
      },
      witness_set: %{
        raw: <<0xA0>>,
        vkeys: [{pub2, sub_sig}],
        native_scripts: [],
        bootstrap_witnesses: [],
        plutus_v1: [],
        plutus_data: [],
        datums_raw: nil,
        redeemers: nil,
        redeemers_raw: nil,
        plutus_v2: [],
        plutus_v3: []
      },
      is_valid: true,
      auxiliary_data: nil,
      aux_raw: nil
    }

    top_tx =
      mk_signed_tx(
        %{
          inputs: [in1],
          outputs_norm: [
            mk_out(key_addr(0, pkh1), 4_800_000, %{
              value: %{coin: 4_800_000, multiasset: token_val.multiasset}
            })
          ],
          fee: 200_000,
          guards: {true, [{0, pkh1}, {1, guard_sh}]},
          required_signers: {true, [pkh1]},
          sub_transactions_norm: [sub_tx]
        },
        %{native_scripts: [guard_native]}
      )

    top_tx =
      put_in(
        top_tx.witness_set.vkeys,
        top_tx.witness_set.vkeys ++ [{pub2, Crypto.ed25519_sign(seed2, top_tx.tx_id) |> elem(1)}]
      )

    state = %State{
      utxo: %{
        in1 => mk_out(key_addr(0, pkh1), 5_000_000),
        in2 => mk_out(key_addr(0, pkh2), 3_000_000, %{value: token_val})
      },
      pparams: base_pparams(%{protocol_version: {12, 0}})
    }

    assert {:ok, next_state} =
             Ledger.apply_tx(top_tx, state, %{slot: 0, epoch: 10, network_id: 0})

    refute Map.has_key?(next_state.utxo, in1)
    refute Map.has_key?(next_state.utxo, in2)
    assert Map.has_key?(next_state.utxo, {sub_id, 0})
    assert Map.has_key?(next_state.utxo, {top_tx.tx_id, 0})
    assert next_state.fees == 200_000

    bad_sub =
      put_in(sub_tx.body.required_top_level_guards, [{{0, :binary.copy(<<0x99>>, 28)}, nil}])

    bad_top = put_in(top_tx.body.sub_transactions_norm, [bad_sub])

    assert {:error, "MissingRequiredGuards"} =
             Ledger.apply_tx(bad_top, state, %{slot: 0, epoch: 10, network_id: 0})
  end

  test "CIP-0181 allows undelegated reward withdrawal at pv_major >= 12 while rejecting in Conway" do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    in1 = {:binary.copy(<<1>>, 32), 0}
    reward_acct = <<0xE0>> <> pkh

    tx =
      mk_signed_tx(%{
        inputs: [in1],
        outputs_norm: [mk_out(key_addr(0, pkh), 5_800_000)],
        fee: 200_000,
        withdrawals: [{reward_acct, 1_000_000}]
      })

    base_state = %State{
      utxo: %{in1 => mk_out(key_addr(0, pkh), 5_000_000)},
      accounts: %{{0, pkh} => %{rewards: 1_000_000, deposit: 2_000_000, pool: nil, drep: nil}}
    }

    assert {:error, "ConwayWdrlNotDelegatedToDRep"} =
             Ledger.apply_tx(
               tx,
               %{base_state | pparams: base_pparams(%{protocol_version: {11, 0}})},
               %{slot: 0, epoch: 10, network_id: 0}
             )

    assert {:ok, next_state} =
             Ledger.apply_tx(
               tx,
               %{base_state | pparams: base_pparams(%{protocol_version: {12, 0}})},
               %{slot: 0, epoch: 10, network_id: 0}
             )

    assert next_state.accounts[{0, pkh}].rewards == 0
  end

  test "CIP-0159 partial withdrawals require pv_major >= 12 and track remaining rewards" do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    in1 = {:binary.copy(<<1>>, 32), 0}
    reward_acct = <<0xE0>> <> pkh

    tx1 =
      mk_signed_tx(%{
        inputs: [in1],
        outputs_norm: [mk_out(key_addr(0, pkh), 24_800_000)],
        fee: 200_000,
        withdrawals: [{reward_acct, 20_000_000}]
      })

    base_state = %State{
      utxo: %{in1 => mk_out(key_addr(0, pkh), 5_000_000)},
      accounts: %{{0, pkh} => %{rewards: 50_000_000, deposit: 2_000_000, pool: nil, drep: nil}}
    }

    assert {:error, "WithdrawalsNotInRewardsCERTS"} =
             Ledger.apply_tx(
               tx1,
               %{base_state | pparams: base_pparams(%{protocol_version: {11, 0}})},
               %{slot: 0, epoch: 10, network_id: 0}
             )

    assert {:ok, state_after_first} =
             Ledger.apply_tx(
               tx1,
               %{base_state | pparams: base_pparams(%{protocol_version: {12, 0}})},
               %{slot: 0, epoch: 10, network_id: 0}
             )

    assert state_after_first.accounts[{0, pkh}].rewards == 30_000_000

    in2 = {tx1.tx_id, 0}

    tx_overdraw =
      mk_signed_tx(%{
        inputs: [in2],
        outputs_norm: [mk_out(key_addr(0, pkh), 59_600_000)],
        fee: 200_000,
        withdrawals: [{reward_acct, 35_000_000}]
      })

    assert {:error, "WithdrawalsNotInRewardsCERTS"} =
             Ledger.apply_tx(tx_overdraw, state_after_first, %{slot: 0, epoch: 10, network_id: 0})

    tx_drain =
      mk_signed_tx(%{
        inputs: [in2],
        outputs_norm: [mk_out(key_addr(0, pkh), 54_600_000)],
        fee: 200_000,
        withdrawals: [{reward_acct, 30_000_000}]
      })

    assert {:ok, final_state} =
             Ledger.apply_tx(tx_drain, state_after_first, %{slot: 0, epoch: 10, network_id: 0})

    assert final_state.accounts[{0, pkh}].rewards == 0
  end

  test "Dijkstra direct_deposits apply after certs for reg_deposit and unreg_deposit" do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    cred = {0, pkh}
    reward_acct = <<0xE0>> <> pkh
    in1 = {:binary.copy(<<1>>, 32), 0}
    in2 = {:binary.copy(<<2>>, 32), 0}

    reg_tx =
      mk_signed_tx(%{
        inputs: [in1],
        outputs_norm: [mk_out(key_addr(0, pkh), 7_800_000)],
        fee: 200_000,
        certs: [{:reg_deposit, cred, 2_000_000}],
        direct_deposits: [{reward_acct, 50_000_000}]
      })

    state_empty = %State{
      utxo: %{in1 => mk_out(key_addr(0, pkh), 60_000_000)},
      accounts: %{},
      pparams: base_pparams(%{protocol_version: {12, 0}, key_deposit: 2_000_000})
    }

    assert {:ok, state_registered} =
             Ledger.apply_tx(reg_tx, state_empty, %{slot: 0, epoch: 10, network_id: 0})

    assert state_registered.accounts[cred].rewards == 50_000_000

    unreg_tx =
      mk_signed_tx(%{
        inputs: [in2],
        outputs_norm: [mk_out(key_addr(0, pkh), 11_800_000)],
        fee: 200_000,
        certs: [{:unreg_deposit, cred, 2_000_000}],
        direct_deposits: [{reward_acct, 50_000_000}]
      })

    state_zero = %State{
      utxo: %{in2 => mk_out(key_addr(0, pkh), 60_000_000)},
      accounts: %{cred => %{rewards: 0, deposit: 2_000_000, pool: nil, drep: nil}},
      pparams: base_pparams(%{protocol_version: {12, 0}, key_deposit: 2_000_000})
    }

    assert {:error, "DirectDepositUnregisteredAccount"} =
             Ledger.apply_tx(unreg_tx, state_zero, %{slot: 0, epoch: 10, network_id: 0})
  end

  test "Dijkstra batch withdrawal cap uses original accounts and validates account balance intervals" do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    cred = {0, pkh}
    reward_acct = <<0xE0>> <> pkh
    in1 = {:binary.copy(<<1>>, 32), 0}
    in2 = {:binary.copy(<<2>>, 32), 0}

    sub_body_raw = :binary.copy(<<0xB1>>, 40)
    sub_id = Crypto.blake2b_256(sub_body_raw)
    {:ok, sub_sig} = Crypto.ed25519_sign(seed, sub_id)

    sub_tx = %{
      tx_id: sub_id,
      raw: <<>>,
      body: %{
        inputs: [in2],
        outputs_norm: [mk_out(key_addr(0, pkh), 10_000_000)],
        fee: 0,
        ttl: nil,
        certs: nil,
        withdrawals: nil,
        aux_data_hash: nil,
        validity_start: nil,
        mint: nil,
        script_data_hash: nil,
        collateral: nil,
        guards: nil,
        required_signers: nil,
        required_top_level_guards: nil,
        direct_deposits: [{reward_acct, 50_000_000}],
        network_id: nil,
        collateral_return_norm: nil,
        total_collateral: nil,
        reference_inputs: nil,
        voting_procedures: nil,
        proposal_procedures: nil,
        current_treasury: nil,
        donation: nil,
        sub_transactions_norm: [],
        raw: sub_body_raw
      },
      witness_set: %{
        raw: <<0xA0>>,
        vkeys: [{pub, sub_sig}],
        native_scripts: [],
        bootstrap_witnesses: [],
        plutus_v1: [],
        plutus_data: [],
        datums_raw: nil,
        redeemers: nil,
        redeemers_raw: nil,
        plutus_v2: [],
        plutus_v3: []
      },
      is_valid: true,
      auxiliary_data: nil,
      aux_raw: nil
    }

    batch_tx =
      mk_signed_tx(%{
        inputs: [in1],
        outputs_norm: [mk_out(key_addr(0, pkh), 79_800_000)],
        fee: 200_000,
        withdrawals: [{reward_acct, 20_000_000}],
        sub_transactions_norm: [sub_tx]
      })

    batch_state = %State{
      utxo: %{
        in1 => mk_out(key_addr(0, pkh), 60_000_000),
        in2 => mk_out(key_addr(0, pkh), 60_000_000)
      },
      accounts: %{cred => %{rewards: 10_000_000, deposit: 2_000_000, pool: nil, drep: nil}},
      pparams: base_pparams(%{protocol_version: {12, 0}})
    }

    assert {:error, "WithdrawalsNotInRewardsCERTS"} =
             Ledger.apply_tx(batch_tx, batch_state, %{slot: 0, epoch: 10, network_id: 0})

    interval_state = %State{
      utxo: %{in1 => mk_out(key_addr(0, pkh), 5_000_000)},
      accounts: %{cred => %{rewards: 50_000_000, deposit: 2_000_000, pool: nil, drep: nil}},
      pparams: base_pparams(%{protocol_version: {12, 0}})
    }

    interval_ok_tx =
      mk_signed_tx(%{
        inputs: [in1],
        outputs_norm: [mk_out(key_addr(0, pkh), 4_800_000)],
        fee: 200_000,
        account_balance_intervals: [{reward_acct, {:both_bounds, 10_000_000, 60_000_000}}]
      })

    assert {:ok, _} =
             Ledger.apply_tx(interval_ok_tx, interval_state, %{slot: 0, epoch: 10, network_id: 0})

    interval_bad_tx =
      mk_signed_tx(%{
        inputs: [in1],
        outputs_norm: [mk_out(key_addr(0, pkh), 4_800_000)],
        fee: 200_000,
        account_balance_intervals: [{reward_acct, {:upper_bound, 50_000_000}}]
      })

    assert {:error, "BalancesOutsideAccountBalanceIntervals"} =
             Ledger.apply_tx(interval_bad_tx, interval_state, %{slot: 0, epoch: 10, network_id: 0})
  end

  test "Dijkstra Plutus V4 minting and guarding transaction validates UPLC 1.2.0 case-on-data" do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    in1 = {:binary.copy(<<1>>, 32), 0}
    coll1 = {:binary.copy(<<2>>, 32), 0}

    mint_prog =
      {:program, {1, 2, 0},
       {:lam,
        {:case,
         {:apply, {:apply, {:builtin, :constr_data}, {:con, :integer, 0}},
          {:con, {:list, :data}, []}}, {{:lam, {:con, :unit, :unit}}}}}}

    guard_prog = {:program, {1, 2, 0}, {:lam, {:con, :unit, :unit}}}

    {:ok, mint_flat} = Flat.encode(mint_prog)
    {:ok, guard_flat} = Flat.encode(guard_prog)
    mint_cbor = Cbor.encode({:bytes, mint_flat})
    guard_cbor = Cbor.encode({:bytes, guard_flat})

    policy_id = Crypto.blake2b_224(<<4>> <> mint_cbor)
    guard_sh = Crypto.blake2b_224(<<4>> <> guard_cbor)

    redeemer_data = %{
      value: %{constr: {0, []}, raw: <<0xD8, 0x79, 0x80>>},
      raw: <<0xD8, 0x79, 0x80>>
    }

    redeemers = %{
      format: :map,
      entries: [
        {{1, 0}, {redeemer_data, {10_000_000, 100_000_000}}},
        {{6, 0}, {redeemer_data, {10_000_000, 100_000_000}}}
      ]
    }

    redeemers_cbor =
      Cbor.encode(
        {:map,
         [
           {{:array, [{:uint, 1}, {:uint, 0}]},
            {:array,
             [{:raw, <<0xD8, 0x79, 0x80>>}, {:array, [{:uint, 10_000_000}, {:uint, 100_000_000}]}]}},
           {{:array, [{:uint, 6}, {:uint, 0}]},
            {:array,
             [{:raw, <<0xD8, 0x79, 0x80>>}, {:array, [{:uint, 10_000_000}, {:uint, 100_000_000}]}]}}
         ]}
      )

    v4_cm = List.duplicate(1, 251)

    cm_cbor =
      Cbor.encode({:map, [{{:uint, 3}, {:array, Enum.map(v4_cm, &{:uint, &1})}}]})

    sdh = Crypto.blake2b_256(redeemers_cbor <> cm_cbor)

    token_out =
      mk_out(key_addr(0, pkh), 3_000_000, %{
        value: %{coin: 3_000_000, multiasset: %{policy_id => %{"v4tok" => 1}}}
      })

    tx =
      mk_signed_tx(
        %{
          inputs: [in1],
          collateral: [coll1],
          outputs_norm: [token_out],
          fee: 2_000_000,
          mint: [{policy_id, [{"v4tok", 1}]}],
          guards: {true, [{1, guard_sh}]},
          script_data_hash: sdh
        },
        %{
          plutus_v4: [mint_cbor, guard_cbor],
          redeemers: redeemers,
          redeemers_raw: redeemers_cbor
        }
      )

    pp =
      base_pparams(%{
        protocol_version: {12, 0},
        cost_models: %{v4: v4_cm},
        max_tx_ex_units: %{mem: 50_000_000, steps: 50_000_000_000}
      })

    state = %State{
      era: :dijkstra,
      epoch: 10,
      network_id: 0,
      utxo: %{
        in1 => mk_out(key_addr(0, pkh), 5_000_000),
        coll1 => mk_out(key_addr(0, pkh), 5_000_000)
      },
      pparams: pp
    }

    assert {:ok, next_state} = Ledger.apply_tx(tx, state, %{slot: 0, epoch: 10, network_id: 0})
    assert next_state.utxo[{tx.tx_id, 0}].value.multiasset == %{policy_id => %{"v4tok" => 1}}
  end

  test "Dijkstra Plutus V4 guarding script receives populated SubTxInfo inputs and required_top_level_guards" do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    top_in = {:binary.copy(<<0x31>>, 32), 0}
    sub_in = {:binary.copy(<<0x32>>, 32), 1}
    coll1 = {:binary.copy(<<0x33>>, 32), 0}

    un_list = {:builtin, :un_list_data}
    head = {:force, {:builtin, :head_list}}
    tail = {:force, {:builtin, :tail_list}}
    un_constr = {:builtin, :un_constr_data}
    snd_pair = {:force, {:force, {:builtin, :snd_pair}}}

    script_info_term =
      {:apply, head, {:apply, tail, {:apply, tail, {:apply, un_list, {:var, 1}}}}}

    top_tx_info_maybe =
      {:apply, head, {:apply, tail, {:apply, snd_pair, {:apply, un_constr, script_info_term}}}}

    top_tx_info = {:apply, head, {:apply, snd_pair, {:apply, un_constr, top_tx_info_maybe}}}
    sub_tx_list = {:apply, head, {:apply, un_list, top_tx_info}}
    first_sub_tx = {:apply, head, {:apply, un_list, sub_tx_list}}
    sub_inputs = {:apply, head, {:apply, tail, {:apply, tail, {:apply, un_list, first_sub_tx}}}}

    guard_prog =
      {:program, {1, 2, 0},
       {:lam,
        {:apply, {:lam, {:con, :unit, :unit}}, {:apply, head, {:apply, un_list, sub_inputs}}}}}

    {:ok, guard_flat} = Flat.encode(guard_prog)
    guard_cbor = Cbor.encode({:bytes, guard_flat})
    guard_sh = Crypto.blake2b_224(<<4>> <> guard_cbor)

    redeemer_data = %{
      value: %{constr: {0, []}, raw: <<0xD8, 0x79, 0x80>>},
      raw: <<0xD8, 0x79, 0x80>>
    }

    redeemers = %{
      format: :map,
      entries: [{{6, 0}, {redeemer_data, {10_000_000, 100_000_000}}}]
    }

    redeemers_cbor =
      Cbor.encode(
        {:map,
         [
           {{:array, [{:uint, 6}, {:uint, 0}]},
            {:array,
             [{:raw, <<0xD8, 0x79, 0x80>>}, {:array, [{:uint, 10_000_000}, {:uint, 100_000_000}]}]}}
         ]}
      )

    v4_cm = List.duplicate(1, 251)
    cm_cbor = Cbor.encode({:map, [{{:uint, 3}, {:array, Enum.map(v4_cm, &{:uint, &1})}}]})
    sdh = Crypto.blake2b_256(redeemers_cbor <> cm_cbor)

    sub_out = mk_out(key_addr(0, pkh), 4_000_000)

    sub_tx_base =
      mk_signed_tx(
        %{
          inputs: [sub_in],
          outputs_norm: [sub_out],
          fee: 0,
          required_top_level_guards: [{{1, guard_sh}, redeemer_data}]
        },
        %{}
      )

    sub_tx_id = Crypto.blake2b_256(:binary.copy(<<0xA1>>, 40))
    {:ok, sub_sig} = Crypto.ed25519_sign(seed, sub_tx_id)

    sub_tx = %{
      sub_tx_base
      | tx_id: sub_tx_id,
        witness_set: %{sub_tx_base.witness_set | vkeys: [{pub, sub_sig}]}
    }

    top_out = mk_out(key_addr(0, pkh), 3_000_000)

    top_tx =
      mk_signed_tx(
        %{
          inputs: [top_in],
          collateral: [coll1],
          outputs_norm: [top_out],
          fee: 2_000_000,
          guards: {true, [{1, guard_sh}]},
          sub_transactions: {true, [sub_tx]},
          sub_transactions_norm: [sub_tx],
          script_data_hash: sdh
        },
        %{
          plutus_v4: [guard_cbor],
          redeemers: redeemers,
          redeemers_raw: redeemers_cbor
        }
      )

    pp =
      base_pparams(%{
        protocol_version: {12, 0},
        cost_models: %{v4: v4_cm},
        max_tx_ex_units: %{mem: 50_000_000, steps: 50_000_000_000}
      })

    state = %State{
      era: :dijkstra,
      epoch: 10,
      network_id: 0,
      utxo: %{
        top_in => mk_out(key_addr(0, pkh), 5_000_000),
        sub_in => mk_out(key_addr(0, pkh), 4_000_000),
        coll1 => mk_out(key_addr(0, pkh), 5_000_000)
      },
      pparams: pp
    }

    assert {:ok, next_state} =
             Ledger.apply_tx(top_tx, state, %{slot: 0, epoch: 10, network_id: 0})

    assert Map.has_key?(next_state.utxo, {sub_tx.tx_id, 0})
    assert Map.has_key?(next_state.utxo, {top_tx.tx_id, 0})
    refute Map.has_key?(next_state.utxo, sub_in)
    refute Map.has_key?(next_state.utxo, top_in)
  end

  test "OutputTooBigUTxO uses variable map framing matching Haskell serialize at 5000-byte cliff" do
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    tx_in = {:binary.copy(<<0xAA>>, 32), 0}
    pid1 = :binary.copy(<<0x01>>, 28)
    pid2 = :binary.copy(<<0x02>>, 28)

    assets500 =
      for i <- 1..500, i != 200, into: %{} do
        {"token#{i}", 1}
      end
      |> Map.put("tokenPrice", 100)

    ma_5000 = %{
      pid1 => %{:binary.copy(<<0x55>>, 32) => 1},
      pid2 => assets500
    }

    in_coin = 200_000_000
    out_coin = 105_099_900
    fee = 1_000_000
    change_coin = in_coin - out_coin - fee

    out_ok =
      mk_out(key_addr(0, pkh), out_coin, %{
        format: :babbage,
        value: %{coin: out_coin, multiasset: ma_5000},
        raw: :binary.copy(<<0>>, 5045)
      })

    change_out = mk_out(key_addr(0, pkh), change_coin)

    tx_ok =
      mk_signed_tx(%{
        inputs: [tx_in],
        outputs_norm: [out_ok, change_out],
        fee: fee
      })

    pp = base_pparams(%{protocol_version: {8, 0}, max_val_size: 5_000})

    state = %State{
      era: :babbage,
      epoch: 104,
      network_id: 0,
      utxo: %{
        tx_in =>
          mk_out(key_addr(0, pkh), in_coin, %{
            value: %{coin: in_coin, multiasset: ma_5000}
          })
      },
      pparams: pp
    }

    assert {:ok, _} =
             Ledger.apply_tx(tx_ok, state, %{slot: 43_488_253, epoch: 104, network_id: 0})

    ma_5001 = put_in(ma_5000[pid2]["tokenPrice"], 300)

    out_too_big =
      mk_out(key_addr(0, pkh), out_coin, %{
        format: :babbage,
        value: %{coin: out_coin, multiasset: ma_5001},
        raw: :binary.copy(<<0>>, 5046)
      })

    tx_too_big =
      mk_signed_tx(%{
        inputs: [tx_in],
        outputs_norm: [out_too_big, change_out],
        fee: fee
      })

    state_big = put_in(state.utxo[tx_in].value.multiasset, ma_5001)

    assert {:error, "OutputTooBigUTxO"} =
             Ledger.apply_tx(tx_too_big, state_big, %{slot: 43_488_253, epoch: 104, network_id: 0})
  end
end
