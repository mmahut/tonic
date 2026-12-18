defmodule Ledger.TxRulesTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.Plutus, as: CodecPlutus
  alias Ledger.{PParams, PlutusEval, State, TxDecoder}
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
        raw: Cbor.encode({:map, [{{:uint, 0}, {:bytes, addr_info.raw}}, {{:uint, 1}, {:uint, coin}}]})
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

    redeemers_cbor = Cbor.encode({:array, [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}, {:array, [{:uint, 1_000_000}, {:uint, 10_000_000}]}]}]})

    redeemers = %{
      format: :map,
      entries: [{{0, 0}, {%{value: {:int, 0}, raw: <<0>>}, {1_000_000, 10_000_000}}}],
      raw: redeemers_cbor
    }

    cms = %{v3: List.duplicate(1, 300)}
    pp = base_pparams(%{cost_models: cms, max_ref_scripts_size_per_tx: 204_800})

    cm_cbor =
      Cbor.encode(
        {:map, [{{:uint, 2}, {:array, Enum.map(cms.v3, &{:uint, &1})}}]}
      )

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
        ref_in => mk_out(key_addr(0, pkh), 2_000_000, %{script_ref: {huge_ref_script, :binary.copy(<<0>>, 210_000)}})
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
    state = %State{utxo: %{in_ref => mk_out(key_addr(0, tx.pkh), 5_000_000)}, pparams: base_pparams()}

    assert {:error, "OutputBootAddrAttrsTooBig"} =
             Utxo.validate(tx, state, %{slot: 0, epoch: 10, network_id: 0})
  end

  test "B12: duplicate keys in map-form redeemers use last-wins semantics" do
    raw_map =
      <<0xA2, 0x82, 0x00, 0x00, 0x82, 0x01, 0x82, 0x19, 0x03, 0xE8, 0x19, 0x03, 0xE8, 0x82,
        0x00, 0x00, 0x82, 0x02, 0x82, 0x19, 0x07, 0xD0, 0x19, 0x0B, 0xB8>>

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
    script_addr = %{type: :enterprise, network: 0, payment_cred: {1, sh}, stake_cred: nil, raw: <<7::4, 0::4, sh::binary>>, byron_attrs_size: 0}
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

  test "M2: forecast horizon uses forecast_slot, ceil epoch, and exclusive upper bound" do
    era_history = %{
      stability_window: 129_600,
      system_start_ms: 0,
      eras: [
        %{start_slot: 0, start_epoch: 0, start_time_ms: 0, end_slot: 86_400, epoch_size: 21_600, slot_length_ms: 20_000},
        %{start_slot: 86_400, start_epoch: 4, start_time_ms: 1_728_000_000, end_slot: nil, epoch_size: 432_000, slot_length_ms: 1_000}
      ]
    }

    {:ok, flat_ok} = Flat.encode({:program, {1, 1, 0}, {:lam, {:con, :unit, :unit}}})
    cbor_script = Cbor.encode({:bytes, flat_ok})
    sh = Crypto.blake2b_224(<<3>> <> cbor_script)
    in_ref = {:binary.copy(<<1>>, 32), 0}
    script_addr = %{type: :enterprise, network: 0, payment_cred: {1, sh}, stake_cred: nil, raw: <<7::4, 0::4, sh::binary>>, byron_attrs_size: 0}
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
             PlutusEval.evaluate_scripts(tx_at_horizon, state, ctx, purposes, scripts, %{}, redeemers)

    tx_before_horizon = mk_signed_tx(%{inputs: [in_ref], ttl: 141_350_399})
    assert {:ok, true} =
             PlutusEval.evaluate_scripts(tx_before_horizon, state, ctx, purposes, scripts, %{}, redeemers)

    ctx_at_302399 = %{slot: 141_220_799, forecast_slot: 141_220_799, era_history: era_history}
    assert {:error, "OutsideForecast"} =
             PlutusEval.evaluate_scripts(tx_at_horizon, state, ctx_at_302399, purposes, scripts, %{}, redeemers)

    ctx_exact_boundary = %{slot: 141_220_800, forecast_slot: 141_220_800, era_history: era_history}
    assert {:ok, true} =
             PlutusEval.evaluate_scripts(tx_at_horizon, state, ctx_exact_boundary, purposes, scripts, %{}, redeemers)

    tx_next_epoch_horizon = mk_signed_tx(%{inputs: [in_ref], ttl: 141_782_400})
    assert {:error, "OutsideForecast"} =
             PlutusEval.evaluate_scripts(tx_next_epoch_horizon, state, ctx_exact_boundary, purposes, scripts, %{}, redeemers)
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
      value: %{metadata: nil, native_scripts: nil, plutus_v1: [<<1, 2, 3>>], plutus_v2: nil, plutus_v3: nil},
      raw: <<0xA0>>
    }
    tx = mk_signed_tx(%{aux_data_hash: Crypto.blake2b_256(<<0xA0>>)}, %{}, true, aux)
    in_ref = {:binary.copy(<<1>>, 32), 0}
    state = %State{utxo: %{in_ref => mk_out(key_addr(0, tx.pkh), 5_000_000)}, pparams: base_pparams()}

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

    tx_body = {:map, [{{:uint, 0}, {:array, []}}, {{:uint, 1}, {:array, [tx_out]}}, {{:uint, 2}, {:uint, 100}}]}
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
    byron_wire = Cbor.encode({:array, [{:tag, 24, {:bytes, payload}}, {:uint, :erlang.crc32(payload)}]})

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
      pparams: base_pparams(%{key_deposit: 2_000_000, drep_deposit: 500_000_000, gov_action_deposit: 100_000_000_000})
    }

    certs = [
      {:reg_deposit, cred_unreg, 999},
      {:unreg_deposit, cred_unreg, 999},
      {:unreg_deposit, {:stake_key, :binary.copy(<<0x44>>, 28)}, 5_000_000}
    ]

    assert {2_000_000, 2_000_000} = Certs.cert_deposits_and_refunds(state, certs)
    assert {0, 777_777} = Certs.cert_deposits_and_refunds(state, [{:unreg_drep, {0, pkh}, 777_777}])

    bad_prop = {999, <<0xE0, pkh::binary>>, :info_action, {"", <<0::256>>}}
    tx = mk_signed_tx(%{inputs: [in_ref], proposal_procedures: [bad_prop], outputs_norm: [mk_out(key_addr(0, pkh), 4_800_000)]}, %{}, false)
    assert {:error, "ValueNotConservedUTxO"} = Utxo.validate(tx, state, 0, %{})
  end

  test "M8 & M9: PV11 VRF uniqueness and pool metadata hash <= 32 bytes" do
    p1 = :binary.copy(<<0x11>>, 28)
    p2 = :binary.copy(<<0x22>>, 28)
    vrf1 = :binary.copy(<<0xA1>>, 32)
    vrf2 = :binary.copy(<<0xA2>>, 32)
    rew = <<0xE0, p1::binary>>

    state = %State{epoch: 10, network_id: 0, pparams: base_pparams(%{protocol_version: {11, 0}})}

    bad_meta_cert = {:pool_reg, p1, vrf1, 0, 340_000_000, {1, 100}, rew, [], [], {"https://x", :binary.copy(<<9>>, 64)}}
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

    assert {:ok, _} = Gov.apply_gov(st10, tx_id, [], [{{4, pool}, [{gaid_17, {1, nil}}, {gaid_33, {1, nil}}]}], [])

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
               Gov.apply_gov(st9, tx_id, [{100_000_000_000, ret_acct, disallowed, {"", <<0::256>>}}], [], [])
    end

    assert {:ok, _} =
             Gov.apply_gov(st9, tx_id, [{100_000_000_000, ret_acct, :info_action, {"", <<0::256>>}}], [], [])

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
      {:apply,
       {:force, {:builtin, :head_list}},
       {:apply,
        {:force, {:force, {:builtin, :snd_pair}}},
        {:apply, {:builtin, :un_constr_data}, {:var, 1}}}}

    tx_info_fields =
      {:apply,
       {:force, {:force, {:builtin, :snd_pair}}},
       {:apply, {:builtin, :un_constr_data}, ctx_field}}

    drop_n = fn term, n ->
      Enum.reduce(1..n, term, fn _, acc -> {:apply, {:force, {:builtin, :tail_list}}, acc} end)
    end

    valid_range = {:apply, {:force, {:builtin, :head_list}}, drop_n.(tx_info_fields, 7)}
    range_fields = {:apply, {:force, {:force, {:builtin, :snd_pair}}}, {:apply, {:builtin, :un_constr_data}, valid_range}}
    upper_bound = {:apply, {:force, {:builtin, :head_list}}, {:apply, {:force, {:builtin, :tail_list}}, range_fields}}
    upper_fields = {:apply, {:force, {:force, {:builtin, :snd_pair}}}, {:apply, {:builtin, :un_constr_data}, upper_bound}}
    upper_closure = {:apply, {:force, {:builtin, :head_list}}, {:apply, {:force, {:builtin, :tail_list}}, upper_fields}}
    closure_tag = {:apply, {:force, {:force, {:builtin, :fst_pair}}}, {:apply, {:builtin, :un_constr_data}, upper_closure}}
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
            {:delay, {:con, :unit, :unit}}},
           {:delay, :error}}}}}}

    {:ok, flat} = Flat.encode({:program, {1, 0, 0}, check_term})
    cbor_script = Cbor.encode({:bytes, flat})
    sh = Crypto.blake2b_224(<<2>> <> cbor_script)
    in_ref = {:binary.copy(<<1>>, 32), 0}
    script_addr = %{type: :enterprise, network: 0, payment_cred: {1, sh}, stake_cred: nil, raw: <<7::4, 0::4, sh::binary>>, byron_attrs_size: 0}
    purposes = [{{0, 0}, sh, {:spending, in_ref, {:i, 0}}}]
    scripts = %{sh => {:plutus_v2, cbor_script}}
    redeemers = %{{0, 0} => {%{value: {:int, 0}}, {10_000_000, 100_000_000}}}

    base_state = fn pv ->
      %State{
        utxo: %{in_ref => mk_out(script_addr, 5_000_000, %{datum: {:inline, %{value: {:int, 0}}}})},
        pparams: base_pparams(%{protocol_version: pv, cost_models: %{v2: List.duplicate(1, 175)}})
      }
    end

    tx_ttl_only = mk_signed_tx(%{inputs: [in_ref], validity_start: nil, ttl: 100})
    tx_both_bounds = mk_signed_tx(%{inputs: [in_ref], validity_start: 10, ttl: 100})

    assert {:ok, true} =
             PlutusEval.evaluate_scripts(tx_ttl_only, base_state.({7, 0}), %{slot: 0}, purposes, scripts, %{}, redeemers)

    assert {:ok, false} =
             PlutusEval.evaluate_scripts(tx_both_bounds, base_state.({7, 0}), %{slot: 0}, purposes, scripts, %{}, redeemers)

    assert {:ok, false} =
             PlutusEval.evaluate_scripts(tx_ttl_only, base_state.({9, 0}), %{slot: 0}, purposes, scripts, %{}, redeemers)
  end
end
