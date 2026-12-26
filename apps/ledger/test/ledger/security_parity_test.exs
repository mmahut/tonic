defmodule Ledger.SecurityParityTest do
  use ExUnit.Case, async: true

  alias Ledger.{MemPackTxOut, PParams, PlutusEval, State, TxDecoder}
  alias Ledger.Rules.{Utxo, Utxow}
  alias Plutus.Flat

  defp key_addr(net, pay_hash) do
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

  defp mk_out(addr_info, coin, multiasset \\ %{}, extra \\ %{}) do
    Map.merge(
      %{
        address_info: addr_info,
        address: addr_info.raw,
        value: %{coin: coin, multiasset: multiasset},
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

  test "CRIT-02: canonical_value_size uses 2-byte indefinite map framing at >= 256 entries matching Haskell" do
    pid = :binary.copy(<<0x33>>, 28)
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    addr = key_addr(0, pkh)
    tx_in = {:binary.copy(<<1>>, 32), 0}

    assets =
      for i <- 0..255, into: %{} do
        name =
          if i < 255 do
            <<i::16, :binary.copy(<<0xAA>>, 15)::binary>>
          else
            <<i::16, :binary.copy(<<0xAA>>, 29)::binary>>
          end

        {name, 1}
      end

    ma = %{pid => assets}
    out = mk_out(addr, 5_000_000, ma)
    canonical_ma = {:map, [{{:bytes, pid}, {:map, Enum.map(assets, fn {n, q} -> {{:bytes, n}, {:uint, q}} end)}}]}
    expected_haskell_bytes = byte_size(Cbor.encode({:array, [{:uint, 4_800_000}, canonical_ma]})) - 1

    tx = %{
      body: %{
        raw: :binary.copy(<<0xA0>>, 40),
        inputs: [tx_in],
        outputs_norm: [%{out | value: %{coin: 4_800_000, multiasset: ma}}],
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
      witness_set: %{
        raw: <<0xA0>>,
        vkeys: nil,
        native_scripts: nil,
        bootstrap_witnesses: nil,
        plutus_v1: nil,
        plutus_v2: nil,
        plutus_v3: nil,
        plutus_v4: nil,
        plutus_data: nil,
        redeemers: nil
      },
      is_valid: true,
      auxiliary_data: nil,
      raw: :binary.copy(<<0xA0>>, 40),
      body_raw: :binary.copy(<<0xA0>>, 40),
      tx_id: :binary.copy(<<0x55>>, 32),
      aux_raw: nil
    }

    st_fail = %State{
      network_id: 0,
      utxo: %{tx_in => mk_out(addr, 5_000_000, ma)},
      pparams: %PParams{protocol_version: {10, 0}, max_val_size: expected_haskell_bytes - 1, min_fee_a: 0, min_fee_b: 0, coins_per_utxo_byte: 0}
    }

    assert {:error, "OutputTooBigUTxO"} = Utxo.validate(tx, st_fail, 10)

    st_ok = %{st_fail | pparams: %{st_fail.pparams | max_val_size: expected_haskell_bytes}}
    assert :ok = Utxo.validate(tx, st_ok, 10)
  end

  test "HIGH-07: Utxow accepts bootstrap witness satisfying required_signers" do
    {:ok, boot_vk} = Crypto.ed25519_derive_public(:binary.copy(<<0x41>>, 32))
    boot_sk = :binary.copy(<<0x41>>, 32)
    {:ok, in_vk} = Crypto.ed25519_derive_public(:binary.copy(<<0x42>>, 32))
    in_sk = :binary.copy(<<0x42>>, 32)
    in_pkh = Crypto.blake2b_224(in_vk)
    cc = :binary.copy(<<0x22>>, 32)
    attrs_raw = Cbor.encode({:map, []})
    boot_root = TxDecoder.bootstrap_address_root(boot_vk, cc, attrs_raw)

    tx_in = {:binary.copy(<<2>>, 32), 0}
    body_raw = :binary.copy(<<0xA1>>, 40)
    tx_id = Crypto.blake2b_256(body_raw)
    {:ok, in_sig} = Crypto.ed25519_sign(in_sk, tx_id)
    {:ok, boot_sig} = Crypto.ed25519_sign(boot_sk, tx_id)

    addr = key_addr(0, in_pkh)
    out = mk_out(addr, 4_800_000)

    tx = %{
      body: %{
        raw: :binary.copy(<<0xA0>>, 40),
        inputs: [tx_in],
        outputs_norm: [out],
        fee: 200_000,
        ttl: nil,
        certs: nil,
        withdrawals: nil,
        aux_data_hash: nil,
        validity_start: nil,
        mint: nil,
        script_data_hash: nil,
        collateral: nil,
        required_signers: [boot_root],
        network_id: nil,
        collateral_return_norm: nil,
        total_collateral: nil,
        reference_inputs: nil,
        voting_procedures: nil,
        proposal_procedures: nil,
        current_treasury: nil,
        donation: nil
      },
      witness_set: %{
        raw: <<0xA0>>,
        vkeys: [{in_vk, in_sig}],
        native_scripts: nil,
        bootstrap_witnesses: [{boot_vk, boot_sig, cc, attrs_raw}],
        plutus_v1: nil,
        plutus_v2: nil,
        plutus_v3: nil,
        plutus_v4: nil,
        plutus_data: nil,
        datums_raw: nil,
        redeemers: nil,
        redeemers_raw: nil
      },
      is_valid: true,
      auxiliary_data: nil,
      raw: body_raw,
      body_raw: body_raw,
      tx_id: tx_id,
      aux_raw: nil
    }

    st = %State{
      network_id: 0,
      utxo: %{tx_in => mk_out(addr, 5_000_000)},
      pparams: %PParams{protocol_version: {10, 0}, min_fee_a: 0, min_fee_b: 0, coins_per_utxo_byte: 0}
    }

    assert {:ok, _} = Utxow.validate_and_apply(tx, st, %{slot: 10}, %{})
  end

  test "HIGH-08: bootstrap_address_root uses fixed 0x58 0x40 prefix regardless of chain_code length" do
    vk = :binary.copy(<<0x11>>, 32)
    attrs = <<0xA0>>

    for cc <- [<<>>, :binary.copy(<<0x33>>, 16), :binary.copy(<<0x33>>, 32)] do
      expected =
        <<0x83, 0x00, 0x82, 0x00, 0x58, 0x40>>
        |> Kernel.<>(vk)
        |> Kernel.<>(cc)
        |> Kernel.<>(attrs)
        |> Crypto.sha3_256()
        |> Crypto.blake2b_224()

      assert TxDecoder.bootstrap_address_root(vk, cc, attrs) == expected
    end
  end

  test "HIGH-11: TxDecoder rejects 3-element wire tx with 0x9f auxiliary-data array" do
    body_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0}, {:array, [{:array, [{:bytes, :binary.copy(<<1>>, 32)}, {:uint, 0}]}]}},
           {{:uint, 1}, {:array, []}},
           {{:uint, 2}, {:uint, 200_000}}
         ]}
      )

    wits_raw = Cbor.encode({:map, []})
    indef_aux = <<0x9F, 0xA1, 0x00, 0x01, 0x80, 0xFF>>
    def_aux = <<0x82, 0xA1, 0x00, 0x01, 0x80>>

    indef_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, {:raw, indef_aux}]})
    def_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, {:raw, def_aux}]})

    assert {:error, :invalid_transaction} = TxDecoder.decode_tx(indef_tx)
    assert {:ok, _} = TxDecoder.decode_tx(def_tx)
  end

  test "HIGH-14: MemPackTxOut roundtrips 130-level nested native reference script" do
    pay = :binary.copy(<<0xAB>>, 28)
    raw_addr = <<0x60, pay::binary>>

    nested_cbor_term =
      Enum.reduce(1..130, {:array, [{:uint, 0}, {:bytes, pay}]}, fn _, acc ->
        {:array, [{:uint, 1}, {:array, [acc]}]}
      end)

    nested_script =
      Enum.reduce(1..130, {:sig, pay}, fn _, acc ->
        {:all, [acc]}
      end)

    native_raw = Cbor.encode(nested_cbor_term)
    script_bytes = Cbor.encode({:array, [{:uint, 0}, {:raw, native_raw}]})

    out = %{
      address: raw_addr,
      address_raw: raw_addr,
      address_info: %{
        type: :enterprise,
        network_id: 0,
        payment_cred: {0, pay},
        stake_cred: nil,
        raw: raw_addr,
        byron_attrs_size: 0
      },
      value: %{coin: 2_000_000, multiasset: %{}},
      datum: nil,
      script_ref: {{:native, %{raw: native_raw, ast: nested_script}}, script_bytes}
    }

    encoded = MemPackTxOut.encode(out)
    assert {:ok, decoded} = MemPackTxOut.decode(encoded)
    assert elem(decoded.script_ref, 0) |> elem(0) == :native
  end

  test "HIGH-15: V3 ScriptContext sorts TreasuryWithdrawals by network id before credential" do
    mainnet_script_cred = :binary.copy(<<0x00>>, 28)
    testnet_key_cred = :binary.copy(<<0xFF>>, 28)

    mainnet_reward = <<0xF::4, 0x1::4, mainnet_script_cred::binary>>
    testnet_reward = <<0xE::4, 0x0::4, testnet_key_cred::binary>>

    {:ok, flat_ok} = Flat.encode({:program, {1, 1, 0}, {:lam, {:con, :unit, :unit}}})
    cbor_script = Cbor.encode({:bytes, flat_ok})
    sh = Crypto.blake2b_224(<<3>> <> cbor_script)

    in_ref = {:binary.copy(<<1>>, 32), 0}
    in_addr = key_addr(0, :binary.copy(<<0x11>>, 28))

    action =
      {:treasury_withdrawals, [{mainnet_reward, 1_000_000}, {testnet_reward, 2_000_000}], nil}

    proposal =
      {100_000_000_000, testnet_reward, action, {"https://example.com", :binary.copy(<<0>>, 32)}}

    tx = %{
      body: %{
        inputs: [in_ref],
        outputs_norm: [],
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
        proposal_procedures: [proposal],
        current_treasury: nil,
        donation: nil
      },
      witness_set: %{
        raw: <<0xA0>>,
        vkeys: nil,
        native_scripts: nil,
        bootstrap_witnesses: nil,
        plutus_v1: nil,
        plutus_v2: nil,
        plutus_v3: [cbor_script],
        plutus_v4: nil,
        plutus_data: nil,
        redeemers: %{{5, 0} => {%{value: {:int, 0}}, {1_000_000, 10_000_000}}}
      },
      is_valid: true,
      auxiliary_data: nil,
      raw: <<>>,
      body_raw: <<>>,
      tx_id: :binary.copy(<<0x44>>, 32),
      aux_raw: nil
    }

    state = %State{
      utxo: %{in_ref => mk_out(in_addr, 5_000_000)},
      pparams: %PParams{protocol_version: {10, 0}, cost_models: %{v3: List.duplicate(1, 300)}}
    }

    {:ok, [result]} =
      PlutusEval.inspect_scripts(
        tx,
        state,
        %{slot: 10},
        [{{5, 0}, sh, {:proposing, 0, proposal}}],
        %{sh => {:plutus_v3, cbor_script}},
        %{},
        %{{5, 0} => {%{value: {:int, 0}}, {1_000_000, 10_000_000}}}
      )

    {:constr, 0, [_tx_info, _redeemer, {:constr, 5, [{:i, 0}, {:constr, 0, [_dep, _ret, {:constr, 2, [{:map, wdrl_pairs}, _]}]}]}]} =
      result.context_data

    assert [{first_cred, {:i, 2_000_000}}, {second_cred, {:i, 1_000_000}}] = wdrl_pairs
    assert first_cred == {:constr, 0, [{:b, testnet_key_cred}]}
    assert second_cred == {:constr, 1, [{:b, mainnet_script_cred}]}
  end
end
