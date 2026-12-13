defmodule TonicNode.TestChainHelper do
  alias Ledger.{PParams, State, TxDecoder}

  def key_addr(seed, net \\ 0) do
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    raw = <<6::4, net::4, pkh::binary-size(28)>>
    {pub, pkh, raw}
  end

  def make_utxo_out(raw_addr, coin) do
    %{
      address_info: TxDecoder.parse_address(raw_addr),
      address: raw_addr,
      address_raw: raw_addr,
      value: %{coin: coin, multiasset: %{}},
      value_raw: Cbor.encode({:uint, coin}),
      datum: nil,
      script_ref: nil,
      raw: Cbor.encode({:map, [{{:uint, 0}, {:bytes, raw_addr}}, {{:uint, 1}, {:uint, coin}}]})
    }
  end

  def build_signed_tx(inputs, outputs, fee, sign_seeds) do
    body_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0},
            {:tag, 258,
             {:array, Enum.map(inputs, fn {txid, ix} -> {:array, [{:bytes, txid}, {:uint, ix}]} end)}}},
           {{:uint, 1},
            {:array,
             Enum.map(outputs, fn {addr, coin} ->
               {:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, coin}}]}
             end)}},
           {{:uint, 2}, {:uint, fee}}
         ]}
      )

    tx_id = Crypto.blake2b_256(body_raw)

    vkeys =
      Enum.map(sign_seeds, fn seed ->
        {:ok, pub} = Crypto.ed25519_derive_public(seed)
        {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)
        {:array, [{:bytes, pub}, {:bytes, sig}]}
      end)

    wits_raw = Cbor.encode({:map, [{{:uint, 0}, {:array, vkeys}}]})
    raw_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, true, nil]})
    {tx_id, raw_tx, body_raw, wits_raw}
  end

  def build_conway_block(block_no, slot, prev_hash, txs_info) do
    bodies_list = Enum.map(txs_info, fn {_, _, body_raw, _} -> {:raw, body_raw} end)
    wits_list = Enum.map(txs_info, fn {_, _, _, wits_raw} -> {:raw, wits_raw} end)

    bodies_raw = Cbor.encode({:array, bodies_list})
    wits_raw = Cbor.encode({:array, wits_list})
    aux_raw = Cbor.encode({:map, []})
    invalid_raw = Cbor.encode({:array, []})

    body_size =
      byte_size(bodies_raw) + byte_size(wits_raw) + byte_size(aux_raw) + byte_size(invalid_raw)

    body_hash =
      Crypto.blake2b_256(
        Crypto.blake2b_256(bodies_raw) <>
          Crypto.blake2b_256(wits_raw) <>
          Crypto.blake2b_256(aux_raw) <>
          Crypto.blake2b_256(invalid_raw)
      )

    header_body_cbor =
      Cbor.encode(
        {:array,
         [
           {:uint, block_no},
           {:uint, slot},
           if(prev_hash, do: {:bytes, prev_hash}, else: {:simple, 22}),
           {:bytes, :binary.copy(<<1>>, 32)},
           {:bytes, :binary.copy(<<2>>, 32)},
           {:array, [{:bytes, :binary.copy(<<3>>, 64)}, {:bytes, :binary.copy(<<4>>, 80)}]},
           {:uint, body_size},
           {:bytes, body_hash},
           {:array, [{:bytes, :binary.copy(<<5>>, 32)}, {:uint, 0}, {:uint, 0}, {:bytes, :binary.copy(<<6>>, 64)}]},
           {:array, [{:uint, 10}, {:uint, 0}]}
         ]}
      )

    raw_header = Cbor.encode({:array, [{:raw, header_body_cbor}, {:bytes, :binary.copy(<<7>>, 448)}]})
    hash = Crypto.blake2b_256(raw_header)

    raw_block =
      Cbor.encode(
        {:array,
         [
           {:raw, raw_header},
           {:raw, bodies_raw},
           {:raw, wits_raw},
           {:raw, aux_raw},
           {:raw, invalid_raw}
         ]}
      )

    raw_wrapped = Cbor.encode({:array, [{:uint, 7}, {:raw, raw_block}]})
    %{slot: slot, block_no: block_no, hash: hash, prev_hash: prev_hash, raw_wrapped: raw_wrapped}
  end

  def base_ledger_state do
    State.new(
      epoch: 0,
      network_id: 0,
      pparams: %PParams{protocol_version: {10, 0}}
    )
  end
end
