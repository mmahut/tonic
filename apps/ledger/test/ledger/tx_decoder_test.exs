defmodule Ledger.TxDecoderTest do
  use ExUnit.Case, async: true

  alias Ledger.TxDecoder

  defp base_body_term(inputs) do
    addr = <<0x61>> <> :binary.copy(<<0x11>>, 28)

    {:map,
     [
       {{:uint, 0}, {:array, inputs}},
       {{:uint, 1},
        {:array,
         [
           {:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 2_000_000}}]}
         ]}},
       {{:uint, 2}, {:uint, 170_000}},
       {{:uint, 3}, {:uint, 180_000_000}}
     ]}
  end

  test "decodes 3-element wire transaction with null auxiliary data" do
    txin_id = :binary.copy(<<0xAB>>, 32)
    body_term = base_body_term([{:array, [{:bytes, txin_id}, {:uint, 1}]}])
    body_raw = Cbor.encode(body_term)
    raw = Cbor.encode({:array, [{:raw, body_raw}, {:map, []}, {:simple, 22}]})

    assert {:ok, tx} = TxDecoder.decode_tx(raw)
    assert tx.is_valid == true
    assert tx.auxiliary_data == nil
    assert tx.aux_raw == nil
    assert tx.tx_id == Crypto.blake2b_256(body_raw)
  end

  test "decodes 3-element wire transaction with Shelley map auxiliary data" do
    txin_id = :binary.copy(<<0xCD>>, 32)
    body_term = base_body_term([{:array, [{:bytes, txin_id}, {:uint, 0}]}])
    body_raw = Cbor.encode(body_term)
    aux_raw = Cbor.encode({:map, [{{:uint, 674}, {:text, "hello"}}]})
    raw = Cbor.encode({:array, [{:raw, body_raw}, {:map, []}, {:raw, aux_raw}]})

    assert {:ok, tx} = TxDecoder.decode_tx(raw)
    assert tx.is_valid == true
    assert tx.auxiliary_data != nil
    assert tx.aux_raw == aux_raw
    assert tx.tx_id == Crypto.blake2b_256(body_raw)
  end

  test "rejects 3-element wire transaction with duplicate inputs" do
    txin = {:array, [{:bytes, :binary.copy(<<0xEF>>, 32)}, {:uint, 0}]}
    body_term = base_body_term([txin, txin])
    raw = Cbor.encode({:array, [body_term, {:map, []}, {:simple, 22}]})

    assert {:error, :invalid_transaction} = TxDecoder.decode_tx(raw)
  end

  test "guards Dijkstra transaction order unless era: :dijkstra and handles arbitrary BootstrapWitness chain_code" do
    txin_id = :binary.copy(<<0x12>>, 32)
    body_term = base_body_term([{:array, [{:bytes, txin_id}, {:uint, 0}]}])
    dijkstra_raw = Cbor.encode({:array, [body_term, {:map, []}, {:simple, 22}, {:simple, 21}]})

    assert {:error, :invalid_transaction} = TxDecoder.decode_tx(dijkstra_raw)
    assert {:ok, _tx} = TxDecoder.decode_tx(dijkstra_raw, era: :dijkstra)

    three_elem_raw = Cbor.encode({:array, [body_term, {:map, []}, {:simple, 22}]})
    legacy_valid_raw = Cbor.encode({:array, [body_term, {:map, []}, true, {:simple, 22}]})
    legacy_invalid_raw = Cbor.encode({:array, [body_term, {:map, []}, false, {:simple, 22}]})
    block_invalid_raw = Cbor.encode({:array, [body_term, {:map, []}, {:simple, 22}, false]})

    assert {:ok, tx_3} = TxDecoder.decode_tx(three_elem_raw, era: :dijkstra, mode: :mempool)
    assert tx_3.is_valid == true

    assert {:ok, tx_legacy} =
             TxDecoder.decode_tx(legacy_valid_raw, era: :dijkstra, mode: :mempool)

    assert tx_legacy.is_valid == true
    assert {:error, :invalid_transaction} = TxDecoder.decode_tx(legacy_invalid_raw, era: :dijkstra, mode: :mempool)
    assert {:error, :invalid_transaction} = TxDecoder.decode_tx(dijkstra_raw, era: :dijkstra, mode: :mempool)
    assert {:error, :invalid_transaction} = TxDecoder.decode_tx(block_invalid_raw, era: :dijkstra, mode: :mempool)
    assert {:ok, %{is_valid: false}} = TxDecoder.decode_tx(block_invalid_raw, era: :dijkstra)

    vkey = :binary.copy(<<0xAA>>, 32)
    attrs_raw = <<0xA0>>

    for cc <- [<<>>, <<1, 2, 3>>, :binary.copy(<<0xBB>>, 32)] do
      root = TxDecoder.bootstrap_address_root(vkey, cc, attrs_raw)
      assert byte_size(root) == 28
    end
  end
end
