defmodule Codec.ConwaySecurityParityTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.{Address, Block, Metadata, Transaction}

  defp encode_noncanonical_uint0_byron_addr(addr_type_raw, attr1_raw, attr2_raw) do
    root = :binary.copy(<<0xAA>>, 28)

    attrs_entries =
      []
      |> then(fn acc ->
        if attr1_raw, do: [{{:uint, 1}, {:bytes, attr1_raw}} | acc], else: acc
      end)
      |> then(fn acc ->
        if attr2_raw, do: [{{:uint, 2}, {:bytes, attr2_raw}} | acc], else: acc
      end)
      |> Enum.reverse()

    attrs_bin = Cbor.encode({:map, attrs_entries})
    payload = <<0x83>> <> Cbor.encode({:bytes, root}) <> attrs_bin <> addr_type_raw
    crc = :erlang.crc32(payload)
    Cbor.encode({:array, [{:tag, 24, {:bytes, payload}}, {:uint, crc}]})
  end

  test "HIGH-10: Conway Byron address enforces canonical addr_type, attr 1, and attr 2 while keeping wide outer array valid" do
    valid =
      encode_noncanonical_uint0_byron_addr(
        <<0x00>>,
        Cbor.encode({:bytes, "path"}),
        Cbor.encode({:uint, 2})
      )

    assert {:ok, {:byron, _, _}} = Address.decode_payment_address(valid)

    wide_head_payload =
      <<0x98, 0x03>> <>
        Cbor.encode({:bytes, :binary.copy(<<0xAA>>, 28)}) <>
        Cbor.encode({:map, []}) <>
        <<0x00>>

    wide_addr =
      Cbor.encode(
        {:array,
         [{:tag, 24, {:bytes, wide_head_payload}}, {:uint, :erlang.crc32(wide_head_payload)}]}
      )

    assert {:ok, {:byron, _, _}} = Address.decode_payment_address(wide_addr)

    bad_type = encode_noncanonical_uint0_byron_addr(<<0x18, 0x00>>, nil, nil)
    assert {:error, _} = Address.decode_payment_address(bad_type)

    bad_attr1 = encode_noncanonical_uint0_byron_addr(<<0x00>>, <<0x58, 0x02, "ab">>, nil)
    assert {:error, _} = Address.decode_payment_address(bad_attr1)

    bad_attr2 = encode_noncanonical_uint0_byron_addr(<<0x00>>, nil, <<0x18, 0x02>>)
    assert {:error, _} = Address.decode_payment_address(bad_attr2)
  end

  test "HIGH-11: Conway production transaction and block decoders reject indefinite 0x9f auxiliary-data array" do
    indef_aux = <<0x9F, 0xA1, 0x00, 0x01, 0x80, 0xFF>>
    def_aux = <<0x82, 0xA1, 0x00, 0x01, 0x80>>

    assert {:error, _} =
             Metadata.decode_auxiliary_data(elem(Cbor.decode(indef_aux), 1), :conway_strict)

    assert {:ok, %{format: :array}} =
             Metadata.decode_auxiliary_data(elem(Cbor.decode(def_aux), 1), :conway_strict)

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

    indef_tx_raw =
      Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, true, {:raw, indef_aux}]})

    def_tx_raw =
      Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, true, {:raw, def_aux}]})

    {:ok, indef_ann} = Cbor.decode(indef_tx_raw)
    {:ok, def_ann} = Cbor.decode(def_tx_raw)

    assert {:error, :invalid_transaction} = Transaction.decode_transaction(indef_ann)
    assert {:ok, _} = Transaction.decode_transaction(def_ann)

    assert {:ok, _} =
             Block.decode_block(
               elem(
                 Cbor.decode(
                   Cbor.encode(
                     {:array,
                      [
                        {:array,
                         [
                           {:array,
                            [
                              {:uint, 0},
                              {:uint, 0},
                              nil,
                              {:bytes, :binary.copy(<<0>>, 32)},
                              {:bytes, :binary.copy(<<0>>, 32)},
                              {:array,
                               [
                                 {:bytes, :binary.copy(<<0>>, 64)},
                                 {:bytes, :binary.copy(<<0>>, 80)}
                               ]},
                              {:uint, 0},
                              {:bytes, :binary.copy(<<0>>, 32)},
                              {:array,
                               [
                                 {:bytes, :binary.copy(<<0>>, 32)},
                                 {:uint, 0},
                                 {:uint, 0},
                                 {:bytes, :binary.copy(<<0>>, 64)}
                               ]},
                              {:array, [{:uint, 10}, {:uint, 0}]}
                            ]},
                           {:bytes, :binary.copy(<<0>>, 448)}
                         ]},
                        {:array, [{:raw, body_raw}]},
                        {:array, [{:raw, wits_raw}]},
                        {:map, [{{:uint, 0}, {:raw, def_aux}}]},
                        {:array, []}
                      ]}
                   )
                 ),
                 1
               )
             )

    indef_blk_raw =
      Cbor.encode(
        {:array,
         [
           {:array,
            [
              {:array,
               [
                 {:uint, 0},
                 {:uint, 0},
                 nil,
                 {:bytes, :binary.copy(<<0>>, 32)},
                 {:bytes, :binary.copy(<<0>>, 32)},
                 {:array, [{:bytes, :binary.copy(<<0>>, 64)}, {:bytes, :binary.copy(<<0>>, 80)}]},
                 {:uint, 0},
                 {:bytes, :binary.copy(<<0>>, 32)},
                 {:array,
                  [
                    {:bytes, :binary.copy(<<0>>, 32)},
                    {:uint, 0},
                    {:uint, 0},
                    {:bytes, :binary.copy(<<0>>, 64)}
                  ]},
                 {:array, [{:uint, 10}, {:uint, 0}]}
               ]},
              {:bytes, :binary.copy(<<0>>, 448)}
            ]},
           {:array, [{:raw, body_raw}]},
           {:array, [{:raw, wits_raw}]},
           {:map, [{{:uint, 0}, {:raw, indef_aux}}]},
           {:array, []}
         ]}
      )

    assert {:error, :invalid_block} = Block.decode_block(elem(Cbor.decode(indef_blk_raw), 1))
  end
end
