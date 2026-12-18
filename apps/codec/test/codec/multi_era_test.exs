defmodule Codec.MultiEraTest do
  use ExUnit.Case, async: true

  alias Codec.MultiEra

  defp read_chunk_blocks(imm_dir, chunk) do
    chunk_bin = File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".chunk"))

    sec_bin =
      File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".secondary"))

    entries =
      for <<block_offset::64-big, _::16, _::16, _::32, header_hash::binary-size(32),
            _::64 <- sec_bin>> do
        {block_offset, header_hash}
      end

    offsets = Enum.map(entries, &elem(&1, 0)) |> Enum.drop(1) |> Kernel.++([byte_size(chunk_bin)])

    Enum.zip(entries, offsets)
    |> Enum.map(fn {{offset, expected_hash}, next_offset} ->
      {binary_part(chunk_bin, offset, next_offset - offset), expected_hash}
    end)
  end

  test "decodes Preprod blocks across Shelley, Allegra, Mary, Alonzo, Babbage, and Conway chunks" do
    imm_dir = "/home/spark/code/tonic/oracle/data/preprod/db/immutable"

    if File.exists?(Path.join(imm_dir, "00004.chunk")) do
      expectations = [
        {4, :shelley, :tpraos},
        {24, :allegra, :tpraos},
        {44, :mary, :tpraos},
        {64, :alonzo, :tpraos},
        {164, :babbage, :praos},
        {3184, :conway, :praos}
      ]

      for {chunk, expected_era, expected_consensus} <- expectations do
        blocks = read_chunk_blocks(imm_dir, chunk)
        assert blocks != []

        for {raw, expected_hash} <- blocks do
          assert {:ok, blk} = MultiEra.decode_wrapped_block(raw)
          assert blk.era == expected_era
          assert blk.consensus_era == expected_consensus
          assert blk.header.hash == expected_hash
        end
      end
    end
  end

  test "pre-Conway witness sets allow empty redeemers and pre-Conway mints allow empty maps" do
    {:ok, wit_ann} = Cbor.decode(<<0xA1, 0x05, 0x80>>)

    assert {:ok, %{redeemers: %{format: :array, entries: []}}} =
             Codec.Conway.Transaction.decode_transaction_witness_set(wit_ann, era: :alonzo)

    assert {:ok, %{redeemers: %{format: :array, entries: []}}} =
             Codec.Conway.Transaction.decode_transaction_witness_set(wit_ann, era: :babbage)

    assert {:error, :empty_list} =
             Codec.Conway.Transaction.decode_transaction_witness_set(wit_ann, era: :conway)

    {:ok, empty_map_ann} = Cbor.decode(<<0xA0>>)

    assert {:ok, []} = Codec.Conway.Transaction.decode_mint(empty_map_ann, era: :babbage)

    assert {:error, :empty_collection} =
             Codec.Conway.Transaction.decode_mint(empty_map_ann, era: :conway)
  end

  test "pre-Conway values and mints accept and prune zeros and indefinite arrays while Conway rejects" do
    pid_a = :binary.copy(<<0x11>>, 28)
    pid_b = :binary.copy(<<0x22>>, 28)

    ma_zero_cbor =
      Cbor.encode(
        {:map,
         [
           {{:bytes, pid_a},
            {:map, [{{:bytes, "F1"}, {:uint, 0}}, {{:bytes, "F2"}, {:uint, 1}}]}},
           {{:bytes, pid_b}, {:map, [{{:bytes, "Z"}, {:uint, 0}}]}}
         ]}
      )

    {:ok, ma_zero_ann} = Cbor.decode(ma_zero_cbor)

    assert {:ok, [{^pid_a, [{"F2", 1}]}]} =
             Codec.Conway.Transaction.decode_multiasset_positive_coin(ma_zero_ann, era: :babbage)

    assert {:error, :uint_out_of_range} =
             Codec.Conway.Transaction.decode_multiasset_positive_coin(ma_zero_ann, era: :conway)

    val_indef_raw = <<0x9F>> <> Cbor.encode({:uint, 1_500_000}) <> ma_zero_cbor <> <<0xFF>>
    {:ok, val_indef_ann} = Cbor.decode(val_indef_raw)

    assert {:ok, {:value, 1_500_000, [{^pid_a, [{"F2", 1}]}]}} =
             Codec.Conway.Transaction.decode_value(val_indef_ann, era: :babbage)

    mint_zero_cbor =
      Cbor.encode(
        {:map,
         [
           {{:bytes, pid_a}, {:map, [{{:bytes, "F1"}, {:uint, 0}}, {{:bytes, "A"}, {:int, -1}}]}},
           {{:bytes, pid_b}, {:map, [{{:bytes, "Z"}, {:uint, 0}}]}}
         ]}
      )

    {:ok, mint_zero_ann} = Cbor.decode(mint_zero_cbor)

    assert {:ok, [{^pid_a, [{"A", -1}]}]} =
             Codec.Conway.Transaction.decode_mint(mint_zero_ann, era: :babbage)

    assert {:error, :zero_not_allowed} =
             Codec.Conway.Transaction.decode_mint(mint_zero_ann, era: :conway)
  end

  test "pre-Conway certificates preserve duplicates and sets deduplicate when unique is false" do
    cred = {:array, [{:uint, 0}, {:bytes, :binary.copy(<<0xAA>>, 28)}]}
    reg_cert = {:array, [{:uint, 0}, cred]}
    dup_certs_raw = Cbor.encode({:array, [reg_cert, reg_cert]})
    {:ok, dup_certs_ann} = Cbor.decode(dup_certs_raw)

    assert {:ok, {false, [{:reg_cert, _}, {:reg_cert, _}]}} =
             Codec.Conway.Certificates.decode_certificates(dup_certs_ann, era: :babbage)

    assert {:error, :duplicate_element} =
             Codec.Conway.Certificates.decode_certificates(dup_certs_ann, era: :conway)

    {:ok, dup_set_ann} = Cbor.decode(Cbor.encode({:array, [{:uint, 1}, {:uint, 1}, {:uint, 2}]}))

    assert {:ok, {false, [1, 2]}} =
             Codec.Conway.Helpers.decode_set(dup_set_ann, &Codec.Conway.Helpers.decode_uint/1,
               unique: false
             )

    assert {:error, :duplicate_element} =
             Codec.Conway.Helpers.decode_set(dup_set_ann, &Codec.Conway.Helpers.decode_uint/1,
               unique: true
             )
  end
end
