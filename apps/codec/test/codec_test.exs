defmodule CodecTest do
  use ExUnit.Case, async: true

  import Bitwise

  test "exposes all 97 Conway CDDL rules matching the pinned corpus" do
    root = Path.expand("../../..", __DIR__)

    conway_dir =
      Path.join([root, "vendor", "reference", "cardano-cbor-dataset", "dataset", "conway"])

    corpus_rules =
      conway_dir
      |> File.ls!()
      |> Enum.filter(&File.dir?(Path.join(conway_dir, &1)))
      |> Enum.sort()

    assert Codec.rules() == corpus_rules
    assert length(Codec.rules()) == 97
  end

  test "marks exactly the 7 EraSpec byte-exact rules" do
    expected = [
      "auxiliary-data",
      "header",
      "native-script",
      "plutus-data",
      "redeemers",
      "transaction-body",
      "transaction-witness-set"
    ]

    actual = Enum.filter(Codec.rules(), &Codec.byte_exact?/1)
    assert actual == expected
  end

  test "reduces signed and bignum rationals in unit-interval and nonnegative-interval" do
    neg_ratio = Cbor.encode({:tag, 30, {:array, [{:nint, -1}, {:nint, -2}]}})
    assert {:ok, {1, 2}} = Codec.decode("unit-interval", neg_ratio)

    assert Cbor.encode({:tag, 30, {:array, [{:uint, 1}, {:uint, 2}]}}) ==
             Codec.encode("unit-interval", {1, 2})

    big_num = 1 <<< 65
    big_den = 1 <<< 66
    big_ratio = Cbor.encode({:tag, 30, {:array, [{:int, big_num}, {:int, big_den}]}})
    assert {:ok, {1, 2}} = Codec.decode("nonnegative-interval", big_ratio)

    zero_den = Cbor.encode({:tag, 30, {:array, [{:uint, 1}, {:uint, 0}]}})
    assert {:error, _} = Codec.decode("unit-interval", zero_den)
  end

  test "validates Shelley pointer bounds and Byron CRC32" do
    key_hash = :binary.copy(<<0x22>>, 28)
    valid_ptr = Cbor.encode({:bytes, <<0x41, key_hash::binary, 0x01, 0x02, 0x03>>})
    assert {:ok, _} = Codec.decode("address", valid_ptr)

    leading_zero_vlq_ptr =
      Cbor.encode({:bytes, <<0x41, key_hash::binary, 0x80, 0x01, 0x80, 0x02, 0x80, 0x03>>})

    assert {:ok, _} = Codec.decode("address", leading_zero_vlq_ptr)

    bad_cert_ix = Cbor.encode({:bytes, <<0x41, key_hash::binary, 0x01, 0x02, 0x84, 0x80, 0x00>>})
    assert {:error, _} = Codec.decode("address", bad_cert_ix)

    payload = Cbor.encode({:array, [{:bytes, key_hash}, {:map, []}, {:uint, 0}]})
    crc = :erlang.crc32(payload)

    valid_byron =
      Cbor.encode({:bytes, Cbor.encode({:array, [{:tag, 24, {:bytes, payload}}, {:uint, crc}]})})

    assert {:ok, _} = Codec.decode("address", valid_byron)

    bad_crc_byron =
      Cbor.encode(
        {:bytes, Cbor.encode({:array, [{:tag, 24, {:bytes, payload}}, {:uint, crc + 1}]})}
      )

    assert {:error, _} = Codec.decode("address", bad_crc_byron)
  end

  test "enforces byte-exact re-encoding on native-script and plutus-data" do
    indef_script = <<0x9F, 0x04, 0x18, 0x05, 0xFF>>
    assert {:ok, decoded} = Codec.decode("native-script", indef_script)
    assert Codec.encode("native-script", decoded) == indef_script

    indef_data = <<0x9F, 0x01, 0x02, 0xFF>>
    assert {:ok, decoded_data} = Codec.decode("plutus-data", indef_data)
    assert Codec.encode("plutus-data", decoded_data) == indef_data
  end

  test "enforces isMultiAssetSmallEnough bound on value and mint" do
    entries =
      for i <- 1..911 do
        pid = <<i::224-big>>
        {{:bytes, pid}, {:map, [{{:bytes, <<>>}, {:uint, 1}}]}}
      end

    too_big = Cbor.encode({:array, [{:uint, 1}, {:map, entries}]})
    assert {:error, _} = Codec.decode("value", too_big)
  end

  test "accepts list-form redeemers with duplicate keys at PV 11 using last-wins semantics" do
    dup_redeemers = Base.decode16!("828400000082000084000001820000", case: :lower)
    assert {:ok, decoded} = Codec.decode("redeemers", dup_redeemers)
    assert decoded.format == :array
    assert length(decoded.entries) == 1
    assert hd(decoded.entries).data.value == {:int, 1}
    assert Codec.encode("redeemers", decoded) == dup_redeemers
  end

  test "preserves exact wire bytes for Byron addresses in CompactAddr and TxOut" do
    key_hash = :binary.copy(<<0x22>>, 28)
    non_minimal_payload = <<0x83, 0x58, 28>> <> key_hash <> <<0xA0, 0x18, 0x00>>
    crc = :erlang.crc32(non_minimal_payload)
    byron_wire = Cbor.encode({:array, [{:tag, 24, {:bytes, non_minimal_payload}}, {:uint, crc}]})
    wrapped = Cbor.encode({:bytes, byron_wire})

    assert {:ok, addr} = Codec.decode("address", wrapped)
    assert Codec.Conway.Address.raw_bytes(addr) == byron_wire

    tx_out = Cbor.encode({:array, [{:bytes, byron_wire}, {:uint, 1_000_000}]})
    assert {:ok, decoded_out} = Codec.decode("transaction-output", tx_out)
    assert Codec.encode("transaction-output", decoded_out) == tx_out
  end

  test "decodes tag-30 intervals with bignums larger than 64 bytes" do
    huge_num = 1 <<< 600
    huge_den = 1 <<< 601
    ratio = Cbor.encode({:tag, 30, {:array, [{:int, huge_num}, {:int, huge_den}]}})
    assert {:ok, {1, 2}} = Codec.decode("unit-interval", ratio)
  end
end
