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

  test "enforces pointer VLQ byte-count caps and Byron Word8 attribute keys" do
    key_hash = :binary.copy(<<0x22>>, 28)

    max_ptr =
      Cbor.encode(
        {:bytes,
         <<0x41, key_hash::binary, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F, 0x83, 0xFF, 0x7F, 0x83, 0xFF,
           0x7F>>}
      )

    assert {:ok, _} = Codec.decode("address", max_ptr)

    overlong_slot =
      Cbor.encode({:bytes, <<0x41, key_hash::binary, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 1, 1>>})

    overlong_tx =
      Cbor.encode({:bytes, <<0x41, key_hash::binary, 1, 0x80, 0x80, 0x80, 0x00, 1>>})

    overlong_cert =
      Cbor.encode({:bytes, <<0x41, key_hash::binary, 1, 1, 0x80, 0x80, 0x80, 0x00>>})

    assert {:error, _} = Codec.decode("address", overlong_slot)
    assert {:error, _} = Codec.decode("address", overlong_tx)
    assert {:error, _} = Codec.decode("address", overlong_cert)

    ok_payload =
      Cbor.encode(
        {:array, [{:bytes, key_hash}, {:map, [{{:uint, 255}, {:bytes, <<1>>}}]}, {:uint, 0}]}
      )

    ok_byron =
      Cbor.encode(
        {:bytes,
         Cbor.encode(
           {:array, [{:tag, 24, {:bytes, ok_payload}}, {:uint, :erlang.crc32(ok_payload)}]}
         )}
      )

    assert {:ok, _} = Codec.decode("address", ok_byron)

    bad_payload =
      Cbor.encode(
        {:array, [{:bytes, key_hash}, {:map, [{{:uint, 256}, {:bytes, <<1>>}}]}, {:uint, 0}]}
      )

    bad_byron =
      Cbor.encode(
        {:bytes,
         Cbor.encode(
           {:array, [{:tag, 24, {:bytes, bad_payload}}, {:uint, :erlang.crc32(bad_payload)}]}
         )}
      )

    assert {:error, _} = Codec.decode("address", bad_byron)
  end

  test "rejects semantically duplicate certificates and proposal_procedures differing in set tag or map order" do
    op = :binary.copy(<<0x11>>, 28)
    vrf = :binary.copy(<<0x22>>, 32)
    o1 = :binary.copy(<<0x33>>, 28)
    o2 = :binary.copy(<<0x44>>, 28)
    rwd = <<0xE1>> <> :binary.copy(<<0x55>>, 28)
    rwd2 = <<0xE1>> <> :binary.copy(<<0x66>>, 28)
    c1 = {:array, [{:uint, 0}, {:bytes, o1}]}
    c2 = {:array, [{:uint, 0}, {:bytes, o2}]}

    mk_pool = fn owners_term ->
      {:array,
       [
         {:uint, 3},
         {:bytes, op},
         {:bytes, vrf},
         {:uint, 0},
         {:uint, 340_000_000},
         {:tag, 30, {:array, [{:uint, 1}, {:uint, 10}]}},
         {:bytes, rwd},
         owners_term,
         {:array, []},
         nil
       ]}
    end

    dup_certs =
      Cbor.encode(
        {:tag, 258,
         {:array,
          [
            mk_pool.({:array, [{:bytes, o1}, {:bytes, o2}]}),
            mk_pool.({:tag, 258, {:array, [{:bytes, o2}, {:bytes, o1}]}})
          ]}}
      )

    assert {:error, :duplicate_element} = Codec.decode("certificates", dup_certs)

    anchor = {:array, [{:text, "https://example.com"}, {:bytes, :binary.copy(<<0x77>>, 32)}]}

    mk_uc = fn rem_term, add_pairs ->
      {:array,
       [
         {:uint, 1_000_000},
         {:bytes, rwd},
         {:array,
          [
            {:uint, 4},
            nil,
            rem_term,
            {:map, add_pairs},
            {:tag, 30, {:array, [{:uint, 1}, {:uint, 2}]}}
          ]},
         anchor
       ]}
    end

    dup_uc_props =
      Cbor.encode(
        {:tag, 258,
         {:array,
          [
            mk_uc.({:array, [c1, c2]}, [{c1, {:uint, 10}}, {c2, {:uint, 20}}]),
            mk_uc.({:tag, 258, {:array, [c2, c1]}}, [{c2, {:uint, 20}}, {c1, {:uint, 10}}])
          ]}}
      )

    assert {:error, :duplicate_element} = Codec.decode("proposal-procedures", dup_uc_props)

    mk_tw = fn wdrls ->
      {:array,
       [
         {:uint, 1_000_000},
         {:bytes, rwd},
         {:array, [{:uint, 2}, {:map, wdrls}, nil]},
         anchor
       ]}
    end

    dup_tw_props =
      Cbor.encode(
        {:tag, 258,
         {:array,
          [
            mk_tw.([{{:bytes, rwd}, {:uint, 1}}, {{:bytes, rwd2}, {:uint, 2}}]),
            mk_tw.([{{:bytes, rwd2}, {:uint, 2}}, {{:bytes, rwd}, {:uint, 1}}])
          ]}}
      )

    assert {:error, :duplicate_element} = Codec.decode("proposal-procedures", dup_tw_props)
  end

  test "matches Conway Haskell codec rules for big-int, UTF-8 URLs, tag-30 rationals, uint32 protver, and ascending Byron attrs" do
    big_pos = Bitwise.bsl(1, 520) + 123
    big_neg = -big_pos
    enc_pos = Codec.encode("big-int", big_pos)
    {:ok, ^big_pos} = Codec.decode("big-int", enc_pos)
    enc_neg = Codec.encode("big-int", big_neg)
    {:ok, ^big_neg} = Codec.decode("big-int", enc_neg)

    zero32 = :binary.copy(<<0>>, 32)
    utf8_anchor = Cbor.encode({:array, [{:text, "https://exämple.org"}, {:bytes, zero32}]})
    assert {:ok, {"https://exämple.org", ^zero32}} = Codec.decode("anchor", utf8_anchor)

    utf8_pool_meta = Cbor.encode({:array, [{:text, "https://exämple.org"}, {:bytes, zero32}]})
    assert {:ok, {"https://exämple.org", ^zero32}} = Codec.decode("pool-metadata", utf8_pool_meta)

    assert {:ok, {1, 10}} =
             Codec.decode(
               "unit-interval",
               Cbor.encode({:tag, 30, {:array_indef, [{:uint, 1}, {:uint, 10}]}})
             )

    assert {:error, _} =
             Codec.decode(
               "unit-interval",
               Cbor.encode(
                 {:tag, 30, {:array, [{:tag, 2, {:bytes_indef, [<<1>>]}}, {:uint, 10}]}}
               )
             )

    assert {:error, _} =
             Codec.decode(
               "protocol-version",
               Cbor.encode({:array, [{:uint, 10}, {:uint, 5_000_000_000}]})
             )

    root28 = :binary.copy(<<0x22>>, 28)

    unsorted_attrs_payload =
      Cbor.encode(
        {:array,
         [
           {:bytes, root28},
           {:map,
            [
              {{:uint, 2}, {:bytes, Cbor.encode({:uint, 764_824_073})}},
              {{:uint, 1}, {:bytes, Cbor.encode({:bytes, <<1, 2, 3>>})}}
            ]},
           {:uint, 0}
         ]}
      )

    byron_bytes =
      Cbor.encode(
        {:array,
         [
           {:tag, 24, {:bytes, unsorted_attrs_payload}},
           {:uint, :erlang.crc32(unsorted_attrs_payload)}
         ]}
      )

    assert {:error, _} = Codec.decode("address", Cbor.encode({:bytes, byron_bytes}))
  end
end
