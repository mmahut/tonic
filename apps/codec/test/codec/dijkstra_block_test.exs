defmodule Codec.DijkstraBlockTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.{Certificates, Helpers, Transaction}
  alias Codec.Dijkstra.Block, as: DijkstraBlock

  @real_dijkstra_rb_hex "820882828c19ca861a001090145820e699dfed599143c0cb605755d56591f58013c1a033fbd5ac9c3d7026a1ed733858204b57e7323144c3b30f96e2b733ef63a2074a538801fdd2dac4feda0698544c5b5820a3ca676ccd1d80cf096cc1facc2e63e7fb3f8b9f2d09ab58ab18fffdd13ac4fb8258406b7d05db27a7de66988d736d8d1f490e11994da31e444f35b601ddbce8dbf5571f9fd6698b6aee420c422d26a38c13849b568f2070ea8725bfa128ad50c262e95850f2fa5b4616f0bc0f8862fc1d5d423cd1c30313f38de2d15a00918555cfb6c836efe22252ebd7506b454382625fa0056941076a3bb5dd3c0ecb69d075de7eab38a09b512bc2f1093e972db9dc5b03560c184a58205ab6dac536b576663fbac8f8c8ebb906b6ba4dc3e5582439d15a69280f46ea9f845820f5a97a0e15698f5af8b809dcf8ae26078514c319b3ed98a960e3c94370d1813500015840b0121a4b1d654e9092cb738b4949961f8d4a59c117e74ade342a34dd68dfd3e29a75668130280854a2670ae2942c074e695c5ed0457214981bb6054382c09700820c00f58258202238e4daba3f58bb88b4dcf49030866e273095344eb6b04094cf912932702a2f1954215901c0b26f85009c93817788545233ef36676ea652fb4d867e492af13e2ff012479755719a0d1794c618284e465768198fa5ac55e5e87beee0bc327c7efd9a56610a0efea51e928da17d358a70a9ed11f63fa643b1c0d6e66b80aa8c310fee4b87bb0604a3415a9023a7dcf56c92fd40938ca3d4e713c8e115a942eb59a0b8406665458036308443a7e708188cd7018aff86ef1a8a96b4dbb279cbc9b2badf9ad14c74db92a88028c954e730d76c4b26d79e05fee0c66042a51f05998fbd0ea7200794abe818b8f20f292ec6a5fc88c77d26c951ca7bae8482fc21cb10b091128acdd8d2c15d0d592096e4045bf7e1be6d29d9b70a16671bf4aa78846ca419f8d846320e773b76a30f5636f6a0dabc16d6379bc755e7ee879418b69333b5240dcc3c75a4d139b0cb6ee22b6ee3995677006d5acc0b4114f57af15426b094d7650acf0f395fb08e887ed757d85a33bf2da8531a887f6c9fbf5ebfa5f28ac8ae64b568684707cd47ac2ebd8d2370ed99ee608cdcc2721fc47114dafecf3fb8d1ae9999ae5162a93c4d054bfcc01fc2155391769d1b5a64575c558e45a13d438739bfe698edba48d2b19e1baaae72562f2c9255b96e4deebb1742d6325e1c117de747fbf583808253f3a277ccf987dbffd72ff7ddfffa9a6464eac058308cb90ea81592df537cfd0e395fb14f970f7ea4c3e4e4f04a628cc991bd6e1d254d88db42226b29f0b5cbaa118572a0e7f6"

  test "decodes real Musashi Dijkstra ranking block with 12-field header, leios_cert, and eb_announcement" do
    raw = Base.decode16!(@real_dijkstra_rb_hex, case: :lower)
    {:ok, root} = Cbor.decode(raw, max_depth: Cbor.block_max_depth())
    {:array, [%{term: {:uint, 8}}, block_ann]} = root.term

    assert {:ok, blk} = DijkstraBlock.decode_block(block_ann)
    assert blk.header.body.protocol_version == {12, 0}
    assert blk.header.body.has_leios_cert == true
    assert {eb_hash, eb_size} = blk.header.body.eb_announcement
    assert byte_size(eb_hash) == 32
    assert eb_size == 21_537
    assert blk.computed_body_size == blk.header.body.block_body_size
    assert blk.leios_cert != nil
    assert byte_size(blk.leios_cert.agg_sig) == 48
    assert is_binary(blk.leios_cert.bitmap)
    assert blk.peras_cert == nil

    hb_reencoded = Cbor.encode(DijkstraBlock.encode_header_body(blk.header.body))
    assert hb_reencoded == blk.header.body_raw
  end

  test "round-trips 11-element Dijkstra pool registration certificate with optional Leios BLS key" do
    op = :binary.copy(<<1>>, 28)
    vrf = :binary.copy(<<2>>, 32)
    pk = :binary.copy(<<3>>, 96)
    pop = :binary.copy(<<4>>, 48)
    reward = <<0xE0>> <> :binary.copy(<<5>>, 28)

    cert_with_key =
      {:pool_reg_dijkstra, op, vrf, {pk, pop}, 100, 170_000_000, {1, 20}, reward, {true, []}, [],
       nil}

    bin = Cbor.encode(Certificates.encode_certificate(cert_with_key))
    {:ok, ann} = Cbor.decode(bin)
    assert {:error, :invalid_certificate_variant} = Certificates.decode_certificate(ann)
    assert {:ok, ^cert_with_key} = Certificates.decode_certificate(ann, era: :dijkstra)

    bad_192_cert =
      {:pool_reg_dijkstra, op, vrf, {:binary.copy(<<3>>, 192), pop}, 100, 170_000_000, {1, 20},
       reward, {true, []}, [], nil}

    {:ok, bad_ann} = Cbor.decode(Cbor.encode(Certificates.encode_certificate(bad_192_cert)))
    assert {:error, :invalid_leios_key} = Certificates.decode_certificate(bad_ann, era: :dijkstra)

    cert_nil_key =
      {:pool_reg_dijkstra, op, vrf, nil, 100, 170_000_000, {1, 20}, reward, {true, []}, [], nil}

    bin_nil = Cbor.encode(Certificates.encode_certificate(cert_nil_key))
    {:ok, ann_nil} = Cbor.decode(bin_nil)
    assert {:error, :invalid_certificate_variant} = Certificates.decode_certificate(ann_nil)
    assert {:ok, ^cert_nil_key} = Certificates.decode_certificate(ann_nil, era: :dijkstra)
  end

  test "decodes Dijkstra guards (credentials & legacy keyhashes) and RequireGuard native scripts while Conway rejects them" do
    kh = :binary.copy(<<0xAA>>, 28)
    sh = :binary.copy(<<0xBB>>, 28)
    txin_id = :binary.copy(<<0x11>>, 32)
    addr = <<0x60>> <> kh
    require_guard_term = {:array, [{:uint, 6}, {:array, [{:uint, 0}, {:bytes, kh}]}]}
    script_ref_inner = Cbor.encode({:array, [{:uint, 0}, require_guard_term]})

    out_with_ref =
      {:map,
       [
         {{:uint, 0}, {:bytes, addr}},
         {{:uint, 1}, {:uint, 2_000_000}},
         {{:uint, 3}, {:tag, 24, {:bytes, script_ref_inner}}}
       ]}

    body_creds =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, txin_id}, {:uint, 0}]}]}}},
         {{:uint, 1}, {:array, [out_with_ref]}},
         {{:uint, 2}, {:uint, 200_000}},
         {{:uint, 14},
          {:tag, 258,
           {:array,
            [
              {:array, [{:uint, 0}, {:bytes, kh}]},
              {:array, [{:uint, 1}, {:bytes, sh}]}
            ]}}}
       ]}

    wits_term =
      {:map,
       [
         {{:uint, 1}, {:tag, 258, {:array, [require_guard_term]}}}
       ]}

    dijkstra_tx_bin = Cbor.encode({:array, [body_creds, wits_term, {:simple, 22}, {:simple, 21}]})
    {:ok, tx_ann} = Cbor.decode(dijkstra_tx_bin)

    assert {:ok, dtx} = DijkstraBlock.decode_tx(tx_ann)
    assert dtx.is_valid == true
    assert dtx.body.guards == {true, [{0, kh}, {1, sh}]}
    assert dtx.body.required_signers == {true, [kh]}

    assert [{:babbage, %{script_ref: {{:native, %{script: {:require_guard, {0, ^kh}}}}, _}}}] =
             dtx.body.outputs

    assert {true, [%{script: {:require_guard, {0, ^kh}}}]} = dtx.witness_set.native_scripts

    conway_tx_bin = Cbor.encode({:array, [body_creds, wits_term, {:simple, 21}, {:simple, 22}]})
    {:ok, conway_ann} = Cbor.decode(conway_tx_bin)
    assert {:error, :invalid_transaction} = Transaction.decode_transaction(conway_ann)

    {:ok, body_ann} = Cbor.decode(Cbor.encode(body_creds))
    assert {:error, :invalid_script_ref} = Transaction.decode_transaction_body(body_ann, :conway)

    {:ok, wits_ann} = Cbor.decode(Cbor.encode(wits_term))

    assert {:error, :invalid_native_script} =
             Transaction.decode_transaction_witness_set(wits_ann, :conway)

    body_legacy_14 =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, txin_id}, {:uint, 0}]}]}}},
         {{:uint, 1},
          {:array, [{:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 2_000_000}}]}]}},
         {{:uint, 2}, {:uint, 200_000}},
         {{:uint, 14}, {:tag, 258, {:array, [{:bytes, kh}]}}}
       ]}

    {:ok, legacy_tx_ann} =
      Cbor.decode(
        Cbor.encode({:array, [body_legacy_14, {:map, []}, {:simple, 22}, {:simple, 21}]})
      )

    assert {:ok, dtx_legacy} = DijkstraBlock.decode_tx(legacy_tx_ann)
    assert dtx_legacy.body.guards == {true, [{0, kh}]}
    assert dtx_legacy.body.required_signers == {true, [kh]}

    body_mixed_14 =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, txin_id}, {:uint, 0}]}]}}},
         {{:uint, 1},
          {:array, [{:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 2_000_000}}]}]}},
         {{:uint, 2}, {:uint, 200_000}},
         {{:uint, 14},
          {:tag, 258, {:array, [{:array, [{:uint, 0}, {:bytes, kh}]}, {:bytes, sh}]}}}
       ]}

    {:ok, mixed_tx_ann} =
      Cbor.decode(
        Cbor.encode({:array, [body_mixed_14, {:map, []}, {:simple, 22}, {:simple, 21}]})
      )

    assert {:error, :invalid_dijkstra_tx} = DijkstraBlock.decode_tx(mixed_tx_ann)
    assert is_function(&Helpers.decode_fixed_bytes(&1, 28), 1)
  end

  test "decodes Dijkstra TopTx sub_transactions (key 23) and keys 24..27 while rejecting Conway/fee-in-subtx" do
    kh = :binary.copy(<<0xAA>>, 28)
    sh = :binary.copy(<<0xBB>>, 28)
    txin1 = :binary.copy(<<0x11>>, 32)
    txin2 = :binary.copy(<<0x22>>, 32)
    addr = <<0x60>> <> kh
    reward = <<0xE0>> <> kh
    out_term = {:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 2_000_000}}]}

    sub_body =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, txin2}, {:uint, 0}]}]}}},
         {{:uint, 1}, {:array, [out_term]}},
         {{:uint, 24},
          {:map,
           [
             {{:array, [{:uint, 0}, {:bytes, kh}]}, {:simple, 22}},
             {{:array, [{:uint, 1}, {:bytes, sh}]}, {:uint, 42}}
           ]}},
         {{:uint, 25}, {:map, [{{:bytes, reward}, {:uint, 500_000}}]}},
         {{:uint, 26}, {:map, [{{:bytes, reward}, {:array, [{:uint, 100}, {:simple, 22}]}}]}}
       ]}

    sub_tx = {:array, [sub_body, {:map, []}, {:simple, 22}]}

    top_body =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, txin1}, {:uint, 0}]}]}}},
         {{:uint, 1}, {:array, [out_term]}},
         {{:uint, 2}, {:uint, 200_000}},
         {{:uint, 14},
          {:tag, 258,
           {:array, [{:array, [{:uint, 0}, {:bytes, kh}]}, {:array, [{:uint, 1}, {:bytes, sh}]}]}}},
         {{:uint, 23}, {:tag, 258, {:array, [sub_tx]}}},
         {{:uint, 27}, {:map, [{{:bytes, reward}, {:uint, 0}}]}}
       ]}

    {:ok, top_ann} =
      Cbor.decode(Cbor.encode({:array, [top_body, {:map, []}, {:simple, 22}, {:simple, 21}]}))

    assert {:ok, dtx} = DijkstraBlock.decode_tx(top_ann)
    assert {true, [sub]} = dtx.body.sub_transactions
    assert sub.body.fee == 0

    assert sub.body.required_top_level_guards == [
             {{0, kh}, nil},
             {{1, sh}, %{raw: <<24, 42>>, value: {:int, 42}}}
           ]

    assert sub.body.direct_deposits == [{reward, 500_000}]
    assert sub.body.account_balance_intervals == [{reward, {:lower_bound, 100}}]
    assert dtx.body.starting_account_balance_intervals == [{reward, {:exact, 0}}]

    {:ok, top_body_ann} = Cbor.decode(Cbor.encode(top_body))

    assert {:error, {:unknown_map_key, 23}} =
             Transaction.decode_transaction_body(top_body_ann, :conway)

    sub_body_with_fee =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, txin2}, {:uint, 0}]}]}}},
         {{:uint, 1}, {:array, [out_term]}},
         {{:uint, 2}, {:uint, 100}}
       ]}

    {:ok, sub_fee_ann} = Cbor.decode(Cbor.encode(sub_body_with_fee))

    assert {:error, {:unknown_map_key, 2}} =
             Transaction.decode_transaction_body(sub_fee_ann, :dijkstra_sub)
  end

  test "rejects 10-field standard Praos header inside era-8 Dijkstra block" do
    body_bytes = Cbor.encode({:array, [{:array, []}, {:simple, 22}, {:simple, 22}]})
    body_hash = Crypto.blake2b_256(body_bytes)

    hb_bytes =
      Cbor.encode(
        {:array,
         [
           {:uint, 64_739},
           {:uint, 1_296_023},
           {:bytes, :binary.copy(<<1>>, 32)},
           {:bytes, :binary.copy(<<2>>, 32)},
           {:bytes, :binary.copy(<<3>>, 32)},
           {:array, [{:bytes, :binary.copy(<<4>>, 64)}, {:bytes, :binary.copy(<<5>>, 80)}]},
           {:uint, byte_size(body_bytes)},
           {:bytes, body_hash},
           {:array,
            [
              {:bytes, :binary.copy(<<6>>, 32)},
              {:uint, 0},
              {:uint, 0},
              {:bytes, :binary.copy(<<7>>, 64)}
            ]},
           {:array, [{:uint, 12}, {:uint, 0}]}
         ]}
      )

    hdr_bytes = Cbor.encode({:array, [{:raw, hb_bytes}, {:bytes, :binary.copy(<<8>>, 448)}]})
    block_bytes = Cbor.encode({:array, [{:raw, hdr_bytes}, {:raw, body_bytes}]})
    {:ok, block_ann} = Cbor.decode(block_bytes, max_depth: Cbor.block_max_depth())

    assert {:error, :invalid_dijkstra_block} = DijkstraBlock.decode_block(block_ann)
  end

  test "decodes Dijkstra proposal_procedures with pparam keys 45..48 while Conway rejects them" do
    reward = <<0xE0>> <> :binary.copy(<<1>>, 28)
    anchor = {:array, [{:text, "ipfs://test"}, {:bytes, :binary.copy(<<2>>, 32)}]}

    ppu =
      {:map,
       [
         {{:uint, 45}, {:uint, 600_000}},
         {{:uint, 46}, {:uint, 12_000_000}},
         {{:uint, 47}, {:array, [{:uint, 7_000_000_000}, {:uint, 2_000_000_000_000}]}},
         {{:uint, 48}, {:uint, 30_000_000}}
       ]}

    action = {:array, [{:uint, 0}, {:simple, 22}, ppu, {:simple, 22}]}
    proc = {:array, [{:uint, 100_000_000_000}, {:bytes, reward}, action, anchor]}
    txin = {:array, [{:bytes, :binary.copy(<<3>>, 32)}, {:uint, 0}]}
    out = {:array, [{:bytes, <<0x60>> <> :binary.copy(<<4>>, 28)}, {:uint, 1_000_000}]}

    body_term =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [txin]}}},
         {{:uint, 1}, {:array, [out]}},
         {{:uint, 2}, {:uint, 200_000}},
         {{:uint, 20}, {:tag, 258, {:array, [proc]}}}
       ]}

    {:ok, body_ann} = Cbor.decode(Cbor.encode(body_term))
    assert {:ok, decoded} = Transaction.decode_transaction_body(body_ann, :dijkstra)

    {_, [{_dep, _acct, {:parameter_change, nil, params, nil}, _anc}]} =
      decoded.proposal_procedures

    assert params == [
             {45, 600_000},
             {46, 12_000_000},
             {47, {7_000_000_000, 2_000_000_000_000}},
             {48, 30_000_000}
           ]

    assert {:error, :invalid_proposal_procedure} =
             Transaction.decode_transaction_body(body_ann, :conway)
  end

  test "decodes witness set key 8 Plutus V4 scripts and script_ref tag 4 in Dijkstra only" do
    v4_script = <<1, 2, 0, 36, 153>>
    wits_term = {:map, [{{:uint, 8}, {:tag, 258, {:array, [{:bytes, v4_script}]}}}]}
    {:ok, wits_ann} = Cbor.decode(Cbor.encode(wits_term))

    assert {:ok, wits} = Transaction.decode_transaction_witness_set(wits_ann, :dijkstra)
    assert wits.plutus_v4 == {true, [v4_script]}

    assert {:error, {:unknown_map_key, 8}} =
             Transaction.decode_transaction_witness_set(wits_ann, :conway)

    script_term = {:array, [{:uint, 4}, {:bytes, v4_script}]}
    {:ok, script_ann} = Cbor.decode(Cbor.encode(script_term))

    assert {:ok, {:plutus_v4, ^v4_script}} =
             Codec.Conway.Plutus.decode_script(script_ann, :dijkstra)

    assert {:error, :unknown_script_tag} = Codec.Conway.Plutus.decode_script(script_ann, :conway)

    assert {:array, [{:uint, 4}, {:bytes, ^v4_script}]} =
             Codec.Conway.Plutus.encode_script({:plutus_v4, v4_script})
  end

  test "Dijkstra header decodes uint32 version info > 13 and keeps raw body_signable" do
    {:ok, root} =
      Cbor.decode(Base.decode16!(@real_dijkstra_rb_hex, case: :lower),
        max_depth: Cbor.block_max_depth()
      )

    {:array, [%{term: {:uint, 8}}, real_blk_ann]} = root.term
    {:ok, real_blk} = DijkstraBlock.decode_block(real_blk_ann)

    hb = %{
      real_blk.header.body
      | block_number: 1,
        protocol_version: {14, 7},
        version_info: {14, 7}
    }

    non_canon_body =
      <<0x9F>> <>
        (Cbor.encode(DijkstraBlock.encode_header_body(hb))
         |> binary_part(1, byte_size(Cbor.encode(DijkstraBlock.encode_header_body(hb))) - 1)) <>
        <<0xFF>>

    _ = non_canon_body

    canon_body = Cbor.encode(DijkstraBlock.encode_header_body(hb))
    body_payload = binary_part(canon_body, 1, byte_size(canon_body) - 1)
    non_canonical_hb = <<0x98, 12>> <> body_payload

    hdr_bin =
      Cbor.encode({:array, [{:raw, non_canonical_hb}, {:bytes, :binary.copy(<<9>>, 448)}]})

    {:ok, hdr_ann} = Cbor.decode(hdr_bin)

    assert {:ok, hdr} = DijkstraBlock.decode_header(hdr_ann)
    assert hdr.body.protocol_version == {14, 7}
    assert hdr.body.version_info == {14, 7}
    assert hdr.body_signable == non_canonical_hb
  end
end
