defmodule Ledger.DijkstraBbodyTest do
  use ExUnit.Case, async: true

  alias Consensus.Praos.HeaderValidator
  alias Ledger.Rules.Bbody
  alias Network.Point

  @real_dijkstra_rb_hex "820882828c19ca861a001090145820e699dfed599143c0cb605755d56591f58013c1a033fbd5ac9c3d7026a1ed733858204b57e7323144c3b30f96e2b733ef63a2074a538801fdd2dac4feda0698544c5b5820a3ca676ccd1d80cf096cc1facc2e63e7fb3f8b9f2d09ab58ab18fffdd13ac4fb8258406b7d05db27a7de66988d736d8d1f490e11994da31e444f35b601ddbce8dbf5571f9fd6698b6aee420c422d26a38c13849b568f2070ea8725bfa128ad50c262e95850f2fa5b4616f0bc0f8862fc1d5d423cd1c30313f38de2d15a00918555cfb6c836efe22252ebd7506b454382625fa0056941076a3bb5dd3c0ecb69d075de7eab38a09b512bc2f1093e972db9dc5b03560c184a58205ab6dac536b576663fbac8f8c8ebb906b6ba4dc3e5582439d15a69280f46ea9f845820f5a97a0e15698f5af8b809dcf8ae26078514c319b3ed98a960e3c94370d1813500015840b0121a4b1d654e9092cb738b4949961f8d4a59c117e74ade342a34dd68dfd3e29a75668130280854a2670ae2942c074e695c5ed0457214981bb6054382c09700820c00f58258202238e4daba3f58bb88b4dcf49030866e273095344eb6b04094cf912932702a2f1954215901c0b26f85009c93817788545233ef36676ea652fb4d867e492af13e2ff012479755719a0d1794c618284e465768198fa5ac55e5e87beee0bc327c7efd9a56610a0efea51e928da17d358a70a9ed11f63fa643b1c0d6e66b80aa8c310fee4b87bb0604a3415a9023a7dcf56c92fd40938ca3d4e713c8e115a942eb59a0b8406665458036308443a7e708188cd7018aff86ef1a8a96b4dbb279cbc9b2badf9ad14c74db92a88028c954e730d76c4b26d79e05fee0c66042a51f05998fbd0ea7200794abe818b8f20f292ec6a5fc88c77d26c951ca7bae8482fc21cb10b091128acdd8d2c15d0d592096e4045bf7e1be6d29d9b70a16671bf4aa78846ca419f8d846320e773b76a30f5636f6a0dabc16d6379bc755e7ee879418b69333b5240dcc3c75a4d139b0cb6ee22b6ee3995677006d5acc0b4114f57af15426b094d7650acf0f395fb08e887ed757d85a33bf2da8531a887f6c9fbf5ebfa5f28ac8ae64b568684707cd47ac2ebd8d2370ed99ee608cdcc2721fc47114dafecf3fb8d1ae9999ae5162a93c4d054bfcc01fc2155391769d1b5a64575c558e45a13d438739bfe698edba48d2b19e1baaae72562f2c9255b96e4deebb1742d6325e1c117de747fbf583808253f3a277ccf987dbffd72ff7ddfffa9a6464eac058308cb90ea81592df537cfd0e395fb14f970f7ea4c3e4e4f04a628cc991bd6e1d254d88db42226b29f0b5cbaa118572a0e7f6"

  test "Bbody, HeaderValidator, and Network.Point verify real Dijkstra flat body hash" do
    raw = Base.decode16!(@real_dijkstra_rb_hex, case: :lower)

    assert {:ok, wb} = Point.decode_wrapped_block(raw, verify_body: true)
    assert wb.era == :dijkstra
    assert wb.era_tag == 8

    assert {:ok, hdr, [body_ann]} = HeaderValidator.decode_block_header(raw)
    assert :ok = HeaderValidator.validate_block_body(hdr, [body_ann])

    assert {:ok, blk} = Bbody.decode_block_raw(raw)
    assert blk.era == :dijkstra
    assert blk.has_leios_cert == true
    expected_hdr_hash = Crypto.blake2b_256(blk.header.body_raw <> blk.header.body_signature)
    assert wb.hash == expected_hdr_hash
    assert blk.header_hash == expected_hdr_hash
    assert HeaderValidator.header_hash(hdr) == expected_hdr_hash
    assert blk.computed_body_hash == blk.header.body.block_body_hash
    assert blk.computed_body_size == blk.header.body.block_body_size

    prefix_size = byte_size(raw) - 1
    <<head::binary-size(prefix_size), last_byte>> = raw
    corrupted = <<head::binary, Bitwise.bxor(last_byte, 1)>>
    assert {:error, {:block_body_hash_mismatch, _, _}} = Point.verify_block_body(corrupted)
  end

  test "Bbody, Point, and HeaderValidator reject 10-field header inside era-8 Dijkstra block" do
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
            [{:bytes, :binary.copy(<<6>>, 32)}, {:uint, 0}, {:uint, 0}, {:bytes, :binary.copy(<<7>>, 64)}]},
           {:array, [{:uint, 12}, {:uint, 0}]}
         ]}
      )

    hdr_bytes = Cbor.encode({:array, [{:raw, hb_bytes}, {:bytes, :binary.copy(<<8>>, 448)}]})
    block_bytes = Cbor.encode({:array, [{:raw, hdr_bytes}, {:raw, body_bytes}]})
    wrapped_raw = Cbor.encode({:array, [{:uint, 8}, {:raw, block_bytes}]})

    assert {:error, _} = Point.decode_wrapped_block(wrapped_raw, verify_body: true)
    assert {:error, _} = HeaderValidator.decode_block_header(wrapped_raw)
    assert {:error, :invalid_dijkstra_block} = Bbody.decode_block_raw(wrapped_raw)
  end

  test "Bbody rejects Dijkstra blocks with HeaderProtVerTooLow or non-nil peras_cert" do
    raw = Base.decode16!(@real_dijkstra_rb_hex, case: :lower)
    assert {:ok, blk} = Bbody.decode_block_raw(raw)

    st =
      Ledger.State.new(
        era: :dijkstra,
        pparams: %Ledger.PParams{protocol_version: {12, 0}}
      )

    low_pv_blk =
      blk
      |> put_in([:header, :body, :protocol_version], {11, 0})
      |> put_in([:header, :body, :version_info], {11, 0})

    assert {:error, {:header_prot_ver_too_low, 11, 12}} =
             Bbody.apply_block(low_pv_blk, st, %{is_overlay: false})

    peras_blk = Map.put(blk, :peras_cert, %{raw: <<0x80>>})

    assert {:error, :peras_cert_validation_failed} =
             Bbody.apply_block(peras_blk, st, %{is_overlay: false})

    eb_ann = {:binary.copy(<<9>>, 32), 500_000}

    big_eb_blk =
      blk
      |> Map.put(:leios_cert, nil)
      |> put_in([:header, :body, :has_leios_cert], false)
      |> Map.put(:has_leios_cert, false)
      |> Map.put(:eb_announcement, eb_ann)
      |> put_in([:header, :body, :eb_announcement], eb_ann)

    st_small_eb = %{st | pparams: %Ledger.PParams{protocol_version: {12, 0}, leios: %{max_eb_refs_size: 308_000}}}

    assert {:error, {:leios_eb_too_big, 500_000, 308_000}} =
             Bbody.apply_block(big_eb_blk, st_small_eb, %{is_overlay: false})

    assert {:error, {:leios_eb_too_big, 500_000, 308_000}} =
             HeaderValidator.check_envelope(
               big_eb_blk.header,
               %{
                 max_header_size: 2_000,
                 max_body_size: 200_000,
                 max_eb_size: 308_000,
                 protocol_version_major: 12
               },
               12
             )

    empty_cert_blk = Map.put(blk, :txs, [])

    assert {:error, :leios_cert_without_eb_announcement} =
             Bbody.apply_block(empty_cert_blk, st, %{is_overlay: false})

    unapplied_st = %{
      st
      | last_eb_announcement: %{
          eb_hash: :binary.copy(<<9>>, 32),
          eb_size: 128,
          slot: 1_000,
          block_header_hash: :binary.copy(<<8>>, 32),
          eb_is_applied: false
        }
    }

    assert {:error, :leios_cert_eb_not_applied} =
             Bbody.apply_block(empty_cert_blk, unapplied_st, %{is_overlay: false})
  end
end
