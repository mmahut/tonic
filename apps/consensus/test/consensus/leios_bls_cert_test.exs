defmodule Consensus.LeiosBlsCertTest do
  use ExUnit.Case, async: true

  alias Consensus.Leios.{BlsCert, Committee}
  alias Crypto.Pure.Bls12381.{G1, G2, HashToCurve}

  @g2_gen_hex "93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8"
  @g2_gen_compressed Base.decode16!(@g2_gen_hex, case: :lower)

  defp sign_for_voters(sks, msg) do
    {:ok, hm} = HashToCurve.hash_to_g1_point(msg, BlsCert.dst())

    sigs = Enum.map(sks, &G1.scalar_mul(hm, &1))
    agg_sig = Enum.reduce(tl(sigs), hd(sigs), &G1.add(&2, &1))
    G1.compress(agg_sig)
  end

  test "Committee selection orders by descending stake and tiebreaks by pool_id" do
    {:ok, g2_gen} = G2.uncompress(@g2_gen_compressed)
    k1 = g2_gen |> G2.scalar_mul(11) |> G2.serialize()
    k2 = g2_gen |> G2.scalar_mul(22) |> G2.serialize()
    k3 = g2_gen |> G2.scalar_mul(33) |> G2.serialize()

    pools = [
      {<<2::224>>, 300, k2},
      {<<1::224>>, 300, k1},
      {<<3::224>>, 400, k3},
      {<<4::224>>, 500, nil}
    ]

    assert {:ok, comm} = Committee.select(pools, 1000, committee_size: 3)
    assert comm.size == 3
    assert Committee.seat_for(comm, 0).bls_vkey == k3
    assert Committee.seat_for(comm, 1).bls_vkey == k1
    assert Committee.seat_for(comm, 2).bls_vkey == k2
    assert Committee.seat_for(comm, 0).weight == {2, 5}
    assert Committee.seat_for(comm, 1).weight == {3, 10}
    assert Committee.quorum_met?(comm, [0, 1], {3, 4}) == false
    assert Committee.quorum_met?(comm, [0, 1, 2], {3, 4}) == true
  end

  test "BlsCert verifies valid aggregate certificates and single votes, rejects invalid cases" do
    {:ok, g2_gen} = G2.uncompress(@g2_gen_compressed)
    sks = [101, 202, 303, 404]

    seats =
      Enum.map(sks, fn sk ->
        pk = g2_gen |> G2.scalar_mul(sk) |> G2.serialize()
        %{bls_vkey: pk, weight: {1, 4}}
      end)

    assert {:ok, comm} = Committee.from_seats(seats)
    rb_hash = Crypto.blake2b_256("test-rb-header")

    agg_sig = sign_for_voters([101, 202, 303], rb_hash)
    bitmap = <<0b1110_0000>>
    assert :ok = BlsCert.verify(rb_hash, %{bitmap: bitmap, agg_sig: agg_sig}, comm)

    {:ok, hm} = HashToCurve.hash_to_g1_point(rb_hash, BlsCert.dst())
    single_sig = hm |> G1.scalar_mul(202) |> G1.compress()
    assert :ok = BlsCert.verify_single_vote(rb_hash, 1, single_sig, comm)

    assert {:error, :invalid_vote_signature} =
             BlsCert.verify_single_vote(rb_hash, 0, single_sig, comm)

    assert {:error, :trailing_bitmap_bits_set} =
             BlsCert.verify(rb_hash, %{bitmap: <<0b1110_0001>>, agg_sig: agg_sig}, comm)

    quorum_fail_sig = sign_for_voters([101, 202], rb_hash)

    assert {:error, :insufficient_quorum} =
             BlsCert.verify(rb_hash, %{bitmap: <<0b1100_0000>>, agg_sig: quorum_fail_sig}, comm)

    assert {:error, :invalid_bls_signature} =
             BlsCert.verify(
               Crypto.blake2b_256("wrong-rb"),
               %{bitmap: bitmap, agg_sig: agg_sig},
               comm
             )
  end

  test "verifies real Musashi 01004.chunk cert vector when Musashi fixtures are present" do
    root = Path.expand("../../../..", __DIR__)
    state_path = Path.join(root, "data/musashi/db/ledger/1084318/state")
    chunk_path = Path.join(root, "data/musashi/db/immutable/01004.chunk")

    if File.exists?(state_path) and File.exists?(chunk_path) do
      {:ok, ext} = Consensus.Praos.SnapshotExtractor.extract_file(state_path)
      {:ok, comm} = Committee.from_seats(ext.set_seats)

      chunk = File.read!(chunk_path)

      find_block = fn find_self, bin, acc ->
        case bin do
          <<>> ->
            Enum.reverse(acc)

          _ ->
            {:ok, _, rest} = Cbor.decode_prefix(bin)
            len = byte_size(bin) - byte_size(rest)
            <<slice::binary-size(len), _::binary>> = bin

            item =
              case Network.Point.decode_wrapped_block(slice) do
                {:ok, %{era: :dijkstra, block_no: bno, hash: h, prev_hash: ph, raw_block: rb}} ->
                  {:ok, ann} = Cbor.decode(rb, annotated: true)
                  {:ok, blk} = Codec.Dijkstra.Block.decode_block(ann)
                  {bno, h, ph, blk}

                _ ->
                  nil
              end

            find_self.(find_self, rest, [item | acc])
        end
      end

      blocks = find_block.(find_block, chunk, []) |> Enum.reject(&is_nil/1)
      {51802, _h, ph, blk} = Enum.find(blocks, fn {bno, _, _, _} -> bno == 51802 end)
      assert :ok = BlsCert.verify(ph, blk.leios_cert, comm)
    end
  end

  test "BlsCert derives vkeys, signs single votes, and aggregates quorum certs" do
    sk1 = 1001
    sk2 = <<2002::256-big>>
    sk3 = 3003
    sk4 = 4004

    seats =
      Enum.map([sk1, sk2, sk3, sk4], fn sk ->
        {:ok, pk} = BlsCert.derive_vkey(sk)
        assert byte_size(pk) == 192
        %{bls_vkey: pk, weight: {1, 4}}
      end)

    assert {:ok, comm} = Committee.from_seats(seats)
    rb_hash = Crypto.blake2b_256("forged-dijkstra-rb")

    {:ok, sig0} = BlsCert.sign_vote(rb_hash, sk1)
    {:ok, sig1} = BlsCert.sign_vote(rb_hash, sk2)
    {:ok, sig3} = BlsCert.sign_vote(rb_hash, sk4)

    assert :ok = BlsCert.verify_single_vote(rb_hash, 0, sig0, comm)
    assert :ok = BlsCert.verify_single_vote(rb_hash, 1, sig1, comm)
    assert :ok = BlsCert.verify_single_vote(rb_hash, 3, sig3, comm)

    assert {:error, :insufficient_quorum} =
             BlsCert.aggregate_cert(%{0 => sig0, 1 => sig1}, comm, tau: {3, 4})

    assert {:ok, cert} =
             BlsCert.aggregate_cert(%{3 => sig3, 0 => sig0, 1 => sig1}, comm, tau: {3, 4})

    assert cert.bitmap == <<0b1101_0000>>
    assert byte_size(cert.agg_sig) == 48
    assert :ok = BlsCert.verify(rb_hash, cert, comm, tau: {3, 4})
  end
end
