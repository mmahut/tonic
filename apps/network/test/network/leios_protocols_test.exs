defmodule Network.LeiosProtocolsTest do
  use ExUnit.Case, async: true

  alias Network.Protocol.{LeiosFetch, LeiosNotify}

  test "LeiosNotify encodes and decodes control, offer, and vote messages" do
    for {raw, expected} <- [
          {LeiosNotify.encode_done(), :done},
          {LeiosNotify.encode_quit(), :quit},
          {LeiosNotify.encode_canceled(), :canceled},
          {LeiosNotify.encode_request_next(), :request_next}
        ] do
      {:ok, ann} = Cbor.decode(raw)
      assert {:ok, ^expected} = LeiosNotify.decode_message(ann)
    end

    eb_hash = :crypto.strong_rand_bytes(32)
    pt = {1_089_569, eb_hash}
    offer_raw = LeiosNotify.encode_block_offer(pt, 1234)
    {:ok, offer_ann} = Cbor.decode(offer_raw)
    assert {:ok, {:block_offer, ^pt, 1234}} = LeiosNotify.decode_message(offer_ann)

    txs_offer_raw = LeiosNotify.encode_block_txs_offer(pt)
    {:ok, txs_offer_ann} = Cbor.decode(txs_offer_raw)
    assert {:ok, {:block_txs_offer, ^pt}} = LeiosNotify.decode_message(txs_offer_ann)

    rb_hash = :crypto.strong_rand_bytes(32)
    sig = <<0x80>> <> :crypto.strong_rand_bytes(47)
    votes_raw = LeiosNotify.encode_votes([%{rb_hash: rb_hash, voter_id: 42, signature: sig}])
    {:ok, votes_ann} = Cbor.decode(votes_raw)

    assert {:ok, {:votes, [%{rb_hash: ^rb_hash, voter_id: 42, signature: ^sig}]}} =
             LeiosNotify.decode_message(votes_ann)
  end

  test "LeiosNotify rejects uncompressed vote signatures" do
    rb_hash = :crypto.strong_rand_bytes(32)
    bad_sig = <<0x00>> <> :crypto.strong_rand_bytes(47)
    votes_raw = LeiosNotify.encode_votes([%{rb_hash: rb_hash, voter_id: 1, signature: bad_sig}])
    {:ok, votes_ann} = Cbor.decode(votes_raw)
    assert {:error, :uncompressed_leios_vote_signature} = LeiosNotify.decode_message(votes_ann)

    sig = <<0x80>> <> :binary.copy(<<1>>, 47)

    seventeen_votes =
      for i <- 0..16 do
        %{rb_hash: rb_hash, voter_id: i, signature: sig}
      end

    {:ok, too_many_ann} = LeiosNotify.encode_votes(seventeen_votes) |> Cbor.decode()
    assert {:error, :invalid_leios_notify_message} = LeiosNotify.decode_message(too_many_ann)

    {:ok, empty_ann} = Cbor.encode({:array, [{:uint, 7}, {:array, []}]}) |> Cbor.decode()
    assert {:error, :invalid_leios_notify_message} = LeiosNotify.decode_message(empty_ann)
  end

  test "LeiosNotify state transitions" do
    assert LeiosNotify.busy_timeout_ms() == :infinity
    assert {:ok, :ln_busy} = LeiosNotify.transition(:ln_idle, {:send, :request_next})
    assert {:ok, :ln_idle} = LeiosNotify.transition(:ln_busy, {:recv, :block_announcement})
    assert {:ok, :ln_idle} = LeiosNotify.transition(:ln_busy, {:recv, :block_offer})
    assert {:ok, :ln_idle} = LeiosNotify.transition(:ln_busy, {:recv, :block_txs_offer})
    assert {:ok, :ln_idle} = LeiosNotify.transition(:ln_busy, {:recv, :votes})
    assert {:ok, :ln_idle} = LeiosNotify.transition(:ln_busy, {:recv, :canceled})
    assert {:ok, :ln_quit} = LeiosNotify.transition(:ln_idle, {:send, :quit})
    assert {:ok, :ln_done} = LeiosNotify.transition(:ln_quit, {:recv, :done})
    assert {:error, _} = LeiosNotify.transition(:ln_idle, {:recv, :votes})
  end

  test "LeiosFetch W49 tx bitmaps encode/decode MSB-first multi-chunk and reject invalid inputs" do
    {:ok, {:map_indef, chunks} = term} = LeiosFetch.encode_tx_bitmaps([65, 0, 1, 64, 0], 100)

    assert [{{:uint, 0}, {:bytes, <<0xC0, 0::56>>}}, {{:uint, 1}, {:bytes, <<0xC0, 0::56>>}}] =
             chunks

    {:ok, ann} = term |> Cbor.encode() |> Cbor.decode()
    assert {:ok, [0, 1, 64, 65]} = LeiosFetch.decode_tx_bitmaps(ann, 100)
    assert {:error, :tx_bitmap_padding_bits_set} = LeiosFetch.decode_tx_bitmaps(ann, 65)

    assert {:error, :empty_tx_bitmap} = LeiosFetch.encode_tx_bitmaps([])
    assert {:error, :tx_index_out_of_bounds} = LeiosFetch.encode_tx_bitmaps([5], 5)
  end

  test "LeiosFetch EB hash verification and both BlockTxs reply shapes" do
    tx1 = Cbor.encode({:array, [{:map, []}, {:map, []}, nil, true]})
    tx2 = Cbor.encode({:array, [{:map, [{{:uint, 0}, {:array, []}}]}, {:map, []}, nil, true]})
    h1 = Crypto.blake2b_256(tx1)
    h2 = Crypto.blake2b_256(tx2)
    refs = [{h1, byte_size(tx1)}, {h2, byte_size(tx2)}]
    raw_eb = LeiosFetch.canonical_eb_encode(refs)
    eb_hash = Crypto.blake2b_256(raw_eb)

    assert :ok = LeiosFetch.verify_eb_hash(refs, eb_hash)

    assert {:error, {:eb_hash_mismatch, _, _}} =
             LeiosFetch.verify_eb_hash(Enum.reverse(refs), eb_hash)

    {:ok, blk_ann} = LeiosFetch.encode_block(refs) |> Cbor.decode()
    assert {:ok, {:block, ^refs, ^raw_eb}} = LeiosFetch.decode_message(blk_ann)

    {:ok, txs_ann1} = LeiosFetch.encode_block_txs([tx1, tx2]) |> Cbor.decode()
    assert {:ok, {:block_txs, [^tx1, ^tx2]}} = LeiosFetch.decode_message(txs_ann1)

    pt = {1_089_569, eb_hash}
    {:ok, bitmaps} = LeiosFetch.encode_tx_bitmaps([0, 1], 2)

    txs_raw2 =
      Cbor.encode(
        {:array,
         [
           {:uint, 4},
           Network.Point.encode_point(pt),
           bitmaps,
           {:array, [{:bytes, tx1}, {:bytes, tx2}]}
         ]}
      )

    {:ok, txs_ann2} = Cbor.decode(txs_raw2)
    assert {:ok, {:block_txs, [^tx1, ^tx2]}} = LeiosFetch.decode_message(txs_ann2)
  end
end
