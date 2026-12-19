defmodule Conformance.ChainFuzzTest do
  use ExUnit.Case, async: true

  alias Conformance.DiffFuzz.MockPeer

  defp fake_block(slot, prev_hash, block_no) do
    hash = Crypto.blake2b_256(<<slot::64, block_no::64>> <> (prev_hash || <<>>))

    %{
      slot: slot,
      hash: hash,
      block_no: block_no,
      prev_hash: prev_hash,
      raw_header: <<"hdr", slot::64>>,
      raw_wrapped: <<"blk", slot::64>>,
      era_tag: 6
    }
  end

  test "MockPeer serves ChainSync forward, rollback on fork, and BlockFetch ranges" do
    b1 = fake_block(1, nil, 0)
    b2 = fake_block(3, b1.hash, 1)
    b3 = fake_block(5, b2.hash, 2)
    f2 = fake_block(4, b1.hash, 1)
    f3 = fake_block(6, f2.hash, 2)

    {:ok, peer} = MockPeer.start_link(network_magic: 42, blocks: [b1, b2, b3])

    try do
      assert MockPeer.port(peer) > 0
      assert {:ok, %{point: {5, b3.hash}, block_no: 2}} == {:ok, MockPeer.stats(peer).tip}

      %{hash: b1_hash, raw_header: b1_hdr} = b1
      %{hash: b2_hash} = b2
      %{hash: b3_hash, raw_header: b3_hdr} = b3
      %{hash: f2_hash, raw_header: f2_hdr} = f2

      assert {:found, {3, ^b2_hash}, _} =
               MockPeer.find_intersect(peer, [
                 {99, :binary.copy(<<1>>, 32)},
                 {3, b2_hash},
                 :origin
               ])

      assert {:roll_forward, %{era_tag: 6, raw: ^b1_hdr}, {1, ^b1_hash}, _} =
               MockPeer.next_after(peer, :origin, :headers)

      assert {:roll_forward, %{era_tag: 6, raw: ^b3_hdr}, {5, ^b3_hash}, _} =
               MockPeer.next_after(peer, {3, b2_hash}, :headers)

      assert :at_tip = MockPeer.next_after(peer, {5, b3_hash}, :headers)

      assert {:ok, [b1.raw_wrapped, b2.raw_wrapped]} ==
               MockPeer.get_block_range(peer, {1, b1_hash}, {3, b2_hash})

      :ok = MockPeer.set_chain(peer, [b1, f2, f3])

      assert {:roll_backward, {1, ^b1_hash}, %{point: {6, f3_hash}, block_no: 2}} =
               MockPeer.next_after(peer, {5, b3_hash}, :headers)

      assert f3_hash == f3.hash

      assert {:roll_forward, %{era_tag: 6, raw: ^f2_hdr}, {4, ^f2_hash}, _} =
               MockPeer.next_after(peer, {1, b1_hash}, :headers)

      assert {:ok, [b3.raw_wrapped]} == MockPeer.get_block_range(peer, {5, b3_hash}, {5, b3_hash})
    after
      MockPeer.stop(peer)
    end
  end
end
