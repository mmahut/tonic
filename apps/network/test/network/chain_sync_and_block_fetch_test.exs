defmodule Network.ChainSyncAndBlockFetchTest do
  use ExUnit.Case, async: true

  alias Network.{Mux, Point}
  alias Network.Mux.SDU
  alias Network.Protocol.{BlockFetch, ChainSync, Handshake}

  defp make_dummy_conway_header(
         block_no,
         slot,
         prev_hash,
         body_size \\ nil,
         body_hash \\ nil
       ) do
    empty_list_hash = Crypto.blake2b_256(<<0x80>>)
    empty_map_hash = Crypto.blake2b_256(<<0xA0>>)

    default_body_hash =
      Crypto.blake2b_256(empty_list_hash <> empty_list_hash <> empty_map_hash <> empty_list_hash)

    header_body =
      {:array,
       [
         {:uint, block_no},
         {:uint, slot},
         if(prev_hash, do: {:bytes, prev_hash}, else: {:simple, 22}),
         {:bytes, :binary.copy(<<1>>, 32)},
         {:bytes, :binary.copy(<<2>>, 32)},
         {:array, [{:bytes, :binary.copy(<<3>>, 64)}, {:bytes, :binary.copy(<<4>>, 80)}]},
         {:uint, body_size || 4},
         {:bytes, body_hash || default_body_hash},
         {:bytes, :binary.copy(<<6>>, 32)},
         {:uint, 0},
         {:uint, 0},
         {:bytes, :binary.copy(<<7>>, 64)},
         {:uint, 10},
         {:uint, 0}
       ]}

    Cbor.encode({:array, [header_body, {:bytes, :binary.copy(<<8>>, 448)}]})
  end

  defp start_mock_server(handler_fun) do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    task =
      Task.async(fn ->
        {:ok, sock} = :gen_tcp.accept(listen, 5_000)

        try do
          handler_fun.(sock)
        after
          :gen_tcp.close(sock)
          :gen_tcp.close(listen)
        end
      end)

    {port, task}
  end

  defp recv_one_sdu(sock) do
    {:ok, <<_ts::32, mode::1, proto::15, len::16>>} = :gen_tcp.recv(sock, 8, 5_000)
    {:ok, payload} = :gen_tcp.recv(sock, len, 5_000)
    {if(mode == 1, do: :responder, else: :initiator), proto, payload}
  end

  defp send_sdu(sock, proto, mode, payload) do
    {:ok, frames} = SDU.encode_chunks(proto, mode, payload)
    :ok = :gen_tcp.send(sock, frames)
  end

  test "Point and HFC header/block unwrapping preserve exact wire bytes for hashing" do
    raw_hdr = make_dummy_conway_header(100, 5000, nil)
    expected_hash = Crypto.blake2b_256(raw_hdr)

    wrapped_hdr_cbor = Cbor.encode({:array, [{:uint, 6}, {:tag, 24, {:bytes, raw_hdr}}]})
    {:ok, hdr_ann} = Cbor.decode(wrapped_hdr_cbor)
    assert {:ok, hdr} = Point.decode_wrapped_header(hdr_ann)
    assert hdr.era == :conway
    assert hdr.hash == expected_hash
    assert hdr.slot == 5000
    assert hdr.block_no == 100
    assert hdr.raw == raw_hdr

    raw_block =
      Cbor.encode(
        {:array, [{:raw, raw_hdr}, {:array, []}, {:array, []}, {:map, []}, {:array, []}]}
      )

    wrapped_block = Cbor.encode({:array, [{:uint, 7}, {:raw, raw_block}]})
    assert {:ok, blk} = Point.decode_wrapped_block(wrapped_block)
    assert blk.era == :conway
    assert blk.hash == expected_hash
    assert blk.slot == 5000
    assert blk.block_no == 100
    assert blk.raw_header == raw_hdr
    assert blk.raw_block == raw_block
  end

  test "ChainSync state-machine transition table rejects all illegal transitions across states" do
    states = [:st_idle, :st_intersect, :st_next_can_await, :st_next_must_reply, :st_done]

    events = [
      {:send, :request_next},
      {:send, :find_intersect},
      {:send, :done},
      {:recv, :await_reply},
      {:recv, :roll_forward},
      {:recv, :roll_backward},
      {:recv, :intersect_found},
      {:recv, :intersect_not_found}
    ]

    valid =
      MapSet.new([
        {:st_idle, {:send, :request_next}, 0},
        {:st_idle, {:send, :find_intersect}, 0},
        {:st_idle, {:send, :done}, 0},
        {:st_intersect, {:recv, :intersect_found}, 0},
        {:st_intersect, {:recv, :intersect_not_found}, 0},
        {:st_next_can_await, {:send, :request_next}, 1},
        {:st_next_can_await, {:send, :request_next}, 2},
        {:st_next_can_await, {:recv, :await_reply}, 1},
        {:st_next_can_await, {:recv, :await_reply}, 2},
        {:st_next_can_await, {:recv, :roll_forward}, 1},
        {:st_next_can_await, {:recv, :roll_forward}, 2},
        {:st_next_can_await, {:recv, :roll_backward}, 1},
        {:st_next_can_await, {:recv, :roll_backward}, 2},
        {:st_next_must_reply, {:recv, :roll_forward}, 1},
        {:st_next_must_reply, {:recv, :roll_forward}, 2},
        {:st_next_must_reply, {:recv, :roll_backward}, 1},
        {:st_next_must_reply, {:recv, :roll_backward}, 2}
      ])

    for st <- states, ev <- events, inflight <- [0, 1, 2] do
      res = ChainSync.transition(st, ev, inflight, 3)

      if MapSet.member?(valid, {st, ev, inflight}) do
        assert {:ok, _, _} = res
      else
        assert {:error, _} = res
      end
    end

    assert {:error, _} = ChainSync.transition(:st_next_can_await, {:send, :request_next}, 3, 3)
  end

  test "BlockFetch state-machine transition table rejects all illegal transitions across states" do
    states = [:bf_idle, :bf_busy, :bf_streaming, :bf_done]

    events = [
      {:send, :request_range},
      {:send, :client_done},
      {:recv, :start_batch},
      {:recv, :no_blocks},
      {:recv, :block},
      {:recv, :batch_done}
    ]

    valid =
      MapSet.new([
        {:bf_idle, {:send, :request_range}},
        {:bf_idle, {:send, :client_done}},
        {:bf_busy, {:recv, :start_batch}},
        {:bf_busy, {:recv, :no_blocks}},
        {:bf_streaming, {:recv, :block}},
        {:bf_streaming, {:recv, :batch_done}}
      ])

    for st <- states, ev <- events do
      res = BlockFetch.transition(st, ev)

      if MapSet.member?(valid, {st, ev}) do
        assert {:ok, _} = res
      else
        assert {:error, _} = res
      end
    end
  end

  test "ChainSync pipelining and BlockFetch multi-SDU streaming work end-to-end over loopback Mux" do
    Process.flag(:trap_exit, true)
    vd = Handshake.version_data(network_magic: 1)
    hdr1 = make_dummy_conway_header(1, 10, nil)
    hash1 = Crypto.blake2b_256(hdr1)
    big_tx_blob = :binary.copy(<<0xEE>>, 25_000)
    bodies2 = Cbor.encode({:array, [{:bytes, big_tx_blob}]})
    wits2 = <<0x80>>
    aux2 = <<0xA0>>
    invalid2 = <<0x80>>

    body_size2 =
      byte_size(bodies2) + byte_size(wits2) + byte_size(aux2) + byte_size(invalid2)

    body_hash2 =
      Crypto.blake2b_256(
        Crypto.blake2b_256(bodies2) <>
          Crypto.blake2b_256(wits2) <>
          Crypto.blake2b_256(aux2) <> Crypto.blake2b_256(invalid2)
      )

    hdr2 = make_dummy_conway_header(2, 20, hash1, body_size2, body_hash2)
    hash2 = Crypto.blake2b_256(hdr2)
    tip = %{point: {20, hash2}, block_no: 2}

    raw_block2 =
      Cbor.encode(
        {:array, [{:raw, hdr2}, {:raw, bodies2}, {:raw, wits2}, {:raw, aux2}, {:raw, invalid2}]}
      )

    wrapped_block2 = Cbor.encode({:array, [{:uint, 7}, {:raw, raw_block2}]})

    {port, server} =
      start_mock_server(fn sock ->
        {:initiator, 0, _} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))

        {:initiator, 2, _find} = recv_one_sdu(sock)

        found =
          Cbor.encode({:array, [{:uint, 5}, Point.encode_point(:origin), Point.encode_tip(tip)]})

        send_sdu(sock, 2, :responder, found)

        {:initiator, 2, pipe_payload} = recv_one_sdu(sock)
        assert pipe_payload == :binary.copy(ChainSync.encode_request_next(), 2)

        rf1 =
          Cbor.encode(
            {:array,
             [
               {:uint, 2},
               {:array, [{:uint, 6}, {:tag, 24, {:bytes, hdr1}}]},
               Point.encode_tip(tip)
             ]}
          )

        rf2 =
          Cbor.encode(
            {:array,
             [
               {:uint, 2},
               {:array, [{:uint, 6}, {:tag, 24, {:bytes, hdr2}}]},
               Point.encode_tip(tip)
             ]}
          )

        send_sdu(sock, 2, :responder, rf1 <> rf2)

        {:initiator, 3, _req_range} = recv_one_sdu(sock)
        send_sdu(sock, 3, :responder, BlockFetch.encode_start_batch())
        send_sdu(sock, 3, :responder, BlockFetch.encode_block(wrapped_block2))
        send_sdu(sock, 3, :responder, BlockFetch.encode_batch_done())
      end)

    {:ok, mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
    {:ok, cs} = ChainSync.start_link(mux: mux, consumer: self())
    {:ok, bf} = BlockFetch.start_link(mux: mux)
    :ok = Mux.activate(mux)

    assert {:ok, {:found, :origin, ^tip}} = ChainSync.find_intersect(cs, [:origin])
    assert {:ok, 2} = ChainSync.pipeline_next(cs, 2)

    assert_receive {:chain_sync, {:roll_forward, h1, ^tip}}, 2_000
    assert_receive {:chain_sync, {:roll_forward, h2, ^tip}}, 2_000
    assert h1.hash == hash1
    assert h2.hash == hash2
    assert ChainSync.status(cs).state == :st_idle

    assert {:ok, blk} = BlockFetch.fetch_block(bf, {20, hash2})
    assert blk.hash == hash2
    assert blk.slot == 20
    assert blk.era == :conway

    Task.await(server, 5_000)
  end

  test "BlockFetch accepts exact max_batch_blocks followed by MsgBatchDone without off-by-one disconnect" do
    Process.flag(:trap_exit, true)
    vd = Handshake.version_data(network_magic: 1)
    hdr1 = make_dummy_conway_header(1, 10, nil)
    hash1 = Crypto.blake2b_256(hdr1)
    hdr2 = make_dummy_conway_header(2, 20, hash1)
    hash2 = Crypto.blake2b_256(hdr2)

    raw_blk1 =
      Cbor.encode(
        {:array,
         [{:raw, hdr1}, {:raw, <<0x80>>}, {:raw, <<0x80>>}, {:raw, <<0xA0>>}, {:raw, <<0x80>>}]}
      )

    wrapped1 = Cbor.encode({:array, [{:uint, 6}, {:raw, raw_blk1}]})

    raw_blk2 =
      Cbor.encode(
        {:array,
         [{:raw, hdr2}, {:raw, <<0x80>>}, {:raw, <<0x80>>}, {:raw, <<0xA0>>}, {:raw, <<0x80>>}]}
      )

    wrapped2 = Cbor.encode({:array, [{:uint, 6}, {:raw, raw_blk2}]})

    {port, server} =
      start_mock_server(fn sock ->
        {:initiator, 0, _} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:initiator, 3, _req_range} = recv_one_sdu(sock)
        send_sdu(sock, 3, :responder, BlockFetch.encode_start_batch())
        send_sdu(sock, 3, :responder, BlockFetch.encode_block(wrapped1))
        send_sdu(sock, 3, :responder, BlockFetch.encode_block(wrapped2))
        send_sdu(sock, 3, :responder, BlockFetch.encode_batch_done())
      end)

    {:ok, mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
    {:ok, bf} = BlockFetch.start_link(mux: mux, max_batch_blocks: 2)
    :ok = Mux.activate(mux)

    assert {:ok, [b1, b2]} = BlockFetch.fetch_range(bf, {10, hash1}, {20, hash2})
    assert b1.hash == hash1
    assert b2.hash == hash2

    Task.await(server, 5_000)
  end
end
