defmodule Network.AdversarialTest do
  use ExUnit.Case, async: false

  alias Network.{Mux, OracleCheck, Peer, Point}
  alias Network.Mux.{Framer, SDU}
  alias Network.Protocol.{BlockFetch, Handshake}
  alias Network.Protocol.ChainSync.Pipeline

  defp make_header(block_no, slot, prev_hash) do
    header_body =
      {:array,
       [
         {:uint, block_no},
         {:uint, slot},
         if(prev_hash, do: {:bytes, prev_hash}, else: {:simple, 22}),
         {:bytes, :binary.copy(<<1>>, 32)},
         {:bytes, :binary.copy(<<2>>, 32)},
         {:array, [{:bytes, :binary.copy(<<3>>, 64)}, {:bytes, :binary.copy(<<4>>, 80)}]},
         {:uint, 0},
         {:bytes, :binary.copy(<<5>>, 32)},
         {:bytes, :binary.copy(<<6>>, 32)},
         {:uint, 0},
         {:uint, 0},
         {:bytes, :binary.copy(<<7>>, 64)},
         {:uint, 10},
         {:uint, 0}
       ]}

    Cbor.encode({:array, [header_body, {:bytes, :binary.copy(<<8>>, 448)}]})
  end

  defp recv_one_sdu(sock, timeout \\ 5_000) do
    with {:ok, <<_ts::32, mode::1, proto::15, len::16>>} <- :gen_tcp.recv(sock, 8, timeout),
         {:ok, payload} <- :gen_tcp.recv(sock, len, timeout) do
      {:ok, {if(mode == 1, do: :responder, else: :initiator), proto, payload}}
    end
  end

  defp send_sdu(sock, proto, mode, payload) do
    {:ok, frames} = SDU.encode_chunks(proto, mode, payload)
    :ok = :gen_tcp.send(sock, frames)
  end

  defp start_mock_server(handler_fun) do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    task =
      Task.async(fn ->
        case :gen_tcp.accept(listen, 5_000) do
          {:ok, sock} ->
            try do
              handler_fun.(sock)
            after
              :gen_tcp.close(sock)
              :gen_tcp.close(listen)
            end

          _ ->
            :gen_tcp.close(listen)
        end
      end)

    {port, task}
  end

  test "Mux rejects unregistered protocol SDUs immediately instead of queueing unboundedly" do
    Process.flag(:trap_exit, true)
    vd = Handshake.version_data(network_magic: 1)

    {port, server} =
      start_mock_server(fn sock ->
        {:ok, {:initiator, 0, _}} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        send_sdu(sock, 4, :responder, Cbor.encode({:array, [{:uint, 0}]}))
        Process.sleep(100)
      end)

    {:ok, mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
    :ok = Mux.register(mux, 2, self())
    _ = Mux.activate(mux)
    assert_receive {:EXIT, ^mux, {:unknown_mini_protocol, 4}}, 1_000
    Task.await(server, 5_000)
  end

  test "Mux enforces total unacked ingress credit cap when handler does not ack" do
    Process.flag(:trap_exit, true)
    vd = Handshake.version_data(network_magic: 1)

    {port, server} =
      start_mock_server(fn sock ->
        {:ok, {:initiator, 0, _}} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        msg = Cbor.encode({:bytes, :binary.copy(<<0xAA>>, 400)})

        for _ <- 1..6 do
          send_sdu(sock, 8, :responder, msg)
        end

        Process.sleep(100)
      end)

    {:ok, mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
    :ok = Mux.register(mux, 8, self())
    _ = Mux.activate(mux)
    assert_receive {:EXIT, ^mux, {:ingress_limit_exceeded, 8, _, 1_408}}, 1_000
    Task.await(server, 5_000)
  end

  test "Framer resumable CBOR scanner handles 1-byte trickles in linear time without quadratic CPU" do
    payload =
      Cbor.encode({:array, [{:uint, 4}, {:tag, 24, {:bytes, :binary.copy(<<0xBB>>, 60_000)}}]})

    framer = Framer.new(3, max_msg_size: 2_500_000)

    t0 = System.monotonic_time(:millisecond)

    {msgs, final_framer} =
      payload
      |> :binary.bin_to_list()
      |> Enum.reduce({[], framer}, fn byte, {acc, f} ->
        {:ok, out, f2} = Framer.push(f, <<byte>>)
        {acc ++ out, f2}
      end)

    elapsed_ms = System.monotonic_time(:millisecond) - t0
    assert length(msgs) == 1
    assert hd(msgs).raw == payload
    assert Framer.buffered_bytes(final_framer) == 0
    assert elapsed_ms < 2_000
  end

  test "Mux partial-SDU timeout does not reset on 1-byte trickle packets" do
    Process.flag(:trap_exit, true)
    vd = Handshake.version_data(network_magic: 1)

    {port, server} =
      start_mock_server(fn sock ->
        {:ok, {:initiator, 0, _}} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        :ok = :gen_tcp.send(sock, <<0, 0, 0, 1, 0x80, 0x08, 0x00, 0x20>>)

        Enum.each(1..10, fn _ ->
          Process.sleep(50)
          _ = :gen_tcp.send(sock, <<0x01>>)
        end)
      end)

    {:ok, mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, sdu_timeout_ms: 180)

    :ok = Mux.register(mux, 8, self())
    :ok = Mux.activate(mux)

    t0 = System.monotonic_time(:millisecond)
    assert_receive {:EXIT, ^mux, {:shutdown, :sdu_timeout}}, 600
    elapsed = System.monotonic_time(:millisecond) - t0
    assert elapsed < 450
    Task.await(server, 5_000)
  end

  test "Handshake rejects network magic mismatch and enforces timeout" do
    Process.flag(:trap_exit, true)
    vd_wrong = Handshake.version_data(network_magic: 2)

    {port1, s1} =
      start_mock_server(fn sock ->
        {:ok, {:initiator, 0, _}} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd_wrong))
      end)

    assert {:error, {:network_magic_mismatch, 2, 1}} =
             Mux.start_link(host: "127.0.0.1", port: port1, network_magic: 1)

    Task.await(s1, 5_000)

    {port2, s2} =
      start_mock_server(fn sock ->
        {:ok, {:initiator, 0, _}} = recv_one_sdu(sock)
        Process.sleep(400)
      end)

    assert {:error, :handshake_timeout} =
             Mux.start_link(
               host: "127.0.0.1",
               port: port2,
               network_magic: 1,
               handshake_timeout_ms: 150
             )

    Task.await(s2, 5_000)
  end

  test "ChainSync Pipeline never overshoots server tip and respects low/high marks" do
    assert Pipeline.next_request_count(200, 300, 0, 100, 104) == 4
    assert Pipeline.next_request_count(200, 300, 4, 100, 104) == 0
    assert Pipeline.next_request_count(200, 300, 3, 101, 104) == 0
    assert Pipeline.next_request_count(200, 300, 0, 104, 104) == 1
    assert Pipeline.next_request_count(200, 300, 1, 104, 104) == 0
    assert Pipeline.next_request_count(200, 300, 0, nil, 500) == 1
    assert Pipeline.next_request_count(200, 300, 0, 0, 1_000) == 300
    assert Pipeline.next_request_count(200, 300, 250, 50, 1_000) == 0
    assert Pipeline.next_request_count(200, 300, 200, 100, 1_000) == 100

    for _ <- 1..200 do
      tip = :rand.uniform(5_000)
      client = :rand.uniform(tip + 10) - 1
      in_flight = :rand.uniform(301) - 1
      req = Pipeline.next_request_count(200, 300, in_flight, client, tip)
      assert req >= 0
      assert in_flight + req <= 300

      if client < tip and in_flight < tip - client do
        assert client + in_flight + req <= tip
      end
    end
  end

  test "BlockFetch validates range bounds, prev_hash continuity, and single-point count" do
    h1 = make_header(1, 10, nil)
    hash1 = Crypto.blake2b_256(h1)
    h2 = make_header(2, 20, hash1)
    hash2 = Crypto.blake2b_256(h2)
    h2_bad = make_header(2, 20, :binary.copy(<<0x99>>, 32))
    hash2_bad = Crypto.blake2b_256(h2_bad)

    b1 = %{hash: hash1, prev_hash: nil}
    b2 = %{hash: hash2, prev_hash: hash1}
    b2_bad = %{hash: hash2_bad, prev_hash: :binary.copy(<<0x99>>, 32)}

    assert :ok = BlockFetch.validate_range_blocks([b1], {10, hash1}, {10, hash1})
    assert :ok = BlockFetch.validate_range_blocks([b1, b2], {10, hash1}, {20, hash2})

    assert {:error, {:first_block_hash_mismatch, _, _}} =
             BlockFetch.validate_range_blocks([b2], {10, hash1}, {20, hash2})

    assert {:error, {:last_block_hash_mismatch, _, _}} =
             BlockFetch.validate_range_blocks([b1], {10, hash1}, {20, hash2})

    assert {:error, {:broken_prev_hash_link, _, _}} =
             BlockFetch.validate_range_blocks([b1, b2_bad], {10, hash1}, {20, hash2_bad})

    assert {:error, {:unexpected_block_count, 2}} =
             BlockFetch.validate_range_blocks([b1, b1], {10, hash1}, {10, hash1})
  end

  test "Peer stays alive on close during BlockFetch, preserves recent_points, and answers status during slow connect" do
    vd = Handshake.version_data(network_magic: 1)
    hdr1 = make_header(1, 100, nil)
    hash1 = Crypto.blake2b_256(hdr1)
    tip1 = %{point: {100, hash1}, block_no: 1}

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    server =
      Task.async(fn ->
        {:ok, s1} = :gen_tcp.accept(listen, 5_000)
        {:ok, {:initiator, 0, _}} = recv_one_sdu(s1)
        Process.sleep(120)
        send_sdu(s1, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:ok, {:initiator, 2, _}} = recv_one_sdu(s1)

        send_sdu(
          s1,
          2,
          :responder,
          Cbor.encode({:array, [{:uint, 5}, Point.encode_point(:origin), Point.encode_tip(tip1)]})
        )

        {:ok, {:initiator, 2, _}} = recv_one_sdu(s1)

        rf1 =
          Cbor.encode(
            {:array,
             [
               {:uint, 2},
               {:array, [{:uint, 6}, {:tag, 24, {:bytes, hdr1}}]},
               Point.encode_tip(tip1)
             ]}
          )

        send_sdu(s1, 2, :responder, rf1)
        {:ok, _} = recv_one_sdu(s1)
        :gen_tcp.close(s1)

        {:ok, s2} = :gen_tcp.accept(listen, 5_000)
        {:ok, {:initiator, 0, _}} = recv_one_sdu(s2)
        send_sdu(s2, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:ok, {:initiator, 2, fi2}} = recv_one_sdu(s2)
        {:ok, fi2_ann} = Cbor.decode(fi2)

        {:array, [%Cbor.Annotated{term: {:uint, 4}}, %Cbor.Annotated{term: {:array, pts}}]} =
          fi2_ann.term

        assert {:ok, {100, ^hash1}} = Point.decode_point(hd(pts))

        send_sdu(
          s2,
          2,
          :responder,
          Cbor.encode(
            {:array, [{:uint, 5}, Point.encode_point({100, hash1}), Point.encode_tip(tip1)]}
          )
        )

        Process.sleep(150)
        :gen_tcp.close(s2)
        :gen_tcp.close(listen)
      end)

    {:ok, peer} =
      Network.start_peer(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        start_from: :origin,
        fetch_blocks: true,
        reconnect_min_ms: 40,
        reconnect_max_ms: 80,
        subscriber: self()
      )

    t0 = System.monotonic_time(:millisecond)
    st = Peer.status(peer)
    assert System.monotonic_time(:millisecond) - t0 < 80
    assert st.status in [:connecting, :syncing, :at_tip]

    assert_receive {:network_peer, ^peer, {:roll_forward, %{hash: ^hash1}, ^tip1}}, 3_000
    assert_receive {:network_peer, ^peer, {:disconnected, _}}, 3_000
    assert_receive {:network_peer, ^peer, {:reconnected, %{resumed_point: {100, ^hash1}}}}, 3_000
    assert Process.alive?(peer)

    :ok = Network.stop_peer(peer)
    Task.await(server, 5_000)
  end

  test "Peer stays alive when BlockFetch times out on busy server" do
    vd = Handshake.version_data(network_magic: 1)
    hdr1 = make_header(1, 100, nil)
    hash1 = Crypto.blake2b_256(hdr1)
    tip1 = %{point: {100, hash1}, block_no: 1}

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    server =
      Task.async(fn ->
        {:ok, s1} = :gen_tcp.accept(listen, 5_000)
        {:ok, {:initiator, 0, _}} = recv_one_sdu(s1)
        send_sdu(s1, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:ok, {:initiator, 2, _}} = recv_one_sdu(s1)

        send_sdu(
          s1,
          2,
          :responder,
          Cbor.encode({:array, [{:uint, 5}, Point.encode_point(:origin), Point.encode_tip(tip1)]})
        )

        {:ok, {:initiator, 2, _}} = recv_one_sdu(s1)

        rf1 =
          Cbor.encode(
            {:array,
             [
               {:uint, 2},
               {:array, [{:uint, 6}, {:tag, 24, {:bytes, hdr1}}]},
               Point.encode_tip(tip1)
             ]}
          )

        send_sdu(s1, 2, :responder, rf1)
        Process.sleep(500)
        :gen_tcp.close(s1)
        :gen_tcp.close(listen)
      end)

    {:ok, peer} =
      Network.start_peer(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        start_from: :origin,
        fetch_blocks: true,
        busy_timeout_ms: 150,
        reconnect_min_ms: 500,
        subscriber: self()
      )

    assert_receive {:network_peer, ^peer, {:roll_forward, %{hash: ^hash1}, ^tip1}}, 3_000
    assert_receive {:network_peer, ^peer, {:disconnected, _}}, 2_000
    assert Process.alive?(peer)

    :ok = Network.stop_peer(peer)
    Task.await(server, 5_000)
  end

  test "OracleCheck classifies matched, not_found, and ahead points via live N2N FindIntersect" do
    vd = Handshake.version_data(network_magic: 1)
    h1 = :binary.copy(<<1>>, 32)
    h2 = :binary.copy(<<2>>, 32)
    h3 = :binary.copy(<<3>>, 32)
    tip = %{point: {150, h1}, block_no: 15}

    {port, server} =
      start_mock_server(fn sock ->
        {:ok, {:initiator, 0, _}} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))

        {:ok, {:initiator, 2, _}} = recv_one_sdu(sock)

        send_sdu(
          sock,
          2,
          :responder,
          Cbor.encode(
            {:array, [{:uint, 5}, Point.encode_point({100, h1}), Point.encode_tip(tip)]}
          )
        )

        {:ok, {:initiator, 2, _}} = recv_one_sdu(sock)
        send_sdu(sock, 2, :responder, Cbor.encode({:array, [{:uint, 6}, Point.encode_tip(tip)]}))

        {:ok, {:initiator, 2, _}} = recv_one_sdu(sock)
        send_sdu(sock, 2, :responder, Cbor.encode({:array, [{:uint, 6}, Point.encode_tip(tip)]}))

        _ = recv_one_sdu(sock, 500)
      end)

    assert {:ok, res} =
             OracleCheck.verify_points("127.0.0.1", port, 1, [{100, h1}, {120, h2}, {200, h3}])

    assert res.matched == 1
    assert res.not_found == 1
    assert res.ahead == 1
    assert res.negotiated_version == 15
    Task.await(server, 5_000)
  end

  test "Point.verify_block_body and BlockFetch reject mismatched block body commitments and oversized batches" do
    Process.flag(:trap_exit, true)
    empty_list_hash = Crypto.blake2b_256(<<0x80>>)
    empty_map_hash = Crypto.blake2b_256(<<0xA0>>)

    valid_body_hash =
      Crypto.blake2b_256(empty_list_hash <> empty_list_hash <> empty_map_hash <> empty_list_hash)

    hdr_body_good =
      {:array,
       [
         {:uint, 1},
         {:uint, 10},
         {:simple, 22},
         {:bytes, :binary.copy(<<1>>, 32)},
         {:bytes, :binary.copy(<<2>>, 32)},
         {:array, [{:bytes, :binary.copy(<<3>>, 64)}, {:bytes, :binary.copy(<<4>>, 80)}]},
         {:uint, 4},
         {:bytes, valid_body_hash},
         {:bytes, :binary.copy(<<6>>, 32)},
         {:uint, 0},
         {:uint, 0},
         {:bytes, :binary.copy(<<7>>, 64)},
         {:uint, 10},
         {:uint, 0}
       ]}

    hdr_good = Cbor.encode({:array, [hdr_body_good, {:bytes, :binary.copy(<<8>>, 448)}]})
    hash_good = Crypto.blake2b_256(hdr_good)

    bad_wrapped =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array,
            [{:raw, hdr_good}, {:array, [{:uint, 1}]}, {:array, []}, {:map, []}, {:array, []}]}
         ]}
      )

    assert {:error, {:block_body_size_mismatch, 4, _}} = Point.verify_block_body(bad_wrapped)

    good_wrapped =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array, [{:raw, hdr_good}, {:array, []}, {:array, []}, {:map, []}, {:array, []}]}
         ]}
      )

    assert :ok = Point.verify_block_body(good_wrapped)

    vd = Handshake.version_data(network_magic: 1)

    {port, server} =
      start_mock_server(fn sock ->
        {:ok, {:initiator, 0, _}} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:ok, {:initiator, 3, _}} = recv_one_sdu(sock)
        send_sdu(sock, 3, :responder, BlockFetch.encode_start_batch())
        send_sdu(sock, 3, :responder, BlockFetch.encode_block(good_wrapped))
        send_sdu(sock, 3, :responder, BlockFetch.encode_block(good_wrapped))
      end)

    {:ok, mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
    {:ok, bf} = BlockFetch.start_link(mux: mux, max_batch_blocks: 1)
    :ok = Mux.activate(mux)

    assert {:error, {:batch_limit_exceeded, 2, _}} =
             BlockFetch.fetch_range(bf, {10, hash_good}, {10, hash_good})

    Task.await(server, 5_000)
  end

  test "Framer supports raw: true and CborScanner honors deep nesting" do
    nested =
      Enum.reduce(1..300, {:uint, 1}, fn _, acc -> {:array, [acc]} end)
      |> Cbor.encode()

    framer = Framer.new(3, max_msg_size: 100_000, max_depth: Cbor.block_max_depth(), raw: true)
    assert {:ok, [^nested], _} = Framer.push(framer, nested)
  end

  defmodule IntersectStubProvider do
    def subscribe(_arg, _pid), do: :ok
    def unsubscribe(_arg, _pid), do: :ok
  end

  test "BlockFetch returns valid prefix as partial_batch when a trailing block fails body check" do
    Process.flag(:trap_exit, true)
    empty_list_hash = Crypto.blake2b_256(<<0x80>>)
    empty_map_hash = Crypto.blake2b_256(<<0xA0>>)

    valid_body_hash =
      Crypto.blake2b_256(empty_list_hash <> empty_list_hash <> empty_map_hash <> empty_list_hash)

    hdr_body =
      {:array,
       [
         {:uint, 1},
         {:uint, 10},
         {:simple, 22},
         {:bytes, :binary.copy(<<1>>, 32)},
         {:bytes, :binary.copy(<<2>>, 32)},
         {:array, [{:bytes, :binary.copy(<<3>>, 64)}, {:bytes, :binary.copy(<<4>>, 80)}]},
         {:uint, 4},
         {:bytes, valid_body_hash},
         {:bytes, :binary.copy(<<6>>, 32)},
         {:uint, 0},
         {:uint, 0},
         {:bytes, :binary.copy(<<7>>, 64)},
         {:uint, 10},
         {:uint, 0}
       ]}

    hdr_good = Cbor.encode({:array, [hdr_body, {:bytes, :binary.copy(<<8>>, 448)}]})
    hash_good = Crypto.blake2b_256(hdr_good)

    good_wrapped =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array, [{:raw, hdr_good}, {:array, []}, {:array, []}, {:map, []}, {:array, []}]}
         ]}
      )

    bad_wrapped =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array,
            [{:raw, hdr_good}, {:array, [{:uint, 1}]}, {:array, []}, {:map, []}, {:array, []}]}
         ]}
      )

    vd = Handshake.version_data(network_magic: 1)

    {port, server} =
      start_mock_server(fn sock ->
        {:ok, {:initiator, 0, _}} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:ok, {:initiator, 3, _}} = recv_one_sdu(sock)
        send_sdu(sock, 3, :responder, BlockFetch.encode_start_batch())
        send_sdu(sock, 3, :responder, BlockFetch.encode_block(good_wrapped))
        send_sdu(sock, 3, :responder, BlockFetch.encode_block(bad_wrapped))
      end)

    {:ok, mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
    {:ok, bf} = BlockFetch.start_link(mux: mux)
    :ok = Mux.activate(mux)

    assert {:error, {:partial_batch, [%{hash: ^hash_good}], {:block_body_size_mismatch, 4, _}}} =
             BlockFetch.fetch_range(bf, {10, hash_good}, {11, :binary.copy(<<9>>, 32)})

    Task.await(server, 5_000)
  end

  test "ChainSyncServer rejects FindIntersect exceeding max points" do
    Process.flag(:trap_exit, true)
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    client_task =
      Task.async(fn ->
        {:ok, c_mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
        :ok = Mux.activate(c_mux)
        pts = Enum.map(1..129, fn i -> {i, :binary.copy(<<rem(i, 256)>>, 32)} end)

        :ok =
          Mux.send_payload(
            c_mux,
            2,
            :initiator,
            Network.Protocol.ChainSync.encode_find_intersect(pts)
          )

        Process.sleep(200)
        Mux.close(c_mux)
      end)

    {:ok, srv_sock} = :gen_tcp.accept(listen, 5_000)
    {:ok, hs} = Handshake.accept(srv_sock, network_magic: 1, initiator_only: false)
    {:ok, s_mux} = Mux.start_link(socket: srv_sock, handshake: hs, auto_activate: false)
    :ok = :gen_tcp.controlling_process(srv_sock, s_mux)

    {:ok, cs_srv} =
      Network.Protocol.ChainSyncServer.start_link(
        mux: s_mux,
        provider: {IntersectStubProvider, self()}
      )

    :ok = Mux.activate(s_mux)
    assert_receive {:EXIT, ^cs_srv, {:shutdown, {:too_many_intersect_points, 129, 128}}}, 2_000
    Task.await(client_task, 5_000)
    :gen_tcp.close(listen)
  end
end
