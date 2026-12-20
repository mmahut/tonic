defmodule Network.N2NResponderTest do
  use ExUnit.Case, async: true

  alias Network.Mux
  alias Network.Mux.SDU

  alias Network.Protocol.{
    BlockFetch,
    BlockFetchServer,
    ChainSync,
    ChainSyncServer,
    Handshake,
    KeepAlive,
    KeepAliveServer
  }

  defmodule MockChainProvider do
    use GenServer

    def start_link(blocks) do
      GenServer.start_link(__MODULE__, blocks)
    end

    def push_block(pid, block), do: GenServer.call(pid, {:push_block, block})
    def rollback_to(pid, point), do: GenServer.call(pid, {:rollback_to, point})

    def tip(pid), do: GenServer.call(pid, :tip)
    def find_intersect(pid, points), do: GenServer.call(pid, {:find_intersect, points})
    def next_after(pid, cursor, mode), do: GenServer.call(pid, {:next_after, cursor, mode})

    def get_block_range(pid, from_pt, to_pt),
      do: GenServer.call(pid, {:get_block_range, from_pt, to_pt})

    def subscribe(pid, sub), do: GenServer.call(pid, {:subscribe, sub})
    def unsubscribe(pid, sub), do: GenServer.call(pid, {:unsubscribe, sub})

    @impl true
    def init(blocks) do
      {:ok, %{blocks: blocks, rollbacks: %{}, subscribers: MapSet.new()}}
    end

    @impl true
    def handle_call(:tip, _from, state) do
      {:reply, {:ok, compute_tip(state.blocks)}, state}
    end

    def handle_call({:find_intersect, points}, _from, state) do
      tip = compute_tip(state.blocks)
      on_chain = MapSet.new(state.blocks, fn b -> {b.slot, b.hash} end)

      found =
        Enum.find(points, fn
          :origin -> true
          pt -> MapSet.member?(on_chain, pt)
        end)

      case found do
        nil -> {:reply, {:not_found, tip}, state}
        pt -> {:reply, {:found, pt, tip}, state}
      end
    end

    def handle_call({:next_after, :origin, mode}, _from, state) do
      tip = compute_tip(state.blocks)

      case state.blocks do
        [] ->
          {:reply, :at_tip, state}

        [first | _] ->
          item = format_item(first, mode)
          {:reply, {:roll_forward, item, {first.slot, first.hash}, tip}, state}
      end
    end

    def handle_call({:next_after, {slot, hash} = pt, mode}, _from, state) do
      tip = compute_tip(state.blocks)

      case Enum.find_index(state.blocks, fn b -> b.slot == slot and b.hash == hash end) do
        nil ->
          rb = Map.get(state.rollbacks, pt, :origin)
          {:reply, {:roll_backward, rb, tip}, state}

        idx ->
          case Enum.at(state.blocks, idx + 1) do
            nil ->
              {:reply, :at_tip, state}

            next_blk ->
              item = format_item(next_blk, mode)
              {:reply, {:roll_forward, item, {next_blk.slot, next_blk.hash}, tip}, state}
          end
      end
    end

    def handle_call({:get_block_range, from_pt, to_pt}, _from, state) do
      i1 = Enum.find_index(state.blocks, fn b -> {b.slot, b.hash} == from_pt end)
      i2 = Enum.find_index(state.blocks, fn b -> {b.slot, b.hash} == to_pt end)

      cond do
        is_integer(i1) and is_integer(i2) and i1 <= i2 ->
          slice = Enum.slice(state.blocks, i1..i2) |> Enum.map(& &1.raw_wrapped)
          {:reply, {:ok, slice}, state}

        true ->
          {:reply, :not_found, state}
      end
    end

    def handle_call({:push_block, blk}, _from, state) do
      next = %{state | blocks: state.blocks ++ [blk]}
      tip = compute_tip(next.blocks)
      broadcast(next.subscribers, tip)
      {:reply, :ok, next}
    end

    def handle_call({:rollback_to, target_pt}, _from, state) do
      {kept, dropped} =
        case target_pt do
          :origin ->
            {[], state.blocks}

          {s, h} ->
            idx = Enum.find_index(state.blocks, fn b -> b.slot == s and b.hash == h end)
            {Enum.slice(state.blocks, 0..idx), Enum.drop(state.blocks, idx + 1)}
        end

      rollbacks =
        Enum.reduce(dropped, state.rollbacks, fn b, acc ->
          Map.put(acc, {b.slot, b.hash}, target_pt)
        end)

      next = %{state | blocks: kept, rollbacks: rollbacks}
      tip = compute_tip(kept)
      broadcast(next.subscribers, tip)
      {:reply, :ok, next}
    end

    def handle_call({:subscribe, pid}, _from, state) do
      Process.monitor(pid)
      {:reply, :ok, %{state | subscribers: MapSet.put(state.subscribers, pid)}}
    end

    def handle_call({:unsubscribe, pid}, _from, state) do
      {:reply, :ok, %{state | subscribers: MapSet.delete(state.subscribers, pid)}}
    end

    @impl true
    def handle_info({:DOWN, _ref, :process, pid, _reason}, state) do
      {:noreply, %{state | subscribers: MapSet.delete(state.subscribers, pid)}}
    end

    defp compute_tip([]), do: %{point: :origin, block_no: 0}

    defp compute_tip(blocks) do
      last = List.last(blocks)
      %{point: {last.slot, last.hash}, block_no: last.block_no}
    end

    defp format_item(blk, :headers), do: %{era_tag: 6, raw: blk.raw_header}
    defp format_item(blk, :blocks), do: blk.raw_wrapped

    defp broadcast(subs, tip) do
      Enum.each(subs, fn pid -> send(pid, {:chain_update, tip}) end)
    end
  end

  defp make_dummy_block(block_no, slot, prev_hash) do
    empty_list_hash = Crypto.blake2b_256(<<0x80>>)
    empty_map_hash = Crypto.blake2b_256(<<0xA0>>)

    body_hash =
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
         {:uint, 4},
         {:bytes, body_hash},
         {:bytes, :binary.copy(<<6>>, 32)},
         {:uint, 0},
         {:uint, 0},
         {:bytes, :binary.copy(<<7>>, 64)},
         {:uint, 10},
         {:uint, 0}
       ]}

    raw_header = Cbor.encode({:array, [header_body, {:bytes, :binary.copy(<<8>>, 448)}]})
    hash = Crypto.blake2b_256(raw_header)

    raw_block =
      Cbor.encode(
        {:array, [{:raw, raw_header}, {:array, []}, {:array, []}, {:map, []}, {:array, []}]}
      )

    raw_wrapped = Cbor.encode({:array, [{:uint, 7}, {:raw, raw_block}]})

    %{
      block_no: block_no,
      slot: slot,
      hash: hash,
      prev_hash: prev_hash,
      raw_header: raw_header,
      raw_block: raw_block,
      raw_wrapped: raw_wrapped
    }
  end

  defp recv_hs_reply(sock) do
    {:ok, <<_ts::32, 1::1, 0::15, len::16>>} = :gen_tcp.recv(sock, 8, 5_000)
    {:ok, payload} = :gen_tcp.recv(sock, len, 5_000)
    {:ok, ann} = Cbor.decode(payload)
    Handshake.decode_message(ann)
  end

  test "Handshake responder handles common versions, unknown versions, magic mismatch, and query" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    task1 =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 5_000)

        try do
          Handshake.accept(s, network_magic: 1, initiator_only: false, peer_sharing: 1)
        after
          :gen_tcp.close(s)
        end
      end)

    {:ok, c1} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :raw])
    vd14 = Handshake.version_data(network_magic: 1, initiator_only: false, peer_sharing: 0)
    vd17 = Handshake.version_data(network_magic: 1, initiator_only: false, peer_sharing: 1)
    payload1 = Handshake.encode_propose_versions(%{14 => vd14, 15 => vd14, 17 => vd17})
    {:ok, frames1} = SDU.encode_chunks(0, :initiator, payload1)
    :ok = :gen_tcp.send(c1, frames1)

    assert {:ok, {:accept_version, 15, agreed1}} = recv_hs_reply(c1)
    assert agreed1.network_magic == 1
    assert agreed1.initiator_only == false
    assert agreed1.peer_sharing == 0
    assert {:ok, %{version: 15}} = Task.await(task1, 5_000)
    :gen_tcp.close(c1)

    task2 =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 5_000)

        try do
          Handshake.accept(s, network_magic: 1)
        after
          :gen_tcp.close(s)
        end
      end)

    {:ok, c2} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :raw])
    vd_q = Handshake.version_data(network_magic: 1, query: true)
    payload2 = Handshake.encode_propose_versions(%{15 => vd_q})
    {:ok, frames2} = SDU.encode_chunks(0, :initiator, payload2)
    :ok = :gen_tcp.send(c2, frames2)

    assert {:ok, {:query_reply, table2}} = recv_hs_reply(c2)
    assert Map.has_key?(table2, 15)
    assert {:query_reply, _} = Task.await(task2, 5_000)
    :gen_tcp.close(c2)

    task3 =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 5_000)

        try do
          Handshake.accept(s, network_magic: 1)
        after
          :gen_tcp.close(s)
        end
      end)

    {:ok, c3} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :raw])
    vd_bad = Handshake.version_data(network_magic: 2, query: true)
    payload3 = Handshake.encode_propose_versions(%{15 => vd_bad})
    {:ok, frames3} = SDU.encode_chunks(0, :initiator, payload3)
    :ok = :gen_tcp.send(c3, frames3)

    assert {:ok, {:refuse, {:refused, 15, _}}} = recv_hs_reply(c3)
    assert {:error, {:network_magic_mismatch, 2, 1}} = Task.await(task3, 5_000)
    :gen_tcp.close(c3)
    :gen_tcp.close(listen)
  end

  test "responder state transition tables reject illegal transitions" do
    assert {:ok, :st_server} = KeepAliveServer.transition(:st_client, {:recv, {:keep_alive, 7}})

    assert {:ok, :st_client} =
             KeepAliveServer.transition(:st_server, {:send, {:keep_alive_response, 7}})

    assert {:ok, :st_done} = KeepAliveServer.transition(:st_client, {:recv, :done})

    assert {:error, _} =
             KeepAliveServer.transition(:st_client, {:send, {:keep_alive_response, 7}})

    assert {:ok, :st_intersect} =
             ChainSyncServer.transition(:st_idle, {:recv, {:find_intersect, []}})

    assert {:ok, :st_next_must_reply} =
             ChainSyncServer.transition(:st_next_can_await, {:send, :await_reply})

    assert {:error, _} = ChainSyncServer.transition(:st_next_must_reply, {:recv, :request_next})

    assert {:ok, :bf_busy} =
             BlockFetchServer.transition(:bf_idle, {:recv, {:request_range, :origin, :origin}})

    assert {:ok, :bf_streaming} = BlockFetchServer.transition(:bf_busy, {:send, :start_batch})
    assert {:ok, :bf_idle} = BlockFetchServer.transition(:bf_streaming, {:send, :batch_done})
    assert {:error, _} = BlockFetchServer.transition(:bf_idle, {:send, :batch_done})
  end

  test "N2N Server serves KeepAlive, ChainSync headers, AwaitReply, rollbacks, and BlockFetch ranges" do
    b1 = make_dummy_block(1, 100, nil)
    b2 = make_dummy_block(2, 120, b1.hash)
    b3 = make_dummy_block(3, 140, b2.hash)
    {:ok, provider} = MockChainProvider.start_link([b1, b2])

    test_pid = self()

    {:ok, server} =
      Network.N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        chain_provider: {MockChainProvider, provider},
        on_blocks_served: fn n -> send(test_pid, {:served_blocks, n}) end,
        on_headers_served: fn _m, n -> send(test_pid, {:served_headers, n}) end
      )

    port = Network.N2N.Server.port(server)

    {:ok, mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: true)

    {:ok, ka} = KeepAlive.start_link(mux: mux, auto_ping: false)
    {:ok, cs} = ChainSync.start_link(mux: mux, consumer: self())
    {:ok, bf} = BlockFetch.start_link(mux: mux)
    :ok = Mux.activate(mux)

    assert {:ok, rtt} = KeepAlive.ping(ka)
    assert is_integer(rtt) and rtt >= 0

    pt1 = {b1.slot, b1.hash}
    pt2 = {b2.slot, b2.hash}

    assert {:ok, {:found, ^pt1, %{block_no: 2}}} = ChainSync.find_intersect(cs, [pt1, :origin])
    assert {:ok, {:roll_backward, ^pt1, %{block_no: 2}}} = ChainSync.request_next(cs)

    assert {:ok, {:roll_forward, hdr2, %{block_no: 2}}} = ChainSync.request_next(cs)
    assert hdr2.hash == b2.hash
    assert_receive {:served_headers, 1}, 2_000

    next_task = Task.async(fn -> ChainSync.request_next(cs) end)
    assert_receive {:chain_sync, :await_reply}, 2_000

    :ok = MockChainProvider.push_block(provider, b3)
    assert {:ok, {:roll_forward, hdr3, %{block_no: 3}}} = Task.await(next_task, 2_000)
    assert hdr3.hash == b3.hash

    assert {:ok, fetched} = BlockFetch.fetch_range(bf, pt1, {b3.slot, b3.hash})
    assert Enum.map(fetched, & &1.hash) == [b1.hash, b2.hash, b3.hash]
    assert_receive {:served_blocks, 3}, 2_000

    assert {:ok, :no_blocks} = BlockFetch.fetch_range(bf, {999_999, :binary.copy(<<9>>, 32)}, pt2)

    :ok = MockChainProvider.rollback_to(provider, pt1)
    assert {:ok, {:roll_backward, ^pt1, %{block_no: 1}}} = ChainSync.request_next(cs)

    :ok = KeepAlive.stop(ka)
    :ok = BlockFetch.stop(bf)
    :ok = ChainSync.stop(cs)
    Mux.close(mux)
    GenServer.stop(server)
  end

  defmodule MockStreamingProvider do
    def tip(pid), do: MockChainProvider.tip(pid)
    def find_intersect(pid, pts), do: MockChainProvider.find_intersect(pid, pts)
    def next_after(pid, cursor, mode), do: MockChainProvider.next_after(pid, cursor, mode)
    def subscribe(pid, sub), do: MockChainProvider.subscribe(pid, sub)
    def unsubscribe(pid, sub), do: MockChainProvider.unsubscribe(pid, sub)

    def get_block_range_points(pid, from_pt, to_pt) do
      case :sys.get_state(pid) do
        %{blocks: blocks} ->
          i1 = Enum.find_index(blocks, fn b -> {b.slot, b.hash} == from_pt end)
          i2 = Enum.find_index(blocks, fn b -> {b.slot, b.hash} == to_pt end)

          if is_integer(i1) and is_integer(i2) and i1 <= i2 do
            {:ok, Enum.slice(blocks, i1..i2) |> Enum.map(fn b -> {b.slot, b.hash} end)}
          else
            :not_found
          end
      end
    end

    def get_block_by_point(pid, {slot, hash}) do
      case :sys.get_state(pid) do
        %{blocks: blocks} ->
          case Enum.find(blocks, fn b -> b.slot == slot and b.hash == hash end) do
            nil -> :not_found
            b -> {:ok, b.raw_wrapped}
          end
      end
    end
  end

  test "N2N.Server enforces per-IP limits, ChainSync idle timeout is not reset by chain_update, BlockFetch handles :origin and streaming, and Mux reaps truncated EOF" do
    b1 = make_dummy_block(1, 100, nil)
    b2 = make_dummy_block(2, 120, b1.hash)
    b3 = make_dummy_block(3, 140, b2.hash)
    b4 = make_dummy_block(4, 160, b3.hash)
    {:ok, provider} = MockChainProvider.start_link([b1, b2])

    {:ok, server} =
      Network.N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        max_per_ip: 1,
        chain_provider: {MockStreamingProvider, provider},
        idle_timeout_ms: 150
      )

    port = Network.N2N.Server.port(server)

    {:ok, mux1} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: true)

    Process.flag(:trap_exit, true)

    assert {:error, _} =
             Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: true)

    Process.flag(:trap_exit, false)

    {:ok, cs1} = ChainSync.start_link(mux: mux1, consumer: self())
    {:ok, bf1} = BlockFetch.start_link(mux: mux1)
    :ok = Mux.activate(mux1)

    assert {:ok, :no_blocks} = BlockFetch.fetch_range(bf1, :origin, {b2.slot, b2.hash})

    assert {:ok, [blk1, blk2]} =
             BlockFetch.fetch_range(bf1, {b1.slot, b1.hash}, {b2.slot, b2.hash})

    assert blk1.raw_wrapped == b1.raw_wrapped
    assert blk2.raw_wrapped == b2.raw_wrapped

    assert {:ok, {:found, {100, _}, _}} = ChainSync.find_intersect(cs1, [{b1.slot, b1.hash}])
    Process.unlink(mux1)
    Process.unlink(cs1)
    Process.unlink(bf1)
    ref1 = Process.monitor(cs1)
    Process.sleep(60)
    MockChainProvider.push_block(provider, b3)
    Process.sleep(40)
    MockChainProvider.push_block(provider, b4)
    assert_receive {:DOWN, ^ref1, :process, ^cs1, {:shutdown, {:mux_closed, :tcp_closed}}}, 160

    try do
      Mux.close(mux1)
    catch
      :exit, _ -> :ok
    end

    {:ok, raw_listen} =
      :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])

    {:ok, raw_port} = :inet.port(raw_listen)

    task =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(raw_listen, 2_000)
        {:ok, hs} = Network.Protocol.Handshake.accept(s, network_magic: 1, initiator_only: false)
        {:ok, m} = Mux.start_link(socket: s, handshake: hs)
        :ok = :gen_tcp.controlling_process(s, m)
        m
      end)

    {:ok, c} = :gen_tcp.connect({127, 0, 0, 1}, raw_port, [:binary, active: false, packet: :raw])
    {:ok, _} = Network.Protocol.Handshake.execute(c, network_magic: 1, initiator_only: false)

    m_srv = Task.await(task, 2_000)
    {:ok, ka_srv} = KeepAliveServer.start_link(mux: m_srv)
    Process.unlink(ka_srv)
    :ok = Mux.activate(m_srv)
    ref_m = Process.monitor(m_srv)
    {:ok, frame} = Network.Mux.SDU.encode_chunks(8, :initiator, <<0x82>>)
    :ok = :gen_tcp.send(c, frame)
    :gen_tcp.close(c)
    assert_receive {:DOWN, ^ref_m, :process, ^m_srv, {:shutdown, :tcp_closed}}, 1_000
    :gen_tcp.close(raw_listen)
    GenServer.stop(server)
  end

  test "InboundConnection duplex runs KeepAlive client and N2N.Server reports inbound peer disconnects" do
    b1 = make_dummy_block(1, 100, nil)
    {:ok, provider} = MockChainProvider.start_link([b1])
    test_pid = self()

    {:ok, server} =
      Network.N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        keep_alive_interval_ms: 40,
        chain_provider: {MockChainProvider, provider},
        on_peer_disconnect: fn ip, reason -> send(test_pid, {:inbound_dc, ip, reason}) end
      )

    port = Network.N2N.Server.port(server)

    {:ok, peer_mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: false)

    :ok = Mux.register(peer_mux, 8, self(), role: :responder, max_msg_size: 65_535)
    :ok = Mux.activate(peer_mux)

    assert_receive {:mux_msg, 8, ann}, 1_000
    assert {:ok, {:keep_alive, cookie}} = Network.Protocol.KeepAlive.decode_message(ann)
    :ok = Mux.ack(peer_mux, 8, byte_size(ann.raw), role: :responder)

    :ok =
      Mux.send_payload(
        peer_mux,
        8,
        :responder,
        Network.Protocol.KeepAlive.encode_response(cookie)
      )

    assert_receive {:mux_msg, 8, ann2}, 1_000
    assert {:ok, {:keep_alive, _cookie2}} = Network.Protocol.KeepAlive.decode_message(ann2)

    Mux.close(peer_mux)
    assert_receive {:inbound_dc, {127, 0, 0, 1}, _reason}, 1_000
    GenServer.stop(server)
  end

  test "N2N.Server with loopback_only rejects non-loopback IPs and admits loopback" do
    b1 = make_dummy_block(1, 100, nil)
    {:ok, provider} = MockChainProvider.start_link([b1])

    {:ok, server} =
      Network.N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        loopback_only: true,
        chain_provider: {MockChainProvider, provider}
      )

    assert {:reject, :loopback_only} =
             GenServer.call(server, {:admit_socket, {10, 0, 0, 1}, self()})

    port = Network.N2N.Server.port(server)

    {:ok, mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: true)

    :ok = Mux.activate(mux)
    Mux.close(mux)
    GenServer.stop(server)
  end

  test "outbound duplex Peer.Connection keeps responder timeouts :infinity across client keep_alive_server_timeout_ms" do
    b1 = make_dummy_block(1, 100, nil)
    {:ok, provider} = MockChainProvider.start_link([b1])

    {:ok, server} =
      Network.N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        initiator_only: false,
        chain_provider: {MockChainProvider, provider}
      )

    port = Network.N2N.Server.port(server)

    {:ok, conn_sup} =
      Network.Peer.Connection.start_link(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        initiator_only: false,
        consumer: self(),
        chain_provider: {MockChainProvider, provider},
        keep_alive_interval_ms: 40,
        keep_alive_server_timeout_ms: 80
      )

    pids = Network.Peer.Connection.pids(conn_sup)
    :ok = Mux.activate(pids.mux)

    assert {:st_client, %{client_timeout_ms: :infinity}} = :sys.get_state(pids.keep_alive_server)
    assert {:st_idle, %{idle_timeout_ms: :infinity}} = :sys.get_state(pids.chain_sync_server)

    Process.sleep(180)
    assert Process.alive?(pids.mux)
    assert Process.alive?(pids.keep_alive_server)
    assert Process.alive?(pids.chain_sync_server)

    Supervisor.stop(conn_sup)
    GenServer.stop(server)
  end

  test "N2N.Server rejects invalid listen host instead of falling back to wildcard" do
    Process.flag(:trap_exit, true)

    assert {:error, {:invalid_listen_host, "not-a-valid-ip"}} =
             Network.N2N.Server.start_link(
               host: "not-a-valid-ip",
               port: 0,
               network_magic: 1
             )
  end

  test "disabled peer_sharing omits protocol 10 children on Peer.Connection and InboundConnection and returns :peer_sharing_disabled" do
    b1 = make_dummy_block(1, 100, nil)
    {:ok, provider} = MockChainProvider.start_link([b1])

    {:ok, server} =
      Network.N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        peer_sharing: 0,
        chain_provider: {MockChainProvider, provider}
      )

    port = Network.N2N.Server.port(server)

    {:ok, peer} =
      Network.Peer.start_link(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        peer_sharing: 1,
        initiator_only: true
      )

    wait_until_peer_connected(peer)
    assert {:error, :peer_sharing_disabled} = Network.Peer.share_request(peer, 5)
    st = :sys.get_state(peer)
    pids = Network.Peer.Connection.pids(st.conn_sup)
    assert pids.peer_sharing == nil
    assert pids.peer_sharing_server == nil

    GenServer.stop(peer)
    GenServer.stop(server)
  end

  test "N2N responders unsubscribe on MsgDone and restart cleanly on Warm-to-Hot promotion on same Mux" do
    b1 = make_dummy_block(1, 100, nil)
    b2 = make_dummy_block(2, 120, b1.hash)
    {:ok, provider} = MockChainProvider.start_link([b1, b2])

    {:ok, server} =
      Network.N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        chain_provider: {MockChainProvider, provider}
      )

    port = Network.N2N.Server.port(server)

    {:ok, mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: true)

    {:ok, ka} = KeepAlive.start_link(mux: mux, auto_ping: false)
    {:ok, cs} = ChainSync.start_link(mux: mux, consumer: self())
    {:ok, bf} = BlockFetch.start_link(mux: mux)
    :ok = Mux.activate(mux)

    pt1 = {b1.slot, b1.hash}
    pt2 = {b2.slot, b2.hash}

    assert {:ok, _} = KeepAlive.ping(ka)
    assert {:ok, {:found, ^pt1, %{block_no: 2}}} = ChainSync.find_intersect(cs, [pt1, :origin])
    assert {:ok, [_]} = BlockFetch.fetch_range(bf, pt1, pt1)
    assert MapSet.size(:sys.get_state(provider).subscribers) == 1

    :ok = KeepAlive.stop(ka)
    :ok = BlockFetch.stop(bf)
    :ok = ChainSync.stop(cs)

    Process.sleep(50)
    assert MapSet.size(:sys.get_state(provider).subscribers) == 0

    {:ok, ka2} = KeepAlive.start_link(mux: mux, auto_ping: false)
    {:ok, cs2} = ChainSync.start_link(mux: mux, consumer: self())
    {:ok, bf2} = BlockFetch.start_link(mux: mux)

    assert {:ok, _} = KeepAlive.ping(ka2)
    assert {:ok, {:found, ^pt2, %{block_no: 2}}} = ChainSync.find_intersect(cs2, [pt2, :origin])
    assert {:ok, fetched2} = BlockFetch.fetch_range(bf2, pt1, pt2)
    assert Enum.map(fetched2, & &1.hash) == [b1.hash, b2.hash]
    assert MapSet.size(:sys.get_state(provider).subscribers) == 1

    :ok = KeepAlive.stop(ka2)
    :ok = BlockFetch.stop(bf2)
    :ok = ChainSync.stop(cs2)
    Mux.close(mux)
    GenServer.stop(server)
  end

  defp wait_until_peer_connected(peer, attempts \\ 40)
  defp wait_until_peer_connected(_peer, 0), do: flunk("peer failed to connect")

  defp wait_until_peer_connected(peer, attempts) do
    if Network.Peer.status(peer).status in [:syncing, :at_tip] do
      :ok
    else
      Process.sleep(25)
      wait_until_peer_connected(peer, attempts - 1)
    end
  end
end
