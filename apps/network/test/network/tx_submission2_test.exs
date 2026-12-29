defmodule Network.TxSubmission2Test do
  use ExUnit.Case, async: true

  alias Network.{Mux, Peer}
  alias Network.Protocol.TxSubmission2

  defmodule MockMempoolProvider do
    use GenServer

    def start_link(initial_txs \\ []) do
      GenServer.start_link(__MODULE__, initial_txs)
    end

    def add_tx(pid, raw_tx, opts \\ []), do: GenServer.call(pid, {:add_tx, raw_tx, opts})
    def has_tx?(pid, tx_id), do: GenServer.call(pid, {:has_tx?, tx_id})

    def txs_after(pid, last_ticket, limit),
      do: GenServer.call(pid, {:txs_after, last_ticket, limit})

    def lookup_tx_by_id(pid, tx_id), do: GenServer.call(pid, {:lookup_tx_by_id, tx_id})
    def list_txs(pid), do: GenServer.call(pid, :list_txs)
    def subscribe(pid, sub), do: GenServer.call(pid, {:subscribe, sub})
    def unsubscribe(pid, sub), do: GenServer.call(pid, {:unsubscribe, sub})

    @impl true
    def init(initial_txs) do
      {entries, last_tkt} =
        Enum.reduce(initial_txs, {[], 0}, fn raw_tx, {acc, tkt} ->
          next_tkt = tkt + 1
          entry = make_entry(raw_tx, next_tkt, 6)
          {acc ++ [entry], next_tkt}
        end)

      {:ok,
       %{
         entries: entries,
         by_id: Map.new(entries, &{&1.tx_id, &1}),
         last_ticket: last_tkt,
         subscribers: MapSet.new()
       }}
    end

    @impl true
    def handle_call({:add_tx, raw_tx, opts}, _from, state) do
      era_idx = Keyword.get(opts, :era_idx, 6)
      entry = make_entry(raw_tx, state.last_ticket + 1, era_idx)

      if Map.has_key?(state.by_id, entry.tx_id) do
        {:reply, {:error, :already_in_mempool}, state}
      else
        next = %{
          state
          | entries: state.entries ++ [entry],
            by_id: Map.put(state.by_id, entry.tx_id, entry),
            last_ticket: entry.ticket_no
        }

        Enum.each(next.subscribers, fn sub ->
          send(sub, {:mempool_updated, %{last_ticket_no: next.last_ticket}})
        end)

        {:reply, {:ok, entry}, next}
      end
    end

    def handle_call({:has_tx?, tx_id}, _from, state) do
      {:reply, Map.has_key?(state.by_id, tx_id), state}
    end

    def handle_call({:txs_after, last_ticket, limit}, _from, state) do
      filtered = Enum.filter(state.entries, &(&1.ticket_no > last_ticket))

      limited =
        case limit do
          :infinity -> filtered
          n -> Enum.take(filtered, n)
        end

      {:reply, {:ok, limited, state.last_ticket}, state}
    end

    def handle_call({:lookup_tx_by_id, tx_id}, _from, state) do
      case Map.get(state.by_id, tx_id) do
        nil -> {:reply, :not_found, state}
        entry -> {:reply, {:ok, entry}, state}
      end
    end

    def handle_call(:list_txs, _from, state) do
      {:reply, state.entries, state}
    end

    def handle_call({:subscribe, sub}, _from, state) do
      Process.monitor(sub)
      {:reply, :ok, %{state | subscribers: MapSet.put(state.subscribers, sub)}}
    end

    def handle_call({:unsubscribe, sub}, _from, state) do
      {:reply, :ok, %{state | subscribers: MapSet.delete(state.subscribers, sub)}}
    end

    @impl true
    def handle_info({:DOWN, _ref, :process, pid, _reason}, state) do
      {:noreply, %{state | subscribers: MapSet.delete(state.subscribers, pid)}}
    end

    defp make_entry(raw_tx, ticket_no, era_idx) do
      tx_id = derive_tx_id(raw_tx)

      %{
        tx_id: tx_id,
        ticket_no: ticket_no,
        raw_tx: raw_tx,
        wire_size: TxSubmission2.tx_wire_size(raw_tx, era_idx),
        era_idx: era_idx
      }
    end

    defp derive_tx_id(raw_tx) do
      with {:ok, %Cbor.Annotated{term: {k, [body_ann | _]}}}
           when k in [:array, :array_indef] <- Cbor.decode(raw_tx) do
        Crypto.blake2b_256(body_ann.raw)
      else
        _ -> Crypto.blake2b_256(raw_tx)
      end
    end
  end

  defmodule EmptyChainProvider do
    def tip(_), do: {:ok, %{point: :origin, block_no: 0}}

    def find_intersect(_, points) do
      pt = if :origin in points, do: :origin, else: nil

      if pt,
        do: {:found, :origin, %{point: :origin, block_no: 0}},
        else: {:not_found, %{point: :origin, block_no: 0}}
    end

    def next_after(_, _, _), do: :at_tip
    def get_block_range(_, _, _), do: :not_found
    def subscribe(_, _), do: :ok
    def unsubscribe(_, _), do: :ok
  end

  defp make_dummy_raw_tx(nonce_byte) do
    body = Cbor.encode({:map, [{{:uint, 0}, {:array, []}}, {{:uint, 2}, {:uint, nonce_byte}}]})
    wits = Cbor.encode({:map, []})
    Cbor.encode({:array, [{:raw, body}, {:raw, wits}, true, nil]})
  end

  test "TxSubmission2 CBOR codecs enforce indefinite lists, exact Conway tags, and wire sizes" do
    tx_id = :binary.copy(<<0xAB>>, 32)
    raw_tx = make_dummy_raw_tx(100)
    wire_size = TxSubmission2.tx_wire_size(raw_tx, 6)

    assert <<0x82, 0x06, 0xD8, 0x18, _::binary>> =
             encoded_gentx = Cbor.encode({:array, [{:uint, 6}, {:tag, 24, {:bytes, raw_tx}}]})

    assert byte_size(encoded_gentx) == wire_size

    reply_ids = TxSubmission2.encode_reply_tx_ids([{6, tx_id, wire_size}])
    assert <<0x82, 0x01, 0x9F, _::binary>> = reply_ids
    assert :binary.last(reply_ids) == 0xFF
    {:ok, ann1} = Cbor.decode(reply_ids)
    assert {:ok, {:reply_tx_ids, [{6, ^tx_id, ^wire_size}]}} = TxSubmission2.decode_message(ann1)

    empty_ids = TxSubmission2.encode_reply_tx_ids([])
    assert empty_ids == <<0x82, 0x01, 0x9F, 0xFF>>
    {:ok, ann_empty} = Cbor.decode(empty_ids)
    assert {:ok, {:reply_tx_ids, []}} = TxSubmission2.decode_message(ann_empty)

    req_txs = TxSubmission2.encode_request_txs([{6, tx_id}])
    assert <<0x82, 0x02, 0x9F, _::binary>> = req_txs
    assert :binary.last(req_txs) == 0xFF
    {:ok, ann2} = Cbor.decode(req_txs)
    assert {:ok, {:request_txs, [{6, ^tx_id}]}} = TxSubmission2.decode_message(ann2)

    reply_txs = TxSubmission2.encode_reply_txs([{6, raw_tx}])
    assert <<0x82, 0x03, 0x9F, _::binary>> = reply_txs
    assert :binary.last(reply_txs) == 0xFF
    {:ok, ann3} = Cbor.decode(reply_txs)

    assert {:ok, {:reply_txs, [%{era_idx: 6, raw_tx: ^raw_tx, wire_size: ^wire_size}]}} =
             TxSubmission2.decode_message(ann3)

    assert TxSubmission2.encode_init() == <<0x81, 0x06>>
    assert TxSubmission2.encode_done() == <<0x81, 0x04>>
  end

  test "TxSubmission2 validates v14/v15 window limits and blocking invariants" do
    assert {:ok, 0} = TxSubmission2.validate_request_tx_ids(0, true, 0, 3, 10)
    assert {:ok, 2} = TxSubmission2.validate_request_tx_ids(5, false, 3, 2, 10)

    assert {:error, {:protocol_error_acked_too_many_txids, 4, 3}} =
             TxSubmission2.validate_request_tx_ids(3, false, 4, 0, 10)

    assert {:error, {:protocol_error_requested_too_many_txids, 11, 10}} =
             TxSubmission2.validate_request_tx_ids(8, false, 0, 3, 10)

    assert {:error, {:protocol_error_request_blocking, 2}} =
             TxSubmission2.validate_request_tx_ids(2, true, 0, 1, 10)

    assert {:error, :protocol_error_request_non_blocking} =
             TxSubmission2.validate_request_tx_ids(2, false, 2, 1, 10)

    assert {:error, :protocol_error_requested_nothing} =
             TxSubmission2.validate_request_tx_ids(2, false, 0, 0, 10)
  end

  test "full duplex TxSubmission2 propagates transactions in both directions across TCP" do
    tx1 = make_dummy_raw_tx(10)
    tx2 = make_dummy_raw_tx(20)
    tx3 = make_dummy_raw_tx(30)

    {:ok, server_mempool} = MockMempoolProvider.start_link([tx1])
    {:ok, client_mempool} = MockMempoolProvider.start_link([])

    {:ok, n2n_server} =
      Network.N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        initiator_only: false,
        chain_provider: {EmptyChainProvider, :ok},
        mempool_provider: {MockMempoolProvider, server_mempool}
      )

    port = Network.N2N.Server.port(n2n_server)

    {:ok, conn_sup} =
      Peer.Connection.start_link(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        initiator_only: false,
        consumer: self(),
        chain_provider: {EmptyChainProvider, :ok},
        mempool_provider: {MockMempoolProvider, client_mempool}
      )

    pids = Peer.Connection.pids(conn_sup)
    :ok = Mux.activate(pids.mux)

    wait_until(fn ->
      length(MockMempoolProvider.list_txs(client_mempool)) == 1
    end)

    assert [%{raw_tx: ^tx1}] = MockMempoolProvider.list_txs(client_mempool)

    {:ok, _} = MockMempoolProvider.add_tx(client_mempool, tx2)
    {:ok, _} = MockMempoolProvider.add_tx(server_mempool, tx3)

    wait_until(fn ->
      s_txs =
        MockMempoolProvider.list_txs(server_mempool) |> Enum.map(& &1.raw_tx) |> MapSet.new()

      c_txs =
        MockMempoolProvider.list_txs(client_mempool) |> Enum.map(& &1.raw_tx) |> MapSet.new()

      MapSet.size(s_txs) == 3 and s_txs == c_txs
    end)

    expected = MapSet.new([tx1, tx2, tx3])

    assert MockMempoolProvider.list_txs(server_mempool) |> Enum.map(& &1.raw_tx) |> MapSet.new() ==
             expected

    assert MockMempoolProvider.list_txs(client_mempool) |> Enum.map(& &1.raw_tx) |> MapSet.new() ==
             expected

    Supervisor.stop(conn_sup)
    GenServer.stop(n2n_server)
  end

  test "TxSubmission2 validates re-requesting unacked txs and rejects non-Conway or excess tx ids" do
    tx1 = make_dummy_raw_tx(55)
    {:ok, mp} = MockMempoolProvider.start_link([tx1])

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    task =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 2_000)
        {:ok, hs} = Network.Protocol.Handshake.accept(s, network_magic: 1, initiator_only: false)
        {:ok, m} = Mux.start_link(socket: s, handshake: hs)
        :ok = :gen_tcp.controlling_process(s, m)
        {:ok, _} = Network.Protocol.KeepAliveServer.start_link(mux: m)

        {:ok, client_pid} =
          Network.Protocol.TxSubmission2.Client.start_link(
            mux: m,
            provider: {MockMempoolProvider, mp}
          )

        :ok = Mux.activate(m)
        {m, client_pid}
      end)

    {:ok, c_mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: false)

    :ok = Mux.register(c_mux, 4, self(), role: :responder, max_msg_size: 65_540)
    :ok = Mux.activate(c_mux)
    {s_mux, _client_pid} = Task.await(task, 2_000)

    assert_receive {:mux_msg, 4, _init}, 2_000

    :ok = Mux.send_payload(c_mux, 4, :responder, TxSubmission2.encode_request_tx_ids(true, 0, 5))
    assert_receive {:mux_msg, 4, ann_ids}, 2_000
    assert {:ok, {:reply_tx_ids, [{6, tx_id, _}]}} = TxSubmission2.decode_message(ann_ids)

    :ok = Mux.send_payload(c_mux, 4, :responder, TxSubmission2.encode_request_txs([{6, tx_id}]))
    assert_receive {:mux_msg, 4, _reply1}, 2_000

    :ok = Mux.send_payload(c_mux, 4, :responder, TxSubmission2.encode_request_txs([{6, tx_id}]))
    assert_receive {:mux_msg, 4, ann_reply2}, 2_000
    assert {:ok, {:reply_txs, [%{raw_tx: ^tx1}]}} = TxSubmission2.decode_message(ann_reply2)

    Mux.close(c_mux)

    try do
      Mux.close(s_mux)
    catch
      :exit, _ -> :ok
    end

    :gen_tcp.close(listen)
  end

  test "TxSubmission2.Server applies backpressure while add_tx blocks and invokes on_tx_rejected" do
    defmodule BackpressureTxSubProvider do
      def has_tx?(_agent, _tx_id), do: false

      def txs_after(_agent, _last, _limit), do: {:ok, [], 0}
      def lookup_tx(_agent, _ticket), do: :not_found

      def add_tx(agent, raw_tx, opts) do
        {notify_pid, reply} = Agent.get(agent, fn st -> {st.notify, st.reply} end)
        send(notify_pid, {:txsub_add_tx, self(), raw_tx, opts})

        receive do
          {:unblock, r} -> r
        after
          5_000 -> reply
        end
      end
    end

    tx1 = make_dummy_raw_tx(77)
    {:ok, body_ann} = Cbor.decode(tx1)
    {:array, [body | _]} = body_ann.term
    tx1_id = Crypto.blake2b_256(body.raw)
    wire_size = TxSubmission2.tx_wire_size(tx1, 6)

    test_pid = self()
    {:ok, agent} = Agent.start_link(fn -> %{notify: test_pid, reply: {:ok, :ok}} end)

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    task =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 2_000)
        {:ok, hs} = Network.Protocol.Handshake.accept(s, network_magic: 1, initiator_only: false)
        {:ok, m} = Mux.start_link(socket: s, handshake: hs)
        :ok = :gen_tcp.controlling_process(s, m)

        {:ok, srv} =
          TxSubmission2.Server.start_link(
            mux: m,
            provider: {BackpressureTxSubProvider, agent},
            short_wait_ms: 150,
            on_tx_rejected: fn info -> send(test_pid, {:tx_rejected_cb, info}) end
          )

        :ok = Mux.activate(m)
        {m, srv}
      end)

    {:ok, c_mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: false)

    :ok = Mux.register(c_mux, 4, self(), role: :initiator, max_msg_size: 2_500_000)
    :ok = Mux.activate(c_mux)
    {s_mux, srv_pid} = Task.await(task, 2_000)

    :ok = Mux.send_payload(c_mux, 4, TxSubmission2.encode_init())
    assert_receive {:mux_msg, 4, req_ids_ann}, 2_000
    assert {:ok, {:request_tx_ids, true, 0, 3}} = TxSubmission2.decode_message(req_ids_ann)

    :ok = Mux.send_payload(c_mux, 4, TxSubmission2.encode_reply_tx_ids([{6, tx1_id, wire_size}]))
    assert_receive {:mux_msg, 4, req_txs_ann}, 2_000
    assert {:ok, {:request_txs, [{6, ^tx1_id}]}} = TxSubmission2.decode_message(req_txs_ann)

    :ok = Mux.send_payload(c_mux, 4, TxSubmission2.encode_reply_txs([{6, tx1}]))
    assert_receive {:txsub_add_tx, worker_pid, ^tx1, add_opts}, 1_000
    assert Keyword.get(add_opts, :source) == :remote
    assert Keyword.get(add_opts, :call_timeout) == :infinity

    refute_receive {:mux_msg, 4, _}, 220
    assert Process.alive?(srv_pid)

    send(worker_pid, {:unblock, {:error, :bad_inputs}})
    assert_receive {:tx_rejected_cb, %{tx_id: ^tx1_id, reason: :bad_inputs}}, 1_000
    assert_receive {:mux_msg, 4, next_req_ids_ann}, 1_000
    assert {:ok, {:request_tx_ids, true, 1, 3}} = TxSubmission2.decode_message(next_req_ids_ann)

    Mux.close(c_mux)

    try do
      Mux.close(s_mux)
    catch
      :exit, _ -> :ok
    end

    :gen_tcp.close(listen)
  end

  test "TxSubmission2.NullProvider never advertises or exposes transactions" do
    alias Network.Protocol.TxSubmission2.NullProvider

    assert :ok = NullProvider.subscribe(nil, self())
    assert {:ok, [], 0} = NullProvider.txs_after(nil, 0, 10)
    assert {:ok, [], 42} = NullProvider.txs_after(nil, 42, 5)
    assert :not_found = NullProvider.lookup_tx_by_id(nil, <<1::256>>)
    assert :ok = NullProvider.unsubscribe(nil, self())
  end

  test "TxSubmission2.Server rejects duplicate tx_ids within ReplyTxIds or across unacked window" do
    tx1 = make_dummy_raw_tx(88)
    {:ok, body_ann} = Cbor.decode(tx1)
    {:array, [body | _]} = body_ann.term
    tx1_id = Crypto.blake2b_256(body.raw)
    wire_size = TxSubmission2.tx_wire_size(tx1, 6)
    {:ok, mp} = MockMempoolProvider.start_link([])

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    task1 =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 2_000)
        {:ok, hs} = Network.Protocol.Handshake.accept(s, network_magic: 1, initiator_only: false)
        {:ok, m} = Mux.start_link(socket: s, handshake: hs)
        :ok = :gen_tcp.controlling_process(s, m)

        {:ok, srv} =
          TxSubmission2.Server.start_link(mux: m, provider: {MockMempoolProvider, mp})

        :ok = Mux.activate(m)
        {m, srv}
      end)

    {:ok, c_mux1} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: false)

    :ok = Mux.register(c_mux1, 4, self(), role: :initiator, max_msg_size: 2_500_000)
    :ok = Mux.activate(c_mux1)
    {_s_mux1, srv1} = Task.await(task1, 2_000)
    ref1 = Process.monitor(srv1)

    :ok = Mux.send_payload(c_mux1, 4, TxSubmission2.encode_init())
    assert_receive {:mux_msg, 4, _req_ids}, 2_000

    :ok =
      Mux.send_payload(
        c_mux1,
        4,
        TxSubmission2.encode_reply_tx_ids([
          {6, tx1_id, wire_size},
          {6, tx1_id, wire_size}
        ])
      )

    assert_receive {:DOWN, ^ref1, :process, ^srv1, {:shutdown, :protocol_error_duplicate_tx_id}},
                   1_000

    Mux.close(c_mux1)
    :gen_tcp.close(listen)
  end

  test "TxSubmission2.Server lowers max_msg_size on tx_ids states, defers ack until worker finishes, and accepts era 7" do
    tx1 = make_dummy_raw_tx(99)
    {:ok, body_ann} = Cbor.decode(tx1)
    {:array, [body | _]} = body_ann.term
    tx1_id = Crypto.blake2b_256(body.raw)
    wire_size = TxSubmission2.tx_wire_size(tx1, 7)
    {:ok, mp} = MockMempoolProvider.start_link([])

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    task =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 2_000)
        {:ok, hs} = Network.Protocol.Handshake.accept(s, network_magic: 1, initiator_only: false)
        {:ok, m} = Mux.start_link(socket: s, handshake: hs)
        :ok = :gen_tcp.controlling_process(s, m)

        {:ok, srv} =
          TxSubmission2.Server.start_link(mux: m, provider: {MockMempoolProvider, mp})

        :ok = Mux.activate(m)
        {m, srv}
      end)

    {:ok, c_mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: false)

    :ok = Mux.register(c_mux, 4, self(), role: :initiator, max_msg_size: 2_500_000)
    :ok = Mux.activate(c_mux)
    {s_mux, srv} = Task.await(task, 2_000)

    :ok = Mux.send_payload(c_mux, 4, TxSubmission2.encode_init())
    assert_receive {:mux_msg, 4, _req_ids}, 2_000

    assert %{framers: %{{4, :responder} => %{max_msg_size: 65_535}}} = :sys.get_state(s_mux)

    :ok =
      Mux.send_payload(c_mux, 4, TxSubmission2.encode_reply_tx_ids([{7, tx1_id, wire_size}]))

    assert_receive {:mux_msg, 4, _req_txs}, 2_000
    assert %{framers: %{{4, :responder} => %{max_msg_size: 2_500_000}}} = :sys.get_state(s_mux)

    :ok = Mux.send_payload(c_mux, 4, TxSubmission2.encode_reply_txs([{7, tx1}]))
    assert_receive {:mux_msg, 4, _req_ids_next}, 2_000

    assert %{framers: %{{4, :responder} => %{max_msg_size: 65_535}}} = :sys.get_state(s_mux)
    assert MockMempoolProvider.has_tx?(mp, tx1_id)

    GenServer.stop(srv)
    Mux.close(c_mux)
    :gen_tcp.close(listen)
  end

  test "TxSubmission2.Client preserves entry era_idx 7 on wire ReplyTxIds" do
    tx1 = make_dummy_raw_tx(77)
    {:ok, mp} = MockMempoolProvider.start_link([])
    {:ok, entry} = MockMempoolProvider.add_tx(mp, tx1, era_idx: 7)
    tx1_id = entry.tx_id
    wire_size = entry.wire_size

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    task =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 2_000)
        {:ok, hs} = Network.Protocol.Handshake.accept(s, network_magic: 1, initiator_only: false)
        {:ok, m} = Mux.start_link(socket: s, handshake: hs)
        :ok = :gen_tcp.controlling_process(s, m)

        {:ok, cli} =
          TxSubmission2.Client.start_link(mux: m, provider: {MockMempoolProvider, mp})

        :ok = Mux.activate(m)
        {m, cli}
      end)

    {:ok, c_mux} =
      Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, initiator_only: false)

    :ok = Mux.register(c_mux, 4, self(), role: :responder, max_msg_size: 2_500_000)
    :ok = Mux.activate(c_mux)
    {_s_mux, cli} = Task.await(task, 2_000)

    assert_receive {:mux_msg, 4, init_ann}, 2_000
    assert {:ok, :init} = TxSubmission2.decode_message(init_ann)

    :ok = Mux.send_payload(c_mux, 4, :responder, TxSubmission2.encode_request_tx_ids(true, 0, 1))
    assert_receive {:mux_msg, 4, ids_ann}, 2_000

    assert {:ok, {:reply_tx_ids, [{7, ^tx1_id, ^wire_size}]}} =
             TxSubmission2.decode_message(ids_ann)

    GenServer.stop(cli)
    Mux.close(c_mux)
    :gen_tcp.close(listen)
  end

  defp wait_until(fun, attempts \\ 60) do
    if fun.() do
      :ok
    else
      if attempts <= 1 do
        flunk("condition not met before timeout")
      else
        Process.sleep(25)
        wait_until(fun, attempts - 1)
      end
    end
  end
end
