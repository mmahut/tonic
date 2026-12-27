defmodule Network.LeiosServersTest do
  use ExUnit.Case, async: true

  alias Network.Mux

  alias Network.Protocol.{
    Handshake,
    LeiosFetch,
    LeiosFetchServer,
    LeiosNotify,
    LeiosNotifyServer
  }

  defmodule MockNotifyProvider do
    use GenServer

    def start_link, do: GenServer.start_link(__MODULE__, :ok)
    def subscribe(pid, sub), do: GenServer.call(pid, {:subscribe, sub})
    def unsubscribe(pid, sub), do: GenServer.call(pid, {:unsubscribe, sub})
    def push(pid, event), do: GenServer.call(pid, {:push, event})

    @impl true
    def init(:ok), do: {:ok, %{subs: MapSet.new()}}

    @impl true
    def handle_call({:subscribe, sub}, _from, state) do
      {:reply, :ok, %{state | subs: MapSet.put(state.subs, sub)}}
    end

    def handle_call({:unsubscribe, sub}, _from, state) do
      {:reply, :ok, %{state | subs: MapSet.delete(state.subs, sub)}}
    end

    def handle_call({:push, event}, _from, state) do
      Enum.each(state.subs, &send(&1, {:leios_event, event}))
      {:reply, :ok, state}
    end
  end

  defmodule MockLeiosProvider do
    use GenServer

    def start_link(ebs, txs), do: GenServer.start_link(__MODULE__, {ebs, txs})
    def get_leios_eb(pid, eb_hash), do: GenServer.call(pid, {:get_eb, eb_hash})
    def get_leios_tx(pid, tx_hash), do: GenServer.call(pid, {:get_tx, tx_hash})

    @impl true
    def init({ebs, txs}), do: {:ok, %{ebs: ebs, txs: txs}}

    @impl true
    def handle_call({:get_eb, eb_hash}, _from, state) do
      {:reply, Map.get(state.ebs, eb_hash, :not_found), state}
    end

    def handle_call({:get_tx, tx_hash}, _from, state) do
      {:reply, Map.get(state.txs, tx_hash, :not_found), state}
    end
  end

  defp safe_close_mux(pid) do
    if Process.alive?(pid), do: Mux.close(pid)
  catch
    :exit, _ -> :ok
  end

  defp open_v17_duplex_pair do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    srv_task =
      Task.async(fn ->
        {:ok, srv_sock} = :gen_tcp.accept(listen, 5_000)

        {:ok, hs} =
          Handshake.accept(srv_sock,
            network_magic: 164,
            versions: Handshake.leios_versions(),
            initiator_only: false
          )

        {:ok, srv_mux} =
          Mux.start_link(
            socket: srv_sock,
            handshake: hs,
            protocol_family: :n2n,
            handshake_role: :responder,
            initiator_only: false,
            auto_activate: false
          )

        :ok = :gen_tcp.controlling_process(srv_sock, srv_mux)
        :ok = Mux.activate(srv_mux)
        srv_mux
      end)

    {:ok, cli_sock} =
      :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false, packet: :raw])

    {:ok, hs} =
      Handshake.execute(cli_sock,
        network_magic: 164,
        versions: Handshake.leios_versions(),
        initiator_only: false
      )

    {:ok, cli_mux} =
      Mux.start_link(
        socket: cli_sock,
        handshake: hs,
        protocol_family: :n2n,
        handshake_role: :initiator,
        initiator_only: false,
        auto_activate: false
      )

    :ok = :gen_tcp.controlling_process(cli_sock, cli_mux)
    :ok = Mux.activate(cli_mux)
    srv_mux = Task.await(srv_task, 5_000)
    :gen_tcp.close(listen)
    {cli_mux, srv_mux}
  end

  defp sample_dijkstra_wrapped_header(slot \\ 100, block_no \\ 5) do
    header_body_raw =
      %{
        block_number: block_no,
        slot: slot,
        prev_hash: :binary.copy(<<1>>, 32),
        issuer_vkey: :binary.copy(<<2>>, 32),
        vrf_vkey: :binary.copy(<<3>>, 32),
        vrf_result: {:binary.copy(<<4>>, 64), :binary.copy(<<5>>, 80)},
        block_body_size: 4,
        block_body_hash: :binary.copy(<<6>>, 32),
        operational_cert: {:binary.copy(<<7>>, 32), 0, 8, :binary.copy(<<8>>, 64)},
        protocol_version: {12, 0},
        has_leios_cert: false,
        eb_announcement: {:binary.copy(<<9>>, 32), 120}
      }
      |> Codec.Dijkstra.Block.encode_header_body()
      |> Cbor.encode()

    kes_sig = :binary.copy(<<10>>, 448)
    raw_hdr = Cbor.encode({:array, [{:raw, header_body_raw}, {:bytes, kes_sig}]})
    expected_hash = Crypto.blake2b_256(header_body_raw <> kes_sig)
    {raw_hdr, expected_hash}
  end

  test "LeiosNotifyServer pushes announcements and votes to LeiosNotify client" do
    {cli_mux, srv_mux} = open_v17_duplex_pair()

    on_exit(fn ->
      Enum.each([cli_mux, srv_mux], &safe_close_mux/1)
    end)

    {:ok, notify_provider} = MockNotifyProvider.start_link()

    {:ok, _ln_srv} =
      LeiosNotifyServer.start_link(
        mux: srv_mux,
        provider: {MockNotifyProvider, notify_provider}
      )

    {:ok, _ln_cli} =
      LeiosNotify.start_link(mux: cli_mux, subscriber: self(), auto_request: true)

    {raw_hdr, expected_hash} = sample_dijkstra_wrapped_header()

    :ok =
      MockNotifyProvider.push(notify_provider, {:block_announcement, %{era_tag: 7, raw: raw_hdr}})

    assert_receive {:leios_notify, _,
                    {:block_announcement,
                     %{era: :dijkstra, hash: ^expected_hash, slot: 100, block_no: 5}}},
                   2_000

    sig = <<0x80>> <> :crypto.strong_rand_bytes(47)
    vote = %{rb_hash: expected_hash, voter_id: 7, signature: sig}
    :ok = MockNotifyProvider.push(notify_provider, {:votes, [vote]})

    assert_receive {:leios_notify, _, {:votes, [^vote]}}, 2_000
  end

  test "LeiosFetchServer serves EB manifests and selected tx subsets to LeiosFetch client" do
    {cli_mux, srv_mux} = open_v17_duplex_pair()

    on_exit(fn ->
      Enum.each([cli_mux, srv_mux], &safe_close_mux/1)
    end)

    tx1 = Cbor.encode({:array, [{:map, []}, {:map, []}, {:simple, 22}, true]})

    tx2 =
      Cbor.encode(
        {:array, [{:map, [{{:uint, 0}, {:array, []}}]}, {:map, []}, {:simple, 22}, true]}
      )

    h1 = Crypto.blake2b_256(tx1)
    h2 = Crypto.blake2b_256(tx2)
    refs = [{h1, byte_size(tx1)}, {h2, byte_size(tx2)}]
    raw_eb = LeiosFetch.canonical_eb_encode(refs)
    eb_hash = Crypto.blake2b_256(raw_eb)
    pt = {100, eb_hash}

    {:ok, fetch_provider} =
      MockLeiosProvider.start_link(
        %{eb_hash => {:ok, %{slot: 100, eb_hash: eb_hash, refs: refs, raw_eb: raw_eb}}},
        %{h1 => {:ok, tx1}, h2 => {:ok, tx2}}
      )

    {:ok, _lf_srv} =
      LeiosFetchServer.start_link(
        mux: srv_mux,
        provider: {MockLeiosProvider, fetch_provider}
      )

    {:ok, lf_cli} = LeiosFetch.start_link(mux: cli_mux)

    assert {:ok, %{refs: ^refs, raw_eb: ^raw_eb}} = LeiosFetch.fetch_eb(lf_cli, pt)
    assert {:ok, [^tx2]} = LeiosFetch.fetch_eb_txs(lf_cli, pt, [1], 2)
    assert {:ok, [^tx1, ^tx2]} = LeiosFetch.fetch_eb_txs(lf_cli, pt, [0, 1], 2)
  end

  test "LeiosNotifyServer handles pipelined request_next messages without agency violation" do
    {cli_mux, srv_mux} = open_v17_duplex_pair()

    on_exit(fn ->
      Enum.each([cli_mux, srv_mux], &safe_close_mux/1)
    end)

    {:ok, notify_provider} = MockNotifyProvider.start_link()

    {:ok, ln_srv} =
      LeiosNotifyServer.start_link(
        mux: srv_mux,
        provider: {MockNotifyProvider, notify_provider}
      )

    :ok = Mux.register(cli_mux, LeiosNotify.protocol_id(), self(), raw: true)

    req_payload = LeiosNotify.encode_request_next()
    :ok = Mux.send_payload(cli_mux, LeiosNotify.protocol_id(), req_payload)
    :ok = Mux.send_payload(cli_mux, LeiosNotify.protocol_id(), req_payload)
    :ok = Mux.send_payload(cli_mux, LeiosNotify.protocol_id(), req_payload)
    :ok = Mux.send_payload(cli_mux, LeiosNotify.protocol_id(), req_payload)

    Process.sleep(20)
    assert Process.alive?(ln_srv)

    {raw_hdr, expected_hash} = sample_dijkstra_wrapped_header()

    votes =
      for voter_id <- 1..3 do
        sig = <<0x80>> <> :crypto.strong_rand_bytes(47)
        %{rb_hash: expected_hash, voter_id: voter_id, signature: sig}
      end

    :ok = MockNotifyProvider.push(notify_provider, :unknown_event)

    :ok =
      MockNotifyProvider.push(notify_provider, {:block_announcement, %{era_tag: 7, raw: raw_hdr}})

    assert_receive {:mux_raw, 18, raw_ann}, 2_000
    Mux.ack(cli_mux, LeiosNotify.protocol_id(), byte_size(raw_ann))
    assert {:ok, ann_cbor} = Cbor.decode(raw_ann, max_depth: Cbor.block_max_depth())

    assert {:ok, {:block_announcement, %{hash: ^expected_hash}}} =
             LeiosNotify.decode_message(ann_cbor)

    for v <- votes do
      :ok = MockNotifyProvider.push(notify_provider, {:votes, [v]})
    end

    for v <- votes do
      assert_receive {:mux_raw, 18, raw_reply}, 2_000
      Mux.ack(cli_mux, LeiosNotify.protocol_id(), byte_size(raw_reply))
      assert {:ok, ann} = Cbor.decode(raw_reply, max_depth: Cbor.block_max_depth())
      assert {:ok, {:votes, [^v]}} = LeiosNotify.decode_message(ann)
    end

    assert Process.alive?(ln_srv)
  end

  test "LeiosNotifyServer suppresses votes without prior announcement and deduplicates repeated votes" do
    {cli_mux, srv_mux} = open_v17_duplex_pair()

    on_exit(fn ->
      Enum.each([cli_mux, srv_mux], &safe_close_mux/1)
    end)

    {:ok, notify_provider} = MockNotifyProvider.start_link()

    {:ok, _ln_srv} =
      LeiosNotifyServer.start_link(
        mux: srv_mux,
        provider: {MockNotifyProvider, notify_provider}
      )

    {:ok, _ln_cli} =
      LeiosNotify.start_link(mux: cli_mux, subscriber: self(), auto_request: true)

    unannounced_vote = %{
      rb_hash: :crypto.strong_rand_bytes(32),
      voter_id: 9,
      signature: <<0x80>> <> :crypto.strong_rand_bytes(47)
    }

    :ok = MockNotifyProvider.push(notify_provider, {:votes, [unannounced_vote]})
    refute_receive {:leios_notify, _, _}, 100

    {raw_hdr, expected_hash} = sample_dijkstra_wrapped_header()

    :ok =
      MockNotifyProvider.push(notify_provider, {:block_announcement, %{era_tag: 7, raw: raw_hdr}})

    assert_receive {:leios_notify, _, {:block_announcement, %{hash: ^expected_hash}}}, 2_000

    vote_1 = %{
      rb_hash: expected_hash,
      voter_id: 1,
      signature: <<0x80>> <> :crypto.strong_rand_bytes(47)
    }

    vote_2 = %{
      rb_hash: expected_hash,
      voter_id: 2,
      signature: <<0x80>> <> :crypto.strong_rand_bytes(47)
    }

    :ok = MockNotifyProvider.push(notify_provider, {:votes, [vote_1, vote_1]})
    assert_receive {:leios_notify, _, {:votes, [^vote_1]}}, 2_000

    :ok = MockNotifyProvider.push(notify_provider, {:votes, [vote_1]})
    refute_receive {:leios_notify, _, _}, 100

    :ok = MockNotifyProvider.push(notify_provider, {:votes, [vote_1, vote_2]})
    assert_receive {:leios_notify, _, {:votes, [^vote_2]}}, 2_000
  end

  test "LeiosNotifyServer transitions to ln_done on quit and restarts on re-promotion" do
    {cli_mux, srv_mux} = open_v17_duplex_pair()

    on_exit(fn ->
      Enum.each([cli_mux, srv_mux], &safe_close_mux/1)
    end)

    {:ok, notify_provider} = MockNotifyProvider.start_link()

    {:ok, ln_srv} =
      LeiosNotifyServer.start_link(
        mux: srv_mux,
        provider: {MockNotifyProvider, notify_provider}
      )

    ref = Process.monitor(ln_srv)
    :ok = Mux.register(cli_mux, LeiosNotify.protocol_id(), self(), raw: true)

    :ok = Mux.send_payload(cli_mux, LeiosNotify.protocol_id(), LeiosNotify.encode_quit())
    assert_receive {:mux_raw, 18, raw_done}, 2_000
    Mux.ack(cli_mux, LeiosNotify.protocol_id(), byte_size(raw_done))
    assert {:ok, done_ann} = Cbor.decode(raw_done, max_depth: Cbor.block_max_depth())
    assert {:ok, :done} = LeiosNotify.decode_message(done_ann)
    assert Process.alive?(ln_srv)

    {raw_hdr_ignored, _ignored_hash} = sample_dijkstra_wrapped_header(99, 4)

    :ok =
      MockNotifyProvider.push(
        notify_provider,
        {:block_announcement, %{era_tag: 7, raw: raw_hdr_ignored}}
      )

    refute_receive {:mux_raw, 18, _}, 50

    :ok = Mux.send_payload(cli_mux, LeiosNotify.protocol_id(), LeiosNotify.encode_request_next())
    Process.sleep(20)
    {raw_hdr, expected_hash} = sample_dijkstra_wrapped_header(101, 6)

    :ok =
      MockNotifyProvider.push(notify_provider, {:block_announcement, %{era_tag: 7, raw: raw_hdr}})

    assert_receive {:mux_raw, 18, raw_ann}, 2_000
    Mux.ack(cli_mux, LeiosNotify.protocol_id(), byte_size(raw_ann))
    assert {:ok, ann_cbor} = Cbor.decode(raw_ann, max_depth: Cbor.block_max_depth())

    assert {:ok, {:block_announcement, %{hash: ^expected_hash}}} =
             LeiosNotify.decode_message(ann_cbor)

    :ok = Mux.send_payload(cli_mux, LeiosNotify.protocol_id(), LeiosNotify.encode_quit())
    assert_receive {:mux_raw, 18, raw_done2}, 2_000
    Mux.ack(cli_mux, LeiosNotify.protocol_id(), byte_size(raw_done2))
    assert Process.alive?(ln_srv)

    Process.unlink(cli_mux)
    Process.unlink(srv_mux)
    Mux.close(srv_mux)
    assert_receive {:DOWN, ^ref, :process, ^ln_srv, :normal}, 2_000
  end

  test "LeiosFetchServer transitions to lf_done on done and restarts on re-promotion" do
    {cli_mux, srv_mux} = open_v17_duplex_pair()

    on_exit(fn ->
      Enum.each([cli_mux, srv_mux], &safe_close_mux/1)
    end)

    tx1 = Cbor.encode({:array, [{:map, []}, {:map, []}, {:simple, 22}, true]})
    h1 = Crypto.blake2b_256(tx1)
    refs = [{h1, byte_size(tx1)}]
    raw_eb = LeiosFetch.canonical_eb_encode(refs)
    eb_hash = Crypto.blake2b_256(raw_eb)
    pt = {100, eb_hash}

    {:ok, fetch_provider} =
      MockLeiosProvider.start_link(
        %{eb_hash => {:ok, %{slot: 100, eb_hash: eb_hash, refs: refs, raw_eb: raw_eb}}},
        %{h1 => {:ok, tx1}}
      )

    {:ok, lf_srv} =
      LeiosFetchServer.start_link(
        mux: srv_mux,
        provider: {MockLeiosProvider, fetch_provider}
      )

    ref = Process.monitor(lf_srv)
    :ok = Mux.register(cli_mux, LeiosFetch.protocol_id(), self(), raw: true)

    :ok = Mux.send_payload(cli_mux, LeiosFetch.protocol_id(), LeiosFetch.encode_done())
    Process.sleep(30)
    assert Process.alive?(lf_srv)

    :ok = Mux.send_payload(cli_mux, LeiosFetch.protocol_id(), LeiosFetch.encode_block_request(pt))
    assert_receive {:mux_raw, 19, raw_blk}, 2_000
    Mux.ack(cli_mux, LeiosFetch.protocol_id(), byte_size(raw_blk))
    assert {:ok, blk_ann} = Cbor.decode(raw_blk, max_depth: Cbor.block_max_depth())
    assert {:ok, {:block, ^refs, ^raw_eb}} = LeiosFetch.decode_message(blk_ann)

    :ok = Mux.send_payload(cli_mux, LeiosFetch.protocol_id(), LeiosFetch.encode_done())
    Process.sleep(30)
    assert Process.alive?(lf_srv)

    Process.unlink(cli_mux)
    Process.unlink(srv_mux)
    Mux.close(srv_mux)
    assert_receive {:DOWN, ^ref, :process, ^lf_srv, :normal}, 2_000
  end

  test "LeiosNotify defaults to infinite busy timeout" do
    {cli_mux, srv_mux} = open_v17_duplex_pair()

    on_exit(fn ->
      Enum.each([cli_mux, srv_mux], &safe_close_mux/1)
    end)

    {:ok, notify_provider} = MockNotifyProvider.start_link()

    {:ok, _ln_srv} =
      LeiosNotifyServer.start_link(
        mux: srv_mux,
        provider: {MockNotifyProvider, notify_provider}
      )

    {:ok, ln} = LeiosNotify.start_link(mux: cli_mux, subscriber: self(), auto_request: true)

    Process.sleep(50)
    assert Process.alive?(ln)
    assert {:ln_busy, %{busy_timeout_ms: :infinity}} = :sys.get_state(ln)

    {raw_hdr, expected_hash} = sample_dijkstra_wrapped_header(103, 7)

    :ok =
      MockNotifyProvider.push(notify_provider, {:block_announcement, %{era_tag: 7, raw: raw_hdr}})

    assert_receive {:leios_notify, ^ln, {:block_announcement, %{hash: ^expected_hash}}}, 2_000
  end

  test "LeiosNotify honors explicit finite busy_timeout_ms override" do
    {cli_mux, srv_mux} = open_v17_duplex_pair()

    on_exit(fn ->
      Enum.each([cli_mux, srv_mux], &safe_close_mux/1)
    end)

    {:ok, notify_provider} = MockNotifyProvider.start_link()

    {:ok, _ln_srv} =
      LeiosNotifyServer.start_link(
        mux: srv_mux,
        provider: {MockNotifyProvider, notify_provider}
      )

    Process.flag(:trap_exit, true)

    {:ok, ln} =
      LeiosNotify.start_link(
        mux: cli_mux,
        subscriber: self(),
        auto_request: true,
        busy_timeout_ms: 40
      )

    assert_receive {:EXIT, ^ln, {:shutdown, :leios_notify_busy_timeout}}, 1_000
  end
end
