defmodule Network.SecurityHardeningTest do
  use ExUnit.Case, async: true

  alias Network.Mux
  alias Network.Mux.{CborScanner, Framer}
  alias Network.N2C
  alias Network.N2N
  alias Network.Point
  alias Network.Protocol.{HandshakeN2C, KeepAliveServer, LocalStateQueryServer}

  defmodule DummyProvider do
    def tip(_), do: %{point: :origin, block_no: 0}
    def find_intersect(_, _), do: {:not_found, %{point: :origin, block_no: 0}}
    def next_after(_, _, _), do: :at_tip
    def get_block_range(_, _, _), do: :not_found
    def subscribe(_, _), do: :ok
    def unsubscribe(_, _), do: :ok
    def acquire_state(_, _), do: {:ok, :h}
    def release_state(_, _), do: :ok
    def query_state(_, _, :get_current_era), do: {:ok, 6}
    def query_state(_, _, _), do: {:error, :unsupported_query}

    def snapshot_mempool(_),
      do: %{snapshot_id: 0, entries: [], ticket_nos: [], tx_ids: MapSet.new()}

    def submit_tx(_, _), do: :ok
  end

  defp accept_to_self(listen) do
    parent = self()

    task =
      Task.async(fn ->
        {:ok, sock} = :gen_tcp.accept(listen)
        :ok = :gen_tcp.controlling_process(sock, parent)
        sock
      end)

    task
  end

  test "CborScanner and Framer enforce max_nodes bound" do
    payload = Cbor.encode({:array, Enum.map(1..20, fn i -> {:uint, i} end)})
    scanner = CborScanner.new(max_nodes: 10)
    assert {:error, :max_nodes_exceeded} = CborScanner.scan(scanner, payload)

    framer = Framer.new(2, max_nodes: 10)

    assert {:error, {:cbor_decode_error, 2, :max_nodes_exceeded}} =
             Framer.push(framer, payload)
  end

  test "N2N.Server enforces IPv6 /48 subnets, IPv4-mapped loopback, per-IP handshake limits, and evicts stalled handshakes" do
    {:ok, server} =
      N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        loopback_only: true,
        max_per_ip: 10,
        max_per_subnet: 2,
        max_handshakes: 2,
        max_handshakes_per_ip: 2,
        handshake_timeout_ms: 120,
        handshake_evict_grace_ms: 30,
        chain_provider: {DummyProvider, nil}
      )

    on_exit(fn ->
      try do
        if Process.alive?(server), do: GenServer.stop(server)
      catch
        :exit, _ -> :ok
      end
    end)

    p1 = spawn(fn -> Process.sleep(5_000) end)
    p2 = spawn(fn -> Process.sleep(5_000) end)
    p3 = spawn(fn -> Process.sleep(5_000) end)

    assert {:ok, _t1, 0} =
             GenServer.call(server, {:admit_socket, {0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 1}, p1})

    assert {:reject, :loopback_only} = GenServer.call(server, {:admit_socket, {8, 8, 8, 8}, p2})

    assert {:ok, _t2, 0} =
             GenServer.call(server, {:admit_socket, {127, 0, 0, 2}, p2})

    Process.sleep(50)

    assert {:ok, _t3, 0} =
             GenServer.call(server, {:admit_socket, {127, 0, 0, 3}, p3})

    Process.sleep(160)
    refute Process.alive?(p1)
    refute Process.alive?(p3)
    assert N2N.Server.stats(server).active_handshakes == 0
    GenServer.stop(server)
    Process.exit(p2, :kill)

    {:ok, subnet_srv} =
      N2N.Server.start_link(
        host: {127, 0, 0, 1},
        port: 0,
        network_magic: 1,
        max_per_ip: 10,
        max_per_subnet: 2,
        max_handshakes: 10,
        chain_provider: {DummyProvider, nil}
      )

    on_exit(fn ->
      try do
        if Process.alive?(subnet_srv), do: GenServer.stop(subnet_srv)
      catch
        :exit, _ -> :ok
      end
    end)

    s1 = spawn(fn -> Process.sleep(5_000) end)
    s2 = spawn(fn -> Process.sleep(5_000) end)
    s3 = spawn(fn -> Process.sleep(5_000) end)

    assert {:ok, _, 0} =
             GenServer.call(subnet_srv, {:admit_socket, {0x2001, 0xDB8, 1, 1, 0, 0, 0, 1}, s1})

    assert {:ok, _, 0} =
             GenServer.call(subnet_srv, {:admit_socket, {0x2001, 0xDB8, 1, 99, 0, 0, 0, 2}, s2})

    assert {:reject, :subnet_limit} =
             GenServer.call(subnet_srv, {:admit_socket, {0x2001, 0xDB8, 1, 200, 0, 0, 0, 3}, s3})

    Process.exit(s1, :kill)
    Process.exit(s2, :kill)
    Process.exit(s3, :kill)
  end

  test "KeepAliveServer times out in :st_done and InboundConnection sets default inactivity_timeout_ms" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)
    srv_task = accept_to_self(listen)

    {:ok, cli_sock} =
      :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false, packet: :raw])

    srv_sock = Task.await(srv_task)
    :gen_tcp.close(listen)

    {:ok, m_srv} =
      Mux.start_link(
        socket: srv_sock,
        network_magic: 1,
        protocol_family: :n2n,
        handshake_role: :none,
        auto_activate: false
      )

    :ok = :gen_tcp.controlling_process(srv_sock, m_srv)

    {:ok, ka} = KeepAliveServer.start_link(mux: m_srv, client_timeout_ms: 80)
    :ok = Mux.activate(m_srv)
    Process.unlink(ka)
    mref = Process.monitor(ka)

    {:ok, done_frames} = Mux.SDU.encode_chunks(8, :initiator, Cbor.encode({:array, [{:uint, 2}]}))
    :ok = :gen_tcp.send(cli_sock, done_frames)
    assert_receive {:DOWN, ^mref, :process, ^ka, {:shutdown, :keep_alive_done_timeout}}, 500

    Mux.close(m_srv)
    :gen_tcp.close(cli_sock)

    {:ok, listen2} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port2} = :inet.port(listen2)
    t2 = accept_to_self(listen2)
    {:ok, c2} = :gen_tcp.connect(~c"127.0.0.1", port2, [:binary, active: false, packet: :raw])
    s2 = Task.await(t2)
    :gen_tcp.close(listen2)

    {:ok, inb} =
      N2N.InboundConnection.start_link(
        socket: s2,
        handshake_role: :none,
        network_magic: 1,
        chain_provider: {DummyProvider, nil}
      )

    :ok = :gen_tcp.controlling_process(s2, N2N.InboundConnection.pids(inb).mux)
    mux_state = :sys.get_state(N2N.InboundConnection.pids(inb).mux)
    assert mux_state.inactivity_timeout_ms == 300_000
    Supervisor.stop(inb)
    :gen_tcp.close(c2)
  end

  test "N2C enforces 0600 socket mode, handshake eviction, V24 gating, and LocalStateQuery acquire timeout" do
    sock_path = "/tmp/tonic-n2c-sec-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_path) end)

    {:ok, srv} =
      N2C.Server.start_link(
        socket_path: sock_path,
        network_magic: 1,
        max_handshakes: 1,
        handshake_timeout_ms: 150,
        handshake_evict_grace_ms: 30,
        chain_provider: {DummyProvider, nil},
        state_provider: {DummyProvider, nil},
        mempool_provider: {DummyProvider, nil}
      )

    on_exit(fn ->
      try do
        if Process.alive?(srv), do: GenServer.stop(srv)
      catch
        :exit, _ -> :ok
      end
    end)

    stat = File.stat!(sock_path)
    assert Bitwise.band(stat.mode, 0o777) == 0o600

    {:ok, s_v24} =
      :gen_tcp.connect(
        {:local, String.to_charlist(sock_path)},
        0,
        [:binary, active: false, packet: :raw]
      )

    assert {:error, {:handshake_refused, {:version_mismatch, _}}} =
             HandshakeN2C.execute(s_v24, network_magic: 1, versions: [0x8018])

    :gen_tcp.close(s_v24)

    {:ok, slow_sock} =
      :gen_tcp.connect(
        {:local, String.to_charlist(sock_path)},
        0,
        [:binary, active: false, packet: :raw]
      )

    Process.sleep(50)

    {:ok, good_sock} =
      :gen_tcp.connect(
        {:local, String.to_charlist(sock_path)},
        0,
        [:binary, active: false, packet: :raw]
      )

    assert {:ok, hs} = HandshakeN2C.execute(good_sock, network_magic: 1)
    assert hs.version_number == 23
    :gen_tcp.close(good_sock)
    :gen_tcp.close(slow_sock)
    GenServer.stop(srv)

    sock_dijk = "/tmp/tonic-n2c-v24-#{System.unique_integer([:positive])}.sock"
    on_exit(fn -> File.rm(sock_dijk) end)

    {:ok, srv_dijk} =
      N2C.Server.start_link(
        socket_path: sock_dijk,
        network_magic: 1,
        versions: HandshakeN2C.dijkstra_versions(),
        chain_provider: {DummyProvider, nil},
        state_provider: {DummyProvider, nil},
        mempool_provider: {DummyProvider, nil}
      )

    {:ok, s_dijk} =
      :gen_tcp.connect(
        {:local, String.to_charlist(sock_dijk)},
        0,
        [:binary, active: false, packet: :raw]
      )

    assert {:ok, hs24} =
             HandshakeN2C.execute(
               s_dijk,
               network_magic: 1,
               versions: HandshakeN2C.dijkstra_versions()
             )

    assert hs24.version_number == 24
    :gen_tcp.close(s_dijk)
    GenServer.stop(srv_dijk)

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)
    acc = accept_to_self(listen)
    {:ok, lsq_cli} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false, packet: :raw])
    lsq_srv = Task.await(acc)
    :gen_tcp.close(listen)

    {:ok, m_lsq} =
      Mux.start_link(
        socket: lsq_srv,
        network_magic: 1,
        protocol_family: :n2c,
        handshake_role: :none,
        auto_activate: false
      )

    :ok = :gen_tcp.controlling_process(lsq_srv, m_lsq)

    {:ok, lsq} =
      LocalStateQueryServer.start_link(
        mux: m_lsq,
        provider: {DummyProvider, nil},
        acquire_timeout_ms: 80
      )

    :ok = Mux.activate(m_lsq)
    Process.unlink(lsq)
    mref = Process.monitor(lsq)
    {:ok, acq_frames} = Mux.SDU.encode_chunks(7, :initiator, Cbor.encode({:array, [{:uint, 8}]}))
    :ok = :gen_tcp.send(lsq_cli, acq_frames)
    assert_receive {:DOWN, ^mref, :process, ^lsq, {:shutdown, :acquire_timeout}}, 500
    Mux.close(m_lsq)
    :gen_tcp.close(lsq_cli)
  end

  test "Point.wrapped_header_from_block emits era 0 Byron EBB/main wrappers and era-1 Shelley wrappers" do
    raw_hdr = Cbor.encode({:array, [{:uint, 1}, {:uint, 2}]})
    ebb = %{era_tag: 0, byron_type: 0, slot: 21_600, block_size: 120, raw_header: raw_hdr}

    ebb_wrapped = Point.wrapped_header_from_block(ebb)
    assert %{era_tag: 0, byron_type: 0, block_size: 120, raw: ^raw_hdr} = ebb_wrapped
    ebb_wire = ebb_wrapped |> Point.encode_wrapped_header() |> Cbor.encode()
    assert {:ok, ann_ebb} = Cbor.decode(ebb_wire)

    assert {:array,
            [
              %{term: {:uint, 0}},
              %{
                term:
                  {:array,
                   [
                     %{term: {:array, [%{term: {:uint, 0}}, %{term: {:uint, 120}}]}},
                     %{term: {:tag, 24, %{term: {:bytes, ^raw_hdr}}}}
                   ]}
              }
            ]} = ann_ebb.term

    main_byron = %{era_tag: 1, byron_type: 1, slot: 10, block_size: 512, raw_header: raw_hdr}
    main_wrapped = Point.wrapped_header_from_block(main_byron)
    assert %{era_tag: 0, byron_type: 1, block_size: 512, raw: ^raw_hdr} = main_wrapped
    main_wire = main_wrapped |> Point.encode_wrapped_header() |> Cbor.encode()
    assert {:ok, ann_main} = Cbor.decode(main_wire)

    assert {:array,
            [
              %{term: {:uint, 0}},
              %{
                term:
                  {:array,
                   [
                     %{term: {:array, [%{term: {:uint, 1}}, %{term: {:uint, 512}}]}},
                     %{term: {:tag, 24, %{term: {:bytes, ^raw_hdr}}}}
                   ]}
              }
            ]} = ann_main.term

    conway = %{era_tag: 7, byron_type: nil, slot: 500, block_size: nil, raw_header: raw_hdr}
    assert %{era_tag: 6, raw: ^raw_hdr} = Point.wrapped_header_from_block(conway)
  end
end
