defmodule Network.PeerAndTopologyTest do
  use ExUnit.Case, async: false

  alias Network.{Point, Topology}
  alias Network.Mux.SDU
  alias Network.Protocol.{BlockFetch, Handshake}

  defp make_header(block_no, slot, prev_hash) do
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

    Cbor.encode({:array, [header_body, {:bytes, :binary.copy(<<8>>, 448)}]})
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

  @tag :tmp_dir
  test "Topology parses cardano-node localRoots, bootstrapPeers, Producers, and simple peers", %{
    tmp_dir: dir
  } do
    cardano_topo = %{
      "localRoots" => [
        %{
          "accessPoints" => [
            %{"address" => "127.0.0.1", "port" => 3001},
            %{"address" => "127.0.0.1", "port" => 3001}
          ]
        }
      ],
      "bootstrapPeers" => [
        %{"address" => "preprod-node.play.dev.cardano.org", "port" => 3001}
      ]
    }

    path = Path.join(dir, "topology.json")
    File.write!(path, JSON.encode!(cardano_topo))

    assert {:ok, peers} = Topology.load_file(path)
    assert length(peers) == 2

    assert Enum.map(peers, &{&1.host, &1.port}) == [
             {"127.0.0.1", 3001},
             {"preprod-node.play.dev.cardano.org", 3001}
           ]

    assert {:ok, [%{host: "10.0.0.1", port: 3002}]} =
             Topology.parse(%{"Producers" => [%{"addr" => "10.0.0.1", "port" => 3002}]})

    assert {:ok, [%{host: "127.0.0.1", port: 3003}]} =
             Topology.parse(%{"peers" => [%{"host" => "127.0.0.1", "port" => 3003}]})

    assert {:error, :no_peers_configured} = Topology.parse(%{})

    assert {:ok, detailed_empty} =
             Topology.parse_detailed(%{
               "localRoots" => [],
               "publicRoots" => [],
               "useLedgerAfterSlot" => 0
             })

    assert detailed_empty.peers == []
    assert detailed_empty.use_ledger_after_slot == 0

    assert {:error, {:invalid_peer_entry, _}} =
             Topology.parse(%{"peers" => [%{"host" => "", "port" => 0}]})
  end

  test "Network.Peer survives peer disconnect/restart, reconnects from known point, and fetches blocks" do
    vd = Handshake.version_data(network_magic: 1)
    hdr1 = make_header(1, 100, nil)
    hash1 = Crypto.blake2b_256(hdr1)
    hdr2 = make_header(2, 200, hash1)
    hash2 = Crypto.blake2b_256(hdr2)
    tip1 = %{point: {100, hash1}, block_no: 1}
    tip2 = %{point: {200, hash2}, block_no: 2}

    raw_blk2 =
      Cbor.encode({:array, [{:raw, hdr2}, {:array, []}, {:array, []}, {:map, []}, {:array, []}]})

    wrapped_blk2 = Cbor.encode({:array, [{:uint, 7}, {:raw, raw_blk2}]})

    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    server =
      Task.async(fn ->
        {:ok, s1} = :gen_tcp.accept(listen, 5_000)
        {:initiator, 0, _} = recv_one_sdu(s1)
        send_sdu(s1, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:initiator, 2, _fi1} = recv_one_sdu(s1)

        send_sdu(
          s1,
          2,
          :responder,
          Cbor.encode({:array, [{:uint, 5}, Point.encode_point(:origin), Point.encode_tip(tip1)]})
        )

        {:initiator, 2, _rn1} = recv_one_sdu(s1)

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
        {:initiator, 2, _rn2} = recv_one_sdu(s1)
        :gen_tcp.close(s1)

        {:ok, s2} = :gen_tcp.accept(listen, 5_000)
        {:initiator, 0, _} = recv_one_sdu(s2)
        send_sdu(s2, 0, :responder, Handshake.encode_accept_version(15, vd))

        {:initiator, 2, fi2} = recv_one_sdu(s2)
        {:ok, fi2_ann} = Cbor.decode(fi2)

        {:array, [%Cbor.Annotated{term: {:uint, 4}}, %Cbor.Annotated{term: {:array, pts}}]} =
          fi2_ann.term

        assert {:ok, {100, ^hash1}} = Point.decode_point(hd(pts))

        send_sdu(
          s2,
          2,
          :responder,
          Cbor.encode(
            {:array, [{:uint, 5}, Point.encode_point({100, hash1}), Point.encode_tip(tip2)]}
          )
        )

        {:initiator, 2, _rn3} = recv_one_sdu(s2)

        rf2 =
          Cbor.encode(
            {:array,
             [
               {:uint, 2},
               {:array, [{:uint, 6}, {:tag, 24, {:bytes, hdr2}}]},
               Point.encode_tip(tip2)
             ]}
          )

        send_sdu(s2, 2, :responder, rf2)

        wait_for_bf = fn loop ->
          case recv_one_sdu(s2) do
            {:initiator, 2, _rn} ->
              send_sdu(s2, 2, :responder, Cbor.encode({:array, [{:uint, 1}]}))
              loop.(loop)

            {:initiator, 3, _bf_req} ->
              send_sdu(s2, 3, :responder, BlockFetch.encode_start_batch())
              send_sdu(s2, 3, :responder, BlockFetch.encode_block(wrapped_blk2))
              send_sdu(s2, 3, :responder, BlockFetch.encode_batch_done())
          end
        end

        wait_for_bf.(wait_for_bf)

        Process.sleep(200)
        :gen_tcp.close(s2)
        :gen_tcp.close(listen)
      end)

    {:ok, peer} =
      Network.start_peer(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        start_from: :origin,
        fetch_blocks: false,
        reconnect_min_ms: 50,
        reconnect_max_ms: 100,
        subscriber: self()
      )

    assert_receive {:network_peer, ^peer, {:roll_forward, %{hash: ^hash1}, ^tip1}}, 3_000
    assert_receive {:network_peer, ^peer, {:disconnected, _}}, 3_000
    assert_receive {:network_peer, ^peer, {:roll_forward, %{hash: ^hash2}, ^tip2}}, 3_000

    assert {:ok, blk} = Network.fetch_block(peer, {200, hash2})
    assert blk.hash == hash2
    assert blk.slot == 200

    status = Network.tip(peer)
    assert status.tip == tip2
    assert status.reconnect_count >= 1
    assert status.headers_seen == 2
    assert status.blocks_fetched == 1

    :ok = Network.stop_peer(peer)
    Task.await(server, 5_000)
  end

  test "Topology.parse_detailed preserves valency, advertise, diffusionMode, useLedgerAfterSlot, and peerSnapshotFile" do
    raw = %{
      "localRoots" => [
        %{
          "accessPoints" => [%{"address" => "127.0.0.1", "port" => 3001}],
          "advertise" => false,
          "trustable" => true,
          "valency" => 1,
          "diffusionMode" => "InitiatorAndResponderDiffusionMode"
        }
      ],
      "publicRoots" => [
        %{
          "accessPoints" => [%{"address" => "backbone.cardano.org", "port" => 3001}],
          "advertise" => true,
          "valency" => 2
        }
      ],
      "useLedgerAfterSlot" => 123_456,
      "peerSnapshotFile" => "peer-snapshot.json"
    }

    assert {:ok, detailed} = Topology.parse_detailed(raw)
    assert length(detailed.peers) == 2
    assert detailed.use_ledger_after_slot == 123_456
    assert detailed.peer_snapshot_file == "peer-snapshot.json"

    assert [
             %{
               advertise: false,
               trustable: true,
               valency: 1,
               diffusion_mode: "InitiatorAndResponderDiffusionMode",
               access_points: [%{host: "127.0.0.1", port: 3001}]
             }
           ] = detailed.local_roots

    assert [
             %{
               advertise: true,
               valency: 2,
               access_points: [%{host: "backbone.cardano.org", port: 3001}]
             }
           ] = detailed.public_roots

    assert detailed.bootstrap_peers == []
  end

  @tag :tmp_dir
  test "Topology parses peer-snapshot.json bigLedgerPools relays and filters invalid entries", %{
    tmp_dir: dir
  } do
    snapshot = %{
      "NetworkMagic" => 2,
      "bigLedgerPools" => [
        %{
          "relays" => [
            %{"address" => "preview1-node.play.dev.cardano.org", "port" => 3001},
            %{"address" => "preview1-node.play.dev.cardano.org", "port" => 3001},
            %{"address" => "198.51.100.10", "port" => 3002},
            %{"address" => "missing-port.example.com"},
            %{"address" => "", "port" => 3001}
          ]
        },
        %{"relays" => "not-a-list"}
      ]
    }

    path = Path.join(dir, "peer-snapshot.json")
    File.write!(path, JSON.encode!(snapshot))

    assert {:ok, relays} = Topology.load_peer_snapshot(path)

    assert relays == [
             %{
               host: "preview1-node.play.dev.cardano.org",
               port: 3001,
               source: :peer_snapshot,
               trusted: false
             },
             %{host: "198.51.100.10", port: 3002, source: :peer_snapshot, trusted: false}
           ]

    assert {:error, :invalid_peer_snapshot} = Topology.parse_peer_snapshot(%{})
  end

  test "Network.Peer terminates Connection and closes socket cleanly on Process.exit(:shutdown)" do
    vd = Handshake.version_data(network_magic: 1)
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)
    parent = self()

    server =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 5_000)
        {:initiator, 0, _} = recv_one_sdu(s)
        send_sdu(s, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:initiator, 2, _fi} = recv_one_sdu(s)

        send_sdu(
          s,
          2,
          :responder,
          Cbor.encode(
            {:array,
             [
               {:uint, 5},
               Point.encode_point(:origin),
               Point.encode_tip(%{point: :origin, block_no: 0})
             ]}
          )
        )

        {:initiator, 2, _rn} = recv_one_sdu(s)
        send(parent, :handshake_done)

        res = :gen_tcp.recv(s, 0, 5_000)
        :gen_tcp.close(s)
        :gen_tcp.close(listen)
        res
      end)

    before_count = DynamicSupervisor.count_children(Network.ConnectionDynamicSupervisor).active

    {:ok, peer} =
      Network.Peer.start_link(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        start_from: :origin,
        start_points: [:origin]
      )

    Process.unlink(peer)

    assert_receive :handshake_done, 5_000
    ref = Process.monitor(peer)

    assert DynamicSupervisor.count_children(Network.ConnectionDynamicSupervisor).active >
             before_count

    Process.exit(peer, :shutdown)
    assert_receive {:DOWN, ^ref, :process, ^peer, :shutdown}, 5_000
    assert {:error, :closed} = Task.await(server, 5_000)

    Process.sleep(50)

    assert DynamicSupervisor.count_children(Network.ConnectionDynamicSupervisor).active <=
             before_count
  end

  test "Network.Peer routes LeiosNotify events to leios_subscriber with peer_pid" do
    vd = Handshake.version_data(network_magic: 1)
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)
    parent = self()

    server =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 5_000)
        {:initiator, 0, _} = recv_one_sdu(s)
        send_sdu(s, 0, :responder, Handshake.encode_accept_version(17, vd))

        wait_cs = fn loop, seen_fi? ->
          case recv_one_sdu(s) do
            {:initiator, 2, _fi} when not seen_fi? ->
              send_sdu(
                s,
                2,
                :responder,
                Cbor.encode(
                  {:array,
                   [
                     {:uint, 5},
                     Point.encode_point(:origin),
                     Point.encode_tip(%{point: :origin, block_no: 0})
                   ]}
                )
              )

              loop.(loop, true)

            {:initiator, 2, _rn} when seen_fi? ->
              :ok

            {:initiator, _other_proto, _payload} ->
              loop.(loop, seen_fi?)
          end
        end

        wait_cs.(wait_cs, false)
        send(parent, :handshake_done)

        res = :gen_tcp.recv(s, 0, 5_000)
        :gen_tcp.close(s)
        :gen_tcp.close(listen)
        res
      end)

    {:ok, peer} =
      Network.Peer.start_link(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        start_from: :origin,
        start_points: [:origin],
        versions: Handshake.leios_versions(),
        leios: true,
        leios_subscriber: self()
      )

    Process.unlink(peer)
    assert_receive :handshake_done, 5_000

    wait_ln = fn f ->
      st = :sys.get_state(peer)

      if is_pid(st.leios_notify) do
        st.leios_notify
      else
        Process.sleep(10)
        f.(f)
      end
    end

    ln_pid = wait_ln.(wait_ln)
    {_state_name, ln_data} = :sys.get_state(ln_pid)
    assert ln_data.subscriber == peer

    eb_hash = :binary.copy(<<0xAB>>, 32)
    event = {:block_offer, {42, eb_hash}, 128}
    send(peer, {:leios_notify, ln_pid, event})
    assert_receive {:leios_notify, ^peer, ^event}, 1_000

    Process.exit(peer, :shutdown)
    assert {:error, :closed} = Task.await(server, 5_000)
  end
end
