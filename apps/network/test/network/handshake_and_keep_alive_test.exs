defmodule Network.HandshakeAndKeepAliveTest do
  use ExUnit.Case, async: true

  alias Network.Mux
  alias Network.Mux.SDU
  alias Network.Protocol.{Handshake, KeepAlive}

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
    {:ok, frame} = SDU.encode_single(proto, mode, payload)
    :ok = :gen_tcp.send(sock, frame)
  end

  test "Handshake codec round-trips v14/v15 propose, accept, refuse, and enforces ascending keys" do
    vd = Handshake.version_data(network_magic: 1)
    encoded = Handshake.encode_propose_versions(%{15 => vd, 14 => vd})
    {:ok, ann} = Cbor.decode(encoded)
    assert {:ok, {:propose_versions, %{14 => ^vd, 15 => ^vd}}} = Handshake.decode_message(ann)

    unsorted =
      Cbor.encode(
        {:array,
         [
           {:uint, 0},
           {:map,
            [
              {{:uint, 15}, {:array, [{:uint, 1}, {:simple, 21}, {:uint, 0}, {:simple, 20}]}},
              {{:uint, 14}, {:array, [{:uint, 1}, {:simple, 21}, {:uint, 0}, {:simple, 20}]}}
            ]}
         ]}
      )

    {:ok, bad_ann} = Cbor.decode(unsorted)
    assert {:error, :unsorted_or_invalid_version_table} = Handshake.decode_message(bad_ann)

    refuse_bin = Handshake.encode_refuse({:version_mismatch, [14, 15]})
    {:ok, ref_ann} = Cbor.decode(refuse_bin)
    assert {:ok, {:refuse, {:version_mismatch, [14, 15]}}} = Handshake.decode_message(ref_ann)
  end

  test "Mux completes N2N v15 handshake and KeepAlive verifies cookies and rejects mismatches" do
    vd = Handshake.version_data(network_magic: 1, initiator_only: false, peer_sharing: 1)

    {port, server} =
      start_mock_server(fn sock ->
        {:initiator, 0, payload} = recv_one_sdu(sock)
        {:ok, ann} = Cbor.decode(payload)
        {:ok, {:propose_versions, table}} = Handshake.decode_message(ann)
        assert Map.has_key?(table, 15)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))

        {:initiator, 8, ka1} = recv_one_sdu(sock)
        {:ok, ka1_ann} = Cbor.decode(ka1)
        {:ok, {:keep_alive, c1}} = KeepAlive.decode_message(ka1_ann)
        send_sdu(sock, 8, :responder, KeepAlive.encode_response(c1))

        {:initiator, 8, ka2} = recv_one_sdu(sock)
        {:ok, ka2_ann} = Cbor.decode(ka2)
        {:ok, {:keep_alive, c2}} = KeepAlive.decode_message(ka2_ann)
        send_sdu(sock, 8, :responder, KeepAlive.encode_response(rem(c2 + 1, 65_536)))
      end)

    {:ok, mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
    assert {:ok, %{version: 15, version_data: ^vd}} = Mux.negotiated(mux)

    {:ok, ka} = KeepAlive.start_link(mux: mux, auto_ping: false)
    :ok = Mux.activate(mux)

    assert {:ok, rtt} = KeepAlive.ping(ka)
    assert is_integer(rtt) and rtt >= 0

    Process.flag(:trap_exit, true)
    assert {:error, {:cookie_mismatch, expected, actual}} = KeepAlive.ping(ka)
    assert actual == rem(expected + 1, 65_536)
    assert_receive {:EXIT, ^ka, {:shutdown, {:cookie_mismatch, ^expected, ^actual}}}, 1_000

    Task.await(server, 5_000)
    assert_receive {:EXIT, ^mux, {:shutdown, :tcp_closed}}, 1_000
  end

  test "Handshake v16 enforces 4-element version data and rejects 5-element version data" do
    vd15 = Handshake.version_data(network_magic: 42, initiator_only: false, peer_sharing: 0)
    vd16_5 = Map.put(vd15, :peras_support, false)
    encoded_4 = Handshake.encode_propose_versions(%{15 => vd15, 16 => vd16_5})
    {:ok, ann_4} = Cbor.decode(encoded_4)

    assert {:ok, {:propose_versions, %{15 => ^vd15, 16 => ^vd15}}} =
             Handshake.decode_message(ann_4)

    accept16 = Handshake.encode_accept_version(16, vd16_5)
    {:ok, acc_ann} = Cbor.decode(accept16)
    assert {:ok, {:accept_version, 16, ^vd15}} = Handshake.decode_message(acc_ann)

    raw_v16_5elem =
      Cbor.encode(
        {:array,
         [
           {:uint, 0},
           {:map,
            [
              {{:uint, 16}, {:array, [{:uint, 42}, false, {:uint, 0}, false, false]}}
            ]}
         ]}
      )

    {:ok, bad_v16_ann} = Cbor.decode(raw_v16_5elem)
    assert {:error, :invalid_version_data} = Handshake.decode_message(bad_v16_ann)
  end

  test "Handshake v17 negotiates 5-element version data with peras_support" do
    vd17 =
      Handshake.version_data(
        network_magic: 164,
        initiator_only: false,
        peer_sharing: 1,
        peras_support: false
      )

    encoded =
      Handshake.encode_propose_versions(%{
        16 => Handshake.version_data(network_magic: 164),
        17 => vd17
      })

    {:ok, ann} = Cbor.decode(encoded)
    assert {:ok, {:propose_versions, %{16 => _, 17 => ^vd17}}} = Handshake.decode_message(ann)
  end

  test "KeepAlive transition table rejects every illegal state/event pair" do
    assert {:ok, :st_server, 7} = KeepAlive.transition(:st_client, {:send, {:keep_alive, 7}}, nil)
    assert {:ok, :st_done, nil} = KeepAlive.transition(:st_client, {:send, :done}, nil)

    assert {:ok, :st_client, nil} =
             KeepAlive.transition(:st_server, {:recv, {:keep_alive_response, 7}}, 7)

    illegal = [
      {:st_client, {:recv, {:keep_alive_response, 0}}, nil},
      {:st_client, {:recv, {:keep_alive, 0}}, nil},
      {:st_server, {:send, {:keep_alive, 1}}, 0},
      {:st_server, {:send, :done}, 0},
      {:st_server, {:recv, {:keep_alive_response, 8}}, 7},
      {:st_done, {:send, {:keep_alive, 0}}, nil},
      {:st_done, {:recv, {:keep_alive_response, 0}}, nil}
    ]

    for {state, event, expected} <- illegal do
      assert {:error, _} = KeepAlive.transition(state, event, expected)
    end
  end

  test "Handshake supports simultaneous TCP open, initiator query mode, and closes silently on malformed propose" do
    vd_full = Handshake.version_data(network_magic: 1, initiator_only: false, peer_sharing: 1)

    {port1, sim_srv} =
      start_mock_server(fn sock ->
        {:initiator, 0, _propose} = recv_one_sdu(sock)

        send_sdu(
          sock,
          0,
          :initiator,
          Handshake.encode_propose_versions(%{14 => vd_full, 15 => vd_full})
        )

        :ok
      end)

    {:ok, sock1} = :gen_tcp.connect(~c"127.0.0.1", port1, [:binary, active: false, packet: :raw])

    assert {:ok,
            %{
              version: 15,
              version_data: %{
                network_magic: 1,
                initiator_only: true,
                peer_sharing: 1,
                query: false
              },
              simultaneous_open: true
            }} =
             Handshake.execute(sock1,
               network_magic: 1,
               initiator_only: true,
               peer_sharing: 1
             )

    :gen_tcp.close(sock1)
    Task.await(sim_srv, 5_000)

    {port2, query_srv} =
      start_mock_server(fn sock ->
        Handshake.accept(sock, network_magic: 1)
      end)

    {:ok, sock2} = :gen_tcp.connect(~c"127.0.0.1", port2, [:binary, active: false, packet: :raw])

    assert {:query_reply, reply_table} =
             Handshake.execute(sock2, network_magic: 1, query: true)

    assert Map.has_key?(reply_table, 15)
    :gen_tcp.close(sock2)
    assert {:query_reply, _} = Task.await(query_srv, 5_000)

    {port3, bad_srv} =
      start_mock_server(fn sock ->
        Handshake.accept(sock, network_magic: 1)
      end)

    {:ok, sock3} = :gen_tcp.connect(~c"127.0.0.1", port3, [:binary, active: false, packet: :raw])
    send_sdu(sock3, 0, :initiator, Cbor.encode({:uint, 42}))
    assert {:error, :closed} = :gen_tcp.recv(sock3, 0, 2_000)
    :gen_tcp.close(sock3)
    assert {:error, :invalid_propose_versions} = Task.await(bad_srv, 5_000)
  end
end
