defmodule Network.PeerSharingTest do
  use ExUnit.Case, async: true

  alias Network.Mux
  alias Network.Mux.SDU
  alias Network.Protocol.{Handshake, PeerSharing, PeerSharingServer}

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

  test "encodes and decodes IPv4 little-endian wire vectors, IPv6, indefinite arrays, and Done" do
    req_bin = PeerSharing.encode_share_request(10)
    assert req_bin == <<0x82, 0x00, 0x0A>>
    {:ok, req_ann} = Cbor.decode(req_bin)
    assert {:ok, {:share_request, 10}} = PeerSharing.decode_message(req_ann)

    {:ok, max_req_ann} = Cbor.decode(PeerSharing.encode_share_request(255))
    assert {:ok, {:share_request, 255}} = PeerSharing.decode_message(max_req_ann)

    done_bin = PeerSharing.encode_done()
    assert done_bin == <<0x81, 0x02>>
    {:ok, done_ann} = Cbor.decode(done_bin)
    assert {:ok, :done} = PeerSharing.decode_message(done_ann)

    ipv4_peer = %{ip: {192, 0, 2, 1}, port: 3001}
    ipv6_peer = %{ip: {0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1}, port: 3002}

    raw_ipv4_only = PeerSharing.encode_share_peers([%{ip: {127, 0, 0, 1}, port: 3001}])
    assert {:ok, ann_le} = Cbor.decode(raw_ipv4_only)

    assert {:array,
            [%Cbor.Annotated{term: {:uint, 1}}, %Cbor.Annotated{term: {:array, [addr_ann]}}]} =
             ann_le.term

    assert {:array,
            [
              %Cbor.Annotated{term: {:uint, 0}},
              %Cbor.Annotated{term: {:uint, 0x0100007F}},
              %Cbor.Annotated{term: {:uint, 3001}}
            ]} = addr_ann.term

    peers_bin = PeerSharing.encode_share_peers([ipv4_peer, ipv6_peer])
    {:ok, peers_ann} = Cbor.decode(peers_bin)
    assert {:ok, {:share_peers, [^ipv4_peer, ^ipv6_peer]}} = PeerSharing.decode_message(peers_ann)

    indef_wire =
      <<0x9F, 0x01, 0x9F, 0x9F, 0x00, 0x1A, 0x01, 0x00, 0x00, 0x7F, 0x19, 0x0B, 0xB9, 0xFF, 0xFF,
        0xFF>>

    {:ok, indef_ann} = Cbor.decode(indef_wire)

    assert {:ok, {:share_peers, [%{ip: {127, 0, 0, 1}, port: 3001}]}} =
             PeerSharing.decode_message(indef_ann)
  end

  test "rejects malformed PeerSharing messages, bounds, and addresses" do
    invalid_terms = [
      {:array, [{:uint, 0}, {:uint, 256}]},
      {:array, [{:uint, 3}]},
      {:array,
       [{:uint, 1}, {:array, [{:array, [{:uint, 0}, {:uint, 0x1_0000_0000}, {:uint, 3001}]}]}]},
      {:array, [{:uint, 1}, {:array, [{:array, [{:uint, 0}, {:uint, 1}, {:uint, 65_536}]}]}]},
      {:array, [{:uint, 1}, {:array, [{:array, [{:uint, 2}, {:uint, 1}, {:uint, 3001}]}]}]},
      {:array,
       [
         {:uint, 1},
         {:array,
          [
            {:array,
             [{:uint, 1}, {:uint, 1}, {:uint, 2}, {:uint, 3}, {:uint, 4}, {:uint, 65_536}]}
          ]}
       ]}
    ]

    for term <- invalid_terms do
      {:ok, ann} = Cbor.decode(Cbor.encode(term))
      assert {:error, _} = PeerSharing.decode_message(ann)
    end
  end

  test "encode_share_peers_within_limit enforces 10 peer cap and 5760 byte limit" do
    peers =
      for i <- 1..250 do
        %{ip: {198, 51, 100, rem(i, 254) + 1}, port: 3000 + i}
      end

    {bin_default, sent_default} = PeerSharing.encode_share_peers_within_limit(peers)
    assert byte_size(bin_default) <= PeerSharing.max_msg_size()
    assert length(sent_default) <= PeerSharing.max_shared_peers()
    assert length(sent_default) == 10

    {:ok, ann_default} = Cbor.decode(bin_default)
    assert {:ok, {:share_peers, ^sent_default}} = PeerSharing.decode_message(ann_default)

    {bin_small, sent_small} = PeerSharing.encode_share_peers_within_limit(peers, 64)
    assert byte_size(bin_small) <= 64
    assert length(sent_small) < 10
  end

  test "state machine transitions enforce client and server agency" do
    assert {:ok, :ps_busy} = PeerSharing.transition(:ps_idle, {:send, {:share_request, 5}})
    assert {:ok, :ps_idle} = PeerSharing.transition(:ps_busy, {:recv, {:share_peers, []}})
    assert {:ok, :ps_done} = PeerSharing.transition(:ps_idle, {:send, :done})

    assert {:error, {:illegal_transition, :ps_idle, _}} =
             PeerSharing.transition(:ps_idle, {:recv, {:share_peers, []}})

    assert {:ok, :ps_busy} = PeerSharingServer.transition(:ps_idle, {:recv, {:share_request, 5}})
    assert {:ok, :ps_idle} = PeerSharingServer.transition(:ps_busy, {:send, :share_peers})
    assert {:ok, :ps_done} = PeerSharingServer.transition(:ps_idle, {:recv, :done})

    assert {:error, {:illegal_transition, :ps_idle, _}} =
             PeerSharingServer.transition(:ps_idle, {:send, :share_peers})
  end

  test "Mux v15 PeerSharing client and PeerSharingServer exchange peers over TCP and honor Done" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)
    test_pid = self()

    all_peers = [
      %{ip: {198, 51, 100, 1}, port: 3001},
      %{ip: {198, 51, 100, 2}, port: 3002},
      %{ip: {0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1}, port: 3003}
    ]

    server_task =
      Task.async(fn ->
        Process.flag(:trap_exit, true)
        {:ok, sock} = :gen_tcp.accept(listen, 5_000)
        :gen_tcp.close(listen)

        {:ok, server_mux} =
          Mux.start_link(
            socket: sock,
            network_magic: 1,
            initiator_only: false,
            peer_sharing: 1,
            auto_activate: false
          )

        :ok = :gen_tcp.controlling_process(sock, server_mux)

        provider = fn amount, opts ->
          send(test_pid, {:provider_called, amount, opts})

          all_peers
          |> Enum.reject(fn %{ip: ip} -> ip == Keyword.get(opts, :remote_ip) end)
          |> Enum.take(amount)
        end

        {:ok, srv} =
          PeerSharingServer.start_link(
            mux: server_mux,
            enabled: true,
            provider: provider,
            remote_ip: {198, 51, 100, 2},
            on_peers_shared: fn count -> send(test_pid, {:shared_count, count}) end
          )

        :ok = Mux.activate(server_mux)
        ref = Process.monitor(srv)
        receive do: ({:DOWN, ^ref, :process, ^srv, _} -> :ok)
      end)

    {:ok, client_mux} =
      Mux.start_link(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        initiator_only: false,
        peer_sharing: 1
      )

    assert {:ok, %{version: 15, version_data: %{peer_sharing: 1}}} = Mux.negotiated(client_mux)

    {:ok, ps_client} =
      PeerSharing.start_link(mux: client_mux, enabled: true, busy_timeout_ms: 200)

    :ok = Mux.activate(client_mux)

    assert {:ok, received} = PeerSharing.share_request(ps_client, 5)

    assert received == [
             %{ip: {198, 51, 100, 1}, port: 3001},
             %{ip: {0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1}, port: 3003}
           ]

    assert_receive {:provider_called, 5, [remote_ip: {198, 51, 100, 2}]}, 1_000
    assert_receive {:shared_count, 2}, 1_000

    assert {:ok, []} = PeerSharing.share_request(ps_client, 0)
    assert_receive {:shared_count, 0}, 1_000

    assert :ok = PeerSharing.stop(ps_client)
    :ok = :gen_statem.stop(ps_client)
    Process.sleep(10)
    {:ok, _} = Mux.negotiated(client_mux)

    assert :ok = Mux.send_payload(client_mux, 10, :initiator, PeerSharing.encode_share_request(5))
    assert :ok = Task.await(server_task, 5_000)

    Mux.close(client_mux)
  end

  test "PeerSharingServer enforces rate limit and PeerSharing enforces sticky max cap" do
    peers = [%{ip: {198, 51, 100, 1}, port: 3001}]
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    server_task =
      Task.async(fn ->
        {:ok, s} = :gen_tcp.accept(listen, 2_000)
        {:ok, hs} = Handshake.accept(s, network_magic: 1, peer_sharing: 1, initiator_only: false)
        {:ok, m} = Mux.start_link(socket: s, handshake: hs, versions: [15])
        :ok = :gen_tcp.controlling_process(s, m)

        {:ok, ps_srv} =
          PeerSharingServer.start_link(
            mux: m,
            enabled: true,
            provider: fn amt -> Enum.take(peers, amt) end,
            rate_limit_burst: 2,
            rate_limit_interval_ms: 60_000
          )

        :ok = Mux.activate(m)
        {m, ps_srv}
      end)

    {:ok, client_mux} =
      Mux.start_link(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        peer_sharing: 1,
        initiator_only: false
      )

    {:ok, ps_client} =
      PeerSharing.start_link(mux: client_mux, enabled: true, busy_timeout_ms: 200)

    :ok = Mux.activate(client_mux)
    {server_mux, ps_srv} = Task.await(server_task, 5_000)

    ref = Process.monitor(ps_srv)
    assert {:ok, _} = PeerSharing.share_request(ps_client, 5)
    assert {:ok, _} = PeerSharing.share_request(ps_client, 5)

    Process.flag(:trap_exit, true)
    assert {:error, _} = PeerSharing.share_request(ps_client, 5)
    assert_receive {:DOWN, ^ref, :process, ^ps_srv, {:shutdown, :rate_limit_exceeded}}, 1_000

    Mux.close(client_mux)
    Mux.close(server_mux)
    :gen_tcp.close(listen)
  end

  test "disabled gating returns peer_sharing_disabled on client and empty list on server" do
    vd = Handshake.version_data(network_magic: 1, initiator_only: false, peer_sharing: 1)

    {port, server} =
      start_mock_server(fn sock ->
        {:initiator, 0, _payload} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        receive do: (:stop -> :ok)
      end)

    {:ok, mux} = Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1, peer_sharing: 0)
    {:ok, ps} = PeerSharing.start_link(mux: mux, enabled: false)
    :ok = Mux.activate(mux)

    assert {:error, :peer_sharing_disabled} = PeerSharing.share_request(ps, 10)
    assert :ok = PeerSharing.stop(ps)
    Mux.close(mux)
    send(server.pid, :stop)
    Task.await(server, 5_000)

    {:ok, listen2} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port2} = :inet.port(listen2)
    test_pid = self()

    server2 =
      Task.async(fn ->
        Process.flag(:trap_exit, true)
        {:ok, sock} = :gen_tcp.accept(listen2, 5_000)
        :gen_tcp.close(listen2)

        {:ok, smux} =
          Mux.start_link(socket: sock, network_magic: 1, initiator_only: false, peer_sharing: 1)

        :ok = :gen_tcp.controlling_process(sock, smux)

        {:ok, srv} =
          PeerSharingServer.start_link(
            mux: smux,
            enabled: false,
            provider: fn _n -> [%{ip: {198, 51, 100, 9}, port: 3001}] end,
            on_peers_shared: fn count -> send(test_pid, {:disabled_shared, count}) end
          )

        :ok = Mux.activate(smux)
        ref = Process.monitor(srv)
        receive do: ({:DOWN, ^ref, :process, ^srv, _} -> :ok)
      end)

    {:ok, cmux} =
      Mux.start_link(host: "127.0.0.1", port: port2, network_magic: 1, peer_sharing: 1)

    {:ok, cps} = PeerSharing.start_link(mux: cmux, enabled: true)
    :ok = Mux.activate(cmux)

    assert {:ok, []} = PeerSharing.share_request(cps, 5)
    assert_receive {:disabled_shared, 0}, 1_000
    assert :ok = PeerSharing.stop(cps)
    Mux.close(cmux)
    Task.await(server2, 5_000)
  end

  test "rejects server response exceeding requested_amount and times out when server stays silent" do
    vd = Handshake.version_data(network_magic: 1, initiator_only: false, peer_sharing: 1)

    {port1, server1} =
      start_mock_server(fn sock ->
        {:initiator, 0, _} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:initiator, 10, req} = recv_one_sdu(sock)
        {:ok, ann} = Cbor.decode(req)
        assert {:ok, {:share_request, 1}} = PeerSharing.decode_message(ann)

        bad_reply =
          PeerSharing.encode_share_peers([
            %{ip: {198, 51, 100, 1}, port: 3001},
            %{ip: {198, 51, 100, 2}, port: 3002}
          ])

        send_sdu(sock, 10, :responder, bad_reply)
        Process.sleep(50)
      end)

    {:ok, mux1} =
      Mux.start_link(host: "127.0.0.1", port: port1, network_magic: 1, peer_sharing: 1)

    {:ok, ps1} = PeerSharing.start_link(mux: mux1, enabled: true)
    :ok = Mux.activate(mux1)

    Process.flag(:trap_exit, true)
    assert {:error, {:too_many_peers_shared, 2, 1}} = PeerSharing.share_request(ps1, 1)
    assert_receive {:EXIT, ^ps1, {:shutdown, {:too_many_peers_shared, 2, 1}}}, 1_000
    Mux.close(mux1)
    Task.await(server1, 5_000)

    {port2, server2} =
      start_mock_server(fn sock ->
        {:initiator, 0, _} = recv_one_sdu(sock)
        send_sdu(sock, 0, :responder, Handshake.encode_accept_version(15, vd))
        {:initiator, 10, _req} = recv_one_sdu(sock)
        Process.sleep(200)
      end)

    {:ok, mux2} =
      Mux.start_link(host: "127.0.0.1", port: port2, network_magic: 1, peer_sharing: 1)

    {:ok, ps2} = PeerSharing.start_link(mux: mux2, enabled: true, busy_timeout_ms: 50)
    :ok = Mux.activate(mux2)

    assert {:error, :peer_sharing_busy_timeout} = PeerSharing.share_request(ps2, 3, 2_000)
    assert_receive {:EXIT, ^ps2, {:shutdown, :peer_sharing_busy_timeout}}, 1_000
    Mux.close(mux2)
    Task.await(server2, 5_000)
  end
end
