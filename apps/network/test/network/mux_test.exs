defmodule Network.MuxTest do
  use ExUnit.Case, async: true

  alias Network.Mux.{Framer, SDU}

  test "SDU encodes and decodes header fields, mode bit, and chunks at 12,288 bytes" do
    {:ok, single} = SDU.encode_single(2, :initiator, <<1, 2, 3>>, 0x11223344)
    assert <<0x11, 0x22, 0x33, 0x44, 0x00, 0x02, 0x00, 0x03, 1, 2, 3>> == single

    {:ok, resp} = SDU.encode_single(8, :responder, <<9>>, 0x00000001)
    assert <<0x00, 0x00, 0x00, 0x01, 0x80, 0x08, 0x00, 0x01, 9>> == resp

    assert {:ok, [s1, s2], <<>>} = SDU.decode_stream(single <> resp)

    assert s1 == %SDU{
             timestamp: 0x11223344,
             mode: :initiator,
             protocol_id: 2,
             payload: <<1, 2, 3>>
           }

    assert s2 == %SDU{timestamp: 1, mode: :responder, protocol_id: 8, payload: <<9>>}

    large = :binary.copy(<<0x5A>>, 30_000)
    {:ok, frames} = SDU.encode_chunks(3, :initiator, large)
    assert length(frames) == 3
    {:ok, sdus, <<>>} = SDU.decode_stream(IO.iodata_to_binary(frames))
    assert Enum.map(sdus, &byte_size(&1.payload)) == [12_288, 12_288, 5_424]
    assert IO.iodata_to_binary(Enum.map(sdus, & &1.payload)) == large
  end

  test "SDU rejects zero-length frames and preserves trailing partial frames" do
    assert {:error, :empty_payload} = SDU.encode_single(2, :initiator, <<>>)
    assert {:error, :zero_length_sdu} = SDU.decode_stream(<<0, 0, 0, 0, 0, 2, 0, 0>>)

    {:ok, frame} = SDU.encode_single(2, :responder, <<1, 2, 3, 4>>)
    <<head::binary-size(10), tail::binary>> = frame
    assert {:ok, [], ^head} = SDU.decode_stream(head)
    assert {:ok, [%SDU{payload: <<1, 2, 3, 4>>}], <<>>} = SDU.decode_stream(head <> tail)
  end

  test "Framer reassembles split CBOR messages, separates coalesced messages, and enforces ingress caps" do
    m1 = Cbor.encode({:array, [{:uint, 0}, {:uint, 42}]})
    m2 = Cbor.encode({:array, [{:uint, 1}, {:bytes, :binary.copy(<<0xAA>>, 200)}]})
    stream = m1 <> m2

    framer = Framer.new(8)
    <<p1::binary-size(3), p2::binary-size(50), p3::binary>> = stream

    assert {:ok, [], f1} = Framer.push(framer, p1)
    assert {:ok, [a1], f2} = Framer.push(f1, p2)
    assert a1.raw == m1
    assert {:ok, [a2], f3} = Framer.push(f2, p3)
    assert a2.raw == m2
    assert Framer.buffered_bytes(f3) == 0

    overflow = Cbor.encode({:bytes, :binary.copy(<<1>>, 1_500)})
    assert {:error, {:ingress_limit_exceeded, 8, _, 1_408}} = Framer.push(framer, overflow)
  end

  test "Mux defaults N2N inactivity_timeout_ms to :infinity and interleaves multi-SDU egress fairly" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    server =
      Task.async(fn ->
        {:ok, sock} = :gen_tcp.accept(listen, 5_000)
        :gen_tcp.close(listen)
        {:ok, _hs} = Network.Protocol.Handshake.accept(sock, network_magic: 1)

        sdus = recv_sdus_until(sock, [], 6)
        receive do: (:stop -> :ok)
        :gen_tcp.close(sock)
        sdus
      end)

    {:ok, mux} = Network.Mux.start_link(host: "127.0.0.1", port: port, network_magic: 1)
    :ok = Network.Mux.activate(mux)
    assert %{inactivity_timeout_ms: :infinity} = :sys.get_state(mux)

    big_payload = :binary.copy(<<0x42>>, 55_000)
    small_payload = <<1, 2, 3, 4>>

    t_big =
      Task.async(fn -> Network.Mux.send_payload(mux, 3, :initiator, big_payload, 10_000) end)

    t_small =
      Task.async(fn -> Network.Mux.send_payload(mux, 8, :initiator, small_payload, :infinity) end)

    assert :ok = Task.await(t_big, 5_000)
    assert :ok = Task.await(t_small, 5_000)

    Network.Mux.close(mux)
    send(server.pid, :stop)
    sdus = Task.await(server, 5_000)
    proto_seq = Enum.map(sdus, & &1.protocol_id)
    assert length(proto_seq) == 6
    assert 8 in proto_seq
    idx_8 = Enum.find_index(proto_seq, &(&1 == 8))

    {3, last_3} =
      proto_seq |> Enum.with_index() |> Enum.filter(fn {p, _} -> p == 3 end) |> List.last()

    assert idx_8 < last_3
  end

  test "Mux resets inactivity timer on single-frame sends and caps buffer_only payload while awaiting_ack" do
    {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, packet: :raw, reuseaddr: true])
    {:ok, port} = :inet.port(listen)

    server =
      Task.async(fn ->
        {:ok, sock} = :gen_tcp.accept(listen, 5_000)
        :gen_tcp.close(listen)
        {:ok, _hs} = Network.Protocol.Handshake.accept(sock, network_magic: 1)

        {:ok, hdr} = :gen_tcp.recv(sock, 8, 5_000)
        <<_ts::32-big, _mode::1, _pid::15-big, len::16-big>> = hdr
        {:ok, _payload} = :gen_tcp.recv(sock, len, 5_000)

        {:ok, valid_frames} = SDU.encode_chunks(4, :responder, <<0x81, 0x01>>)
        :gen_tcp.send(sock, IO.iodata_to_binary(valid_frames))
        Process.sleep(30)

        oversized = Cbor.encode({:bytes, :binary.copy(<<0xAA>>, 200_000)})
        {:ok, frames} = SDU.encode_chunks(4, :responder, oversized)
        :gen_tcp.send(sock, IO.iodata_to_binary(frames))

        receive do: (:stop -> :ok)
        :gen_tcp.close(sock)
      end)

    {:ok, mux} =
      Network.Mux.start_link(
        host: "127.0.0.1",
        port: port,
        network_magic: 1,
        inactivity_timeout_ms: 5_000
      )

    test_pid = self()

    handler =
      spawn(fn ->
        loop = fn f ->
          receive do
            msg ->
              send(test_pid, {:handler_msg, msg})
              f.(f)
          end
        end

        loop.(loop)
      end)

    :ok =
      Network.Mux.register(mux, 4, handler,
        role: :initiator,
        one_by_one: true,
        max_msg_size: 4_096,
        raw: true
      )

    :ok = Network.Mux.activate(mux)
    %{inactivity_timer_id: id0} = :sys.get_state(mux)
    assert :ok = Network.Mux.send_payload(mux, 4, :initiator, <<1, 2>>, 5_000)
    %{inactivity_timer_id: id1} = :sys.get_state(mux)
    assert id1 > id0

    assert_receive {:handler_msg, {:mux_raw, 4, _}}, 2_000

    assert_receive {:handler_msg, {:mux_closed, 4, {:ingress_limit_exceeded, 4, _, 131_072}}},
                   2_000

    send(server.pid, :stop)
    Task.await(server, 5_000)
  end

  defp recv_sdus_until(_sock, acc, target) when length(acc) >= target, do: Enum.take(acc, target)

  defp recv_sdus_until(sock, acc, target) do
    case :gen_tcp.recv(sock, 8, 5_000) do
      {:ok, <<ts::32-big, mode_bit::1, proto_id::15-big, len::16-big>>} ->
        {:ok, payload} = :gen_tcp.recv(sock, len, 5_000)
        mode = if mode_bit == 1, do: :responder, else: :initiator
        sdu = %SDU{timestamp: ts, mode: mode, protocol_id: proto_id, payload: payload}
        recv_sdus_until(sock, acc ++ [sdu], target)

      {:error, _} ->
        acc
    end
  end
end
