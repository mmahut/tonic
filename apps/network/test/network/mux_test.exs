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
end
