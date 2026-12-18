defmodule Network.Mux.SDU do
  import Bitwise

  @header_size 8
  @max_wire_payload 65_535
  @max_tx_payload 12_288

  @proto_handshake 0
  @proto_chain_sync 2
  @proto_block_fetch 3
  @proto_tx_submission 4
  @proto_local_chain_sync 5
  @proto_local_tx_submission 6
  @proto_local_state_query 7
  @proto_keep_alive 8
  @proto_local_tx_monitor 9
  @proto_peer_sharing 10
  @proto_leios_notify 18
  @proto_leios_fetch 19
  @n2c_ingress_limit 4_294_967_295

  defstruct [:timestamp, :mode, :protocol_id, :payload]

  def header_size, do: @header_size
  def max_wire_payload, do: @max_wire_payload
  def max_tx_payload, do: @max_tx_payload

  def proto_handshake, do: @proto_handshake
  def proto_chain_sync, do: @proto_chain_sync
  def proto_block_fetch, do: @proto_block_fetch
  def proto_tx_submission, do: @proto_tx_submission
  def proto_local_chain_sync, do: @proto_local_chain_sync
  def proto_local_tx_submission, do: @proto_local_tx_submission
  def proto_local_state_query, do: @proto_local_state_query
  def proto_keep_alive, do: @proto_keep_alive
  def proto_local_tx_monitor, do: @proto_local_tx_monitor
  def proto_peer_sharing, do: @proto_peer_sharing
  def proto_leios_notify, do: @proto_leios_notify
  def proto_leios_fetch, do: @proto_leios_fetch

  def ingress_limit(@proto_handshake), do: 5_760
  def ingress_limit(@proto_chain_sync), do: 462_000
  def ingress_limit(@proto_block_fetch), do: 23_068_694
  def ingress_limit(@proto_tx_submission), do: 721_424
  def ingress_limit(@proto_local_chain_sync), do: @n2c_ingress_limit
  def ingress_limit(@proto_local_tx_submission), do: @n2c_ingress_limit
  def ingress_limit(@proto_local_state_query), do: @n2c_ingress_limit
  def ingress_limit(@proto_keep_alive), do: 1_408
  def ingress_limit(@proto_local_tx_monitor), do: @n2c_ingress_limit
  def ingress_limit(@proto_peer_sharing), do: 5_760
  def ingress_limit(@proto_leios_notify), do: 2_097_152
  def ingress_limit(@proto_leios_fetch), do: 23_068_694
  def ingress_limit(_), do: {:error, :unknown_protocol}

  def monotonic_timestamp_u32 do
    System.monotonic_time(:microsecond) &&& 0xFFFFFFFF
  end

  def encode_single(protocol_id, mode, payload, timestamp \\ monotonic_timestamp_u32())
      when is_integer(protocol_id) and protocol_id >= 0 and protocol_id <= 0x7FFF and
             mode in [:initiator, :responder] and is_binary(payload) do
    len = byte_size(payload)

    cond do
      len == 0 ->
        {:error, :empty_payload}

      len > @max_wire_payload ->
        {:error, :payload_too_large}

      true ->
        mode_bit = if mode == :responder, do: 1, else: 0
        ts = timestamp &&& 0xFFFFFFFF
        {:ok, <<ts::32-big, mode_bit::1, protocol_id::15-big, len::16-big, payload::binary>>}
    end
  end

  def encode_chunks(protocol_id, mode, payload, opts \\ [])
      when is_integer(protocol_id) and protocol_id >= 0 and protocol_id <= 0x7FFF and
             mode in [:initiator, :responder] and is_binary(payload) do
    max_chunk = Keyword.get(opts, :max_chunk, @max_tx_payload)
    timestamp_fn = Keyword.get(opts, :timestamp_fn, &monotonic_timestamp_u32/0)

    cond do
      byte_size(payload) == 0 ->
        {:error, :empty_payload}

      max_chunk <= 0 or max_chunk > @max_wire_payload ->
        {:error, :invalid_max_chunk}

      true ->
        chunks = split_chunks(payload, max_chunk, [])

        frames =
          Enum.map(chunks, fn chunk ->
            {:ok, frame} = encode_single(protocol_id, mode, chunk, timestamp_fn.())
            frame
          end)

        {:ok, frames}
    end
  end

  def decode_stream(binary) when is_binary(binary) do
    do_decode_stream(binary, [])
  end

  defp do_decode_stream(
         <<ts::32-big, mode_bit::1, proto_id::15-big, len::16-big, rest::binary>>,
         acc
       ) do
    cond do
      len == 0 ->
        {:error, :zero_length_sdu}

      byte_size(rest) >= len ->
        <<payload::binary-size(len), tail::binary>> = rest
        mode = if mode_bit == 1, do: :responder, else: :initiator

        sdu = %__MODULE__{
          timestamp: ts,
          mode: mode,
          protocol_id: proto_id,
          payload: payload
        }

        do_decode_stream(tail, [sdu | acc])

      true ->
        {:ok, Enum.reverse(acc),
         <<ts::32-big, mode_bit::1, proto_id::15-big, len::16-big, rest::binary>>}
    end
  end

  defp do_decode_stream(incomplete, acc) do
    {:ok, Enum.reverse(acc), incomplete}
  end

  defp split_chunks(<<>>, _size, acc), do: Enum.reverse(acc)

  defp split_chunks(bin, size, acc) when byte_size(bin) <= size do
    Enum.reverse([bin | acc])
  end

  defp split_chunks(bin, size, acc) do
    <<chunk::binary-size(size), rest::binary>> = bin
    split_chunks(rest, size, [chunk | acc])
  end
end
