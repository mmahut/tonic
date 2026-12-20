defmodule Network.Mux.Framer do
  alias Network.Mux.{CborScanner, SDU}

  defstruct [
    :protocol_id,
    :ingress_limit,
    :max_msg_size,
    max_depth: 256,
    max_nodes: 65_536,
    raw: false,
    buffer: <<>>,
    scanner: nil,
    unacked_bytes: 0
  ]

  def new(protocol_id, opts \\ []) do
    ingress_limit =
      Keyword.get_lazy(opts, :ingress_limit, fn ->
        case SDU.ingress_limit(protocol_id) do
          limit when is_integer(limit) -> limit
          {:error, _} -> raise ArgumentError, "unknown protocol id #{inspect(protocol_id)}"
        end
      end)

    max_msg_size = Keyword.get(opts, :max_msg_size, ingress_limit)
    max_depth = Keyword.get(opts, :max_depth, 256)
    max_nodes = Keyword.get(opts, :max_nodes, 65_536)
    raw = Keyword.get(opts, :raw, false) == true

    %__MODULE__{
      protocol_id: protocol_id,
      ingress_limit: ingress_limit,
      max_msg_size: max_msg_size,
      max_depth: max_depth,
      max_nodes: max_nodes,
      raw: raw,
      buffer: <<>>,
      scanner: CborScanner.new(max_depth: max_depth, max_nodes: max_nodes),
      unacked_bytes: 0
    }
  end

  def set_max_msg_size(%__MODULE__{} = framer, limit) when is_integer(limit) and limit > 0 do
    %{framer | max_msg_size: limit}
  end

  def ack(%__MODULE__{} = framer, bytes) when is_integer(bytes) and bytes >= 0 do
    %{framer | unacked_bytes: max(framer.unacked_bytes - bytes, 0)}
  end

  def total_queued_bytes(%__MODULE__{buffer: buf, unacked_bytes: unacked}) do
    byte_size(buf) + unacked
  end

  def buffered_bytes(%__MODULE__{buffer: buf}), do: byte_size(buf)

  def push(%__MODULE__{} = framer, chunk) when is_binary(chunk) do
    push(framer, chunk, :all)
  end

  def push(%__MODULE__{} = framer, chunk, mode) when is_binary(chunk) and mode in [:all, :one] do
    combined =
      case framer.buffer do
        <<>> -> chunk
        prev -> prev <> chunk
      end

    total = byte_size(combined) + framer.unacked_bytes

    if total > framer.ingress_limit do
      {:error, {:ingress_limit_exceeded, framer.protocol_id, total, framer.ingress_limit}}
    else
      extract_messages(%{framer | buffer: combined}, mode, [])
    end
  end

  def pop_next(%__MODULE__{buffer: <<>>} = framer), do: {:ok, nil, framer}

  def pop_next(%__MODULE__{} = framer) do
    case extract_messages(framer, :one, []) do
      {:ok, [msg], next} -> {:ok, msg, next}
      {:ok, [], next} -> {:ok, nil, next}
      {:error, _} = err -> err
    end
  end

  defp extract_messages(%__MODULE__{buffer: <<>>} = framer, _mode, acc) do
    {:ok, Enum.reverse(acc),
     %{
       framer
       | scanner: CborScanner.new(max_depth: framer.max_depth, max_nodes: framer.max_nodes)
     }}
  end

  defp extract_messages(%__MODULE__{} = framer, mode, acc) do
    case CborScanner.scan(framer.scanner, framer.buffer) do
      {:complete, end_pos, _done_scanner} ->
        if end_pos > framer.max_msg_size do
          {:error, {:message_size_exceeded, framer.protocol_id, end_pos, framer.max_msg_size}}
        else
          <<item_bytes::binary-size(end_pos), rest::binary>> = framer.buffer

          decoded_res =
            if framer.raw do
              {:ok, item_bytes}
            else
              Cbor.decode(item_bytes, max_depth: framer.max_depth, max_nodes: framer.max_nodes)
            end

          case decoded_res do
            {:ok, item} ->
              next_framer = %{
                framer
                | buffer: rest,
                  scanner:
                    CborScanner.new(max_depth: framer.max_depth, max_nodes: framer.max_nodes),
                  unacked_bytes: framer.unacked_bytes + end_pos
              }

              if mode == :one do
                {:ok, Enum.reverse([item | acc]), next_framer}
              else
                extract_messages(next_framer, mode, [item | acc])
              end

            {:error, reason} ->
              {:error, {:cbor_decode_error, framer.protocol_id, reason}}
          end
        end

      {:need_more, next_scanner} ->
        if byte_size(framer.buffer) > framer.max_msg_size do
          {:error,
           {:message_size_exceeded, framer.protocol_id, byte_size(framer.buffer),
            framer.max_msg_size}}
        else
          {:ok, Enum.reverse(acc), %{framer | scanner: next_scanner}}
        end

      {:error, reason} ->
        {:error, {:cbor_decode_error, framer.protocol_id, reason}}
    end
  end
end
