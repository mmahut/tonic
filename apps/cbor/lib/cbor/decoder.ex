defmodule Cbor.Decoder do
  alias Cbor.Annotated

  @default_max_depth 256
  @default_max_nodes 262_144

  def default_max_depth, do: @default_max_depth
  def default_max_nodes, do: @default_max_nodes

  def decode(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    max_depth = Keyword.get(opts, :max_depth, @default_max_depth)
    max_nodes = Keyword.get(opts, :max_nodes, @default_max_nodes)

    case decode_item(binary, 0, byte_size(binary), max_depth, max_nodes) do
      {:ok, annotated, offset, _rem} when offset == byte_size(binary) ->
        {:ok, annotated}

      {:ok, _annotated, offset, _rem} ->
        {:error, {:trailing_bytes, byte_size(binary) - offset}}

      {:error, _} = err ->
        err
    end
  end

  def decode_prefix(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    size = byte_size(binary)
    max_depth = Keyword.get(opts, :max_depth, @default_max_depth)
    max_nodes = Keyword.get(opts, :max_nodes, @default_max_nodes)

    case decode_item(binary, 0, size, max_depth, max_nodes) do
      {:ok, annotated, offset, _rem} ->
        {:ok, annotated, binary_part(binary, offset, size - offset)}

      {:error, _} = err ->
        err
    end
  end

  defp decode_item(_bin, _offset, _size, depth, _rem) when depth < 0 do
    {:error, :max_depth_exceeded}
  end

  defp decode_item(_bin, _offset, _size, _depth, 0) do
    {:error, :max_nodes_exceeded}
  end

  defp decode_item(_bin, offset, size, _depth, _rem) when offset >= size do
    {:error, :unexpected_eof}
  end

  defp decode_item(bin, offset, size, depth, rem) do
    <<major::3, ai::5>> = binary_part(bin, offset, 1)
    next_rem = if rem == :infinity, do: :infinity, else: rem - 1
    decode_major(major, ai, bin, offset, offset + 1, size, depth, next_rem)
  end

  defp decode_major(0, ai, bin, start, pos, size, _depth, rem) do
    with {:ok, value, next} <- read_arg(ai, bin, pos, size) do
      {:ok, %Annotated{term: {:uint, value}, raw: binary_part(bin, start, next - start)}, next,
       rem}
    end
  end

  defp decode_major(1, ai, bin, start, pos, size, _depth, rem) do
    with {:ok, value, next} <- read_arg(ai, bin, pos, size) do
      {:ok, %Annotated{term: {:nint, -1 - value}, raw: binary_part(bin, start, next - start)},
       next, rem}
    end
  end

  defp decode_major(2, 31, bin, start, pos, size, _depth, rem) do
    with {:ok, chunks, next, next_rem} <- read_indef_string(2, bin, pos, size, rem, []) do
      {:ok, %Annotated{term: {:bytes_indef, chunks}, raw: binary_part(bin, start, next - start)},
       next, next_rem}
    end
  end

  defp decode_major(2, ai, bin, start, pos, size, _depth, rem) do
    with {:ok, len, data_pos} <- read_arg(ai, bin, pos, size) do
      if len <= size - data_pos do
        bytes = binary_part(bin, data_pos, len)
        next = data_pos + len

        {:ok, %Annotated{term: {:bytes, bytes}, raw: binary_part(bin, start, next - start)}, next,
         rem}
      else
        {:error, :unexpected_eof}
      end
    end
  end

  defp decode_major(3, 31, bin, start, pos, size, _depth, rem) do
    with {:ok, chunks, next, next_rem} <- read_indef_string(3, bin, pos, size, rem, []) do
      {:ok, %Annotated{term: {:text_indef, chunks}, raw: binary_part(bin, start, next - start)},
       next, next_rem}
    end
  end

  defp decode_major(3, ai, bin, start, pos, size, _depth, rem) do
    with {:ok, len, data_pos} <- read_arg(ai, bin, pos, size) do
      if len <= size - data_pos do
        text = binary_part(bin, data_pos, len)

        if String.valid?(text) do
          next = data_pos + len

          {:ok, %Annotated{term: {:text, text}, raw: binary_part(bin, start, next - start)}, next,
           rem}
        else
          {:error, :invalid_utf8}
        end
      else
        {:error, :unexpected_eof}
      end
    end
  end

  defp decode_major(4, 31, bin, start, pos, size, depth, rem) do
    with {:ok, items, next, next_rem} <- read_indef_array(bin, pos, size, depth - 1, rem, []) do
      {:ok, %Annotated{term: {:array_indef, items}, raw: binary_part(bin, start, next - start)},
       next, next_rem}
    end
  end

  defp decode_major(4, ai, bin, start, pos, size, depth, rem) do
    with {:ok, len, item_pos} <- read_arg(ai, bin, pos, size) do
      if len <= size - item_pos do
        with {:ok, items, next, next_rem} <-
               read_array(len, bin, item_pos, size, depth - 1, rem, []) do
          {:ok, %Annotated{term: {:array, items}, raw: binary_part(bin, start, next - start)},
           next, next_rem}
        end
      else
        {:error, :unexpected_eof}
      end
    end
  end

  defp decode_major(5, 31, bin, start, pos, size, depth, rem) do
    with {:ok, entries, next, next_rem} <- read_indef_map(bin, pos, size, depth - 1, rem, []) do
      {:ok, %Annotated{term: {:map_indef, entries}, raw: binary_part(bin, start, next - start)},
       next, next_rem}
    end
  end

  defp decode_major(5, ai, bin, start, pos, size, depth, rem) do
    with {:ok, len, item_pos} <- read_arg(ai, bin, pos, size) do
      if len * 2 <= size - item_pos do
        with {:ok, entries, next, next_rem} <-
               read_map(len, bin, item_pos, size, depth - 1, rem, []) do
          {:ok, %Annotated{term: {:map, entries}, raw: binary_part(bin, start, next - start)},
           next, next_rem}
        end
      else
        {:error, :unexpected_eof}
      end
    end
  end

  defp decode_major(6, ai, bin, start, pos, size, depth, rem) do
    with {:ok, tag, item_pos} <- read_arg(ai, bin, pos, size),
         {:ok, inner, next, next_rem} <- decode_item(bin, item_pos, size, depth - 1, rem) do
      {:ok, %Annotated{term: {:tag, tag, inner}, raw: binary_part(bin, start, next - start)},
       next, next_rem}
    end
  end

  defp decode_major(7, ai, bin, start, pos, _size, _depth, rem) when ai <= 23 do
    {:ok, %Annotated{term: {:simple, ai}, raw: binary_part(bin, start, pos - start)}, pos, rem}
  end

  defp decode_major(7, 24, bin, start, pos, size, _depth, rem) do
    if pos < size do
      <<v::8>> = binary_part(bin, pos, 1)

      if v < 32 do
        {:error, :invalid_simple_value}
      else
        next = pos + 1

        {:ok, %Annotated{term: {:simple, v}, raw: binary_part(bin, start, next - start)}, next,
         rem}
      end
    else
      {:error, :unexpected_eof}
    end
  end

  defp decode_major(7, 25, bin, start, pos, size, _depth, rem) do
    if pos + 2 <= size do
      bits = binary_part(bin, pos, 2)
      next = pos + 2

      {:ok, %Annotated{term: {:float16, bits}, raw: binary_part(bin, start, next - start)}, next,
       rem}
    else
      {:error, :unexpected_eof}
    end
  end

  defp decode_major(7, 26, bin, start, pos, size, _depth, rem) do
    if pos + 4 <= size do
      bits = binary_part(bin, pos, 4)
      next = pos + 4

      {:ok, %Annotated{term: {:float32, bits}, raw: binary_part(bin, start, next - start)}, next,
       rem}
    else
      {:error, :unexpected_eof}
    end
  end

  defp decode_major(7, 27, bin, start, pos, size, _depth, rem) do
    if pos + 8 <= size do
      bits = binary_part(bin, pos, 8)
      next = pos + 8

      {:ok, %Annotated{term: {:float64, bits}, raw: binary_part(bin, start, next - start)}, next,
       rem}
    else
      {:error, :unexpected_eof}
    end
  end

  defp decode_major(7, 31, _bin, _start, _pos, _size, _depth, _rem) do
    {:error, :unexpected_break}
  end

  defp decode_major(7, _ai, _bin, _start, _pos, _size, _depth, _rem) do
    {:error, :invalid_additional_info}
  end

  defp read_arg(ai, _bin, pos, _size) when ai <= 23, do: {:ok, ai, pos}

  defp read_arg(24, bin, pos, size) when pos + 1 <= size do
    <<v::8>> = binary_part(bin, pos, 1)
    {:ok, v, pos + 1}
  end

  defp read_arg(25, bin, pos, size) when pos + 2 <= size do
    <<v::16-big>> = binary_part(bin, pos, 2)
    {:ok, v, pos + 2}
  end

  defp read_arg(26, bin, pos, size) when pos + 4 <= size do
    <<v::32-big>> = binary_part(bin, pos, 4)
    {:ok, v, pos + 4}
  end

  defp read_arg(27, bin, pos, size) when pos + 8 <= size do
    <<v::64-big>> = binary_part(bin, pos, 8)
    {:ok, v, pos + 8}
  end

  defp read_arg(ai, _bin, _pos, _size) when ai in 24..27, do: {:error, :unexpected_eof}
  defp read_arg(_ai, _bin, _pos, _size), do: {:error, :invalid_additional_info}

  defp read_indef_string(_expected_major, _bin, pos, size, _rem, _acc) when pos >= size do
    {:error, :unexpected_eof}
  end

  defp read_indef_string(expected_major, bin, pos, size, rem, acc) do
    case binary_part(bin, pos, 1) do
      <<0xFF>> ->
        {:ok, Enum.reverse(acc), pos + 1, rem}

      <<^expected_major::3, 31::5>> ->
        {:error, :nested_indefinite_string}

      <<^expected_major::3, ai::5>> ->
        if rem == 0 do
          {:error, :max_nodes_exceeded}
        else
          next_rem = if rem == :infinity, do: :infinity, else: rem - 1

          with {:ok, len, data_pos} <- read_arg(ai, bin, pos + 1, size) do
            if len <= size - data_pos do
              chunk = binary_part(bin, data_pos, len)

              if expected_major == 2 or String.valid?(chunk) do
                read_indef_string(
                  expected_major,
                  bin,
                  data_pos + len,
                  size,
                  next_rem,
                  [chunk | acc]
                )
              else
                {:error, :invalid_utf8}
              end
            else
              {:error, :unexpected_eof}
            end
          end
        end

      _ ->
        {:error, :invalid_string_chunk}
    end
  end

  defp read_array(0, _bin, pos, _size, _depth, rem, acc), do: {:ok, Enum.reverse(acc), pos, rem}

  defp read_array(remaining, bin, pos, size, depth, rem, acc) do
    with {:ok, item, next, next_rem} <- decode_item(bin, pos, size, depth, rem) do
      read_array(remaining - 1, bin, next, size, depth, next_rem, [item | acc])
    end
  end

  defp read_indef_array(_bin, pos, size, _depth, _rem, _acc) when pos >= size do
    {:error, :unexpected_eof}
  end

  defp read_indef_array(bin, pos, size, depth, rem, acc) do
    case binary_part(bin, pos, 1) do
      <<0xFF>> ->
        {:ok, Enum.reverse(acc), pos + 1, rem}

      _ ->
        with {:ok, item, next, next_rem} <- decode_item(bin, pos, size, depth, rem) do
          read_indef_array(bin, next, size, depth, next_rem, [item | acc])
        end
    end
  end

  defp read_map(0, _bin, pos, _size, _depth, rem, acc), do: {:ok, Enum.reverse(acc), pos, rem}

  defp read_map(remaining, bin, pos, size, depth, rem, acc) do
    with {:ok, key, val_pos, rem1} <- decode_item(bin, pos, size, depth, rem),
         {:ok, val, next, rem2} <- decode_item(bin, val_pos, size, depth, rem1) do
      read_map(remaining - 1, bin, next, size, depth, rem2, [{key, val} | acc])
    end
  end

  defp read_indef_map(_bin, pos, size, _depth, _rem, _acc) when pos >= size do
    {:error, :unexpected_eof}
  end

  defp read_indef_map(bin, pos, size, depth, rem, acc) do
    case binary_part(bin, pos, 1) do
      <<0xFF>> ->
        {:ok, Enum.reverse(acc), pos + 1, rem}

      _ ->
        with {:ok, key, val_pos, rem1} <- decode_item(bin, pos, size, depth, rem),
             {:ok, val, next, rem2} <- decode_item(bin, val_pos, size, depth, rem1) do
          read_indef_map(bin, next, size, depth, rem2, [{key, val} | acc])
        end
    end
  end
end
