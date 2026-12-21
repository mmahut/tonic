defmodule Plutus.Data do
  alias Cbor.Annotated

  @max_uint64 18_446_744_073_709_551_615
  @max_chunk_bytes 64

  def from_cbor(binary) when is_binary(binary) do
    with {:ok, annotated} <- Cbor.decode(binary, max_depth: Cbor.block_max_depth()) do
      from_annotated(annotated)
    end
  end

  def to_cbor(data) do
    case to_cbor_term(data) do
      {:error, _} = err -> err
      term -> Cbor.encode(term)
    end
  catch
    {:encode_error, reason} -> {:error, reason}
  end

  def size({:i, n}), do: 4 + integer_size(n)
  def size({:b, bin}), do: 4 + bytestring_size(bin)
  def size({:constr, _tag, fields}), do: size_list(fields, 4)
  def size({:list, items}), do: size_list(items, 4)
  def size({:map, pairs}), do: size_map(pairs, 4)

  def node_count({:i, _}), do: 1
  def node_count({:b, _}), do: 1
  def node_count({:constr, _tag, fields}), do: node_count_list(fields, 1)
  def node_count({:list, items}), do: node_count_list(items, 1)
  def node_count({:map, pairs}), do: node_count_map(pairs, 1)

  def integer_size({:big, _, _} = b), do: Plutus.BigInt.integer_size(b)

  def integer_size(n)
      when is_integer(n) and n > -18_446_744_073_709_551_616 and n < 18_446_744_073_709_551_616 do
    1
  end

  def integer_size(n) when is_integer(n) do
    1 + div(bit_length(abs(n)) - 1, 64)
  end

  def bytestring_size(<<>>), do: 1

  def bytestring_size(bin) when is_binary(bin) do
    div(byte_size(bin) - 1, 8) + 1
  end

  def bit_length(0), do: 0

  def bit_length(n) when is_integer(n) and n > 0 do
    bin = :binary.encode_unsigned(n, :big)
    <<first::8, rest::binary>> = bin
    byte_bit_length(first) + byte_size(rest) * 8
  end

  defp byte_bit_length(b) when b >= 128, do: 8
  defp byte_bit_length(b) when b >= 64, do: 7
  defp byte_bit_length(b) when b >= 32, do: 6
  defp byte_bit_length(b) when b >= 16, do: 5
  defp byte_bit_length(b) when b >= 8, do: 4
  defp byte_bit_length(b) when b >= 4, do: 3
  defp byte_bit_length(b) when b >= 2, do: 2
  defp byte_bit_length(1), do: 1
  defp byte_bit_length(0), do: 0

  defp size_list([], acc), do: acc
  defp size_list([h | t], acc), do: size_list(t, acc + size(h))

  defp size_map([], acc), do: acc
  defp size_map([{k, v} | t], acc), do: size_map(t, acc + size(k) + size(v))

  defp node_count_list([], acc), do: acc
  defp node_count_list([h | t], acc), do: node_count_list(t, acc + node_count(h))

  defp node_count_map([], acc), do: acc

  defp node_count_map([{k, v} | t], acc),
    do: node_count_map(t, acc + node_count(k) + node_count(v))

  defp from_annotated(%Annotated{
         term: {:tag, 2, %Annotated{term: inner}},
         raw: <<0xC2, _::binary>>
       }) do
    with {:ok, bytes} <- decode_bounded_bytes(inner) do
      {:ok, {:i, :binary.decode_unsigned(bytes, :big)}}
    end
  end

  defp from_annotated(%Annotated{term: {:tag, 2, _}}), do: {:error, :non_minimal_bignum_tag}

  defp from_annotated(%Annotated{
         term: {:tag, 3, %Annotated{term: inner}},
         raw: <<0xC3, _::binary>>
       }) do
    with {:ok, bytes} <- decode_bounded_bytes(inner) do
      {:ok, {:i, -1 - :binary.decode_unsigned(bytes, :big)}}
    end
  end

  defp from_annotated(%Annotated{term: {:tag, 3, _}}), do: {:error, :non_minimal_bignum_tag}

  defp from_annotated(%Annotated{term: term}), do: from_term(term)

  defp from_term({:uint, n}), do: {:ok, {:i, n}}
  defp from_term({:nint, n}), do: {:ok, {:i, n}}

  defp from_term({:bytes, bin}) do
    if byte_size(bin) <= @max_chunk_bytes do
      {:ok, {:b, bin}}
    else
      {:error, :bytestring_chunk_too_long}
    end
  end

  defp from_term({:bytes_indef, chunks}) do
    if Enum.all?(chunks, fn chunk -> byte_size(chunk) <= @max_chunk_bytes end) do
      {:ok, {:b, IO.iodata_to_binary(chunks)}}
    else
      {:error, :bytestring_chunk_too_long}
    end
  end

  defp from_term({:array, items}), do: decode_list(items)
  defp from_term({:array_indef, items}), do: decode_list(items)

  defp from_term({:map, pairs}), do: decode_map(pairs)
  defp from_term({:map_indef, pairs}), do: decode_map(pairs)

  defp from_term({:tag, 2, %Annotated{term: inner}}) do
    with {:ok, bytes} <- decode_bounded_bytes(inner) do
      {:ok, {:i, :binary.decode_unsigned(bytes, :big)}}
    end
  end

  defp from_term({:tag, 3, %Annotated{term: inner}}) do
    with {:ok, bytes} <- decode_bounded_bytes(inner) do
      {:ok, {:i, -1 - :binary.decode_unsigned(bytes, :big)}}
    end
  end

  defp from_term({:tag, tag, %Annotated{term: inner}}) when tag in 121..127 do
    with {:ok, fields} <- decode_constr_fields(inner) do
      {:ok, {:constr, tag - 121, fields}}
    end
  end

  defp from_term({:tag, tag, %Annotated{term: inner}}) when tag in 1280..1400 do
    with {:ok, fields} <- decode_constr_fields(inner) do
      {:ok, {:constr, tag - 1280 + 7, fields}}
    end
  end

  defp from_term({:tag, 102, %Annotated{term: {arr_kind, [disc_ann, fields_ann]}}})
       when arr_kind in [:array, :array_indef] do
    with {:ok, disc} <- decode_u64(disc_ann),
         {:ok, fields} <- decode_constr_fields(fields_ann.term) do
      {:ok, {:constr, disc, fields}}
    end
  end

  defp from_term(_), do: {:error, :invalid_plutus_data}

  defp decode_u64(%Annotated{term: {:uint, n}}) when n >= 0 and n <= @max_uint64, do: {:ok, n}
  defp decode_u64(_), do: {:error, :invalid_constr_tag}

  defp decode_bounded_bytes({:bytes, bin}) do
    if byte_size(bin) <= @max_chunk_bytes do
      {:ok, bin}
    else
      {:error, :bytestring_chunk_too_long}
    end
  end

  defp decode_bounded_bytes({:bytes_indef, chunks}) do
    if Enum.all?(chunks, fn chunk -> byte_size(chunk) <= @max_chunk_bytes end) do
      {:ok, IO.iodata_to_binary(chunks)}
    else
      {:error, :bytestring_chunk_too_long}
    end
  end

  defp decode_bounded_bytes(_), do: {:error, :invalid_bignum_payload}

  defp decode_constr_fields({:array, items}), do: decode_data_items(items, [])
  defp decode_constr_fields({:array_indef, items}), do: decode_data_items(items, [])
  defp decode_constr_fields(_), do: {:error, :invalid_constr_fields}

  defp decode_list(items) do
    with {:ok, decoded} <- decode_data_items(items, []) do
      {:ok, {:list, decoded}}
    end
  end

  defp decode_data_items([], acc), do: {:ok, Enum.reverse(acc)}

  defp decode_data_items([item | rest], acc) do
    with {:ok, decoded} <- from_annotated(item) do
      decode_data_items(rest, [decoded | acc])
    end
  end

  defp decode_map(pairs) do
    decode_map_pairs(pairs, [])
  end

  defp decode_map_pairs([], acc), do: {:ok, {:map, Enum.reverse(acc)}}

  defp decode_map_pairs([{k, v} | rest], acc) do
    with {:ok, dk} <- from_annotated(k),
         {:ok, dv} <- from_annotated(v) do
      decode_map_pairs(rest, [{dk, dv} | acc])
    end
  end

  defp to_cbor_term({:i, n}) when is_integer(n) and n >= 0 and n <= @max_uint64 do
    {:uint, n}
  end

  defp to_cbor_term({:i, n}) when is_integer(n) and n > @max_uint64 do
    bytes = :binary.encode_unsigned(n, :big)
    {:tag, 2, chunk_bytestring(bytes)}
  end

  defp to_cbor_term({:i, n}) when is_integer(n) and n < 0 and -1 - n <= @max_uint64 do
    {:nint, n}
  end

  defp to_cbor_term({:i, n}) when is_integer(n) and n < 0 do
    bytes = :binary.encode_unsigned(-1 - n, :big)
    {:tag, 3, chunk_bytestring(bytes)}
  end

  defp to_cbor_term({:b, bin}) when is_binary(bin) do
    chunk_bytestring(bin)
  end

  defp to_cbor_term({:list, []}) do
    {:array, []}
  end

  defp to_cbor_term({:list, items}) when is_list(items) do
    {:array_indef, Enum.map(items, &to_cbor_term/1)}
  end

  defp to_cbor_term({:map, pairs}) when is_list(pairs) do
    {:map, Enum.map(pairs, fn {k, v} -> {to_cbor_term(k), to_cbor_term(v)} end)}
  end

  defp to_cbor_term({:constr, tag, fields})
       when is_integer(tag) and is_list(fields) do
    encoded_fields =
      case fields do
        [] -> {:array, []}
        _ -> {:array_indef, Enum.map(fields, &to_cbor_term/1)}
      end

    cond do
      tag >= 0 and tag < 7 ->
        {:tag, 121 + tag, encoded_fields}

      tag >= 7 and tag <= 127 ->
        {:tag, 1280 + (tag - 7), encoded_fields}

      true ->
        {:tag, 102, {:array, [{:int, tag}, encoded_fields]}}
    end
  end

  defp to_cbor_term({:constr, _tag, _fields}) do
    throw({:encode_error, :constr_tag_out_of_bounds})
  end

  defp chunk_bytestring(bin) when byte_size(bin) <= @max_chunk_bytes do
    {:bytes, bin}
  end

  defp chunk_bytestring(bin) do
    {:bytes_indef, split_chunks(bin, [])}
  end

  defp split_chunks(<<>>, acc), do: Enum.reverse(acc)

  defp split_chunks(<<chunk::binary-size(@max_chunk_bytes), rest::binary>>, acc) do
    split_chunks(rest, [chunk | acc])
  end

  defp split_chunks(rest, acc) do
    Enum.reverse([rest | acc])
  end
end
