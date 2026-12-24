defmodule Plutus.Data do
  @max_uint64 18_446_744_073_709_551_615
  @max_chunk_bytes 64
  @max_depth Cbor.block_max_depth()

  def from_cbor(binary) when is_binary(binary) do
    {data, rest} = decode_cbor_data(binary, @max_depth)

    if rest == <<>> do
      {:ok, data}
    else
      {:error, {:trailing_bytes, byte_size(rest)}}
    end
  catch
    {:data_cbor_error, reason} -> {:error, reason}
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
      when is_integer(n) and n > -576_460_752_303_423_488 and n < 576_460_752_303_423_488 do
    1
  end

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

  defp decode_cbor_data(_bin, depth) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_data(<<>>, _depth) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_cbor_data(<<0::3, v::5, rest::binary>>, _depth) when v < 24 do
    {{:i, v}, rest}
  end

  defp decode_cbor_data(<<0x18, v::8, rest::binary>>, _depth), do: {{:i, v}, rest}
  defp decode_cbor_data(<<0x19, v::16, rest::binary>>, _depth), do: {{:i, v}, rest}
  defp decode_cbor_data(<<0x1A, v::32, rest::binary>>, _depth), do: {{:i, v}, rest}
  defp decode_cbor_data(<<0x1B, v::64, rest::binary>>, _depth), do: {{:i, v}, rest}

  defp decode_cbor_data(<<1::3, v::5, rest::binary>>, _depth) when v < 24 do
    {{:i, -1 - v}, rest}
  end

  defp decode_cbor_data(<<0x38, v::8, rest::binary>>, _depth), do: {{:i, -1 - v}, rest}
  defp decode_cbor_data(<<0x39, v::16, rest::binary>>, _depth), do: {{:i, -1 - v}, rest}
  defp decode_cbor_data(<<0x3A, v::32, rest::binary>>, _depth), do: {{:i, -1 - v}, rest}
  defp decode_cbor_data(<<0x3B, v::64, rest::binary>>, _depth), do: {{:i, -1 - v}, rest}

  defp decode_cbor_data(<<2::3, len::5, rest::binary>>, _depth) when len < 24 do
    {bytes, rest2} = take_bounded_bytes(rest, len)
    {{:b, bytes}, rest2}
  end

  defp decode_cbor_data(<<0x58, len::8, rest::binary>>, _depth) do
    {bytes, rest2} = take_bounded_bytes(rest, len)
    {{:b, bytes}, rest2}
  end

  defp decode_cbor_data(<<0x59, len::16, rest::binary>>, _depth) do
    {bytes, rest2} = take_bounded_bytes(rest, len)
    {{:b, bytes}, rest2}
  end

  defp decode_cbor_data(<<0x5A, len::32, rest::binary>>, _depth) do
    {bytes, rest2} = take_bounded_bytes(rest, len)
    {{:b, bytes}, rest2}
  end

  defp decode_cbor_data(<<0x5B, len::64, rest::binary>>, _depth) do
    {bytes, rest2} = take_bounded_bytes(rest, len)
    {{:b, bytes}, rest2}
  end

  defp decode_cbor_data(<<0x5F, rest::binary>>, _depth) do
    {bytes, rest2} = decode_indef_bytes(rest, [])
    {{:b, bytes}, rest2}
  end

  defp decode_cbor_data(<<4::3, len::5, rest::binary>>, depth) when len < 24 do
    {items, rest2} = decode_cbor_items(rest, len, depth - 1, [])
    {{:list, items}, rest2}
  end

  defp decode_cbor_data(<<0x98, len::8, rest::binary>>, depth) do
    {items, rest2} = decode_cbor_items(rest, len, depth - 1, [])
    {{:list, items}, rest2}
  end

  defp decode_cbor_data(<<0x99, len::16, rest::binary>>, depth) do
    {items, rest2} = decode_cbor_items(rest, len, depth - 1, [])
    {{:list, items}, rest2}
  end

  defp decode_cbor_data(<<0x9A, len::32, rest::binary>>, depth) do
    {items, rest2} = decode_cbor_items(rest, len, depth - 1, [])
    {{:list, items}, rest2}
  end

  defp decode_cbor_data(<<0x9B, len::64, rest::binary>>, depth) do
    {items, rest2} = decode_cbor_items(rest, len, depth - 1, [])
    {{:list, items}, rest2}
  end

  defp decode_cbor_data(<<0x9F, rest::binary>>, depth) do
    {items, rest2} = decode_cbor_indef_items(rest, depth - 1, [])
    {{:list, items}, rest2}
  end

  defp decode_cbor_data(<<5::3, len::5, rest::binary>>, depth) when len < 24 do
    {pairs, rest2} = decode_cbor_map_pairs(rest, len, depth - 1, [])
    {{:map, pairs}, rest2}
  end

  defp decode_cbor_data(<<0xB8, len::8, rest::binary>>, depth) do
    {pairs, rest2} = decode_cbor_map_pairs(rest, len, depth - 1, [])
    {{:map, pairs}, rest2}
  end

  defp decode_cbor_data(<<0xB9, len::16, rest::binary>>, depth) do
    {pairs, rest2} = decode_cbor_map_pairs(rest, len, depth - 1, [])
    {{:map, pairs}, rest2}
  end

  defp decode_cbor_data(<<0xBA, len::32, rest::binary>>, depth) do
    {pairs, rest2} = decode_cbor_map_pairs(rest, len, depth - 1, [])
    {{:map, pairs}, rest2}
  end

  defp decode_cbor_data(<<0xBB, len::64, rest::binary>>, depth) do
    {pairs, rest2} = decode_cbor_map_pairs(rest, len, depth - 1, [])
    {{:map, pairs}, rest2}
  end

  defp decode_cbor_data(<<0xBF, rest::binary>>, depth) do
    {pairs, rest2} = decode_cbor_indef_map_pairs(rest, depth - 1, [])
    {{:map, pairs}, rest2}
  end

  defp decode_cbor_data(<<0xC2, rest::binary>>, depth) do
    {bytes, rest2} = decode_cbor_bignum_bytes(rest, depth - 1)
    {{:i, :binary.decode_unsigned(bytes, :big)}, rest2}
  end

  defp decode_cbor_data(<<0xC3, rest::binary>>, depth) do
    {bytes, rest2} = decode_cbor_bignum_bytes(rest, depth - 1)
    {{:i, -1 - :binary.decode_unsigned(bytes, :big)}, rest2}
  end

  defp decode_cbor_data(<<0xD8, t::8, rest::binary>>, depth) when t in 121..127 do
    {fields, rest2} = decode_cbor_array_items(rest, depth - 1)
    {{:constr, t - 121, fields}, rest2}
  end

  defp decode_cbor_data(<<0xD9, t::16, rest::binary>>, depth) when t in 1280..1400 do
    {fields, rest2} = decode_cbor_array_items(rest, depth - 1)
    {{:constr, t - 1280 + 7, fields}, rest2}
  end

  defp decode_cbor_data(<<0xD8, 102, rest::binary>>, depth) do
    decode_cbor_tag102(rest, depth - 1)
  end

  defp decode_cbor_data(<<6::3, ai::5, rest::binary>>, depth) when ai < 28 do
    {tag, rest2} = decode_tag_arg(ai, rest)

    cond do
      tag in [2, 3] ->
        if depth - 1 < 0 do
          throw({:data_cbor_error, :max_depth_exceeded})
        else
          throw({:data_cbor_error, :non_minimal_bignum_tag})
        end

      tag in 121..127 ->
        {fields, rest3} = decode_cbor_array_items(rest2, depth - 1)
        {{:constr, tag - 121, fields}, rest3}

      tag in 1280..1400 ->
        {fields, rest3} = decode_cbor_array_items(rest2, depth - 1)
        {{:constr, tag - 1280 + 7, fields}, rest3}

      tag == 102 ->
        decode_cbor_tag102(rest2, depth - 1)

      true ->
        if depth - 1 < 0 do
          throw({:data_cbor_error, :max_depth_exceeded})
        else
          throw({:data_cbor_error, :invalid_plutus_data})
        end
    end
  end

  defp decode_cbor_data(<<major::3, ai::5, _rest::binary>>, _depth)
       when major in [0, 1, 2, 4, 5, 6] and ai in [24, 25, 26, 27] do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_cbor_data(<<major::3, ai::5, _rest::binary>>, _depth) when major <= 7 do
    if ai >= 28 and ai <= 30 do
      throw({:data_cbor_error, {:invalid_additional_info, ai}})
    else
      throw({:data_cbor_error, :invalid_plutus_data})
    end
  end

  defp decode_tag_arg(ai, rest) when ai < 24, do: {ai, rest}
  defp decode_tag_arg(24, <<v::8, rest::binary>>), do: {v, rest}
  defp decode_tag_arg(25, <<v::16, rest::binary>>), do: {v, rest}
  defp decode_tag_arg(26, <<v::32, rest::binary>>), do: {v, rest}
  defp decode_tag_arg(27, <<v::64, rest::binary>>), do: {v, rest}
  defp decode_tag_arg(_, _), do: throw({:data_cbor_error, :unexpected_eof})

  defp take_bounded_bytes(rest, len) do
    if byte_size(rest) < len do
      throw({:data_cbor_error, :unexpected_eof})
    end

    if len > @max_chunk_bytes do
      throw({:data_cbor_error, :bytestring_chunk_too_long})
    end

    <<chunk::binary-size(len), rest2::binary>> = rest
    {chunk, rest2}
  end

  defp decode_indef_bytes(<<0xFF, rest::binary>>, []), do: {<<>>, rest}
  defp decode_indef_bytes(<<0xFF, rest::binary>>, [single]), do: {single, rest}

  defp decode_indef_bytes(<<0xFF, rest::binary>>, acc) do
    {IO.iodata_to_binary(:lists.reverse(acc)), rest}
  end

  defp decode_indef_bytes(<<2::3, len::5, rest::binary>>, acc) when len < 24 do
    {chunk, rest2} = take_bounded_bytes(rest, len)
    decode_indef_bytes(rest2, [chunk | acc])
  end

  defp decode_indef_bytes(<<0x58, len::8, rest::binary>>, acc) do
    {chunk, rest2} = take_bounded_bytes(rest, len)
    decode_indef_bytes(rest2, [chunk | acc])
  end

  defp decode_indef_bytes(<<0x59, len::16, rest::binary>>, acc) do
    {chunk, rest2} = take_bounded_bytes(rest, len)
    decode_indef_bytes(rest2, [chunk | acc])
  end

  defp decode_indef_bytes(<<0x5A, len::32, rest::binary>>, acc) do
    {chunk, rest2} = take_bounded_bytes(rest, len)
    decode_indef_bytes(rest2, [chunk | acc])
  end

  defp decode_indef_bytes(<<0x5B, len::64, rest::binary>>, acc) do
    {chunk, rest2} = take_bounded_bytes(rest, len)
    decode_indef_bytes(rest2, [chunk | acc])
  end

  defp decode_indef_bytes(<<>>, _acc), do: throw({:data_cbor_error, :unexpected_eof})
  defp decode_indef_bytes(_, _acc), do: throw({:data_cbor_error, :invalid_indefinite_bytestring})

  defp decode_cbor_bignum_bytes(_rest, depth) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_bignum_bytes(<<2::3, len::5, rest::binary>>, _depth) when len < 24 do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x58, len::8, rest::binary>>, _depth) do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x59, len::16, rest::binary>>, _depth) do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x5A, len::32, rest::binary>>, _depth) do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x5B, len::64, rest::binary>>, _depth) do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x5F, rest::binary>>, _depth) do
    decode_indef_bytes(rest, [])
  end

  defp decode_cbor_bignum_bytes(<<>>, _depth), do: throw({:data_cbor_error, :unexpected_eof})
  defp decode_cbor_bignum_bytes(_, _depth), do: throw({:data_cbor_error, :invalid_bignum_payload})

  defp decode_cbor_items(_rest, _len, depth, _acc) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_items(rest, 0, _depth, acc), do: {:lists.reverse(acc), rest}

  defp decode_cbor_items(rest, len, depth, acc) do
    if byte_size(rest) < len do
      throw({:data_cbor_error, :unexpected_eof})
    end

    {item, rest2} = decode_cbor_data(rest, depth)
    decode_cbor_items(rest2, len - 1, depth, [item | acc])
  end

  defp decode_cbor_indef_items(_rest, depth, _acc) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_indef_items(<<0xFF, rest::binary>>, _depth, acc) do
    {:lists.reverse(acc), rest}
  end

  defp decode_cbor_indef_items(<<>>, _depth, _acc) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_cbor_indef_items(rest, depth, acc) do
    {item, rest2} = decode_cbor_data(rest, depth)
    decode_cbor_indef_items(rest2, depth, [item | acc])
  end

  defp decode_cbor_map_pairs(_rest, _len, depth, _acc) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_map_pairs(rest, 0, _depth, acc), do: {:lists.reverse(acc), rest}

  defp decode_cbor_map_pairs(rest, len, depth, acc) do
    if byte_size(rest) < len * 2 do
      throw({:data_cbor_error, :unexpected_eof})
    end

    {k, rest2} = decode_cbor_data(rest, depth)
    {v, rest3} = decode_cbor_data(rest2, depth)
    decode_cbor_map_pairs(rest3, len - 1, depth, [{k, v} | acc])
  end

  defp decode_cbor_indef_map_pairs(_rest, depth, _acc) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_indef_map_pairs(<<0xFF, rest::binary>>, _depth, acc) do
    {:lists.reverse(acc), rest}
  end

  defp decode_cbor_indef_map_pairs(<<>>, _depth, _acc) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_cbor_indef_map_pairs(rest, depth, acc) do
    {k, rest2} = decode_cbor_data(rest, depth)
    {v, rest3} = decode_cbor_data(rest2, depth)
    decode_cbor_indef_map_pairs(rest3, depth, [{k, v} | acc])
  end

  defp decode_cbor_array_items(_rest, depth) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_array_items(<<4::3, len::5, rest::binary>>, depth) when len < 24 do
    decode_cbor_items(rest, len, depth - 1, [])
  end

  defp decode_cbor_array_items(<<0x98, len::8, rest::binary>>, depth) do
    decode_cbor_items(rest, len, depth - 1, [])
  end

  defp decode_cbor_array_items(<<0x99, len::16, rest::binary>>, depth) do
    decode_cbor_items(rest, len, depth - 1, [])
  end

  defp decode_cbor_array_items(<<0x9A, len::32, rest::binary>>, depth) do
    decode_cbor_items(rest, len, depth - 1, [])
  end

  defp decode_cbor_array_items(<<0x9B, len::64, rest::binary>>, depth) do
    decode_cbor_items(rest, len, depth - 1, [])
  end

  defp decode_cbor_array_items(<<0x9F, rest::binary>>, depth) do
    decode_cbor_indef_items(rest, depth - 1, [])
  end

  defp decode_cbor_array_items(<<>>, _depth), do: throw({:data_cbor_error, :unexpected_eof})
  defp decode_cbor_array_items(_, _depth), do: throw({:data_cbor_error, :invalid_constr_fields})

  defp decode_cbor_tag102(_rest, depth) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_tag102(<<0x82, rest::binary>>, depth) do
    {disc, rest2} = decode_cbor_u64(rest, depth - 1)
    {fields, rest3} = decode_cbor_array_items(rest2, depth - 1)
    {{:constr, disc, fields}, rest3}
  end

  defp decode_cbor_tag102(<<0x98, 2, rest::binary>>, depth) do
    {disc, rest2} = decode_cbor_u64(rest, depth - 1)
    {fields, rest3} = decode_cbor_array_items(rest2, depth - 1)
    {{:constr, disc, fields}, rest3}
  end

  defp decode_cbor_tag102(<<0x99, 2::16, rest::binary>>, depth) do
    {disc, rest2} = decode_cbor_u64(rest, depth - 1)
    {fields, rest3} = decode_cbor_array_items(rest2, depth - 1)
    {{:constr, disc, fields}, rest3}
  end

  defp decode_cbor_tag102(<<0x9A, 2::32, rest::binary>>, depth) do
    {disc, rest2} = decode_cbor_u64(rest, depth - 1)
    {fields, rest3} = decode_cbor_array_items(rest2, depth - 1)
    {{:constr, disc, fields}, rest3}
  end

  defp decode_cbor_tag102(<<0x9B, 2::64, rest::binary>>, depth) do
    {disc, rest2} = decode_cbor_u64(rest, depth - 1)
    {fields, rest3} = decode_cbor_array_items(rest2, depth - 1)
    {{:constr, disc, fields}, rest3}
  end

  defp decode_cbor_tag102(<<0x9F, rest::binary>>, depth) do
    {disc, rest2} = decode_cbor_u64(rest, depth - 1)
    {fields, rest3} = decode_cbor_array_items(rest2, depth - 1)

    case rest3 do
      <<0xFF, rest4::binary>> -> {{:constr, disc, fields}, rest4}
      <<>> -> throw({:data_cbor_error, :unexpected_eof})
      _ -> throw({:data_cbor_error, :invalid_plutus_data})
    end
  end

  defp decode_cbor_tag102(<<>>, _depth), do: throw({:data_cbor_error, :unexpected_eof})
  defp decode_cbor_tag102(_, _depth), do: throw({:data_cbor_error, :invalid_plutus_data})

  defp decode_cbor_u64(_rest, depth) when depth < 0 do
    throw({:data_cbor_error, :max_depth_exceeded})
  end

  defp decode_cbor_u64(<<0::3, v::5, rest::binary>>, _depth) when v < 24, do: {v, rest}
  defp decode_cbor_u64(<<0x18, v::8, rest::binary>>, _depth), do: {v, rest}
  defp decode_cbor_u64(<<0x19, v::16, rest::binary>>, _depth), do: {v, rest}
  defp decode_cbor_u64(<<0x1A, v::32, rest::binary>>, _depth), do: {v, rest}
  defp decode_cbor_u64(<<0x1B, v::64, rest::binary>>, _depth), do: {v, rest}
  defp decode_cbor_u64(<<>>, _depth), do: throw({:data_cbor_error, :unexpected_eof})
  defp decode_cbor_u64(_, _depth), do: throw({:data_cbor_error, :invalid_constr_tag})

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
