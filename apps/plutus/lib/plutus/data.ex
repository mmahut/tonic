defmodule Plutus.Data do
  import Bitwise

  @max_uint64 18_446_744_073_709_551_615
  @max_chunk_bytes 64
  @max_depth Cbor.block_max_depth()

  @pos_int_data for(i <- 0..23, do: {:i, i}) |> List.to_tuple()
  @neg_int_data for(i <- 0..23, do: {:i, -1 - i}) |> List.to_tuple()
  @empty_bytes {:b, <<>>}
  @empty_list {:list, []}
  @empty_map {:map, []}
  @empty_constrs for(i <- 0..6, do: {:constr, i, []}) |> List.to_tuple()

  defmacrop finish_cbor_cont(val, rest, depth, stack) do
    quote do
      case reduce_cbor(unquote(val), unquote(depth), unquote(stack)) do
        {:done, root} ->
          {root, unquote(rest)}

        {:next, d2, s2} ->
          decode_cbor_k(unquote(rest), d2, s2)

        {:indef_list, rev, d2, s2} ->
          decode_indef_list_k(unquote(rest), d2, rev, s2)

        {:indef_map, pairs, d2, s2} ->
          decode_indef_map_k(unquote(rest), d2, pairs, s2)

        {:indef_constr, tag, rev, d2, s2} ->
          decode_indef_constr_k(unquote(rest), d2, tag, rev, s2)

        {:indef_constr3, tag, rev, d2, s2} ->
          decode_indef_constr3_k(unquote(rest), d2, tag, rev, s2)

        {:expect_ff, v2, d2, s2} ->
          decode_tag102_ff_k(unquote(rest), d2, v2, s2)
      end
    end
  end

  defmacrop finish_cbor(val, rest, depth, stack) do
    quote do
      v = unquote(val)

      case unquote(stack) do
        [] ->
          {v, unquote(rest)}

        {:list, 1, [], s} ->
          finish_cbor_cont({:list, [v]}, unquote(rest), unquote(depth) + 1, s)

        {:list, 1, [a], s} ->
          finish_cbor_cont({:list, [a, v]}, unquote(rest), unquote(depth) + 1, s)

        {:list, 1, [b, a], s} ->
          finish_cbor_cont({:list, [a, b, v]}, unquote(rest), unquote(depth) + 1, s)

        {:list, 1, rev, s} ->
          finish_cbor_cont(
            {:list, :lists.reverse(rev, [v])},
            unquote(rest),
            unquote(depth) + 1,
            s
          )

        {:list, rem, rev, s} ->
          decode_cbor_k(
            unquote(rest),
            unquote(depth),
            {:list, rem - 1, [v | rev], s}
          )

        {:indef_list, rev, s} ->
          decode_indef_list_k(unquote(rest), unquote(depth), [v | rev], s)

        {:map1_k, s} ->
          decode_cbor_k(unquote(rest), unquote(depth), {:map1_v, v, s})

        {:map1_v, k, s} ->
          finish_cbor_cont({:map, [{k, v}]}, unquote(rest), unquote(depth) + 1, s)

        {:map_k, rem, rev, s} ->
          decode_cbor_k(unquote(rest), unquote(depth), {:map_v, rem, v, rev, s})

        {:map_v, 1, k, [], s} ->
          finish_cbor_cont({:map, [{k, v}]}, unquote(rest), unquote(depth) + 1, s)

        {:map_v, 1, k, [p1], s} ->
          finish_cbor_cont({:map, [p1, {k, v}]}, unquote(rest), unquote(depth) + 1, s)

        {:map_v, 1, k, rev, s} ->
          finish_cbor_cont(
            {:map, :lists.reverse(rev, [{k, v}])},
            unquote(rest),
            unquote(depth) + 1,
            s
          )

        {:map_v, rem, k, rev, s} ->
          decode_cbor_k(
            unquote(rest),
            unquote(depth),
            {:map_k, rem - 1, [{k, v} | rev], s}
          )

        {:indef_map_k, rev, s} ->
          decode_cbor_k(unquote(rest), unquote(depth), {:indef_map_v, v, rev, s})

        {:indef_map_v, k, rev, s} ->
          decode_indef_map_k(unquote(rest), unquote(depth), [{k, v} | rev], s)

        {:constr, tag, 1, [], s} ->
          finish_cbor_cont({:constr, tag, [v]}, unquote(rest), unquote(depth) + 2, s)

        {:constr, tag, 1, [a], s} ->
          finish_cbor_cont({:constr, tag, [a, v]}, unquote(rest), unquote(depth) + 2, s)

        {:constr, tag, 1, [b, a], s} ->
          finish_cbor_cont({:constr, tag, [a, b, v]}, unquote(rest), unquote(depth) + 2, s)

        {:constr, tag, 1, rev, s} ->
          finish_cbor_cont(
            {:constr, tag, :lists.reverse(rev, [v])},
            unquote(rest),
            unquote(depth) + 2,
            s
          )

        {:constr, tag, rem, rev, s} ->
          decode_cbor_k(
            unquote(rest),
            unquote(depth),
            {:constr, tag, rem - 1, [v | rev], s}
          )

        {:indef_constr, tag, rev, s} ->
          decode_indef_constr_k(unquote(rest), unquote(depth), tag, [v | rev], s)

        {:constr3, tag, 1, rev, s} ->
          finish_cbor_cont(
            {:constr, tag, :lists.reverse(rev, [v])},
            unquote(rest),
            unquote(depth) + 3,
            s
          )

        {:constr3, tag, rem, rev, s} ->
          decode_cbor_k(
            unquote(rest),
            unquote(depth),
            {:constr3, tag, rem - 1, [v | rev], s}
          )

        {:indef_constr3, tag, rev, s} ->
          decode_indef_constr3_k(unquote(rest), unquote(depth), tag, [v | rev], s)

        [:expect_ff | s] ->
          decode_tag102_ff_k(unquote(rest), unquote(depth), v, s)
      end
    end
  end

  def from_cbor(binary) when is_binary(binary) do
    {data, rest} = decode_cbor_k(binary, @max_depth, [])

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

  def size({:i, n})
      when is_integer(n) and n > -576_460_752_303_423_488 and n < 576_460_752_303_423_488,
      do: 5

  def size({:i, n}), do: 4 + integer_size(n)
  def size({:b, <<>>}), do: 5
  def size({:b, bin}), do: 5 + bsr(byte_size(bin) - 1, 3)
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
    bsr(byte_size(bin) - 1, 3) + 1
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

  defp decode_cbor_k(<<>>, _depth, _stack) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_cbor_k(<<0::3, v::5, rest::binary>>, depth, stack) when v < 24 do
    finish_cbor(elem(@pos_int_data, v), rest, depth, stack)
  end

  defp decode_cbor_k(<<0x18, v::8, rest::binary>>, depth, stack) do
    finish_cbor({:i, v}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0x19, v::16, rest::binary>>, depth, stack) do
    finish_cbor({:i, v}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0x1A, v::32, rest::binary>>, depth, stack) do
    finish_cbor({:i, v}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0x1B, v::64, rest::binary>>, depth, stack) do
    finish_cbor({:i, v}, rest, depth, stack)
  end

  defp decode_cbor_k(<<1::3, v::5, rest::binary>>, depth, stack) when v < 24 do
    finish_cbor(elem(@neg_int_data, v), rest, depth, stack)
  end

  defp decode_cbor_k(<<0x38, v::8, rest::binary>>, depth, stack) do
    finish_cbor({:i, -1 - v}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0x39, v::16, rest::binary>>, depth, stack) do
    finish_cbor({:i, -1 - v}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0x3A, v::32, rest::binary>>, depth, stack) do
    finish_cbor({:i, -1 - v}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0x3B, v::64, rest::binary>>, depth, stack) do
    finish_cbor({:i, -1 - v}, rest, depth, stack)
  end

  defp decode_cbor_k(<<2::3, 0::5, rest::binary>>, depth, stack) do
    finish_cbor(@empty_bytes, rest, depth, stack)
  end

  defp decode_cbor_k(<<2::3, len::5, bytes::binary-size(len), rest::binary>>, depth, stack)
       when len < 24 do
    finish_cbor({:b, bytes}, rest, depth, stack)
  end

  defp decode_cbor_k(<<2::3, len::5, _rest::binary>>, _depth, _stack) when len < 24 do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_cbor_k(<<0x58, len::8, bytes::binary-size(len), rest::binary>>, depth, stack)
       when len <= @max_chunk_bytes do
    finish_cbor({:b, bytes}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0x58, len::8, rest::binary>>, _depth, _stack) do
    if byte_size(rest) < len do
      throw({:data_cbor_error, :unexpected_eof})
    else
      throw({:data_cbor_error, :bytestring_chunk_too_long})
    end
  end

  defp decode_cbor_k(<<0x59, len::16, rest::binary>>, depth, stack) do
    {bytes, rest2} = take_bounded_bytes(rest, len)
    finish_cbor({:b, bytes}, rest2, depth, stack)
  end

  defp decode_cbor_k(<<0x5A, len::32, rest::binary>>, depth, stack) do
    {bytes, rest2} = take_bounded_bytes(rest, len)
    finish_cbor({:b, bytes}, rest2, depth, stack)
  end

  defp decode_cbor_k(<<0x5B, len::64, rest::binary>>, depth, stack) do
    {bytes, rest2} = take_bounded_bytes(rest, len)
    finish_cbor({:b, bytes}, rest2, depth, stack)
  end

  defp decode_cbor_k(<<0x5F, rest::binary>>, depth, stack) do
    {bytes, rest2} = decode_indef_bytes(rest, [])
    finish_cbor({:b, bytes}, rest2, depth, stack)
  end

  defp decode_cbor_k(<<0x80, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    finish_cbor(@empty_list, rest, depth, stack)
  end

  defp decode_cbor_k(<<4::3, len::5, rest::binary>>, depth, stack) when len < 24 do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_cbor_k(rest, depth - 1, {:list, len, [], stack})
  end

  defp decode_cbor_k(<<0x98, len::8, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_cbor_list(rest, len, depth - 1, stack)
  end

  defp decode_cbor_k(<<0x99, len::16, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_cbor_list(rest, len, depth - 1, stack)
  end

  defp decode_cbor_k(<<0x9A, len::32, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_cbor_list(rest, len, depth - 1, stack)
  end

  defp decode_cbor_k(<<0x9B, len::64, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_cbor_list(rest, len, depth - 1, stack)
  end

  defp decode_cbor_k(<<0x9F, 0xFF, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    finish_cbor(@empty_list, rest, depth, stack)
  end

  defp decode_cbor_k(<<0x9F, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_cbor_k(rest, depth - 1, {:indef_list, [], stack})
  end

  defp decode_cbor_k(<<0xA0, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    finish_cbor(@empty_map, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xA1, 0x40, 0::3, v::5, rest::binary>>, depth, stack)
       when v < 24 and depth > 0 do
    finish_cbor({:map, [{@empty_bytes, elem(@pos_int_data, v)}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xA1, 0x40, 0x1A, v::32, rest::binary>>, depth, stack) when depth > 0 do
    finish_cbor({:map, [{@empty_bytes, {:i, v}}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xA1, 0x40, 0x1B, v::64, rest::binary>>, depth, stack) when depth > 0 do
    finish_cbor({:map, [{@empty_bytes, {:i, v}}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xA1, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_cbor_k(rest, depth - 1, {:map1_k, stack})
  end

  defp decode_cbor_k(<<5::3, len::5, rest::binary>>, depth, stack) when len < 24 do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_cbor_k(rest, depth - 1, {:map_k, len, [], stack})
  end

  defp decode_cbor_k(<<0xB8, len::8, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_cbor_map(rest, len, depth - 1, stack)
  end

  defp decode_cbor_k(<<0xB9, len::16, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_cbor_map(rest, len, depth - 1, stack)
  end

  defp decode_cbor_k(<<0xBA, len::32, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_cbor_map(rest, len, depth - 1, stack)
  end

  defp decode_cbor_k(<<0xBB, len::64, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_cbor_map(rest, len, depth - 1, stack)
  end

  defp decode_cbor_k(<<0xBF, 0xFF, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    finish_cbor(@empty_map, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xBF, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_cbor_k(rest, depth - 1, {:indef_map_k, [], stack})
  end

  defp decode_cbor_k(<<0xC2, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    {bytes, rest2} = decode_cbor_bignum_bytes(rest)
    finish_cbor({:i, :binary.decode_unsigned(bytes, :big)}, rest2, depth, stack)
  end

  defp decode_cbor_k(<<0xC3, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    {bytes, rest2} = decode_cbor_bignum_bytes(rest)
    finish_cbor({:i, -1 - :binary.decode_unsigned(bytes, :big)}, rest2, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x80, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and depth >= 2 do
    finish_cbor(elem(@empty_constrs, t - 121), rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x9F, 0xFF, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and depth >= 2 do
    finish_cbor(elem(@empty_constrs, t - 121), rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x9F, 0::3, v::5, 0xFF, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and v < 24 and depth >= 2 do
    finish_cbor({:constr, t - 121, [elem(@pos_int_data, v)]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x9F, 0x18, v::8, 0xFF, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and depth >= 2 do
    finish_cbor({:constr, t - 121, [{:i, v}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x9F, 0x19, v::16, 0xFF, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and depth >= 2 do
    finish_cbor({:constr, t - 121, [{:i, v}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x9F, 0x1A, v::32, 0xFF, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and depth >= 2 do
    finish_cbor({:constr, t - 121, [{:i, v}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x9F, 0x1B, v::64, 0xFF, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and depth >= 2 do
    finish_cbor({:constr, t - 121, [{:i, v}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x9F, 2::3, 0::5, 0xFF, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and depth >= 2 do
    finish_cbor({:constr, t - 121, [@empty_bytes]}, rest, depth, stack)
  end

  defp decode_cbor_k(
         <<0xD8, t::8, 0x9F, 2::3, len::5, bytes::binary-size(len), 0xFF, rest::binary>>,
         depth,
         stack
       )
       when t >= 121 and t <= 127 and len < 24 and depth >= 2 do
    finish_cbor({:constr, t - 121, [{:b, bytes}]}, rest, depth, stack)
  end

  defp decode_cbor_k(
         <<0xD8, t::8, 0x9F, 0x58, len::8, bytes::binary-size(len), 0xFF, rest::binary>>,
         depth,
         stack
       )
       when t >= 121 and t <= 127 and len <= @max_chunk_bytes and depth >= 2 do
    finish_cbor({:constr, t - 121, [{:b, bytes}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x9F, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and depth >= 2 do
    decode_cbor_k(rest, depth - 2, {:indef_constr, t - 121, [], stack})
  end

  defp decode_cbor_k(<<0xD8, t::8, 0x81, 0::3, v::5, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and v < 24 and depth >= 2 do
    finish_cbor({:constr, t - 121, [elem(@pos_int_data, v)]}, rest, depth, stack)
  end

  defp decode_cbor_k(
         <<0xD8, t::8, 0x81, 2::3, len::5, bytes::binary-size(len), rest::binary>>,
         depth,
         stack
       )
       when t >= 121 and t <= 127 and len < 24 and depth >= 2 do
    finish_cbor({:constr, t - 121, [{:b, bytes}]}, rest, depth, stack)
  end

  defp decode_cbor_k(
         <<0xD8, t::8, 0x81, 0x58, len::8, bytes::binary-size(len), rest::binary>>,
         depth,
         stack
       )
       when t >= 121 and t <= 127 and len <= @max_chunk_bytes and depth >= 2 do
    finish_cbor({:constr, t - 121, [{:b, bytes}]}, rest, depth, stack)
  end

  defp decode_cbor_k(<<0xD8, t::8, 4::3, len::5, rest::binary>>, depth, stack)
       when t >= 121 and t <= 127 and len > 0 and len < 24 and depth >= 2 do
    decode_cbor_k(rest, depth - 2, {:constr, t - 121, len, [], stack})
  end

  defp decode_cbor_k(<<0xD8, t::8, rest::binary>>, depth, stack) when t in 121..127 do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_constr_arr_k(rest, depth - 1, t - 121, stack)
  end

  defp decode_cbor_k(<<0xD9, t::16, rest::binary>>, depth, stack) when t in 1280..1400 do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_constr_arr_k(rest, depth - 1, t - 1280 + 7, stack)
  end

  defp decode_cbor_k(<<0xD8, 102, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_tag102_k(rest, depth - 1, stack)
  end

  defp decode_cbor_k(<<6::3, ai::5, _rest::binary>>, depth, _stack) when ai < 24 do
    if depth < 1 do
      throw({:data_cbor_error, :max_depth_exceeded})
    end

    if ai in [2, 3] do
      throw({:data_cbor_error, :non_minimal_bignum_tag})
    else
      throw({:data_cbor_error, :invalid_plutus_data})
    end
  end

  defp decode_cbor_k(<<6::3, ai::5, rest::binary>>, depth, stack) when ai in 24..27 do
    {tag, rest2} = decode_tag_arg(ai, rest)

    cond do
      tag in [2, 3] ->
        if depth < 1 do
          throw({:data_cbor_error, :max_depth_exceeded})
        else
          throw({:data_cbor_error, :non_minimal_bignum_tag})
        end

      tag in 121..127 ->
        if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
        decode_constr_arr_k(rest2, depth - 1, tag - 121, stack)

      tag in 1280..1400 ->
        if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
        decode_constr_arr_k(rest2, depth - 1, tag - 1280 + 7, stack)

      tag == 102 ->
        if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
        decode_tag102_k(rest2, depth - 1, stack)

      true ->
        if depth < 1 do
          throw({:data_cbor_error, :max_depth_exceeded})
        else
          throw({:data_cbor_error, :invalid_plutus_data})
        end
    end
  end

  defp decode_cbor_k(<<major::3, ai::5, _rest::binary>>, _depth, _stack)
       when major in [0, 1, 2, 4, 5, 6] and ai in [24, 25, 26, 27] do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_cbor_k(<<major::3, ai::5, _rest::binary>>, _depth, _stack) when major <= 7 do
    if ai >= 28 and ai <= 30 do
      throw({:data_cbor_error, {:invalid_additional_info, ai}})
    else
      throw({:data_cbor_error, :invalid_plutus_data})
    end
  end

  defp start_cbor_list(rest, 0, list_depth, stack) do
    finish_cbor(@empty_list, rest, list_depth + 1, stack)
  end

  defp start_cbor_list(rest, len, list_depth, stack) do
    if byte_size(rest) < len do
      throw({:data_cbor_error, :unexpected_eof})
    end

    decode_cbor_k(rest, list_depth, {:list, len, [], stack})
  end

  defp start_cbor_map(rest, 0, map_depth, stack) do
    finish_cbor(@empty_map, rest, map_depth + 1, stack)
  end

  defp start_cbor_map(rest, len, map_depth, stack) do
    if byte_size(rest) < len * 2 do
      throw({:data_cbor_error, :unexpected_eof})
    end

    decode_cbor_k(rest, map_depth, {:map_k, len, [], stack})
  end

  defp decode_indef_list_k(<<0xFF, rest::binary>>, depth, rev, stack) do
    items =
      case rev do
        [a] -> [a]
        [b, a] -> [a, b]
        [c, b, a] -> [a, b, c]
        [d, c, b, a] -> [a, b, c, d]
        _ -> :lists.reverse(rev)
      end

    finish_cbor({:list, items}, rest, depth + 1, stack)
  end

  defp decode_indef_list_k(<<>>, _depth, _rev, _stack) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_indef_list_k(rest, depth, rev, stack) do
    decode_cbor_k(rest, depth, {:indef_list, rev, stack})
  end

  defp decode_indef_map_k(<<0xFF, rest::binary>>, depth, rev, stack) do
    pairs =
      case rev do
        [a] -> [a]
        [b, a] -> [a, b]
        [c, b, a] -> [a, b, c]
        [d, c, b, a] -> [a, b, c, d]
        _ -> :lists.reverse(rev)
      end

    finish_cbor({:map, pairs}, rest, depth + 1, stack)
  end

  defp decode_indef_map_k(<<>>, _depth, _rev, _stack) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_indef_map_k(rest, depth, rev, stack) do
    decode_cbor_k(rest, depth, {:indef_map_k, rev, stack})
  end

  defp decode_indef_constr_k(<<0xFF, rest::binary>>, depth, tag, rev, stack) do
    fields =
      case rev do
        [] -> []
        [a] -> [a]
        [b, a] -> [a, b]
        [c, b, a] -> [a, b, c]
        [d, c, b, a] -> [a, b, c, d]
        [e, d, c, b, a] -> [a, b, c, d, e]
        _ -> :lists.reverse(rev)
      end

    finish_cbor({:constr, tag, fields}, rest, depth + 2, stack)
  end

  defp decode_indef_constr_k(<<>>, _depth, _tag, _rev, _stack) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_indef_constr_k(rest, depth, tag, rev, stack) do
    decode_cbor_k(rest, depth, {:indef_constr, tag, rev, stack})
  end

  defp decode_indef_constr3_k(<<0xFF, rest::binary>>, depth, tag, rev, stack) do
    fields =
      case rev do
        [] -> []
        [a] -> [a]
        [b, a] -> [a, b]
        [c, b, a] -> [a, b, c]
        [d, c, b, a] -> [a, b, c, d]
        _ -> :lists.reverse(rev)
      end

    finish_cbor({:constr, tag, fields}, rest, depth + 3, stack)
  end

  defp decode_indef_constr3_k(<<>>, _depth, _tag, _rev, _stack) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_indef_constr3_k(rest, depth, tag, rev, stack) do
    decode_cbor_k(rest, depth, {:indef_constr3, tag, rev, stack})
  end

  defp decode_tag102_ff_k(<<0xFF, rest::binary>>, depth, val, stack) do
    finish_cbor(val, rest, depth, stack)
  end

  defp decode_tag102_ff_k(<<>>, _depth, _val, _stack) do
    throw({:data_cbor_error, :unexpected_eof})
  end

  defp decode_tag102_ff_k(_rest, _depth, _val, _stack) do
    throw({:data_cbor_error, :invalid_plutus_data})
  end

  defp reduce_cbor(val, _depth, []), do: {:done, val}

  defp reduce_cbor(val, depth, {:list, 1, [], s}),
    do: reduce_cbor({:list, [val]}, depth + 1, s)

  defp reduce_cbor(val, depth, {:list, 1, [a], s}),
    do: reduce_cbor({:list, [a, val]}, depth + 1, s)

  defp reduce_cbor(val, depth, {:list, 1, [b, a], s}),
    do: reduce_cbor({:list, [a, b, val]}, depth + 1, s)

  defp reduce_cbor(val, depth, {:list, 1, rev, s}),
    do: reduce_cbor({:list, :lists.reverse(rev, [val])}, depth + 1, s)

  defp reduce_cbor(val, depth, {:list, rem, rev, s}),
    do: {:next, depth, {:list, rem - 1, [val | rev], s}}

  defp reduce_cbor(val, depth, {:indef_list, rev, s}),
    do: {:indef_list, [val | rev], depth, s}

  defp reduce_cbor(val, depth, {:map1_k, s}),
    do: {:next, depth, {:map1_v, val, s}}

  defp reduce_cbor(val, depth, {:map1_v, k, s}),
    do: reduce_cbor({:map, [{k, val}]}, depth + 1, s)

  defp reduce_cbor(val, depth, {:map_k, rem, rev, s}),
    do: {:next, depth, {:map_v, rem, val, rev, s}}

  defp reduce_cbor(val, depth, {:map_v, 1, k, [], s}),
    do: reduce_cbor({:map, [{k, val}]}, depth + 1, s)

  defp reduce_cbor(val, depth, {:map_v, 1, k, [p1], s}),
    do: reduce_cbor({:map, [p1, {k, val}]}, depth + 1, s)

  defp reduce_cbor(val, depth, {:map_v, 1, k, rev, s}),
    do: reduce_cbor({:map, :lists.reverse(rev, [{k, val}])}, depth + 1, s)

  defp reduce_cbor(val, depth, {:map_v, rem, k, rev, s}),
    do: {:next, depth, {:map_k, rem - 1, [{k, val} | rev], s}}

  defp reduce_cbor(val, depth, {:indef_map_k, rev, s}),
    do: {:next, depth, {:indef_map_v, val, rev, s}}

  defp reduce_cbor(val, depth, {:indef_map_v, k, rev, s}),
    do: {:indef_map, [{k, val} | rev], depth, s}

  defp reduce_cbor(val, depth, {:constr, tag, 1, [], s}),
    do: reduce_cbor({:constr, tag, [val]}, depth + 2, s)

  defp reduce_cbor(val, depth, {:constr, tag, 1, [a], s}),
    do: reduce_cbor({:constr, tag, [a, val]}, depth + 2, s)

  defp reduce_cbor(val, depth, {:constr, tag, 1, [b, a], s}),
    do: reduce_cbor({:constr, tag, [a, b, val]}, depth + 2, s)

  defp reduce_cbor(val, depth, {:constr, tag, 1, rev, s}),
    do: reduce_cbor({:constr, tag, :lists.reverse(rev, [val])}, depth + 2, s)

  defp reduce_cbor(val, depth, {:constr, tag, rem, rev, s}),
    do: {:next, depth, {:constr, tag, rem - 1, [val | rev], s}}

  defp reduce_cbor(val, depth, {:indef_constr, tag, rev, s}),
    do: {:indef_constr, tag, [val | rev], depth, s}

  defp reduce_cbor(val, depth, {:constr3, tag, 1, rev, s}),
    do: reduce_cbor({:constr, tag, :lists.reverse(rev, [val])}, depth + 3, s)

  defp reduce_cbor(val, depth, {:constr3, tag, rem, rev, s}),
    do: {:next, depth, {:constr3, tag, rem - 1, [val | rev], s}}

  defp reduce_cbor(val, depth, {:indef_constr3, tag, rev, s}),
    do: {:indef_constr3, tag, [val | rev], depth, s}

  defp reduce_cbor(val, depth, [:expect_ff | s]),
    do: {:expect_ff, val, depth, s}

  defp decode_constr_arr_k(<<4::3, len::5, rest::binary>>, depth, tag, stack) when len < 24 do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr, stack)
  end

  defp decode_constr_arr_k(<<0x98, len::8, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr, stack)
  end

  defp decode_constr_arr_k(<<0x99, len::16, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr, stack)
  end

  defp decode_constr_arr_k(<<0x9A, len::32, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr, stack)
  end

  defp decode_constr_arr_k(<<0x9B, len::64, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr, stack)
  end

  defp decode_constr_arr_k(<<0x9F, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_indef_constr_k(rest, depth - 1, tag, [], stack)
  end

  defp decode_constr_arr_k(<<>>, _depth, _tag, _stack),
    do: throw({:data_cbor_error, :unexpected_eof})

  defp decode_constr_arr_k(_, _depth, _tag, _stack),
    do: throw({:data_cbor_error, :invalid_constr_fields})

  defp start_constr_items(rest, 0, item_depth, tag, :constr, stack) do
    finish_cbor({:constr, tag, []}, rest, item_depth + 2, stack)
  end

  defp start_constr_items(rest, 0, item_depth, tag, :constr3, stack) do
    finish_cbor({:constr, tag, []}, rest, item_depth + 3, stack)
  end

  defp start_constr_items(rest, len, item_depth, tag, kind, stack) do
    if len < 24 do
      decode_cbor_k(rest, item_depth, {kind, tag, len, [], stack})
    else
      if byte_size(rest) < len do
        throw({:data_cbor_error, :unexpected_eof})
      end

      decode_cbor_k(rest, item_depth, {kind, tag, len, [], stack})
    end
  end

  defp decode_constr3_arr_k(<<4::3, len::5, rest::binary>>, depth, tag, stack) when len < 24 do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr3, stack)
  end

  defp decode_constr3_arr_k(<<0x98, len::8, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr3, stack)
  end

  defp decode_constr3_arr_k(<<0x99, len::16, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr3, stack)
  end

  defp decode_constr3_arr_k(<<0x9A, len::32, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr3, stack)
  end

  defp decode_constr3_arr_k(<<0x9B, len::64, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    start_constr_items(rest, len, depth - 1, tag, :constr3, stack)
  end

  defp decode_constr3_arr_k(<<0x9F, rest::binary>>, depth, tag, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    decode_indef_constr3_k(rest, depth - 1, tag, [], stack)
  end

  defp decode_constr3_arr_k(<<>>, _depth, _tag, _stack),
    do: throw({:data_cbor_error, :unexpected_eof})

  defp decode_constr3_arr_k(_, _depth, _tag, _stack),
    do: throw({:data_cbor_error, :invalid_constr_fields})

  defp decode_tag102_k(<<0x82, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    {disc, rest2} = decode_cbor_u64(rest)
    decode_constr3_arr_k(rest2, depth - 1, disc, stack)
  end

  defp decode_tag102_k(<<0x98, 2, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    {disc, rest2} = decode_cbor_u64(rest)
    decode_constr3_arr_k(rest2, depth - 1, disc, stack)
  end

  defp decode_tag102_k(<<0x99, 2::16, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    {disc, rest2} = decode_cbor_u64(rest)
    decode_constr3_arr_k(rest2, depth - 1, disc, stack)
  end

  defp decode_tag102_k(<<0x9A, 2::32, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    {disc, rest2} = decode_cbor_u64(rest)
    decode_constr3_arr_k(rest2, depth - 1, disc, stack)
  end

  defp decode_tag102_k(<<0x9B, 2::64, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    {disc, rest2} = decode_cbor_u64(rest)
    decode_constr3_arr_k(rest2, depth - 1, disc, stack)
  end

  defp decode_tag102_k(<<0x9F, rest::binary>>, depth, stack) do
    if depth < 1, do: throw({:data_cbor_error, :max_depth_exceeded})
    {disc, rest2} = decode_cbor_u64(rest)
    decode_constr3_arr_k(rest2, depth - 1, disc, [:expect_ff | stack])
  end

  defp decode_tag102_k(<<>>, _depth, _stack), do: throw({:data_cbor_error, :unexpected_eof})
  defp decode_tag102_k(_, _depth, _stack), do: throw({:data_cbor_error, :invalid_plutus_data})

  defp decode_tag_arg(24, <<v::8, rest::binary>>), do: {v, rest}
  defp decode_tag_arg(25, <<v::16, rest::binary>>), do: {v, rest}
  defp decode_tag_arg(26, <<v::32, rest::binary>>), do: {v, rest}
  defp decode_tag_arg(27, <<v::64, rest::binary>>), do: {v, rest}
  defp decode_tag_arg(_, _), do: throw({:data_cbor_error, :unexpected_eof})

  defp take_bounded_bytes(rest, len) do
    if len > @max_chunk_bytes do
      if byte_size(rest) < len do
        throw({:data_cbor_error, :unexpected_eof})
      else
        throw({:data_cbor_error, :bytestring_chunk_too_long})
      end
    end

    case rest do
      <<chunk::binary-size(len), rest2::binary>> -> {chunk, rest2}
      _ -> throw({:data_cbor_error, :unexpected_eof})
    end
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

  defp decode_cbor_bignum_bytes(<<2::3, len::5, rest::binary>>) when len < 24 do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x58, len::8, rest::binary>>) do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x59, len::16, rest::binary>>) do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x5A, len::32, rest::binary>>) do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x5B, len::64, rest::binary>>) do
    take_bounded_bytes(rest, len)
  end

  defp decode_cbor_bignum_bytes(<<0x5F, rest::binary>>) do
    decode_indef_bytes(rest, [])
  end

  defp decode_cbor_bignum_bytes(<<>>), do: throw({:data_cbor_error, :unexpected_eof})
  defp decode_cbor_bignum_bytes(_), do: throw({:data_cbor_error, :invalid_bignum_payload})

  defp decode_cbor_u64(<<0::3, v::5, rest::binary>>) when v < 24, do: {v, rest}
  defp decode_cbor_u64(<<0x18, v::8, rest::binary>>), do: {v, rest}
  defp decode_cbor_u64(<<0x19, v::16, rest::binary>>), do: {v, rest}
  defp decode_cbor_u64(<<0x1A, v::32, rest::binary>>), do: {v, rest}
  defp decode_cbor_u64(<<0x1B, v::64, rest::binary>>), do: {v, rest}
  defp decode_cbor_u64(<<>>), do: throw({:data_cbor_error, :unexpected_eof})
  defp decode_cbor_u64(_), do: throw({:data_cbor_error, :invalid_constr_tag})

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
