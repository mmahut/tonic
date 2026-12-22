defmodule Plutus.Flat do
  import Bitwise

  alias Cbor.Annotated
  alias Plutus.{BuiltinInfo, Data, Value}

  @max_constr_fields_pv11 1024
  @max_type_header_tags_pv11 32
  @max_uint64 18_446_744_073_709_551_615

  def decode(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    plutus_version = Keyword.get(opts, :plutus_version, :v3)
    protocol_version = Keyword.get(opts, :protocol_version, 10)
    check_trailing = Keyword.get(opts, :check_trailing, true)
    check_builtins = Keyword.get(opts, :check_builtins, true)
    check_scope = Keyword.get(opts, :check_scope, true)

    with {:ok, major, bits} <- read_natural(binary),
         {:ok, minor, bits} <- read_natural(bits),
         {:ok, patch, bits} <- read_natural(bits) do
      ctx = %{
        version: {major, minor, patch},
        plutus_version: plutus_version,
        protocol_version: protocol_version,
        check_builtins: check_builtins,
        check_scope: check_scope
      }

      with {:ok, term, bits} <- decode_term(bits, ctx, 0),
           {:ok, rest} <- read_filler(bits) do
        if check_trailing and byte_size(rest) > 0 do
          {:error, {:trailing_bytes, byte_size(rest)}}
        else
          {:ok, {:program, {major, minor, patch}, term}}
        end
      end
    end
  end

  def unwrap_cbor(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    plutus_version = Keyword.get(opts, :plutus_version, :v3)

    decoded =
      if plutus_version in [:v1, :v2] do
        case Cbor.decode_prefix(binary) do
          {:ok, ann, _rest} -> {:ok, ann}
          {:error, _} = err -> err
        end
      else
        Cbor.decode(binary)
      end

    case decoded do
      {:ok, %Annotated{term: {:bytes, flat_bytes}}} ->
        {:ok, flat_bytes}

      {:ok, _} ->
        {:error, :expected_cbor_bytestring}

      {:error, _} = err ->
        err
    end
  end

  def decode_turbo(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    with {:ok, flat_bytes} <- unwrap_cbor(binary, opts) do
      decode(flat_bytes, opts)
    end
  end

  def encode({:program, {major, minor, patch}, term}) do
    bits =
      <<>>
      |> write_word(major)
      |> write_word(minor)
      |> write_word(patch)
      |> encode_term(term)
      |> write_filler()

    {:ok, bits}
  catch
    {:encode_error, reason} -> {:error, reason}
  end

  defp decode_term(<<0::4, rest::bitstring>>, ctx, depth) do
    with {:ok, idx, rest} <- read_word(rest) do
      if ctx.check_scope and (idx < 1 or idx > depth) do
        {:error, {:free_variable, idx, depth}}
      else
        {:ok, {:var, idx}, rest}
      end
    end
  end

  defp decode_term(<<1::4, rest::bitstring>>, ctx, depth) do
    with {:ok, body, rest} <- decode_term(rest, ctx, depth) do
      {:ok, {:delay, body}, rest}
    end
  end

  defp decode_term(<<2::4, rest::bitstring>>, ctx, depth) do
    with {:ok, body, rest} <- decode_term(rest, ctx, depth + 1) do
      {:ok, {:lam, body}, rest}
    end
  end

  defp decode_term(<<3::4, rest::bitstring>>, ctx, depth) do
    with {:ok, fun, rest} <- decode_term(rest, ctx, depth),
         {:ok, arg, rest} <- decode_term(rest, ctx, depth) do
      {:ok, {:apply, fun, arg}, rest}
    end
  end

  defp decode_term(<<4::4, rest::bitstring>>, ctx, _depth) do
    decode_constant(rest, ctx)
  end

  defp decode_term(<<5::4, rest::bitstring>>, ctx, depth) do
    with {:ok, body, rest} <- decode_term(rest, ctx, depth) do
      {:ok, {:force, body}, rest}
    end
  end

  defp decode_term(<<6::4, rest::bitstring>>, _ctx, _depth) do
    {:ok, :error, rest}
  end

  defp decode_term(<<7::4, id::7, rest::bitstring>>, ctx, _depth) do
    with {:ok, builtin} <- BuiltinInfo.from_id(id) do
      if ctx.check_builtins and
           not BuiltinInfo.available?(builtin, ctx.plutus_version, ctx.protocol_version) do
        {:error, {:builtin_not_available, builtin}}
      else
        {:ok, {:builtin, builtin}, rest}
      end
    end
  end

  defp decode_term(<<8::4, rest::bitstring>>, %{version: {major, minor, _}} = ctx, depth) do
    if {major, minor} < {1, 1} do
      {:error, :constr_not_available}
    else
      with {:ok, tag, rest} <- read_word(rest),
           true <- tag <= @max_uint64 or {:error, :invalid_constr_tag},
           {:ok, fields, rest} <- read_list(rest, fn b -> decode_term(b, ctx, depth) end) do
        if ctx.protocol_version >= 11 and length(fields) > @max_constr_fields_pv11 do
          {:error, :constructor_too_wide}
        else
          {:ok, {:constr, tag, fields}, rest}
        end
      end
    end
  end

  defp decode_term(<<9::4, rest::bitstring>>, %{version: {major, minor, _}} = ctx, depth) do
    if {major, minor} < {1, 1} do
      {:error, :case_not_available}
    else
      with {:ok, scrut, rest} <- decode_term(rest, ctx, depth),
           {:ok, branches, rest} <- read_list(rest, fn b -> decode_term(b, ctx, depth) end) do
        {:ok, {:case, scrut, List.to_tuple(branches)}, rest}
      end
    end
  end

  defp decode_term(<<tag::4, _::bitstring>>, _ctx, _depth) do
    {:error, {:unknown_term_tag, tag}}
  end

  defp decode_term(_, _ctx, _depth), do: {:error, :unexpected_eof}

  defp decode_constant(bits, ctx) do
    with {:ok, tags, bits} <- read_list(bits, &read_bits4/1) do
      if ctx.protocol_version >= 11 and length(tags) > @max_type_header_tags_pv11 do
        {:error, :type_header_too_long}
      else
        with {:ok, type, []} <- parse_type_tags(tags),
             {:ok, val, bits} <- decode_constant_value(bits, type) do
          {:ok, {:con, type, val}, bits}
        else
          {:ok, _type, _remaining} -> {:error, {:unknown_type_tags, tags}}
          {:error, _} = err -> err
        end
      end
    end
  end

  defp parse_type_tags([0 | rest]), do: {:ok, :integer, rest}
  defp parse_type_tags([1 | rest]), do: {:ok, :bytestring, rest}
  defp parse_type_tags([2 | rest]), do: {:ok, :string, rest}
  defp parse_type_tags([3 | rest]), do: {:ok, :unit, rest}
  defp parse_type_tags([4 | rest]), do: {:ok, :bool, rest}
  defp parse_type_tags([8 | rest]), do: {:ok, :data, rest}
  defp parse_type_tags([9 | rest]), do: {:ok, :bls12_381_g1_element, rest}
  defp parse_type_tags([10 | rest]), do: {:ok, :bls12_381_g2_element, rest}
  defp parse_type_tags([11 | rest]), do: {:ok, :bls12_381_ml_result, rest}
  defp parse_type_tags([13 | rest]), do: {:ok, :value, rest}

  defp parse_type_tags([7, 5 | rest]) do
    with {:ok, inner, rest} <- parse_type_tags(rest) do
      {:ok, {:list, inner}, rest}
    end
  end

  defp parse_type_tags([7, 12 | rest]) do
    with {:ok, inner, rest} <- parse_type_tags(rest) do
      {:ok, {:array, inner}, rest}
    end
  end

  defp parse_type_tags([7, 7, 6 | rest]) do
    with {:ok, t1, rest} <- parse_type_tags(rest),
         {:ok, t2, rest} <- parse_type_tags(rest) do
      {:ok, {:pair, t1, t2}, rest}
    end
  end

  defp parse_type_tags([]), do: {:error, :missing_type_tag}
  defp parse_type_tags(other), do: {:error, {:unknown_type_tags, other}}

  defp decode_constant_value(bits, :integer), do: read_integer(bits)
  defp decode_constant_value(bits, :bytestring), do: read_bytes(bits)

  defp decode_constant_value(bits, :string) do
    with {:ok, bin, rest} <- read_bytes(bits) do
      if String.valid?(bin) do
        {:ok, bin, rest}
      else
        {:error, :invalid_utf8}
      end
    end
  end

  defp decode_constant_value(bits, :unit), do: {:ok, :unit, bits}

  defp decode_constant_value(<<0::1, rest::bitstring>>, :bool), do: {:ok, false, rest}
  defp decode_constant_value(<<1::1, rest::bitstring>>, :bool), do: {:ok, true, rest}
  defp decode_constant_value(_, :bool), do: {:error, :unexpected_eof}

  defp decode_constant_value(bits, {:list, inner}) do
    read_list(bits, fn b -> decode_constant_value(b, inner) end)
  end

  defp decode_constant_value(bits, {:array, inner}) do
    with {:ok, items, rest} <- read_list(bits, fn b -> decode_constant_value(b, inner) end) do
      {:ok, List.to_tuple(items), rest}
    end
  end

  defp decode_constant_value(bits, {:pair, t1, t2}) do
    with {:ok, v1, rest} <- decode_constant_value(bits, t1),
         {:ok, v2, rest} <- decode_constant_value(rest, t2) do
      {:ok, {v1, v2}, rest}
    end
  end

  defp decode_constant_value(bits, :data) do
    with {:ok, cbor_bytes, rest} <- read_bytes(bits),
         {:ok, data} <- Data.from_cbor(cbor_bytes) do
      {:ok, data, rest}
    end
  end

  defp decode_constant_value(_bits, type)
       when type in [:bls12_381_g1_element, :bls12_381_g2_element, :bls12_381_ml_result] do
    {:error, :bls_value_not_supported}
  end

  defp decode_constant_value(bits, :value) do
    with {:ok, entries, rest} <- read_value_entries(bits, []) do
      case Value.from_entries(entries) do
        {:ok, val} -> {:ok, val, rest}
        {:error, _} = err -> err
      end
    end
  end

  defp read_value_entries(<<0::1, rest::bitstring>>, acc), do: {:ok, Enum.reverse(acc), rest}

  defp read_value_entries(<<1::1, rest::bitstring>>, acc) do
    with {:ok, ccy, rest} <- read_bytes(rest),
         {:ok, tokens, rest} <- read_value_tokens(rest, []) do
      read_value_entries(rest, [{ccy, tokens} | acc])
    end
  end

  defp read_value_entries(_, _acc), do: {:error, :unexpected_eof}

  defp read_value_tokens(<<0::1, rest::bitstring>>, acc), do: {:ok, Enum.reverse(acc), rest}

  defp read_value_tokens(<<1::1, rest::bitstring>>, acc) do
    with {:ok, tok, rest} <- read_bytes(rest),
         {:ok, qty, rest} <- read_integer(rest) do
      read_value_tokens(rest, [{tok, qty} | acc])
    end
  end

  defp read_value_tokens(_, _acc), do: {:error, :unexpected_eof}

  defp read_bits4(<<v::4, rest::bitstring>>), do: {:ok, v, rest}
  defp read_bits4(_), do: {:error, :unexpected_eof}

  defp read_list(bits, fun), do: read_list_acc(bits, fun, [])

  defp read_list_acc(<<0::1, rest::bitstring>>, _fun, acc), do: {:ok, Enum.reverse(acc), rest}

  defp read_list_acc(<<1::1, rest::bitstring>>, fun, acc) do
    with {:ok, item, next} <- fun.(rest) do
      read_list_acc(next, fun, [item | acc])
    end
  end

  defp read_list_acc(_, _fun, _acc), do: {:error, :unexpected_eof}

  defp read_word(bits), do: read_word64(bits, 0, 0)

  defp read_word64(<<1::1, _chunk::7, _rest::bitstring>>, _acc, 63) do
    {:error, :word64_overflow}
  end

  defp read_word64(<<0::1, chunk::7, _rest::bitstring>>, _acc, 63) when chunk > 1 do
    {:error, :word64_overflow}
  end

  defp read_word64(<<0::1, chunk::7, rest::bitstring>>, acc, 63) do
    {:ok, bor(acc, bsl(chunk, 63)), rest}
  end

  defp read_word64(<<1::1, chunk::7, rest::bitstring>>, acc, shift) do
    read_word64(rest, bor(acc, bsl(chunk, shift)), shift + 7)
  end

  defp read_word64(<<0::1, chunk::7, rest::bitstring>>, acc, shift) do
    {:ok, bor(acc, bsl(chunk, shift)), rest}
  end

  defp read_word64(_, _acc, _shift), do: {:error, :unexpected_eof}

  defp read_natural(bits), do: read_big_word(bits, 0, 0)

  defp read_big_word(<<1::1, chunk::7, rest::bitstring>>, acc, shift) do
    read_big_word(rest, bor(acc, bsl(chunk, shift)), shift + 7)
  end

  defp read_big_word(<<0::1, chunk::7, rest::bitstring>>, acc, shift) do
    {:ok, bor(acc, bsl(chunk, shift)), rest}
  end

  defp read_big_word(_, _acc, _shift), do: {:error, :unexpected_eof}

  defp read_integer(bits) do
    with {:ok, u, rest} <- read_big_word(bits, 0, 0) do
      {:ok, unzigzag(u), rest}
    end
  end

  defp unzigzag(u) when band(u, 1) == 0, do: bsr(u, 1)
  defp unzigzag(u), do: -bsr(u, 1) - 1

  defp read_filler(<<0::1, rest::bitstring>>), do: read_filler(rest)

  defp read_filler(<<1::1, rest::bitstring>>) when is_binary(rest) do
    {:ok, rest}
  end

  defp read_filler(<<1::1, _rest::bitstring>>), do: {:error, :buffer_not_byte_aligned}
  defp read_filler(_), do: {:error, :unexpected_eof}

  defp read_bytes(bits) do
    with {:ok, aligned} <- read_filler(bits) do
      read_byte_chunks(aligned, [])
    end
  end

  defp read_byte_chunks(<<0::8, rest::binary>>, acc) do
    {:ok, IO.iodata_to_binary(Enum.reverse(acc)), rest}
  end

  defp read_byte_chunks(<<len::8, rest::binary>>, acc) when byte_size(rest) >= len do
    <<chunk::binary-size(len), next::binary>> = rest
    read_byte_chunks(next, [chunk | acc])
  end

  defp read_byte_chunks(_, _acc), do: {:error, :unexpected_eof}

  defp encode_term(bits, {:var, idx}) do
    bits
    |> append_bits(<<0::4>>)
    |> write_word(idx)
  end

  defp encode_term(bits, {:delay, body}) do
    bits
    |> append_bits(<<1::4>>)
    |> encode_term(body)
  end

  defp encode_term(bits, {:lam, body}) do
    bits
    |> append_bits(<<2::4>>)
    |> encode_term(body)
  end

  defp encode_term(bits, {:apply, fun, arg}) do
    bits
    |> append_bits(<<3::4>>)
    |> encode_term(fun)
    |> encode_term(arg)
  end

  defp encode_term(bits, {:con, type, val}) do
    tags = type_to_tags(type)

    bits
    |> append_bits(<<4::4>>)
    |> write_list(tags, fn b, t -> <<b::bitstring, t::4>> end)
    |> encode_constant_value(type, val)
  end

  defp encode_term(bits, {:force, body}) do
    bits
    |> append_bits(<<5::4>>)
    |> encode_term(body)
  end

  defp encode_term(bits, :error) do
    append_bits(bits, <<6::4>>)
  end

  defp encode_term(bits, {:builtin, name}) do
    id = BuiltinInfo.to_id(name)
    <<bits::bitstring, 7::4, id::7>>
  end

  defp encode_term(bits, {:constr, tag, fields}) do
    bits
    |> append_bits(<<8::4>>)
    |> write_word(tag)
    |> write_list(fields, &encode_term/2)
  end

  defp encode_term(bits, {:case, scrut, branches}) do
    bits
    |> append_bits(<<9::4>>)
    |> encode_term(scrut)
    |> write_list(Tuple.to_list(branches), &encode_term/2)
  end

  defp type_to_tags(:integer), do: [0]
  defp type_to_tags(:bytestring), do: [1]
  defp type_to_tags(:string), do: [2]
  defp type_to_tags(:unit), do: [3]
  defp type_to_tags(:bool), do: [4]
  defp type_to_tags(:data), do: [8]
  defp type_to_tags(:bls12_381_g1_element), do: [9]
  defp type_to_tags(:bls12_381_g2_element), do: [10]
  defp type_to_tags(:bls12_381_ml_result), do: [11]
  defp type_to_tags(:value), do: [13]
  defp type_to_tags({:list, inner}), do: [7, 5 | type_to_tags(inner)]
  defp type_to_tags({:array, inner}), do: [7, 12 | type_to_tags(inner)]
  defp type_to_tags({:pair, t1, t2}), do: [7, 7, 6 | type_to_tags(t1) ++ type_to_tags(t2)]

  defp encode_constant_value(bits, :integer, n), do: write_integer(bits, n)
  defp encode_constant_value(bits, :bytestring, bin), do: write_bytes(bits, bin)
  defp encode_constant_value(bits, :string, str), do: write_bytes(bits, str)
  defp encode_constant_value(bits, :unit, :unit), do: bits
  defp encode_constant_value(bits, :bool, false), do: <<bits::bitstring, 0::1>>
  defp encode_constant_value(bits, :bool, true), do: <<bits::bitstring, 1::1>>

  defp encode_constant_value(bits, {:list, inner}, items) do
    write_list(bits, items, fn b, item -> encode_constant_value(b, inner, item) end)
  end

  defp encode_constant_value(bits, {:array, inner}, arr) do
    write_list(bits, Tuple.to_list(arr), fn b, item -> encode_constant_value(b, inner, item) end)
  end

  defp encode_constant_value(bits, {:pair, t1, t2}, {v1, v2}) do
    bits
    |> encode_constant_value(t1, v1)
    |> encode_constant_value(t2, v2)
  end

  defp encode_constant_value(bits, :data, data) do
    write_bytes(bits, Data.to_cbor(data))
  end

  defp encode_constant_value(_bits, type, _val)
       when type in [:bls12_381_g1_element, :bls12_381_g2_element, :bls12_381_ml_result] do
    throw({:encode_error, :bls_value_not_supported})
  end

  defp encode_constant_value(bits, :value, {:value, entries, _sz, _neg}) do
    write_list(bits, entries, fn b, {ccy, tokens} ->
      b
      |> write_bytes(ccy)
      |> write_list(tokens, fn b2, {tok, qty} ->
        b2
        |> write_bytes(tok)
        |> write_integer(qty)
      end)
    end)
  end

  defp write_list(bits, [], _fun), do: <<bits::bitstring, 0::1>>

  defp write_list(bits, [h | t], fun) do
    bits = <<bits::bitstring, 1::1>>
    bits = fun.(bits, h)
    write_list(bits, t, fun)
  end

  defp write_word(bits, n) when n >= 0 and n < 128 do
    <<bits::bitstring, 0::1, n::7>>
  end

  defp write_word(bits, n) when n >= 128 do
    chunk = band(n, 0x7F)
    write_word(<<bits::bitstring, 1::1, chunk::7>>, bsr(n, 7))
  end

  defp write_integer(bits, n) when n >= 0, do: write_word(bits, n * 2)
  defp write_integer(bits, n) when n < 0, do: write_word(bits, -n * 2 - 1)

  defp write_filler(bits) do
    rem_bits = rem(bit_size(bits), 8)
    zeros = 7 - rem_bits
    <<bits::bitstring, 0::size(zeros), 1::1>>
  end

  defp write_bytes(bits, bin) when is_binary(bin) do
    bits
    |> write_filler()
    |> write_byte_chunks(bin)
  end

  defp write_byte_chunks(bits, <<>>), do: <<bits::bitstring, 0::8>>

  defp write_byte_chunks(bits, <<chunk::binary-size(255), rest::binary>>) do
    write_byte_chunks(<<bits::bitstring, 255::8, chunk::binary>>, rest)
  end

  defp write_byte_chunks(bits, rest) do
    <<bits::bitstring, byte_size(rest)::8, rest::binary, 0::8>>
  end

  defp append_bits(bits, more), do: <<bits::bitstring, more::bitstring>>
end
