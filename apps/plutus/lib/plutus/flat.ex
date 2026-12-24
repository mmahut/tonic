defmodule Plutus.Flat do
  import Bitwise

  alias Cbor.Annotated
  alias Plutus.{BuiltinInfo, Data, Value}

  @max_constr_fields_pv11 1024
  @max_type_header_tags_pv11 32
  @max_uint64 18_446_744_073_709_551_615

  @builtin_atoms (for id <- 0..100 do
                    {:ok, atom} = BuiltinInfo.from_id(id)
                    atom
                  end)
                 |> List.to_tuple()

  @builtin_tables Map.merge(
                    %{
                      all: @builtin_atoms
                    },
                    for pv_ver <- [:v1, :v2, :v3, :v4], pv <- 5..12, into: %{} do
                      tbl =
                        for id <- 0..100 do
                          atom = elem(@builtin_atoms, id)

                          if BuiltinInfo.available?(atom, pv_ver, pv) do
                            atom
                          else
                            {:not_available, atom}
                          end
                        end
                        |> List.to_tuple()

                      {{pv_ver, pv}, tbl}
                    end
                  )

  @compile {:inline, decode_builtin: 2, unzigzag: 1, read_filler: 1}

  def decode(binary, opts \\ []) when is_binary(binary) and is_list(opts) do
    plutus_version = Keyword.get(opts, :plutus_version, :v3)
    protocol_version = Keyword.get(opts, :protocol_version, 10)
    check_trailing = Keyword.get(opts, :check_trailing, true)
    check_builtins = Keyword.get(opts, :check_builtins, true)
    check_scope = Keyword.get(opts, :check_scope, true)

    {major, bits} = read_big_word(binary, 0, 0)
    {minor, bits} = read_big_word(bits, 0, 0)
    {patch, bits} = read_big_word(bits, 0, 0)

    btbl =
      if check_builtins do
        Map.get_lazy(@builtin_tables, {plutus_version, protocol_version}, fn ->
          build_builtin_table(plutus_version, protocol_version)
        end)
      else
        Map.fetch!(@builtin_tables, :all)
      end

    has_v11 = {major, minor} >= {1, 1}
    max_constr_fields = if protocol_version >= 11, do: @max_constr_fields_pv11, else: :infinity
    max_type_tags = if protocol_version >= 11, do: @max_type_header_tags_pv11, else: :infinity
    ctx = {has_v11, max_constr_fields, max_type_tags, check_scope}

    {term, bits} = decode_term(bits, btbl, ctx, 0)
    rest = read_filler(bits)

    if check_trailing and byte_size(rest) > 0 do
      {:error, {:trailing_bytes, byte_size(rest)}}
    else
      {:ok, {:program, {major, minor, patch}, term}}
    end
  catch
    {:flat_error, reason} -> {:error, reason}
  end

  defp build_builtin_table(plutus_version, protocol_version) do
    for id <- 0..100 do
      atom = elem(@builtin_atoms, id)

      if BuiltinInfo.available?(atom, plutus_version, protocol_version) do
        atom
      else
        {:not_available, atom}
      end
    end
    |> List.to_tuple()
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

  defp decode_builtin(id, btbl) when id < 101 do
    case elem(btbl, id) do
      {:not_available, builtin} -> throw({:flat_error, {:builtin_not_available, builtin}})
      builtin -> {:builtin, builtin}
    end
  end

  defp decode_builtin(_id, _btbl) do
    throw({:flat_error, :unknown_builtin_id})
  end

  defp decode_term(
         <<0::4, 0::1, idx::7, rest::bitstring>>,
         _btbl,
         {_v11, _mc, _mt, check_scope},
         depth
       ) do
    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    else
      {{:var, idx}, rest}
    end
  end

  defp decode_term(
         <<0::4, 1::1, c0::7, 0::1, c1::7, rest::bitstring>>,
         _btbl,
         {_v11, _mc, _mt, check_scope},
         depth
       ) do
    idx = bor(c0, bsl(c1, 7))

    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    else
      {{:var, idx}, rest}
    end
  end

  defp decode_term(<<0::4, rest::bitstring>>, _btbl, {_v11, _mc, _mt, check_scope}, depth) do
    {idx, rest2} = read_word64(rest, 0, 0)

    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    else
      {{:var, idx}, rest2}
    end
  end

  defp decode_term(<<1::4, rest::bitstring>>, btbl, ctx, depth) do
    {body, rest2} = decode_term(rest, btbl, ctx, depth)
    {{:delay, body}, rest2}
  end

  defp decode_term(<<2::4, 2::4, rest::bitstring>>, btbl, ctx, depth) do
    {body, rest2} = decode_term(rest, btbl, ctx, depth + 2)
    {{:lam, {:lam, body}}, rest2}
  end

  defp decode_term(<<2::4, rest::bitstring>>, btbl, ctx, depth) do
    {body, rest2} = decode_term(rest, btbl, ctx, depth + 1)
    {{:lam, body}, rest2}
  end

  defp decode_term(
         <<3::4, 0::4, 0::1, idx::7, rest::bitstring>>,
         btbl,
         {_v11, _mc, _mt, check_scope} = ctx,
         depth
       ) do
    if check_scope and (idx < 1 or idx > depth) do
      throw({:flat_error, {:free_variable, idx, depth}})
    end

    {arg, rest2} = decode_term(rest, btbl, ctx, depth)
    {{:apply, {:var, idx}, arg}, rest2}
  end

  defp decode_term(<<3::4, 7::4, id::7, rest::bitstring>>, btbl, ctx, depth) do
    fun = decode_builtin(id, btbl)
    {arg, rest2} = decode_term(rest, btbl, ctx, depth)
    {{:apply, fun, arg}, rest2}
  end

  defp decode_term(<<3::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, ctx, depth) do
    fun = {:force, decode_builtin(id, btbl)}
    {arg, rest2} = decode_term(rest, btbl, ctx, depth)
    {{:apply, fun, arg}, rest2}
  end

  defp decode_term(<<3::4, 5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, ctx, depth) do
    fun = {:force, {:force, decode_builtin(id, btbl)}}
    {arg, rest2} = decode_term(rest, btbl, ctx, depth)
    {{:apply, fun, arg}, rest2}
  end

  defp decode_term(<<3::4, rest::bitstring>>, btbl, ctx, depth) do
    {fun, rest1} = decode_term(rest, btbl, ctx, depth)
    {arg, rest2} = decode_term(rest1, btbl, ctx, depth)
    {{:apply, fun, arg}, rest2}
  end

  defp decode_term(<<4::4, 1::1, 0::4, 0::1, rest::bitstring>>, _btbl, _ctx, _depth) do
    {n, rest2} = read_integer(rest)
    {{:con, :integer, n}, rest2}
  end

  defp decode_term(<<4::4, 1::1, 1::4, 0::1, rest::bitstring>>, _btbl, _ctx, _depth) do
    {bin, rest2} = read_bytes(rest)
    {{:con, :bytestring, bin}, rest2}
  end

  defp decode_term(<<4::4, 1::1, 2::4, 0::1, rest::bitstring>>, _btbl, _ctx, _depth) do
    {bin, rest2} = read_bytes(rest)

    if String.valid?(bin) do
      {{:con, :string, bin}, rest2}
    else
      throw({:flat_error, :invalid_utf8})
    end
  end

  defp decode_term(<<4::4, 1::1, 3::4, 0::1, rest::bitstring>>, _btbl, _ctx, _depth) do
    {{:con, :unit, :unit}, rest}
  end

  defp decode_term(<<4::4, 1::1, 4::4, 0::1, 0::1, rest::bitstring>>, _btbl, _ctx, _depth) do
    {{:con, :bool, false}, rest}
  end

  defp decode_term(<<4::4, 1::1, 4::4, 0::1, 1::1, rest::bitstring>>, _btbl, _ctx, _depth) do
    {{:con, :bool, true}, rest}
  end

  defp decode_term(<<4::4, 1::1, 8::4, 0::1, rest::bitstring>>, _btbl, _ctx, _depth) do
    {cbor_bytes, rest2} = read_bytes(rest)

    case Data.from_cbor(cbor_bytes) do
      {:ok, data} -> {{:con, :data, data}, rest2}
      {:error, reason} -> throw({:flat_error, reason})
    end
  end

  defp decode_term(<<4::4, rest::bitstring>>, _btbl, {_v11, _mc, max_type_tags, _cs}, _depth) do
    decode_constant(rest, max_type_tags)
  end

  defp decode_term(<<5::4, 5::4, 7::4, id::7, rest::bitstring>>, btbl, _ctx, _depth) do
    {{:force, {:force, decode_builtin(id, btbl)}}, rest}
  end

  defp decode_term(<<5::4, 7::4, id::7, rest::bitstring>>, btbl, _ctx, _depth) do
    {{:force, decode_builtin(id, btbl)}, rest}
  end

  defp decode_term(<<5::4, rest::bitstring>>, btbl, ctx, depth) do
    {body, rest2} = decode_term(rest, btbl, ctx, depth)
    {{:force, body}, rest2}
  end

  defp decode_term(<<6::4, rest::bitstring>>, _btbl, _ctx, _depth) do
    {:error, rest}
  end

  defp decode_term(<<7::4, id::7, rest::bitstring>>, btbl, _ctx, _depth) do
    {decode_builtin(id, btbl), rest}
  end

  defp decode_term(<<8::4, rest::bitstring>>, btbl, {has_v11, max_fields, _mt, _cs} = ctx, depth) do
    unless has_v11 do
      throw({:flat_error, :constr_not_available})
    end

    {tag, rest1} = read_word64(rest, 0, 0)

    if tag > @max_uint64 do
      throw({:flat_error, :invalid_constr_tag})
    end

    {fields, rest2} = decode_constr_fields(rest1, btbl, ctx, depth, 0, max_fields, [])
    {{:constr, tag, fields}, rest2}
  end

  defp decode_term(<<9::4, rest::bitstring>>, btbl, {has_v11, _mc, _mt, _cs} = ctx, depth) do
    unless has_v11 do
      throw({:flat_error, :case_not_available})
    end

    {scrut, rest1} = decode_term(rest, btbl, ctx, depth)
    {branches, rest2} = decode_case_branches(rest1, btbl, ctx, depth, [])
    {{:case, scrut, List.to_tuple(branches)}, rest2}
  end

  defp decode_term(<<tag::4, _::bitstring>>, _btbl, _ctx, _depth) do
    throw({:flat_error, {:unknown_term_tag, tag}})
  end

  defp decode_term(_, _btbl, _ctx, _depth) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_constr_fields(
         <<0::1, rest::bitstring>>,
         _btbl,
         _ctx,
         _depth,
         count,
         max_fields,
         acc
       ) do
    if max_fields != :infinity and count > max_fields do
      throw({:flat_error, :constructor_too_wide})
    else
      {:lists.reverse(acc), rest}
    end
  end

  defp decode_constr_fields(<<1::1, rest::bitstring>>, btbl, ctx, depth, count, max_fields, acc) do
    {field, rest1} = decode_term(rest, btbl, ctx, depth)
    decode_constr_fields(rest1, btbl, ctx, depth, count + 1, max_fields, [field | acc])
  end

  defp decode_constr_fields(_, _btbl, _ctx, _depth, _count, _max_fields, _acc) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_case_branches(<<0::1, rest::bitstring>>, _btbl, _ctx, _depth, acc) do
    {:lists.reverse(acc), rest}
  end

  defp decode_case_branches(<<1::1, rest::bitstring>>, btbl, ctx, depth, acc) do
    {branch, rest1} = decode_term(rest, btbl, ctx, depth)
    decode_case_branches(rest1, btbl, ctx, depth, [branch | acc])
  end

  defp decode_case_branches(_, _btbl, _ctx, _depth, _acc) do
    throw({:flat_error, :unexpected_eof})
  end

  defp decode_constant(<<0::1, _rest::bitstring>>, _max_type_tags) do
    throw({:flat_error, :missing_type_tag})
  end

  defp decode_constant(bits, max_type_tags) do
    {tags, count, rest} = read_type_tags(bits, 0, [])

    if max_type_tags != :infinity and count > max_type_tags do
      throw({:flat_error, :type_header_too_long})
    end

    case parse_type_tags(tags) do
      {:ok, type, []} ->
        {val, rest2} = decode_constant_value(rest, type)
        {{:con, type, val}, rest2}

      {:ok, _type, _remaining} ->
        throw({:flat_error, {:unknown_type_tags, tags}})

      {:error, reason} ->
        throw({:flat_error, reason})
    end
  end

  defp read_type_tags(<<0::1, rest::bitstring>>, count, acc) do
    {:lists.reverse(acc), count, rest}
  end

  defp read_type_tags(<<1::1, tag::4, rest::bitstring>>, count, acc) do
    read_type_tags(rest, count + 1, [tag | acc])
  end

  defp read_type_tags(_, _count, _acc) do
    throw({:flat_error, :unexpected_eof})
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
    {bin, rest} = read_bytes(bits)

    if String.valid?(bin) do
      {bin, rest}
    else
      throw({:flat_error, :invalid_utf8})
    end
  end

  defp decode_constant_value(bits, :unit), do: {:unit, bits}

  defp decode_constant_value(<<0::1, rest::bitstring>>, :bool), do: {false, rest}
  defp decode_constant_value(<<1::1, rest::bitstring>>, :bool), do: {true, rest}
  defp decode_constant_value(_, :bool), do: throw({:flat_error, :unexpected_eof})

  defp decode_constant_value(bits, {:list, inner}) do
    decode_const_list(bits, inner, [])
  end

  defp decode_constant_value(bits, {:array, inner}) do
    {items, rest} = decode_const_list(bits, inner, [])
    {List.to_tuple(items), rest}
  end

  defp decode_constant_value(bits, {:pair, t1, t2}) do
    {v1, rest1} = decode_constant_value(bits, t1)
    {v2, rest2} = decode_constant_value(rest1, t2)
    {{v1, v2}, rest2}
  end

  defp decode_constant_value(bits, :data) do
    {cbor_bytes, rest} = read_bytes(bits)

    case Data.from_cbor(cbor_bytes) do
      {:ok, data} -> {data, rest}
      {:error, reason} -> throw({:flat_error, reason})
    end
  end

  defp decode_constant_value(_bits, type)
       when type in [:bls12_381_g1_element, :bls12_381_g2_element, :bls12_381_ml_result] do
    throw({:flat_error, :bls_value_not_supported})
  end

  defp decode_constant_value(bits, :value) do
    {entries, rest} = read_value_entries(bits, [])

    case Value.from_entries(entries) do
      {:ok, val} -> {val, rest}
      {:error, reason} -> throw({:flat_error, reason})
    end
  end

  defp decode_const_list(<<0::1, rest::bitstring>>, _inner, acc) do
    {:lists.reverse(acc), rest}
  end

  defp decode_const_list(<<1::1, rest::bitstring>>, inner, acc) do
    {item, rest1} = decode_constant_value(rest, inner)
    decode_const_list(rest1, inner, [item | acc])
  end

  defp decode_const_list(_, _inner, _acc) do
    throw({:flat_error, :unexpected_eof})
  end

  defp read_value_entries(<<0::1, rest::bitstring>>, acc), do: {:lists.reverse(acc), rest}

  defp read_value_entries(<<1::1, rest::bitstring>>, acc) do
    {ccy, rest1} = read_bytes(rest)
    {tokens, rest2} = read_value_tokens(rest1, [])
    read_value_entries(rest2, [{ccy, tokens} | acc])
  end

  defp read_value_entries(_, _acc), do: throw({:flat_error, :unexpected_eof})

  defp read_value_tokens(<<0::1, rest::bitstring>>, acc), do: {:lists.reverse(acc), rest}

  defp read_value_tokens(<<1::1, rest::bitstring>>, acc) do
    {tok, rest1} = read_bytes(rest)
    {qty, rest2} = read_integer(rest1)
    read_value_tokens(rest2, [{tok, qty} | acc])
  end

  defp read_value_tokens(_, _acc), do: throw({:flat_error, :unexpected_eof})

  defp read_word64(<<1::1, _chunk::7, _rest::bitstring>>, _acc, 63) do
    throw({:flat_error, :word64_overflow})
  end

  defp read_word64(<<0::1, chunk::7, _rest::bitstring>>, _acc, 63) when chunk > 1 do
    throw({:flat_error, :word64_overflow})
  end

  defp read_word64(<<0::1, chunk::7, rest::bitstring>>, acc, 63) do
    {bor(acc, bsl(chunk, 63)), rest}
  end

  defp read_word64(<<1::1, chunk::7, rest::bitstring>>, acc, shift) do
    read_word64(rest, bor(acc, bsl(chunk, shift)), shift + 7)
  end

  defp read_word64(<<0::1, chunk::7, rest::bitstring>>, acc, shift) do
    {bor(acc, bsl(chunk, shift)), rest}
  end

  defp read_word64(_, _acc, _shift), do: throw({:flat_error, :unexpected_eof})

  defp read_big_word(<<1::1, chunk::7, rest::bitstring>>, acc, shift) do
    read_big_word(rest, bor(acc, bsl(chunk, shift)), shift + 7)
  end

  defp read_big_word(<<0::1, chunk::7, rest::bitstring>>, acc, shift) do
    {bor(acc, bsl(chunk, shift)), rest}
  end

  defp read_big_word(_, _acc, _shift), do: throw({:flat_error, :unexpected_eof})

  defp read_integer(<<0::1, u::7, rest::bitstring>>) do
    {unzigzag(u), rest}
  end

  defp read_integer(<<1::1, c0::7, 0::1, c1::7, rest::bitstring>>) do
    {unzigzag(bor(c0, bsl(c1, 7))), rest}
  end

  defp read_integer(bits) do
    {u, rest} = read_big_word(bits, 0, 0)
    {unzigzag(u), rest}
  end

  defp unzigzag(u) when band(u, 1) == 0, do: bsr(u, 1)
  defp unzigzag(u), do: -bsr(u, 1) - 1

  defp read_filler(<<>>), do: throw({:flat_error, :unexpected_eof})

  defp read_filler(bits) do
    z = band(bit_size(bits) - 1, 7)

    case bits do
      <<0::size(z), 1::1, rest::binary>> -> rest
      _ -> read_filler_slow(bits)
    end
  end

  defp read_filler_slow(<<0::1, rest::bitstring>>), do: read_filler_slow(rest)
  defp read_filler_slow(<<1::1, rest::binary>>), do: rest

  defp read_filler_slow(<<1::1, _rest::bitstring>>),
    do: throw({:flat_error, :buffer_not_byte_aligned})

  defp read_filler_slow(_), do: throw({:flat_error, :unexpected_eof})

  defp read_bytes(bits) do
    case read_filler(bits) do
      <<0::8, rest::binary>> ->
        {<<>>, rest}

      <<len::8, chunk::binary-size(len), 0::8, rest::binary>> ->
        {chunk, rest}

      <<len::8, chunk::binary-size(len), rest::binary>> ->
        read_byte_chunks(rest, [chunk])

      _ ->
        throw({:flat_error, :unexpected_eof})
    end
  end

  defp read_byte_chunks(<<0::8, rest::binary>>, acc) do
    {IO.iodata_to_binary(:lists.reverse(acc)), rest}
  end

  defp read_byte_chunks(<<len::8, chunk::binary-size(len), rest::binary>>, acc) do
    read_byte_chunks(rest, [chunk | acc])
  end

  defp read_byte_chunks(_, _acc), do: throw({:flat_error, :unexpected_eof})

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
