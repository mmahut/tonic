defmodule Plutus.Syntax do
  alias Plutus.{BuiltinInfo, Value}

  @max_constr_fields_pv11 1024
  @max_type_header_tags_pv11 32
  @max_uint64 18_446_744_073_709_551_615

  def parse(source, opts \\ []) when is_binary(source) and is_list(opts) do
    plutus_version = Keyword.get(opts, :plutus_version, :v3)
    protocol_version = Keyword.get(opts, :protocol_version, 10)
    check_builtins = Keyword.get(opts, :check_builtins, true)
    check_program_version = Keyword.get(opts, :check_program_version, true)
    check_scope = Keyword.get(opts, :check_scope, false)

    s = skip_ws(source)

    with {:ok, rest} <- expect_char(s, ?(),
         {:ok, rest} <- expect_keyword(skip_ws(rest), "program"),
         {:ok, version, rest} <- parse_version(skip_ws(rest)),
         :ok <-
           if(check_program_version,
             do: check_supported_version(version, plutus_version, protocol_version),
             else: :ok
           ) do
      ctx = %{
        version: version,
        plutus_version: plutus_version,
        protocol_version: protocol_version,
        check_builtins: check_builtins,
        check_scope: check_scope
      }

      with {:ok, term, rest} <- parse_term(skip_ws(rest), [], ctx),
           {:ok, rest} <- expect_char(skip_ws(rest), ?)),
           "" <- skip_ws(rest) do
        {:ok, {:program, version, term}}
      else
        {:error, _} = err -> err
        _ -> {:error, :trailing_input}
      end
    end
  end

  def check_supported_version({1, 0, 0}, _pv, _proto), do: :ok

  def check_supported_version({1, 1, 0}, plutus_version, protocol_version) do
    if plutus_version in [:v3, :v4] or protocol_version >= 11 do
      :ok
    else
      {:error, :unsupported_program_version}
    end
  end

  def check_supported_version({1, 2, 0}, plutus_version, protocol_version) do
    if plutus_version == :v4 or protocol_version >= 12 do
      :ok
    else
      {:error, :unsupported_program_version}
    end
  end

  def check_supported_version(_, _pv, _proto), do: {:error, :unsupported_program_version}

  def format_program({:program, {major, minor, patch}, term}) do
    "(program #{major}.#{minor}.#{patch} #{format_term(term, 0)})"
  end

  def format_term(term), do: format_term(term, 0)

  defp format_term({:var, idx}, depth) do
    "i-#{depth - idx}"
  end

  defp format_term({:lam, body}, depth) do
    "(lam i-#{depth} #{format_term(body, depth + 1)})"
  end

  defp format_term({:delay, body}, depth) do
    "(delay #{format_term(body, depth)})"
  end

  defp format_term({:force, body}, depth) do
    "(force #{format_term(body, depth)})"
  end

  defp format_term({:apply, fun, arg}, depth) do
    "[ #{format_term(fun, depth)} #{format_term(arg, depth)} ]"
  end

  defp format_term(:error, _depth), do: "(error)"

  defp format_term({:builtin, name}, _depth) do
    "(builtin #{BuiltinInfo.to_name(name)})"
  end

  defp format_term({:constr, tag, []}, _depth) do
    "(constr #{tag})"
  end

  defp format_term({:constr, tag, fields}, depth) do
    formatted = Enum.map_join(fields, " ", &format_term(&1, depth))
    "(constr #{tag} #{formatted})"
  end

  defp format_term({:case, scrut, branches}, depth) do
    case Tuple.to_list(branches) do
      [] ->
        "(case #{format_term(scrut, depth)})"

      list ->
        formatted = Enum.map_join(list, " ", &format_term(&1, depth))
        "(case #{format_term(scrut, depth)} #{formatted})"
    end
  end

  defp format_term({:con, :data, val}, _depth) do
    "(con data (#{format_data(val)}))"
  end

  defp format_term({:con, type, val}, _depth) do
    "(con #{format_type(type)} #{format_value(type, val)})"
  end

  defp format_type(:integer), do: "integer"
  defp format_type(:bytestring), do: "bytestring"
  defp format_type(:string), do: "string"
  defp format_type(:unit), do: "unit"
  defp format_type(:bool), do: "bool"
  defp format_type(:data), do: "data"
  defp format_type(:bls12_381_g1_element), do: "bls12_381_G1_element"
  defp format_type(:bls12_381_g2_element), do: "bls12_381_G2_element"
  defp format_type(:bls12_381_ml_result), do: "bls12_381_mlresult"
  defp format_type(:value), do: "value"
  defp format_type({:list, inner}), do: "(list #{format_type(inner)})"
  defp format_type({:array, inner}), do: "(array #{format_type(inner)})"
  defp format_type({:pair, t1, t2}), do: "(pair #{format_type(t1)} #{format_type(t2)})"

  defp format_value(:integer, n), do: Integer.to_string(n)
  defp format_value(:bytestring, bin), do: "#" <> Base.encode16(bin, case: :lower)
  defp format_value(:string, str), do: "\"" <> escape_string(str) <> "\""
  defp format_value(:unit, :unit), do: "()"
  defp format_value(:bool, true), do: "True"
  defp format_value(:bool, false), do: "False"
  defp format_value(:data, data), do: format_data(data)

  defp format_value(:bls12_381_g1_element, point) do
    {:ok, compressed} = Crypto.bls12_381_g1_compress_point(point)
    "0x" <> Base.encode16(compressed, case: :lower)
  end

  defp format_value(:bls12_381_g2_element, point) do
    {:ok, compressed} = Crypto.bls12_381_g2_compress_point(point)
    "0x" <> Base.encode16(compressed, case: :lower)
  end

  defp format_value({:list, inner}, items) do
    "[" <> Enum.map_join(items, ", ", &format_value(inner, &1)) <> "]"
  end

  defp format_value({:array, inner}, arr) do
    "[" <> Enum.map_join(Tuple.to_list(arr), ", ", &format_value(inner, &1)) <> "]"
  end

  defp format_value({:pair, t1, t2}, {v1, v2}) do
    "(" <> format_value(t1, v1) <> ", " <> format_value(t2, v2) <> ")"
  end

  defp format_value(:value, {:value, entries, _sz, _neg}) do
    inner =
      Enum.map_join(entries, ", ", fn {ccy, tokens} ->
        toks =
          Enum.map_join(tokens, ", ", fn {tok, qty} ->
            "(##{Base.encode16(tok, case: :lower)}, #{qty})"
          end)

        "(##{Base.encode16(ccy, case: :lower)}, [#{toks}])"
      end)

    "[#{inner}]"
  end

  defp format_data({:i, n}), do: "I #{n}"
  defp format_data({:b, bin}), do: "B #" <> Base.encode16(bin, case: :lower)

  defp format_data({:constr, tag, fields}) do
    "Constr #{tag} [" <> Enum.map_join(fields, ", ", &format_data/1) <> "]"
  end

  defp format_data({:list, items}) do
    "List [" <> Enum.map_join(items, ", ", &format_data/1) <> "]"
  end

  defp format_data({:map, pairs}) do
    inner =
      Enum.map_join(pairs, ", ", fn {k, v} ->
        "(#{format_data(k)}, #{format_data(v)})"
      end)

    "Map [#{inner}]"
  end

  defp escape_string(str) do
    str
    |> String.to_charlist()
    |> escape_chars([])
    |> IO.iodata_to_binary()
  end

  defp escape_chars([], acc), do: Enum.reverse(acc)

  defp escape_chars([c | rest], acc) do
    escaped =
      case c do
        ?" -> "\\\""
        ?\\ -> "\\\\"
        ?\a -> "\\a"
        ?\b -> "\\b"
        ?\f -> "\\f"
        ?\n -> "\\n"
        ?\r -> "\\r"
        ?\t -> "\\t"
        ?\v -> "\\v"
        0x7F -> "\\DEL"
        n when n < 32 -> escape_ctrl(n)
        cp -> <<cp::utf8>>
      end

    escape_chars(rest, [escaped | acc])
  end

  defp escape_ctrl(0), do: "\\NUL"
  defp escape_ctrl(1), do: "\\SOH"
  defp escape_ctrl(2), do: "\\STX"
  defp escape_ctrl(3), do: "\\ETX"
  defp escape_ctrl(4), do: "\\EOT"
  defp escape_ctrl(5), do: "\\ENQ"
  defp escape_ctrl(6), do: "\\ACK"
  defp escape_ctrl(14), do: "\\SO"
  defp escape_ctrl(15), do: "\\SI"
  defp escape_ctrl(16), do: "\\DLE"
  defp escape_ctrl(17), do: "\\DC1"
  defp escape_ctrl(18), do: "\\DC2"
  defp escape_ctrl(19), do: "\\DC3"
  defp escape_ctrl(20), do: "\\DC4"
  defp escape_ctrl(21), do: "\\NAK"
  defp escape_ctrl(22), do: "\\SYN"
  defp escape_ctrl(23), do: "\\ETB"
  defp escape_ctrl(24), do: "\\CAN"
  defp escape_ctrl(25), do: "\\EM"
  defp escape_ctrl(26), do: "\\SUB"
  defp escape_ctrl(27), do: "\\ESC"
  defp escape_ctrl(28), do: "\\FS"
  defp escape_ctrl(29), do: "\\GS"
  defp escape_ctrl(30), do: "\\RS"
  defp escape_ctrl(31), do: "\\US"

  defp parse_version(s) do
    with {:ok, major, <<?., rest::binary>>} <- parse_uint(s),
         {:ok, minor, <<?., rest::binary>>} <- parse_uint(rest),
         {:ok, patch, rest} <- parse_uint(rest) do
      {:ok, {major, minor, patch}, rest}
    else
      _ -> {:error, :invalid_version}
    end
  end

  defp parse_term(<<?(, rest::binary>>, env, ctx) do
    rest = skip_ws(rest)

    with {:ok, kw, after_kw} <- parse_name(rest) do
      parse_paren_term(kw, skip_ws(after_kw), env, ctx)
    end
  end

  defp parse_term(<<?[, rest::binary>>, env, ctx) do
    with {:ok, first, rest} <- parse_term(skip_ws(rest), env, ctx),
         {:ok, second, rest} <- parse_term(skip_ws(rest), env, ctx) do
      parse_apply_rest(skip_ws(rest), {:apply, first, second}, env, ctx)
    end
  end

  defp parse_term(s, env, ctx) do
    with {:ok, name, rest} <- parse_name(s) do
      case lookup_env(env, name, 1) do
        0 when ctx.check_scope -> {:error, {:free_variable, name}}
        idx -> {:ok, {:var, idx}, rest}
      end
    end
  end

  defp parse_apply_rest(<<?], rest::binary>>, acc, _env, _ctx), do: {:ok, acc, rest}

  defp parse_apply_rest(s, acc, env, ctx) do
    with {:ok, arg, rest} <- parse_term(s, env, ctx) do
      parse_apply_rest(skip_ws(rest), {:apply, acc, arg}, env, ctx)
    end
  end

  defp parse_paren_term("lam", s, env, ctx) do
    with {:ok, var_name, rest} <- parse_name(s),
         {:ok, body, rest} <- parse_term(skip_ws(rest), [var_name | env], ctx),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, {:lam, body}, rest}
    end
  end

  defp parse_paren_term("delay", s, env, ctx) do
    with {:ok, body, rest} <- parse_term(s, env, ctx),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, {:delay, body}, rest}
    end
  end

  defp parse_paren_term("force", s, env, ctx) do
    with {:ok, body, rest} <- parse_term(s, env, ctx),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, {:force, body}, rest}
    end
  end

  defp parse_paren_term("error", s, _env, _ctx) do
    with {:ok, rest} <- expect_char(s, ?)) do
      {:ok, :error, rest}
    end
  end

  defp parse_paren_term("builtin", s, _env, ctx) do
    with {:ok, name, rest} <- parse_name(s),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)),
         {:ok, builtin} <- BuiltinInfo.from_name(name) do
      if ctx.check_builtins and
           not BuiltinInfo.available?(builtin, ctx.plutus_version, ctx.protocol_version) do
        {:error, {:builtin_not_available, builtin}}
      else
        {:ok, {:builtin, builtin}, rest}
      end
    end
  end

  defp parse_paren_term("con", s, _env, ctx) do
    with {:ok, type, rest} <- parse_type(s),
         :ok <- check_type_header_size(type, ctx),
         {:ok, val, rest} <- parse_const_value(skip_ws(rest), type, true),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, {:con, type, val}, rest}
    end
  end

  defp parse_paren_term("constr", s, env, %{version: {major, minor, _}} = ctx) do
    if {major, minor} < {1, 1} do
      {:error, :constr_not_available}
    else
      with {:ok, tag, rest} <- parse_uint(s),
           true <- tag <= @max_uint64 or {:error, :invalid_constr_tag},
           {:ok, fields, rest} <- parse_term_list(skip_ws(rest), env, ctx, []) do
        if ctx.protocol_version >= 11 and length(fields) > @max_constr_fields_pv11 do
          {:error, :constructor_too_wide}
        else
          {:ok, {:constr, tag, fields}, rest}
        end
      end
    end
  end

  defp parse_paren_term("case", s, env, %{version: {major, minor, _}} = ctx) do
    if {major, minor} < {1, 1} do
      {:error, :case_not_available}
    else
      with {:ok, scrut, rest} <- parse_term(s, env, ctx),
           {:ok, branches, rest} <- parse_term_list(skip_ws(rest), env, ctx, []) do
        {:ok, {:case, scrut, List.to_tuple(branches)}, rest}
      end
    end
  end

  defp parse_paren_term(other, _s, _env, _ctx), do: {:error, {:unknown_form, other}}

  defp parse_term_list(<<?), rest::binary>>, _env, _ctx, acc), do: {:ok, Enum.reverse(acc), rest}

  defp parse_term_list(s, env, ctx, acc) do
    with {:ok, term, rest} <- parse_term(s, env, ctx) do
      parse_term_list(skip_ws(rest), env, ctx, [term | acc])
    end
  end

  defp parse_type(<<?(, rest::binary>>) do
    with {:ok, kw, rest} <- parse_name(skip_ws(rest)) do
      case kw do
        "list" ->
          with {:ok, inner, rest} <- parse_type(skip_ws(rest)),
               {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
            {:ok, {:list, inner}, rest}
          end

        "array" ->
          with {:ok, inner, rest} <- parse_type(skip_ws(rest)),
               {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
            {:ok, {:array, inner}, rest}
          end

        "pair" ->
          with {:ok, t1, rest} <- parse_type(skip_ws(rest)),
               {:ok, t2, rest} <- parse_type(skip_ws(rest)),
               {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
            {:ok, {:pair, t1, t2}, rest}
          end

        _ ->
          {:error, {:unknown_type, kw}}
      end
    end
  end

  defp parse_type(s) do
    with {:ok, name, rest} <- parse_name(s) do
      case name do
        "integer" -> {:ok, :integer, rest}
        "bytestring" -> {:ok, :bytestring, rest}
        "string" -> {:ok, :string, rest}
        "unit" -> {:ok, :unit, rest}
        "bool" -> {:ok, :bool, rest}
        "data" -> {:ok, :data, rest}
        "bls12_381_G1_element" -> {:ok, :bls12_381_g1_element, rest}
        "bls12_381_G2_element" -> {:ok, :bls12_381_g2_element, rest}
        "bls12_381_mlresult" -> {:ok, :bls12_381_ml_result, rest}
        "value" -> {:ok, :value, rest}
        _ -> {:error, {:unknown_type, name}}
      end
    end
  end

  defp check_type_header_size(type, %{protocol_version: pv}) when pv >= 11 do
    if type_tag_count(type) > @max_type_header_tags_pv11 do
      {:error, :type_header_too_long}
    else
      :ok
    end
  end

  defp check_type_header_size(_type, _ctx), do: :ok

  defp type_tag_count({:list, inner}), do: 2 + type_tag_count(inner)
  defp type_tag_count({:array, inner}), do: 2 + type_tag_count(inner)
  defp type_tag_count({:pair, t1, t2}), do: 3 + type_tag_count(t1) + type_tag_count(t2)
  defp type_tag_count(_), do: 1

  defp parse_const_value(s, :integer, _top), do: parse_signed_int(s)

  defp parse_const_value(<<?#, rest::binary>>, :bytestring, _top) do
    parse_hex_bytes(rest)
  end

  defp parse_const_value(_, :bytestring, _top), do: {:error, :expected_bytestring}

  defp parse_const_value(<<?", rest::binary>>, :string, _top) do
    parse_string_literal(rest, [])
  end

  defp parse_const_value(_, :string, _top), do: {:error, :expected_string}

  defp parse_const_value(<<?(, rest::binary>>, :unit, _top) do
    with {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, :unit, rest}
    end
  end

  defp parse_const_value(_, :unit, _top), do: {:error, :expected_unit}

  defp parse_const_value(s, :bool, _top) do
    with {:ok, name, rest} <- parse_name(s) do
      case name do
        "True" -> {:ok, true, rest}
        "False" -> {:ok, false, rest}
        _ -> {:error, :expected_bool}
      end
    end
  end

  defp parse_const_value(<<"0x", rest::binary>>, :bls12_381_g1_element, _top) do
    with {:ok, bytes, rest} <- parse_hex_bytes(rest),
         {:ok, point} <- Crypto.bls12_381_g1_uncompress_point(bytes) do
      {:ok, point, rest}
    else
      _ -> {:error, :invalid_bls_g1}
    end
  end

  defp parse_const_value(_, :bls12_381_g1_element, _top), do: {:error, :expected_bls_g1}

  defp parse_const_value(<<"0x", rest::binary>>, :bls12_381_g2_element, _top) do
    with {:ok, bytes, rest} <- parse_hex_bytes(rest),
         {:ok, point} <- Crypto.bls12_381_g2_uncompress_point(bytes) do
      {:ok, point, rest}
    else
      _ -> {:error, :invalid_bls_g2}
    end
  end

  defp parse_const_value(_, :bls12_381_g2_element, _top), do: {:error, :expected_bls_g2}

  defp parse_const_value(_, :bls12_381_ml_result, _top), do: {:error, :bls_ml_result_literal}

  defp parse_const_value(s, :data, true) do
    case s do
      <<?(, rest::binary>> ->
        with {:ok, data, rest} <- parse_data(skip_ws(rest)),
             {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
          {:ok, data, rest}
        end

      _ ->
        parse_data(s)
    end
  end

  defp parse_const_value(s, :data, false) do
    case s do
      <<?(, rest::binary>> ->
        with {:ok, data, rest} <- parse_data(skip_ws(rest)),
             {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
          {:ok, data, rest}
        end

      _ ->
        parse_data(s)
    end
  end

  defp parse_const_value(<<?[, rest::binary>>, {:list, inner}, _top) do
    parse_bracket_list(skip_ws(rest), fn s -> parse_const_value(s, inner, false) end, [])
  end

  defp parse_const_value(_, {:list, _}, _top), do: {:error, :expected_list}

  defp parse_const_value(<<?[, rest::binary>>, {:array, inner}, _top) do
    with {:ok, items, rest} <-
           parse_bracket_list(skip_ws(rest), fn s -> parse_const_value(s, inner, false) end, []) do
      {:ok, List.to_tuple(items), rest}
    end
  end

  defp parse_const_value(_, {:array, _}, _top), do: {:error, :expected_array}

  defp parse_const_value(<<?(, rest::binary>>, {:pair, t1, t2}, _top) do
    with {:ok, v1, rest} <- parse_const_value(skip_ws(rest), t1, false),
         {:ok, rest} <- expect_char(skip_ws(rest), ?,),
         {:ok, v2, rest} <- parse_const_value(skip_ws(rest), t2, false),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, {v1, v2}, rest}
    end
  end

  defp parse_const_value(_, {:pair, _, _}, _top), do: {:error, :expected_pair}

  defp parse_const_value(<<?[, rest::binary>>, :value, _top) do
    with {:ok, entries, rest} <- parse_bracket_list(skip_ws(rest), &parse_value_entry/1, []),
         {:ok, value} <- Value.from_entries(entries) do
      {:ok, value, rest}
    end
  end

  defp parse_const_value(_, :value, _top), do: {:error, :expected_value}

  defp parse_value_entry(<<?(, rest::binary>>) do
    with {:ok, ccy, rest} <- parse_const_value(skip_ws(rest), :bytestring, false),
         {:ok, rest} <- expect_char(skip_ws(rest), ?,),
         {:ok, rest} <- expect_char(skip_ws(rest), ?[),
         {:ok, tokens, rest} <- parse_bracket_list(skip_ws(rest), &parse_value_token/1, []),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, {ccy, tokens}, rest}
    end
  end

  defp parse_value_entry(_), do: {:error, :invalid_value_entry}

  defp parse_value_token(<<?(, rest::binary>>) do
    with {:ok, tok, rest} <- parse_const_value(skip_ws(rest), :bytestring, false),
         {:ok, rest} <- expect_char(skip_ws(rest), ?,),
         {:ok, qty, rest} <- parse_signed_int(skip_ws(rest)),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, {tok, qty}, rest}
    end
  end

  defp parse_value_token(_), do: {:error, :invalid_value_token}

  defp parse_data(s) do
    with {:ok, tag, rest} <- parse_name(s) do
      rest = skip_ws(rest)

      case tag do
        "I" ->
          with {:ok, n, rest} <- parse_signed_int(rest) do
            {:ok, {:i, n}, rest}
          end

        "B" ->
          case rest do
            <<?#, hex_rest::binary>> ->
              with {:ok, bin, rest} <- parse_hex_bytes(hex_rest) do
                {:ok, {:b, bin}, rest}
              end

            _ ->
              {:error, :expected_data_bytestring}
          end

        "Constr" ->
          with {:ok, constr_tag, rest} <- parse_uint(rest),
               {:ok, rest} <- expect_char(skip_ws(rest), ?[),
               {:ok, fields, rest} <- parse_bracket_list(skip_ws(rest), &parse_data_elem/1, []) do
            {:ok, {:constr, constr_tag, fields}, rest}
          end

        "List" ->
          with {:ok, rest} <- expect_char(rest, ?[),
               {:ok, items, rest} <- parse_bracket_list(skip_ws(rest), &parse_data_elem/1, []) do
            {:ok, {:list, items}, rest}
          end

        "Map" ->
          with {:ok, rest} <- expect_char(rest, ?[),
               {:ok, pairs, rest} <- parse_bracket_list(skip_ws(rest), &parse_data_pair/1, []) do
            {:ok, {:map, pairs}, rest}
          end

        _ ->
          {:error, {:unknown_data_constructor, tag}}
      end
    end
  end

  defp parse_data_elem(<<?(, rest::binary>>) do
    with {:ok, d, rest} <- parse_data(skip_ws(rest)),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, d, rest}
    end
  end

  defp parse_data_elem(s), do: parse_data(s)

  defp parse_data_pair(<<?(, rest::binary>>) do
    with {:ok, k, rest} <- parse_data_elem(skip_ws(rest)),
         {:ok, rest} <- expect_char(skip_ws(rest), ?,),
         {:ok, v, rest} <- parse_data_elem(skip_ws(rest)),
         {:ok, rest} <- expect_char(skip_ws(rest), ?)) do
      {:ok, {k, v}, rest}
    end
  end

  defp parse_data_pair(_), do: {:error, :expected_data_pair}

  defp parse_bracket_list(<<?], rest::binary>>, _elem_fn, []), do: {:ok, [], rest}

  defp parse_bracket_list(s, elem_fn, []) do
    with {:ok, first, rest} <- elem_fn.(s) do
      parse_bracket_list_more(skip_ws(rest), elem_fn, [first])
    end
  end

  defp parse_bracket_list_more(<<?], rest::binary>>, _elem_fn, acc) do
    {:ok, Enum.reverse(acc), rest}
  end

  defp parse_bracket_list_more(<<?,, rest::binary>>, elem_fn, acc) do
    with {:ok, elem, rest} <- elem_fn.(skip_ws(rest)) do
      parse_bracket_list_more(skip_ws(rest), elem_fn, [elem | acc])
    end
  end

  defp parse_bracket_list_more(_, _elem_fn, _acc), do: {:error, :expected_list_separator}

  defp parse_signed_int(<<?-, rest::binary>>) do
    with {:ok, n, rest} <- parse_uint(rest) do
      {:ok, -n, rest}
    end
  end

  defp parse_signed_int(<<?+, rest::binary>>) do
    parse_uint(rest)
  end

  defp parse_signed_int(s), do: parse_uint(s)

  defp parse_uint(<<c, _::binary>> = s) when c in ?0..?9 do
    {digits, rest} = take_digits(s, 0)
    {:ok, String.to_integer(digits), rest}
  end

  defp parse_uint(_), do: {:error, :expected_integer}

  defp take_digits(s, len) do
    case s do
      <<_::binary-size(len), c, _::binary>> when c in ?0..?9 ->
        take_digits(s, len + 1)

      _ ->
        {binary_part(s, 0, len), binary_part(s, len, byte_size(s) - len)}
    end
  end

  defp parse_hex_bytes(s) do
    {hex, rest} = take_hex(s, 0)

    cond do
      rem(byte_size(hex), 2) != 0 ->
        {:error, :odd_hex_length}

      has_invalid_hex_continuation?(rest) ->
        {:error, :invalid_hex_character}

      true ->
        {:ok, Base.decode16!(hex, case: :mixed), rest}
    end
  end

  defp has_invalid_hex_continuation?(<<c, _::binary>>)
       when c in ?g..?z or c in ?G..?Z or c == ?_ or c == ?- or c == ?' do
    true
  end

  defp has_invalid_hex_continuation?(_), do: false

  defp take_hex(s, len) do
    case s do
      <<_::binary-size(len), c, _::binary>>
      when c in ?0..?9 or c in ?a..?f or c in ?A..?F ->
        take_hex(s, len + 1)

      _ ->
        {binary_part(s, 0, len), binary_part(s, len, byte_size(s) - len)}
    end
  end

  defp parse_string_literal(<<?", rest::binary>>, acc) do
    {:ok, IO.iodata_to_binary(Enum.reverse(acc)), rest}
  end

  defp parse_string_literal(<<?\\, rest::binary>>, acc) do
    case parse_escape(rest) do
      {:ok, :empty, next} -> parse_string_literal(next, acc)
      {:ok, chunk, next} -> parse_string_literal(next, [chunk | acc])
      {:error, _} = err -> err
    end
  end

  defp parse_string_literal(<<>>, _acc), do: {:error, :unterminated_string}

  defp parse_string_literal(<<c::utf8, rest::binary>>, acc) do
    parse_string_literal(rest, [<<c::utf8>> | acc])
  end

  defp parse_string_literal(_, _acc), do: {:error, :invalid_utf8}

  defp parse_escape(<<?a, rest::binary>>), do: {:ok, <<7>>, rest}
  defp parse_escape(<<?b, rest::binary>>), do: {:ok, <<8>>, rest}
  defp parse_escape(<<?f, rest::binary>>), do: {:ok, <<12>>, rest}
  defp parse_escape(<<?n, rest::binary>>), do: {:ok, <<10>>, rest}
  defp parse_escape(<<?r, rest::binary>>), do: {:ok, <<13>>, rest}
  defp parse_escape(<<?t, rest::binary>>), do: {:ok, <<9>>, rest}
  defp parse_escape(<<?v, rest::binary>>), do: {:ok, <<11>>, rest}
  defp parse_escape(<<?\\, rest::binary>>), do: {:ok, <<?\\>>, rest}
  defp parse_escape(<<?", rest::binary>>), do: {:ok, <<?">>, rest}
  defp parse_escape(<<?', rest::binary>>), do: {:ok, <<?'>>, rest}
  defp parse_escape(<<?&, rest::binary>>), do: {:ok, :empty, rest}

  defp parse_escape(<<?^, c, rest::binary>>) when c in ?@..?_, do: {:ok, <<c - ?@>>, rest}

  defp parse_escape(<<?x, rest::binary>>) do
    {digits, next} = take_hex(rest, 0)

    if digits == "" do
      {:error, :invalid_hex_escape}
    else
      codepoint_from_int(String.to_integer(digits, 16), next)
    end
  end

  defp parse_escape(<<?o, rest::binary>>) do
    {digits, next} = take_octal(rest, 0)

    if digits == "" do
      {:error, :invalid_octal_escape}
    else
      codepoint_from_int(String.to_integer(digits, 8), next)
    end
  end

  defp parse_escape(<<c, _::binary>> = s) when c in ?0..?9 do
    {digits, next} = take_digits(s, 0)
    codepoint_from_int(String.to_integer(digits, 10), next)
  end

  defp parse_escape(<<c, rest::binary>>) when c in [?\s, ?\t, ?\n, ?\r, ?\f, ?\v] do
    parse_string_gap(rest)
  end

  defp parse_escape(<<"NUL", rest::binary>>), do: {:ok, <<0>>, rest}
  defp parse_escape(<<"SOH", rest::binary>>), do: {:ok, <<1>>, rest}
  defp parse_escape(<<"STX", rest::binary>>), do: {:ok, <<2>>, rest}
  defp parse_escape(<<"ETX", rest::binary>>), do: {:ok, <<3>>, rest}
  defp parse_escape(<<"EOT", rest::binary>>), do: {:ok, <<4>>, rest}
  defp parse_escape(<<"ENQ", rest::binary>>), do: {:ok, <<5>>, rest}
  defp parse_escape(<<"ACK", rest::binary>>), do: {:ok, <<6>>, rest}
  defp parse_escape(<<"BEL", rest::binary>>), do: {:ok, <<7>>, rest}
  defp parse_escape(<<"BS", rest::binary>>), do: {:ok, <<8>>, rest}
  defp parse_escape(<<"HT", rest::binary>>), do: {:ok, <<9>>, rest}
  defp parse_escape(<<"LF", rest::binary>>), do: {:ok, <<10>>, rest}
  defp parse_escape(<<"VT", rest::binary>>), do: {:ok, <<11>>, rest}
  defp parse_escape(<<"FF", rest::binary>>), do: {:ok, <<12>>, rest}
  defp parse_escape(<<"CR", rest::binary>>), do: {:ok, <<13>>, rest}
  defp parse_escape(<<"SO", rest::binary>>), do: {:ok, <<14>>, rest}
  defp parse_escape(<<"SI", rest::binary>>), do: {:ok, <<15>>, rest}
  defp parse_escape(<<"DLE", rest::binary>>), do: {:ok, <<16>>, rest}
  defp parse_escape(<<"DC1", rest::binary>>), do: {:ok, <<17>>, rest}
  defp parse_escape(<<"DC2", rest::binary>>), do: {:ok, <<18>>, rest}
  defp parse_escape(<<"DC3", rest::binary>>), do: {:ok, <<19>>, rest}
  defp parse_escape(<<"DC4", rest::binary>>), do: {:ok, <<20>>, rest}
  defp parse_escape(<<"NAK", rest::binary>>), do: {:ok, <<21>>, rest}
  defp parse_escape(<<"SYN", rest::binary>>), do: {:ok, <<22>>, rest}
  defp parse_escape(<<"ETB", rest::binary>>), do: {:ok, <<23>>, rest}
  defp parse_escape(<<"CAN", rest::binary>>), do: {:ok, <<24>>, rest}
  defp parse_escape(<<"EM", rest::binary>>), do: {:ok, <<25>>, rest}
  defp parse_escape(<<"SUB", rest::binary>>), do: {:ok, <<26>>, rest}
  defp parse_escape(<<"ESC", rest::binary>>), do: {:ok, <<27>>, rest}
  defp parse_escape(<<"FS", rest::binary>>), do: {:ok, <<28>>, rest}
  defp parse_escape(<<"GS", rest::binary>>), do: {:ok, <<29>>, rest}
  defp parse_escape(<<"RS", rest::binary>>), do: {:ok, <<30>>, rest}
  defp parse_escape(<<"US", rest::binary>>), do: {:ok, <<31>>, rest}
  defp parse_escape(<<"SP", rest::binary>>), do: {:ok, <<32>>, rest}
  defp parse_escape(<<"DEL", rest::binary>>), do: {:ok, <<127>>, rest}
  defp parse_escape(_), do: {:error, :invalid_escape}

  defp parse_string_gap(<<c, rest::binary>>) when c in [?\s, ?\t, ?\n, ?\r, ?\f, ?\v] do
    parse_string_gap(rest)
  end

  defp parse_string_gap(<<?\\, rest::binary>>), do: {:ok, :empty, rest}
  defp parse_string_gap(_), do: {:error, :invalid_string_gap}

  defp codepoint_from_int(cp, rest)
       when cp >= 0 and cp <= 0x10FFFF and not (cp >= 0xD800 and cp <= 0xDFFF) do
    {:ok, <<cp::utf8>>, rest}
  end

  defp codepoint_from_int(_, _rest), do: {:error, :invalid_unicode_codepoint}

  defp take_octal(s, len) do
    case s do
      <<_::binary-size(len), c, _::binary>> when c in ?0..?7 ->
        take_octal(s, len + 1)

      _ ->
        {binary_part(s, 0, len), binary_part(s, len, byte_size(s) - len)}
    end
  end

  defp parse_name(<<c, _::binary>> = s)
       when c in ?a..?z or c in ?A..?Z or c == ?_ do
    {name, rest} = take_name_chars(s, 1)
    {:ok, name, rest}
  end

  defp parse_name(_), do: {:error, :expected_name}

  defp take_name_chars(s, len) do
    case s do
      <<_::binary-size(len), c, _::binary>>
      when c in ?a..?z or c in ?A..?Z or c in ?0..?9 or c == ?_ or c == ?- or c == ?' ->
        take_name_chars(s, len + 1)

      _ ->
        {binary_part(s, 0, len), binary_part(s, len, byte_size(s) - len)}
    end
  end

  defp lookup_env([], _name, _idx), do: 0
  defp lookup_env([name | _rest], name, idx), do: idx
  defp lookup_env([_ | rest], name, idx), do: lookup_env(rest, name, idx + 1)

  defp expect_char(<<c, rest::binary>>, c), do: {:ok, rest}
  defp expect_char(_, expected), do: {:error, {:expected_char, expected}}

  defp expect_keyword(s, kw) do
    with {:ok, ^kw, rest} <- parse_name(s) do
      {:ok, rest}
    else
      _ -> {:error, {:expected_keyword, kw}}
    end
  end

  defp skip_ws(<<c, rest::binary>>) when c in [?\s, ?\t, ?\n, ?\r, ?\f, ?\v] do
    skip_ws(rest)
  end

  defp skip_ws(<<"--", rest::binary>>) do
    skip_ws(skip_line_comment(rest))
  end

  defp skip_ws(s), do: s

  defp skip_line_comment(<<?\n, rest::binary>>), do: rest
  defp skip_line_comment(<<_, rest::binary>>), do: skip_line_comment(rest)
  defp skip_line_comment(<<>>), do: <<>>
end
