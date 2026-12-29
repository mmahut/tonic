defmodule Codec.Conway.Helpers do
  alias Cbor.Annotated

  @max_uint16 65_535
  @max_uint32 4_294_967_295
  @max_uint64 18_446_744_073_709_551_615
  @min_int64 -9_223_372_036_854_775_808
  @max_int64 9_223_372_036_854_775_807

  def max_uint16, do: @max_uint16
  def max_uint32, do: @max_uint32
  def max_uint64, do: @max_uint64
  def min_int64, do: @min_int64
  def max_int64, do: @max_int64

  def decode_uint(%Annotated{term: {:uint, n}}) when n >= 0 and n <= @max_uint64, do: {:ok, n}
  def decode_uint(_), do: {:error, :expected_uint}

  def decode_uint_range(%Annotated{term: {:uint, n}}, min, max) when n >= min and n <= max do
    {:ok, n}
  end

  def decode_uint_range(_, _min, _max), do: {:error, :uint_out_of_range}

  def decode_int64(%Annotated{term: {:uint, n}}) when n <= @max_int64, do: {:ok, n}
  def decode_int64(%Annotated{term: {:nint, n}}) when n >= @min_int64, do: {:ok, n}
  def decode_int64(_), do: {:error, :expected_int64}

  def decode_nonzero_int64(%Annotated{} = ann) do
    with {:ok, n} <- decode_int64(ann) do
      if n != 0, do: {:ok, n}, else: {:error, :zero_not_allowed}
    end
  end

  def decode_bool(%Annotated{term: {:simple, 20}}), do: {:ok, false}
  def decode_bool(%Annotated{term: {:simple, 21}}), do: {:ok, true}
  def decode_bool(_), do: {:error, :expected_bool}

  def decode_nullable(%Annotated{term: {:simple, 22}}, _fun), do: {:ok, nil}
  def decode_nullable(%Annotated{} = ann, fun), do: fun.(ann)

  def encode_nullable(nil, _fun), do: {:simple, 22}
  def encode_nullable(val, fun), do: fun.(val)

  def normalize_opts(opts) when is_list(opts), do: opts
  def normalize_opts(era) when is_atom(era), do: [era: era]
  def normalize_opts(_), do: []

  def allow_indefinite?(opts) when is_list(opts) do
    Keyword.get(opts, :allow_indefinite, Keyword.get(opts, :era) in [:dijkstra, :dijkstra_sub])
  end

  def allow_indefinite?(era) when is_atom(era), do: era in [:dijkstra, :dijkstra_sub]
  def allow_indefinite?(_), do: false

  def decode_bytes(ann, opts \\ [])

  def decode_bytes(%Annotated{term: {:bytes, b}}, _opts), do: {:ok, b}

  def decode_bytes(%Annotated{term: {:bytes_indef, chunks}}, opts) do
    if allow_indefinite?(opts),
      do: {:ok, IO.iodata_to_binary(chunks)},
      else: {:error, :expected_definite_bytes}
  end

  def decode_bytes(_, _opts), do: {:error, :expected_definite_bytes}

  def decode_fixed_bytes(%Annotated{} = ann, len, opts \\ []) do
    with {:ok, b} <- decode_bytes(ann, opts) do
      if byte_size(b) == len,
        do: {:ok, b},
        else: {:error, {:invalid_byte_length, len, byte_size(b)}}
    end
  end

  def decode_bounded_bytes_len(%Annotated{} = ann, max_len, opts \\ []) do
    with {:ok, b} <- decode_bytes(ann, opts) do
      if byte_size(b) <= max_len, do: {:ok, b}, else: {:error, {:bytes_too_long, max_len}}
    end
  end

  def decode_text(ann, opts \\ [])

  def decode_text(%Annotated{term: {:text, t}}, _opts), do: {:ok, t}

  def decode_text(%Annotated{term: {:text_indef, chunks}}, opts) do
    if allow_indefinite?(opts),
      do: {:ok, IO.iodata_to_binary(chunks)},
      else: {:error, :expected_definite_text}
  end

  def decode_text(_, _opts), do: {:error, :expected_definite_text}

  def decode_bounded_text(%Annotated{} = ann, max_bytes, opts \\ []) do
    with {:ok, t} <- decode_text(ann, opts) do
      if byte_size(t) <= max_bytes, do: {:ok, t}, else: {:error, {:text_too_long, max_bytes}}
    end
  end

  def decode_integer(ann, opts \\ [])

  def decode_integer(%Annotated{term: {:uint, n}}, _opts), do: {:ok, n}
  def decode_integer(%Annotated{term: {:nint, n}}, _opts), do: {:ok, n}

  def decode_integer(%Annotated{term: {:tag, 2, inner}, raw: <<0xC2, _::binary>>}, opts) do
    with {:ok, bytes} <- decode_bytes(inner, opts) do
      {:ok, bytes_to_uint(bytes)}
    end
  end

  def decode_integer(%Annotated{term: {:tag, 3, inner}, raw: <<0xC3, _::binary>>}, opts) do
    with {:ok, bytes} <- decode_bytes(inner, opts) do
      {:ok, -1 - bytes_to_uint(bytes)}
    end
  end

  def decode_integer(_, _opts), do: {:error, :expected_integer}

  defp bytes_to_uint(<<>>), do: 0
  defp bytes_to_uint(bin), do: :binary.decode_unsigned(bin, :big)

  def decode_array(%Annotated{term: {:array, items}}), do: {:ok, items}
  def decode_array(%Annotated{term: {:array_indef, items}}), do: {:ok, items}
  def decode_array(_), do: {:error, :expected_array}

  def decode_definite_array(ann, opts \\ [])

  def decode_definite_array(%Annotated{term: {:array, items}}, _opts), do: {:ok, items}

  def decode_definite_array(%Annotated{term: {:array_indef, items}}, opts) do
    if allow_indefinite?(opts), do: {:ok, items}, else: {:error, :expected_definite_array}
  end

  def decode_definite_array(_, _opts), do: {:error, :expected_definite_array}

  def decode_map(%Annotated{term: {:map, entries}}), do: {:ok, entries}
  def decode_map(%Annotated{term: {:map_indef, entries}}), do: {:ok, entries}
  def decode_map(_), do: {:error, :expected_map}

  def decode_list(%Annotated{} = ann, elem_decoder) do
    with {:ok, items} <- decode_array(ann) do
      map_ok(items, elem_decoder)
    end
  end

  def decode_nonempty_list(%Annotated{} = ann, elem_decoder) do
    with {:ok, list} <- decode_list(ann, elem_decoder) do
      if list != [], do: {:ok, list}, else: {:error, :empty_list}
    end
  end

  def decode_nonempty_list_or_set(%Annotated{term: {:tag, 258, inner}}, elem_decoder) do
    with {:ok, items} <- decode_array(inner),
         {:ok, decoded} <- map_ok(items, elem_decoder),
         :ok <- check_nonempty(decoded, true) do
      {:ok, {true, decoded}}
    end
  end

  def decode_nonempty_list_or_set(%Annotated{} = ann, elem_decoder) do
    with {:ok, items} <- decode_array(ann),
         {:ok, decoded} <- map_ok(items, elem_decoder),
         :ok <- check_nonempty(decoded, true) do
      {:ok, {false, decoded}}
    end
  end

  def decode_set(%Annotated{term: {:tag, 258, inner}}, elem_decoder, opts) do
    era = Keyword.get(opts, :era, :conway)
    allow_tag_258? = Keyword.get(opts, :allow_tag_258, era in [:conway, :dijkstra, :dijkstra_sub])

    if allow_tag_258? do
      decode_set_items(inner, elem_decoder, Keyword.put(opts, :tagged, true))
    else
      {:error, :tag_258_not_allowed}
    end
  end

  def decode_set(%Annotated{} = ann, elem_decoder, opts) do
    decode_set_items(ann, elem_decoder, Keyword.put(opts, :tagged, false))
  end

  defp decode_set_items(ann, elem_decoder, opts) do
    nonempty = Keyword.get(opts, :nonempty, false)
    unique = Keyword.get(opts, :unique, true)
    key_fn = Keyword.get(opts, :key_fn, & &1)

    with {:ok, items} <- decode_array(ann),
         {:ok, decoded} <- map_ok(items, elem_decoder),
         :ok <- check_nonempty(decoded, nonempty) do
      if unique do
        with :ok <- check_unique(decoded, key_fn) do
          {:ok, {Keyword.get(opts, :tagged, false), decoded}}
        end
      else
        {:ok, {Keyword.get(opts, :tagged, false), Enum.uniq_by(decoded, key_fn)}}
      end
    end
  end

  def encode_set({_tagged, items}, elem_encoder) do
    {:tag, 258, {:array, Enum.map(items, elem_encoder)}}
  end

  def credential_sort_key({tag, hash}), do: {if(tag == 1, do: 0, else: 1), hash}

  def reward_account_sort_key(<<header::4, network::4, hash::binary>>) do
    {network, if(header == 15, do: 0, else: 1), hash}
  end

  def decode_map_unique(%Annotated{} = ann, key_decoder, val_decoder, opts \\ []) do
    nonempty = Keyword.get(opts, :nonempty, false)
    unique = Keyword.get(opts, :unique, true)
    key_norm = Keyword.get(opts, :key_norm, & &1)

    with {:ok, entries} <- decode_map(ann),
         :ok <- check_nonempty(entries, nonempty) do
      decode_map_entries(entries, key_decoder, val_decoder, key_norm, unique, %{}, [])
    end
  end

  defp decode_map_entries([], _kd, _vd, _kn, _unique, _seen, acc),
    do: {:ok, Enum.reverse(acc)}

  defp decode_map_entries([{k_ann, v_ann} | rest], kd, vd, kn, true, seen, acc) do
    with {:ok, k} <- kd.(k_ann),
         norm_k = kn.(k),
         false <- Map.has_key?(seen, norm_k),
         {:ok, v} <- vd.(v_ann) do
      decode_map_entries(rest, kd, vd, kn, true, Map.put(seen, norm_k, true), [{k, v} | acc])
    else
      true -> {:error, :duplicate_map_key}
      {:error, _} = err -> err
    end
  end

  defp decode_map_entries([{k_ann, v_ann} | rest], kd, vd, kn, false, seen, acc) do
    with {:ok, k} <- kd.(k_ann),
         {:ok, v} <- vd.(v_ann) do
      norm_k = kn.(k)

      if Map.has_key?(seen, norm_k) do
        updated =
          Enum.map(acc, fn {ek, _} = pair ->
            if kn.(ek) == norm_k, do: {k, v}, else: pair
          end)

        decode_map_entries(rest, kd, vd, kn, false, seen, updated)
      else
        decode_map_entries(rest, kd, vd, kn, false, Map.put(seen, norm_k, true), [{k, v} | acc])
      end
    end
  end

  def decode_uint_map(%Annotated{} = ann, allowed_keys) do
    with {:ok, entries} <- decode_map(ann) do
      decode_uint_map_entries(entries, allowed_keys, %{})
    end
  end

  defp decode_uint_map_entries([], _allowed, acc), do: {:ok, acc}

  defp decode_uint_map_entries([{k_ann, v_ann} | rest], allowed, acc) do
    with {:ok, k} <- decode_uint(k_ann) do
      cond do
        Map.has_key?(acc, k) -> {:error, {:duplicate_map_key, k}}
        allowed != :any and not MapSet.member?(allowed, k) -> {:error, {:unknown_map_key, k}}
        true -> decode_uint_map_entries(rest, allowed, Map.put(acc, k, v_ann))
      end
    end
  end

  @max_rational_magnitude Bitwise.bsl(1, 2048)

  def decode_unit_interval(ann, opts \\ [])

  def decode_unit_interval(%Annotated{term: {:tag, 30, inner}}, opts) do
    with {:ok, [n_ann, d_ann]} <- decode_array(inner),
         {:ok, n} <- decode_integer(n_ann, opts),
         {:ok, d} <- decode_integer(d_ann, opts),
         true <- d != 0,
         true <- abs(n) < @max_rational_magnitude and abs(d) < @max_rational_magnitude,
         true <-
           not allow_indefinite?(opts) or
             (n >= 0 and n <= @max_uint64 and d >= 1 and d <= @max_uint64),
         {rn, rd} = reduce_signed_rational(n, d),
         true <- rn >= 0 and rn <= rd and rd <= @max_uint64 do
      {:ok, {rn, rd}}
    else
      _ -> {:error, :invalid_unit_interval}
    end
  end

  def decode_unit_interval(_, _opts), do: {:error, :expected_tag_30}

  def decode_nonnegative_interval(ann, opts \\ [])

  def decode_nonnegative_interval(%Annotated{term: {:tag, 30, inner}}, opts) do
    with {:ok, [n_ann, d_ann]} <- decode_array(inner),
         {:ok, n} <- decode_integer(n_ann, opts),
         {:ok, d} <- decode_integer(d_ann, opts),
         true <- d != 0,
         true <- abs(n) < @max_rational_magnitude and abs(d) < @max_rational_magnitude,
         true <-
           not allow_indefinite?(opts) or
             (n >= 0 and n <= @max_uint64 and d >= 1 and d <= @max_uint64),
         {rn, rd} = reduce_signed_rational(n, d),
         true <- rn >= 0 and rn <= @max_uint64 and rd >= 1 and rd <= @max_uint64 do
      {:ok, {rn, rd}}
    else
      _ -> {:error, :invalid_nonnegative_interval}
    end
  end

  def decode_nonnegative_interval(_, _opts), do: {:error, :expected_tag_30}

  def encode_rational({n, d}) do
    {:tag, 30, {:array, [{:uint, n}, {:uint, d}]}}
  end

  def reduce_signed_rational(0, _d), do: {0, 1}

  def reduce_signed_rational(n, d) when d < 0, do: reduce_signed_rational(-n, -d)

  def reduce_signed_rational(n, d) do
    g = Integer.gcd(abs(n), d)
    {div(n, g), div(d, g)}
  end

  def map_ok(list, fun), do: do_map_ok(list, fun, [])

  defp do_map_ok([], _fun, acc), do: {:ok, Enum.reverse(acc)}

  defp do_map_ok([h | t], fun, acc) do
    case fun.(h) do
      {:ok, v} -> do_map_ok(t, fun, [v | acc])
      {:error, _} = err -> err
    end
  end

  def check_nonempty([], true), do: {:error, :empty_collection}
  def check_nonempty(_, _), do: :ok

  def check_unique(items, key_fn), do: do_check_unique(items, key_fn, MapSet.new())

  defp do_check_unique([], _key_fn, _seen), do: :ok

  defp do_check_unique([h | t], key_fn, seen) do
    k = key_fn.(h)

    if MapSet.member?(seen, k) do
      {:error, :duplicate_element}
    else
      do_check_unique(t, key_fn, MapSet.put(seen, k))
    end
  end
end
