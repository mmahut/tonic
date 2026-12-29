defmodule Codec.Conway.Plutus do
  alias Cbor.Annotated
  alias Codec.Conway.{Certificates, Helpers}

  def decode_big_int(%Annotated{term: {:uint, n}}), do: {:ok, n}
  def decode_big_int(%Annotated{term: {:nint, n}}), do: {:ok, n}

  def decode_big_int(%Annotated{term: {:tag, 2, inner}, raw: <<0xC2, _::binary>>}) do
    with {:ok, bytes} <- decode_bounded_bytes(inner) do
      {:ok, bytes_to_uint(bytes)}
    end
  end

  def decode_big_int(%Annotated{term: {:tag, 3, inner}, raw: <<0xC3, _::binary>>}) do
    with {:ok, bytes} <- decode_bounded_bytes(inner) do
      {:ok, -1 - bytes_to_uint(bytes)}
    end
  end

  def decode_big_int(_), do: {:error, :expected_big_int}

  def encode_big_int(n) when is_integer(n) and n >= 0 and n <= 18_446_744_073_709_551_615,
    do: {:uint, n}

  def encode_big_int(n) when is_integer(n) and n > 18_446_744_073_709_551_615 do
    {:tag, 2, encode_bounded_bytes(:binary.encode_unsigned(n, :big))}
  end

  def encode_big_int(n) when is_integer(n) and n < 0 and -1 - n <= 18_446_744_073_709_551_615,
    do: {:nint, n}

  def encode_big_int(n) when is_integer(n) and n < 0 do
    {:tag, 3, encode_bounded_bytes(:binary.encode_unsigned(-1 - n, :big))}
  end

  def decode_bounded_bytes(%Annotated{term: {:bytes, b}}) when byte_size(b) <= 64, do: {:ok, b}

  def decode_bounded_bytes(%Annotated{term: {:bytes_indef, chunks}}) do
    if Enum.all?(chunks, &(byte_size(&1) <= 64)) do
      {:ok, IO.iodata_to_binary(chunks)}
    else
      {:error, :bounded_bytes_chunk_too_large}
    end
  end

  def decode_bounded_bytes(_), do: {:error, :invalid_bounded_bytes}

  def encode_bounded_bytes(bytes) when is_binary(bytes) and byte_size(bytes) <= 64 do
    {:bytes, bytes}
  end

  def encode_bounded_bytes(bytes) when is_binary(bytes) do
    {:bytes_indef, chunk_64(bytes)}
  end

  def decode_constr_plutus_data(%Annotated{term: {:tag, 102, inner}, raw: raw}) do
    with {:ok, [tag_ann, fields_ann]} <- Helpers.decode_array(inner),
         {:ok, alt} <- Helpers.decode_uint(tag_ann),
         {:ok, fields} <- Helpers.decode_list(fields_ann, &decode_plutus_data/1) do
      {:ok, %{constr: {alt, fields}, raw: raw}}
    else
      _ -> {:error, :invalid_constr_102}
    end
  end

  def decode_constr_plutus_data(%Annotated{term: {:tag, tag, inner}, raw: raw})
      when tag in 121..127 do
    with {:ok, fields} <- Helpers.decode_list(inner, &decode_plutus_data/1) do
      {:ok, %{constr: {tag - 121, fields}, raw: raw}}
    end
  end

  def decode_constr_plutus_data(%Annotated{term: {:tag, tag, inner}, raw: raw})
      when tag in 1280..1400 do
    with {:ok, fields} <- Helpers.decode_list(inner, &decode_plutus_data/1) do
      {:ok, %{constr: {tag - 1280 + 7, fields}, raw: raw}}
    end
  end

  def decode_constr_plutus_data(_), do: {:error, :invalid_constr_plutus_data}

  def encode_constr_plutus_data(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  def decode_plutus_data(%Annotated{raw: raw} = ann) do
    with {:ok, val} <- decode_plutus_data_inner(ann) do
      {:ok, %{value: val, raw: raw}}
    end
  end

  def encode_plutus_data(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  defp decode_plutus_data_inner(%Annotated{term: {:tag, tag, _}} = ann)
       when tag == 102 or tag in 121..127 or tag in 1280..1400 do
    decode_constr_plutus_data(ann)
  end

  defp decode_plutus_data_inner(%Annotated{term: {:tag, tag, _}} = ann) when tag in [2, 3] do
    with {:ok, n} <- decode_big_int(ann), do: {:ok, {:int, n}}
  end

  defp decode_plutus_data_inner(%Annotated{term: {:uint, n}}), do: {:ok, {:int, n}}
  defp decode_plutus_data_inner(%Annotated{term: {:nint, n}}), do: {:ok, {:int, n}}

  defp decode_plutus_data_inner(%Annotated{term: {k, _}} = ann)
       when k in [:bytes, :bytes_indef] do
    with {:ok, b} <- decode_bounded_bytes(ann), do: {:ok, {:bytes, b}}
  end

  defp decode_plutus_data_inner(%Annotated{term: {k, _}} = ann)
       when k in [:array, :array_indef] do
    with {:ok, items} <- Helpers.decode_list(ann, &decode_plutus_data/1) do
      {:ok, {:list, items}}
    end
  end

  defp decode_plutus_data_inner(%Annotated{term: {k, _}} = ann) when k in [:map, :map_indef] do
    with {:ok, entries} <- Helpers.decode_map(ann),
         {:ok, pairs} <-
           Helpers.map_ok(entries, fn {ka, va} ->
             with {:ok, kv} <- decode_plutus_data(ka),
                  {:ok, vv} <- decode_plutus_data(va) do
               {:ok, {kv, vv}}
             end
           end) do
      {:ok, {:map, pairs}}
    end
  end

  defp decode_plutus_data_inner(_), do: {:error, :invalid_plutus_data}

  def decode_data(ann, opts \\ [])

  def decode_data(%Annotated{term: {:tag, 24, inner}}, opts) do
    with {:ok, bytes} <- Helpers.decode_bytes(inner, opts),
         {:ok, inner_ann} <- Cbor.decode(bytes, max_depth: Cbor.block_max_depth()),
         {:ok, pd} <- decode_plutus_data(inner_ann) do
      {:ok, pd}
    else
      _ -> {:error, :invalid_embedded_data}
    end
  end

  def decode_data(_, _opts), do: {:error, :expected_tag_24_data}

  def encode_data(%{raw: raw}), do: {:tag, 24, {:bytes, raw}}

  def decode_native_script(%Annotated{raw: raw} = ann, opts_or_era \\ []) do
    opts = Helpers.normalize_opts(opts_or_era)

    with {:ok, parsed} <- decode_native_script_inner(ann, opts) do
      {:ok, %{script: parsed, raw: raw}}
    end
  end

  def encode_native_script(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  defp decode_native_script_inner(%Annotated{} = ann, opts) do
    era = Keyword.get(opts, :era, :conway)

    with {:ok, [tag_ann | rest]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_ann) do
      case {tag, rest} do
        {0, [kh_ann]} ->
          with {:ok, kh} <- Helpers.decode_fixed_bytes(kh_ann, 28, opts),
               do: {:ok, {:pubkey, kh}}

        {1, [list_ann]} ->
          with {:ok, scripts} <- Helpers.decode_list(list_ann, &decode_native_script(&1, opts)) do
            {:ok, {:all, scripts}}
          end

        {2, [list_ann]} ->
          with {:ok, scripts} <- Helpers.decode_list(list_ann, &decode_native_script(&1, opts)) do
            {:ok, {:any, scripts}}
          end

        {3, [n_ann, list_ann]} ->
          with {:ok, n} <- Helpers.decode_int64(n_ann),
               {:ok, scripts} <- Helpers.decode_list(list_ann, &decode_native_script(&1, opts)) do
            {:ok, {:n_of_k, n, scripts}}
          end

        {4, [slot_ann]} when era != :shelley ->
          with {:ok, slot} <- Helpers.decode_uint(slot_ann) do
            {:ok, {:invalid_before, slot}}
          end

        {5, [slot_ann]} when era != :shelley ->
          with {:ok, slot} <- Helpers.decode_uint(slot_ann) do
            {:ok, {:invalid_hereafter, slot}}
          end

        {6, [cred_ann]} when era in [:dijkstra, :dijkstra_sub] ->
          with {:ok, cred} <- Certificates.decode_credential(cred_ann, opts) do
            {:ok, {:require_guard, cred}}
          end

        _ ->
          {:error, :invalid_native_script}
      end
    else
      _ -> {:error, :invalid_native_script}
    end
  end

  def decode_plutus_script(%Annotated{} = ann, opts \\ []), do: Helpers.decode_bytes(ann, opts)
  def encode_plutus_script(bytes) when is_binary(bytes), do: {:bytes, bytes}

  def decode_script(%Annotated{} = ann, opts_or_era \\ []) do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    with {:ok, [tag_ann, body_ann]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_ann) do
      case tag do
        0 ->
          with {:ok, s} <- decode_native_script(body_ann, opts), do: {:ok, {:native, s}}

        1 when era not in [:shelley, :allegra, :mary] ->
          with {:ok, b} <- decode_plutus_script(body_ann, opts), do: {:ok, {:plutus_v1, b}}

        2 when era in [:babbage, :conway, :dijkstra, :dijkstra_sub] ->
          with {:ok, b} <- decode_plutus_script(body_ann, opts), do: {:ok, {:plutus_v2, b}}

        3 when era in [:conway, :dijkstra, :dijkstra_sub] ->
          with {:ok, b} <- decode_plutus_script(body_ann, opts), do: {:ok, {:plutus_v3, b}}

        4 when era in [:dijkstra, :dijkstra_sub] ->
          with {:ok, b} <- decode_plutus_script(body_ann, opts), do: {:ok, {:plutus_v4, b}}

        _ ->
          {:error, :unknown_script_tag}
      end
    else
      _ -> {:error, :invalid_script}
    end
  end

  def encode_script({:native, s}), do: {:array, [{:uint, 0}, encode_native_script(s)]}
  def encode_script({:plutus_v1, b}), do: {:array, [{:uint, 1}, {:bytes, b}]}
  def encode_script({:plutus_v2, b}), do: {:array, [{:uint, 2}, {:bytes, b}]}
  def encode_script({:plutus_v3, b}), do: {:array, [{:uint, 3}, {:bytes, b}]}
  def encode_script({:plutus_v4, b}), do: {:array, [{:uint, 4}, {:bytes, b}]}

  def decode_auxiliary_scripts(%Annotated{} = ann, opts_or_era \\ []) do
    Helpers.decode_list(ann, &decode_native_script(&1, opts_or_era))
  end

  def encode_auxiliary_scripts(scripts) do
    {:array, Enum.map(scripts, &encode_native_script/1)}
  end

  def decode_ex_units(%Annotated{} = ann, opts \\ []) do
    with {:ok, [mem_ann, steps_ann]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, mem} <- Helpers.decode_uint_range(mem_ann, 0, Helpers.max_int64()),
         {:ok, steps} <- Helpers.decode_uint_range(steps_ann, 0, Helpers.max_int64()) do
      {:ok, {mem, steps}}
    else
      _ -> {:error, :invalid_ex_units}
    end
  end

  def encode_ex_units({mem, steps}) do
    {:array, [{:uint, mem}, {:uint, steps}]}
  end

  def decode_redeemer(%Annotated{} = ann, opts_or_era \\ []) do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)
    max_tag = max_redeemer_tag(era)

    with {:ok, [tag_ann, idx_ann, data_ann, eu_ann]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint_range(tag_ann, 0, max_tag),
         {:ok, idx} <- Helpers.decode_uint_range(idx_ann, 0, Helpers.max_uint32()),
         {:ok, data} <- decode_plutus_data(data_ann),
         {:ok, eu} <- decode_ex_units(eu_ann, opts) do
      {:ok, %{tag: tag, index: idx, data: data, ex_units: eu}}
    else
      _ -> {:error, :invalid_redeemer}
    end
  end

  def encode_redeemer(%{tag: tag, index: idx, data: data, ex_units: eu}) do
    {:array, [{:uint, tag}, {:uint, idx}, encode_plutus_data(data), encode_ex_units(eu)]}
  end

  def decode_redeemers(ann, opts_or_era \\ [])

  def decode_redeemers(%Annotated{term: {k, _}, raw: raw} = ann, opts_or_era)
      when k in [:array, :array_indef] do
    opts = Helpers.normalize_opts(opts_or_era)
    nonempty = Keyword.get(opts, :nonempty, true)
    era = Keyword.get(opts, :era, :conway)

    cond do
      era in [:dijkstra, :dijkstra_sub] ->
        {:error, :legacy_array_redeemers_removed_in_dijkstra}

      era in [:shelley, :allegra, :mary] ->
        {:error, :invalid_redeemers}

      true ->
        res =
          if nonempty,
            do: Helpers.decode_nonempty_list(ann, &decode_redeemer(&1, opts)),
            else: Helpers.decode_list(ann, &decode_redeemer(&1, opts))

        with {:ok, list} <- res do
          {:ok, %{format: :array, entries: deduplicate_redeemers_last_wins(list), raw: raw}}
        end
    end
  end

  def decode_redeemers(
        %Annotated{term: {k, _}, raw: <<first, _::binary>> = raw} = ann,
        opts_or_era
      )
      when k in [:map, :map_indef] and first != 0xBB do
    opts = Helpers.normalize_opts(opts_or_era)
    nonempty = Keyword.get(opts, :nonempty, true)
    era = Keyword.get(opts, :era, :conway)

    cond do
      era in [:dijkstra, :dijkstra_sub] ->
        with {:ok, pairs} <-
               Helpers.decode_map_unique(
                 ann,
                 &decode_redeemer_key(&1, era),
                 &decode_redeemer_val(&1, opts),
                 nonempty: nonempty,
                 unique: true
               ) do
          {:ok, %{format: :map, entries: pairs, raw: raw}}
        end

      era == :conway ->
        with {:ok, entries} <- Helpers.decode_map(ann),
             :ok <- Helpers.check_nonempty(entries, nonempty),
             {:ok, pairs} <-
               Helpers.map_ok(entries, fn {ka, va} ->
                 with {:ok, k_val} <- decode_redeemer_key(ka, era),
                      {:ok, v_val} <- decode_redeemer_val(va, opts) do
                   {:ok, {k_val, v_val}}
                 end
               end) do
          {:ok, %{format: :map, entries: deduplicate_map_redeemers_last_wins(pairs), raw: raw}}
        end

      true ->
        {:error, :invalid_redeemers}
    end
  end

  def decode_redeemers(_, _opts_or_era), do: {:error, :invalid_redeemers}

  def encode_redeemers(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  defp decode_redeemer_key(%Annotated{} = ann, era) do
    max_tag = max_redeemer_tag(era)

    with {:ok, [tag_ann, idx_ann]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint_range(tag_ann, 0, max_tag),
         {:ok, idx} <- Helpers.decode_uint_range(idx_ann, 0, Helpers.max_uint32()) do
      {:ok, {tag, idx}}
    else
      _ -> {:error, :invalid_redeemer_key}
    end
  end

  defp max_redeemer_tag(era) when era in [:dijkstra, :dijkstra_sub], do: 6
  defp max_redeemer_tag(:conway), do: 5
  defp max_redeemer_tag(_pre_conway), do: 3

  defp decode_redeemer_val(%Annotated{} = ann, opts) do
    with {:ok, [data_ann, eu_ann]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, data} <- decode_plutus_data(data_ann),
         {:ok, eu} <- decode_ex_units(eu_ann, opts) do
      {:ok, {data, eu}}
    else
      _ -> {:error, :invalid_redeemer_val}
    end
  end

  defp deduplicate_map_redeemers_last_wins(pairs) do
    pairs
    |> Enum.reverse()
    |> Enum.reduce({MapSet.new(), []}, fn {key, _val} = entry, {seen, acc} ->
      if MapSet.member?(seen, key) do
        {seen, acc}
      else
        {MapSet.put(seen, key), [entry | acc]}
      end
    end)
    |> elem(1)
  end

  defp deduplicate_redeemers_last_wins(list) do
    list
    |> Enum.reverse()
    |> Enum.reduce({MapSet.new(), []}, fn r, {seen, acc} ->
      key = {r.tag, r.index}

      if MapSet.member?(seen, key) do
        {seen, acc}
      else
        {MapSet.put(seen, key), [r | acc]}
      end
    end)
    |> elem(1)
  end

  defp bytes_to_uint(<<>>), do: 0
  defp bytes_to_uint(bin), do: :binary.decode_unsigned(bin, :big)

  defp chunk_64(<<>>), do: []
  defp chunk_64(<<chunk::binary-size(64), rest::binary>>), do: [chunk | chunk_64(rest)]
  defp chunk_64(rest), do: [rest]
end
