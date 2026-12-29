defmodule Codec.Conway.Metadata do
  alias Cbor.Annotated
  alias Codec.Conway.{Helpers, Plutus}

  @alonzo_aux_map_keys MapSet.new(0..2)
  @babbage_aux_map_keys MapSet.new(0..3)
  @aux_map_keys MapSet.new(0..4)
  @dijkstra_aux_map_keys MapSet.new(0..5)

  def decode_metadatum(ann, opts \\ [])

  def decode_metadatum(%Annotated{term: {:uint, n}}, _opts), do: {:ok, {:int, n}}
  def decode_metadatum(%Annotated{term: {:nint, n}}, _opts), do: {:ok, {:int, n}}

  def decode_metadatum(%Annotated{term: {:bytes, b}}, opts) do
    if check_metadatum_sizes?(opts) and byte_size(b) > 64 do
      {:error, :metadatum_bytes_too_long}
    else
      {:ok, {:bytes, b}}
    end
  end

  def decode_metadatum(%Annotated{term: {:bytes_indef, chunks}}, opts) do
    b = IO.iodata_to_binary(chunks)

    if check_metadatum_sizes?(opts) and byte_size(b) > 64 do
      {:error, :metadatum_bytes_too_long}
    else
      {:ok, {:bytes, b}}
    end
  end

  def decode_metadatum(%Annotated{term: {:text, t}}, opts) do
    if check_metadatum_sizes?(opts) and byte_size(t) > 64 do
      {:error, :metadatum_text_too_long}
    else
      {:ok, {:text, t}}
    end
  end

  def decode_metadatum(%Annotated{term: {:text_indef, chunks}}, opts) do
    t = IO.iodata_to_binary(chunks)

    if check_metadatum_sizes?(opts) and byte_size(t) > 64 do
      {:error, :metadatum_text_too_long}
    else
      {:ok, {:text, t}}
    end
  end

  def decode_metadatum(%Annotated{term: {k, _}} = ann, opts) when k in [:array, :array_indef] do
    with {:ok, items} <- Helpers.decode_list(ann, &decode_metadatum(&1, opts)) do
      {:ok, {:list, items}}
    end
  end

  def decode_metadatum(%Annotated{term: {k, _}} = ann, opts) when k in [:map, :map_indef] do
    with {:ok, entries} <- Helpers.decode_map(ann),
         {:ok, pairs} <-
           Helpers.map_ok(entries, fn {ka, va} ->
             with {:ok, kv} <- decode_metadatum(ka, opts),
                  {:ok, vv} <- decode_metadatum(va, opts) do
               {:ok, {kv, vv}}
             end
           end) do
      {:ok, {:map, pairs}}
    end
  end

  def decode_metadatum(_, _opts), do: {:error, :invalid_metadatum}

  defp check_metadatum_sizes?(opts) do
    era = opts |> Helpers.normalize_opts() |> Keyword.get(:era, :conway)
    era != :shelley
  end

  def encode_metadatum({:int, n}), do: {:int, n}
  def encode_metadatum({:bytes, b}), do: {:bytes, b}
  def encode_metadatum({:text, t}), do: {:text, t}
  def encode_metadatum({:list, items}), do: {:array, Enum.map(items, &encode_metadatum/1)}

  def encode_metadatum({:map, pairs}) do
    {:map, Enum.map(pairs, fn {k, v} -> {encode_metadatum(k), encode_metadatum(v)} end)}
  end

  def decode_metadata(%Annotated{} = ann, opts \\ []) do
    Helpers.decode_map_unique(ann, &Helpers.decode_uint/1, &decode_metadatum(&1, opts))
  end

  def encode_metadata(pairs) do
    {:map, Enum.map(pairs, fn {k, v} -> {{:uint, k}, encode_metadatum(v)} end)}
  end

  def decode_auxiliary_data_array(%Annotated{} = ann, opts_or_era \\ []) do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    arr_res =
      if era == :conway_strict do
        Helpers.decode_definite_array(ann, opts)
      else
        Helpers.decode_array(ann)
      end

    with {:ok, [meta_ann, scripts_ann]} <- arr_res,
         {:ok, meta} <- decode_metadata(meta_ann, opts),
         {:ok, scripts} <- Plutus.decode_auxiliary_scripts(scripts_ann, opts) do
      {:ok, %{metadata: meta, scripts: scripts}}
    else
      _ -> {:error, :invalid_auxiliary_data_array}
    end
  end

  def encode_auxiliary_data_array(%{metadata: meta, scripts: scripts}) do
    {:array, [encode_metadata(meta), Plutus.encode_auxiliary_scripts(scripts)]}
  end

  def decode_auxiliary_data_map(ann, opts_or_era \\ [])

  def decode_auxiliary_data_map(%Annotated{term: {:tag, 259, inner}}, opts_or_era) do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    if era in [:shelley, :allegra, :mary] do
      {:error, :invalid_auxiliary_data}
    else
      allowed_keys =
        case era do
          :alonzo -> @alonzo_aux_map_keys
          :babbage -> @babbage_aux_map_keys
          :dijkstra -> @dijkstra_aux_map_keys
          _ -> @aux_map_keys
        end

      with {:ok, fields} <- Helpers.decode_uint_map(inner, allowed_keys),
           {:ok, meta} <- decode_opt(fields, 0, &decode_metadata(&1, opts)),
           {:ok, native} <- decode_opt(fields, 1, &Plutus.decode_auxiliary_scripts(&1, opts)),
           {:ok, pv1} <-
             decode_opt(fields, 2, fn a ->
               Helpers.decode_list(a, &Plutus.decode_plutus_script(&1, opts))
             end),
           {:ok, pv2} <-
             decode_opt(fields, 3, fn a ->
               Helpers.decode_list(a, &Plutus.decode_plutus_script(&1, opts))
             end),
           {:ok, pv3} <-
             decode_opt(fields, 4, fn a ->
               Helpers.decode_list(a, &Plutus.decode_plutus_script(&1, opts))
             end),
           {:ok, pv4} <-
             decode_opt(fields, 5, fn a ->
               Helpers.decode_list(a, &Plutus.decode_plutus_script(&1, opts))
             end) do
        {:ok,
         %{
           metadata: meta,
           native_scripts: native,
           plutus_v1: pv1,
           plutus_v2: pv2,
           plutus_v3: pv3,
           plutus_v4: pv4
         }}
      end
    end
  end

  def decode_auxiliary_data_map(_, _era), do: {:error, :expected_tag_259_aux_data}

  def encode_auxiliary_data_map(map) do
    entries =
      []
      |> maybe_add(0, map.metadata, &encode_metadata/1)
      |> maybe_add(1, map.native_scripts, &Plutus.encode_auxiliary_scripts/1)
      |> maybe_add(2, map.plutus_v1, fn l -> {:array, Enum.map(l, &{:bytes, &1})} end)
      |> maybe_add(3, map.plutus_v2, fn l -> {:array, Enum.map(l, &{:bytes, &1})} end)
      |> maybe_add(4, map.plutus_v3, fn l -> {:array, Enum.map(l, &{:bytes, &1})} end)
      |> maybe_add(5, Map.get(map, :plutus_v4), fn l -> {:array, Enum.map(l, &{:bytes, &1})} end)
      |> Enum.reverse()

    {:tag, 259, {:map, entries}}
  end

  def decode_auxiliary_data(ann, opts_or_era \\ [])

  def decode_auxiliary_data(%Annotated{term: {:tag, 259, _}, raw: raw} = ann, opts_or_era) do
    with {:ok, val} <- decode_auxiliary_data_map(ann, opts_or_era) do
      {:ok, %{format: :map, value: val, raw: raw}}
    end
  end

  def decode_auxiliary_data(%Annotated{term: {k, _}, raw: raw} = ann, opts_or_era)
      when k in [:array, :array_indef] do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    cond do
      era == :shelley ->
        {:error, :invalid_auxiliary_data}

      era == :conway_strict and k != :array ->
        {:error, :invalid_auxiliary_data}

      true ->
        with {:ok, val} <- decode_auxiliary_data_array(ann, opts) do
          {:ok, %{format: :array, value: val, raw: raw}}
        end
    end
  end

  def decode_auxiliary_data(%Annotated{term: {k, _}, raw: raw} = ann, opts_or_era)
      when k in [:map, :map_indef] do
    opts = Helpers.normalize_opts(opts_or_era)

    with {:ok, val} <- decode_metadata(ann, opts) do
      {:ok, %{format: :metadata, value: val, raw: raw}}
    end
  end

  def decode_auxiliary_data(_, _era), do: {:error, :invalid_auxiliary_data}

  def encode_auxiliary_data(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  defp decode_opt(fields, key, decoder) do
    case Map.fetch(fields, key) do
      :error -> {:ok, nil}
      {:ok, ann} -> decoder.(ann)
    end
  end

  defp maybe_add(acc, _key, nil, _enc), do: acc
  defp maybe_add(acc, key, val, enc), do: [{{:uint, key}, enc.(val)} | acc]
end
