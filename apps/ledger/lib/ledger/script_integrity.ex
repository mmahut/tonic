defmodule Ledger.ScriptIntegrity do
  alias Ledger.PParams

  @spec compute(binary() | nil, binary() | nil, [atom()], PParams.t()) ::
          {:ok, <<_::256>> | nil} | {:error, {:missing_cost_model, atom()}}
  def compute(redeemers_raw, datums_raw, used_langs, %PParams{cost_models: cost_models} = pp) do
    langs = used_langs |> Enum.uniq()
    has_redeemers = non_empty_redeemers?(redeemers_raw)
    has_datums = non_empty_datums?(datums_raw)

    if not has_redeemers and not has_datums and langs == [] do
      {:ok, nil}
    else
      with {:ok, lang_views_raw} <- encode_lang_views(langs, cost_models) do
        empty_redeemers = if PParams.major_version(pp) >= 9, do: <<0xA0>>, else: <<0x80>>

        r_bytes =
          if is_binary(redeemers_raw) and redeemers_raw != <<>>,
            do: redeemers_raw,
            else: empty_redeemers

        d_bytes = if has_datums, do: datums_raw, else: <<>>
        {:ok, Crypto.blake2b_256(r_bytes <> d_bytes <> lang_views_raw)}
      end
    end
  end

  defp non_empty_redeemers?(nil), do: false
  defp non_empty_redeemers?(<<>>), do: false
  defp non_empty_redeemers?(<<0x80>>), do: false
  defp non_empty_redeemers?(<<0xA0>>), do: false
  defp non_empty_redeemers?(<<0x9F, 0xFF>>), do: false
  defp non_empty_redeemers?(<<0xBF, 0xFF>>), do: false
  defp non_empty_redeemers?(bin) when is_binary(bin), do: true
  defp non_empty_redeemers?(_), do: false

  defp non_empty_datums?(nil), do: false
  defp non_empty_datums?(<<>>), do: false
  defp non_empty_datums?(<<0x80>>), do: false
  defp non_empty_datums?(<<0x9F, 0xFF>>), do: false
  defp non_empty_datums?(<<0xD9, 0x01, 0x02, 0x80>>), do: false
  defp non_empty_datums?(<<0xD9, 0x01, 0x02, 0x9F, 0xFF>>), do: false
  defp non_empty_datums?(bin) when is_binary(bin), do: true
  defp non_empty_datums?(_), do: false

  @spec encode_lang_views([atom()], map()) ::
          {:ok, binary()} | {:error, {:missing_cost_model, atom()}}
  def encode_lang_views([], _cost_models), do: {:ok, <<0xA0>>}

  def encode_lang_views(langs, cost_models) do
    entries =
      Enum.reduce_while(langs, {:ok, []}, fn lang, {:ok, acc} ->
        case Map.fetch(cost_models, lang) do
          {:ok, params} when is_list(params) ->
            {:cont, {:ok, [encode_lang_entry(lang, params) | acc]}}

          :error ->
            {:halt, {:error, {:missing_cost_model, lang}}}
        end
      end)

    with {:ok, list} <- entries do
      sorted =
        Enum.sort(list, fn {k1, _}, {k2, _} ->
          if byte_size(k1) == byte_size(k2), do: k1 <= k2, else: byte_size(k1) < byte_size(k2)
        end)

      map_hdr = encode_cbor_major(5, length(sorted))
      body = Enum.map(sorted, fn {k, v} -> [k, v] end)
      {:ok, IO.iodata_to_binary([map_hdr | body])}
    end
  end

  defp encode_lang_entry(:v1, params) do
    key_raw = Cbor.encode({:bytes, <<0>>})

    inner_list =
      IO.iodata_to_binary([
        <<0x9F>>,
        Enum.map(params, &encode_cbor_int/1),
        <<0xFF>>
      ])

    val_raw = Cbor.encode({:bytes, inner_list})
    {key_raw, val_raw}
  end

  defp encode_lang_entry(:v2, params) do
    key_raw = <<0x01>>
    val_raw = encode_def_int_list(params)
    {key_raw, val_raw}
  end

  defp encode_lang_entry(:v3, params) do
    key_raw = <<0x02>>
    val_raw = encode_def_int_list(params)
    {key_raw, val_raw}
  end

  defp encode_lang_entry(:v4, params) do
    key_raw = <<0x03>>
    val_raw = encode_def_int_list(params)
    {key_raw, val_raw}
  end

  defp encode_def_int_list(params) do
    IO.iodata_to_binary([
      encode_cbor_major(4, length(params)),
      Enum.map(params, &encode_cbor_int/1)
    ])
  end

  defp encode_cbor_int(n) when n >= 0, do: Cbor.encode({:uint, n})
  defp encode_cbor_int(n) when n < 0, do: Cbor.encode({:nint, n})

  defp encode_cbor_major(major, n) when n < 24 do
    <<Bitwise.bor(Bitwise.bsl(major, 5), n)::8>>
  end

  defp encode_cbor_major(major, n) when n < 256 do
    <<Bitwise.bor(Bitwise.bsl(major, 5), 24)::8, n::8>>
  end

  defp encode_cbor_major(major, n) when n < 65_536 do
    <<Bitwise.bor(Bitwise.bsl(major, 5), 25)::8, n::16-big>>
  end
end
