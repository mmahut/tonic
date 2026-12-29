defmodule Codec.Conway.Address do
  alias Cbor.Annotated
  alias Codec.Conway.Helpers

  def decode_address(%Annotated{} = ann, opts \\ []) do
    with {:ok, bytes} <- Helpers.decode_bytes(ann, opts) do
      decode_payment_address(bytes, opts)
    end
  end

  def encode_address({:byron, _raw, canonical}) when is_binary(canonical), do: {:bytes, canonical}
  def encode_address(bytes) when is_binary(bytes), do: {:bytes, bytes}

  def encode_compact_address(addr), do: {:bytes, raw_bytes(addr)}

  def raw_bytes({:byron, raw, _canonical}) when is_binary(raw), do: raw
  def raw_bytes(bytes) when is_binary(bytes), do: bytes

  def decode_reward_account(%Annotated{} = ann, opts \\ []) do
    with {:ok, bytes} <- Helpers.decode_bytes(ann, opts),
         :ok <- validate_reward_account(bytes) do
      {:ok, bytes}
    end
  end

  def encode_reward_account(bytes) when is_binary(bytes), do: {:bytes, bytes}

  def decode_payment_address(bytes, opts_or_era \\ [])

  def decode_payment_address(<<header::4, network::4, rest::binary>> = bytes, opts_or_era) do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)
    trailing_allowed? = era in [:shelley, :allegra, :mary, :alonzo]
    lenient_ptr? = era in [:shelley, :allegra, :mary, :alonzo, :babbage]

    cond do
      header in 0..3 ->
        valid_len? =
          if trailing_allowed?, do: byte_size(rest) >= 56, else: byte_size(rest) == 56

        if network in [0, 1] and valid_len? do
          {:ok, bytes}
        else
          {:error, :invalid_base_address}
        end

      header in 4..5 ->
        with true <- network in [0, 1],
             <<_pay::binary-size(28), ptr::binary>> <- rest,
             :ok <- validate_pointer(ptr, lenient_ptr?, trailing_allowed?) do
          {:ok, bytes}
        else
          _ -> {:error, :invalid_pointer_address}
        end

      header in 6..7 ->
        valid_len? =
          if trailing_allowed?, do: byte_size(rest) >= 28, else: byte_size(rest) == 28

        if network in [0, 1] and valid_len? do
          {:ok, bytes}
        else
          {:error, :invalid_enterprise_address}
        end

      header == 8 ->
        decode_byron_address(bytes)

      true ->
        {:error, :invalid_address_header}
    end
  end

  def decode_payment_address(_, _opts_or_era), do: {:error, :empty_address}

  def validate_reward_account(<<header::4, network::4, rest::binary>>)
      when header in [14, 15] and network in [0, 1] and byte_size(rest) == 28 do
    :ok
  end

  def validate_reward_account(_), do: {:error, :invalid_reward_account}

  defp validate_pointer(bin, false, _trailing_allowed?) do
    with {:ok, _slot, r1} <- decode_vlq(bin, 5, Helpers.max_uint32()),
         {:ok, _tx, r2} <- decode_vlq(r1, 3, Helpers.max_uint16()),
         {:ok, _cert, <<>>} <- decode_vlq(r2, 3, Helpers.max_uint16()) do
      :ok
    else
      _ -> {:error, :invalid_pointer_vlq}
    end
  end

  defp validate_pointer(bin, true, trailing_allowed?) do
    max_w64 = Helpers.max_uint64()

    with {:ok, _slot, r1} <- decode_vlq(bin, 10, max_w64),
         {:ok, _tx, r2} <- decode_vlq(r1, 10, max_w64),
         {:ok, _cert, rem_bin} <- decode_vlq(r2, 10, max_w64),
         true <- trailing_allowed? or rem_bin == <<>> do
      :ok
    else
      _ -> {:error, :invalid_pointer_vlq}
    end
  end

  defp decode_vlq(<<>>, _max_bytes, _max_val), do: {:error, :eof}

  defp decode_vlq(bin, max_bytes, max_val),
    do: do_decode_vlq(bin, 0, 1, max_bytes, max_val)

  defp do_decode_vlq(<<0::1, low::7, rest::binary>>, acc, count, max_bytes, max_val)
       when count <= max_bytes do
    val = acc * 128 + low

    if val > max_val do
      {:error, :vlq_overflow}
    else
      {:ok, val, rest}
    end
  end

  defp do_decode_vlq(<<1::1, low::7, rest::binary>>, acc, count, max_bytes, max_val)
       when count < max_bytes do
    next = acc * 128 + low

    if next > max_val do
      {:error, :vlq_overflow}
    else
      do_decode_vlq(rest, next, count + 1, max_bytes, max_val)
    end
  end

  defp do_decode_vlq(<<1::1, _low::7, _rest::binary>>, _acc, _count, _max_bytes, _max_val),
    do: {:error, :vlq_too_many_bytes}

  defp do_decode_vlq(<<>>, _acc, _count, _max_bytes, _max_val), do: {:error, :truncated_vlq}

  defp decode_byron_address(bytes) do
    with {:ok, %Annotated{term: {:array, [%Annotated{term: {:tag, 24, payload_ann}}, crc_ann]}}} <-
           Cbor.decode(bytes),
         %Annotated{term: {:bytes, payload}} <- payload_ann,
         {:ok, crc} <- Helpers.decode_uint_range(crc_ann, 0, Helpers.max_uint32()),
         true <- :erlang.crc32(payload) == crc,
         {:ok, %Annotated{term: {:array, [root_ann, attrs_ann, type_ann]}}} <-
           Cbor.decode(payload),
         %Annotated{term: {:bytes, root}} when byte_size(root) == 28 <- root_ann,
         {:ok, attrs} <- decode_byron_attrs(attrs_ann),
         {:ok, addr_type} <- Helpers.decode_uint(type_ann),
         true <- addr_type in [0, 2],
         true <- Cbor.encode({:uint, addr_type}) == type_ann.raw do
      canonical_payload =
        Cbor.encode(
          {:array,
           [
             {:bytes, root},
             {:map, Enum.map(attrs, fn {k, v} -> {{:uint, k}, {:bytes, v}} end)},
             {:uint, addr_type}
           ]}
        )

      canonical =
        Cbor.encode(
          {:array,
           [{:tag, 24, {:bytes, canonical_payload}}, {:uint, :erlang.crc32(canonical_payload)}]}
        )

      {:ok, {:byron, bytes, canonical}}
    else
      _ -> {:error, :invalid_byron_address}
    end
  end

  defp decode_byron_attrs(%Annotated{term: {:map, entries}}) do
    decode_byron_attr_entries(entries, -1, [])
  end

  defp decode_byron_attrs(_), do: {:error, :invalid_byron_attrs}

  defp decode_byron_attr_entries([], _prev, acc), do: {:ok, Enum.reverse(acc)}

  defp decode_byron_attr_entries([{k_ann, v_ann} | rest], prev, acc) do
    with {:ok, k} <- Helpers.decode_uint_range(k_ann, 0, 255),
         true <- k > prev,
         %Annotated{term: {:bytes, v}} <- v_ann,
         :ok <- validate_byron_attr_value(k, v) do
      decode_byron_attr_entries(rest, k, [{k, v} | acc])
    else
      _ -> {:error, :invalid_byron_attr_entry}
    end
  end

  defp validate_byron_attr_value(1, v) do
    case Cbor.decode(v) do
      {:ok, %Annotated{term: {:bytes, inner}, raw: raw}} ->
        if Cbor.encode({:bytes, inner}) == raw, do: :ok, else: {:error, :non_canonical_byron_path}

      _ ->
        {:error, :invalid_byron_path}
    end
  end

  defp validate_byron_attr_value(2, v) do
    case Cbor.decode(v) do
      {:ok, %Annotated{term: {:uint, n}, raw: raw}} when n <= 4_294_967_295 ->
        if Cbor.encode({:uint, n}) == raw, do: :ok, else: {:error, :non_canonical_byron_magic}

      _ ->
        {:error, :invalid_byron_magic}
    end
  end

  defp validate_byron_attr_value(_k, _v), do: :ok
end
