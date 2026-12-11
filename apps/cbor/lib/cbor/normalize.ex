defmodule Cbor.Normalize do
  alias Cbor.{Annotated, Decoder, Encoder}

  @max_uint64 18_446_744_073_709_551_615

  def normalize(binary) when is_binary(binary) do
    with {:ok, annotated} <- Decoder.decode(binary) do
      normalized = annotated |> normalize_term() |> Encoder.encode()

      with {:ok, reread} <- Decoder.decode(normalized) do
        if reread |> normalize_term() |> Encoder.encode() == normalized do
          {:ok, normalized}
        else
          {:error, :non_idempotent_normalization}
        end
      end
    end
  end

  def normalize_term(%Annotated{term: term}), do: normalize_term(term)

  def normalize_term({:array, items}), do: {:array, Enum.map(items, &normalize_term/1)}
  def normalize_term({:array_indef, items}), do: {:array, Enum.map(items, &normalize_term/1)}

  def normalize_term({:map, entries}) do
    {:map, Enum.map(entries, fn {k, v} -> {normalize_term(k), normalize_term(v)} end)}
  end

  def normalize_term({:map_indef, entries}) do
    {:map, Enum.map(entries, fn {k, v} -> {normalize_term(k), normalize_term(v)} end)}
  end

  def normalize_term({:bytes_indef, chunks}), do: {:bytes, IO.iodata_to_binary(chunks)}
  def normalize_term({:text_indef, chunks}), do: {:text, IO.iodata_to_binary(chunks)}

  def normalize_term({:tag, 2, inner}) do
    case normalize_term(inner) do
      {:bytes, raw} ->
        stripped = strip_leading_zeros(raw)
        value = bytes_to_uint(stripped)

        if value <= @max_uint64 do
          {:uint, value}
        else
          {:tag, 2, {:bytes, stripped}}
        end

      other ->
        {:tag, 2, other}
    end
  end

  def normalize_term({:tag, 3, inner}) do
    case normalize_term(inner) do
      {:bytes, raw} ->
        stripped = strip_leading_zeros(raw)
        value = bytes_to_uint(stripped)

        if value <= @max_uint64 do
          {:nint, -1 - value}
        else
          {:tag, 3, {:bytes, stripped}}
        end

      other ->
        {:tag, 3, other}
    end
  end

  def normalize_term({:tag, tag, inner}), do: {:tag, tag, normalize_term(inner)}
  def normalize_term(other), do: other

  defp strip_leading_zeros(<<0, rest::binary>>), do: strip_leading_zeros(rest)
  defp strip_leading_zeros(bin), do: bin

  defp bytes_to_uint(<<>>), do: 0
  defp bytes_to_uint(bin), do: :binary.decode_unsigned(bin, :big)
end
