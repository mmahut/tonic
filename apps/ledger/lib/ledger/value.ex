defmodule Ledger.Value do
  @type multiasset :: %{binary() => %{binary() => integer()}}
  @type t :: %{coin: integer(), multiasset: multiasset()}

  @spec zero() :: t()
  def zero, do: %{coin: 0, multiasset: %{}}

  @spec from_coin(integer()) :: t()
  def from_coin(c) when is_integer(c), do: %{coin: c, multiasset: %{}}

  @spec from_decoded(integer() | {integer(), map()} | map()) :: t()
  def from_decoded(coin) when is_integer(coin), do: %{coin: coin, multiasset: %{}}

  def from_decoded({coin, ma}) when is_integer(coin) and is_map(ma) do
    %{coin: coin, multiasset: normalize_ma(ma)}
  end

  def from_decoded(%{coin: coin, multiasset: ma}) when is_integer(coin) and is_map(ma) do
    %{coin: coin, multiasset: normalize_ma(ma)}
  end

  @spec from_multiasset(map()) :: t()
  def from_multiasset(ma) when is_map(ma) do
    %{coin: 0, multiasset: normalize_ma(ma)}
  end

  @spec add(t(), t()) :: t()
  def add(%{coin: c1, multiasset: m1}, %{coin: c2, multiasset: m2}) do
    %{coin: c1 + c2, multiasset: merge_ma(m1, m2, 1)}
  end

  @spec sub(t(), t()) :: t()
  def sub(%{coin: c1, multiasset: m1}, %{coin: c2, multiasset: m2}) do
    %{coin: c1 - c2, multiasset: merge_ma(m1, m2, -1)}
  end

  @spec sum([t()]) :: t()
  def sum(values) when is_list(values) do
    Enum.reduce(values, zero(), &add(&2, &1))
  end

  @spec equal?(t(), t()) :: boolean()
  def equal?(%{coin: c1, multiasset: m1}, %{coin: c2, multiasset: m2}) do
    c1 == c2 and normalize_ma(m1) == normalize_ma(m2)
  end

  @spec ada_only?(t()) :: boolean()
  def ada_only?(%{multiasset: ma}), do: map_size(normalize_ma(ma)) == 0

  @spec non_negative?(t()) :: boolean()
  def non_negative?(%{coin: c, multiasset: ma}) do
    c >= 0 and
      Enum.all?(ma, fn {_pol, assets} ->
        Enum.all?(assets, fn {_name, qty} -> qty >= 0 end)
      end)
  end

  @spec split_mint(map()) :: {t(), t()}
  def split_mint(mint_map) when is_map(mint_map) do
    {pos, neg} =
      Enum.reduce(mint_map, {%{}, %{}}, fn {pol, assets}, {p_acc, n_acc} ->
        Enum.reduce(assets, {p_acc, n_acc}, fn {name, qty}, {pa, na} ->
          cond do
            qty > 0 -> {put_asset(pa, pol, name, qty), na}
            qty < 0 -> {pa, put_asset(na, pol, name, -qty)}
            true -> {pa, na}
          end
        end)
      end)

    {%{coin: 0, multiasset: pos}, %{coin: 0, multiasset: neg}}
  end

  defp merge_ma(m1, m2, sign) do
    Enum.reduce(m2, normalize_ma(m1), fn {pol, assets}, acc ->
      Enum.reduce(assets, acc, fn {name, qty}, inner ->
        cur = get_in(inner, [pol, name]) || 0
        next = cur + sign * qty

        if next == 0 do
          delete_asset(inner, pol, name)
        else
          put_asset(inner, pol, name, next)
        end
      end)
    end)
  end

  defp normalize_ma(ma) do
    Enum.reduce(ma, %{}, fn {pol, assets}, acc ->
      kept =
        Enum.reduce(assets, %{}, fn {name, qty}, inner ->
          if qty == 0, do: inner, else: Map.put(inner, name, qty)
        end)

      if map_size(kept) == 0, do: acc, else: Map.put(acc, pol, kept)
    end)
  end

  defp put_asset(ma, pol, name, qty) do
    Map.update(ma, pol, %{name => qty}, &Map.put(&1, name, qty))
  end

  defp delete_asset(ma, pol, name) do
    case Map.get(ma, pol) do
      nil ->
        ma

      assets ->
        updated = Map.delete(assets, name)
        if map_size(updated) == 0, do: Map.delete(ma, pol), else: Map.put(ma, pol, updated)
    end
  end
end
