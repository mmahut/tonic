defmodule Ledger.Fee do
  alias Ledger.{PParams, Rational}

  @spec size_tx_for_fee(binary(), binary(), binary() | nil) :: pos_integer()
  def size_tx_for_fee(body_raw, wits_raw, aux_raw)
      when is_binary(body_raw) and is_binary(wits_raw) do
    aux_len = if is_binary(aux_raw), do: byte_size(aux_raw), else: 1
    1 + byte_size(body_raw) + byte_size(wits_raw) + aux_len
  end

  @spec size_tx_for_fee(binary(), binary(), binary() | nil, non_neg_integer()) :: pos_integer()
  def size_tx_for_fee(body_raw, wits_raw, aux_raw, _pv_major) do
    size_tx_for_fee(body_raw, wits_raw, aux_raw)
  end

  @spec linear_fee(pos_integer(), PParams.t()) :: non_neg_integer()
  def linear_fee(tx_size, %PParams{min_fee_a: a, min_fee_b: b}) do
    tx_size * a + b
  end

  @spec tx_script_fee(%{mem: non_neg_integer(), steps: non_neg_integer()}, PParams.t()) ::
          non_neg_integer()
  def tx_script_fee(%{mem: mem, steps: steps}, %PParams{price_mem: pm, price_step: ps}) do
    mem_cost = Rational.mul(Rational.from_int(mem), pm)
    step_cost = Rational.mul(Rational.from_int(steps), ps)
    Rational.ceil_int(Rational.add(mem_cost, step_cost))
  end

  @spec tier_ref_script_fee(non_neg_integer(), PParams.t()) :: non_neg_integer()
  def tier_ref_script_fee(0, _pp), do: 0

  def tier_ref_script_fee(size, %PParams{
        ref_script_range: stride,
        ref_script_base: base,
        ref_script_multiplier: mult
      })
      when is_integer(size) and size > 0 and is_integer(stride) and stride > 0 do
    do_tier_fee(size, stride, base, mult, Rational.zero())
  end

  defp do_tier_fee(rem_size, stride, cur_price, mult, acc) when rem_size >= stride do
    next_acc = Rational.add(acc, Rational.mul(Rational.from_int(stride), cur_price))
    next_price = Rational.mul(cur_price, mult)
    do_tier_fee(rem_size - stride, stride, next_price, mult, next_acc)
  end

  defp do_tier_fee(rem_size, _stride, cur_price, _mult, acc) do
    total = Rational.add(acc, Rational.mul(Rational.from_int(rem_size), cur_price))
    Rational.floor_int(total)
  end

  @spec min_fee(
          pos_integer(),
          %{mem: non_neg_integer(), steps: non_neg_integer()},
          non_neg_integer(),
          PParams.t()
        ) :: non_neg_integer()
  def min_fee(tx_size, ex_units, ref_scripts_size, %PParams{} = pp) do
    linear_fee(tx_size, pp) + tx_script_fee(ex_units, pp) + tier_ref_script_fee(ref_scripts_size, pp)
  end

  @spec min_utxo(non_neg_integer(), PParams.t()) :: non_neg_integer()
  def min_utxo(output_cbor_bytes, %PParams{coins_per_utxo_byte: coeff})
      when is_integer(output_cbor_bytes) and output_cbor_bytes >= 0 do
    (160 + output_cbor_bytes) * coeff
  end

  @spec min_utxo(map(), PParams.t(), non_neg_integer()) :: non_neg_integer()
  def min_utxo(_output, %PParams{min_utxo_value: min_val}, pv_major) when pv_major < 4 do
    min_val
  end

  def min_utxo(output, %PParams{min_utxo_value: min_val}, 4) do
    if Ledger.Value.ada_only?(output.value) do
      min_val
    else
      entry_size = 27 + mary_value_size(output.value)
      max(min_val, div(min_val, 27) * entry_size)
    end
  end

  def min_utxo(output, %PParams{coins_per_utxo_word: coeff}, pv_major)
      when pv_major in [5, 6] do
    datum_words = if output.datum != nil, do: 10, else: 0
    (27 + mary_value_size(output.value) + datum_words) * coeff
  end

  def min_utxo(output, %PParams{} = pp, _pv_major) do
    min_utxo(byte_size(output.raw), pp)
  end

  defp mary_value_size(%{multiasset: ma}) when map_size(ma) == 0, do: 2

  defp mary_value_size(%{multiasset: ma}) do
    num_pids = map_size(ma)

    {num_assets, unique_names} =
      Enum.reduce(ma, {0, MapSet.new()}, fn {_pid, assets}, {a_cnt, names} ->
        Enum.reduce(assets, {a_cnt, names}, fn {name, _qty}, {c, ns} ->
          {c + 1, MapSet.put(ns, name)}
        end)
      end)

    sum_name_len = Enum.reduce(unique_names, 0, fn name, acc -> acc + byte_size(name) end)
    6 + div(num_assets * 12 + sum_name_len + num_pids * 28 + 7, 8)
  end

  @spec required_collateral(non_neg_integer(), PParams.t()) :: non_neg_integer()
  def required_collateral(tx_fee, %PParams{collateral_percentage: pct}) do
    Rational.ceil_int(Rational.new(tx_fee * pct, 100))
  end

  @spec collateral_sufficient?(integer(), non_neg_integer(), PParams.t()) :: boolean()
  def collateral_sufficient?(balance, tx_fee, %PParams{collateral_percentage: pct}) do
    100 * balance >= pct * tx_fee
  end
end
