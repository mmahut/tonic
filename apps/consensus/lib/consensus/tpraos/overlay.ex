defmodule Consensus.Tpraos.Overlay do
  @type rational :: {non_neg_integer(), pos_integer()}
  @type gen_deleg :: %{delegate: <<_::224>>, vrf: <<_::256>>}
  @type gen_delegs :: %{<<_::224>> => gen_deleg()}
  @type overlay_slot :: :non_active_slot | {:active_slot, <<_::224>>}

  @spec is_overlay_slot?(non_neg_integer(), rational(), non_neg_integer()) :: boolean()
  def is_overlay_slot?(_first_slot, {0, _d_den}, _slot), do: false

  def is_overlay_slot?(first_slot, {d_num, d_den}, slot)
      when is_integer(first_slot) and first_slot >= 0 and is_integer(slot) and slot >= 0 and
             is_integer(d_num) and d_num > 0 and is_integer(d_den) and d_den > 0 do
    diff = max(slot - first_slot, 0)
    diff_next = max(slot + 1 - first_slot, 0)
    ceil_rational(diff * d_num, d_den) < ceil_rational(diff_next * d_num, d_den)
  end

  @spec classify_overlay_slot(
          non_neg_integer(),
          [<<_::224>>],
          rational(),
          rational(),
          non_neg_integer()
        ) :: overlay_slot()
  def classify_overlay_slot(_first_slot, [], _d, _f, _slot), do: :non_active_slot

  def classify_overlay_slot(first_slot, gen_keys, {d_num, d_den}, {f_num, f_den}, slot)
      when is_integer(first_slot) and first_slot >= 0 and is_list(gen_keys) and
             is_integer(d_num) and d_num >= 0 and is_integer(d_den) and d_den > 0 and
             is_integer(f_num) and f_num > 0 and is_integer(f_den) and f_den > 0 and
             is_integer(slot) and slot >= 0 do
    sorted_keys = Enum.sort(gen_keys)
    diff = max(slot - first_slot, 0)
    position = ceil_rational(diff * d_num, d_den)
    asc_val = div(f_den, f_num)

    if asc_val > 0 and rem(position, asc_val) == 0 do
      idx = rem(div(position, asc_val), length(sorted_keys))
      {:active_slot, Enum.at(sorted_keys, idx)}
    else
      :non_active_slot
    end
  end

  @spec lookup(
          non_neg_integer(),
          gen_delegs(),
          rational(),
          rational(),
          non_neg_integer()
        ) ::
          :not_overlay
          | :non_active_slot
          | {:active_slot, <<_::224>>, gen_deleg()}
  def lookup(first_slot, gen_delegs, d, active_slot_coeff, slot) when is_map(gen_delegs) do
    if is_overlay_slot?(first_slot, d, slot) do
      case classify_overlay_slot(first_slot, Map.keys(gen_delegs), d, active_slot_coeff, slot) do
        {:active_slot, gkey} ->
          {:active_slot, gkey, Map.fetch!(gen_delegs, gkey)}

        :non_active_slot ->
          :non_active_slot
      end
    else
      :not_overlay
    end
  end

  defp ceil_rational(0, _den), do: 0

  defp ceil_rational(num, den) when num > 0 and den > 0 do
    div(num + den - 1, den)
  end
end
