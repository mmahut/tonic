defmodule Consensus.Leios.CertTiming do
  alias Consensus.SlotClock

  @default_announcement_period_ms 1_000
  @default_vote_period_ms 4_000
  @default_diffusion_period_ms 7_000

  @spec merge_params(map() | nil, map() | nil) :: map()
  def merge_params(config_leios_params, pparams_leios) do
    base = if is_map(config_leios_params), do: config_leios_params, else: %{}
    override = if is_map(pparams_leios), do: pparams_leios, else: %{}
    Map.merge(base, override)
  end

  @spec min_certification_slot(
          SlotClock.t(),
          map() | nil,
          non_neg_integer(),
          non_neg_integer()
        ) :: non_neg_integer()
  def min_certification_slot(%SlotClock{} = clock, params, announcing_slot, certifying_slot)
      when is_integer(announcing_slot) and announcing_slot >= 0 and
             is_integer(certifying_slot) and certifying_slot >= 0 do
    p = if is_map(params), do: params, else: %{}
    slot_ms = SlotClock.era_for_slot(clock, certifying_slot).slot_length_ms
    ann_ms = Map.get(p, :announcement_period_ms, @default_announcement_period_ms)
    vote_ms = Map.get(p, :vote_period_ms, @default_vote_period_ms)
    diff_ms = Map.get(p, :diffusion_period_ms, @default_diffusion_period_ms)
    total_ms = 3 * ann_ms + vote_ms + diff_ms
    announcing_slot + div(total_ms + slot_ms - 1, slot_ms)
  end

  @spec check_certifiable(
          SlotClock.t(),
          map() | nil,
          :origin | nil | non_neg_integer(),
          non_neg_integer()
        ) :: :ok | {:error, term()}
  def check_certifiable(%SlotClock{}, _params, announcing_slot, _certifying_slot)
      when announcing_slot in [:origin, nil] do
    {:error, :leios_cert_without_announcement}
  end

  def check_certifiable(%SlotClock{} = clock, params, announcing_slot, certifying_slot)
      when is_integer(announcing_slot) and announcing_slot >= 0 and
             is_integer(certifying_slot) and certifying_slot >= 0 do
    if SlotClock.slot_to_epoch(clock, certifying_slot) !=
         SlotClock.slot_to_epoch(clock, announcing_slot) do
      {:error, {:leios_cert_across_epoch_boundary, announcing_slot, certifying_slot}}
    else
      earliest = min_certification_slot(clock, params, announcing_slot, certifying_slot)

      if certifying_slot < earliest do
        {:error, {:leios_cert_too_young, announcing_slot, certifying_slot, earliest}}
      else
        :ok
      end
    end
  end
end
