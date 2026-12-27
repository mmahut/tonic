defmodule TonicNode.Forge.SchedulePrinter do
  alias Consensus.Praos.LeaderSchedule
  alias Consensus.SlotClock
  alias TonicNode.Forge.Cip0203
  alias TonicNode.Log

  @spec compute_epoch_schedule(map(), map(), non_neg_integer(), keyword()) :: map()
  def compute_epoch_schedule(creds, ctx, epoch, opts \\ [])
      when is_integer(epoch) and epoch >= 0 do
    clock = ctx.clock
    ep_start = SlotClock.epoch_first_slot(clock, epoch)
    ep_end = SlotClock.epoch_first_slot(clock, epoch + 1) - 1
    ls = Map.get(ctx, :ledger_state)
    ctx_epoch = if is_map(ls), do: Map.get(ls, :epoch, epoch), else: epoch
    pool_id_hex = Base.encode16(creds.pool_id, case: :lower)
    registered? = pool_registered?(ls, creds.pool_id)

    base = %{
      epoch: epoch,
      epoch_start_slot: ep_start,
      epoch_end_slot: ep_end,
      pool_id_hex: pool_id_hex,
      registered: registered?,
      slots: [],
      leader_slots_count: 0
    }

    if ctx_epoch != epoch do
      Map.merge(base, %{
        status: {:epoch_context_mismatch, epoch, ctx_epoch},
        stake: 0,
        total_stake: 0,
        stake_bps: 0
      })
    else
      pool_distr = resolve_pool_distr(ctx, epoch)
      fallback_total = district_total_stake(pool_distr)
      max_concurrency = Keyword.get(opts, :max_concurrency, default_max_concurrency())

      case Map.get(pool_distr, creds.pool_id) do
        %{stake: stake, total_stake: total_stake, vrf_hash: vrf_hash}
        when vrf_hash == creds.vrf_vkey_hash and stake > 0 and total_stake > 0 ->
          case LeaderSchedule.epoch_schedule(
                 creds.vrf_skey,
                 ep_start..ep_end,
                 ctx.praos_state.epoch_nonce,
                 {stake, total_stake},
                 clock.active_slot_coeff,
                 max_concurrency: max_concurrency
               ) do
            {:ok, won} ->
              slots =
                Enum.map(won, fn {slot, _vrf_res} ->
                  %{
                    slot: slot,
                    utc: format_slot_utc(clock, slot)
                  }
                end)

              Map.merge(base, %{
                status: :active,
                stake: stake,
                total_stake: total_stake,
                stake_bps: div(stake * 10_000, total_stake),
                slots: slots,
                leader_slots_count: length(slots)
              })

            {:error, reason} ->
              Map.merge(base, %{
                status: {:error, reason},
                stake: stake,
                total_stake: total_stake,
                stake_bps: div(stake * 10_000, total_stake)
              })
          end

        %{vrf_hash: _other, stake: stake, total_stake: total_stake} ->
          Map.merge(base, %{
            status: :vrf_key_mismatch,
            stake: stake,
            total_stake: total_stake,
            stake_bps: 0
          })

        _ ->
          Map.merge(base, %{
            status: :zero_stake,
            stake: 0,
            total_stake: fallback_total,
            stake_bps: 0
          })
      end
    end
  end

  defp resolve_pool_distr(ctx, epoch) do
    case Map.get(ctx, :pool_distrs) do
      pds when is_map(pds) and map_size(pds) > 0 -> Map.get(pds, epoch, %{})
      _ -> Map.get(ctx, :pool_distr) || %{}
    end
  end

  defp default_max_concurrency do
    max(div(System.schedulers_online(), 2), 1)
  end

  defp pool_registered?(%{pools: pools, future_pools: future_pools}, pool_id) do
    Map.has_key?(pools, pool_id) or Map.has_key?(future_pools, pool_id)
  end

  defp pool_registered?(%{pools: pools}, pool_id), do: Map.has_key?(pools, pool_id)
  defp pool_registered?(_, _pool_id), do: false

  defp district_total_stake(pool_distr) do
    case Enum.find_value(pool_distr, fn {_k, v} -> v.total_stake end) do
      ts when is_integer(ts) and ts >= 0 -> ts
      _ -> 0
    end
  end

  @spec print_epoch_schedule(map(), keyword()) :: :ok
  def print_epoch_schedule(schedule, opts \\ []) do
    producer_id = Keyword.get(opts, :producer_id, Cip0203.tonic_id())
    network = Keyword.get(opts, :network, :devnet)
    tip = Keyword.get(opts, :tip, :origin)
    tip_str = format_tip(tip)
    stake_pct = format_bps(schedule.stake_bps)

    header =
      "Leader Schedule [network=#{network} epoch=#{schedule.epoch} slots=#{schedule.epoch_start_slot}..#{schedule.epoch_end_slot} tip=#{tip_str} pool=#{schedule.pool_id_hex} registered=#{schedule.registered} producer_id=#{producer_id} status=#{inspect(schedule.status)} stake=#{schedule.stake}/#{schedule.total_stake} (#{stake_pct}) leader_slots=#{schedule.leader_slots_count}]"

    IO.puts(header)

    Enum.each(schedule.slots, fn %{slot: slot, utc: utc} ->
      IO.puts("  slot=#{slot} utc=#{utc}")
    end)

    Log.info("forge", "leader_schedule", %{
      network: network,
      epoch: schedule.epoch,
      epoch_start_slot: schedule.epoch_start_slot,
      epoch_end_slot: schedule.epoch_end_slot,
      tip: tip_str,
      pool_id: schedule.pool_id_hex,
      registered: schedule.registered,
      producer_id: producer_id,
      status: inspect(schedule.status),
      stake: schedule.stake,
      total_stake: schedule.total_stake,
      leader_slots_count: schedule.leader_slots_count,
      slots: schedule.slots
    })

    :ok
  end

  @spec compute_and_print(map(), map(), non_neg_integer(), keyword()) :: map()
  def compute_and_print(creds, ctx, epoch, opts \\ []) do
    schedule = compute_epoch_schedule(creds, ctx, epoch, opts)
    print_epoch_schedule(schedule, Keyword.put(opts, :tip, ctx.tip))
    schedule
  end

  defp format_slot_utc(clock, slot) do
    clock
    |> SlotClock.slot_to_unix_ms(slot)
    |> DateTime.from_unix!(:millisecond)
    |> DateTime.truncate(:second)
    |> DateTime.to_iso8601()
  end

  defp format_bps(bps) when is_integer(bps) and bps >= 0 do
    whole = div(bps, 100)
    frac = bps |> rem(100) |> Integer.to_string() |> String.pad_leading(2, "0")
    "#{whole}.#{frac}%"
  end

  defp format_tip(:origin), do: "origin"
  defp format_tip(%{slot: s, block_no: b}), do: "#{s}:#{b}"
end
