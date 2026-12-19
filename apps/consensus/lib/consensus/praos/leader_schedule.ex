defmodule Consensus.Praos.LeaderSchedule do
  alias Consensus.Praos.{LeaderThreshold, Nonce, Vrf}

  @spec check_slot(
          <<_::512>>,
          non_neg_integer(),
          Nonce.t(),
          {non_neg_integer(), pos_integer()},
          {pos_integer(), pos_integer()}
        ) :: {:ok, :leader, {<<_::512>>, <<_::640>>}} | {:ok, :not_leader} | {:error, term()}
  def check_slot(_vrf_skey, _slot, _epoch_nonce, {stake_num, stake_den}, _active_slot_coeff)
      when stake_num < 0 or stake_den <= 0 do
    {:ok, :not_leader}
  end

  def check_slot(_vrf_skey, _slot, _epoch_nonce, {0, _stake_den}, {f_num, f_den})
      when is_integer(f_num) and is_integer(f_den) and f_num < f_den do
    {:ok, :not_leader}
  end

  def check_slot(
        <<vrf_skey::binary-size(64)>>,
        slot,
        epoch_nonce,
        {stake_num, stake_den},
        active_slot_coeff
      )
      when is_integer(slot) and slot >= 0 do
    with {:ok, {output, _proof} = vrf_result} <- Vrf.prove_vrf(vrf_skey, slot, epoch_nonce) do
      cert_nat = Vrf.leader_value(output)

      if LeaderThreshold.check_leader_nat_value(
           cert_nat,
           {stake_num, stake_den},
           active_slot_coeff
         ) do
        {:ok, :leader, vrf_result}
      else
        {:ok, :not_leader}
      end
    end
  end

  @spec epoch_schedule(
          <<_::512>>,
          Enumerable.t(),
          Nonce.t(),
          {non_neg_integer(), pos_integer()},
          {pos_integer(), pos_integer()},
          keyword()
        ) :: {:ok, [{non_neg_integer(), {<<_::512>>, <<_::640>>}}]} | {:error, term()}
  def epoch_schedule(
        <<vrf_skey::binary-size(64)>>,
        slot_range,
        epoch_nonce,
        stake_ratio,
        active_slot_coeff,
        opts \\ []
      ) do
    default_workers = System.schedulers_online()
    workers = max(Keyword.get(opts, :max_concurrency, default_workers) || default_workers, 1)

    if workers > 1 and parallelizable_count(slot_range) >= 256 do
      parallel_epoch_schedule(
        vrf_skey,
        slot_range,
        epoch_nonce,
        stake_ratio,
        active_slot_coeff,
        workers
      )
    else
      sequential_epoch_schedule(vrf_skey, slot_range, epoch_nonce, stake_ratio, active_slot_coeff)
    end
  end

  defp parallelizable_count(%Range{} = range), do: Range.size(range)
  defp parallelizable_count(slots) when is_list(slots), do: length(slots)
  defp parallelizable_count(_slots), do: 0

  defp parallel_epoch_schedule(
         vrf_skey,
         slot_range,
         epoch_nonce,
         stake_ratio,
         active_slot_coeff,
         workers
       ) do
    slot_range
    |> chunk_slots(workers)
    |> Task.async_stream(
      fn chunk ->
        sequential_epoch_schedule(vrf_skey, chunk, epoch_nonce, stake_ratio, active_slot_coeff)
      end,
      max_concurrency: workers,
      ordered: true,
      timeout: :infinity
    )
    |> Enum.reduce_while({:ok, []}, fn
      {:ok, {:ok, entries}}, {:ok, acc} -> {:cont, {:ok, [entries | acc]}}
      {:ok, {:error, _} = err}, _acc -> {:halt, err}
      {:exit, reason}, _acc -> {:halt, {:error, reason}}
    end)
    |> case do
      {:ok, chunks_rev} -> {:ok, chunks_rev |> Enum.reverse() |> Enum.concat()}
      {:error, _} = err -> err
    end
  end

  defp chunk_slots(%Range{first: first, step: step} = range, workers) do
    total = Range.size(range)
    per_worker = max(1, div(total + workers - 1, workers))

    0..(workers - 1)
    |> Enum.flat_map(fn idx ->
      start_offset = idx * per_worker

      if start_offset >= total do
        []
      else
        end_offset = min(total - 1, start_offset + per_worker - 1)
        sub_first = first + start_offset * step
        sub_last = first + end_offset * step
        [Range.new(sub_first, sub_last, step)]
      end
    end)
  end

  defp chunk_slots(slots, workers) when is_list(slots) do
    total = length(slots)
    per_worker = max(1, div(total + workers - 1, workers))
    Enum.chunk_every(slots, per_worker)
  end

  defp sequential_epoch_schedule(
         vrf_skey,
         slot_range,
         epoch_nonce,
         stake_ratio,
         active_slot_coeff
       ) do
    slot_range
    |> Enum.reduce_while({:ok, []}, fn slot, {:ok, acc} ->
      case check_slot(vrf_skey, slot, epoch_nonce, stake_ratio, active_slot_coeff) do
        {:ok, :leader, vrf_res} -> {:cont, {:ok, [{slot, vrf_res} | acc]}}
        {:ok, :not_leader} -> {:cont, {:ok, acc}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end
end
