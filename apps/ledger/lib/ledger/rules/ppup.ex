defmodule Ledger.Rules.Ppup do
  alias Ledger.{PParams, State}

  @spec apply_update(State.t(), term(), non_neg_integer(), map()) ::
          {:ok, State.t()} | {:error, String.t()}
  def apply_update(%State{} = state, nil, _slot, _ctx), do: {:ok, state}

  def apply_update(
        %State{pparams: %PParams{} = pp} = state,
        {proposals_map, target_epoch},
        slot,
        ctx
      )
      when is_map(proposals_map) and is_integer(target_epoch) do
    pv_major = PParams.major_version(pp)

    if pv_major >= 9 do
      {:ok, state}
    else
      with :ok <- check_genesis_proposers(proposals_map, state.gen_delegs),
           {:ok, bucket} <- check_target_epoch(target_epoch, state, slot, ctx),
           :ok <- check_proposed_pvs(proposals_map, pp.protocol_version) do
        updated_ppup =
          Map.update!(state.ppup, bucket, fn existing ->
            Map.merge(existing, proposals_map)
          end)

        {:ok, %{state | ppup: updated_ppup}}
      end
    end
  end

  @spec adopt_epoch_ppup(State.t()) :: State.t()
  def adopt_epoch_ppup(%State{ppup: %{proposals: proposals, future_proposals: future}} = state) do
    quorum = state.update_quorum
    old_pp = state.pparams

    adopted_update =
      proposals
      |> Map.values()
      |> Enum.frequencies()
      |> Enum.find_value(fn {update_map, count} ->
        if count >= quorum, do: update_map
      end)

    next_pp =
      case adopted_update do
        nil ->
          old_pp

        upd ->
          cand = PParams.apply_legacy_update(old_pp, upd)

          if cand.max_tx_size + cand.max_block_header_size < cand.max_block_body_size do
            cand
          else
            old_pp
          end
      end

    next_proposals =
      if check_proposed_pvs(future, next_pp.protocol_version) == :ok do
        future
      else
        %{}
      end

    %{
      state
      | pparams: next_pp,
        prev_pparams: old_pp,
        ppup: %{proposals: next_proposals, future_proposals: %{}}
    }
  end

  defp check_genesis_proposers(proposals_map, gen_delegs) do
    all_gen? =
      proposals_map
      |> Map.keys()
      |> Enum.all?(&Map.has_key?(gen_delegs, &1))

    if all_gen?, do: :ok, else: {:error, "NonGenesisUpdatePPUP"}
  end

  defp check_target_epoch(target_epoch, state, slot, ctx) do
    next_ep_first = Map.get(ctx, :next_epoch_first_slot)
    stability_window = Map.get(ctx, :stability_window, 0)

    too_late =
      if is_integer(next_ep_first), do: max(0, next_ep_first - 2 * stability_window), else: nil

    cond do
      target_epoch == state.epoch and (is_nil(too_late) or slot < too_late) ->
        {:ok, :proposals}

      target_epoch == state.epoch + 1 and not is_nil(too_late) and slot >= too_late ->
        {:ok, :future_proposals}

      true ->
        {:error, "PPUpdateWrongEpoch"}
    end
  end

  defp check_proposed_pvs(proposals_map, cur_pv) do
    all_ok? =
      Enum.all?(proposals_map, fn {_gkey, upd} ->
        case Map.get(upd, 14) do
          nil -> true
          {maj, min} -> pv_can_follow?(cur_pv, {maj, min})
          [maj, min] -> pv_can_follow?(cur_pv, {maj, min})
          _ -> false
        end
      end)

    if all_ok?, do: :ok, else: {:error, "PVCannotFollowPPUP"}
  end

  defp pv_can_follow?({cm, cn}, {nm, nn}) do
    {nm, nn} == {cm + 1, 0} or {nm, nn} == {cm, cn + 1}
  end
end
