defmodule Ledger.Byron.Update do
  alias Ledger.Byron.State

  @lovelace_portion_denom 1_000_000_000_000_000

  def adoption_threshold(%State{} = state) do
    num_gen_keys = MapSet.size(state.boot_stakeholders)
    min_thd = get_in(state.bvd, [:softfork_rule, :min_thd]) || 600_000_000_000_000
    div(min_thd * num_gen_keys, @lovelace_portion_denom)
  end

  def register_endorsement(block_version, delegate_kh, slot, %State{} = state) do
    with {:ok, issuer_genesis_hash} <- Map.fetch(state.delegate_to_genesis, delegate_kh),
         true <- MapSet.member?(state.boot_stakeholders, issuer_genesis_hash),
         {:ok, prop_id, confirmed} <- find_confirmed_by_version(state, block_version),
         true <- confirmed.confirmed_slot + 2 * state.k <= slot do
      endorsers =
        state.endorsements
        |> Map.get(block_version, MapSet.new())
        |> MapSet.put(issuer_genesis_hash)

      endorsements = Map.put(state.endorsements, block_version, endorsers)
      threshold = adoption_threshold(state)

      candidates =
        if MapSet.size(endorsers) >= threshold do
          add_candidate_if_newer(state.candidates, %{
            protocol_version: block_version,
            proposal_id: prop_id,
            slot: slot,
            bvd_mod: confirmed.bvd_mod
          })
        else
          state.candidates
        end

      {:ok, %State{state | endorsements: endorsements, candidates: candidates}}
    else
      _ -> {:ok, state}
    end
  end

  def apply_proposal(nil, _slot, %State{} = state), do: {:ok, state}

  def apply_proposal(proposal, slot, %State{} = state) do
    max_prop_size = Map.get(state.bvd, :max_proposal_size, 700)

    cond do
      proposal.size > max_prop_size ->
        {:error, {:byron_proposal_too_large, proposal.size, max_prop_size}}

      Map.has_key?(state.proposals, proposal.proposal_id) ->
        {:error, {:duplicate_byron_proposal, proposal.proposal_id}}

      true ->
        with {:ok, _gen_kh} <- State.resolve_genesis_issuer(state, proposal.issuer_pk),
             msg = <<0x04>> <> state.protocol_magic_raw <> proposal.body_signed_raw,
             true <- Crypto.ed25519_verify_byron(proposal.issuer_pk, msg, proposal.signature) do
          entry = Map.put(proposal, :registered_slot, slot)
          {:ok, %State{state | proposals: Map.put(state.proposals, proposal.proposal_id, entry)}}
        else
          false -> {:error, :invalid_byron_proposal_signature}
          {:error, _} = err -> err
        end
    end
  end

  def apply_votes([], _slot, %State{} = state), do: {:ok, state}

  def apply_votes(votes, slot, %State{} = state) when is_list(votes) do
    Enum.reduce_while(votes, {:ok, state}, fn vote, {:ok, acc} ->
      case apply_vote(vote, slot, acc) do
        {:ok, next_st} -> {:cont, {:ok, next_st}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  def apply_vote(vote, slot, %State{} = state) do
    with {:ok, prop} <- fetch_proposal(state.proposals, vote.proposal_id),
         {:ok, voter_gen_kh} <- State.resolve_genesis_issuer(state, vote.voter_pk),
         existing_voters = Map.get(state.votes, vote.proposal_id, MapSet.new()),
         false <- MapSet.member?(existing_voters, voter_gen_kh),
         msg = <<0x06>> <> state.protocol_magic_raw <> vote.signed_raw,
         true <- Crypto.ed25519_verify_byron(vote.voter_pk, msg, vote.signature) do
      if vote.decision do
        voters = MapSet.put(existing_voters, voter_gen_kh)
        votes = Map.put(state.votes, vote.proposal_id, voters)
        threshold = adoption_threshold(state)

        confirmed =
          if MapSet.size(voters) >= threshold and
               not Map.has_key?(state.confirmed_proposals, vote.proposal_id) do
            Map.put(state.confirmed_proposals, vote.proposal_id, %{
              proposal_id: vote.proposal_id,
              block_version: prop.block_version,
              bvd_mod: prop.bvd_mod,
              confirmed_slot: slot
            })
          else
            state.confirmed_proposals
          end

        {:ok, %State{state | votes: votes, confirmed_proposals: confirmed}}
      else
        {:ok, state}
      end
    else
      true -> {:error, {:voting_vote_already_cast, vote.proposal_id}}
      false -> {:error, :invalid_byron_vote_signature}
      {:error, _} = err -> err
    end
  end

  def apply_epoch_boundary(%State{} = state, new_epoch)
      when is_integer(new_epoch) and new_epoch > state.epoch do
    epoch_first_slot = new_epoch * state.epoch_slots
    stability_window = 4 * state.k

    stable_candidate =
      Enum.find(state.candidates, fn c ->
        c.slot + stability_window <= epoch_first_slot
      end)

    case stable_candidate do
      nil ->
        %State{state | epoch: new_epoch}

      %{protocol_version: {maj, _min, _alt} = next_pv, bvd_mod: bvd_mod} ->
        next_bvd = Map.merge(state.bvd, bvd_mod)

        transition_epoch =
          if state.shelley_transition_epoch == nil and maj >= 2 do
            new_epoch
          else
            state.shelley_transition_epoch
          end

        %State{
          state
          | epoch: new_epoch,
            adopted_protocol_version: next_pv,
            bvd: next_bvd,
            proposals: %{},
            votes: %{},
            confirmed_proposals: %{},
            endorsements: %{},
            candidates: [],
            shelley_transition_epoch: transition_epoch
        }
    end
  end

  def apply_epoch_boundary(%State{} = state, _new_epoch), do: state

  defp fetch_proposal(proposals, prop_id) do
    case Map.fetch(proposals, prop_id) do
      {:ok, prop} -> {:ok, prop}
      :error -> {:error, {:unknown_byron_proposal, prop_id}}
    end
  end

  defp find_confirmed_by_version(state, block_version) do
    case Enum.find(state.confirmed_proposals, fn {_id, c} ->
           c.block_version == block_version
         end) do
      {prop_id, c} -> {:ok, prop_id, c}
      nil -> :not_found
    end
  end

  defp add_candidate_if_newer([], candidate), do: [candidate]

  defp add_candidate_if_newer([head | _] = list, candidate) do
    if candidate.protocol_version > head.protocol_version do
      [candidate | list]
    else
      list
    end
  end
end
