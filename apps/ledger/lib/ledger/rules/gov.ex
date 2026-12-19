defmodule Ledger.Rules.Gov do
  alias Ledger.{PParams, State, TxDecoder}

  @security_group_keys MapSet.new([
                         0,
                         1,
                         2,
                         3,
                         4,
                         17,
                         21,
                         22,
                         30,
                         33,
                         34,
                         35,
                         36,
                         37,
                         40,
                         41,
                         42,
                         43,
                         44,
                         45,
                         46,
                         47,
                         48,
                         49,
                         50,
                         51,
                         52,
                         53,
                         54,
                         55,
                         56
                       ])

  @spec apply_gov(State.t(), <<_::256>>, list(), list(), list()) ::
          {:ok, State.t()} | {:error, String.t()}
  def apply_gov(%State{} = state, tx_id, proposals, voting_procedures, unreg_dreps) do
    with {:ok, st1} <- process_proposals(state, tx_id, proposals),
         {:ok, st2} <- process_votes(st1, voting_procedures) do
      st3 = strip_unreg_drep_votes(st2, unreg_dreps)
      {:ok, st3}
    end
  end

  defp process_proposals(state, _tx_id, []), do: {:ok, state}

  defp process_proposals(state, tx_id, proposals) do
    proposals
    |> Enum.with_index()
    |> Enum.reduce_while({:ok, state}, fn {{deposit, return_acct, action, anchor}, idx},
                                          {:ok, st} ->
      case validate_and_add_proposal(st, {tx_id, idx}, deposit, return_acct, action, anchor) do
        {:ok, next_st} -> {:cont, {:ok, next_st}}
        {:error, pred} -> {:halt, {:error, pred}}
      end
    end)
  end

  defp validate_and_add_proposal(st, gaid, deposit, return_acct, action, anchor) do
    pv_major = PParams.major_version(st.pparams)
    {ret_net, ret_cred} = TxDecoder.parse_reward_account(return_acct)

    cond do
      deposit != st.pparams.gov_action_deposit ->
        {:error, "ProposalDepositIncorrect"}

      ret_net != st.network_id ->
        {:error, "ProposalProcedureNetworkIdMismatch"}

      true ->
        with :ok <- check_bootstrap_proposal(action, pv_major),
             :ok <- validate_action(st, action, pv_major),
             :ok <- check_return_account(st, ret_cred, pv_major) do
          prop = %{
            id: gaid,
            deposit: deposit,
            return_account: return_acct,
            action: action,
            anchor: anchor,
            expires_after: st.epoch + st.pparams.gov_action_lifetime,
            proposed_in: st.epoch,
            committee_votes: %{},
            drep_votes: %{},
            spo_votes: %{}
          }

          {:ok, %{st | proposals: st.proposals ++ [prop]}}
        end
    end
  end

  defp check_bootstrap_proposal(action, pv_major) when pv_major < 10 do
    if bootstrap_action?(action) do
      :ok
    else
      {:error, "DisallowedProposalDuringBootstrap"}
    end
  end

  defp check_bootstrap_proposal(_action, _pv_major), do: :ok

  defp bootstrap_action?({:parameter_change, _, _, _}), do: true
  defp bootstrap_action?({:hard_fork, _, _}), do: true
  defp bootstrap_action?(:info_action), do: true
  defp bootstrap_action?(_), do: false

  defp check_return_account(st, ret_cred, pv_major) do
    if pv_major >= 10 and not Map.has_key?(st.accounts, ret_cred) do
      {:error, "ProposalReturnAccountDoesNotExist"}
    else
      :ok
    end
  end

  defp validate_action(st, {:parameter_change, prev_id, ppu, guardrails}, pv_major) do
    with :ok <- check_prev_action(st, :protocol_parameters, prev_id),
         :ok <- check_guardrails(st, guardrails),
         :ok <- check_ppu_well_formed(ppu, pv_major) do
      :ok
    end
  end

  defp validate_action(st, {:hard_fork, prev_id, new_pv}, _pv_major) do
    with :ok <- check_prev_action(st, :hard_fork, prev_id),
         :ok <- check_hard_fork_can_follow(st, prev_id, new_pv) do
      :ok
    end
  end

  defp validate_action(st, {:treasury_withdrawals, wdrls, guardrails}, pv_major) do
    with :ok <- check_guardrails(st, guardrails) do
      cond do
        wdrls == [] or Enum.all?(wdrls, fn {_a, coin} -> coin == 0 end) ->
          {:error, "TreasuryWithdrawalsAllZeros"}

        Enum.any?(wdrls, fn {a, _c} -> elem(TxDecoder.parse_reward_account(a), 0) != st.network_id end) ->
          {:error, "TreasuryWithdrawalsNetworkIdMismatch"}

        pv_major >= 10 and
            Enum.any?(wdrls, fn {a, _c} ->
              cred = elem(TxDecoder.parse_reward_account(a), 1)
              not Map.has_key?(st.accounts, cred)
            end) ->
          {:error, "TreasuryWithdrawalReturnAccountsDoNotExist"}

        true ->
          :ok
      end
    end
  end

  defp validate_action(st, {:no_confidence, prev_id}, _pv_major) do
    check_prev_action(st, :constitutional_committee, prev_id)
  end

  defp validate_action(st, {:update_committee, prev_id, remove_set, add_list, _quorum}, _pv_major) do
    removed = MapSet.new(TxDecoder.unwrap_set(remove_set))
    added = MapSet.new(Enum.map(add_list, &elem(&1, 0)))

    with :ok <- check_prev_action(st, :constitutional_committee, prev_id) do
      cond do
        not MapSet.disjoint?(removed, added) ->
          {:error, "ConflictingCommitteeUpdate"}

        Enum.any?(add_list, fn {_cred, exp} -> exp <= st.epoch end) ->
          {:error, "ExpirationEpochTooSmall"}

        true ->
          :ok
      end
    end
  end

  defp validate_action(st, {:new_constitution, prev_id, _const}, _pv_major) do
    check_prev_action(st, :constitution, prev_id)
  end

  defp validate_action(_st, :info_action, _pv_major), do: :ok

  defp check_guardrails(st, guardrails) do
    if guardrails == st.constitution.guardrails_script do
      :ok
    else
      {:error, "InvalidGuardrailsScriptHash"}
    end
  end

  defp check_prev_action(st, purpose, nil) do
    case Map.get(st.proposals_roots, purpose) do
      nil -> :ok
      _ -> {:error, "InvalidPrevGovActionId"}
    end
  end

  defp check_prev_action(st, purpose, prev_id) do
    root = Map.get(st.proposals_roots, purpose)

    cond do
      prev_id == root ->
        :ok

      Enum.any?(st.proposals, fn p ->
        p.id == prev_id and action_purpose(p.action) == purpose
      end) ->
        :ok

      true ->
        {:error, "InvalidPrevGovActionId"}
    end
  end

  defp check_hard_fork_can_follow(st, prev_id, {new_maj, new_min}) do
    {cur_maj, cur_min} = st.pparams.protocol_version

    parent_pv =
      case prev_id do
        nil ->
          {cur_maj, cur_min}

        id ->
          if id == Map.get(st.proposals_roots, :hard_fork) do
            {cur_maj, cur_min}
          else
            case Enum.find(st.proposals, &(&1.id == id)) do
              %{action: {:hard_fork, _, pv}} -> pv
              _ -> {cur_maj, cur_min}
            end
          end
      end

    {p_maj, p_min} = parent_pv

    valid =
      (new_maj == p_maj and new_min == p_min + 1) or
        (new_maj == p_maj + 1 and new_min == 0)

    if valid and new_maj <= cur_maj + 1 do
      :ok
    else
      {:error, "ProposalCantFollow"}
    end
  end

  defp check_ppu_well_formed([], _pv_major), do: {:error, "MalformedProposal"}

  defp check_ppu_well_formed(ppu, pv_major) do
    bad =
      Enum.any?(ppu, fn {k, v} ->
        cond do
          k in [2, 3, 4, 6, 22, 23, 28, 29, 30, 31] -> v == 0
          k == 17 and pv_major >= 10 -> v == 0
          k == 8 and pv_major >= 11 -> v == 0
          true -> false
        end
      end)

    if bad, do: {:error, "MalformedProposal"}, else: :ok
  end

  defp process_votes(state, []), do: {:ok, state}

  defp process_votes(state, voting_procedures) do
    Enum.reduce_while(voting_procedures, {:ok, state}, fn {voter, votes}, {:ok, st} ->
      with :ok <- check_voter_exists(st, voter),
           {:ok, next_st} <- apply_voter_votes(st, voter, votes) do
        {:cont, {:ok, next_st}}
      else
        {:error, pred} -> {:halt, {:error, pred}}
      end
    end)
  end

  defp check_voter_exists(st, {tag, hash}) when tag in [0, 1] do
    hot_cred = {tag, hash}
    pv_major = PParams.major_version(st.pparams)

    authorized_colds =
      for {cold, {:authorized, ^hot_cred}} <- st.committee_state, do: cold

    cond do
      authorized_colds == [] ->
        {:error, "VotersDoNotExist"}

      pv_major >= 11 and not Enum.any?(authorized_colds, &(Map.get(st.committee_members, &1) != nil)) ->
        {:error, "UnelectedCommitteeVoters"}

      true ->
        :ok
    end
  end

  defp check_voter_exists(st, {tag, hash}) when tag in [2, 3] do
    drep_cred = {tag - 2, hash}

    if Map.has_key?(st.dreps, drep_cred) do
      :ok
    else
      {:error, "VotersDoNotExist"}
    end
  end

  defp check_voter_exists(st, {4, pool_id}) do
    if Map.has_key?(st.pools, pool_id) do
      :ok
    else
      {:error, "VotersDoNotExist"}
    end
  end

  defp apply_voter_votes(st, voter, votes) do
    Enum.reduce_while(votes, {:ok, st}, fn {gaid, {vote, _anchor}}, {:ok, cur_st} ->
      case Enum.find_index(cur_st.proposals, &(&1.id == gaid)) do
        nil ->
          {:halt, {:error, "GovActionsDoNotExist"}}

        idx ->
          prop = Enum.at(cur_st.proposals, idx)

          cond do
            cur_st.epoch > prop.expires_after ->
              {:halt, {:error, "VotingOnExpiredGovAction"}}

            not bootstrap_vote_allowed?(voter, prop.action, PParams.major_version(cur_st.pparams)) ->
              {:halt, {:error, "DisallowedVotesDuringBootstrap"}}

            not voter_allowed?(voter, prop.action, PParams.major_version(cur_st.pparams)) ->
              {:halt, {:error, "DisallowedVoters"}}

            true ->
              updated_prop = record_vote(prop, voter, vote)
              next_props = List.replace_at(cur_st.proposals, idx, updated_prop)
              {:cont, {:ok, %{cur_st | proposals: next_props}}}
          end
      end
    end)
  end

  defp bootstrap_vote_allowed?(_voter, _action, pv) when pv >= 10, do: true
  defp bootstrap_vote_allowed?({tag, _}, action, _pv) when tag in [2, 3], do: action == :info_action
  defp bootstrap_vote_allowed?(_voter, action, _pv), do: bootstrap_action?(action)

  defp voter_allowed?({tag, _}, action, _pv) when tag in [0, 1] do
    case action do
      {:no_confidence, _} -> false
      {:update_committee, _, _, _, _} -> false
      _ -> true
    end
  end

  defp voter_allowed?({tag, _}, action, pv) when tag in [2, 3] do
    if pv < 10 do
      action == :info_action
    else
      true
    end
  end

  defp voter_allowed?({4, _}, action, _pv) do
    case action do
      {:new_constitution, _, _} -> false
      {:treasury_withdrawals, _, _} -> false
      {:parameter_change, _, ppu, _} -> has_security_group_param?(ppu)
      _ -> true
    end
  end

  defp has_security_group_param?(:security_group), do: true

  defp has_security_group_param?(ppu) when is_list(ppu) do
    Enum.any?(ppu, fn {k, _} -> MapSet.member?(@security_group_keys, k) end)
  end

  defp has_security_group_param?(_), do: false

  defp record_vote(prop, {tag, hash}, vote) when tag in [0, 1] do
    %{prop | committee_votes: Map.put(prop.committee_votes, {tag, hash}, vote)}
  end

  defp record_vote(prop, {tag, hash}, vote) when tag in [2, 3] do
    %{prop | drep_votes: Map.put(prop.drep_votes, {tag - 2, hash}, vote)}
  end

  defp record_vote(prop, {4, pool_id}, vote) do
    %{prop | spo_votes: Map.put(prop.spo_votes, pool_id, vote)}
  end

  defp strip_unreg_drep_votes(st, []), do: st

  defp strip_unreg_drep_votes(st, unreg_dreps) do
    unreg_set = MapSet.new(unreg_dreps)

    next_props =
      Enum.map(st.proposals, fn prop ->
        filtered = Map.reject(prop.drep_votes, fn {cred, _} -> MapSet.member?(unreg_set, cred) end)
        %{prop | drep_votes: filtered}
      end)

    %{st | proposals: next_props}
  end

  defp action_purpose({:parameter_change, _, _, _}), do: :protocol_parameters
  defp action_purpose({:hard_fork, _, _}), do: :hard_fork
  defp action_purpose({:no_confidence, _}), do: :constitutional_committee
  defp action_purpose({:update_committee, _, _, _, _}), do: :constitutional_committee
  defp action_purpose({:new_constitution, _, _}), do: :constitution
  defp action_purpose(_), do: nil
end
