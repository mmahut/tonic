defmodule Ledger.Rules.Ledger do
  alias Ledger.{PParams, State, TxDecoder}
  alias Ledger.Rules.{Certs, Gov, Ppup, Utxo, Utxow}

  @spec apply_tx(map(), State.t(), map()) :: {:ok, State.t()} | {:error, String.t()}
  def apply_tx(tx, %State{} = state, ctx) do
    pv_major = PParams.major_version(state.pparams)

    if tx.is_valid do
      apply_valid_tx(tx, state, ctx, pv_major)
    else
      apply_invalid_tx(tx, state, ctx)
    end
  end

  defp apply_valid_tx(tx, %State{} = state, ctx, pv_major) when pv_major < 9 do
    certs = TxDecoder.unwrap_set(tx.body.certs)

    with {:ok, state_after_wdrls} <- apply_withdrawals(tx, state),
         {:ok, state_after_certs, _unreg_dreps} <-
           Certs.apply_certs(state_after_wdrls, certs, ctx),
         {:ok, state_after_ppup} <-
           Ppup.apply_update(state_after_certs, Map.get(tx.body, :update), ctx.slot, ctx),
         {:ok, state_after_utxow} <-
           Utxow.validate_and_apply(tx, state_after_ppup, ctx, %{initial_state: state}) do
      {cert_deps, cert_refs} = Certs.cert_deposits_and_refunds(state, certs)
      next_deposited = state_after_utxow.deposited + cert_deps - cert_refs
      {:ok, %{state_after_utxow | deposited: next_deposited}}
    end
  end

  defp apply_valid_tx(tx, %State{} = state, ctx, pv_major) do
    certs = TxDecoder.unwrap_set(tx.body.certs)
    proposals = TxDecoder.unwrap_set(tx.body.proposal_procedures)
    votes = tx.body.voting_procedures || []

    with :ok <- check_treasury_value(tx, state),
         :ok <- check_ref_scripts_size(tx, state),
         {:ok, state_after_wdrls} <- apply_withdrawals(tx, state),
         :ok <- check_withdrawals_drep(tx, state, pv_major),
         state_after_drep_exp =
           state_after_wdrls
           |> update_dormant_drep_expiries(proposals)
           |> update_voting_drep_expiries(votes),
         {:ok, state_after_certs, unreg_dreps} <- Certs.apply_certs(state_after_drep_exp, certs),
         {:ok, state_after_gov} <-
           Gov.apply_gov(state_after_certs, tx.tx_id, proposals, votes, unreg_dreps),
         {:ok, state_after_utxow} <-
           Utxow.validate_and_apply(tx, state_after_gov, ctx, %{initial_state: state}) do
      {cert_deps, cert_refs} = Certs.cert_deposits_and_refunds(state, certs)
      prop_deps = Enum.reduce(proposals, 0, fn {dep, _, _, _}, acc -> acc + dep end)
      next_deposited = state_after_utxow.deposited + cert_deps + prop_deps - cert_refs
      {:ok, %{state_after_utxow | deposited: next_deposited}}
    end
  end

  defp update_dormant_drep_expiries(%State{drep_dormant_epochs: 0} = state, _proposals), do: state
  defp update_dormant_drep_expiries(%State{} = state, []), do: state

  defp update_dormant_drep_expiries(%State{} = state, _proposals) do
    dormant = state.drep_dormant_epochs
    cur_epoch = state.epoch

    updated_dreps =
      Map.new(state.dreps, fn {cred, d} ->
        actual = d.expiry + dormant
        next_exp = if actual < cur_epoch, do: d.expiry, else: actual
        {cred, %{d | expiry: next_exp}}
      end)

    %{state | dreps: updated_dreps, drep_dormant_epochs: 0}
  end

  defp update_voting_drep_expiries(%State{} = state, []), do: state

  defp update_voting_drep_expiries(%State{} = state, votes) do
    new_expiry =
      state.epoch + state.pparams.drep_activity - state.drep_dormant_epochs

    updated_dreps =
      Enum.reduce(votes, state.dreps, fn
        {{tag, hash}, _entries}, acc when tag in [2, 3] ->
          cred = {tag - 2, hash}

          case Map.get(acc, cred) do
            nil -> acc
            d -> Map.put(acc, cred, %{d | expiry: new_expiry})
          end

        _, acc ->
          acc
      end)

    %{state | dreps: updated_dreps}
  end

  defp apply_invalid_tx(tx, %State{} = state, ctx) do
    Utxow.validate_and_apply(tx, state, ctx, %{initial_state: state})
  end

  defp check_treasury_value(tx, %State{treasury: treasury}) do
    case tx.body.current_treasury do
      nil -> :ok
      ^treasury -> :ok
      _ -> {:error, "ConwayTreasuryValueMismatch"}
    end
  end

  defp check_ref_scripts_size(tx, %State{utxo: utxo, pparams: %PParams{} = pp}) do
    inputs = TxDecoder.unwrap_set(tx.body.inputs)
    ref_inputs = TxDecoder.unwrap_set(tx.body.reference_inputs)
    total_size = Utxo.compute_ref_scripts_size(inputs, ref_inputs, utxo)

    if total_size > pp.max_ref_scripts_size_per_tx do
      {:error, "ConwayTxRefScriptsSizeTooBig"}
    else
      :ok
    end
  end

  defp check_withdrawals_drep(tx, %State{} = state, pv_major) do
    if not tx.is_valid or pv_major < 10 do
      :ok
    else
      wdrls = tx.body.withdrawals || []

      undel? =
        Enum.any?(wdrls, fn {raw_acct, _amount} ->
          case TxDecoder.parse_reward_account(raw_acct) do
            {_net, {0, _kh} = cred} ->
              case Map.get(state.accounts, cred) do
                %{drep: drep} when not is_nil(drep) -> false
                _ -> true
              end

            _ ->
              false
          end
        end)

      if undel?, do: {:error, "ConwayWdrlNotDelegatedToDRep"}, else: :ok
    end
  end

  defp apply_withdrawals(tx, %State{} = state) do
    wdrls = tx.body.withdrawals || []

    Enum.reduce_while(wdrls, {:ok, state}, fn {raw_acct, amount}, {:ok, st} ->
      {_net, cred} = TxDecoder.parse_reward_account(raw_acct)

      case Map.get(st.accounts, cred) do
        %{rewards: ^amount} = acct ->
          accounts = Map.put(st.accounts, cred, %{acct | rewards: 0})
          {:cont, {:ok, %{st | accounts: accounts}}}

        _ ->
          {:halt, {:error, "WithdrawalsNotInRewardsCERTS"}}
      end
    end)
  end
end
