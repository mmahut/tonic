defmodule Ledger.Rules.Ledger do
  alias Ledger.{PParams, State, TxDecoder}
  alias Ledger.Rules.{Certs, Gov, Utxo, Utxow}

  @spec apply_tx(map(), State.t(), map()) :: {:ok, State.t()} | {:error, String.t()}
  def apply_tx(tx, %State{} = state, ctx) do
    pv_major = PParams.major_version(state.pparams)
    sub_txs = Map.get(tx.body, :sub_transactions_norm, [])

    if sub_txs == [] do
      if tx.is_valid do
        apply_valid_tx(tx, state, ctx, pv_major, %{initial_state: state})
      else
        apply_invalid_tx(tx, state, ctx, %{initial_state: state})
      end
    else
      apply_batch_tx(tx, sub_txs, state, ctx, pv_major)
    end
  end

  defp apply_batch_tx(tx, sub_txs, state, ctx, pv_major) do
    original_state = state
    original_utxo = state.utxo

    with {:ok, state_after_subs, sub_deps, sub_refs} <-
           apply_sub_txs(sub_txs, state, ctx, original_state, original_utxo, tx.is_valid, pv_major) do
      top_certs = TxDecoder.unwrap_set(tx.body.certs)
      {top_deps, top_refs} = Certs.cert_deposits_and_refunds(state_after_subs, top_certs)

      utxo_opts = %{
        initial_state: state_after_subs,
        original_utxo: original_utxo,
        sub_txs: sub_txs,
        batch_cert_deps_refs: {sub_deps + top_deps, sub_refs + top_refs}
      }

      if tx.is_valid do
        apply_valid_tx(tx, state_after_subs, ctx, pv_major, utxo_opts)
      else
        apply_invalid_tx(tx, state_after_subs, ctx, utxo_opts)
      end
    end
  end

  defp apply_sub_txs(sub_txs, state, ctx, original_state, original_utxo, top_is_valid, pv_major) do
    Enum.reduce_while(sub_txs, {:ok, state, 0, 0}, fn sub_tx, {:ok, st, deps_acc, refs_acc} ->
      case apply_single_sub_tx(sub_tx, st, ctx, original_state, original_utxo, top_is_valid, pv_major) do
        {:ok, next_st, d, r} -> {:cont, {:ok, next_st, deps_acc + d, refs_acc + r}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp apply_single_sub_tx(sub_tx, st, ctx, original_state, original_utxo, true, pv_major) do
    certs = TxDecoder.unwrap_set(sub_tx.body.certs)
    proposals = TxDecoder.unwrap_set(sub_tx.body.proposal_procedures)
    votes = sub_tx.body.voting_procedures || []

    with :ok <- check_treasury_value(sub_tx, st),
         {:ok, st_wdrls} <- apply_withdrawals(sub_tx, st),
         {:ok, st_dd} <- apply_direct_deposits(sub_tx, st_wdrls),
         :ok <- check_withdrawals_drep(sub_tx, st, pv_major),
         st_drep =
           st_dd
           |> update_dormant_drep_expiries(proposals)
           |> update_voting_drep_expiries(votes),
         {:ok, st_certs, unreg_dreps} <- Certs.apply_certs(st_drep, certs),
         {:ok, st_gov} <- Gov.apply_gov(st_certs, sub_tx.tx_id, proposals, votes, unreg_dreps),
         {:ok, st_utxow} <-
           Utxow.validate_and_apply_sub(sub_tx, st_gov, ctx, %{
             initial_state: original_state,
             original_utxo: original_utxo,
             top_is_valid: true
           }) do
      {cert_deps, cert_refs} = Certs.cert_deposits_and_refunds(st, certs)
      prop_deps = Enum.reduce(proposals, 0, fn {dep, _, _, _}, acc -> acc + dep end)
      next_deposited = st_utxow.deposited + cert_deps + prop_deps - cert_refs
      {:ok, %{st_utxow | deposited: next_deposited}, cert_deps, cert_refs}
    end
  end

  defp apply_single_sub_tx(sub_tx, st, ctx, original_state, original_utxo, false, _pv_major) do
    with {:ok, next_st} <-
           Utxow.validate_and_apply_sub(sub_tx, st, ctx, %{
             initial_state: original_state,
             original_utxo: original_utxo,
             top_is_valid: false
           }) do
      {:ok, next_st, 0, 0}
    end
  end

  defp apply_valid_tx(tx, %State{} = state, ctx, pv_major, utxo_opts) do
    certs = TxDecoder.unwrap_set(tx.body.certs)
    proposals = TxDecoder.unwrap_set(tx.body.proposal_procedures)
    votes = tx.body.voting_procedures || []
    sub_txs = Map.get(utxo_opts, :sub_txs, [])
    original_utxo = Map.get(utxo_opts, :original_utxo, state.utxo)

    with :ok <- check_treasury_value(tx, state),
         :ok <- check_ref_scripts_size(tx, sub_txs, original_utxo, state.pparams),
         {:ok, state_after_wdrls} <- apply_withdrawals(tx, state),
         {:ok, state_after_dd} <- apply_direct_deposits(tx, state_after_wdrls),
         :ok <- check_withdrawals_drep(tx, state, pv_major),
         state_after_drep_exp =
           state_after_dd
           |> update_dormant_drep_expiries(proposals)
           |> update_voting_drep_expiries(votes),
         {:ok, state_after_certs, unreg_dreps} <- Certs.apply_certs(state_after_drep_exp, certs),
         {:ok, state_after_gov} <-
           Gov.apply_gov(state_after_certs, tx.tx_id, proposals, votes, unreg_dreps),
         {:ok, state_after_utxow} <-
           Utxow.validate_and_apply(tx, state_after_gov, ctx, utxo_opts) do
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

  defp apply_invalid_tx(tx, %State{} = state, ctx, utxo_opts) do
    Utxow.validate_and_apply(tx, state, ctx, utxo_opts)
  end

  defp check_treasury_value(tx, %State{treasury: treasury}) do
    case tx.body.current_treasury do
      nil -> :ok
      ^treasury -> :ok
      _ -> {:error, "ConwayTreasuryValueMismatch"}
    end
  end

  defp check_ref_scripts_size(tx, sub_txs, utxo, %PParams{} = pp) do
    inputs =
      TxDecoder.unwrap_set(tx.body.inputs) ++
        Enum.flat_map(sub_txs, &TxDecoder.unwrap_set(&1.body.inputs))

    ref_inputs =
      TxDecoder.unwrap_set(tx.body.reference_inputs) ++
        Enum.flat_map(sub_txs, &TxDecoder.unwrap_set(&1.body.reference_inputs))

    total_size = Utxo.compute_ref_scripts_size(inputs, ref_inputs, utxo)

    if total_size > pp.max_ref_scripts_size_per_tx do
      {:error, "ConwayTxRefScriptsSizeTooBig"}
    else
      :ok
    end
  end

  defp apply_direct_deposits(tx, %State{} = state) do
    direct_deposits = Map.get(tx.body, :direct_deposits) || []

    Enum.reduce_while(direct_deposits, {:ok, state}, fn {raw_acct, amount}, {:ok, st} ->
      {_net, cred} = TxDecoder.parse_reward_account(raw_acct)

      case Map.get(st.accounts, cred) do
        %{rewards: cur} = acct ->
          accounts = Map.put(st.accounts, cred, %{acct | rewards: cur + amount})
          {:cont, {:ok, %{st | accounts: accounts}}}

        nil ->
          {:halt, {:error, "DirectDepositUnregisteredAccount"}}
      end
    end)
  end

  defp check_withdrawals_drep(tx, %State{} = state, pv_major) do
    if not tx.is_valid or pv_major < 10 or pv_major >= 12 do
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
