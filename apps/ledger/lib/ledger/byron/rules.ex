defmodule Ledger.Byron.Rules do
  alias Codec.Byron.Address
  alias Consensus.Byron.Pbft
  alias Ledger.Byron.{State, Update}

  @max_byron_outputs 65_536

  def apply_block(%{is_ebb: true} = block, %State{} = state) do
    state1 = advance_epochs(state, block.epoch)

    {:ok,
     %State{
       state1
       | epoch: block.epoch,
         slot: block.slot,
         last_header_hash: block.header_hash
     }}
  end

  def apply_block(%{is_ebb: false} = block, %State{} = state) do
    hdr = block.header
    state1 = state |> advance_epochs(hdr.epoch) |> activate_scheduled_delegations(hdr.slot)

    issuer_genesis_hash = Address.key_hash(hdr.pubkey)

    with {:ok, state2} <- apply_txs(block.body.tx_payload.txs, state1),
         {:ok, state3} <- schedule_delegations(state2, block.body.delegations, hdr.slot),
         {:ok, state4} <-
           Update.register_endorsement(hdr.block_version, issuer_genesis_hash, hdr.slot, state3),
         {:ok, state5} <- Update.apply_proposal(block.body.update.proposal, hdr.slot, state4),
         {:ok, state6} <- Update.apply_votes(block.body.update.votes, hdr.slot, state5) do
      {:ok,
       %State{
         state6
         | epoch: hdr.epoch,
           slot: hdr.slot,
           last_header_hash: block.header_hash
       }}
    end
  end

  def validate_tx(tx_aux, %State{} = state) do
    tx = tx_aux.tx
    inputs = tx.inputs
    outputs = tx.outputs
    max_tx_size = Map.get(state.bvd, :max_tx_size, 4_096)

    cond do
      inputs == [] ->
        {:error, :byron_empty_inputs}

      outputs == [] ->
        {:error, :byron_empty_outputs}

      tx_aux.size > max_tx_size ->
        {:error, {:byron_tx_too_large, tx_aux.size, max_tx_size}}

      length(inputs) != length(tx_aux.witnesses) ->
        {:error, {:byron_witness_count_mismatch, length(tx_aux.witnesses), length(inputs)}}

      Enum.uniq(inputs) |> length() != length(inputs) ->
        {:error, :byron_duplicate_inputs}

      Enum.any?(outputs, fn out -> out.coin < 0 or out.coin > 45_000_000_000_000_000 end) ->
        {:error, :byron_invalid_output_coin}

      true ->
        with {:ok, spent_outputs} <- resolve_inputs(inputs, state.utxo),
             :ok <- validate_outputs_addresses(outputs),
             :ok <-
               validate_witnesses(
                 state.protocol_magic_raw,
                 tx_aux.tx_id,
                 spent_outputs,
                 tx_aux.witnesses
               ),
             {:ok, sum_in} <- sum_coins(spent_outputs),
             {:ok, sum_out} <- sum_coins(outputs),
             :ok <- validate_fee(sum_in, sum_out, tx_aux.size, spent_outputs, state.bvd) do
          :ok
        end
    end
  end

  defp apply_txs([], %State{} = state), do: {:ok, state}

  defp apply_txs([tx_aux | rest], %State{} = state) do
    with :ok <- validate_tx(tx_aux, state) do
      tx = tx_aux.tx
      spent_keys = Enum.map(tx.inputs, fn {:utxo, txid, idx} -> {txid, idx} end)
      utxo1 = Map.drop(state.utxo, spent_keys)

      utxo2 =
        tx.outputs
        |> Enum.take(@max_byron_outputs)
        |> Enum.with_index()
        |> Enum.reduce(utxo1, fn {out, idx}, acc ->
          Map.put(acc, {tx_aux.tx_id, idx}, out)
        end)

      apply_txs(rest, %State{state | utxo: utxo2})
    end
  end

  defp resolve_inputs(inputs, utxo) do
    Enum.reduce_while(inputs, {:ok, []}, fn {:utxo, txid, idx} = tx_in, {:ok, acc} ->
      case Map.fetch(utxo, {txid, idx}) do
        {:ok, out} -> {:cont, {:ok, [out | acc]}}
        :error -> {:halt, {:error, {:byron_missing_input, tx_in}}}
      end
    end)
    |> case do
      {:ok, list} -> {:ok, Enum.reverse(list)}
      {:error, _} = err -> err
    end
  end

  defp validate_outputs_addresses(outputs) do
    Enum.reduce_while(outputs, :ok, fn out, :ok ->
      case Address.decode(out.address_raw) do
        {:ok, _} -> {:cont, :ok}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp validate_witnesses(pm_raw, tx_id, spent_outputs, witnesses) do
    sig_data = Cbor.encode({:bytes, tx_id})

    Enum.zip(spent_outputs, witnesses)
    |> Enum.reduce_while(:ok, fn {out, wit}, :ok ->
      with {:ok, addr} <- Address.decode(out.address_raw),
           :ok <- verify_witness(pm_raw, sig_data, addr, wit) do
        {:cont, :ok}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp verify_witness(
         pm_raw,
         sig_data,
         %{type: 0, root: root, attrs_raw: attrs_raw},
         {:pk_witness, xpub, sig}
       ) do
    msg = <<0x01>> <> pm_raw <> sig_data

    cond do
      Address.key_hash_with_attrs(xpub, attrs_raw) != root ->
        {:error, :byron_witness_wrong_key}

      not Crypto.ed25519_verify_byron(xpub, msg, sig) ->
        {:error, :byron_witness_wrong_signature}

      true ->
        :ok
    end
  end

  defp verify_witness(
         pm_raw,
         sig_data,
         %{type: 2, root: root, attrs_raw: attrs_raw},
         {:redeem_witness, vk, sig}
       ) do
    msg = <<0x02>> <> pm_raw <> sig_data

    cond do
      Address.redeem_key_hash_with_attrs(vk, attrs_raw) != root ->
        {:error, :byron_witness_wrong_redeem_key}

      not Crypto.ed25519_verify_byron(vk, msg, sig) ->
        {:error, :byron_witness_wrong_redeem_signature}

      true ->
        :ok
    end
  end

  defp verify_witness(_pm_raw, _sig_data, _addr, _wit), do: {:error, :byron_witness_mismatch}

  defp sum_coins(outputs) do
    sum = Enum.reduce(outputs, 0, fn out, acc -> acc + out.coin end)

    if sum > 45_000_000_000_000_000 do
      {:error, :byron_lovelace_overflow}
    else
      {:ok, sum}
    end
  end

  defp validate_fee(sum_in, sum_out, tx_size, spent_outputs, bvd) do
    if sum_in < sum_out do
      {:error, {:byron_insufficient_input_funds, sum_in, sum_out}}
    else
      fee = sum_in - sum_out

      all_redeem? =
        Enum.all?(spent_outputs, fn out ->
          case Address.decode(out.address_raw) do
            {:ok, %{type: 2}} -> true
            _ -> false
          end
        end)

      min_fee =
        if all_redeem? do
          0
        else
          policy = Map.get(bvd, :tx_fee_policy, %{summand: 0, multiplier: 0})
          a = div(policy.summand + 500_000_000, 1_000_000_000)
          b_ceil = div(policy.multiplier * tx_size + 999_999_999, 1_000_000_000)
          a + b_ceil
        end

      if fee >= min_fee do
        :ok
      else
        {:error, {:byron_fee_too_small, min_fee, fee}}
      end
    end
  end

  defp advance_epochs(%State{epoch: cur_epoch} = state, target_epoch)
       when target_epoch <= cur_epoch do
    state
  end

  defp advance_epochs(%State{epoch: cur_epoch} = state, target_epoch) do
    Enum.reduce((cur_epoch + 1)..target_epoch, state, fn ep, acc ->
      Update.apply_epoch_boundary(acc, ep)
    end)
  end

  defp activate_scheduled_delegations(%State{scheduled_delegations: []} = state, _slot), do: state

  defp activate_scheduled_delegations(%State{} = state, slot) do
    {due, later} =
      Enum.split_with(state.scheduled_delegations, fn {act_slot, _, _} -> act_slot <= slot end)

    {delegations, del_to_gen} =
      Enum.reduce(due, {state.delegations, state.delegate_to_genesis}, fn {_act, gen_h, del_h},
                                                                          {d_acc, rev_acc} ->
        old_del = Map.get(d_acc, gen_h)
        rev1 = if old_del, do: Map.delete(rev_acc, old_del), else: rev_acc
        {Map.put(d_acc, gen_h, del_h), Map.put(rev1, del_h, gen_h)}
      end)

    %State{
      state
      | delegations: delegations,
        delegate_to_genesis: del_to_gen,
        scheduled_delegations: later
    }
  end

  defp schedule_delegations(%State{} = state, [], _slot), do: {:ok, state}

  defp schedule_delegations(%State{} = state, certs, slot) do
    act_slot = slot + 2 * state.k

    Enum.reduce_while(certs, {:ok, state.scheduled_delegations}, fn cert, {:ok, acc} ->
      issuer_hash = Address.key_hash(cert.issuer_pk)

      with true <- MapSet.member?(state.boot_stakeholders, issuer_hash),
           :ok <- Pbft.verify_delegation_cert(state.protocol_magic_raw, cert) do
        delegate_hash = Address.key_hash(cert.delegate_pk)
        {:cont, {:ok, acc ++ [{act_slot, issuer_hash, delegate_hash}]}}
      else
        false -> {:halt, {:error, {:non_boot_delegation_cert, issuer_hash}}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, scheduled} -> {:ok, %State{state | scheduled_delegations: scheduled}}
      {:error, _} = err -> err
    end
  end
end
