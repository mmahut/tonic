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

    endorser_delegate_kh = block_issuer_hash(hdr)

    with {:ok, state2} <- apply_txs(block.body.tx_payload.txs, state1),
         {:ok, state3} <-
           schedule_delegations(state2, block.body.delegations, hdr.epoch, hdr.slot),
         {:ok, state4} <-
           Update.register_endorsement(hdr.block_version, endorser_delegate_kh, hdr.slot, state3),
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
        with :ok <- validate_tx_attributes(tx.attrs_raw),
             :ok <- validate_outputs_addresses(outputs, state.protocol_magic),
             {:ok, spent_outputs} <- resolve_inputs(inputs, state.utxo),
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

  defp validate_tx_attributes(attrs_raw) do
    case unknown_attrs_length(attrs_raw, []) do
      {:ok, len} when len < 128 -> :ok
      {:ok, _} -> {:error, :byron_unknown_tx_attributes}
      {:error, _} = err -> err
    end
  end

  defp validate_outputs_addresses(outputs, expected_pm) do
    expected_nm = if expected_pm == 764_824_073, do: nil, else: expected_pm

    Enum.reduce_while(outputs, :ok, fn out, :ok ->
      with {:ok, addr} <- Address.decode(out.address_raw),
           {:ok, unknown_len} <- unknown_attrs_length(addr.attrs_raw, [1, 2]),
           true <- unknown_len < 128 || {:error, :byron_unknown_address_attributes},
           :ok <- check_addr_network_magic(addr.attrs, expected_nm) do
        {:cont, :ok}
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp unknown_attrs_length(attrs_raw, known_keys) do
    with {:ok, ann} <- Cbor.decode(attrs_raw),
         {:ok, pairs} <- Codec.Conway.Helpers.decode_map(ann) do
      Enum.reduce_while(pairs, {:ok, 0}, fn {k_a, v_a}, {:ok, acc} ->
        case {k_a.term, v_a.term} do
          {{:uint, k}, {:bytes, val}} when k <= 255 ->
            if k in known_keys do
              {:cont, {:ok, acc}}
            else
              {:cont, {:ok, acc + byte_size(val)}}
            end

          _ ->
            {:halt, {:error, :byron_invalid_attributes}}
        end
      end)
    else
      _ -> {:error, :byron_invalid_attributes}
    end
  end

  defp check_addr_network_magic(attrs, expected_nm) do
    got_res =
      case Map.get(attrs, {:uint, 2}) do
        nil ->
          {:ok, nil}

        {:bytes, nm_raw} ->
          case Cbor.decode(nm_raw) do
            {:ok, %Cbor.Annotated{term: {:uint, nm}}} when nm <= 0xFFFFFFFF -> {:ok, nm}
            _ -> {:error, :byron_invalid_address_network_magic}
          end

        _ ->
          {:error, :byron_invalid_address_network_magic}
      end

    case got_res do
      {:ok, ^expected_nm} -> :ok
      {:ok, got_nm} -> {:error, {:byron_network_magic_mismatch, expected_nm, got_nm}}
      {:error, _} = err -> err
    end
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

  defp advance_epochs(%State{} = state, target_epoch) do
    Update.apply_epoch_boundary(state, target_epoch)
  end

  defp block_issuer_hash(%{block_signature: {:heavy, cert, _sig}}) do
    Address.key_hash(cert.delegate_pk)
  end

  defp block_issuer_hash(%{pubkey: pubkey}), do: Address.key_hash(pubkey)

  defp activate_scheduled_delegations(%State{scheduled_delegations: []} = state, _slot), do: state

  defp activate_scheduled_delegations(%State{} = state, slot) do
    {due, later} =
      Enum.split_with(state.scheduled_delegations, fn {act_slot, _, _} -> act_slot <= slot end)

    {delegations, del_to_gen, del_slots} =
      Enum.reduce(
        due,
        {state.delegations, state.delegate_to_genesis, state.delegation_slots},
        fn {act_slot, gen_h, del_h}, {d_acc, rev_acc, slots_acc} ->
          prev_slot = Map.get(slots_acc, gen_h, 0)

          if not Map.has_key?(rev_acc, del_h) and (prev_slot < act_slot or act_slot == 0) do
            old_del = Map.get(d_acc, gen_h)
            rev1 = if old_del, do: Map.delete(rev_acc, old_del), else: rev_acc

            {Map.put(d_acc, gen_h, del_h), Map.put(rev1, del_h, gen_h),
             Map.put(slots_acc, gen_h, act_slot)}
          else
            {d_acc, rev_acc, slots_acc}
          end
        end
      )

    %State{
      state
      | delegations: delegations,
        delegate_to_genesis: del_to_gen,
        delegation_slots: del_slots,
        scheduled_delegations: later
    }
  end

  defp schedule_delegations(%State{} = state, [], _epoch, _slot), do: {:ok, state}

  defp schedule_delegations(%State{} = state, certs, current_epoch, slot) do
    act_slot = slot + 2 * state.k

    Enum.reduce_while(
      certs,
      {:ok, {state.scheduled_delegations, state.key_epoch_delegations}},
      fn cert, {:ok, {acc, ked}} ->
        issuer_hash = Address.key_hash(cert.issuer_pk)

        cond do
          not MapSet.member?(state.boot_stakeholders, issuer_hash) ->
            {:halt, {:error, {:non_boot_delegation_cert, issuer_hash}}}

          cert.epoch < current_epoch or cert.epoch > current_epoch + 1 ->
            {:halt, {:error, {:wrong_delegation_epoch, current_epoch, cert.epoch}}}

          MapSet.member?(ked, {cert.epoch, issuer_hash}) ->
            {:halt, {:error, {:multiple_delegations_for_epoch, cert.epoch, issuer_hash}}}

          Enum.any?(acc, fn {s, iss, _} -> s == act_slot and iss == issuer_hash end) ->
            {:halt, {:error, {:multiple_delegations_for_slot, slot, issuer_hash}}}

          true ->
            case Pbft.verify_delegation_cert(state.protocol_magic_raw, cert) do
              :ok ->
                delegate_hash = Address.key_hash(cert.delegate_pk)

                {:cont,
                 {:ok,
                  {acc ++ [{act_slot, issuer_hash, delegate_hash}],
                   MapSet.put(ked, {cert.epoch, issuer_hash})}}}

              {:error, _} = err ->
                {:halt, err}
            end
        end
      end
    )
    |> case do
      {:ok, {scheduled, ked}} ->
        {:ok, %State{state | scheduled_delegations: scheduled, key_epoch_delegations: ked}}

      {:error, _} = err ->
        err
    end
  end
end
