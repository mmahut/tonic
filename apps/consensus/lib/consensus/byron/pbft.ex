defmodule Consensus.Byron.Pbft do
  alias Codec.Byron.{Address, Block}
  alias Consensus.Byron.State

  @max_ebb_bytes 2_000_000

  def verify_delegation_cert(pm_raw, cert) when is_binary(pm_raw) and is_map(cert) do
    payload = "00" <> cert.delegate_pk <> cert.omega_raw
    msg = <<0x0A>> <> pm_raw <> Cbor.encode({:bytes, payload})

    if Crypto.ed25519_verify_byron(cert.issuer_pk, msg, cert.signature) do
      :ok
    else
      {:error, :invalid_byron_delegation_cert}
    end
  end

  def verify_block_signature(pm_raw, header) when is_binary(pm_raw) and is_map(header) do
    case header.block_signature do
      {:light, _} ->
        {:error, :light_delegation_unsupported}

      {:heavy, cert, sig} ->
        to_sign = Block.to_sign_bytes(header)
        msg = "01" <> header.pubkey <> <<0x09>> <> pm_raw <> to_sign

        if Crypto.ed25519_verify_byron(cert.delegate_pk, msg, sig) do
          {:ok,
           %{
             header_genesis_hash: Address.key_hash(header.pubkey),
             delegate_hash: Address.key_hash(cert.delegate_pk),
             omega: cert.omega
           }}
        else
          {:error, :invalid_byron_block_signature}
        end

      {:direct, _sig} ->
        {:error, :direct_block_signature_unsupported}
    end
  end

  def validate_block(block, state, opts \\ [])

  def validate_block(%{is_ebb: true} = block, %State{} = state, _opts) do
    hdr = block.header

    with :ok <- check_ebb_size(block),
         :ok <- check_protocol_magic(hdr.protocol_magic, state.protocol_magic),
         :ok <- check_prev_hash(hdr.prev_hash, state.last_hash),
         :ok <- check_ebb_slot(hdr.slot, state),
         :ok <- check_block_no(hdr.block_no, true, state),
         :ok <- check_ebb_body_proof(block) do
      {:ok,
       %State{
         state
         | last_slot: {:ebb, hdr.slot},
           last_hash: block.header_hash,
           chain_difficulty: hdr.block_no
       }}
    end
  end

  def validate_block(%{is_ebb: false} = block, %State{} = state, opts) do
    hdr = block.header

    with :ok <- check_protocol_magic(hdr.protocol_magic, state.protocol_magic),
         :ok <- check_prev_hash(hdr.prev_hash, state.last_hash),
         :ok <- check_main_slot(hdr.slot, state),
         :ok <- check_block_no(hdr.block_no, false, state),
         :ok <- check_sizes(block, state, opts),
         :ok <- check_body_proofs(block),
         state1 = activate_scheduled_delegations(state, hdr.slot),
         {:ok, %{delegate_hash: delegate_hash}} <-
           verify_block_signature(state1.protocol_magic_raw, hdr),
         {:ok, active_gen_hash} <- check_active_delegate(state1, delegate_hash),
         {:ok, state2} <- check_and_record_pbft_window(state1, active_gen_hash),
         {:ok, state3} <-
           schedule_delegations(state2, block.body.delegations, hdr.epoch, hdr.slot) do
      {:ok,
       %State{
         state3
         | last_slot: {:slot, hdr.slot},
           last_hash: block.header_hash,
           chain_difficulty: hdr.block_no
       }}
    end
  end

  defp check_ebb_size(%{raw_block: raw_block}) when is_binary(raw_block) do
    size = byte_size(raw_block)

    if size <= @max_ebb_bytes do
      :ok
    else
      {:error, {:byron_ebb_too_large, size, @max_ebb_bytes}}
    end
  end

  defp check_ebb_size(_block), do: :ok

  defp check_protocol_magic(pm, pm), do: :ok
  defp check_protocol_magic(got, expected), do: {:error, {:protocol_magic_mismatch, got, expected}}

  defp check_prev_hash(prev, prev), do: :ok
  defp check_prev_hash(got, expected), do: {:error, {:prev_hash_mismatch, got, expected}}

  defp check_ebb_slot(slot, %State{epoch_slots: epoch_slots, last_slot: last_slot}) do
    cond do
      rem(slot, epoch_slots) != 0 ->
        {:error, {:unexpected_ebb_slot, slot}}

      last_slot == :origin ->
        :ok

      true ->
        min_slot =
          case last_slot do
            {:ebb, s} -> s + 1
            {:slot, s} -> s + 1
          end

        if slot >= min_slot, do: :ok, else: {:error, {:non_monotonic_ebb_slot, slot, min_slot}}
    end
  end

  defp check_main_slot(_slot, %State{last_slot: :origin}), do: :ok

  defp check_main_slot(slot, %State{last_slot: {:ebb, prev_slot}}) do
    if slot >= prev_slot, do: :ok, else: {:error, {:non_monotonic_slot, slot, prev_slot}}
  end

  defp check_main_slot(slot, %State{last_slot: {:slot, prev_slot}}) do
    if slot > prev_slot, do: :ok, else: {:error, {:non_monotonic_slot, slot, prev_slot + 1}}
  end

  defp check_block_no(bno, _is_ebb, %State{last_slot: :origin}) do
    if bno == 0, do: :ok, else: {:error, {:unexpected_first_block_no, bno}}
  end

  defp check_block_no(bno, true, %State{last_slot: {:slot, _}, chain_difficulty: prev_bno}) do
    if bno == prev_bno, do: :ok, else: {:error, {:unexpected_block_no, bno, prev_bno}}
  end

  defp check_block_no(bno, _is_ebb, %State{chain_difficulty: prev_bno}) do
    if bno == prev_bno + 1, do: :ok, else: {:error, {:unexpected_block_no, bno, prev_bno + 1}}
  end

  defp check_ebb_body_proof(block) do
    actual = Crypto.blake2b_256(block.body_raw)

    if actual == block.header.body_proof do
      :ok
    else
      {:error, :invalid_ebb_body_proof}
    end
  end

  defp check_sizes(block, state, opts) do
    hdr_size = byte_size(block.header.raw)
    blk_size = byte_size(block.raw_block)
    max_header_size = Keyword.get(opts, :max_header_size, state.max_header_size)
    max_block_size = Keyword.get(opts, :max_block_size, state.max_block_size)

    cond do
      hdr_size > max_header_size ->
        {:error, {:byron_header_too_large, hdr_size, max_header_size}}

      blk_size > max_block_size ->
        {:error, {:byron_block_too_large, blk_size, max_block_size}}

      true ->
        :ok
    end
  end

  defp check_body_proofs(block) do
    bp = block.header.body_proof
    txp = block.body.tx_payload
    tx_raws = Enum.map(txp.txs, & &1.tx_raw)

    cond do
      bp.tx_count != length(txp.txs) ->
        {:error, {:byron_tx_count_mismatch, length(txp.txs), bp.tx_count}}

      bp.tx_merkle_root != Block.tx_merkle_root(tx_raws) ->
        {:error, :invalid_byron_tx_merkle_root}

      bp.witness_hash != txp.witness_hash ->
        {:error, :invalid_byron_witness_hash}

      bp.dlg_proof != Crypto.blake2b_256(block.body.dlg_raw) ->
        {:error, :invalid_byron_dlg_proof}

      bp.upd_proof != Crypto.blake2b_256(block.body.upd_raw) ->
        {:error, :invalid_byron_upd_proof}

      block.header.extra_proof != Crypto.blake2b_256(block.extra_raw) ->
        {:error, :invalid_byron_extra_proof}

      true ->
        :ok
    end
  end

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

  defp check_active_delegate(%State{} = state, delegate_hash) do
    case Map.fetch(state.delegate_to_genesis, delegate_hash) do
      {:ok, issuer_hash} ->
        if MapSet.member?(state.boot_stakeholders, issuer_hash) do
          {:ok, issuer_hash}
        else
          {:error, {:unauthorized_byron_signer, issuer_hash, delegate_hash}}
        end

      :error ->
        {:error, {:unauthorized_byron_signer, nil, delegate_hash}}
    end
  end

  defp check_and_record_pbft_window(%State{} = state, issuer_hash) do
    {q1, len1, counts1} =
      if state.recent_signers_len >= state.k do
        {{:value, oldest}, q_rest} = :queue.out(state.recent_signers)
        c_next = Map.update!(state.signer_counts, oldest, &(&1 - 1))
        {q_rest, state.recent_signers_len - 1, c_next}
      else
        {state.recent_signers, state.recent_signers_len, state.signer_counts}
      end

    {num, den} = state.pbft_threshold
    max_per_window = div(state.k * num, den)
    cur_count = Map.get(counts1, issuer_hash, 0)

    if cur_count + 1 > max_per_window do
      {:error, {:pbft_threshold_exceeded, issuer_hash, cur_count + 1, max_per_window}}
    else
      q2 = :queue.in(issuer_hash, q1)
      counts2 = Map.put(counts1, issuer_hash, cur_count + 1)

      {:ok,
       %State{
         state
         | recent_signers: q2,
           recent_signers_len: len1 + 1,
           signer_counts: counts2
       }}
    end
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
            case verify_delegation_cert(state.protocol_magic_raw, cert) do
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
