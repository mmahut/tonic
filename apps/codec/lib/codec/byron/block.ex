defmodule Codec.Byron.Block do
  import Bitwise

  alias Cbor.Annotated
  alias Codec.Byron.{Transaction, Update}
  alias Codec.Conway.Helpers

  @default_epoch_slots 21_600
  @empty_merkle_root Crypto.blake2b_256("")

  def decode_header(byron_type, raw_header, opts \\ [])

  def decode_header(0, raw_header, opts) when is_binary(raw_header) do
    epoch_slots = Keyword.get(opts, :epoch_slots, @default_epoch_slots)

    with true <- byte_size(raw_header) <= 2_000_000,
         {:ok, ann} <-
           Cbor.decode(raw_header,
             max_depth: Cbor.block_max_depth(),
             max_nodes: Cbor.tx_max_nodes()
           ) do
      decode_ebb_header(ann, epoch_slots)
    else
      false -> {:error, :byron_header_too_large}
      err -> err
    end
  end

  def decode_header(1, raw_header, opts) when is_binary(raw_header) do
    epoch_slots = Keyword.get(opts, :epoch_slots, @default_epoch_slots)

    with true <- byte_size(raw_header) <= 2_000_000,
         {:ok, ann} <-
           Cbor.decode(raw_header,
             max_depth: Cbor.block_max_depth(),
             max_nodes: Cbor.tx_max_nodes()
           ) do
      decode_main_header(ann, epoch_slots)
    else
      false -> {:error, :byron_header_too_large}
      err -> err
    end
  end

  def decode_header(_, _, _), do: {:error, :invalid_byron_header_type}

  def decode_wrapped_block(raw, opts \\ []) when is_binary(raw) do
    with true <- byte_size(raw) <= 2_500_000,
         {:ok, ann} <-
           Cbor.decode(raw,
             max_depth: Cbor.block_max_depth(),
             max_nodes: Cbor.block_max_nodes()
           ) do
      decode_wrapped_block_annotated(ann, opts)
    else
      false -> {:error, :byron_block_too_large}
      err -> err
    end
  end

  def decode_wrapped_block_annotated(%Annotated{raw: raw_wrapped} = ann, opts \\ []) do
    epoch_slots = Keyword.get(opts, :epoch_slots, @default_epoch_slots)

    with {:ok, [tag_a, block_a]} <- Helpers.decode_array(ann),
         {:ok, era_tag} <- Helpers.decode_uint(tag_a) do
      case era_tag do
        0 ->
          with {:ok, [hdr_a, body_a, extra_a]} <- Helpers.decode_array(block_a),
               {:ok, header} <- decode_ebb_header(hdr_a, epoch_slots),
               {:ok, stakeholder_ids} <-
                 Helpers.decode_list(body_a, &Helpers.decode_fixed_bytes(&1, 28)),
               {:ok, _extra} <- Helpers.decode_array(extra_a) do
            {:ok,
             %{
               era: :byron_ebb,
               era_tag: 0,
               is_ebb: true,
               header: header,
               header_hash: header.hash,
               slot: header.slot,
               epoch: header.epoch,
               block_no: header.block_no,
               prev_hash: header.prev_hash,
               body: stakeholder_ids,
               body_raw: body_a.raw,
               extra_raw: extra_a.raw,
               raw_block: block_a.raw,
               raw_wrapped: raw_wrapped
             }}
          else
            _ -> {:error, :invalid_byron_ebb_block}
          end

        1 ->
          with {:ok, [hdr_a, body_a, extra_a]} <- Helpers.decode_array(block_a),
               {:ok, header} <- decode_main_header(hdr_a, epoch_slots),
               {:ok, body} <- decode_main_body(body_a),
               {:ok, _extra} <- Helpers.decode_array(extra_a) do
            {:ok,
             %{
               era: :byron,
               era_tag: 1,
               is_ebb: false,
               header: header,
               header_hash: header.hash,
               slot: header.slot,
               epoch: header.epoch,
               block_no: header.block_no,
               prev_hash: header.prev_hash,
               body: body,
               body_raw: body_a.raw,
               extra_raw: extra_a.raw,
               raw_block: block_a.raw,
               raw_wrapped: raw_wrapped
             }}
          else
            _ -> {:error, :invalid_byron_block}
          end

        _ ->
          {:error, :not_a_byron_block}
      end
    else
      _ -> {:error, :invalid_wrapped_block}
    end
  end

  def decode_ebb_header(%Annotated{raw: header_raw} = ann, epoch_slots \\ @default_epoch_slots) do
    with {:ok, [pm_a, prev_a, proof_a, cons_a, extra_a]} <- Helpers.decode_array(ann),
         {:ok, pm} <- Helpers.decode_uint(pm_a),
         {:ok, prev_hash} <- Helpers.decode_fixed_bytes(prev_a, 32),
         {:ok, body_proof} <- Helpers.decode_fixed_bytes(proof_a, 32),
         {:ok, [epoch_a, diff_a]} <- Helpers.decode_array(cons_a),
         {:ok, epoch} <- Helpers.decode_uint(epoch_a),
         {:ok, [d_a]} <- Helpers.decode_array(diff_a),
         {:ok, difficulty} <- Helpers.decode_uint(d_a),
         {:ok, _extra_items} <- Helpers.decode_array(extra_a) do
      {:ok,
       %{
         era: :byron_ebb,
         byron_type: 0,
         is_ebb: true,
         protocol_magic: pm,
         protocol_magic_raw: pm_a.raw,
         prev_hash: prev_hash,
         body_proof: body_proof,
         epoch: epoch,
         slot_in_epoch: 0,
         slot: epoch * epoch_slots,
         block_no: difficulty,
         difficulty: difficulty,
         hash: Crypto.blake2b_256(<<0x82, 0x00>> <> header_raw),
         raw: header_raw
       }}
    else
      _ -> {:error, :invalid_byron_ebb_header}
    end
  end

  def decode_main_header(%Annotated{raw: header_raw} = ann, epoch_slots \\ @default_epoch_slots) do
    with {:ok, [pm_a, prev_a, proof_a, cons_a, exdata_a]} <- Helpers.decode_array(ann),
         {:ok, pm} <- Helpers.decode_uint(pm_a),
         {:ok, prev_hash} <- Helpers.decode_fixed_bytes(prev_a, 32),
         {:ok, body_proof} <- decode_body_proof(proof_a),
         {:ok, [slot_a, pubkey_a, diff_a, sig_a]} <- Helpers.decode_array(cons_a),
         {:ok, [epoch_a, slot_in_epoch_a]} <- Helpers.decode_array(slot_a),
         {:ok, epoch} <- Helpers.decode_uint(epoch_a),
         {:ok, slot_in_epoch} <- Helpers.decode_uint(slot_in_epoch_a),
         {:ok, pubkey} <- Helpers.decode_fixed_bytes(pubkey_a, 64),
         {:ok, [d_a]} <- Helpers.decode_array(diff_a),
         {:ok, difficulty} <- Helpers.decode_uint(d_a),
         {:ok, block_sig} <- decode_block_sig(sig_a),
         {:ok, [bv_a, sv_a, _attrs_a, ex_proof_a]} <- Helpers.decode_array(exdata_a),
         {:ok, block_version} <- Update.decode_block_version(bv_a),
         {:ok, software_version} <- Update.decode_software_version(sv_a),
         {:ok, extra_proof} <- Helpers.decode_fixed_bytes(ex_proof_a, 32) do
      {:ok,
       %{
         era: :byron,
         byron_type: 1,
         is_ebb: false,
         protocol_magic: pm,
         protocol_magic_raw: pm_a.raw,
         prev_hash: prev_hash,
         prev_hash_raw: prev_a.raw,
         body_proof: body_proof,
         body_proof_raw: proof_a.raw,
         epoch: epoch,
         slot_in_epoch: slot_in_epoch,
         slot: epoch * epoch_slots + slot_in_epoch,
         slot_raw: slot_a.raw,
         pubkey: pubkey,
         block_no: difficulty,
         difficulty: difficulty,
         difficulty_raw: diff_a.raw,
         block_signature: block_sig,
         block_version: block_version,
         software_version: software_version,
         extra_proof: extra_proof,
         extra_data_raw: exdata_a.raw,
         hash: Crypto.blake2b_256(<<0x82, 0x01>> <> header_raw),
         raw: header_raw
       }}
    else
      _ -> {:error, :invalid_byron_header}
    end
  end

  def to_sign_bytes(%{
        prev_hash_raw: prev_raw,
        body_proof_raw: proof_raw,
        slot_raw: slot_raw,
        difficulty_raw: diff_raw,
        extra_data_raw: exdata_raw
      }) do
    <<0x85>> <> prev_raw <> proof_raw <> slot_raw <> diff_raw <> exdata_raw
  end

  def tx_merkle_root([]), do: @empty_merkle_root

  def tx_merkle_root(tx_raws) when is_list(tx_raws) do
    leaves = Enum.map(tx_raws, fn raw -> Crypto.blake2b_256(<<0>> <> raw) end)
    merkle_build(length(leaves), leaves)
  end

  defp merkle_build(1, [root]), do: root

  defp merkle_build(len, hashes) when len > 1 do
    split = largest_power_of_two_lt(len)
    {left, right} = Enum.split(hashes, split)
    left_root = merkle_build(split, left)
    right_root = merkle_build(len - split, right)
    Crypto.blake2b_256(<<1>> <> left_root <> right_root)
  end

  defp largest_power_of_two_lt(n) do
    if band(n, n - 1) == 0 do
      bsr(n, 1)
    else
      clear_lowest_set_until_pow2(n)
    end
  end

  defp clear_lowest_set_until_pow2(w) do
    if band(w, w - 1) == 0, do: w, else: clear_lowest_set_until_pow2(band(w, w - 1))
  end

  defp decode_body_proof(%Annotated{} = ann) do
    with {:ok, [tx_p_a, ssc_p_a, dlg_p_a, upd_p_a]} <- Helpers.decode_array(ann),
         {:ok, [tx_cnt_a, merkle_a, wit_hash_a]} <- Helpers.decode_array(tx_p_a),
         {:ok, tx_count} <- Helpers.decode_uint(tx_cnt_a),
         {:ok, tx_merkle_root} <- Helpers.decode_fixed_bytes(merkle_a, 32),
         {:ok, witness_hash} <- Helpers.decode_fixed_bytes(wit_hash_a, 32),
         {:ok, [_ssc_tag_a | _]} <- Helpers.decode_array(ssc_p_a),
         {:ok, dlg_proof} <- Helpers.decode_fixed_bytes(dlg_p_a, 32),
         {:ok, upd_proof} <- Helpers.decode_fixed_bytes(upd_p_a, 32) do
      {:ok,
       %{
         tx_count: tx_count,
         tx_merkle_root: tx_merkle_root,
         witness_hash: witness_hash,
         dlg_proof: dlg_proof,
         upd_proof: upd_proof
       }}
    else
      _ -> {:error, :invalid_byron_body_proof}
    end
  end

  defp decode_block_sig(%Annotated{} = ann) do
    with {:ok, [tag_a, val_a]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_a) do
      case tag do
        0 ->
          with {:ok, sig} <- Helpers.decode_fixed_bytes(val_a, 64) do
            {:ok, {:direct, sig}}
          end

        1 ->
          {:ok, {:light, val_a.raw}}

        2 ->
          with {:ok, [cert_a, sig_a]} <- Helpers.decode_array(val_a),
               {:ok, cert} <- decode_delegation_cert(cert_a),
               {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64) do
            {:ok, {:heavy, cert, sig}}
          end

        _ ->
          {:error, :invalid_byron_block_sig}
      end
    end
  end

  def decode_delegation_cert(%Annotated{raw: raw} = ann) do
    with {:ok, [omega_a, issuer_a, delegate_a, sig_a]} <- Helpers.decode_array(ann),
         {:ok, omega} <- Helpers.decode_uint(omega_a),
         {:ok, issuer_pk} <- Helpers.decode_fixed_bytes(issuer_a, 64),
         {:ok, delegate_pk} <- Helpers.decode_fixed_bytes(delegate_a, 64),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64) do
      {:ok,
       %{
         omega: omega,
         omega_raw: omega_a.raw,
         issuer_pk: issuer_pk,
         delegate_pk: delegate_pk,
         signature: sig,
         raw: raw
       }}
    else
      _ -> {:error, :invalid_byron_dlg_cert}
    end
  end

  defp decode_main_body(%Annotated{} = ann) do
    with {:ok, [tx_a, ssc_a, dlg_a, upd_a]} <- Helpers.decode_array(ann),
         {:ok, tx_payload} <- Transaction.decode_tx_payload(tx_a),
         {:ok, [_ssc_tag_a | _]} <- Helpers.decode_array(ssc_a),
         {:ok, delegations} <- Helpers.decode_list(dlg_a, &decode_delegation_cert/1),
         {:ok, update} <- Update.decode_update_payload(upd_a) do
      {:ok,
       %{
         tx_payload: tx_payload,
         delegations: delegations,
         dlg_raw: dlg_a.raw,
         update: update,
         upd_raw: upd_a.raw
       }}
    else
      _ -> {:error, :invalid_byron_body}
    end
  end
end
