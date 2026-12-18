defmodule Codec.Byron.Update do
  alias Cbor.Annotated
  alias Codec.Conway.Helpers

  @bvd_fields [
    :script_version,
    :slot_duration,
    :max_block_size,
    :max_header_size,
    :max_tx_size,
    :max_proposal_size,
    :mpc_thd,
    :heavy_del_thd,
    :update_vote_thd,
    :update_proposal_thd,
    :update_implicit,
    :softfork_rule,
    :tx_fee_policy,
    :unlock_stake_epoch
  ]

  def decode_update_payload(%Annotated{raw: raw} = ann) do
    with {:ok, [maybe_prop_a, votes_a]} <- Helpers.decode_array(ann),
         {:ok, proposal} <- decode_maybe_proposal(maybe_prop_a),
         {:ok, votes} <- Helpers.decode_list(votes_a, &decode_vote/1) do
      {:ok, %{proposal: proposal, votes: votes, raw: raw}}
    else
      _ -> {:error, :invalid_byron_update_payload}
    end
  end

  defp decode_maybe_proposal(%Annotated{} = ann) do
    with {:ok, items} <- Helpers.decode_array(ann) do
      case items do
        [] -> {:ok, nil}
        [prop_a] -> decode_proposal(prop_a)
        _ -> {:error, :invalid_byron_maybe_proposal}
      end
    end
  end

  def decode_proposal(%Annotated{raw: raw} = ann) do
    with {:ok, [bv_a, bvd_mod_a, sv_a, stags_a, attrs_a, issuer_a, sig_a]} <-
           Helpers.decode_array(ann),
         {:ok, block_version} <- decode_block_version(bv_a),
         {:ok, bvd_mod} <- decode_bvd_mod(bvd_mod_a),
         {:ok, software_version} <- decode_software_version(sv_a),
         {:ok, _stags} <- Helpers.decode_map(stags_a),
         {:ok, _attrs} <- Helpers.decode_map(attrs_a),
         {:ok, issuer_pk} <- Helpers.decode_fixed_bytes(issuer_a, 64),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64) do
      body_cbor_raw =
        <<0x85>> <> bv_a.raw <> bvd_mod_a.raw <> sv_a.raw <> stags_a.raw <> attrs_a.raw

      {:ok,
       %{
         proposal_id: Crypto.blake2b_256(raw),
         block_version: block_version,
         bvd_mod: bvd_mod,
         software_version: software_version,
         issuer_pk: issuer_pk,
         signature: sig,
         body_signed_raw: body_cbor_raw,
         size: byte_size(raw),
         raw: raw
       }}
    else
      _ -> {:error, :invalid_byron_proposal}
    end
  end

  def decode_vote(%Annotated{raw: raw} = ann) do
    with {:ok, [voter_a, prop_id_a, dec_a, sig_a]} <- Helpers.decode_array(ann),
         {:ok, voter_pk} <- Helpers.decode_fixed_bytes(voter_a, 64),
         {:ok, proposal_id} <- Helpers.decode_fixed_bytes(prop_id_a, 32),
         {:ok, decision} <- Helpers.decode_bool(dec_a),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64) do
      {:ok,
       %{
         voter_pk: voter_pk,
         proposal_id: proposal_id,
         decision: decision,
         signature: sig,
         signed_raw: <<0x82>> <> prop_id_a.raw <> dec_a.raw,
         raw: raw
       }}
    else
      _ -> {:error, :invalid_byron_vote}
    end
  end

  def decode_block_version(%Annotated{} = ann) do
    with {:ok, [maj_a, min_a, alt_a]} <- Helpers.decode_array(ann),
         {:ok, maj} <- Helpers.decode_uint(maj_a),
         {:ok, min} <- Helpers.decode_uint(min_a),
         {:ok, alt} <- Helpers.decode_uint(alt_a) do
      {:ok, {maj, min, alt}}
    else
      _ -> {:error, :invalid_byron_block_version}
    end
  end

  def decode_software_version(%Annotated{} = ann) do
    with {:ok, [name_a, num_a]} <- Helpers.decode_array(ann),
         {:ok, name} <- Helpers.decode_text(name_a),
         {:ok, num} <- Helpers.decode_uint(num_a) do
      {:ok, {name, num}}
    else
      _ -> {:error, :invalid_byron_software_version}
    end
  end

  defp decode_bvd_mod(%Annotated{} = ann) do
    with {:ok, items} when length(items) == 14 <- Helpers.decode_array(ann) do
      Enum.zip(@bvd_fields, items)
      |> Enum.reduce_while({:ok, %{}}, fn {field, item_a}, {:ok, acc} ->
        case decode_maybe_bvd_field(field, item_a) do
          {:ok, nil} -> {:cont, {:ok, acc}}
          {:ok, val} -> {:cont, {:ok, Map.put(acc, field, val)}}
          {:error, _} = err -> {:halt, err}
        end
      end)
    else
      _ -> {:error, :invalid_byron_bvd_mod}
    end
  end

  defp decode_maybe_bvd_field(field, %Annotated{} = ann) do
    with {:ok, items} <- Helpers.decode_array(ann) do
      case items do
        [] -> {:ok, nil}
        [val_a] -> decode_bvd_value(field, val_a)
        _ -> {:error, :invalid_bvd_maybe}
      end
    end
  end

  defp decode_bvd_value(:softfork_rule, %Annotated{} = ann) do
    with {:ok, [i_a, m_a, d_a]} <- Helpers.decode_array(ann),
         {:ok, init_thd} <- Helpers.decode_uint(i_a),
         {:ok, min_thd} <- Helpers.decode_uint(m_a),
         {:ok, thd_dec} <- Helpers.decode_uint(d_a) do
      {:ok, %{init_thd: init_thd, min_thd: min_thd, thd_decrement: thd_dec}}
    end
  end

  defp decode_bvd_value(:tx_fee_policy, %Annotated{} = ann) do
    with {:ok, [tag_a, payload_a]} <- Helpers.decode_array(ann),
         {:ok, 0} <- Helpers.decode_uint(tag_a),
         {:ok, [summand_a, multiplier_a]} <- Helpers.decode_array(payload_a),
         {:ok, summand} <- Helpers.decode_uint(summand_a),
         {:ok, multiplier} <- Helpers.decode_uint(multiplier_a) do
      {:ok, %{summand: summand, multiplier: multiplier}}
    else
      _ -> {:error, :invalid_byron_tx_fee_policy}
    end
  end

  defp decode_bvd_value(_field, %Annotated{} = ann), do: Helpers.decode_uint(ann)
end
