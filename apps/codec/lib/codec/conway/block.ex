defmodule Codec.Conway.Block do
  alias Cbor.Annotated
  alias Codec.Conway.{Governance, Helpers, Metadata, Transaction}

  def decode_operational_cert(%Annotated{} = ann, opts \\ []) do
    with {:ok, [vk_a, seq_a, period_a, sig_a]} <- Helpers.decode_array(ann),
         {:ok, vk} <- Helpers.decode_fixed_bytes(vk_a, 32, opts),
         {:ok, seq} <- Helpers.decode_uint(seq_a),
         {:ok, period} <- Helpers.decode_uint(period_a),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64, opts) do
      {:ok, {vk, seq, period, sig}}
    else
      _ -> {:error, :invalid_operational_cert}
    end
  end

  def encode_operational_cert({vk, seq, period, sig}) do
    {:array, [{:bytes, vk}, {:uint, seq}, {:uint, period}, {:bytes, sig}]}
  end

  def decode_vrf_cert(%Annotated{} = ann, opts \\ []) do
    with {:ok, [out_a, proof_a]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, out} <- Helpers.decode_bytes(out_a, opts),
         {:ok, proof} <- Helpers.decode_fixed_bytes(proof_a, 80, opts) do
      {:ok, {out, proof}}
    else
      _ -> {:error, :invalid_vrf_cert}
    end
  end

  def encode_vrf_cert({out, proof}), do: {:array, [{:bytes, out}, {:bytes, proof}]}

  def decode_header_body(%Annotated{} = ann, opts \\ []) do
    with {:ok, [bn_a, slot_a, prev_a, ivk_a, vvk_a, vrf_a, bsize_a, bhash_a, ocert_a, pv_a]} <-
           Helpers.decode_definite_array(ann, opts),
         {:ok, bn} <- Helpers.decode_uint(bn_a),
         {:ok, slot} <- Helpers.decode_uint(slot_a),
         {:ok, prev} <-
           Helpers.decode_nullable(prev_a, &Helpers.decode_fixed_bytes(&1, 32, opts)),
         {:ok, ivk} <- Helpers.decode_fixed_bytes(ivk_a, 32, opts),
         {:ok, vvk} <- Helpers.decode_fixed_bytes(vvk_a, 32, opts),
         {:ok, vrf} <- decode_vrf_cert(vrf_a, opts),
         {:ok, bsize} <- Helpers.decode_uint_range(bsize_a, 0, Helpers.max_uint32()),
         {:ok, bhash} <- Helpers.decode_fixed_bytes(bhash_a, 32, opts),
         {:ok, ocert} <- decode_operational_cert(ocert_a, opts),
         {:ok, pv} <- Governance.decode_protocol_version(pv_a, opts) do
      {:ok,
       %{
         block_number: bn,
         slot: slot,
         prev_hash: prev,
         issuer_vkey: ivk,
         vrf_vkey: vvk,
         vrf_result: vrf,
         block_body_size: bsize,
         block_body_hash: bhash,
         operational_cert: ocert,
         protocol_version: pv
       }}
    else
      _ -> {:error, :invalid_header_body}
    end
  end

  def encode_header_body(hb) do
    {:array,
     [
       {:uint, hb.block_number},
       {:uint, hb.slot},
       Helpers.encode_nullable(hb.prev_hash, &{:bytes, &1}),
       {:bytes, hb.issuer_vkey},
       {:bytes, hb.vrf_vkey},
       encode_vrf_cert(hb.vrf_result),
       {:uint, hb.block_body_size},
       {:bytes, hb.block_body_hash},
       encode_operational_cert(hb.operational_cert),
       Governance.encode_protocol_version(hb.protocol_version)
     ]}
  end

  def decode_header(%Annotated{raw: raw} = ann, opts \\ []) do
    with {:ok, [body_a, sig_a]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, body} <- decode_header_body(body_a, opts),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 448, opts) do
      non_canonical_body? = body_a.raw != Cbor.encode(encode_header_body(body))

      {:ok,
       %{
         body: body,
         body_signature: sig,
         body_raw: body_a.raw,
         non_canonical_body?: non_canonical_body?,
         raw: raw
       }}
    else
      _ -> {:error, :invalid_header}
    end
  end

  def encode_header(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  def decode_block(%Annotated{} = ann, opts \\ []) do
    aux_era = if Keyword.get(opts, :strict_aux?, true), do: :conway_strict, else: :conway

    with {:ok, [hdr_a, bodies_a, wits_a, aux_a, invalid_a]} <- Helpers.decode_array(ann),
         {:ok, hdr} <- decode_header(hdr_a),
         {:ok, bodies} <- Helpers.decode_list(bodies_a, &Transaction.decode_transaction_body/1),
         {:ok, wits} <-
           Helpers.decode_list(wits_a, &Transaction.decode_transaction_witness_set/1),
         true <- length(bodies) == length(wits),
         {:ok, aux} <-
           Helpers.decode_map_unique(
             aux_a,
             &Helpers.decode_uint_range(&1, 0, Helpers.max_uint16()),
             &Metadata.decode_auxiliary_data(&1, aux_era)
           ),
         {:ok, invalid} <-
           Helpers.decode_list(invalid_a, &Helpers.decode_uint_range(&1, 0, Helpers.max_uint16())),
         tx_count = length(bodies),
         true <- Enum.all?(aux, fn {idx, _} -> idx < tx_count end),
         true <- Enum.all?(invalid, fn idx -> idx < tx_count end),
         true <- strictly_ascending?(invalid) do
      {:ok,
       %{
         header: hdr,
         transaction_bodies: bodies,
         transaction_witness_sets: wits,
         auxiliary_data_set: aux,
         invalid_transactions: invalid
       }}
    else
      _ -> {:error, :invalid_block}
    end
  end

  defp strictly_ascending?([]), do: true
  defp strictly_ascending?([_]), do: true
  defp strictly_ascending?([a, b | rest]) when a < b, do: strictly_ascending?([b | rest])
  defp strictly_ascending?(_), do: false

  def encode_block(block) do
    {:array,
     [
       encode_header(block.header),
       {:array, Enum.map(block.transaction_bodies, &Transaction.encode_transaction_body/1)},
       {:array,
        Enum.map(block.transaction_witness_sets, &Transaction.encode_transaction_witness_set/1)},
       {:map,
        Enum.map(block.auxiliary_data_set, fn {idx, aux} ->
          {{:uint, idx}, Metadata.encode_auxiliary_data(aux)}
        end)},
       {:array, Enum.map(block.invalid_transactions, &{:uint, &1})}
     ]}
  end
end
