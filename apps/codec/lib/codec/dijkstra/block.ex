defmodule Codec.Dijkstra.Block do
  alias Cbor.Annotated
  alias Codec.Conway.{Block, Helpers, Metadata, Transaction}

  @dijkstra_opts [era: :dijkstra, allow_indefinite: true]

  def decode_eb_announcement(%Annotated{} = ann) do
    with {:ok, [hash_a, size_a]} <- Helpers.decode_array(ann),
         {:ok, eb_hash} <- Helpers.decode_fixed_bytes(hash_a, 32, @dijkstra_opts),
         {:ok, eb_size} <- Helpers.decode_uint_range(size_a, 0, Helpers.max_uint32()) do
      {:ok, {eb_hash, eb_size}}
    else
      _ -> {:error, :invalid_eb_announcement}
    end
  end

  def encode_eb_announcement(nil), do: {:simple, 22}

  def encode_eb_announcement({eb_hash, eb_size}) do
    {:array, [{:bytes, eb_hash}, {:uint, eb_size}]}
  end

  def decode_version_info(%Annotated{} = ann) do
    with {:ok, [maj_a, tag_a]} <- Helpers.decode_definite_array(ann, @dijkstra_opts),
         {:ok, maj} <- Helpers.decode_uint_range(maj_a, 0, Helpers.max_uint32()),
         {:ok, tag} <- Helpers.decode_uint_range(tag_a, 0, Helpers.max_uint32()) do
      {:ok, {maj, tag}}
    else
      _ -> {:error, :invalid_version_info}
    end
  end

  def encode_version_info({maj, tag}) do
    {:array, [{:uint, maj}, {:uint, tag}]}
  end

  def decode_leios_cert(%Annotated{raw: raw} = ann) do
    with {:ok, [bitmap_a, sig_a]} <- Helpers.decode_array(ann),
         {:ok, bitmap} <- Helpers.decode_bytes(bitmap_a, @dijkstra_opts),
         true <- byte_size(bitmap) <= 8192,
         {:ok, agg_sig} <- Helpers.decode_fixed_bytes(sig_a, 48, @dijkstra_opts) do
      {:ok, %{bitmap: bitmap, agg_sig: agg_sig, raw: raw}}
    else
      _ -> {:error, :invalid_leios_cert}
    end
  end

  def encode_leios_cert(nil), do: {:simple, 22}
  def encode_leios_cert(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  def encode_leios_cert(%{bitmap: bitmap, agg_sig: agg_sig}) do
    {:array, [{:bytes, bitmap}, {:bytes, agg_sig}]}
  end

  def decode_header_body(%Annotated{} = ann) do
    case Helpers.decode_definite_array(ann, @dijkstra_opts) do
      {:ok,
       [
         bn_a,
         slot_a,
         prev_a,
         ivk_a,
         vvk_a,
         vrf_a,
         bsize_a,
         bhash_a,
         ocert_a,
         pv_a,
         has_cert_a,
         eb_ann_a
       ]} ->
        with {:ok, bn} <- Helpers.decode_uint(bn_a),
             {:ok, slot} <- Helpers.decode_uint(slot_a),
             {:ok, prev} <-
               Helpers.decode_nullable(
                 prev_a,
                 &Helpers.decode_fixed_bytes(&1, 32, @dijkstra_opts)
               ),
             {:ok, ivk} <- Helpers.decode_fixed_bytes(ivk_a, 32, @dijkstra_opts),
             {:ok, vvk} <- Helpers.decode_fixed_bytes(vvk_a, 32, @dijkstra_opts),
             {:ok, vrf} <- decode_dijkstra_vrf_cert(vrf_a),
             {:ok, bsize} <- Helpers.decode_uint_range(bsize_a, 0, Helpers.max_uint32()),
             {:ok, bhash} <- Helpers.decode_fixed_bytes(bhash_a, 32, @dijkstra_opts),
             {:ok, ocert} <- Block.decode_operational_cert(ocert_a, @dijkstra_opts),
             {:ok, pv} <- decode_version_info(pv_a),
             {:ok, has_leios_cert} <- Helpers.decode_bool(has_cert_a),
             {:ok, eb_announcement} <-
               Helpers.decode_nullable(eb_ann_a, &decode_eb_announcement/1) do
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
             protocol_version: pv,
             version_info: pv,
             has_leios_cert: has_leios_cert,
             eb_announcement: eb_announcement
           }}
        else
          _ -> {:error, :invalid_dijkstra_header_body}
        end

      _ ->
        {:error, :invalid_dijkstra_header_body}
    end
  end

  defp decode_dijkstra_vrf_cert(%Annotated{} = ann) do
    with {:ok, [out_a, proof_a]} <- Helpers.decode_definite_array(ann, @dijkstra_opts),
         {:ok, out} <- Helpers.decode_fixed_bytes(out_a, 64, @dijkstra_opts),
         {:ok, proof} <- Helpers.decode_fixed_bytes(proof_a, 80, @dijkstra_opts) do
      {:ok, {out, proof}}
    else
      _ -> {:error, :invalid_vrf_cert}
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
       Block.encode_vrf_cert(hb.vrf_result),
       {:uint, hb.block_body_size},
       {:bytes, hb.block_body_hash},
       Block.encode_operational_cert(hb.operational_cert),
       encode_version_info(Map.get(hb, :version_info) || hb.protocol_version),
       Map.get(hb, :has_leios_cert, false),
       encode_eb_announcement(Map.get(hb, :eb_announcement))
     ]}
  end

  def decode_header(%Annotated{raw: raw} = ann) do
    with {:ok, [body_a, sig_a]} <- Helpers.decode_definite_array(ann, @dijkstra_opts),
         {:ok, body} <- decode_header_body(body_a),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 448, @dijkstra_opts) do
      {:ok,
       %{
         body: body,
         body_signature: sig,
         body_raw: body_a.raw,
         body_signable: body_a.raw,
         raw: raw
       }}
    else
      _ -> {:error, :invalid_dijkstra_header}
    end
  end

  def encode_header(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  def decode_tx(%Annotated{raw: raw} = ann) do
    with {:ok, [body_a, wits_a, aux_a, valid_a]} <- Helpers.decode_array(ann),
         {:ok, body} <- Transaction.decode_transaction_body(body_a, @dijkstra_opts),
         {:ok, wits} <- Transaction.decode_transaction_witness_set(wits_a, @dijkstra_opts),
         {:ok, aux} <-
           Helpers.decode_nullable(aux_a, &Metadata.decode_auxiliary_data(&1, @dijkstra_opts)),
         {:ok, is_valid} <- Helpers.decode_bool(valid_a) do
      aux_raw = if aux == nil, do: nil, else: aux_a.raw

      {:ok,
       %{
         body: body,
         body_ann: body_a,
         witness_set: wits,
         wits_ann: wits_a,
         auxiliary_data: aux,
         aux_raw: aux_raw,
         is_valid: is_valid,
         raw: raw
       }}
    else
      _ -> {:error, :invalid_dijkstra_tx}
    end
  end

  def decode_block(%Annotated{} = ann) do
    with {:ok, [hdr_a, body_a]} <- Helpers.decode_array(ann),
         {:ok, hdr} <- decode_header(hdr_a),
         {:ok, [txs_a, leios_cert_a, peras_cert_a]} <- Helpers.decode_array(body_a),
         {:ok, txs} <- Helpers.decode_list(txs_a, &decode_tx/1),
         {:ok, leios_cert} <- Helpers.decode_nullable(leios_cert_a, &decode_leios_cert/1),
         {:ok, peras_cert} <-
           Helpers.decode_nullable(peras_cert_a, fn a -> {:ok, %{raw: a.raw}} end) do
      {:ok,
       %{
         header: hdr,
         header_ann: hdr_a,
         body_raw: body_a.raw,
         transactions: txs,
         leios_cert: leios_cert,
         peras_cert: peras_cert,
         computed_body_size: byte_size(body_a.raw)
       }}
    else
      _ -> {:error, :invalid_dijkstra_block}
    end
  end
end
