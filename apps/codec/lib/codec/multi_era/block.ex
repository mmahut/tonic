defmodule Codec.MultiEra.Block do
  alias Cbor.Annotated
  alias Codec.Byron.Block, as: ByronBlock
  alias Codec.Conway.Block, as: ConwayBlock
  alias Codec.Conway.{Helpers, Metadata, Transaction}

  @block_eras %{
    0 => :byron_ebb,
    1 => :byron,
    2 => :shelley,
    3 => :allegra,
    4 => :mary,
    5 => :alonzo,
    6 => :babbage,
    7 => :conway
  }

  @header_eras %{
    0 => :byron,
    1 => :shelley,
    2 => :allegra,
    3 => :mary,
    4 => :alonzo,
    5 => :babbage,
    6 => :conway
  }

  def block_era(tag), do: Map.fetch(@block_eras, tag)
  def header_era(tag), do: Map.fetch(@header_eras, tag)

  def decode_vrf_cert(%Annotated{} = ann) do
    with {:ok, [out_a, proof_a]} <- Helpers.decode_definite_array(ann),
         {:ok, out} <- Helpers.decode_bytes(out_a),
         {:ok, proof} <- Helpers.decode_fixed_bytes(proof_a, 80) do
      {:ok, {out, proof}}
    else
      _ -> {:error, :invalid_vrf_cert}
    end
  end

  def decode_tpraos_header_body(%Annotated{} = ann) do
    with {:ok,
          [
            bn_a,
            slot_a,
            prev_a,
            ivk_a,
            vvk_a,
            nvrf_a,
            lvrf_a,
            bsize_a,
            bhash_a,
            hvk_a,
            seq_a,
            kp_a,
            osig_a,
            pv_maj_a,
            pv_min_a
          ]} <- Helpers.decode_definite_array(ann),
         {:ok, bn} <- Helpers.decode_uint(bn_a),
         {:ok, slot} <- Helpers.decode_uint(slot_a),
         {:ok, prev} <- Helpers.decode_nullable(prev_a, &Helpers.decode_fixed_bytes(&1, 32)),
         {:ok, ivk} <- Helpers.decode_fixed_bytes(ivk_a, 32),
         {:ok, vvk} <- Helpers.decode_fixed_bytes(vvk_a, 32),
         {:ok, nvrf} <- decode_vrf_cert(nvrf_a),
         {:ok, lvrf} <- decode_vrf_cert(lvrf_a),
         {:ok, bsize} <- Helpers.decode_uint_range(bsize_a, 0, Helpers.max_uint32()),
         {:ok, bhash} <- Helpers.decode_fixed_bytes(bhash_a, 32),
         {:ok, hvk} <- Helpers.decode_fixed_bytes(hvk_a, 32),
         {:ok, seq_no} <- Helpers.decode_uint(seq_a),
         {:ok, kes_period} <- Helpers.decode_uint(kp_a),
         {:ok, osig} <- Helpers.decode_fixed_bytes(osig_a, 64),
         {:ok, pv_maj} <- Helpers.decode_uint(pv_maj_a),
         {:ok, pv_min} <- Helpers.decode_uint(pv_min_a) do
      {:ok,
       %{
         block_number: bn,
         slot: slot,
         prev_hash: prev,
         issuer_vkey: ivk,
         vrf_vkey: vvk,
         nonce_vrf: nvrf,
         leader_vrf: lvrf,
         block_body_size: bsize,
         block_body_hash: bhash,
         operational_cert: {hvk, seq_no, kes_period, osig},
         protocol_version: {pv_maj, pv_min}
       }}
    else
      _ -> {:error, :invalid_tpraos_header_body}
    end
  end

  def encode_tpraos_header_body(hb) do
    {nvrf_out, nvrf_proof} = hb.nonce_vrf
    {lvrf_out, lvrf_proof} = hb.leader_vrf
    {hvk, seq_no, kes_period, osig} = hb.operational_cert
    {pv_maj, pv_min} = hb.protocol_version

    {:array,
     [
       {:uint, hb.block_number},
       {:uint, hb.slot},
       Helpers.encode_nullable(hb.prev_hash, &{:bytes, &1}),
       {:bytes, hb.issuer_vkey},
       {:bytes, hb.vrf_vkey},
       {:array, [{:bytes, nvrf_out}, {:bytes, nvrf_proof}]},
       {:array, [{:bytes, lvrf_out}, {:bytes, lvrf_proof}]},
       {:uint, hb.block_body_size},
       {:bytes, hb.block_body_hash},
       {:bytes, hvk},
       {:uint, seq_no},
       {:uint, kes_period},
       {:bytes, osig},
       {:uint, pv_maj},
       {:uint, pv_min}
     ]}
  end

  def decode_tpraos_header(%Annotated{raw: raw} = ann) do
    with {:ok, [body_a, sig_a]} <- Helpers.decode_definite_array(ann),
         {:ok, body} <- decode_tpraos_header_body(body_a),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 448) do
      non_canonical_body? = body_a.raw != Cbor.encode(encode_tpraos_header_body(body))

      {:ok,
       %{
         consensus_era: :tpraos,
         body: body,
         body_signature: sig,
         body_raw: body_a.raw,
         non_canonical_body?: non_canonical_body?,
         hash: Crypto.blake2b_256(raw),
         raw: raw
       }}
    else
      _ -> {:error, :invalid_tpraos_header}
    end
  end

  def decode_header(era, %Annotated{} = ann)
      when era in [:shelley, :allegra, :mary, :alonzo] do
    decode_tpraos_header(ann)
  end

  def decode_header(era, %Annotated{} = ann) when era in [:babbage, :conway] do
    with {:ok, hdr} <- ConwayBlock.decode_header(ann) do
      {:ok, Map.merge(hdr, %{consensus_era: :praos, hash: Crypto.blake2b_256(hdr.raw)})}
    end
  end

  def decode_wrapped_block(raw, opts \\ []) when is_binary(raw) do
    with {:ok, ann} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth()) do
      decode_wrapped_block_annotated(ann, opts)
    end
  end

  def decode_wrapped_block_annotated(%Annotated{} = ann, opts \\ []) do
    with {:ok, [tag_a, block_a]} <- Helpers.decode_array(ann),
         {:ok, era_tag} <- Helpers.decode_uint(tag_a),
         {:ok, era} <- Map.fetch(@block_eras, era_tag) do
      case era do
        e when e in [:byron_ebb, :byron] ->
          ByronBlock.decode_wrapped_block_annotated(ann, opts)

        e when e in [:shelley, :allegra, :mary] ->
          decode_shelley_mary_block(block_a, e, era_tag)

        :alonzo ->
          decode_post_alonzo_block(block_a, :alonzo, era_tag, :tpraos)

        :babbage ->
          decode_post_alonzo_block(block_a, :babbage, era_tag, :praos)

        :conway ->
          with {:ok, block} <- ConwayBlock.decode_block(block_a) do
            hdr =
              block.header
              |> Map.put(:consensus_era, :praos)
              |> Map.put(:hash, Crypto.blake2b_256(block.header.raw))

            {:ok,
             Map.merge(block, %{
               era: :conway,
               era_tag: era_tag,
               consensus_era: :praos,
               header: hdr
             })}
          end
      end
    else
      _ -> {:error, :invalid_wrapped_block}
    end
  end

  defp decode_shelley_mary_block(%Annotated{} = ann, era, era_tag) do
    with {:ok, [hdr_a, bodies_a, wits_a, aux_a]} <- Helpers.decode_array(ann),
         {:ok, hdr} <- decode_tpraos_header(hdr_a),
         {:ok, bodies} <-
           Helpers.decode_list(bodies_a, &Transaction.decode_transaction_body(&1, era: era)),
         {:ok, wits} <-
           Helpers.decode_list(
             wits_a,
             &Transaction.decode_transaction_witness_set(&1, era: era)
           ),
         true <- length(bodies) == length(wits),
         {:ok, aux} <-
           Helpers.decode_map_unique(
             aux_a,
             &Helpers.decode_uint_range(&1, 0, Helpers.max_uint16()),
             &Metadata.decode_auxiliary_data(&1, :conway_strict)
           ),
         tx_count = length(bodies),
         true <- Enum.all?(aux, fn {idx, _} -> idx < tx_count end) do
      {:ok,
       %{
         era: era,
         era_tag: era_tag,
         consensus_era: :tpraos,
         header: hdr,
         transaction_bodies: bodies,
         transaction_witness_sets: wits,
         auxiliary_data_set: aux,
         invalid_transactions: [],
         raw_parts: [bodies_a.raw, wits_a.raw, aux_a.raw]
       }}
    else
      _ -> {:error, {:invalid_block, era}}
    end
  end

  defp decode_post_alonzo_block(%Annotated{} = ann, era, era_tag, consensus_era) do
    with {:ok, [hdr_a, bodies_a, wits_a, aux_a, invalid_a]} <- Helpers.decode_array(ann),
         {:ok, hdr} <- decode_header(era, hdr_a),
         {:ok, bodies} <-
           Helpers.decode_list(bodies_a, &Transaction.decode_transaction_body(&1, era: era)),
         {:ok, wits} <-
           Helpers.decode_list(
             wits_a,
             &Transaction.decode_transaction_witness_set(&1, era: era)
           ),
         true <- length(bodies) == length(wits),
         {:ok, aux} <-
           Helpers.decode_map_unique(
             aux_a,
             &Helpers.decode_uint_range(&1, 0, Helpers.max_uint16()),
             &Metadata.decode_auxiliary_data(&1, :conway_strict)
           ),
         {:ok, invalid} <-
           Helpers.decode_list(invalid_a, &Helpers.decode_uint_range(&1, 0, Helpers.max_uint16())),
         tx_count = length(bodies),
         true <- Enum.all?(aux, fn {idx, _} -> idx < tx_count end),
         true <- Enum.all?(invalid, fn idx -> idx < tx_count end),
         true <- strictly_ascending?(invalid) do
      {:ok,
       %{
         era: era,
         era_tag: era_tag,
         consensus_era: consensus_era,
         header: hdr,
         transaction_bodies: bodies,
         transaction_witness_sets: wits,
         auxiliary_data_set: aux,
         invalid_transactions: invalid,
         raw_parts: [bodies_a.raw, wits_a.raw, aux_a.raw, invalid_a.raw]
       }}
    else
      _ -> {:error, {:invalid_block, era}}
    end
  end

  defp strictly_ascending?([]), do: true
  defp strictly_ascending?([_]), do: true
  defp strictly_ascending?([a, b | rest]) when a < b, do: strictly_ascending?([b | rest])
  defp strictly_ascending?(_), do: false
end
