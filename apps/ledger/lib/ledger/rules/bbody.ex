defmodule Ledger.Rules.Bbody do
  alias Cbor.Annotated
  alias Codec.Conway.{Block, Helpers}
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Ledger.{PParams, State, TxDecoder}
  alias Ledger.Rules.Ledger, as: LedgerRule
  alias Ledger.Rules.Utxo

  @spec decode_block_raw(binary()) :: {:ok, map()} | {:error, term()}
  def decode_block_raw(raw) when is_binary(raw) do
    with {:ok, %Annotated{} = root} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth()) do
      ann =
        case root.term do
          {k, [%Annotated{term: {:uint, _era}}, block_ann]} when k in [:array, :array_indef] ->
            block_ann

          _ ->
            root
        end

      decode_block_annotated(ann)
    end
  end

  @spec decode_block_annotated(Annotated.t()) :: {:ok, map()} | {:error, term()}
  def decode_block_annotated(%Annotated{term: {:array, [_hdr_a, _body_a]}} = ann) do
    with {:ok, block} <- DijkstraBlock.decode_block(ann) do
      txs =
        Enum.map(block.transactions, fn tx ->
          TxDecoder.build_tx_from_parts(
            tx.body,
            tx.body_ann,
            tx.witness_set,
            tx.wits_ann,
            tx.is_valid,
            tx.auxiliary_data,
            tx.aux_raw,
            tx.raw
          )
        end)

      leios_hdr? = Map.has_key?(block.header.body, :has_leios_cert)

      header_hash =
        if leios_hdr? do
          Crypto.blake2b_256(block.header.body_raw <> block.header.body_signature)
        else
          Crypto.blake2b_256(block.header.raw)
        end

      {:ok,
       %{
         era: :dijkstra,
         header: block.header,
         header_hash: header_hash,
         txs: txs,
         leios_cert: block.leios_cert,
         peras_cert: block.peras_cert,
         has_leios_cert: Map.get(block.header.body, :has_leios_cert, false),
         eb_announcement: Map.get(block.header.body, :eb_announcement),
         computed_body_size: block.computed_body_size,
         computed_body_hash: Crypto.blake2b_256(block.body_raw)
       }}
    end
  end

  def decode_block_annotated(%Annotated{} = ann) do
    with {:ok, [hdr_a, bodies_a, wits_a, aux_a, invalid_a]} <- Helpers.decode_array(ann),
         {:ok, block} <- Block.decode_block(ann),
         {:ok, body_anns} <- Helpers.decode_array(bodies_a),
         {:ok, wit_anns} <- Helpers.decode_array(wits_a),
         {:ok, aux_pairs} <- Helpers.decode_map(aux_a) do
      aux_raw_map =
        Map.new(aux_pairs, fn {%Annotated{term: {:uint, idx}}, val_a} ->
          {idx, val_a.raw}
        end)

      aux_dec_map = Map.new(block.auxiliary_data_set)
      invalid_set = MapSet.new(block.invalid_transactions)

      txs =
        block.transaction_bodies
        |> Enum.zip(body_anns)
        |> Enum.zip(Enum.zip(block.transaction_witness_sets, wit_anns))
        |> Enum.with_index()
        |> Enum.map(fn {{{body, body_a}, {wits, wits_a}}, idx} ->
          TxDecoder.build_tx_from_parts(
            body,
            body_a,
            wits,
            wits_a,
            not MapSet.member?(invalid_set, idx),
            Map.get(aux_dec_map, idx),
            Map.get(aux_raw_map, idx)
          )
        end)

      body_size =
        byte_size(bodies_a.raw) + byte_size(wits_a.raw) + byte_size(aux_a.raw) +
          byte_size(invalid_a.raw)

      body_hash =
        Crypto.blake2b_256(
          Crypto.blake2b_256(bodies_a.raw) <>
            Crypto.blake2b_256(wits_a.raw) <>
            Crypto.blake2b_256(aux_a.raw) <>
            Crypto.blake2b_256(invalid_a.raw)
        )

      {:ok,
       %{
         header: block.header,
         header_hash: Crypto.blake2b_256(hdr_a.raw),
         txs: txs,
         computed_body_size: body_size,
         computed_body_hash: body_hash
       }}
    end
  end

  @spec apply_block(map(), State.t(), map()) :: {:ok, State.t()} | {:error, term()}
  def apply_block(decoded_block, %State{} = state, ctx) do
    hb = decoded_block.header.body
    pp = state.pparams

    with :ok <- check_leios_cert_consistency(hb, decoded_block),
         :ok <- check_body_size(decoded_block, hb, pp),
         :ok <- check_body_hash(decoded_block, hb),
         :ok <- check_block_ex_units(decoded_block.txs, pp),
         {:ok, next_state, total_ref_size} <-
           apply_txs(decoded_block.txs, state, Map.put(ctx, :slot, hb.slot)),
         :ok <- check_block_ref_scripts_size(total_ref_size, pp) do
      pool_id = Crypto.blake2b_224(hb.issuer_vkey)
      blocks_cur = Map.update(next_state.blocks_cur, pool_id, 1, &(&1 + 1))
      {:ok, %{next_state | blocks_cur: blocks_cur}}
    end
  end

  defp check_leios_cert_consistency(%{has_leios_cert: has_cert?}, %{leios_cert: cert}) do
    if has_cert? == (cert != nil) do
      :ok
    else
      {:error, {:inconsistent_leios_cert_flag, has_cert?, cert != nil}}
    end
  end

  defp check_leios_cert_consistency(_hb, _decoded_block), do: :ok

  defp check_body_size(block, hb, %PParams{max_block_body_size: max_size}) do
    cond do
      block.computed_body_size != hb.block_body_size ->
        {:error, {:wrong_block_body_size, block.computed_body_size, hb.block_body_size}}

      block.computed_body_size > max_size ->
        {:error, {:block_body_too_large, block.computed_body_size, max_size}}

      true ->
        :ok
    end
  end

  defp check_body_hash(block, hb) do
    if block.computed_body_hash == hb.block_body_hash do
      :ok
    else
      {:error, {:wrong_block_body_hash, block.computed_body_hash, hb.block_body_hash}}
    end
  end

  defp check_block_ex_units(txs, %PParams{max_block_ex_units: max_eu}) do
    total =
      Enum.reduce(txs, %{mem: 0, steps: 0}, fn tx, acc ->
        eu = tx.witness_set.redeemers |> TxDecoder.normalize_redeemers() |> Utxo.total_ex_units()
        %{mem: acc.mem + eu.mem, steps: acc.steps + eu.steps}
      end)

    if total.mem <= max_eu.mem and total.steps <= max_eu.steps do
      :ok
    else
      {:error, {:block_ex_units_too_big, total, max_eu}}
    end
  end

  defp check_block_ref_scripts_size(total_size, %PParams{max_ref_scripts_size_per_block: max_size}) do
    if total_size <= max_size do
      :ok
    else
      {:error, {:block_ref_scripts_too_big, total_size, max_size}}
    end
  end

  defp apply_txs(txs, state, ctx) do
    Enum.reduce_while(txs, {:ok, state, 0}, fn tx, {:ok, st, ref_acc} ->
      sub_txs = Map.get(tx.body, :sub_transactions_norm, [])

      inputs =
        TxDecoder.unwrap_set(tx.body.inputs) ++
          Enum.flat_map(sub_txs, &TxDecoder.unwrap_set(&1.body.inputs))

      ref_inputs =
        TxDecoder.unwrap_set(tx.body.reference_inputs) ++
          Enum.flat_map(sub_txs, &TxDecoder.unwrap_set(&1.body.reference_inputs))

      ref_sz = Utxo.compute_ref_scripts_size(inputs, ref_inputs, st.utxo)

      case LedgerRule.apply_tx(tx, st, ctx) do
        {:ok, next_st} -> {:cont, {:ok, next_st, ref_acc + ref_sz}}
        {:error, reason} -> {:halt, {:error, {:tx_failed, tx.tx_id, reason}}}
      end
    end)
  end
end
