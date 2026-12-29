defmodule Ledger.Rules.Bbody do
  alias Cbor.Annotated
  alias Codec.Conway.{Block, Helpers}
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Codec.MultiEra.Block, as: MultiEraBlock
  alias Ledger.{PParams, State, TxDecoder}
  alias Ledger.Rules.Ledger, as: LedgerRule
  alias Ledger.Rules.Utxo

  @spec decode_block_raw(binary()) :: {:ok, map()} | {:error, term()}
  def decode_block_raw(raw) when is_binary(raw) do
    with {:ok, %Annotated{} = root} <-
           Cbor.decode(raw, max_depth: Cbor.block_max_depth(), max_nodes: Cbor.block_max_nodes()) do
      case root.term do
        {k, [%Annotated{term: {:uint, era_tag}}, block_ann]}
        when k in [:array, :array_indef] and era_tag in 2..6 ->
          decode_multi_era_annotated(root, block_ann)

        {k, [%Annotated{term: {:uint, 7}}, block_ann]} when k in [:array, :array_indef] ->
          decode_block_annotated(block_ann, :conway)

        {k, [%Annotated{term: {:uint, _era}}, block_ann]} when k in [:array, :array_indef] ->
          decode_block_annotated(block_ann)

        _ ->
          decode_block_annotated(root)
      end
    end
  end

  defp decode_multi_era_annotated(%Annotated{} = root, %Annotated{} = block_ann) do
    with {:ok, block} <- MultiEraBlock.decode_wrapped_block_annotated(root),
         {:ok, items} <- Helpers.decode_array(block_ann),
         {:ok, body_anns} <- Helpers.decode_array(Enum.at(items, 1)),
         {:ok, wit_anns} <- Helpers.decode_array(Enum.at(items, 2)),
         {:ok, aux_pairs} <- Helpers.decode_map(Enum.at(items, 3)) do
      hdr_a = Enum.at(items, 0)
      body_parts = Enum.drop(items, 1)

      with {:ok, decoded} <- build_decoded_block(block, hdr_a, body_anns, wit_anns, aux_pairs, body_parts) do
        {:ok, Map.put(decoded, :era, block.era)}
      end
    end
  end

  @spec decode_block_annotated(Annotated.t(), atom() | nil) :: {:ok, map()} | {:error, term()}
  def decode_block_annotated(ann, era \\ nil)

  def decode_block_annotated(%Annotated{term: {:array, [_hdr_a, _body_a]}} = ann, _era) do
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

      header_hash = Crypto.blake2b_256(block.header.body_raw <> block.header.body_signature)

      {:ok,
       %{
         era: :dijkstra,
         header: block.header,
         header_hash: header_hash,
         txs: txs,
         leios_cert: block.leios_cert,
         peras_cert: block.peras_cert,
         has_leios_cert: block.header.body.has_leios_cert,
         eb_announcement: block.header.body.eb_announcement,
         computed_body_size: block.computed_body_size,
         computed_body_hash: Crypto.blake2b_256(block.body_raw)
       }}
    end
  end

  def decode_block_annotated(%Annotated{} = ann, era) do
    with {:ok, [hdr_a, bodies_a, wits_a, aux_a, invalid_a]} <- Helpers.decode_array(ann),
         {:ok, block} <- Block.decode_block(ann),
         {:ok, body_anns} <- Helpers.decode_array(bodies_a),
         {:ok, wit_anns} <- Helpers.decode_array(wits_a),
         {:ok, aux_pairs} <- Helpers.decode_map(aux_a),
         {:ok, decoded} <-
           build_decoded_block(
             block,
             hdr_a,
             body_anns,
             wit_anns,
             aux_pairs,
             [bodies_a, wits_a, aux_a, invalid_a]
           ) do
      {:ok, if(era == nil, do: decoded, else: Map.put(decoded, :era, era))}
    end
  end

  defp build_decoded_block(block, hdr_a, body_anns, wit_anns, aux_pairs, body_part_anns) do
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

    raw_parts = Enum.map(body_part_anns, & &1.raw)
    body_size = Enum.reduce(raw_parts, 0, fn raw, acc -> acc + byte_size(raw) end)

    body_hash =
      raw_parts
      |> Enum.map(&Crypto.blake2b_256/1)
      |> IO.iodata_to_binary()
      |> Crypto.blake2b_256()

    {:ok,
     %{
       header: block.header,
       header_hash: Crypto.blake2b_256(hdr_a.raw),
       txs: txs,
       computed_body_size: body_size,
       computed_body_hash: body_hash
     }}
  end

  @spec apply_block(map(), State.t(), map()) :: {:ok, State.t()} | {:error, term()}
  def apply_block(decoded_block, %State{} = state, ctx) do
    hb = decoded_block.header.body
    pp = state.pparams
    pv_major = PParams.major_version(pp)

    state =
      if pv_major < 9 do
        Ledger.EpochBoundary.adopt_future_gen_delegs(state, hb.slot)
      else
        state
      end

    with :ok <- check_block_era(decoded_block, state),
         :ok <- check_header_prot_ver_too_high(hb, state, pv_major),
         :ok <- check_header_prot_ver_too_low(hb, decoded_block, pv_major),
         :ok <- check_eb_announcement_size(decoded_block, pp),
         :ok <- check_peras_cert(decoded_block),
         :ok <- check_leios_cert_consistency(hb, decoded_block, state),
         :ok <- check_body_size(decoded_block, hb, pp),
         :ok <- check_body_hash(decoded_block, hb),
         :ok <- check_block_ex_units(decoded_block.txs, pp, pv_major),
         {:ok, next_state, total_ref_size} <-
           apply_txs(decoded_block.txs, state, Map.put(ctx, :slot, hb.slot)),
         :ok <- check_block_ref_scripts_size(total_ref_size, pp, pv_major) do
      next_state2 =
        if Map.get(ctx, :is_overlay, false) do
          next_state
        else
          pool_id = Crypto.blake2b_224(hb.issuer_vkey)
          blocks_cur = Map.update(next_state.blocks_cur, pool_id, 1, &(&1 + 1))
          %{next_state | blocks_cur: blocks_cur}
        end

      {:ok, maybe_update_eb_announcement(next_state2, decoded_block, hb)}
    end
  end

  defp maybe_update_eb_announcement(state, %{era: :dijkstra} = decoded_block, hb) do
    next_ann =
      case Map.get(decoded_block, :eb_announcement) do
        {eb_hash, eb_size} when is_binary(eb_hash) and is_integer(eb_size) ->
          %{
            eb_hash: eb_hash,
            eb_size: eb_size,
            slot: hb.slot,
            block_header_hash: Map.get(decoded_block, :header_hash),
            eb_is_applied: false
          }

        _ ->
          nil
      end

    %{state | last_eb_announcement: next_ann}
  end

  defp maybe_update_eb_announcement(state, _decoded_block, _hb), do: state

  defp check_block_era(%{era: block_era}, %State{} = state) when is_atom(block_era) do
    expected_era = State.effective_era(state)

    if block_era == expected_era do
      :ok
    else
      {:error, {:wrong_block_era, block_era, expected_era}}
    end
  end

  defp check_block_era(_decoded_block, _state), do: :ok

  defp check_header_prot_ver_too_high(
         %{protocol_version: {bh_major, _}},
         %State{network_id: 1, era: :conway},
         pv_major
       )
       when bh_major > pv_major + 1 do
    {:error, {:header_prot_ver_too_high, bh_major, pv_major + 1}}
  end

  defp check_header_prot_ver_too_high(_hb, _state, _pv_major), do: :ok

  defp check_header_prot_ver_too_low(
         hb,
         %{era: :dijkstra},
         pv_major
       ) do
    case Map.get(hb, :version_info) || Map.get(hb, :protocol_version) do
      {bh_major, _} when is_integer(bh_major) and bh_major < pv_major ->
        {:error, {:header_prot_ver_too_low, bh_major, pv_major}}

      _ ->
        :ok
    end
  end

  defp check_header_prot_ver_too_low(_hb, _decoded_block, _pv_major), do: :ok

  defp check_eb_announcement_size(%{eb_announcement: {_eb_hash, eb_size}}, %PParams{
         leios: %{max_eb_refs_size: max_eb_size}
       })
       when is_integer(eb_size) and is_integer(max_eb_size) and eb_size > max_eb_size do
    {:error, {:leios_eb_too_big, eb_size, max_eb_size}}
  end

  defp check_eb_announcement_size(_decoded_block, _pp), do: :ok

  defp check_peras_cert(%{era: :dijkstra, peras_cert: cert}) when not is_nil(cert) do
    {:error, :peras_cert_validation_failed}
  end

  defp check_peras_cert(_decoded_block), do: :ok

  defp check_leios_cert_consistency(
         %{has_leios_cert: has_cert?},
         %{era: block_era, leios_cert: cert, txs: txs},
         state
       ) do
    cond do
      has_cert? != (cert != nil) ->
        {:error, {:inconsistent_leios_cert_flag, has_cert?, cert != nil}}

      cert != nil and txs != [] ->
        {:error, :leios_cert_block_body_has_txs}

      block_era == :dijkstra and cert != nil ->
        case state.last_eb_announcement do
          nil -> {:error, :leios_cert_without_eb_announcement}
          %{eb_is_applied: true} -> :ok
          _ -> {:error, :leios_cert_eb_not_applied}
        end

      true ->
        :ok
    end
  end

  defp check_leios_cert_consistency(%{has_leios_cert: has_cert?}, %{leios_cert: cert, txs: txs}, _st) do
    cond do
      has_cert? != (cert != nil) ->
        {:error, {:inconsistent_leios_cert_flag, has_cert?, cert != nil}}

      cert != nil and txs != [] ->
        {:error, :leios_cert_block_body_has_txs}

      true ->
        :ok
    end
  end

  defp check_leios_cert_consistency(%{has_leios_cert: _}, _decoded_block, _state) do
    {:error, {:inconsistent_leios_cert_flag, :missing_fields, false}}
  end

  defp check_leios_cert_consistency(_hb, %{era: :dijkstra, leios_cert: nil} = decoded_block, _st) do
    if Map.get(decoded_block, :has_leios_cert, false) do
      {:error, {:inconsistent_leios_cert_flag, false, true}}
    else
      :ok
    end
  end

  defp check_leios_cert_consistency(_hb, %{era: :dijkstra}, _st),
    do: {:error, {:inconsistent_leios_cert_flag, false, true}}

  defp check_leios_cert_consistency(_hb, %{leios_cert: cert}, _st) when not is_nil(cert) do
    {:error, :unexpected_leios_cert}
  end

  defp check_leios_cert_consistency(_hb, _decoded_block, _st), do: :ok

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

  defp check_block_ex_units(_txs, _pp, pv_major) when pv_major < 5, do: :ok

  defp check_block_ex_units(txs, %PParams{max_block_ex_units: max_eu}, _pv_major) do
    total =
      Enum.reduce(txs, %{mem: 0, steps: 0}, fn tx, acc ->
        sub_txs = Map.get(tx.body, :sub_transactions_norm, [])

        Enum.reduce([tx | sub_txs], acc, fn t, sub_acc ->
          eu = t.witness_set.redeemers |> TxDecoder.normalize_redeemers() |> Utxo.total_ex_units()
          %{mem: sub_acc.mem + eu.mem, steps: sub_acc.steps + eu.steps}
        end)
      end)

    if total.mem <= max_eu.mem and total.steps <= max_eu.steps do
      :ok
    else
      {:error, {:block_ex_units_too_big, total, max_eu}}
    end
  end

  defp check_block_ref_scripts_size(_total_size, _pp, pv_major) when pv_major < 9, do: :ok

  defp check_block_ref_scripts_size(
         total_size,
         %PParams{max_ref_scripts_size_per_block: max_size},
         _pv_major
       ) do
    if total_size <= max_size do
      :ok
    else
      {:error, {:block_ref_scripts_too_big, total_size, max_size}}
    end
  end

  defp apply_txs(txs, state, ctx) do
    txs
    |> Enum.with_index()
    |> Enum.reduce_while({:ok, state, 0}, fn {tx, tx_idx}, {:ok, st, ref_acc} ->
      sub_txs = Map.get(tx.body, :sub_transactions_norm, [])
      ref_sz = Utxo.compute_batch_ref_scripts_size(tx, sub_txs, st.utxo)

      case LedgerRule.apply_tx(tx, st, Map.put(ctx, :tx_idx, tx_idx)) do
        {:ok, next_st} -> {:cont, {:ok, next_st, ref_acc + ref_sz}}
        {:error, reason} -> {:halt, {:error, {:tx_failed, tx.tx_id, reason}}}
      end
    end)
  end
end
