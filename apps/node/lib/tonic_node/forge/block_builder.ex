defmodule TonicNode.Forge.BlockBuilder do
  alias Cbor.Annotated
  alias Codec.Conway.Block
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Consensus.SlotClock
  alias Ledger.Rules.Bbody
  alias Ledger.Rules.Ledger, as: LedgerRule
  alias Ledger.Rules.Utxo
  alias Ledger.TxDecoder
  alias TonicNode.Forge.{Cip0203, Credentials}

  @spec build_block(map()) :: {:ok, map(), Credentials.t()} | {:error, term()}
  def build_block(params) when is_map(params) do
    creds = Map.fetch!(params, :credentials)
    slot = Map.fetch!(params, :slot)
    tip = Map.fetch!(params, :tip)
    vrf_result = Map.fetch!(params, :vrf_result)
    raw_praos_state = Map.fetch!(params, :raw_praos_state)
    ledger_state = Map.fetch!(params, :ledger_state)
    pool_distrs = Map.fetch!(params, :pool_distrs)
    clock = Map.fetch!(params, :clock)
    era_history = Map.fetch!(params, :era_history)
    network_id = Map.fetch!(params, :network_id)
    utxo_lookup = Map.fetch!(params, :utxo_lookup)
    entries = Map.get(params, :mempool_entries, [])
    producer_id = Map.get(params, :producer_id, Cip0203.tonic_id())
    cip0203_payload = Map.get(params, :cip0203_payload, false)
    verify_bbody? = Map.get(params, :verify_bbody, true)
    deadline_ms = Map.get(params, :deadline_ms)
    leios_cert = Map.get(params, :leios_cert)
    eb_announcement = Map.get(params, :eb_announcement)
    dijkstra? = Map.get(ledger_state, :era) == :dijkstra

    {block_no, prev_hash} =
      case tip do
        :origin -> {0, nil}
        %{block_no: bno, hash: hash} -> {bno + 1, hash}
      end

    forecast_slot = if tip == :origin, do: slot, else: tip.slot

    ctx = %{
      slot: slot,
      forecast_slot: forecast_slot,
      epoch: ledger_state.epoch,
      network_id: network_id,
      era_history: era_history
    }

    pp = ledger_state.pparams
    max_body_size = pp.max_block_body_size

    selection =
      if dijkstra? and leios_cert != nil do
        %{
          working_state: %{ledger_state | utxo: %{}},
          initial_fetched: %{},
          selected: [],
          dropped_tx_ids: []
        }
      else
        select_txs(entries, %{
          working_state: %{ledger_state | utxo: %{}},
          initial_fetched: %{},
          spent_utxos: MapSet.new(),
          utxo_lookup: utxo_lookup,
          ctx: ctx,
          dijkstra?: dijkstra?,
          max_body_size: max_body_size,
          max_ex_units: pp.max_block_ex_units,
          max_ref_scripts_size: pp.max_ref_scripts_size_per_block,
          deadline_ms: deadline_ms,
          ex_units: %{mem: 0, steps: 0},
          ref_scripts_size: 0,
          bodies_bytes: 0,
          wits_bytes: 0,
          aux_bytes: 0,
          aux_count: 0,
          invalid_count: 0,
          invalid_bytes: 0,
          dijkstra_txs_bytes: 0,
          dijkstra_overhead_bytes: 2 + if(leios_cert == nil, do: 1, else: 56),
          selected_count: 0,
          selected: [],
          dropped_tx_ids: []
        })
      end

    selected = Enum.reverse(selection.selected)
    dropped_tx_ids = Enum.reverse(selection.dropped_tx_ids)
    {pv_major, _pv_minor} = pp.protocol_version

    with {:ok, pv_minor} <-
           Cip0203.resolve_header_minor(
             producer_id: producer_id,
             cip0203_payload: cip0203_payload
           ) do
      abs_kes_period = SlotClock.slot_to_kes_period(clock, slot)

      base_header_fields = %{
        block_number: block_no,
        slot: slot,
        prev_hash: prev_hash,
        issuer_vkey: creds.cold_vkey,
        vrf_vkey: creds.vrf_vkey,
        vrf_result: vrf_result,
        operational_cert: Credentials.operational_cert(creds),
        protocol_version: {pv_major, pv_minor}
      }

      build_res =
        if dijkstra? do
          build_dijkstra_wrapped(
            selected,
            leios_cert,
            eb_announcement,
            base_header_fields,
            creds,
            abs_kes_period,
            deadline_ms
          )
        else
          build_conway_wrapped(
            selected,
            base_header_fields,
            creds,
            abs_kes_period,
            deadline_ms
          )
        end

      effective_verify_bbody? = verify_bbody? and not (dijkstra? and leios_cert != nil)

      with {:ok, built_wire, updated_creds} <- build_res,
           :ok <-
             self_verify(
               built_wire.raw_wrapped,
               raw_praos_state,
               pool_distrs,
               clock,
               tip,
               pp,
               ledger_state,
               selection.initial_fetched,
               ctx,
               effective_verify_bbody?
             ) do
        blocks_cur = Map.update(selection.working_state.blocks_cur, creds.pool_id, 1, &(&1 + 1))

        prevalidated =
          if dijkstra? and leios_cert != nil do
            nil
          else
            next_ledger =
              if dijkstra? do
                next_eb_ann =
                  case eb_announcement do
                    {eb_hash, eb_size} when is_binary(eb_hash) and is_integer(eb_size) ->
                      %{
                        eb_hash: eb_hash,
                        eb_size: eb_size,
                        slot: slot,
                        block_header_hash: built_wire.header_hash,
                        eb_is_applied: false
                      }

                    _ ->
                      nil
                  end

                %{
                  selection.working_state
                  | blocks_cur: blocks_cur,
                    utxo: %{},
                    last_eb_announcement: next_eb_ann
                }
              else
                %{selection.working_state | blocks_cur: blocks_cur, utxo: %{}}
              end

            %{
              header_hash: built_wire.header_hash,
              base_tip: tip,
              base_epoch: ledger_state.epoch,
              next_ledger: next_ledger,
              initial_fetched: selection.initial_fetched,
              final_utxo: selection.working_state.utxo
            }
          end

        {:ok,
         %{
           raw_wrapped: built_wire.raw_wrapped,
           raw_header: built_wire.raw_header,
           era_tag: built_wire.era_tag,
           has_leios_cert: dijkstra? and leios_cert != nil,
           eb_announcement: if(dijkstra?, do: eb_announcement, else: nil),
           header_hash: built_wire.header_hash,
           slot: slot,
           block_no: block_no,
           tx_count: length(selected),
           tx_ids: Enum.map(selected, & &1.tx_id),
           dropped_tx_ids: dropped_tx_ids,
           body_size: built_wire.body_size,
           prevalidated: prevalidated
         }, updated_creds}
      end
    end
  end

  defp build_conway_wrapped(selected, base_header_fields, creds, abs_kes_period, deadline_ms) do
    {bodies_raw, wits_raw, aux_raw, invalid_raw} = encode_body_parts(selected)

    body_size =
      byte_size(bodies_raw) + byte_size(wits_raw) + byte_size(aux_raw) + byte_size(invalid_raw)

    body_hash =
      Crypto.blake2b_256(
        Crypto.blake2b_256(bodies_raw) <>
          Crypto.blake2b_256(wits_raw) <>
          Crypto.blake2b_256(aux_raw) <>
          Crypto.blake2b_256(invalid_raw)
      )

    header_body =
      Map.merge(base_header_fields, %{
        block_body_size: body_size,
        block_body_hash: body_hash
      })

    header_body_raw = header_body |> Block.encode_header_body() |> Cbor.encode()

    with :ok <- check_build_deadline(deadline_ms),
         {:ok, kes_sig, updated_creds} <-
           Credentials.sign_header_body(creds, header_body_raw, abs_kes_period) do
      header_raw = Cbor.encode({:array, [{:raw, header_body_raw}, {:bytes, kes_sig}]})

      raw_wrapped =
        Cbor.encode(
          {:array,
           [
             {:uint, 7},
             {:array,
              [
                {:raw, header_raw},
                {:raw, bodies_raw},
                {:raw, wits_raw},
                {:raw, aux_raw},
                {:raw, invalid_raw}
              ]}
           ]}
        )

      {:ok,
       %{
         raw_wrapped: raw_wrapped,
         raw_header: header_raw,
         era_tag: 7,
         body_size: body_size,
         header_hash: Crypto.blake2b_256(header_raw)
       }, updated_creds}
    end
  end

  defp build_dijkstra_wrapped(
         selected,
         leios_cert,
         eb_announcement,
         base_header_fields,
         creds,
         abs_kes_period,
         deadline_ms
       ) do
    encoded_txs =
      Enum.map(selected, fn tx ->
        aux_term = if tx.aux_raw == nil, do: {:simple, 22}, else: {:raw, tx.aux_raw}
        is_valid_term = if Map.get(tx, :is_valid, true), do: {:simple, 21}, else: {:simple, 20}
        {:array, [{:raw, tx.body_raw}, {:raw, tx.wits_raw}, aux_term, is_valid_term]}
      end)

    body_raw =
      Cbor.encode(
        {:array,
         [
           {:array, encoded_txs},
           DijkstraBlock.encode_leios_cert(leios_cert),
           {:simple, 22}
         ]}
      )

    body_size = byte_size(body_raw)
    body_hash = Crypto.blake2b_256(body_raw)

    header_body =
      Map.merge(base_header_fields, %{
        block_body_size: body_size,
        block_body_hash: body_hash,
        has_leios_cert: leios_cert != nil,
        eb_announcement: eb_announcement
      })

    header_body_raw = header_body |> DijkstraBlock.encode_header_body() |> Cbor.encode()

    with :ok <- check_build_deadline(deadline_ms),
         {:ok, kes_sig, updated_creds} <-
           Credentials.sign_header_body(creds, header_body_raw, abs_kes_period) do
      header_raw = Cbor.encode({:array, [{:raw, header_body_raw}, {:bytes, kes_sig}]})

      raw_wrapped =
        Cbor.encode({:array, [{:uint, 8}, {:array, [{:raw, header_raw}, {:raw, body_raw}]}]})

      {:ok,
       %{
         raw_wrapped: raw_wrapped,
         raw_header: header_raw,
         era_tag: 8,
         body_size: body_size,
         header_hash: Crypto.blake2b_256(header_body_raw <> kes_sig)
       }, updated_creds}
    end
  end

  defp select_txs([], acc), do: acc

  defp select_txs([entry | rest], acc) do
    if acc.deadline_ms != nil and System.monotonic_time(:millisecond) >= acc.deadline_ms do
      acc
    else
      do_select_tx(entry, rest, acc)
    end
  end

  defp do_select_tx(entry, rest, acc) do
    case extract_tx_parts(entry) do
      {:ok, tx, body_raw, wits_raw, aux_raw} ->
        {fetched_for_tx, merged_utxo} = resolve_tx_utxos(tx, acc)

        if fits_ex_units?(tx, acc) and fits_ref_scripts?(tx, merged_utxo, acc) and
             fits_body_size?(body_raw, wits_raw, aux_raw, tx.is_valid, acc) do
          case safe_apply_tx(tx, %{acc.working_state | utxo: merged_utxo}, acc.ctx) do
            {:ok, next_state} ->
              tx_eu = tx_ex_units(tx)
              tx_ref_sz = tx_ref_scripts_size(tx, merged_utxo)
              spent = tx_spent_inputs(tx)
              aux_delta = aux_entry_bytes(aux_raw, acc.selected_count)

              dijkstra_tx_bytes =
                2 + byte_size(body_raw) + byte_size(wits_raw) +
                  if(aux_raw == nil, do: 1, else: byte_size(aux_raw))

              next_acc = %{
                acc
                | working_state: next_state,
                  initial_fetched: Map.merge(acc.initial_fetched, fetched_for_tx),
                  spent_utxos: Enum.reduce(spent, acc.spent_utxos, &MapSet.put(&2, &1)),
                  ex_units: %{
                    mem: acc.ex_units.mem + tx_eu.mem,
                    steps: acc.ex_units.steps + tx_eu.steps
                  },
                  ref_scripts_size: acc.ref_scripts_size + tx_ref_sz,
                  bodies_bytes: acc.bodies_bytes + byte_size(body_raw),
                  wits_bytes: acc.wits_bytes + byte_size(wits_raw),
                  aux_bytes: acc.aux_bytes + aux_delta,
                  aux_count: acc.aux_count + if(aux_raw == nil, do: 0, else: 1),
                  invalid_count: acc.invalid_count + if(tx.is_valid, do: 0, else: 1),
                  invalid_bytes:
                    acc.invalid_bytes +
                      if(tx.is_valid, do: 0, else: cbor_container_hdr_bytes(acc.selected_count)),
                  dijkstra_txs_bytes: acc.dijkstra_txs_bytes + dijkstra_tx_bytes,
                  selected_count: acc.selected_count + 1,
                  selected: [
                    %{
                      tx_id: tx.tx_id,
                      body_raw: body_raw,
                      wits_raw: wits_raw,
                      aux_raw: aux_raw,
                      is_valid: tx.is_valid
                    }
                    | acc.selected
                  ]
              }

              select_txs(rest, next_acc)

            {:error, _reason} ->
              select_txs(rest, %{acc | dropped_tx_ids: [tx.tx_id | acc.dropped_tx_ids]})
          end
        else
          next_acc =
            if acc.selected_count == 0 do
              %{acc | dropped_tx_ids: [tx.tx_id | acc.dropped_tx_ids]}
            else
              acc
            end

          select_txs(rest, next_acc)
        end

      _ ->
        select_txs(rest, acc)
    end
  end

  defp extract_tx_parts(entry) do
    raw_tx = Map.fetch!(entry, :raw_tx)

    decoded_tx =
      case Map.get(entry, :decoded_tx) do
        %{} = tx ->
          tx

        nil ->
          case TxDecoder.decode_tx(raw_tx) do
            {:ok, tx} -> tx
            {:error, _} -> nil
          end
      end

    with %{} = tx <- decoded_tx,
         {:ok, %Annotated{term: {kind, items}}} when kind in [:array, :array_indef] <-
           Cbor.decode(raw_tx, max_depth: Cbor.block_max_depth()) do
      case items do
        [body_a, wits_a, third_a, fourth_a] ->
          case split_valid_and_aux(third_a, fourth_a) do
            {%Annotated{term: {:simple, v}}, aux_a} when v in [20, 21] ->
              aux_raw = if aux_a.term == {:simple, 22}, do: nil, else: aux_a.raw
              {:ok, tx, body_a.raw, wits_a.raw, aux_raw}

            _ ->
              false
          end

        [body_a, wits_a, aux_a] ->
          aux_raw = if aux_a.term == {:simple, 22}, do: nil, else: aux_a.raw
          {:ok, tx, body_a.raw, wits_a.raw, aux_raw}

        _ ->
          false
      end
    else
      _ -> false
    end
  end

  defp split_valid_and_aux(%Annotated{term: {:simple, v}} = valid_a, aux_a) when v in [20, 21],
    do: {valid_a, aux_a}

  defp split_valid_and_aux(aux_a, %Annotated{term: {:simple, v}} = valid_a) when v in [20, 21],
    do: {valid_a, aux_a}

  defp split_valid_and_aux(_, _), do: {nil, nil}

  defp check_build_deadline(nil), do: :ok

  defp check_build_deadline(deadline_ms) do
    if System.monotonic_time(:millisecond) <= deadline_ms + 500 do
      :ok
    else
      {:error, :build_deadline_exceeded}
    end
  end

  defp safe_apply_tx(tx, ledger_state, ctx) do
    LedgerRule.apply_tx(tx, ledger_state, ctx)
  rescue
    e -> {:error, {:apply_tx_exception, Exception.message(e)}}
  end

  defp resolve_tx_utxos(tx, acc) do
    needed = tx |> TxDecoder.all_referenced_tx_ins() |> Enum.uniq()

    Enum.reduce(needed, {%{}, acc.working_state.utxo}, fn tx_in, {fetched, utxo} ->
      cond do
        Map.has_key?(utxo, tx_in) ->
          {fetched, utxo}

        MapSet.member?(acc.spent_utxos, tx_in) ->
          {fetched, utxo}

        true ->
          case acc.utxo_lookup.(tx_in) do
            {:ok, out} ->
              {Map.put(fetched, tx_in, out), Map.put(utxo, tx_in, out)}

            :not_found ->
              {fetched, utxo}
          end
      end
    end)
  end

  defp tx_spent_inputs(tx) do
    if tx.is_valid do
      TxDecoder.unwrap_set(tx.body.inputs) ++
        Enum.flat_map(
          Map.get(tx.body, :sub_transactions_norm, []),
          &TxDecoder.unwrap_set(&1.body.inputs)
        )
    else
      TxDecoder.unwrap_set(tx.body.collateral)
    end
  end

  defp tx_ex_units(tx) do
    sub_txs = Map.get(tx.body, :sub_transactions_norm, [])

    Enum.reduce([tx | sub_txs], %{mem: 0, steps: 0}, fn t, acc ->
      eu = t.witness_set.redeemers |> TxDecoder.normalize_redeemers() |> Utxo.total_ex_units()
      %{mem: acc.mem + eu.mem, steps: acc.steps + eu.steps}
    end)
  end

  defp tx_ref_scripts_size(tx, utxo) do
    sub_txs = Map.get(tx.body, :sub_transactions_norm, [])
    Utxo.compute_batch_ref_scripts_size(tx, sub_txs, utxo)
  end

  defp fits_ex_units?(tx, acc) do
    tx_eu = tx_ex_units(tx)

    acc.ex_units.mem + tx_eu.mem <= acc.max_ex_units.mem and
      acc.ex_units.steps + tx_eu.steps <= acc.max_ex_units.steps
  end

  defp fits_ref_scripts?(tx, merged_utxo, acc) do
    tx_ref = tx_ref_scripts_size(tx, merged_utxo)
    acc.ref_scripts_size + tx_ref <= acc.max_ref_scripts_size
  end

  defp fits_body_size?(body_raw, wits_raw, aux_raw, _is_valid?, %{dijkstra?: true} = acc) do
    next_count = acc.selected_count + 1

    next_tx_bytes =
      2 + byte_size(body_raw) + byte_size(wits_raw) +
        if(aux_raw == nil, do: 1, else: byte_size(aux_raw))

    cbor_container_hdr_bytes(next_count) + acc.dijkstra_txs_bytes + next_tx_bytes +
      acc.dijkstra_overhead_bytes <= acc.max_body_size
  end

  defp fits_body_size?(body_raw, wits_raw, aux_raw, is_valid?, acc) do
    next_count = acc.selected_count + 1
    next_aux_count = acc.aux_count + if(aux_raw == nil, do: 0, else: 1)
    next_invalid_count = acc.invalid_count + if(is_valid?, do: 0, else: 1)
    next_bodies = cbor_container_hdr_bytes(next_count) + acc.bodies_bytes + byte_size(body_raw)
    next_wits = cbor_container_hdr_bytes(next_count) + acc.wits_bytes + byte_size(wits_raw)

    next_aux =
      cbor_container_hdr_bytes(next_aux_count) + acc.aux_bytes +
        aux_entry_bytes(aux_raw, acc.selected_count)

    next_invalid_bytes =
      acc.invalid_bytes + if(is_valid?, do: 0, else: cbor_container_hdr_bytes(acc.selected_count))

    next_invalid = cbor_container_hdr_bytes(next_invalid_count) + next_invalid_bytes

    next_bodies + next_wits + next_aux + next_invalid <= acc.max_body_size
  end

  defp aux_entry_bytes(nil, _idx), do: 0

  defp aux_entry_bytes(aux_raw, idx) do
    cbor_container_hdr_bytes(idx) + byte_size(aux_raw)
  end

  defp cbor_container_hdr_bytes(n) when n < 24, do: 1
  defp cbor_container_hdr_bytes(n) when n < 256, do: 2
  defp cbor_container_hdr_bytes(n) when n < 65_536, do: 3
  defp cbor_container_hdr_bytes(_n), do: 5

  defp encode_body_parts(selected) do
    bodies_raw = Cbor.encode({:array, Enum.map(selected, &{:raw, &1.body_raw})})
    wits_raw = Cbor.encode({:array, Enum.map(selected, &{:raw, &1.wits_raw})})

    aux_pairs =
      selected
      |> Enum.with_index()
      |> Enum.flat_map(fn
        {%{aux_raw: nil}, _idx} -> []
        {%{aux_raw: raw}, idx} -> [{{:uint, idx}, {:raw, raw}}]
      end)

    aux_raw = Cbor.encode({:map, aux_pairs})

    invalid_indices =
      selected
      |> Enum.with_index()
      |> Enum.flat_map(fn
        {%{is_valid: false}, idx} -> [{:uint, idx}]
        _ -> []
      end)

    invalid_raw = Cbor.encode({:array, invalid_indices})
    {bodies_raw, wits_raw, aux_raw, invalid_raw}
  end

  defp self_verify(
         raw_wrapped,
         raw_praos_state,
         pool_distrs,
         clock,
         tip,
         pp,
         ledger_state,
         initial_fetched,
         ctx,
         verify_bbody?
       ) do
    {pv_major, _} = pp.protocol_version

    ledger_view = %{
      max_header_size: pp.max_block_header_size,
      max_body_size: pp.max_block_body_size,
      protocol_version_major: pv_major
    }

    with {:ok, hdr, body_parts} <- Consensus.decode_block_header(raw_wrapped),
         :ok <- Consensus.validate_block_body(hdr, body_parts),
         {:ok, _next_ps, _hdr_hash} <-
           Consensus.validate_header(hdr, raw_praos_state, pool_distrs,
             clock: clock,
             expected_prev: tip,
             ledger_view: ledger_view,
             max_major_pv: clock.max_major_pv
           ),
         :ok <- maybe_verify_bbody(verify_bbody?, raw_wrapped, ledger_state, initial_fetched, ctx) do
      :ok
    else
      {:error, reason} -> {:error, {:self_verification_failed, reason}}
    end
  end

  defp maybe_verify_bbody(false, _raw_wrapped, _ledger_state, _initial_fetched, _ctx), do: :ok

  defp maybe_verify_bbody(true, raw_wrapped, ledger_state, initial_fetched, ctx) do
    with {:ok, bbody_decoded} <- Bbody.decode_block_raw(raw_wrapped),
         {:ok, _next_ls} <-
           Bbody.apply_block(bbody_decoded, %{ledger_state | utxo: initial_fetched}, ctx) do
      :ok
    end
  end
end
