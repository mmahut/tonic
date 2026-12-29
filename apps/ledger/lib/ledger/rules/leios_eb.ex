defmodule Ledger.Rules.LeiosEb do
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Ledger.{Fee, State, TxDecoder}
  alias Ledger.Rules.Ledger, as: LedgerRules
  alias Ledger.Rules.Utxo

  @spec decode_eb_tx(binary()) :: {:ok, map()} | {:error, term()}
  def decode_eb_tx(raw_tx) when is_binary(raw_tx) do
    if byte_size(raw_tx) > 65_536 do
      {:error, :eb_tx_too_large}
    else
      with {:ok, ann} <-
             Cbor.decode(raw_tx,
               max_depth: Cbor.block_max_depth(),
               max_nodes: Cbor.tx_max_nodes()
             ),
           {:ok, dtx} <- DijkstraBlock.decode_tx(ann) do
        tx =
          TxDecoder.build_tx_from_parts(
            dtx.body,
            dtx.body_ann,
            dtx.witness_set,
            dtx.wits_ann,
            dtx.is_valid,
            dtx.auxiliary_data,
            dtx.aux_raw,
            raw_tx
          )

        {:ok, tx}
      end
    end
  end

  @spec decode_eb_txs([binary()]) :: {:ok, [map()]} | {:error, term()}
  def decode_eb_txs(raw_txs) when is_list(raw_txs) do
    raw_txs
    |> Enum.reduce_while({:ok, []}, fn raw_tx, {:ok, acc} ->
      case decode_eb_tx(raw_tx) do
        {:ok, tx} -> {:cont, {:ok, [tx | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  @spec apply_eb([map() | binary()], State.t(), map(), keyword()) ::
          {:ok, State.t(), [binary()]} | {:error, term()}
  def apply_eb(txs, %State{} = state, ctx, opts \\ []) when is_list(txs) do
    seen_fn = Keyword.get(opts, :seen_fn, fn _ -> false end)
    track_in_state? = Keyword.get(opts, :track_in_state, true)
    leios_pp = state.pparams.leios || %{}
    init_totals = %{txs_size: 0, ex_units: %{mem: 0, steps: 0}, ref_scripts_size: 0}

    Enum.reduce_while(txs, {:ok, state, [], init_totals, MapSet.new()}, fn item,
                                                                           {:ok, cur_st,
                                                                            applied_rev, totals,
                                                                            eb_seen} ->
      with {:ok, tx} <- ensure_decoded_tx(item) do
        duplicate_in_eb? = MapSet.member?(eb_seen, tx.tx_id)

        already_applied? =
          MapSet.member?(cur_st.leios_seen_txs, tx.tx_id) or
            seen_fn.(tx.tx_id)

        cond do
          not tx.is_valid ->
            {:halt, {:error, {:invalid_eb_tx_flag, tx.tx_id}}}

          duplicate_in_eb? ->
            {:halt, {:error, {:duplicate_eb_tx, tx.tx_id}}}

          already_applied? ->
            {:cont, {:ok, cur_st, applied_rev, totals, MapSet.put(eb_seen, tx.tx_id)}}

          true ->
            with {:ok, next_totals} <- accumulate_and_check_eb_limits(totals, tx, cur_st, leios_pp),
                 {:ok, next_st} <- apply_single_eb_tx(tx, cur_st, ctx) do
              next_eb_seen = MapSet.put(eb_seen, tx.tx_id)

              next_state =
                if track_in_state? do
                  %{next_st | leios_seen_txs: MapSet.put(next_st.leios_seen_txs, tx.tx_id)}
                else
                  next_st
                end

              {:cont,
               {:ok, next_state, [tx.tx_id | applied_rev], next_totals, next_eb_seen}}
            else
              {:error, _} = err -> {:halt, err}
            end
        end
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, final_st, applied_rev, _totals, _eb_seen} ->
        {:ok, final_st, Enum.reverse(applied_rev)}

      {:error, _} = err ->
        err
    end
  end

  defp apply_single_eb_tx(tx, cur_st, ctx) do
    case LedgerRules.apply_tx(tx, cur_st, ctx) do
      {:ok, next_st} -> {:ok, next_st}
      {:error, reason} -> {:error, {:eb_tx_failed, tx.tx_id, reason}}
    end
  end

  defp accumulate_and_check_eb_limits(totals, tx, cur_st, leios_pp) do
    sub_txs = Map.get(tx.body, :sub_transactions_norm, [])

    tx_size =
      case Map.get(tx, :raw) do
        raw when is_binary(raw) -> byte_size(raw)
        _ -> Fee.size_tx_for_fee(tx.body.raw, tx.witness_set.raw, tx.aux_raw, 12)
      end

    tx_eu =
      Enum.reduce([tx | sub_txs], %{mem: 0, steps: 0}, fn t, acc ->
        eu = t.witness_set.redeemers |> TxDecoder.normalize_redeemers() |> Utxo.total_ex_units()
        %{mem: acc.mem + eu.mem, steps: acc.steps + eu.steps}
      end)

    tx_ref_sz = Utxo.compute_batch_ref_scripts_size(tx, sub_txs, cur_st.utxo)

    next_txs_size = totals.txs_size + tx_size

    next_eu = %{
      mem: totals.ex_units.mem + tx_eu.mem,
      steps: totals.ex_units.steps + tx_eu.steps
    }

    next_ref_sz = totals.ref_scripts_size + tx_ref_sz

    max_txs = Map.get(leios_pp, :max_eb_txs_size)
    max_eu = Map.get(leios_pp, :max_eb_ex_units)

    max_ref =
      Map.get(leios_pp, :max_ref_script_size_per_eb) || Map.get(leios_pp, :max_eb_ref_scripts_size)

    cond do
      is_integer(max_txs) and next_txs_size > max_txs ->
        {:error, {:eb_txs_size_too_big, next_txs_size, max_txs}}

      is_map(max_eu) and (next_eu.mem > max_eu.mem or next_eu.steps > max_eu.steps) ->
        {:error, {:eb_ex_units_too_big, next_eu, max_eu}}

      is_integer(max_ref) and next_ref_sz > max_ref ->
        {:error, {:eb_ref_scripts_size_too_big, next_ref_sz, max_ref}}

      true ->
        {:ok, %{txs_size: next_txs_size, ex_units: next_eu, ref_scripts_size: next_ref_sz}}
    end
  end

  defp ensure_decoded_tx(raw) when is_binary(raw), do: decode_eb_tx(raw)
  defp ensure_decoded_tx(%{} = tx), do: {:ok, tx}
end
