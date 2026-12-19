defmodule Ledger.Rules.LeiosEb do
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Ledger.{State, TxDecoder}
  alias Ledger.Rules.Ledger, as: LedgerRules

  @spec decode_eb_tx(binary()) :: {:ok, map()} | {:error, term()}
  def decode_eb_tx(raw_tx) when is_binary(raw_tx) do
    with {:ok, ann} <- Cbor.decode(raw_tx, max_depth: Cbor.block_max_depth()),
         {:ok, dtx} <- DijkstraBlock.decode_tx(ann) do
      tx =
        TxDecoder.build_tx_from_parts(
          dtx.body,
          dtx.body_ann,
          dtx.witness_set,
          dtx.wits_ann,
          dtx.is_valid,
          dtx.auxiliary_data,
          dtx.aux_raw
        )

      {:ok, tx}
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

    Enum.reduce_while(txs, {:ok, state, []}, fn item, {:ok, cur_st, applied_rev} ->
      with {:ok, tx} <- ensure_decoded_tx(item) do
        seen? = MapSet.member?(cur_st.leios_seen_txs, tx.tx_id) or seen_fn.(tx.tx_id)

        if not tx.is_valid or seen? do
          {:cont, {:ok, cur_st, applied_rev}}
        else
          case LedgerRules.apply_tx(tx, cur_st, ctx) do
            {:ok, next_st} ->
              updated_seen = MapSet.put(next_st.leios_seen_txs, tx.tx_id)
              {:cont, {:ok, %{next_st | leios_seen_txs: updated_seen}, [tx.tx_id | applied_rev]}}

            {:error, _reason} ->
              {:cont, {:ok, cur_st, applied_rev}}
          end
        end
      else
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, final_st, applied_rev} -> {:ok, final_st, Enum.reverse(applied_rev)}
      {:error, _} = err -> err
    end
  end

  defp ensure_decoded_tx(raw) when is_binary(raw), do: decode_eb_tx(raw)
  defp ensure_decoded_tx(%{} = tx), do: {:ok, tx}
end
