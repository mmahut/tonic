defmodule TonicNode.SnapshotUtil do
  alias Consensus.Praos.State, as: PraosState
  alias Ledger.State, as: LedgerState

  @supported_telescope_lens [7, 8]

  @spec extract_praos_and_bounds(String.t()) ::
          {:ok, %{praos_state: PraosState.t(), era_bounds: [map()]}} | {:error, term()}
  def extract_praos_and_bounds(state_path) when is_binary(state_path) do
    with {:ok, bin} <- File.read(state_path),
         {:ok, root} <- Cbor.decode(bin, max_nodes: :infinity) do
      extract_praos_and_bounds_from_root(root)
    end
  end

  @spec extract_praos_and_bounds_from_root(Cbor.Annotated.t()) ::
          {:ok, %{praos_state: PraosState.t(), era_bounds: [map()]}} | {:error, term()}
  def extract_praos_and_bounds_from_root(%Cbor.Annotated{} = root) do
    with {:array, [ver_a, ext_a]} <- unwrap(root),
         {:uint, version} when version in [1, 2] <- unwrap(ver_a),
         {:array, [ls_a, hs_a | _]} <- unwrap(ext_a),
         {:array, telescope} when length(telescope) in @supported_telescope_lens <- unwrap(ls_a),
         {:ok, era_bounds} <- parse_telescope_bounds(telescope),
         {:ok, praos_state} <- parse_header_state(hs_a) do
      {:ok, %{praos_state: praos_state, era_bounds: era_bounds}}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_snapshot_state}
    end
  end

  @spec pool_distrs_from_ledger_state(LedgerState.t()) :: %{non_neg_integer() => map()}
  def pool_distrs_from_ledger_state(%LedgerState{} = st) do
    %{
      st.epoch => pool_distr_from_snapshot(st.snapshots.set),
      (st.epoch + 1) => pool_distr_from_snapshot(st.snapshots.mark)
    }
  end

  @spec pool_distr_from_snapshot(map()) :: map()
  def pool_distr_from_snapshot(%{stake: stake_map, delegations: delegs_map, pools: snap_pools}) do
    {stakes_by_pool, total_stake, delegs_seen} =
      Enum.reduce(delegs_map, {%{}, 0, MapSet.new()}, fn {cred, pid}, {acc, tot, seen} ->
        if Map.has_key?(snap_pools, pid) do
          coin = Map.get(stake_map, cred, 0)
          {Map.update(acc, pid, coin, &(&1 + coin)), tot + coin, MapSet.put(seen, pid)}
        else
          {acc, tot, seen}
        end
      end)

    denom = max(total_stake, 1)

    Enum.reduce(snap_pools, %{}, fn {pid, pool}, acc ->
      num_del = Map.get(pool, :num_delegators, 0)
      p_stake = Map.get(stakes_by_pool, pid, 0)

      if num_del > 0 or MapSet.member?(delegs_seen, pid) or p_stake > 0 do
        Map.put(acc, pid, %{
          stake: p_stake,
          total_stake: denom,
          vrf_hash: pool.vrf
        })
      else
        acc
      end
    end)
  end

  defp parse_telescope_bounds(telescope) do
    last_idx = length(telescope) - 1

    telescope
    |> Enum.with_index()
    |> Enum.reduce_while({:ok, []}, fn {entry_a, idx}, {:ok, acc} ->
      case unwrap(entry_a) do
        {:array, [start_a, end_a]} when idx < last_idx ->
          with {:ok, s} <- decode_bound(start_a),
               {:ok, e} <- decode_bound(end_a) do
            bound = %{
              start_time_ms: s.time_ms,
              start_slot: s.slot,
              start_epoch: s.epoch,
              end_time_ms: e.time_ms,
              end_slot: e.slot,
              end_epoch: e.epoch
            }

            {:cont, {:ok, [bound | acc]}}
          else
            {:error, reason} -> {:halt, {:error, reason}}
          end

        {:array, [start_a, _current_a]} when idx == last_idx ->
          with {:ok, s} <- decode_bound(start_a) do
            bound = %{
              start_time_ms: s.time_ms,
              start_slot: s.slot,
              start_epoch: s.epoch,
              end_time_ms: nil,
              end_slot: nil,
              end_epoch: nil
            }

            {:cont, {:ok, [bound | acc]}}
          else
            {:error, reason} -> {:halt, {:error, reason}}
          end

        _ ->
          {:halt, {:error, :invalid_telescope_entry}}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, reason} -> {:error, reason}
    end
  end

  defp decode_bound(bound_a) do
    with {:array, [time_a, slot_a, epoch_a | _]} <- unwrap(bound_a),
         {:ok, time_ps} <- decode_non_neg_int(time_a),
         {:uint, slot} <- unwrap(slot_a),
         {:uint, epoch} <- unwrap(epoch_a) do
      {:ok, %{time_ms: div(time_ps, 1_000_000_000), slot: slot, epoch: epoch}}
    else
      _ -> {:error, :invalid_era_bound}
    end
  end

  defp decode_non_neg_int(ann) do
    case unwrap(ann) do
      {:uint, n} ->
        {:ok, n}

      {:tag, 2, inner_a} ->
        case unwrap(inner_a) do
          {:bytes, b} -> {:ok, :binary.decode_unsigned(b, :big)}
          _ -> {:error, :invalid_bignum}
        end

      _ ->
        {:error, :invalid_non_neg_int}
    end
  end

  defp parse_header_state(hs_a) do
    with {:array, [_tip_a, cds_tele_a]} <- unwrap(hs_a),
         {:array, cds_tele} when length(cds_tele) in @supported_telescope_lens <-
           unwrap(cds_tele_a),
         {:array, [_bound_a, era_cds_a]} <- unwrap(List.last(cds_tele)),
         {:ok, ps_fields} <- unwrap_praos_state_fields(era_cds_a),
         {:ok, last_slot} <- decode_with_origin_slot(Enum.at(ps_fields, 0), length(cds_tele)),
         {:ok, ocert_counters} <- decode_ocert_counters(Enum.at(ps_fields, 1)),
         {:ok, evolving_nonce} <- decode_nonce(Enum.at(ps_fields, 2)),
         {:ok, candidate_nonce} <- decode_nonce(Enum.at(ps_fields, 3)),
         {:ok, epoch_nonce} <- decode_nonce(Enum.at(ps_fields, 4)),
         {:ok, previous_epoch_nonce} <- decode_nonce(Enum.at(ps_fields, 5)),
         {:ok, lab_nonce} <- decode_nonce(Enum.at(ps_fields, 6)),
         {:ok, last_epoch_block_nonce} <- decode_nonce(Enum.at(ps_fields, 7)) do
      {:ok,
       %PraosState{
         last_slot: last_slot,
         ocert_counters: ocert_counters,
         evolving_nonce: evolving_nonce,
         candidate_nonce: candidate_nonce,
         epoch_nonce: epoch_nonce,
         previous_epoch_nonce: previous_epoch_nonce,
         lab_nonce: lab_nonce,
         last_epoch_block_nonce: last_epoch_block_nonce
       }}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_praos_state}
    end
  end

  defp unwrap_praos_state_fields(era_cds_a) do
    case unwrap(era_cds_a) do
      {:array, [ver_a, inner_a]} ->
        case unwrap(ver_a) do
          {:uint, _} ->
            case unwrap(inner_a) do
              {:array, fields} when length(fields) >= 8 -> {:ok, fields}
              _ -> {:error, :invalid_praos_state_fields}
            end

          _ ->
            {:error, :invalid_praos_state_fields}
        end

      {:array, fields} when length(fields) >= 8 ->
        {:ok, fields}

      _ ->
        {:error, :invalid_praos_state_fields}
    end
  end

  defp decode_with_origin_slot(slot_a, cds_len) do
    case unwrap(slot_a) do
      {:array, []} ->
        {:ok, :origin}

      {:array, [tag_a]} ->
        case unwrap(tag_a) do
          {:uint, slot} when cds_len == 8 -> {:ok, {:at, slot}}
          {:uint, 0} -> {:ok, :origin}
          {:uint, slot} when slot > 0 -> {:ok, {:at, slot}}
          _ -> {:error, :invalid_last_slot}
        end

      {:array, [tag_a, val_a]} ->
        case {unwrap(tag_a), unwrap(val_a)} do
          {{:uint, 1}, {:uint, slot}} -> {:ok, {:at, slot}}
          _ -> {:error, :invalid_last_slot}
        end

      _ ->
        {:error, :invalid_last_slot}
    end
  end

  defp decode_ocert_counters(map_a) do
    with {:ok, pairs} <- unwrap_map(map_a) do
      Enum.reduce_while(pairs, {:ok, %{}}, fn {k_a, v_a}, {:ok, acc} ->
        case {unwrap(k_a), unwrap(v_a)} do
          {{:bytes, <<pool_id::binary-size(28)>>}, {:uint, n}} ->
            {:cont, {:ok, Map.put(acc, pool_id, n)}}

          _ ->
            {:halt, {:error, :malformed_ocert_counter_entry}}
        end
      end)
    end
  end

  defp decode_nonce(nonce_a) do
    case unwrap(nonce_a) do
      {:array, [tag_a]} ->
        case unwrap(tag_a) do
          {:uint, 0} -> {:ok, :neutral}
          _ -> {:error, :invalid_nonce}
        end

      {:array, [tag_a, val_a]} ->
        case {unwrap(tag_a), unwrap(val_a)} do
          {{:uint, 1}, {:bytes, <<hash::binary-size(32)>>}} -> {:ok, {:nonce, hash}}
          _ -> {:error, :invalid_nonce}
        end

      _ ->
        {:error, :invalid_nonce}
    end
  end

  defp unwrap_map(map_a) do
    case unwrap(map_a) do
      {:map, pairs} -> {:ok, pairs}
      {:map_indef, pairs} -> {:ok, pairs}
      _ -> {:error, :expected_map}
    end
  end

  defp unwrap(%Cbor.Annotated{term: term}), do: term
  defp unwrap(term), do: term
end
