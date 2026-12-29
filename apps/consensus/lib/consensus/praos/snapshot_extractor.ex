defmodule Consensus.Praos.SnapshotExtractor do
  alias Consensus.Praos.State

  @conway_telescope_len 7
  @dijkstra_telescope_len 8

  @type pool_entry :: %{
          stake: non_neg_integer(),
          total_stake: pos_integer(),
          vrf_hash: <<_::256>>
        }

  @type pool_distr :: %{<<_::224>> => pool_entry()}

  @type ledger_view :: %{
          max_body_size: pos_integer(),
          max_header_size: pos_integer(),
          protocol_version_major: non_neg_integer()
        }

  @type extracted :: %{
          tip:
            :origin | %{slot: non_neg_integer(), block_no: non_neg_integer(), hash: <<_::256>>},
          epoch: non_neg_integer(),
          praos_state: State.t(),
          ledger_view: ledger_view(),
          era_bounds: [map()],
          pool_distr: pool_distr(),
          total_active_stake: pos_integer(),
          next_pool_distr: pool_distr(),
          next_total_active_stake: pos_integer(),
          pool_distrs: %{non_neg_integer() => pool_distr()}
        }

  @spec extract_file(String.t()) :: {:ok, extracted()} | {:error, term()}
  def extract_file(state_path) when is_binary(state_path) do
    with {:ok, bin} <- File.read(state_path) do
      extract_binary(bin)
    end
  end

  @spec extract_binary(binary()) :: {:ok, extracted()} | {:error, term()}
  def extract_binary(bin) when is_binary(bin) do
    with {:ok, root} <- Cbor.decode(bin, max_nodes: :infinity),
         {:array, [ver_a, ext_a]} <- unwrap(root),
         {:uint, version} when version in [1, 2] <- unwrap(ver_a),
         {:array, [ls_a, hs_a | _]} <- unwrap(ext_a),
         {:ok, ls_data} <- parse_ledger_state(ls_a),
         {:ok, praos_state} <- parse_header_state(hs_a) do
      {:ok,
       %{
         era: ls_data.era,
         tip: ls_data.tip,
         epoch: ls_data.epoch,
         praos_state: praos_state,
         ledger_view: ls_data.ledger_view,
         era_bounds: ls_data.era_bounds,
         pool_distr: ls_data.pool_distr,
         total_active_stake: ls_data.total_stake,
         next_pool_distr: ls_data.next_pool_distr,
         next_total_active_stake: ls_data.next_total_stake,
         pool_distrs: %{
           ls_data.epoch => ls_data.pool_distr,
           (ls_data.epoch + 1) => ls_data.next_pool_distr
         },
         pool_bls_keys: ls_data.pool_bls_keys,
         next_pool_bls_keys: ls_data.next_pool_bls_keys,
         set_seats: ls_data.set_seats
       }}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_ext_ledger_state}
    end
  end

  defp parse_ledger_state(ls_a) do
    with {:array, telescope}
         when length(telescope) in [@conway_telescope_len, @dijkstra_telescope_len] <-
           unwrap(ls_a),
         {:ok, era_bounds} <- parse_telescope_bounds(telescope),
         {:array, [_bound_a, era_wrap_a]} <- unwrap(List.last(telescope)),
         {:ok, tip, nes_a} <- extract_era_state(era_wrap_a) do
      if length(telescope) == @dijkstra_telescope_len do
        parse_dijkstra_nes(tip, era_bounds, nes_a)
      else
        parse_conway_nes(tip, era_bounds, nes_a)
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_ledger_state}
    end
  end

  defp parse_conway_nes(tip, era_bounds, nes_a) do
    with {:array, nes_fields} when length(nes_fields) >= 6 <- unwrap(nes_a),
         {:uint, epoch} <- unwrap(Enum.at(nes_fields, 0)),
         {:ok, pool_distr, total_stake} <- parse_pool_distr(Enum.at(nes_fields, 5)),
         {:ok, next_pool_distr, next_total_stake} <-
           parse_mark_pool_distr(Enum.at(nes_fields, 3)),
         {:ok, ledger_view} <- parse_ledger_view(Enum.at(nes_fields, 3)) do
      {:ok,
       %{
         era: :conway,
         tip: tip,
         epoch: epoch,
         era_bounds: era_bounds,
         pool_distr: pool_distr,
         total_stake: total_stake,
         next_pool_distr: next_pool_distr,
         next_total_stake: next_total_stake,
         ledger_view: ledger_view,
         pool_bls_keys: %{},
         next_pool_bls_keys: %{},
         set_seats: []
       }}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_ledger_state}
    end
  end

  defp parse_dijkstra_nes(tip, era_bounds, nes_a) do
    with {:array, nes_fields} when length(nes_fields) >= 6 <- unwrap(nes_a),
         {:uint, epoch} <- unwrap(Enum.at(nes_fields, 1)),
         es_a = Enum.at(nes_fields, 4),
         {:array, es_fields} when length(es_fields) >= 3 <- unwrap(es_a),
         {:array, snaps} when length(snaps) >= 3 <- unwrap(Enum.at(es_fields, 2)),
         {:array, [mark_ss_a | _]} <- unwrap(Enum.at(snaps, 0)),
         {:array, [_set_ss_a, set_seats_a]} <- unwrap(Enum.at(snaps, 1)),
         {:array, [go_ss_a | _]} <- unwrap(Enum.at(snaps, 2)),
         {:ok, pool_distr, total_stake, pool_bls_keys} <- parse_dijkstra_snapshot_pools(go_ss_a),
         {:ok, next_pool_distr, next_total_stake, next_pool_bls_keys} <-
           parse_dijkstra_snapshot_pools(mark_ss_a),
         {:ok, set_seats} <- parse_set_seats(set_seats_a),
         {:ok, ledger_view} <- parse_ledger_view(es_a) do
      {:ok,
       %{
         era: :dijkstra,
         tip: tip,
         epoch: epoch,
         era_bounds: era_bounds,
         pool_distr: pool_distr,
         total_stake: total_stake,
         next_pool_distr: next_pool_distr,
         next_total_stake: next_total_stake,
         ledger_view: ledger_view,
         pool_bls_keys: pool_bls_keys,
         next_pool_bls_keys: next_pool_bls_keys,
         set_seats: set_seats
       }}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_dijkstra_ledger_state}
    end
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

  defp extract_era_state(era_wrap_a) do
    case unwrap(era_wrap_a) do
      {:array, [ver_a, era_state_a]} ->
        case unwrap(ver_a) do
          {:uint, _era_ver} -> extract_shelley_state(era_state_a)
          _ -> extract_shelley_state(era_wrap_a)
        end

      {:array, [_tip_a, _nes_a | _]} ->
        extract_shelley_state(era_wrap_a)

      _ ->
        {:error, :unsupported_era_state}
    end
  end

  defp extract_shelley_state(era_state_a) do
    case unwrap(era_state_a) do
      {:array, [tip_a, nes_a | _]} ->
        with {:ok, tip} <- decode_with_origin_tip(tip_a) do
          {:ok, tip, nes_a}
        end

      _ ->
        {:error, :invalid_shelley_ledger_state}
    end
  end

  defp decode_with_origin_tip(tip_a) do
    case unwrap(tip_a) do
      {:array, []} ->
        {:ok, :origin}

      {:array, [inner_a]} ->
        case unwrap(inner_a) do
          {:array, [slot_a, bno_a, hash_a]} ->
            with {:uint, slot} <- unwrap(slot_a),
                 {:uint, bno} <- unwrap(bno_a),
                 {:bytes, hash} when byte_size(hash) == 32 <- unwrap(hash_a) do
              {:ok, %{slot: slot, block_no: bno, hash: hash}}
            else
              _ -> {:error, :invalid_shelley_tip}
            end

          _ ->
            {:error, :invalid_shelley_tip}
        end

      _ ->
        {:error, :invalid_with_origin_tip}
    end
  end

  defp parse_ledger_view(es_a) do
    with {:array, es_fields} when length(es_fields) >= 2 <- unwrap(es_a),
         {:array, lstate_fields} when length(lstate_fields) >= 2 <- unwrap(Enum.at(es_fields, 1)),
         {:array, utxostate_fields} when length(utxostate_fields) >= 4 <-
           unwrap(Enum.at(lstate_fields, 1)),
         {:array, gov_fields} when length(gov_fields) >= 4 <-
           unwrap(Enum.at(utxostate_fields, 3)),
         {:array, cur_pp} when length(cur_pp) >= 13 <- unwrap(Enum.at(gov_fields, 3)),
         {:uint, max_body_size} when max_body_size > 0 <- unwrap(Enum.at(cur_pp, 2)),
         {:uint, max_header_size} when max_header_size > 0 <- unwrap(Enum.at(cur_pp, 4)),
         {:array, [pv_major_a, _pv_minor_a]} <- unwrap(Enum.at(cur_pp, 12)),
         {:uint, pv_major} <- unwrap(pv_major_a) do
      {:ok,
       %{
         max_body_size: max_body_size,
         max_header_size: max_header_size,
         protocol_version_major: pv_major
       }}
    else
      _ -> {:error, :invalid_cur_pparams}
    end
  end

  defp parse_pool_distr(pd_a) do
    with {:array, [pd_map_a, total_a]} <- unwrap(pd_a),
         {:uint, total_stake} when total_stake > 0 <- unwrap(total_a),
         {:ok, pairs} <- unwrap_map(pd_map_a) do
      Enum.reduce_while(pairs, {:ok, %{}}, fn {k_a, v_a}, {:ok, acc} ->
        case {unwrap(k_a), unwrap(v_a)} do
          {{:bytes, <<pool_id::binary-size(28)>>}, {:array, [frac_a, coin_a, vrf_a]}} ->
            with {:uint, coin} <- unwrap(coin_a),
                 {:bytes, <<vrf_hash::binary-size(32)>>} <- unwrap(vrf_a),
                 {:ok, {stake_num, stake_den}} <- parse_strict_fraction(frac_a) do
              if stake_num * total_stake == coin * stake_den do
                entry = %{
                  stake: coin,
                  total_stake: total_stake,
                  vrf_hash: vrf_hash
                }

                {:cont, {:ok, Map.put(acc, pool_id, entry)}}
              else
                {:halt, {:error, {:inconsistent_pool_distr_entry, pool_id}}}
              end
            else
              _ -> {:halt, {:error, {:malformed_pool_distr_entry, pool_id}}}
            end

          _ ->
            {:halt, {:error, :malformed_pool_distr_entry}}
        end
      end)
      |> case do
        {:ok, distr} -> {:ok, distr, total_stake}
        {:error, reason} -> {:error, reason}
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_pool_distr}
    end
  end

  defp parse_mark_pool_distr(es_a) do
    with {:array, es_fields} when length(es_fields) >= 3 <- unwrap(es_a),
         {:array, [mark_a | _]} <- unwrap(Enum.at(es_fields, 2)),
         {:array, [_stake_a, pool_map_a | _]} <- unwrap(mark_a),
         {:ok, pairs} <- unwrap_map(pool_map_a) do
      Enum.reduce_while(pairs, {:ok, {%{}, 0}}, fn {k_a, v_a}, {:ok, {acc, sum_acc}} ->
        case {unwrap(k_a), unwrap(v_a)} do
          {{:bytes, <<pool_id::binary-size(28)>>}, {:array, fields}} when length(fields) >= 5 ->
            with {:uint, coin} <- unwrap(Enum.at(fields, 0)),
                 {:ok, {stake_num, stake_den}} <- parse_strict_fraction(Enum.at(fields, 1)),
                 {:bytes, <<vrf_hash::binary-size(32)>>} <- unwrap(Enum.at(fields, 4)) do
              if coin > 0 do
                entry = %{
                  stake: stake_num,
                  total_stake: stake_den,
                  vrf_hash: vrf_hash
                }

                {:cont, {:ok, {Map.put(acc, pool_id, entry), sum_acc + coin}}}
              else
                {:cont, {:ok, {acc, sum_acc}}}
              end
            else
              _ -> {:halt, {:error, {:malformed_mark_pool_entry, pool_id}}}
            end

          _ ->
            {:halt, {:error, :malformed_mark_pool_entry}}
        end
      end)
      |> case do
        {:ok, {distr, total}} when total > 0 ->
          fixed_distr =
            Map.new(distr, fn {k, v} ->
              if v.total_stake == 0 do
                {k, %{v | total_stake: total}}
              else
                {k, v}
              end
            end)

          {:ok, fixed_distr, total}

        {:ok, {_distr, 0}} ->
          {:error, :empty_mark_pool_distr}

        {:error, reason} ->
          {:error, reason}
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_mark_snapshot}
    end
  end

  defp parse_strict_fraction(frac_a) do
    case unwrap(frac_a) do
      {:tag, 30, inner_a} ->
        case unwrap(inner_a) do
          {:array, [num_a, den_a]} ->
            with {:uint, num} <- unwrap(num_a),
                 {:uint, den} when den > 0 <- unwrap(den_a) do
              {:ok, {num, den}}
            else
              _ -> {:error, :invalid_fraction}
            end

          _ ->
            {:error, :invalid_fraction}
        end

      _ ->
        {:error, :invalid_fraction}
    end
  end

  defp parse_header_state(hs_a) do
    with {:array, [_tip_a, cds_tele_a]} <- unwrap(hs_a),
         {:array, cds_tele}
         when length(cds_tele) in [@conway_telescope_len, @dijkstra_telescope_len] <-
           unwrap(cds_tele_a),
         {:array, [_bound_a, era_cds_a]} <- unwrap(List.last(cds_tele)),
         {:ok, ps_fields} <- unwrap_praos_state_fields(era_cds_a),
         {:ok, last_slot} <- decode_with_origin_slot(Enum.at(ps_fields, 0)),
         {:ok, ocert_counters} <- decode_ocert_counters(Enum.at(ps_fields, 1)),
         {:ok, evolving_nonce} <- decode_nonce(Enum.at(ps_fields, 2)),
         {:ok, candidate_nonce} <- decode_nonce(Enum.at(ps_fields, 3)),
         {:ok, epoch_nonce} <- decode_nonce(Enum.at(ps_fields, 4)),
         {:ok, previous_epoch_nonce} <- decode_nonce(Enum.at(ps_fields, 5)),
         {:ok, lab_nonce} <- decode_nonce(Enum.at(ps_fields, 6)),
         {:ok, last_epoch_block_nonce} <- decode_nonce(Enum.at(ps_fields, 7)) do
      {:ok,
       %State{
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

  defp decode_with_origin_slot(slot_a) do
    case unwrap(slot_a) do
      {:array, []} ->
        {:ok, :origin}

      {:array, [val_a]} ->
        case unwrap(val_a) do
          {:uint, 0} -> {:ok, :origin}
          {:uint, slot} when is_integer(slot) and slot > 0 -> {:ok, {:at, slot}}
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

  defp parse_dijkstra_snapshot_pools(ss_a) do
    with {:array, [_stake_a, pool_map_a | _]} <- unwrap(ss_a),
         {:ok, pairs} <- unwrap_map(pool_map_a) do
      Enum.reduce_while(pairs, {:ok, {%{}, %{}, 0}}, fn {k_a, v_a}, {:ok, {acc, bls_acc, sum}} ->
        case {unwrap(k_a), unwrap(v_a)} do
          {{:bytes, <<pool_id::binary-size(28)>>}, {:array, fields}} when length(fields) >= 6 ->
            with {:uint, coin} <- unwrap(Enum.at(fields, 0)),
                 {:ok, {stake_num, stake_den}} <- parse_strict_fraction(Enum.at(fields, 1)),
                 {:bytes, <<vrf_hash::binary-size(32)>>} <- unwrap(Enum.at(fields, 4)),
                 {:ok, bls_key} <- decode_dijkstra_pool_bls_opt(Enum.at(fields, 5)) do
              bls_acc =
                if bls_key != nil, do: Map.put(bls_acc, pool_id, bls_key), else: bls_acc

              if coin > 0 do
                entry = %{
                  stake: stake_num,
                  total_stake: stake_den,
                  vrf_hash: vrf_hash
                }

                {:cont, {:ok, {Map.put(acc, pool_id, entry), bls_acc, sum + coin}}}
              else
                {:cont, {:ok, {acc, bls_acc, sum}}}
              end
            else
              _ -> {:halt, {:error, {:malformed_dijkstra_pool_entry, pool_id}}}
            end

          _ ->
            {:halt, {:error, :malformed_dijkstra_pool_entry}}
        end
      end)
      |> case do
        {:ok, {distr, bls_map, total}} when total > 0 ->
          fixed =
            Map.new(distr, fn {k, v} ->
              if v.total_stake == 0, do: {k, %{v | total_stake: total}}, else: {k, v}
            end)

          {:ok, fixed, total, bls_map}

        {:ok, {_distr, _bls_map, 0}} ->
          {:error, :empty_dijkstra_pool_distr}

        {:error, reason} ->
          {:error, reason}
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_dijkstra_snapshot}
    end
  end

  defp decode_dijkstra_pool_bls_opt(opt_a) do
    case unwrap(opt_a) do
      {:array, []} ->
        {:ok, nil}

      {:simple, 22} ->
        {:ok, nil}

      {:array, [inner_a]} ->
        case unwrap(inner_a) do
          {:array, [pk_a, epoch_a]} ->
            with {:bytes, pk} when byte_size(pk) in [96, 192] <- unwrap(pk_a),
                 {:uint, reg_epoch} <- unwrap(epoch_a) do
              {:ok, %{vkey: pk, registered_epoch: reg_epoch}}
            else
              _ -> {:error, :invalid_pool_bls_key}
            end

          _ ->
            {:error, :invalid_pool_bls_key}
        end

      _ ->
        {:error, :invalid_pool_bls_key}
    end
  end

  defp parse_set_seats(seats_a) do
    items =
      case unwrap(seats_a) do
        {:array, xs} -> {:ok, xs}
        {:array_indef, xs} -> {:ok, xs}
        _ -> {:error, :invalid_set_seats}
      end

    with {:ok, xs} <- items do
      Enum.reduce_while(xs, {:ok, []}, fn item_a, {:ok, acc} ->
        with {:array, [w_a, vk_opt_a]} <- unwrap(item_a),
             {:ok, weight} <- parse_strict_fraction(w_a),
             {:ok, bls_vkey} <- decode_seat_vkey_opt(vk_opt_a) do
          {:cont, {:ok, [%{weight: weight, bls_vkey: bls_vkey} | acc]}}
        else
          _ -> {:halt, {:error, :invalid_set_seat}}
        end
      end)
      |> case do
        {:ok, rev} -> {:ok, Enum.reverse(rev)}
        err -> err
      end
    end
  end

  defp decode_seat_vkey_opt(opt_a) do
    case unwrap(opt_a) do
      {:array, []} ->
        {:ok, nil}

      {:array, [pk_a]} ->
        case unwrap(pk_a) do
          {:bytes, pk} when byte_size(pk) in [96, 192] -> {:ok, pk}
          _ -> {:error, :invalid_seat_vkey}
        end

      _ ->
        {:error, :invalid_seat_vkey}
    end
  end
end
