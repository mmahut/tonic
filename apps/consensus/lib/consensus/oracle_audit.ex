defmodule Consensus.OracleAudit do
  alias Consensus.Praos.{HeaderValidator, InvalidHeaderCorpus, SnapshotExtractor, State}
  alias Consensus.SlotClock
  alias Storage.{Immutable, Volatile}

  @spec validate_immutable_from_snapshot(String.t(), String.t(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def validate_immutable_from_snapshot(snapshot_state_path, immutable_dir, opts \\ [])
      when is_binary(snapshot_state_path) and is_binary(immutable_dir) do
    wall_start_ms = System.monotonic_time(:millisecond)
    base_clock = Keyword.get(opts, :clock, SlotClock.preprod())
    extra_pool_distrs = Keyword.get(opts, :extra_pool_distrs, %{})
    max_epoch = Keyword.get(opts, :max_epoch)
    max_slot = Keyword.get(opts, :max_slot)
    max_headers = Keyword.get(opts, :max_headers)
    verify_body? = Keyword.get(opts, :verify_body, false)

    with {:ok, extracted} <- SnapshotExtractor.extract_file(snapshot_state_path),
         {:ok, clock} <- SlotClock.with_era_bounds(base_clock, extracted.era_bounds),
         {:ok, imm} <- Immutable.open(immutable_dir, recover: false, index_hashes: false) do
      pool_distrs = Map.merge(extracted.pool_distrs, extra_pool_distrs)
      start_slot = tip_slot(extracted.tip)
      effective_max_epoch = max_epoch || Enum.max(Map.keys(pool_distrs))
      chunk_size = imm.chunk_size
      start_chunk = div(start_slot, chunk_size)

      chunks =
        imm
        |> Immutable.chunks()
        |> Enum.filter(&(&1 >= start_chunk))

      val_start_ms = System.monotonic_time(:millisecond)

      init = %{
        state: extracted.praos_state,
        prev: extracted.tip,
        count: 0,
        last_epoch: extracted.epoch,
        transitions: 0,
        done: false
      }

      result =
        Enum.reduce_while(chunks, {:ok, init}, fn chunk_no, {:ok, acc} ->
          case Immutable.iter_chunk(immutable_dir, chunk_no, {:ok, acc}, fn {bytes, entry},
                                                                            state_acc ->
                 handle_chunk_item(
                   bytes,
                   entry,
                   state_acc,
                   chunk_size,
                   pool_distrs,
                   extracted.ledger_view,
                   clock,
                   start_slot,
                   effective_max_epoch,
                   max_slot,
                   max_headers,
                   verify_body?
                 )
               end) do
            {:ok, {:ok, %{done: true} = final}} ->
              {:halt, {:ok, final}}

            {:ok, {:ok, next_acc}} ->
              {:cont, {:ok, next_acc}}

            {:ok, {:error, reason}} ->
              {:halt, {:error, reason}}

            {:error, reason} ->
              {:halt, {:error, {:chunk_read_failed, chunk_no, reason}}}
          end
        end)

      now_ms = System.monotonic_time(:millisecond)
      val_ms = max(1, now_ms - val_start_ms)
      wall_ms = max(1, now_ms - wall_start_ms)

      case result do
        {:ok, final} ->
          {:ok,
           %{
             snapshot_slot: start_slot,
             snapshot_epoch: extracted.epoch,
             ledger_view: extracted.ledger_view,
             validated_count: final.count,
             last_slot: tip_slot(final.prev),
             last_block_no: tip_block_no(final.prev),
             last_hash: tip_hash(final.prev),
             last_epoch: final.last_epoch,
             epoch_transitions: final.transitions,
             elapsed_ms: val_ms,
             wall_elapsed_ms: wall_ms,
             validation_headers_per_sec: Float.round(final.count * 1000.0 / val_ms, 2),
             wall_headers_per_sec: Float.round(final.count * 1000.0 / wall_ms, 2),
             headers_per_sec: Float.round(final.count * 1000.0 / val_ms, 2),
             final_state: final.state
           }}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  @spec validate_from_snapshot_to_live_tip(String.t(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def validate_from_snapshot_to_live_tip(oracle_db_dir, opts \\ [])
      when is_binary(oracle_db_dir) do
    wall_start_ms = System.monotonic_time(:millisecond)
    base_clock = Keyword.get(opts, :clock, SlotClock.preprod())
    socket_path = Keyword.get(opts, :socket_path)
    snapshot_path = Keyword.get_lazy(opts, :snapshot_path, fn -> latest_snapshot(oracle_db_dir) end)
    immutable_dir = Path.join(oracle_db_dir, "immutable")
    volatile_dir = Path.join(oracle_db_dir, "volatile")

    with {:ok, snap_path} <- wrap_path(snapshot_path),
         {:ok, cli} <- require_oracle_cli(socket_path),
         :ok <- require_dir(volatile_dir, :missing_volatile_dir),
         {:ok, extracted} <- SnapshotExtractor.extract_file(snap_path),
         {:ok, clock} <- SlotClock.with_era_bounds(base_clock, extracted.era_bounds),
         {:ok, live_info} <- query_consistent_oracle(cli, socket_path, clock, extracted),
         pool_distrs = Map.merge(extracted.pool_distrs, live_info.extra_pool_distrs),
         {:ok, imm_res} <-
           validate_immutable_from_snapshot(snap_path, immutable_dir,
             clock: clock,
             extra_pool_distrs: live_info.extra_pool_distrs,
             max_epoch: live_info.protocol_state.epoch,
             max_slot: live_info.tip_slot
           ),
         {:ok, full_res} <-
           validate_volatile_extension(
             volatile_dir,
             imm_res,
             pool_distrs,
             extracted.ledger_view,
             clock,
             live_info.tip_hash,
             live_info.tip_slot
           ),
         {:ok, parity} <-
           verify_oracle_protocol_state(
             full_res,
             live_info.protocol_state,
             live_info.tip_hash
           ) do
      wall_ms = max(1, System.monotonic_time(:millisecond) - wall_start_ms)

      {:ok,
       full_res
       |> Map.put(:wall_elapsed_ms, wall_ms)
       |> Map.put(:wall_headers_per_sec, Float.round(full_res.validated_count * 1000.0 / wall_ms, 2))
       |> Map.put(:oracle_tip_slot, live_info.tip_slot)
       |> Map.put(:oracle_tip_block_no, live_info.tip_block_no)
       |> Map.put(:oracle_tip_hash, live_info.tip_hash)
       |> Map.put(:oracle_nonce_parity, parity.nonces_match)
       |> Map.put(:oracle_ocert_counter_parity, parity.ocert_counters_match)
       |> Map.put(:ocert_counters_matched, parity.ocert_counters_count)}
    end
  end

  @spec validate_fixture(String.t(), keyword()) :: {:ok, map()} | {:error, term()}
  def validate_fixture(fixture_path, opts \\ []) when is_binary(fixture_path) do
    clock = Keyword.get(opts, :clock, SlotClock.preprod())

    with {:ok, raw_json} <- File.read(fixture_path),
         {:ok, data} <- JSON.decode(raw_json),
         {:ok, init_state} <- decode_fixture_state(data["initial_state"]),
         {:ok, init_prev} <- decode_fixture_tip(data["initial_tip"]),
         {:ok, ledger_view} <- decode_fixture_ledger_view(data["ledger_view"], clock),
         {:ok, pool_distrs} <- decode_fixture_pool_distrs(data["pool_distrs"]),
         {:ok, expected_nonces} <- decode_required_nonces(data["expected_final_nonces"]),
         headers_hex when is_list(headers_hex) and headers_hex != [] <- data["headers"] do
      init_epoch = SlotClock.slot_to_epoch(clock, init_prev.slot)
      started_ms = System.monotonic_time(:millisecond)

      result =
        Enum.reduce_while(
          headers_hex,
          {:ok,
           %{
             state: init_state,
             prev: init_prev,
             count: 0,
             last_epoch: init_epoch,
             transitions: 0,
             decoded: []
           }},
          fn hex, {:ok, cur} ->
            with {:ok, raw} <- Base.decode16(hex, case: :mixed),
                 {:ok, header} <- HeaderValidator.decode_header(raw),
                 {:ok, next_state, hash} <-
                   HeaderValidator.validate_header(
                     header,
                     cur.state,
                     pool_distrs,
                     clock: clock,
                     expected_prev: cur.prev,
                     ledger_view: ledger_view
                   ) do
              epoch = SlotClock.slot_to_epoch(clock, header.body.slot)
              transitions = if epoch > cur.last_epoch, do: cur.transitions + 1, else: cur.transitions

              {:cont,
               {:ok,
                %{
                  state: next_state,
                  prev: %{slot: header.body.slot, block_no: header.body.block_number, hash: hash},
                  count: cur.count + 1,
                  last_epoch: epoch,
                  transitions: transitions,
                  decoded: [{header, cur.state, cur.prev} | cur.decoded]
                }}}
            else
              :error -> {:halt, {:error, :invalid_fixture_header_hex}}
              {:error, reason} -> {:halt, {:error, reason}}
            end
          end
        )

      elapsed_ms = max(1, System.monotonic_time(:millisecond) - started_ms)

      case result do
        {:ok, final} ->
          with :ok <- verify_fixture_nonces(final.state, expected_nonces),
               {:ok, synth_corpus} <- InvalidHeaderCorpus.run(clock: clock),
               {:ok, real_corpus} <-
                 InvalidHeaderCorpus.run_real_header_mutations(
                   Enum.reverse(final.decoded),
                   pool_distrs,
                   ledger_view,
                   clock
                 ) do
            rate = Float.round(final.count * 1000.0 / elapsed_ms, 2)
            total_invalid = synth_corpus.total + real_corpus.total
            passed_invalid = synth_corpus.passed + real_corpus.passed

            {:ok,
             %{
               validated_count: final.count,
               epoch_transitions: final.transitions,
               last_slot: final.prev.slot,
               last_block_no: final.prev.block_no,
               last_epoch: final.last_epoch,
               elapsed_ms: elapsed_ms,
               validation_headers_per_sec: rate,
               headers_per_sec: rate,
               invalid_corpus_rejected: passed_invalid,
               invalid_corpus_total: total_invalid,
               synthetic_corpus_rejected: synth_corpus.passed,
               synthetic_corpus_total: synth_corpus.total,
               real_corpus_rejected: real_corpus.passed,
               real_corpus_total: real_corpus.total,
               final_state: final.state
             }}
          end

        {:error, reason} ->
          {:error, reason}
      end
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_fixture_format}
    end
  end

  defp latest_snapshot(oracle_db_dir) do
    ledger_dir = Path.join(oracle_db_dir, "ledger")

    case File.ls(ledger_dir) do
      {:ok, entries} ->
        entries
        |> Enum.filter(&Regex.match?(~r/^\d+$/, &1))
        |> Enum.sort_by(&String.to_integer/1, :desc)
        |> Enum.find_value(fn dir ->
          p = Path.join([ledger_dir, dir, "state"])
          if File.regular?(p), do: p
        end)

      _ ->
        nil
    end
  end

  defp wrap_path(nil), do: {:error, :no_snapshot_found}
  defp wrap_path(path), do: {:ok, path}

  defp require_dir(path, err) do
    if File.dir?(path), do: :ok, else: {:error, err}
  end

  defp require_oracle_cli(nil), do: {:error, :missing_oracle_socket_path}

  defp require_oracle_cli(socket_path) do
    cond do
      not File.exists?(socket_path) ->
        {:error, {:oracle_socket_not_found, socket_path}}

      true ->
        case System.find_executable("cardano-cli") do
          cli when is_binary(cli) -> {:ok, cli}
          nil -> {:error, :cardano_cli_not_found}
        end
    end
  end

  defp query_consistent_oracle(cli, socket_path, clock, extracted) do
    with {:ok, tip_json, ps_json} <- fetch_matching_tip_and_ps(cli, socket_path, 5),
         tip_epoch when is_integer(tip_epoch) <- tip_json["epoch"],
         tip_slot when is_integer(tip_slot) <- tip_json["slot"],
         tip_bno when is_integer(tip_bno) <- tip_json["block"],
         {:ok, tip_hash} when byte_size(tip_hash) == 32 <-
           Base.decode16(tip_json["hash"], case: :mixed),
         {:ok, ps} <- decode_oracle_protocol_state(ps_json, tip_epoch, clock),
         {:ok, extra_distrs} <-
           maybe_query_epoch_pool_distr(cli, socket_path, tip_epoch, extracted.pool_distrs) do
      {:ok,
       %{
         extra_pool_distrs: extra_distrs,
         tip_slot: tip_slot,
         tip_block_no: tip_bno,
         tip_hash: tip_hash,
         protocol_state: ps
       }}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_oracle_query_response}
    end
  end

  defp fetch_matching_tip_and_ps(_cli, _socket_path, 0) do
    {:error, :oracle_tip_and_protocol_state_diverged}
  end

  defp fetch_matching_tip_and_ps(cli, socket_path, attempts) do
    with {:ok, tip_json} <-
           cli_json(cli, ["query", "tip", "--testnet-magic", "1", "--socket-path", socket_path]),
         {:ok, ps_json} <-
           cli_json(cli, [
             "query",
             "protocol-state",
             "--testnet-magic",
             "1",
             "--socket-path",
             socket_path
           ]) do
      if is_integer(tip_json["slot"]) and tip_json["slot"] == ps_json["lastSlot"] do
        {:ok, tip_json, ps_json}
      else
        fetch_matching_tip_and_ps(cli, socket_path, attempts - 1)
      end
    end
  end

  defp decode_oracle_protocol_state(ps_json, tip_epoch, clock) do
    with last_slot when is_integer(last_slot) <- ps_json["lastSlot"],
         {:ok, epoch_nonce} <- decode_strict_hex_nonce(ps_json["epochNonce"]),
         {:ok, candidate_nonce} <- decode_strict_hex_nonce(ps_json["candidateNonce"]),
         {:ok, evolving_nonce} <- decode_strict_hex_nonce(ps_json["evolvingNonce"]),
         {:ok, lab_nonce} <- decode_strict_hex_nonce(ps_json["labNonce"]),
         {:ok, last_epoch_block_nonce} <- decode_strict_hex_nonce(ps_json["lastEpochBlockNonce"]),
         {:ok, ocert_counters} <- decode_ocert_counters_json(ps_json["oCertCounters"]) do
      {:ok,
       %{
         epoch: tip_epoch,
         last_slot: last_slot,
         clock_epoch: SlotClock.slot_to_epoch(clock, last_slot),
         epoch_nonce: epoch_nonce,
         candidate_nonce: candidate_nonce,
         evolving_nonce: evolving_nonce,
         lab_nonce: lab_nonce,
         last_epoch_block_nonce: last_epoch_block_nonce,
         ocert_counters: ocert_counters
       }}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_oracle_protocol_state}
    end
  end

  defp decode_ocert_counters_json(map) when is_map(map) do
    Enum.reduce_while(map, {:ok, %{}}, fn {k, v}, {:ok, acc} ->
      case {Base.decode16(k, case: :mixed), v} do
        {{:ok, <<pid::binary-size(28)>>}, n} when is_integer(n) and n >= 0 ->
          {:cont, {:ok, Map.put(acc, pid, n)}}

        _ ->
          {:halt, {:error, :invalid_oracle_ocert_counters}}
      end
    end)
  end

  defp decode_ocert_counters_json(_), do: {:error, :missing_oracle_ocert_counters}

  defp maybe_query_epoch_pool_distr(cli, socket_path, tip_epoch, existing_distrs) do
    if Map.has_key?(existing_distrs, tip_epoch) do
      {:ok, %{}}
    else
      with {:ok, snap_json} <-
             cli_json(cli, [
               "conway",
               "query",
               "stake-snapshot",
               "--all-stake-pools",
               "--testnet-magic",
               "1",
               "--socket-path",
               socket_path
             ]),
           {:ok, pstate_json} <-
             cli_json(cli, [
               "conway",
               "query",
               "pool-state",
               "--all-stake-pools",
               "--testnet-magic",
               "1",
               "--socket-path",
               socket_path
             ]) do
        total_set = snap_json["total"]["stakeSet"]
        pools_snap = snap_json["pools"] || %{}
        prev_epoch_distr = Map.get(existing_distrs, tip_epoch - 1, %{})

        if not (is_integer(total_set) and total_set > 0) do
          {:error, :invalid_oracle_stake_snapshot}
        else
          distr =
            Enum.reduce_while(pools_snap, {:ok, %{}}, fn {pool_hex, stakes}, {:ok, acc} ->
              stake = stakes["stakeSet"]

              cond do
                not is_integer(stake) ->
                  {:halt, {:error, {:invalid_stake_entry, pool_hex}}}

                stake == 0 ->
                  {:cont, {:ok, acc}}

                true ->
                  with {:ok, <<pool_id::binary-size(28)>>} <-
                         Base.decode16(pool_hex, case: :mixed),
                       {:ok, vrf_hash} <-
                         resolve_pool_vrf_hash(pool_hex, pool_id, pstate_json, prev_epoch_distr) do
                    {:cont,
                     {:ok,
                      Map.put(acc, pool_id, %{
                        stake: stake,
                        total_stake: total_set,
                        vrf_hash: vrf_hash
                      })}}
                  else
                    _ -> {:cont, {:ok, acc}}
                  end
              end
            end)

          case distr do
            {:ok, map} when map_size(map) > 0 -> {:ok, %{tip_epoch => map}}
            {:ok, _} -> {:error, :empty_oracle_pool_distr}
            {:error, reason} -> {:error, reason}
          end
        end
      end
    end
  end

  defp resolve_pool_vrf_hash(pool_hex, pool_id, pstate_json, prev_epoch_distr) do
    case get_in(pstate_json, [pool_hex, "poolParams", "spsVrf"]) do
      vrf_hex when is_binary(vrf_hex) ->
        case Base.decode16(vrf_hex, case: :mixed) do
          {:ok, <<vrf::binary-size(32)>>} -> {:ok, vrf}
          _ -> {:error, :invalid_vrf_hex}
        end

      _ ->
        case Map.get(prev_epoch_distr, pool_id) do
          %{vrf_hash: <<vrf::binary-size(32)>>} -> {:ok, vrf}
          _ -> {:error, :missing_vrf_hash}
        end
    end
  end

  defp validate_volatile_extension(
         volatile_dir,
         imm_res,
         pool_distrs,
         ledger_view,
         clock,
         target_tip_hash,
         target_tip_slot
       ) do
    cond do
      imm_res.last_hash == target_tip_hash and imm_res.last_slot == target_tip_slot ->
        {:ok, imm_res}

      true ->
        with {:ok, raw_blocks} <- Volatile.read_cardano_blocks(volatile_dir),
             blocks_by_hash = index_volatile_headers(raw_blocks),
             {:ok, headers} <-
               trace_volatile_chain(blocks_by_hash, target_tip_hash, imm_res.last_hash, []) do
          started_ms = System.monotonic_time(:millisecond)

          init = %{
            state: imm_res.final_state,
            prev: %{
              slot: imm_res.last_slot,
              block_no: imm_res.last_block_no,
              hash: imm_res.last_hash
            },
            count: imm_res.validated_count,
            last_epoch: imm_res.last_epoch,
            transitions: imm_res.epoch_transitions
          }

          res =
            Enum.reduce_while(headers, {:ok, init}, fn header, {:ok, cur} ->
              case HeaderValidator.validate_header(
                     header,
                     cur.state,
                     pool_distrs,
                     clock: clock,
                     expected_prev: cur.prev,
                     ledger_view: ledger_view
                   ) do
                {:ok, next_state, hash} ->
                  epoch = SlotClock.slot_to_epoch(clock, header.body.slot)
                  transitions = if epoch > cur.last_epoch, do: cur.transitions + 1, else: cur.transitions

                  {:cont,
                   {:ok,
                    %{
                      state: next_state,
                      prev: %{slot: header.body.slot, block_no: header.body.block_number, hash: hash},
                      count: cur.count + 1,
                      last_epoch: epoch,
                      transitions: transitions
                    }}}

                {:error, reason} ->
                  {:halt, {:error, {:volatile_header_failed, header.body.slot, reason}}}
              end
            end)

          extra_ms = System.monotonic_time(:millisecond) - started_ms
          total_val_ms = max(1, imm_res.elapsed_ms + extra_ms)

          case res do
            {:ok, final} ->
              rate = Float.round(final.count * 1000.0 / total_val_ms, 2)

              {:ok,
               %{
                 imm_res
                 | validated_count: final.count,
                   last_slot: final.prev.slot,
                   last_block_no: final.prev.block_no,
                   last_hash: final.prev.hash,
                   last_epoch: final.last_epoch,
                   epoch_transitions: final.transitions,
                   elapsed_ms: total_val_ms,
                   validation_headers_per_sec: rate,
                   headers_per_sec: rate,
                   final_state: final.state
               }}

            {:error, reason} ->
              {:error, reason}
          end
        end
    end
  end

  defp index_volatile_headers(raw_blocks) do
    Enum.reduce(raw_blocks, %{}, fn raw, acc ->
      case HeaderValidator.decode_header(raw) do
        {:ok, header} -> Map.put(acc, HeaderValidator.header_hash(header), header)
        _ -> acc
      end
    end)
  end

  defp trace_volatile_chain(_by_hash, cur_hash, anchor_hash, acc) when cur_hash == anchor_hash do
    {:ok, acc}
  end

  defp trace_volatile_chain(by_hash, cur_hash, anchor_hash, acc) do
    case Map.get(by_hash, cur_hash) do
      nil ->
        {:error, {:volatile_chain_disconnected, cur_hash, anchor_hash}}

      header ->
        trace_volatile_chain(by_hash, header.body.prev_hash, anchor_hash, [header | acc])
    end
  end

  defp verify_oracle_protocol_state(res, ps, expected_tip_hash) do
    st = res.final_state

    cond do
      res.last_hash != expected_tip_hash ->
        {:error, {:oracle_tip_hash_mismatch, expected_tip_hash, res.last_hash}}

      res.last_slot != ps.last_slot ->
        {:error, {:oracle_tip_slot_mismatch, ps.last_slot, res.last_slot}}

      st.last_slot != {:at, ps.last_slot} ->
        {:error, {:oracle_state_last_slot_mismatch, ps.last_slot, st.last_slot}}

      true ->
        nonces_match =
          st.epoch_nonce == ps.epoch_nonce and
            st.candidate_nonce == ps.candidate_nonce and
            st.evolving_nonce == ps.evolving_nonce and
            st.lab_nonce == ps.lab_nonce and
            st.last_epoch_block_nonce == ps.last_epoch_block_nonce

        ocert_counters_match = st.ocert_counters == ps.ocert_counters

        if nonces_match and ocert_counters_match do
          {:ok,
           %{
             nonces_match: true,
             ocert_counters_match: true,
             ocert_counters_count: map_size(st.ocert_counters)
           }}
        else
          {:error,
           {:oracle_protocol_state_mismatch,
            %{nonces_match: nonces_match, ocert_counters_match: ocert_counters_match}}}
        end
    end
  end

  defp verify_fixture_nonces(state, expected) do
    checks = [
      {:epoch_nonce, state.epoch_nonce, expected.epoch_nonce},
      {:candidate_nonce, state.candidate_nonce, expected.candidate_nonce},
      {:evolving_nonce, state.evolving_nonce, expected.evolving_nonce},
      {:lab_nonce, state.lab_nonce, expected.lab_nonce},
      {:last_epoch_block_nonce, state.last_epoch_block_nonce, expected.last_epoch_block_nonce}
    ]

    case Enum.find(checks, fn {_k, actual, exp} -> actual != exp end) do
      nil -> :ok
      {field, actual, exp} -> {:error, {:fixture_nonce_mismatch, field, actual, exp}}
    end
  end

  defp decode_fixture_tip(%{
         "slot" => slot,
         "block_no" => bno,
         "hash" => hash_hex
       })
       when is_integer(slot) and is_integer(bno) and is_binary(hash_hex) do
    case Base.decode16(hash_hex, case: :mixed) do
      {:ok, <<hash::binary-size(32)>>} -> {:ok, %{slot: slot, block_no: bno, hash: hash}}
      _ -> {:error, :invalid_fixture_tip}
    end
  end

  defp decode_fixture_tip(_), do: {:error, :invalid_fixture_tip}

  defp decode_fixture_ledger_view(nil, clock), do: {:ok, HeaderValidator.default_ledger_view(clock)}

  defp decode_fixture_ledger_view(
         %{
           "max_header_size" => mhs,
           "max_body_size" => mbs,
           "protocol_version_major" => pv
         },
         _clock
       )
       when is_integer(mhs) and mhs > 0 and is_integer(mbs) and mbs > 0 and is_integer(pv) do
    {:ok, %{max_header_size: mhs, max_body_size: mbs, protocol_version_major: pv}}
  end

  defp decode_fixture_ledger_view(_, _clock), do: {:error, :invalid_fixture_ledger_view}

  defp decode_fixture_state(m) when is_map(m) do
    with {:ok, counters} <- decode_ocert_counters_json(m["ocert_counters"]),
         {:ok, ev} <- decode_strict_hex_nonce(m["evolving_nonce"]),
         {:ok, cand} <- decode_strict_hex_nonce(m["candidate_nonce"]),
         {:ok, ep} <- decode_strict_hex_nonce(m["epoch_nonce"]),
         {:ok, prev_ep} <- decode_strict_hex_nonce(m["previous_epoch_nonce"]),
         {:ok, lab} <- decode_strict_hex_nonce(m["lab_nonce"]),
         {:ok, last_ep_blk} <- decode_strict_hex_nonce(m["last_epoch_block_nonce"]),
         last_slot when is_integer(last_slot) <- m["last_slot"] do
      {:ok,
       %State{
         last_slot: {:at, last_slot},
         ocert_counters: counters,
         evolving_nonce: ev,
         candidate_nonce: cand,
         epoch_nonce: ep,
         previous_epoch_nonce: prev_ep,
         lab_nonce: lab,
         last_epoch_block_nonce: last_ep_blk
       }}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_fixture_state}
    end
  end

  defp decode_fixture_state(_), do: {:error, :invalid_fixture_state}

  defp decode_required_nonces(m) when is_map(m) do
    with {:ok, {:nonce, _} = ep} <- decode_strict_hex_nonce(m["epoch_nonce"]),
         {:ok, {:nonce, _} = cand} <- decode_strict_hex_nonce(m["candidate_nonce"]),
         {:ok, {:nonce, _} = ev} <- decode_strict_hex_nonce(m["evolving_nonce"]),
         {:ok, {:nonce, _} = lab} <- decode_strict_hex_nonce(m["lab_nonce"]),
         {:ok, {:nonce, _} = lebn} <- decode_strict_hex_nonce(m["last_epoch_block_nonce"]) do
      {:ok,
       %{
         epoch_nonce: ep,
         candidate_nonce: cand,
         evolving_nonce: ev,
         lab_nonce: lab,
         last_epoch_block_nonce: lebn
       }}
    else
      _ -> {:error, :missing_or_invalid_expected_final_nonces}
    end
  end

  defp decode_required_nonces(_), do: {:error, :missing_expected_final_nonces}

  defp decode_fixture_pool_distrs(m) when is_map(m) do
    Enum.reduce_while(m, {:ok, %{}}, fn {epoch_str, pools}, {:ok, acc} ->
      with {ep, ""} <- Integer.parse(epoch_str),
           true <- is_map(pools),
           {:ok, parsed_pools} <- decode_fixture_epoch_pools(pools) do
        {:cont, {:ok, Map.put(acc, ep, parsed_pools)}}
      else
        _ -> {:halt, {:error, :invalid_fixture_pool_distrs}}
      end
    end)
  end

  defp decode_fixture_pool_distrs(_), do: {:error, :invalid_fixture_pool_distrs}

  defp decode_fixture_epoch_pools(pools) do
    Enum.reduce_while(pools, {:ok, %{}}, fn {pid_hex, entry}, {:ok, acc} ->
      with {:ok, <<pid::binary-size(28)>>} <- Base.decode16(pid_hex, case: :mixed),
           stake when is_integer(stake) and stake > 0 <- entry["stake"],
           total when is_integer(total) and total >= stake <- entry["total_stake"],
           vrf_hex when is_binary(vrf_hex) <- entry["vrf_hash"],
           {:ok, <<vrf::binary-size(32)>>} <- Base.decode16(vrf_hex, case: :mixed) do
        {:cont, {:ok, Map.put(acc, pid, %{stake: stake, total_stake: total, vrf_hash: vrf})}}
      else
        _ -> {:halt, {:error, :invalid_fixture_pool_entry}}
      end
    end)
  end

  defp decode_strict_hex_nonce("neutral"), do: {:ok, :neutral}

  defp decode_strict_hex_nonce(hex) when is_binary(hex) do
    case Base.decode16(hex, case: :mixed) do
      {:ok, <<bytes::binary-size(32)>>} -> {:ok, {:nonce, bytes}}
      _ -> {:error, :invalid_nonce_hex}
    end
  end

  defp decode_strict_hex_nonce(_), do: {:error, :missing_nonce}

  defp cli_json(cli, args) do
    case System.cmd(cli, args, stderr_to_stdout: true) do
      {out, 0} -> JSON.decode(out)
      {out, code} -> {:error, {:cardano_cli_failed, code, out}}
    end
  end

  defp handle_chunk_item(
         _bytes,
         _entry,
         {:error, _} = err,
         _chunk_size,
         _pool_distrs,
         _ledger_view,
         _clock,
         _start_slot,
         _max_epoch,
         _max_slot,
         _max_headers,
         _verify_body?
       ) do
    err
  end

  defp handle_chunk_item(
         _bytes,
         _entry,
         {:ok, %{done: true}} = done,
         _chunk_size,
         _pool_distrs,
         _ledger_view,
         _clock,
         _start_slot,
         _max_epoch,
         _max_slot,
         _max_headers,
         _verify_body?
       ) do
    done
  end

  defp handle_chunk_item(
         bytes,
         entry,
         {:ok, cur},
         chunk_size,
         pool_distrs,
         ledger_view,
         clock,
         start_slot,
         max_epoch,
         max_slot,
         max_headers,
         verify_body?
       ) do
    slot = entry.chunk_no * chunk_size + max(0, entry.rel_slot - 1)

    cond do
      entry.is_ebb ->
        {:ok, cur}

      slot <= start_slot ->
        {:ok, cur}

      is_integer(max_slot) and slot > max_slot ->
        {:ok, %{cur | done: true}}

      is_integer(max_headers) and cur.count >= max_headers ->
        {:ok, %{cur | done: true}}

      SlotClock.slot_to_epoch(clock, slot) > max_epoch ->
        {:ok, %{cur | done: true}}

      true ->
        case validate_item(bytes, entry, cur, pool_distrs, ledger_view, clock, verify_body?) do
          {:ok, next_cur} -> {:ok, next_cur}
          {:error, reason} -> {:error, {:header_failed, slot, reason}}
        end
    end
  end

  defp validate_item(bytes, entry, cur, pool_distrs, ledger_view, clock, false) do
    hdr_bytes = binary_part(bytes, entry.header_offset, entry.header_size)

    with {:ok, header} <- HeaderValidator.decode_header(hdr_bytes),
         {:ok, next_state, hash} <-
           HeaderValidator.validate_header(
             header,
             cur.state,
             pool_distrs,
             clock: clock,
             expected_prev: cur.prev,
             ledger_view: ledger_view
           ),
         true <- hash == entry.header_hash do
      advance(cur, header, hash, next_state, clock)
    else
      false -> {:error, :secondary_header_hash_mismatch}
      {:error, reason} -> {:error, reason}
    end
  end

  defp validate_item(bytes, entry, cur, pool_distrs, ledger_view, clock, true) do
    with {:ok, header, body_parts} <- HeaderValidator.decode_block_header(bytes),
         :ok <- HeaderValidator.validate_block_body(header, body_parts),
         {:ok, next_state, hash} <-
           HeaderValidator.validate_header(
             header,
             cur.state,
             pool_distrs,
             clock: clock,
             expected_prev: cur.prev,
             ledger_view: ledger_view
           ),
         true <- hash == entry.header_hash do
      advance(cur, header, hash, next_state, clock)
    else
      false -> {:error, :secondary_header_hash_mismatch}
      {:error, reason} -> {:error, reason}
    end
  end

  defp advance(cur, header, hash, next_state, clock) do
    epoch = SlotClock.slot_to_epoch(clock, header.body.slot)
    transitions = if epoch > cur.last_epoch, do: cur.transitions + 1, else: cur.transitions

    {:ok,
     %{
       cur
       | state: next_state,
         prev: %{slot: header.body.slot, block_no: header.body.block_number, hash: hash},
         count: cur.count + 1,
         last_epoch: epoch,
         transitions: transitions
     }}
  end

  defp tip_slot(:origin), do: 0
  defp tip_slot(%{slot: slot}), do: slot

  defp tip_block_no(:origin), do: 0
  defp tip_block_no(%{block_no: bno}), do: bno

  defp tip_hash(:origin), do: nil
  defp tip_hash(%{hash: hash}), do: hash
end
