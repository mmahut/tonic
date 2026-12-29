defmodule Storage.Snapshot do
  alias Storage.LedgerStore

  @read_chunk_size 4 * 1024 * 1024
  @default_batch_size 8_192
  @tx_in_bytes 34
  @max_tx_out_bytes 65_536

  @type import_stats :: %{
          tip: LedgerStore.tip() | :origin,
          epoch: non_neg_integer(),
          account: %{treasury: non_neg_integer(), reserves: non_neg_integer()},
          utxo_count: non_neg_integer(),
          pool_count: non_neg_integer(),
          drep_count: non_neg_integer(),
          account_count: non_neg_integer(),
          stake_counts: %{
            mark: non_neg_integer(),
            set: non_neg_integer(),
            go: non_neg_integer()
          },
          utxo_hash: binary(),
          meta_checksum: non_neg_integer() | nil
        }

  @spec parse_meta_file(String.t()) :: {:ok, map()} | {:error, term()}
  def parse_meta_file(meta_path) when is_binary(meta_path) do
    with {:ok, raw} <- File.read(meta_path),
         {:ok, meta} <- JSON.decode(raw),
         "utxohd-mem" <- meta["backend"],
         1 <- meta["tablesCodecVersion"],
         checksum when is_integer(checksum) and checksum >= 0 <- meta["checksum"] do
      {:ok, %{backend: "utxohd-mem", tables_codec_version: 1, checksum: checksum}}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_snapshot_meta}
    end
  end

  @spec parse_state_file(String.t(), keyword()) ::
          {:ok, map()} | {:ok, map(), Cbor.Annotated.t()} | {:error, term()}
  def parse_state_file(state_path, opts \\ []) when is_binary(state_path) and is_list(opts) do
    with {:ok, bin} <- File.read(state_path) do
      parse_state_binary(bin, opts)
    end
  end

  @spec parse_state_binary(binary(), keyword()) ::
          {:ok, map()} | {:ok, map(), Cbor.Annotated.t()} | {:error, term()}
  def parse_state_binary(bin, opts \\ []) when is_binary(bin) and is_list(opts) do
    with {:ok, root} <- Cbor.decode(bin, max_nodes: :infinity),
         {:ok, parsed} <- parse_state_from_root(root, bin) do
      if Keyword.get(opts, :return_root, false) do
        {:ok, parsed, root}
      else
        {:ok, parsed}
      end
    end
  end

  @spec parse_state_from_root(Cbor.Annotated.t(), binary()) :: {:ok, map()} | {:error, term()}
  def parse_state_from_root(%Cbor.Annotated{} = root, bin) when is_binary(bin) do
    with {:array, [ver_a, ext_a]} <- unwrap(root),
         {:uint, version} when version in [1, 2] <- unwrap(ver_a),
         {:array, [ls_a | _]} <- unwrap(ext_a),
         {:array, telescope} when telescope != [] <- unwrap(ls_a),
         {:array, [_bound_a, era_wrap_a]} <- unwrap(List.last(telescope)),
         {:ok, tip, nes_a} <- extract_era_state(era_wrap_a),
         {:ok, parsed_nes} <- parse_new_epoch_state(nes_a, length(telescope)) do
      {:ok,
       Map.merge(parsed_nes, %{
         version: version,
         tip: tip,
         state_crc: :erlang.crc32(bin),
         raw_state: bin
       })}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_ledger_state_snapshot}
    end
  end

  @spec import_snapshot(LedgerStore.t(), String.t(), keyword()) ::
          {:ok, import_stats()} | {:error, term()}
  def import_snapshot(%LedgerStore{} = store, snapshot_dir, opts \\ [])
      when is_binary(snapshot_dir) and is_list(opts) do
    meta_path = Path.join(snapshot_dir, "meta")
    state_path = Path.join(snapshot_dir, "state")
    tables_path = resolve_tables_path(snapshot_dir)
    batch_size = Keyword.get(opts, :batch_size, @default_batch_size)
    max_utxos = Keyword.get(opts, :max_utxos)
    allow_partial? = Keyword.get(opts, :allow_partial, false)
    verify_meta? = Keyword.get(opts, :verify_meta, true)
    wipe? = Keyword.get(opts, :wipe, false)
    sync = Keyword.get(opts, :sync, false)
    defer_commit? = Keyword.get(opts, :defer_commit, false)
    return_root? = Keyword.get(opts, :return_decoded_root, false)

    cond do
      is_integer(max_utxos) and not allow_partial? ->
        {:error, :partial_import_disallowed}

      true ->
        with {:ok, meta} <- maybe_parse_meta(meta_path, verify_meta?),
             {:ok, state, decoded_root} <- parse_state_file(state_path, return_root: true),
             :ok <- verify_dir_slot_matches_tip(snapshot_dir, state.tip),
             :ok <- LedgerStore.begin_import(store),
             :ok <- ensure_clean_target(store, wipe?),
             :ok <- write_chunked_prefix(store, "pool:", state.pools, batch_size, sync),
             :ok <- write_chunked_prefix(store, "drep:", state.dreps, batch_size, sync),
             :ok <- write_chunked_prefix(store, "acct:", state.accounts, batch_size, sync),
             :ok <-
               write_chunked_prefix(store, "stake:mark", state.stakes.mark, batch_size, sync),
             :ok <- write_chunked_prefix(store, "stake:set_", state.stakes.set, batch_size, sync),
             :ok <- write_chunked_prefix(store, "stake:go__", state.stakes.go, batch_size, sync) do
          summary_meta = %{
            tip: state.tip,
            epoch: state.epoch,
            account: state.account,
            state_crc: state.state_crc,
            raw_state: state.raw_state,
            pool_count: length(state.pools),
            drep_count: length(state.dreps),
            account_count: length(state.accounts),
            stake_counts: %{
              mark: length(state.stakes.mark),
              set: length(state.stakes.set),
              go: length(state.stakes.go)
            }
          }

          :erlang.garbage_collect()

          with {:ok, %{count: utxo_count, hash: utxo_hash, tables_crc: tables_crc}} <-
                 stream_import_tables(store, tables_path, batch_size, max_utxos, sync),
               :ok <- verify_meta_checksum(meta, summary_meta.state_crc, tables_crc, max_utxos),
               commit_meta = %{
                 tip: summary_meta.tip,
                 immutable_floor: summary_meta.tip,
                 epoch: summary_meta.epoch,
                 account: summary_meta.account,
                 state_cbor: summary_meta.raw_state
               },
               :ok <-
                 (if defer_commit? do
                    :ok
                  else
                    LedgerStore.commit_import(store, commit_meta)
                  end) do
            base_stats = %{
              tip: summary_meta.tip,
              epoch: summary_meta.epoch,
              account: summary_meta.account,
              utxo_count: utxo_count,
              pool_count: summary_meta.pool_count,
              drep_count: summary_meta.drep_count,
              account_count: summary_meta.account_count,
              stake_counts: summary_meta.stake_counts,
              utxo_hash: utxo_hash,
              meta_checksum: meta && meta.checksum
            }

            stats =
              if defer_commit? do
                Map.put(base_stats, :commit_meta, commit_meta)
              else
                base_stats
              end

            stats =
              if return_root? do
                Map.put(stats, :decoded_root, decoded_root)
              else
                stats
              end

            {:ok, stats}
          end
        end
    end
  end

  @spec compute_snapshot_checksum(non_neg_integer(), non_neg_integer()) :: non_neg_integer()
  def compute_snapshot_checksum(state_crc, tables_crc)
      when is_integer(state_crc) and is_integer(tables_crc) do
    :erlang.crc32(Integer.to_string(state_crc) <> Integer.to_string(tables_crc))
  end

  @spec hash_tables_file(String.t(), keyword()) ::
          {:ok, %{count: non_neg_integer(), hash: binary(), tables_crc: non_neg_integer()}}
          | {:error, term()}
  def hash_tables_file(tables_path, opts \\ []) when is_binary(tables_path) do
    max_utxos = Keyword.get(opts, :max_utxos)

    init = {LedgerStore.utxo_hash_init(), [], 0, 0}

    case stream_tables_file(
           tables_path,
           init,
           fn k, v, acc -> LedgerStore.utxo_hash_step(k, v, acc) end,
           max_utxos
         ) do
      {:ok, {acc_hash, buf, _blen, total}, tables_crc} ->
        {:ok,
         %{
           count: total,
           hash: LedgerStore.utxo_hash_finalize(acc_hash, buf),
           tables_crc: tables_crc
         }}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec stream_tables_file(
          String.t(),
          term(),
          (binary(), binary(), term() -> term()),
          pos_integer() | nil
        ) :: {:ok, term(), non_neg_integer()} | {:error, term()}
  def stream_tables_file(tables_path, acc, fun, max_utxos \\ nil)
      when is_binary(tables_path) and is_function(fun, 3) do
    case :file.open(String.to_charlist(tables_path), [:read, :binary, :raw]) do
      {:ok, fd} ->
        try do
          state = %{fd: fd, buf: <<>>, eof: false, crc: 0}

          with {:ok, state} <- ensure_bytes(state, 2) do
            case state.buf do
              <<0x81, 0xBF, rest::binary>> ->
                stream_indef_map(%{state | buf: rest}, acc, fun, 0, max_utxos)

              <<0x81, rest::binary>> ->
                with {:ok, count, state2} <- read_cbor_map_header(%{state | buf: rest}) do
                  stream_def_map(state2, count, acc, fun, 0, max_utxos)
                end

              <<0xBF, rest::binary>> ->
                stream_indef_map(%{state | buf: rest}, acc, fun, 0, max_utxos)

              _ ->
                {:error, :invalid_tables_header}
            end
          end
        after
          :file.close(fd)
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec resolve_tables_path(String.t()) :: String.t()
  def resolve_tables_path(snapshot_dir) do
    direct = Path.join(snapshot_dir, "tables")
    tvar = Path.join([snapshot_dir, "tables", "tvar"])

    cond do
      File.regular?(direct) -> direct
      File.regular?(tvar) -> tvar
      true -> direct
    end
  end

  defp ensure_clean_target(store, wipe?) do
    with {:ok, entries} <- store.engine.range_iter(store.db, nil, limit: 2) do
      has_non_marker? =
        Enum.any?(entries, fn {k, _v} -> k != "meta:import_in_progress" end)

      cond do
        not has_non_marker? ->
          :ok

        wipe? ->
          LedgerStore.wipe(store, preserve_import_marker: true)

        true ->
          {:error, :store_not_empty}
      end
    end
  end

  defp maybe_parse_meta(_meta_path, false), do: {:ok, nil}
  defp maybe_parse_meta(meta_path, true), do: parse_meta_file(meta_path)

  defp verify_dir_slot_matches_tip(snapshot_dir, %{slot: tip_slot}) do
    base = Path.basename(snapshot_dir)

    case Integer.parse(base) do
      {dir_slot, ""} when dir_slot != tip_slot ->
        {:error, {:snapshot_slot_mismatch, dir_slot, tip_slot}}

      _ ->
        :ok
    end
  end

  defp verify_dir_slot_matches_tip(_snapshot_dir, _tip), do: :ok

  defp verify_meta_checksum(nil, _state_crc, _tables_crc, _max_utxos), do: :ok

  defp verify_meta_checksum(_meta, _state_crc, _tables_crc, max_utxos) when is_integer(max_utxos),
    do: :ok

  defp verify_meta_checksum(%{checksum: expected}, state_crc, tables_crc, nil) do
    actual = compute_snapshot_checksum(state_crc, tables_crc)

    if actual == expected do
      :ok
    else
      {:error, {:snapshot_checksum_mismatch, expected, actual}}
    end
  end

  defp stream_import_tables(store, tables_path, batch_size, max_utxos, sync) do
    init = {:ok, [], 0, LedgerStore.utxo_hash_init(), [], 0, 0}

    result =
      stream_tables_file(
        tables_path,
        init,
        fn
          _k, _v, {:error, _} = err ->
            err

          k, v, {:ok, batch, blen, h, hbuf, hblen, total} ->
            {h2, hbuf2, hblen2, total2} =
              LedgerStore.utxo_hash_step(k, v, {h, hbuf, hblen, total})

            next_batch = [{k, v} | batch]
            next_blen = blen + 1

            if next_blen >= batch_size do
              case LedgerStore.bulk_put_utxos(store, Enum.reverse(next_batch), sync: sync) do
                :ok -> {:ok, [], 0, h2, hbuf2, hblen2, total2}
                {:error, reason} -> {:error, reason}
              end
            else
              {:ok, next_batch, next_blen, h2, hbuf2, hblen2, total2}
            end
        end,
        max_utxos
      )

    case result do
      {:ok, {:ok, batch, _blen, h, hbuf, _hblen, total}, tables_crc} ->
        flush_res =
          if batch != [] do
            LedgerStore.bulk_put_utxos(store, Enum.reverse(batch), sync: true)
          else
            LedgerStore.bulk_put_utxos(store, [], sync: true)
          end

        with :ok <- flush_res do
          {:ok,
           %{
             count: total,
             hash: LedgerStore.utxo_hash_finalize(h, hbuf),
             tables_crc: tables_crc
           }}
        end

      {:ok, {:error, reason}, _crc} ->
        {:error, reason}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp stream_indef_map(state, acc, _fun, count, max_utxos)
       when is_integer(max_utxos) and count >= max_utxos do
    {:ok, acc, state.crc}
  end

  defp stream_indef_map(state, acc, fun, count, max_utxos) do
    with {:ok, state} <- ensure_bytes(state, 1) do
      case state.buf do
        <<0xFF, rest::binary>> ->
          verify_eof(%{state | buf: rest}, acc)

        <<>> ->
          {:error, :unexpected_eof_in_tables}

        _ ->
          with {:ok, key, state2} <- read_cbor_bstr(state, true),
               :ok <- validate_tx_in_key(key),
               {:ok, val, state3} <- read_cbor_bstr(state2, true) do
            stream_indef_map(state3, fun.(key, val, acc), fun, count + 1, max_utxos)
          end
      end
    end
  end

  defp stream_def_map(state, 0, acc, _fun, _count, _max_utxos) do
    verify_eof(state, acc)
  end

  defp stream_def_map(state, _rem, acc, _fun, count, max_utxos)
       when is_integer(max_utxos) and count >= max_utxos do
    {:ok, acc, state.crc}
  end

  defp stream_def_map(state, remaining, acc, fun, count, max_utxos) do
    with {:ok, key, state2} <- read_cbor_bstr(state, true),
         :ok <- validate_tx_in_key(key),
         {:ok, val, state3} <- read_cbor_bstr(state2, true) do
      stream_def_map(state3, remaining - 1, fun.(key, val, acc), fun, count + 1, max_utxos)
    end
  end

  defp verify_eof(%{buf: <<>>} = state, acc) do
    case ensure_bytes(state, 1) do
      {:ok, %{buf: <<>>, crc: crc}} -> {:ok, acc, crc}
      {:ok, _} -> {:error, :trailing_bytes_in_tables}
      {:error, reason} -> {:error, reason}
    end
  end

  defp verify_eof(_state, _acc), do: {:error, :trailing_bytes_in_tables}

  defp validate_tx_in_key(key) when byte_size(key) == @tx_in_bytes, do: :ok
  defp validate_tx_in_key(key), do: {:error, {:invalid_tx_in_key_length, byte_size(key)}}

  defp read_cbor_map_header(state) do
    with {:ok, state} <- ensure_bytes(state, 1) do
      case state.buf do
        <<b::8, rest::binary>> ->
          major = Bitwise.bsr(b, 5)
          ai = Bitwise.band(b, 0x1F)

          if major == 5 do
            read_cbor_uint(%{state | buf: rest}, ai)
          else
            {:error, {:expected_map_header, b}}
          end

        <<>> ->
          {:error, :unexpected_eof_in_tables}
      end
    end
  end

  defp read_cbor_bstr(state, allow_indef?) do
    with {:ok, state} <- ensure_bytes(state, 1) do
      case state.buf do
        <<b::8, rest::binary>> ->
          major = Bitwise.bsr(b, 5)
          ai = Bitwise.band(b, 0x1F)

          cond do
            major != 2 ->
              {:error, {:expected_bstr, b}}

            ai == 31 and allow_indef? ->
              read_indef_bstr(%{state | buf: rest}, [], 0)

            ai == 31 ->
              {:error, :nested_indefinite_bstr}

            true ->
              with {:ok, len, state2} <- read_cbor_uint(%{state | buf: rest}, ai),
                   :ok <- validate_bstr_len(len),
                   {:ok, state3} <- ensure_bytes(state2, len) do
                if byte_size(state3.buf) >= len do
                  <<chunk::binary-size(len), tail::binary>> = state3.buf
                  {:ok, chunk, %{state3 | buf: tail}}
                else
                  {:error, :truncated_bstr}
                end
              end
          end

        <<>> ->
          {:error, :unexpected_eof_in_tables}
      end
    end
  end

  defp validate_bstr_len(len) when is_integer(len) and len >= 0 and len <= @max_tx_out_bytes,
    do: :ok

  defp validate_bstr_len(len), do: {:error, {:bstr_length_exceeds_limit, len}}

  defp read_indef_bstr(state, chunks, total_len) do
    with {:ok, state} <- ensure_bytes(state, 1) do
      case state.buf do
        <<0xFF, rest::binary>> ->
          {:ok, IO.iodata_to_binary(Enum.reverse(chunks)), %{state | buf: rest}}

        <<>> ->
          {:error, :truncated_indef_bstr}

        _ ->
          with {:ok, chunk, state2} <- read_cbor_bstr(state, false),
               next_len = total_len + byte_size(chunk),
               :ok <- validate_bstr_len(next_len) do
            read_indef_bstr(state2, [chunk | chunks], next_len)
          end
      end
    end
  end

  defp read_cbor_uint(state, ai) when ai < 24, do: {:ok, ai, state}

  defp read_cbor_uint(state, 24) do
    with {:ok, state} <- ensure_bytes(state, 1) do
      case state.buf do
        <<v::8, rest::binary>> -> {:ok, v, %{state | buf: rest}}
        _ -> {:error, :truncated_cbor_uint}
      end
    end
  end

  defp read_cbor_uint(state, 25) do
    with {:ok, state} <- ensure_bytes(state, 2) do
      case state.buf do
        <<v::16-big, rest::binary>> -> {:ok, v, %{state | buf: rest}}
        _ -> {:error, :truncated_cbor_uint}
      end
    end
  end

  defp read_cbor_uint(state, 26) do
    with {:ok, state} <- ensure_bytes(state, 4) do
      case state.buf do
        <<v::32-big, rest::binary>> -> {:ok, v, %{state | buf: rest}}
        _ -> {:error, :truncated_cbor_uint}
      end
    end
  end

  defp read_cbor_uint(state, 27) do
    with {:ok, state} <- ensure_bytes(state, 8) do
      case state.buf do
        <<v::64-big, rest::binary>> -> {:ok, v, %{state | buf: rest}}
        _ -> {:error, :truncated_cbor_uint}
      end
    end
  end

  defp read_cbor_uint(_state, ai), do: {:error, {:invalid_cbor_ai, ai}}

  defp ensure_bytes(%{buf: buf} = state, needed) when byte_size(buf) >= needed do
    {:ok, state}
  end

  defp ensure_bytes(%{eof: true} = state, _needed), do: {:ok, state}

  defp ensure_bytes(%{fd: fd, buf: buf, crc: crc} = state, needed) do
    to_read = max(@read_chunk_size, needed - byte_size(buf))

    case :file.read(fd, to_read) do
      {:ok, data} ->
        next_crc = :erlang.crc32(crc, data)
        ensure_bytes(%{state | buf: buf <> data, crc: next_crc}, needed)

      :eof ->
        {:ok, %{state | eof: true}}

      {:error, reason} ->
        {:error, reason}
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

  defp parse_new_epoch_state(nes_a, telescope_len) do
    case unwrap(nes_a) do
      {:array, nes_fields} when telescope_len >= 8 and length(nes_fields) >= 5 ->
        with {:uint, epoch} <- unwrap(Enum.at(nes_fields, 1)),
             {:array, es_fields} when length(es_fields) >= 3 <- unwrap(Enum.at(nes_fields, 4)),
             {:ok, account} <- parse_account_state(Enum.at(es_fields, 0)),
             {:ok, cert} <- parse_cert_state(Enum.at(es_fields, 1)),
             {:ok, stakes} <- parse_snapshots(Enum.at(es_fields, 2)) do
          {:ok,
           %{
             epoch: epoch,
             account: account,
             pools: cert.pools,
             dreps: cert.dreps,
             accounts: cert.accounts,
             stakes: stakes
           }}
        else
          {:error, _} = err -> err
          _ -> {:error, :invalid_new_epoch_state}
        end

      {:array, nes_fields} when length(nes_fields) >= 4 ->
        with {:uint, epoch} <- unwrap(Enum.at(nes_fields, 0)),
             {:array, es_fields} when length(es_fields) >= 3 <- unwrap(Enum.at(nes_fields, 3)),
             {:ok, account} <- parse_account_state(Enum.at(es_fields, 0)),
             {:ok, cert} <- parse_cert_state(Enum.at(es_fields, 1)),
             {:ok, stakes} <- parse_snapshots(Enum.at(es_fields, 2)) do
          {:ok,
           %{
             epoch: epoch,
             account: account,
             pools: cert.pools,
             dreps: cert.dreps,
             accounts: cert.accounts,
             stakes: stakes
           }}
        else
          {:error, _} = err -> err
          _ -> {:error, :invalid_new_epoch_state}
        end

      _ ->
        {:error, :invalid_new_epoch_state}
    end
  end

  defp parse_account_state(acct_a) do
    case unwrap(acct_a) do
      {:array, [t_a, r_a]} ->
        with {:uint, treasury} <- unwrap(t_a),
             {:uint, reserves} <- unwrap(r_a) do
          {:ok, %{treasury: treasury, reserves: reserves}}
        else
          _ -> {:error, :invalid_account_state}
        end

      _ ->
        {:error, :invalid_account_state}
    end
  end

  defp parse_cert_state(ls_a) do
    case unwrap(ls_a) do
      {:array, [cert_a | _]} ->
        case unwrap(cert_a) do
          {:array, [vstate_a, pstate_a, dstate_a]} ->
            with {:ok, dreps} <- extract_raw_map_at(vstate_a, 0),
                 {:ok, pools} <- extract_pstate_pools(pstate_a),
                 {:ok, accounts} <- extract_dstate_accounts(dstate_a) do
              {:ok, %{dreps: dreps, pools: pools, accounts: accounts}}
            end

          _ ->
            {:error, :malformed_cert_state}
        end

      _ ->
        {:error, :malformed_ledger_state}
    end
  end

  defp extract_pstate_pools(pstate_a) do
    case unwrap(pstate_a) do
      {:array, fields} when length(fields) >= 4 -> extract_raw_map(Enum.at(fields, 1))
      {:array, fields} when fields != [] -> extract_raw_map(Enum.at(fields, 0))
      _ -> {:error, :malformed_pstate}
    end
  end

  defp extract_dstate_accounts(dstate_a) do
    case unwrap(dstate_a) do
      {:array, [um_a | _]} ->
        case unwrap(um_a) do
          {:array, [rd_a | _]} -> extract_raw_map(rd_a)
          {:map, _} -> extract_raw_map(um_a)
          {:map_indef, _} -> extract_raw_map(um_a)
          _ -> {:error, :malformed_dstate}
        end

      _ ->
        {:error, :malformed_dstate}
    end
  end

  defp parse_snapshots(snaps_a) do
    case unwrap(snaps_a) do
      {:array, [mark_a, set_a, go_a | _]} ->
        with {:ok, mark} <- extract_snapshot_stakes(mark_a),
             {:ok, set} <- extract_snapshot_stakes(set_a),
             {:ok, go} <- extract_snapshot_stakes(go_a) do
          {:ok, %{mark: mark, set: set, go: go}}
        end

      _ ->
        {:error, :malformed_snapshots}
    end
  end

  defp extract_snapshot_stakes(snap_a) do
    case unwrap(snap_a) do
      {:array, [first_a | _]} ->
        case unwrap(first_a) do
          {:array, [stake_map_a | _]} -> extract_raw_map(stake_map_a)
          _ -> extract_raw_map(first_a)
        end

      _ ->
        {:error, :malformed_snapshot_stakes}
    end
  end

  defp extract_raw_map_at(container_a, idx) do
    case unwrap(container_a) do
      {:array, fields} when length(fields) > idx -> extract_raw_map(Enum.at(fields, idx))
      _ -> {:error, {:missing_snapshot_field, idx}}
    end
  end

  defp extract_raw_map(map_a) do
    case unwrap(map_a) do
      {:map, pairs} ->
        {:ok, Enum.map(pairs, fn {k_a, v_a} -> {raw_key(k_a), raw_bytes(v_a)} end)}

      {:map_indef, pairs} ->
        {:ok, Enum.map(pairs, fn {k_a, v_a} -> {raw_key(k_a), raw_bytes(v_a)} end)}

      _ ->
        {:error, :malformed_snapshot_map}
    end
  end

  defp raw_key(%Cbor.Annotated{term: {:bytes, b}}), do: b
  defp raw_key(%Cbor.Annotated{raw: raw}), do: raw
  defp raw_key({:bytes, b}), do: b
  defp raw_key(term), do: Cbor.encode(term)

  defp raw_bytes(%Cbor.Annotated{raw: raw}), do: raw
  defp raw_bytes(term), do: Cbor.encode(term)

  defp unwrap(%Cbor.Annotated{term: term}), do: term
  defp unwrap(term), do: term

  defp write_chunked_prefix(_store, _prefix, [], _batch_size, _sync), do: :ok

  defp write_chunked_prefix(store, prefix, entries, batch_size, sync) do
    entries
    |> Enum.chunk_every(batch_size)
    |> Enum.reduce_while(:ok, fn chunk, :ok ->
      case LedgerStore.bulk_put_prefix(store, prefix, chunk, sync: sync) do
        :ok -> {:cont, :ok}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end
end
