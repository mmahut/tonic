defmodule Storage.LedgerStore do
  @default_k 2_160
  @utxo_prefix "utxo:"
  @stake_prefix "stake:"
  @pool_prefix "pool:"
  @drep_prefix "drep:"
  @acct_prefix "acct:"
  @undo_prefix "undo:"
  @undo_extra_prefix "undox:"
  @meta_tip "meta:tip"
  @meta_hwm "meta:hwm"
  @meta_floor "meta:immutable_floor"
  @meta_epoch "meta:epoch"
  @meta_account "meta:account"
  @meta_undo_seq "meta:undo_seq"
  @meta_state "meta:state_cbor"
  @meta_import_in_progress "meta:import_in_progress"
  @hash_batch_size 2_048
  @zero_hash <<0::256>>

  defstruct [:engine, :db, :path, :k]

  @type tip :: %{slot: non_neg_integer(), block_no: non_neg_integer(), hash: binary()}

  @type t :: %__MODULE__{
          engine: module(),
          db: Storage.Engine.db(),
          path: String.t(),
          k: pos_integer()
        }

  @spec open(String.t(), keyword()) :: {:ok, t()} | {:error, term()}
  def open(path, opts \\ []) when is_binary(path) and is_list(opts) do
    engine = Keyword.get(opts, :engine, Storage.Engine.RocksDB)
    k = Keyword.get(opts, :k, @default_k)
    engine_opts = Keyword.get(opts, :engine_opts, [])
    allow_incomplete? = Keyword.get(opts, :allow_incomplete_import, false)

    with {:ok, db} <- engine.open(path, engine_opts) do
      case engine.get(db, @meta_import_in_progress) do
        {:ok, _} when not allow_incomplete? ->
          engine.close(db)
          {:error, :incomplete_snapshot_import}

        _ ->
          {:ok, %__MODULE__{engine: engine, db: db, path: path, k: k}}
      end
    end
  end

  @spec close(t()) :: :ok | {:error, term()}
  def close(%__MODULE__{engine: engine, db: db}), do: engine.close(db)

  @spec tip(t()) :: {:ok, tip() | :origin} | {:error, term()}
  def tip(%__MODULE__{engine: engine, db: db}) do
    case engine.get(db, @meta_tip) do
      {:ok, <<slot::64-big, block_no::64-big, hash::binary-size(32)>>} ->
        {:ok, %{slot: slot, block_no: block_no, hash: hash}}

      :not_found ->
        {:ok, :origin}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec epoch(t()) :: {:ok, non_neg_integer()} | {:error, term()}
  def epoch(%__MODULE__{engine: engine, db: db}) do
    case engine.get(db, @meta_epoch) do
      {:ok, <<e::64-big>>} -> {:ok, e}
      :not_found -> {:ok, 0}
      {:error, reason} -> {:error, reason}
    end
  end

  @spec account_state(t()) ::
          {:ok, %{treasury: non_neg_integer(), reserves: non_neg_integer()}} | {:error, term()}
  def account_state(%__MODULE__{engine: engine, db: db}) do
    case engine.get(db, @meta_account) do
      {:ok, <<treasury::64-big, reserves::64-big>>} ->
        {:ok, %{treasury: treasury, reserves: reserves}}

      :not_found ->
        {:ok, %{treasury: 0, reserves: 0}}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec state_cbor(t()) :: {:ok, binary()} | :not_found | {:error, term()}
  def state_cbor(%__MODULE__{engine: engine, db: db}) do
    engine.get(db, @meta_state)
  end

  @spec empty?(t()) :: {:ok, boolean()} | {:error, term()}
  def empty?(%__MODULE__{engine: engine, db: db}) do
    case engine.range_iter(db, nil, limit: 1) do
      {:ok, []} -> {:ok, true}
      {:ok, [_]} -> {:ok, false}
      {:error, reason} -> {:error, reason}
    end
  end

  @spec wipe(t(), keyword()) :: :ok | {:error, term()}
  def wipe(%__MODULE__{engine: engine, db: db}, opts \\ []) do
    preserve_import_marker? = Keyword.get(opts, :preserve_import_marker, false)

    with {:ok, keys} <- engine.range_fold(db, nil, [], fn {k, _v}, acc -> [k | acc] end, []) do
      filtered_keys =
        if preserve_import_marker? do
          Enum.reject(keys, &(&1 == @meta_import_in_progress))
        else
          keys
        end

      filtered_keys
      |> Enum.chunk_every(8_192)
      |> Enum.reduce_while(:ok, fn chunk, :ok ->
        ops = Enum.map(chunk, fn k -> {:delete, k} end)

        case engine.atomic_batch(db, ops, sync: true) do
          :ok -> {:cont, :ok}
          {:error, reason} -> {:halt, {:error, reason}}
        end
      end)
    end
  end

  @spec begin_import(t()) :: :ok | {:error, term()}
  def begin_import(%__MODULE__{engine: engine, db: db}) do
    engine.put(db, @meta_import_in_progress, <<1>>, sync: true)
  end

  @spec commit_import(t(), map()) :: :ok | {:error, term()}
  def commit_import(%__MODULE__{engine: engine, db: db}, meta) when is_map(meta) do
    extra_puts = Map.get(meta, :extra_puts, [])

    with :ok <- validate_extra_keys(extra_puts, []) do
      extra_ops = Enum.map(extra_puts, fn {k, v} -> {:put, k, v} end)

      ops =
        [{:delete, @meta_import_in_progress}, {:put, @meta_undo_seq, <<0::64-big>>}]
        |> maybe_put_tip(Map.get(meta, :tip))
        |> maybe_put_hwm(Map.get(meta, :tip))
        |> maybe_put_floor(Map.get(meta, :immutable_floor))
        |> maybe_put_u64(@meta_epoch, Map.get(meta, :epoch))
        |> maybe_put_account(Map.get(meta, :account))
        |> maybe_put_bin(@meta_state, Map.get(meta, :state_cbor))
        |> Kernel.++(extra_ops)

      engine.atomic_batch(db, ops, sync: true)
    end
  end

  @spec get_utxo(t(), binary()) :: {:ok, binary()} | :not_found | {:error, term()}
  def get_utxo(%__MODULE__{engine: engine, db: db}, tx_in) when is_binary(tx_in) do
    engine.get(db, @utxo_prefix <> tx_in)
  end

  @spec get_pool(t(), binary()) :: {:ok, binary()} | :not_found | {:error, term()}
  def get_pool(%__MODULE__{engine: engine, db: db}, pool_id) when is_binary(pool_id) do
    engine.get(db, @pool_prefix <> pool_id)
  end

  @spec get_drep(t(), binary()) :: {:ok, binary()} | :not_found | {:error, term()}
  def get_drep(%__MODULE__{engine: engine, db: db}, drep_id) when is_binary(drep_id) do
    engine.get(db, @drep_prefix <> drep_id)
  end

  @spec get_account(t(), binary()) :: {:ok, binary()} | :not_found | {:error, term()}
  def get_account(%__MODULE__{engine: engine, db: db}, cred) when is_binary(cred) do
    engine.get(db, @acct_prefix <> cred)
  end

  @spec get_stake(t(), :mark | :set | :go, binary()) ::
          {:ok, binary()} | :not_found | {:error, term()}
  def get_stake(%__MODULE__{engine: engine, db: db}, snap_name, cred) when is_binary(cred) do
    engine.get(db, @stake_prefix <> snap_tag(snap_name) <> cred)
  end

  @spec set_metadata(t(), map(), keyword()) :: :ok | {:error, term()}
  def set_metadata(%__MODULE__{engine: engine, db: db}, meta, opts \\ []) when is_map(meta) do
    sync = Keyword.get(opts, :sync, true)

    ops =
      []
      |> maybe_put_tip(Map.get(meta, :tip))
      |> maybe_put_hwm(Map.get(meta, :tip))
      |> maybe_put_floor(Map.get(meta, :immutable_floor))
      |> maybe_put_u64(@meta_epoch, Map.get(meta, :epoch))
      |> maybe_put_account(Map.get(meta, :account))
      |> maybe_put_bin(@meta_state, Map.get(meta, :state_cbor))

    engine.atomic_batch(db, ops, sync: sync)
  end

  @spec bulk_put_utxos(t(), [{binary(), binary()}], keyword()) :: :ok | {:error, term()}
  def bulk_put_utxos(%__MODULE__{engine: engine, db: db}, entries, opts \\ [])
      when is_list(entries) do
    ops = Enum.map(entries, fn {k, v} -> {:put, @utxo_prefix <> k, v} end)
    engine.atomic_batch(db, ops, opts)
  end

  @spec bulk_put_prefix(t(), binary(), [{binary(), binary()}], keyword()) ::
          :ok | {:error, term()}
  def bulk_put_prefix(%__MODULE__{engine: engine, db: db}, prefix, entries, opts \\ [])
      when is_binary(prefix) and is_list(entries) do
    ops = Enum.map(entries, fn {k, v} -> {:put, prefix <> k, v} end)
    engine.atomic_batch(db, ops, opts)
  end

  @spec apply_block(t(), tip(), map(), keyword()) :: :ok | {:error, term()}
  def apply_block(
        %__MODULE__{engine: engine, db: db, k: k} = store,
        %{slot: slot, block_no: block_no, hash: hash},
        delta,
        opts \\ []
      )
      when is_integer(slot) and is_integer(block_no) and is_binary(hash) and
             byte_size(hash) == 32 and is_map(delta) do
    sync = Keyword.get(opts, :sync, true)
    allow_missing? = Keyword.get(opts, :allow_missing_inputs, false)
    raw_utxo_deletes = Map.get(delta, :utxo_deletes, [])
    raw_utxo_inserts = Map.get(delta, :utxo_inserts, [])
    extra_puts = Map.get(delta, :extra_puts, [])
    extra_deletes = Map.get(delta, :extra_deletes, [])
    new_epoch = Map.get(delta, :epoch)

    with :ok <- validate_extra_keys(extra_puts, extra_deletes),
         {:ok, prev_tip} <- tip(store),
         {:ok, prev_epoch} <- epoch(store),
         {:ok, undo_seq} <- read_u64(engine, db, @meta_undo_seq, 0),
         {:ok, {hwm_slot, hwm_bno}} <- read_hwm(engine, db) do
      {net_deletes, net_inserts} = net_utxo_delta(raw_utxo_deletes, raw_utxo_inserts)

      with {:ok, deleted_utxos} <- fetch_existing_utxos(engine, db, net_deletes, allow_missing?) do
        overwritten_utxos =
          Enum.flat_map(net_inserts, fn {tx_in, _val} ->
            key = @utxo_prefix <> tx_in

            case engine.get(db, key) do
              {:ok, old_val} -> [{key, old_val}]
              :not_found -> []
            end
          end)

        inserted_utxo_keys =
          Enum.map(net_inserts, fn {tx_in, _val} -> @utxo_prefix <> tx_in end)

        deleted_extras =
          Enum.flat_map(extra_deletes, fn key ->
            case engine.get(db, key) do
              {:ok, val} -> [{key, val}]
              :not_found -> []
            end
          end)

        overwritten_extras =
          Enum.flat_map(extra_puts, fn {key, _val} ->
            case engine.get(db, key) do
              {:ok, old_val} -> [{key, old_val}]
              :not_found -> []
            end
          end)

        inserted_extra_keys = Enum.map(extra_puts, fn {key, _val} -> key end)

        next_seq = undo_seq + 1
        new_hwm_slot = max(hwm_slot, slot)
        new_hwm_bno = max(hwm_bno, block_no)

        undo_bin =
          encode_undo(
            prev_tip,
            %{slot: slot, block_no: block_no, hash: hash},
            prev_epoch,
            inserted_utxo_keys,
            deleted_utxos ++ overwritten_utxos
          )

        extra_restored = deleted_extras ++ overwritten_extras

        undo_extra_ops =
          if inserted_extra_keys != [] or extra_restored != [] do
            [
              {:put, undo_extra_key(next_seq),
               encode_undo_extras(inserted_extra_keys, extra_restored)}
            ]
          else
            []
          end

        del_ops =
          Enum.map(net_deletes, fn tx_in -> {:delete, @utxo_prefix <> tx_in} end) ++
            Enum.map(extra_deletes, fn key -> {:delete, key} end)

        put_ops =
          Enum.map(net_inserts, fn {tx_in, val} -> {:put, @utxo_prefix <> tx_in, val} end) ++
            Enum.map(extra_puts, fn {key, val} -> {:put, key, val} end)

        undo_keep = max(k * 2, k + 256)

        prune_ops =
          if next_seq > undo_keep do
            prune_seq = next_seq - undo_keep
            [{:delete, undo_key(prune_seq)}, {:delete, undo_extra_key(prune_seq)}]
          else
            []
          end

        meta_ops =
          [
            {:put, @meta_tip, encode_tip(slot, block_no, hash)},
            {:put, @meta_hwm, <<new_hwm_slot::64-big, new_hwm_bno::64-big>>},
            {:put, @meta_undo_seq, <<next_seq::64-big>>},
            {:put, undo_key(next_seq), undo_bin}
          ] ++
            undo_extra_ops ++
            if(is_integer(new_epoch), do: [{:put, @meta_epoch, <<new_epoch::64-big>>}], else: []) ++
            prune_ops

        engine.atomic_batch(db, del_ops ++ put_ops ++ meta_ops, sync: sync)
      end
    end
  end

  @spec rollback_one(t(), keyword()) :: {:ok, tip() | :origin} | {:error, term()}
  def rollback_one(%__MODULE__{engine: engine, db: db, k: k} = store, opts \\ []) do
    sync = Keyword.get(opts, :sync, true)

    with {:ok, current_tip} <- tip(store),
         {:ok, seq} when seq > 0 <- read_u64(engine, db, @meta_undo_seq, 0),
         {:ok, undo} <- load_full_undo(engine, db, seq),
         :ok <- verify_undo_tip_matches(current_tip, undo.cur_tip),
         {:ok, {_hwm_slot, hwm_bno}} <- read_hwm(engine, db),
         {:ok, {_floor_slot, floor_bno}} <- read_floor(engine, db),
         :ok <- check_rollback_bounds(undo.prev_tip, hwm_bno, floor_bno, k) do
      apply_undo_entry(engine, db, seq, undo, sync)
    else
      {:ok, 0} -> {:error, :no_undo_history}
      :not_found -> {:error, :rollback_exceeds_k}
      {:error, reason} -> {:error, reason}
    end
  end

  @spec rollback_steps(t(), non_neg_integer(), keyword()) ::
          {:ok, tip() | :origin} | {:error, term()}
  def rollback_steps(store, steps, opts \\ [])

  def rollback_steps(%__MODULE__{} = store, 0, _opts), do: tip(store)

  def rollback_steps(%__MODULE__{engine: engine, db: db, k: k} = store, steps, opts)
      when is_integer(steps) and steps > 0 do
    sync = Keyword.get(opts, :sync, true)

    with {:ok, current_tip} <- tip(store),
         {:ok, seq} <- read_u64(engine, db, @meta_undo_seq, 0),
         {:ok, {_hwm_slot, hwm_bno}} <- read_hwm(engine, db),
         {:ok, {_floor_slot, floor_bno}} <- read_floor(engine, db),
         {:ok, plan} <-
           plan_rollback_steps(engine, db, seq, current_tip, steps, hwm_bno, floor_bno, k, []) do
      execute_rollback_plan(engine, db, plan, sync)
    end
  end

  @spec rollback_to_hash(t(), binary(), keyword()) :: {:ok, tip()} | {:error, term()}
  def rollback_to_hash(%__MODULE__{engine: engine, db: db, k: k} = store, target_hash, opts \\ [])
      when is_binary(target_hash) and byte_size(target_hash) == 32 do
    sync = Keyword.get(opts, :sync, true)

    with {:ok, current_tip} <- tip(store) do
      case current_tip do
        %{hash: ^target_hash} ->
          {:ok, current_tip}

        :origin ->
          {:error, :target_not_found}

        _ ->
          with {:ok, seq} <- read_u64(engine, db, @meta_undo_seq, 0),
               {:ok, {_hwm_slot, hwm_bno}} <- read_hwm(engine, db),
               {:ok, {_floor_slot, floor_bno}} <- read_floor(engine, db),
               {:ok, plan} <-
                 plan_rollback_to_hash(
                   engine,
                   db,
                   seq,
                   current_tip,
                   target_hash,
                   hwm_bno,
                   floor_bno,
                   k,
                   []
                 ) do
            execute_rollback_plan(engine, db, plan, sync)
          end
      end
    end
  end

  @spec rollback_to_origin(t(), keyword()) :: {:ok, :origin} | {:error, term()}
  def rollback_to_origin(%__MODULE__{engine: engine, db: db, k: k} = store, opts \\ []) do
    sync = Keyword.get(opts, :sync, true)

    with {:ok, current_tip} <- tip(store) do
      case current_tip do
        :origin ->
          {:ok, :origin}

        _ ->
          with {:ok, seq} <- read_u64(engine, db, @meta_undo_seq, 0),
               {:ok, {_hwm_slot, hwm_bno}} <- read_hwm(engine, db),
               {:ok, {_floor_slot, floor_bno}} <- read_floor(engine, db),
               {:ok, plan} <-
                 plan_rollback_to_origin(
                   engine,
                   db,
                   seq,
                   current_tip,
                   hwm_bno,
                   floor_bno,
                   k,
                   []
                 ) do
            execute_rollback_plan(engine, db, plan, sync)
          end
      end
    end
  end

  @spec checkpoint(t(), String.t()) :: :ok | {:error, term()}
  def checkpoint(%__MODULE__{engine: engine, db: db}, dest_path) when is_binary(dest_path) do
    engine.checkpoint(db, dest_path)
  end

  @spec utxo_count(t()) :: {:ok, non_neg_integer()} | {:error, term()}
  def utxo_count(%__MODULE__{engine: engine, db: db}) do
    engine.range_fold(db, nil, 0, fn _kv, acc -> acc + 1 end, prefix: @utxo_prefix)
  end

  @spec utxo_set_hash(t()) :: {:ok, {binary(), non_neg_integer()}} | {:error, term()}
  def utxo_set_hash(%__MODULE__{engine: engine, db: db}) do
    with {:ok, snap} <- engine.snapshot(db) do
      try do
        init = {utxo_hash_init(), [], 0, 0}

        with {:ok, {acc_hash, buf, _buf_len, total}} <-
               engine.snapshot_range_fold(
                 db,
                 snap,
                 nil,
                 init,
                 fn {<<"utxo:", tx_in::binary>>, tx_out}, {h, b, blen, cnt} ->
                   utxo_hash_step(tx_in, tx_out, {h, b, blen, cnt})
                 end,
                 prefix: @utxo_prefix
               ) do
          {:ok, {utxo_hash_finalize(acc_hash, buf), total}}
        end
      after
        engine.release_snapshot(snap)
      end
    end
  end

  @spec utxo_hash_init() :: binary()
  def utxo_hash_init, do: Crypto.blake2b_256("TONIC-UTXO-V2")

  @spec utxo_hash_step(
          binary(),
          binary(),
          {binary(), iodata(), non_neg_integer(), non_neg_integer()}
        ) :: {binary(), iodata(), non_neg_integer(), non_neg_integer()}
  def utxo_hash_step(tx_in, tx_out, {acc_hash, buf, buf_len, total}) do
    rec = <<byte_size(tx_in)::32-big, tx_in::binary, byte_size(tx_out)::32-big, tx_out::binary>>
    next_buf = [rec | buf]
    next_len = buf_len + 1

    if next_len >= @hash_batch_size do
      next_hash = flush_hash_batch(acc_hash, next_buf)
      {next_hash, [], 0, total + 1}
    else
      {acc_hash, next_buf, next_len, total + 1}
    end
  end

  @spec utxo_hash_finalize(binary(), iodata()) :: binary()
  def utxo_hash_finalize(acc_hash, []), do: acc_hash
  def utxo_hash_finalize(acc_hash, buf), do: flush_hash_batch(acc_hash, buf)

  defp flush_hash_batch(acc_hash, rev_buf) do
    Crypto.blake2b_256(IO.iodata_to_binary([acc_hash | Enum.reverse(rev_buf)]))
  end

  defp validate_extra_keys(puts, deletes) do
    keys = Enum.map(puts, &elem(&1, 0)) ++ deletes

    Enum.reduce_while(keys, :ok, fn key, :ok ->
      cond do
        not is_binary(key) ->
          {:halt, {:error, :invalid_extra_key}}

        String.starts_with?(key, "meta:") or String.starts_with?(key, @undo_prefix) or
          String.starts_with?(key, @undo_extra_prefix) or
            String.starts_with?(key, @utxo_prefix) ->
          {:halt, {:error, {:reserved_key_prefix, key}}}

        true ->
          {:cont, :ok}
      end
    end)
  end

  defp net_utxo_delta(deletes, inserts) do
    delete_set = MapSet.new(deletes)
    insert_map = Map.new(inserts)
    same_block_spent = MapSet.intersection(delete_set, MapSet.new(Map.keys(insert_map)))

    net_deletes =
      deletes
      |> Enum.uniq()
      |> Enum.reject(&MapSet.member?(same_block_spent, &1))

    net_inserts =
      inserts
      |> Enum.reject(fn {k, _v} -> MapSet.member?(same_block_spent, k) end)

    {net_deletes, net_inserts}
  end

  defp fetch_existing_utxos(engine, db, tx_ins, allow_missing?) do
    Enum.reduce_while(tx_ins, {:ok, []}, fn tx_in, {:ok, acc} ->
      key = @utxo_prefix <> tx_in

      case engine.get(db, key) do
        {:ok, val} ->
          {:cont, {:ok, [{key, val} | acc]}}

        :not_found when allow_missing? ->
          {:cont, {:ok, acc}}

        :not_found ->
          {:halt, {:error, {:missing_input, tx_in}}}

        {:error, reason} ->
          {:halt, {:error, reason}}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      err -> err
    end
  end

  defp verify_undo_tip_matches(current_tip, undo_cur_tip) when current_tip == undo_cur_tip,
    do: :ok

  defp verify_undo_tip_matches(current_tip, undo_cur_tip) do
    {:error, {:undo_tip_mismatch, current_tip, undo_cur_tip}}
  end

  defp plan_rollback_steps(_engine, _db, _seq, _cur_tip, 0, _hwm, _floor, _k, acc) do
    {:ok, Enum.reverse(acc)}
  end

  defp plan_rollback_steps(_engine, _db, 0, _cur_tip, _steps, _hwm, _floor, _k, _acc) do
    {:error, :no_undo_history}
  end

  defp plan_rollback_steps(engine, db, seq, cur_tip, steps, hwm_bno, floor_bno, k, acc) do
    with {:ok, undo} <- load_full_undo(engine, db, seq),
         :ok <- verify_undo_tip_matches(cur_tip, undo.cur_tip),
         :ok <- check_rollback_bounds(undo.prev_tip, hwm_bno, floor_bno, k) do
      plan_rollback_steps(
        engine,
        db,
        seq - 1,
        undo.prev_tip,
        steps - 1,
        hwm_bno,
        floor_bno,
        k,
        [{seq, undo} | acc]
      )
    else
      :not_found -> {:error, :rollback_exceeds_k}
      {:error, reason} -> {:error, reason}
    end
  end

  defp plan_rollback_to_hash(_engine, _db, 0, _cur_tip, _target_hash, _hwm, _floor, _k, _acc) do
    {:error, :target_not_found}
  end

  defp plan_rollback_to_hash(engine, db, seq, cur_tip, target_hash, hwm_bno, floor_bno, k, acc) do
    with {:ok, undo} <- load_full_undo(engine, db, seq),
         :ok <- verify_undo_tip_matches(cur_tip, undo.cur_tip),
         :ok <- check_rollback_bounds(undo.prev_tip, hwm_bno, floor_bno, k) do
      next_acc = [{seq, undo} | acc]

      case undo.prev_tip do
        %{hash: ^target_hash} ->
          {:ok, Enum.reverse(next_acc)}

        :origin ->
          {:error, :target_not_found}

        prev ->
          plan_rollback_to_hash(
            engine,
            db,
            seq - 1,
            prev,
            target_hash,
            hwm_bno,
            floor_bno,
            k,
            next_acc
          )
      end
    else
      :not_found -> {:error, :target_not_found}
      {:error, reason} -> {:error, reason}
    end
  end

  defp plan_rollback_to_origin(_engine, _db, 0, _cur_tip, _hwm, _floor, _k, _acc) do
    {:error, :no_undo_history}
  end

  defp plan_rollback_to_origin(engine, db, seq, cur_tip, hwm_bno, floor_bno, k, acc) do
    with {:ok, undo} <- load_full_undo(engine, db, seq),
         :ok <- verify_undo_tip_matches(cur_tip, undo.cur_tip),
         :ok <- check_rollback_bounds(undo.prev_tip, hwm_bno, floor_bno, k) do
      next_acc = [{seq, undo} | acc]

      case undo.prev_tip do
        :origin ->
          {:ok, Enum.reverse(next_acc)}

        prev ->
          plan_rollback_to_origin(
            engine,
            db,
            seq - 1,
            prev,
            hwm_bno,
            floor_bno,
            k,
            next_acc
          )
      end
    else
      :not_found -> {:error, :rollback_exceeds_k}
      {:error, reason} -> {:error, reason}
    end
  end

  @spec read_undo_overlay(t(), tip() | :origin) ::
          {:ok, %{deleted: MapSet.t(binary()), restored: %{optional(binary()) => binary()}}}
          | {:error, :point_too_old | term()}
  def read_undo_overlay(%__MODULE__{engine: engine, db: db} = store, target_tip) do
    with {:ok, current_tip} <- tip(store) do
      if current_tip == target_tip do
        {:ok, %{deleted: MapSet.new(), restored: %{}}}
      else
        case current_tip do
          :origin ->
            {:error, :point_too_old}

          _ ->
            with {:ok, seq} <- read_u64(engine, db, @meta_undo_seq, 0) do
              walk_undo_overlay(
                engine,
                db,
                seq,
                current_tip,
                target_tip,
                MapSet.new(),
                %{}
              )
            end
        end
      end
    end
  end

  defp walk_undo_overlay(_engine, _db, 0, _cur_tip, _target_tip, _deleted, _restored) do
    {:error, :point_too_old}
  end

  defp walk_undo_overlay(engine, db, seq, cur_tip, target_tip, deleted, restored) do
    with {:ok, undo_bin} <- engine.get(db, undo_key(seq)),
         {:ok, undo} <- decode_undo_utxo_only(undo_bin),
         :ok <- verify_undo_tip_matches(cur_tip, undo.cur_tip) do
      utxo_restore_keys = MapSet.new(undo.restored_utxos, &elem(&1, 0))

      {deleted2, restored2} =
        Enum.reduce(undo.inserted_utxo_keys, {deleted, restored}, fn raw_k, {d_acc, r_acc} ->
          if MapSet.member?(utxo_restore_keys, raw_k) do
            {d_acc, r_acc}
          else
            {MapSet.put(d_acc, raw_k), Map.delete(r_acc, raw_k)}
          end
        end)

      {deleted3, restored3} =
        Enum.reduce(undo.restored_utxos, {deleted2, restored2}, fn {raw_k, v}, {d_acc, r_acc} ->
          {MapSet.delete(d_acc, raw_k), Map.put(r_acc, raw_k, v)}
        end)

      cond do
        undo.prev_tip == target_tip ->
          {:ok, %{deleted: deleted3, restored: restored3}}

        undo.prev_tip == :origin ->
          {:error, :point_too_old}

        true ->
          walk_undo_overlay(
            engine,
            db,
            seq - 1,
            undo.prev_tip,
            target_tip,
            deleted3,
            restored3
          )
      end
    else
      :not_found -> {:error, :point_too_old}
      {:error, reason} -> {:error, reason}
    end
  end

  defp execute_rollback_plan(_engine, _db, [], _sync), do: {:ok, :origin}

  defp execute_rollback_plan(engine, db, plan, sync) do
    utxo_ops_map =
      Enum.reduce(plan, %{}, fn {_seq, undo}, acc ->
        restore_map = Map.new(undo.restored)

        acc1 =
          undo.inserted_keys
          |> Enum.reject(&Map.has_key?(restore_map, &1))
          |> Enum.reduce(acc, fn key, m -> Map.put(m, key, :delete) end)

        Enum.reduce(undo.restored, acc1, fn {key, val}, m -> Map.put(m, key, {:put, val}) end)
      end)

    utxo_ops =
      Enum.map(utxo_ops_map, fn
        {key, :delete} -> {:delete, key}
        {key, {:put, val}} -> {:put, key, val}
      end)

    undo_deletes =
      Enum.flat_map(plan, fn {seq, _undo} ->
        [{:delete, undo_key(seq)}, {:delete, undo_extra_key(seq)}]
      end)

    {last_seq, last_undo} = List.last(plan)

    tip_op =
      case last_undo.prev_tip do
        :origin -> {:delete, @meta_tip}
        %{slot: s, block_no: b, hash: h} -> {:put, @meta_tip, encode_tip(s, b, h)}
      end

    meta_ops = [
      tip_op,
      {:put, @meta_epoch, <<last_undo.prev_epoch::64-big>>},
      {:put, @meta_undo_seq, <<last_seq - 1::64-big>>}
    ]

    with :ok <- engine.atomic_batch(db, utxo_ops ++ undo_deletes ++ meta_ops, sync: sync) do
      {:ok, last_undo.prev_tip}
    end
  end

  defp apply_undo_entry(engine, db, seq, undo, sync) do
    restore_map = Map.new(undo.restored)

    delete_ops =
      undo.inserted_keys
      |> Enum.reject(&Map.has_key?(restore_map, &1))
      |> Enum.map(fn key -> {:delete, key} end)

    restore_ops = Enum.map(undo.restored, fn {key, val} -> {:put, key, val} end)

    tip_op =
      case undo.prev_tip do
        :origin -> {:delete, @meta_tip}
        %{slot: s, block_no: b, hash: h} -> {:put, @meta_tip, encode_tip(s, b, h)}
      end

    meta_ops = [
      tip_op,
      {:put, @meta_epoch, <<undo.prev_epoch::64-big>>},
      {:put, @meta_undo_seq, <<seq - 1::64-big>>},
      {:delete, undo_key(seq)},
      {:delete, undo_extra_key(seq)}
    ]

    with :ok <- engine.atomic_batch(db, delete_ops ++ restore_ops ++ meta_ops, sync: sync) do
      {:ok, undo.prev_tip}
    end
  end

  defp check_rollback_bounds(:origin, hwm_bno, floor_bno, k) do
    cond do
      floor_bno > 0 -> {:error, :rollback_past_immutable_floor}
      hwm_bno > k -> {:error, :rollback_exceeds_k}
      true -> :ok
    end
  end

  defp check_rollback_bounds(%{block_no: target_bno}, hwm_bno, floor_bno, k) do
    cond do
      target_bno < floor_bno -> {:error, :rollback_past_immutable_floor}
      hwm_bno - target_bno > k -> {:error, :rollback_exceeds_k}
      true -> :ok
    end
  end

  defp read_u64(engine, db, key, default) do
    case engine.get(db, key) do
      {:ok, <<val::64-big>>} -> {:ok, val}
      :not_found -> {:ok, default}
      {:error, reason} -> {:error, reason}
    end
  end

  defp read_hwm(engine, db) do
    case engine.get(db, @meta_hwm) do
      {:ok, <<slot::64-big, bno::64-big>>} -> {:ok, {slot, bno}}
      :not_found -> {:ok, {0, 0}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp read_floor(engine, db) do
    case engine.get(db, @meta_floor) do
      {:ok, <<slot::64-big, bno::64-big>>} -> {:ok, {slot, bno}}
      :not_found -> {:ok, {0, 0}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp undo_key(seq), do: <<@undo_prefix, seq::64-big>>
  defp undo_extra_key(seq), do: <<@undo_extra_prefix, seq::64-big>>

  defp load_full_undo(engine, db, seq) do
    with {:ok, undo_bin} <- engine.get(db, undo_key(seq)),
         {:ok, undo} <- decode_undo(undo_bin) do
      case engine.get(db, undo_extra_key(seq)) do
        :not_found ->
          {:ok, undo}

        {:ok, extra_bin} ->
          with {:ok, ex_ins, ex_res} <- decode_undo_extras(extra_bin) do
            {:ok,
             %{
               undo
               | inserted_keys: undo.inserted_keys ++ ex_ins,
                 restored: undo.restored ++ ex_res
             }}
          end

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp encode_undo_extras(inserted_keys, restored) do
    ins_bin = Enum.map(inserted_keys, fn k -> <<byte_size(k)::32-big, k::binary>> end)

    res_bin =
      Enum.map(restored, fn {k, v} ->
        <<byte_size(k)::32-big, k::binary, byte_size(v)::32-big, v::binary>>
      end)

    IO.iodata_to_binary([
      <<length(inserted_keys)::32-big>>,
      ins_bin,
      <<length(restored)::32-big>>,
      res_bin
    ])
  end

  defp decode_undo_extras(<<ins_count::32-big, rest::binary>>) do
    with {:ok, inserted_keys, rest2} <- decode_keys(rest, ins_count, []),
         <<res_count::32-big, rest3::binary>> <- rest2,
         {:ok, restored, <<>>} <- decode_kvs(rest3, res_count, []) do
      {:ok, inserted_keys, restored}
    else
      _ -> {:error, :corrupt_undo_extra_entry}
    end
  end

  defp decode_undo_extras(_), do: {:error, :corrupt_undo_extra_entry}

  defp decode_undo_utxo_only(
         <<prev_tag::8, ps::64-big, pb::64-big, ph::binary-size(32), cs::64-big, cb::64-big,
           ch::binary-size(32), _prev_epoch::64-big, ins_count::32-big, rest::binary>>
       ) do
    prev_tip =
      if prev_tag == 0 do
        :origin
      else
        %{slot: ps, block_no: pb, hash: ph}
      end

    with {:ok, inserted_utxo_keys, rest2} <- decode_utxo_keys(rest, ins_count, []),
         <<res_count::32-big, rest3::binary>> <- rest2,
         {:ok, restored_utxos, <<>>} <- decode_utxo_kvs(rest3, res_count, []) do
      {:ok,
       %{
         prev_tip: prev_tip,
         cur_tip: %{slot: cs, block_no: cb, hash: ch},
         inserted_utxo_keys: inserted_utxo_keys,
         restored_utxos: restored_utxos
       }}
    else
      _ -> {:error, :corrupt_undo_entry}
    end
  end

  defp decode_undo_utxo_only(_), do: {:error, :corrupt_undo_entry}

  defp decode_utxo_keys(rest, 0, acc), do: {:ok, Enum.reverse(acc), rest}

  defp decode_utxo_keys(<<len::32-big, k::binary-size(len), rest::binary>>, n, acc) do
    next_acc =
      case k do
        <<@utxo_prefix, raw_k::binary>> -> [:binary.copy(raw_k) | acc]
        _ -> acc
      end

    decode_utxo_keys(rest, n - 1, next_acc)
  end

  defp decode_utxo_keys(_, _, _), do: {:error, :truncated_keys}

  defp decode_utxo_kvs(rest, 0, acc), do: {:ok, Enum.reverse(acc), rest}

  defp decode_utxo_kvs(
         <<klen::32-big, k::binary-size(klen), vlen::32-big, rest_v::binary>>,
         n,
         acc
       )
       when byte_size(rest_v) >= vlen do
    case k do
      <<@utxo_prefix, raw_k::binary>> ->
        <<v::binary-size(vlen), next::binary>> = rest_v
        decode_utxo_kvs(next, n - 1, [{:binary.copy(raw_k), :binary.copy(v)} | acc])

      _ ->
        <<_skip::binary-size(vlen), next::binary>> = rest_v
        decode_utxo_kvs(next, n - 1, acc)
    end
  end

  defp decode_utxo_kvs(_, _, _), do: {:error, :truncated_kvs}

  defp encode_tip(slot, block_no, hash) do
    <<slot::64-big, block_no::64-big, hash::binary-size(32)>>
  end

  defp encode_undo(prev_tip, cur_tip, prev_epoch, inserted_keys, restored) do
    prev_bin =
      case prev_tip do
        :origin -> <<0::8, 0::64-big, 0::64-big, @zero_hash::binary>>
        %{slot: s, block_no: b, hash: h} -> <<1::8, s::64-big, b::64-big, h::binary-size(32)>>
      end

    cur_bin = <<cur_tip.slot::64-big, cur_tip.block_no::64-big, cur_tip.hash::binary-size(32)>>

    ins_bin =
      Enum.map(inserted_keys, fn k -> <<byte_size(k)::32-big, k::binary>> end)

    res_bin =
      Enum.map(restored, fn {k, v} ->
        <<byte_size(k)::32-big, k::binary, byte_size(v)::32-big, v::binary>>
      end)

    IO.iodata_to_binary([
      prev_bin,
      cur_bin,
      <<prev_epoch::64-big, length(inserted_keys)::32-big>>,
      ins_bin,
      <<length(restored)::32-big>>,
      res_bin
    ])
  end

  defp decode_undo(
         <<prev_tag::8, ps::64-big, pb::64-big, ph::binary-size(32), cs::64-big, cb::64-big,
           ch::binary-size(32), prev_epoch::64-big, ins_count::32-big, rest::binary>>
       ) do
    prev_tip =
      if prev_tag == 0 do
        :origin
      else
        %{slot: ps, block_no: pb, hash: ph}
      end

    with {:ok, inserted_keys, rest2} <- decode_keys(rest, ins_count, []),
         <<res_count::32-big, rest3::binary>> <- rest2,
         {:ok, restored, <<>>} <- decode_kvs(rest3, res_count, []) do
      {:ok,
       %{
         prev_tip: prev_tip,
         cur_tip: %{slot: cs, block_no: cb, hash: ch},
         prev_epoch: prev_epoch,
         inserted_keys: inserted_keys,
         restored: restored
       }}
    else
      _ -> {:error, :corrupt_undo_entry}
    end
  end

  defp decode_undo(_), do: {:error, :corrupt_undo_entry}

  defp decode_keys(rest, 0, acc), do: {:ok, Enum.reverse(acc), rest}

  defp decode_keys(<<len::32-big, k::binary-size(len), rest::binary>>, n, acc) do
    decode_keys(rest, n - 1, [k | acc])
  end

  defp decode_keys(_, _, _), do: {:error, :truncated_keys}

  defp decode_kvs(rest, 0, acc), do: {:ok, Enum.reverse(acc), rest}

  defp decode_kvs(
         <<klen::32-big, k::binary-size(klen), vlen::32-big, v::binary-size(vlen), rest::binary>>,
         n,
         acc
       ) do
    decode_kvs(rest, n - 1, [{k, v} | acc])
  end

  defp decode_kvs(_, _, _), do: {:error, :truncated_kvs}

  defp maybe_put_tip(ops, nil), do: ops

  defp maybe_put_tip(ops, %{slot: s, block_no: b, hash: h}) do
    [{:put, @meta_tip, encode_tip(s, b, h)} | ops]
  end

  defp maybe_put_hwm(ops, nil), do: ops

  defp maybe_put_hwm(ops, %{slot: s, block_no: b}) do
    [{:put, @meta_hwm, <<s::64-big, b::64-big>>} | ops]
  end

  defp maybe_put_floor(ops, nil), do: ops

  defp maybe_put_floor(ops, %{slot: s, block_no: b}) do
    [{:put, @meta_floor, <<s::64-big, b::64-big>>} | ops]
  end

  defp maybe_put_u64(ops, _key, nil), do: ops
  defp maybe_put_u64(ops, key, val), do: [{:put, key, <<val::64-big>>} | ops]

  defp maybe_put_account(ops, nil), do: ops

  defp maybe_put_account(ops, %{treasury: t, reserves: r}) do
    [{:put, @meta_account, <<t::64-big, r::64-big>>} | ops]
  end

  defp maybe_put_bin(ops, _key, nil), do: ops
  defp maybe_put_bin(ops, key, bin) when is_binary(bin), do: [{:put, key, bin} | ops]

  defp snap_tag(:mark), do: "mark"
  defp snap_tag(:set), do: "set_"
  defp snap_tag(:go), do: "go__"
end
