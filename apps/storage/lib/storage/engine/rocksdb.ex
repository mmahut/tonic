defmodule Storage.Engine.RocksDB do
  @behaviour Storage.Engine

  @impl Storage.Engine
  def open(path, opts \\ []) when is_binary(path) and is_list(opts) do
    File.mkdir_p!(Path.dirname(path))

    rocks_opts =
      [
        create_if_missing: Keyword.get(opts, :create_if_missing, true),
        paranoid_checks: Keyword.get(opts, :paranoid_checks, true)
      ] ++ maybe_opt(:max_open_files, Keyword.get(opts, :max_open_files))

    case :rocksdb.open(String.to_charlist(path), rocks_opts) do
      {:ok, handle} -> {:ok, handle}
      {:error, reason} -> {:error, reason}
    end
  end

  @impl Storage.Engine
  def close(db) do
    :rocksdb.close(db)
  end

  @impl Storage.Engine
  def get(db, key) when is_binary(key) do
    case :rocksdb.get(db, key, []) do
      {:ok, val} -> {:ok, val}
      :not_found -> :not_found
      {:error, reason} -> {:error, reason}
    end
  end

  @impl Storage.Engine
  def put(db, key, value, opts \\ []) when is_binary(key) and is_binary(value) do
    :rocksdb.put(db, key, value, write_opts(opts))
  end

  @impl Storage.Engine
  def delete(db, key, opts \\ []) when is_binary(key) do
    :rocksdb.delete(db, key, write_opts(opts))
  end

  @impl Storage.Engine
  def atomic_batch(db, ops, opts \\ []) when is_list(ops) do
    with {:ok, batch} <- :rocksdb.batch() do
      try do
        Enum.each(ops, fn
          {:put, k, v} when is_binary(k) and is_binary(v) -> :ok = :rocksdb.batch_put(batch, k, v)
          {:delete, k} when is_binary(k) -> :ok = :rocksdb.batch_delete(batch, k)
        end)

        :rocksdb.write_batch(db, batch, write_opts(opts))
      after
        :rocksdb.release_batch(batch)
      end
    end
  end

  @impl Storage.Engine
  def range_iter(db, start_key, opts \\ []) when is_list(opts) do
    with {:ok, rev} <- fold_iterate(db, [], start_key, [], fn kv, acc -> [kv | acc] end, opts) do
      {:ok, Enum.reverse(rev)}
    end
  end

  @impl Storage.Engine
  def range_fold(db, start_key, acc, fun, opts \\ [])
      when is_function(fun, 2) and is_list(opts) do
    fold_iterate(db, [], start_key, acc, fun, opts)
  end

  @impl Storage.Engine
  def snapshot(db) do
    :rocksdb.snapshot(db)
  end

  @impl Storage.Engine
  def snapshot_get(db, snap, key) when is_binary(key) do
    case :rocksdb.get(db, key, snapshot: snap) do
      {:ok, val} -> {:ok, val}
      :not_found -> :not_found
      {:error, reason} -> {:error, reason}
    end
  end

  @impl Storage.Engine
  def snapshot_range_iter(db, snap, start_key, opts \\ []) when is_list(opts) do
    with {:ok, rev} <-
           fold_iterate(db, [snapshot: snap], start_key, [], fn kv, acc -> [kv | acc] end, opts) do
      {:ok, Enum.reverse(rev)}
    end
  end

  @impl Storage.Engine
  def snapshot_range_fold(db, snap, start_key, acc, fun, opts \\ [])
      when is_function(fun, 2) and is_list(opts) do
    fold_iterate(db, [snapshot: snap], start_key, acc, fun, opts)
  end

  @impl Storage.Engine
  def release_snapshot(snap) do
    :rocksdb.release_snapshot(snap)
  end

  @impl Storage.Engine
  def checkpoint(db, dest_path) when is_binary(dest_path) do
    File.mkdir_p!(Path.dirname(dest_path))
    :rocksdb.checkpoint(db, String.to_charlist(dest_path))
  end

  defp fold_iterate(db, read_opts, start_key, acc, fun, opts) do
    prefix = Keyword.get(opts, :prefix)
    end_key = Keyword.get(opts, :end_key)
    limit = Keyword.get(opts, :limit)
    seek_key = compute_seek_key(start_key, prefix)

    with {:ok, iter} <- :rocksdb.iterator(db, read_opts) do
      try do
        first_action = if is_binary(seek_key), do: {:seek, seek_key}, else: :first

        fold_iter(
          iter,
          :rocksdb.iterator_move(iter, first_action),
          prefix,
          end_key,
          limit,
          acc,
          fun
        )
      after
        :rocksdb.iterator_close(iter)
        _ = db
      end
    end
  end

  defp compute_seek_key(nil, prefix), do: prefix
  defp compute_seek_key(start_key, nil), do: start_key

  defp compute_seek_key(start_key, prefix) when is_binary(start_key) and is_binary(prefix) do
    if start_key >= prefix, do: start_key, else: prefix
  end

  defp fold_iter(_iter, {:error, :invalid_iterator}, _prefix, _end_key, _limit, acc, _fun) do
    {:ok, acc}
  end

  defp fold_iter(_iter, {:error, reason}, _prefix, _end_key, _limit, _acc, _fun) do
    {:error, {:iterator_error, reason}}
  end

  defp fold_iter(_iter, _res, _prefix, _end_key, 0, acc, _fun), do: {:ok, acc}

  defp fold_iter(iter, {:ok, k, v}, prefix, end_key, limit, acc, fun) do
    cond do
      is_binary(prefix) and not String.starts_with?(k, prefix) ->
        {:ok, acc}

      is_binary(end_key) and k >= end_key ->
        {:ok, acc}

      true ->
        next_limit = if is_integer(limit), do: limit - 1, else: nil
        next_acc = fun.({k, v}, acc)

        fold_iter(
          iter,
          :rocksdb.iterator_move(iter, :next),
          prefix,
          end_key,
          next_limit,
          next_acc,
          fun
        )
    end
  end

  defp write_opts(opts) do
    if Keyword.get(opts, :sync, false), do: [sync: true], else: []
  end

  defp maybe_opt(_k, nil), do: []
  defp maybe_opt(k, v), do: [{k, v}]
end
