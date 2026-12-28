defmodule Storage.LeiosStore do
  @eb_prefix "eb:"
  @tx_prefix "etx:"
  @ann_prefix "ann:"
  @seen_prefix "seen:"
  @seen_slot_prefix "seen_slot:"

  defstruct [:engine, :db, :path]

  @type t :: %__MODULE__{
          engine: module(),
          db: Storage.Engine.db(),
          path: String.t()
        }

  @spec open(String.t(), keyword()) :: {:ok, t()} | {:error, term()}
  def open(path, opts \\ []) when is_binary(path) and is_list(opts) do
    engine = Keyword.get(opts, :engine, Storage.Engine.RocksDB)
    engine_opts = Keyword.get(opts, :engine_opts, [])

    with {:ok, db} <- engine.open(path, engine_opts) do
      {:ok, %__MODULE__{engine: engine, db: db, path: path}}
    end
  end

  @spec close(t()) :: :ok | {:error, term()}
  def close(%__MODULE__{engine: engine, db: db}), do: engine.close(db)

  @spec put_eb(t(), binary(), map()) :: :ok | {:error, term()}
  def put_eb(%__MODULE__{engine: engine, db: db}, eb_hash, metadata)
      when is_binary(eb_hash) and byte_size(eb_hash) == 32 and is_map(metadata) do
    engine.put(db, @eb_prefix <> eb_hash, :erlang.term_to_binary(metadata), sync: false)
  end

  @spec get_eb(t(), binary()) :: {:ok, map()} | :not_found | {:error, term()}
  def get_eb(%__MODULE__{engine: engine, db: db}, eb_hash)
      when is_binary(eb_hash) and byte_size(eb_hash) == 32 do
    case engine.get(db, @eb_prefix <> eb_hash) do
      {:ok, bin} -> {:ok, :erlang.binary_to_term(bin, [:safe])}
      other -> other
    end
  end

  @spec has_eb?(t(), binary()) :: boolean()
  def has_eb?(%__MODULE__{} = store, eb_hash)
      when is_binary(eb_hash) and byte_size(eb_hash) == 32 do
    case get_eb(store, eb_hash) do
      {:ok, _} -> true
      _ -> false
    end
  end

  @spec put_tx(t(), binary(), binary()) :: :ok | {:error, term()}
  def put_tx(%__MODULE__{engine: engine, db: db}, tx_hash, raw_tx)
      when is_binary(tx_hash) and byte_size(tx_hash) == 32 and is_binary(raw_tx) do
    engine.put(db, @tx_prefix <> tx_hash, raw_tx, sync: false)
  end

  @spec put_txs(t(), [{binary(), binary()}]) :: :ok | {:error, term()}
  def put_txs(%__MODULE__{}, []), do: :ok

  def put_txs(%__MODULE__{engine: engine, db: db}, pairs) when is_list(pairs) do
    ops =
      Enum.map(pairs, fn {tx_hash, raw_tx} ->
        {:put, @tx_prefix <> tx_hash, raw_tx}
      end)

    engine.atomic_batch(db, ops, sync: false)
  end

  @spec get_tx(t(), binary()) :: {:ok, binary()} | :not_found | {:error, term()}
  def get_tx(%__MODULE__{engine: engine, db: db}, tx_hash)
      when is_binary(tx_hash) and byte_size(tx_hash) == 32 do
    engine.get(db, @tx_prefix <> tx_hash)
  end

  @spec has_tx?(t(), binary()) :: boolean()
  def has_tx?(%__MODULE__{} = store, tx_hash)
      when is_binary(tx_hash) and byte_size(tx_hash) == 32 do
    case get_tx(store, tx_hash) do
      {:ok, _} -> true
      _ -> false
    end
  end

  @spec put_announcement(t(), binary(), map()) :: :ok | {:error, term()}
  def put_announcement(%__MODULE__{engine: engine, db: db}, rb_hash, announcement)
      when is_binary(rb_hash) and byte_size(rb_hash) == 32 and is_map(announcement) do
    engine.put(db, @ann_prefix <> rb_hash, :erlang.term_to_binary(announcement), sync: false)
  end

  @spec get_announcement(t(), binary()) :: {:ok, map()} | :not_found | {:error, term()}
  def get_announcement(%__MODULE__{engine: engine, db: db}, rb_hash)
      when is_binary(rb_hash) and byte_size(rb_hash) == 32 do
    case engine.get(db, @ann_prefix <> rb_hash) do
      {:ok, bin} -> {:ok, :erlang.binary_to_term(bin, [:safe])}
      other -> other
    end
  end

  @spec mark_seen_txs(t(), non_neg_integer(), [binary()]) :: :ok | {:error, term()}
  def mark_seen_txs(%__MODULE__{}, _slot, []), do: :ok

  def mark_seen_txs(%__MODULE__{engine: engine, db: db}, slot, tx_hashes)
      when is_integer(slot) and slot >= 0 and is_list(tx_hashes) do
    slot_bin = <<slot::64-big>>

    ops =
      Enum.flat_map(tx_hashes, fn tx_hash ->
        [
          {:put, @seen_prefix <> tx_hash, slot_bin},
          {:put, @seen_slot_prefix <> slot_bin <> tx_hash, <<1>>}
        ]
      end)

    engine.atomic_batch(db, ops, sync: false)
  end

  @spec seen_tx?(t(), binary()) :: boolean()
  def seen_tx?(%__MODULE__{engine: engine, db: db}, tx_hash)
      when is_binary(tx_hash) and byte_size(tx_hash) == 32 do
    case engine.get(db, @seen_prefix <> tx_hash) do
      {:ok, _} -> true
      _ -> false
    end
  end

  @spec seen_before_slot?(t(), binary(), non_neg_integer()) :: boolean()
  def seen_before_slot?(%__MODULE__{engine: engine, db: db}, tx_hash, slot)
      when is_binary(tx_hash) and byte_size(tx_hash) == 32 and is_integer(slot) and slot >= 0 do
    case engine.get(db, @seen_prefix <> tx_hash) do
      {:ok, <<seen_slot::64-big>>} -> seen_slot < slot
      _ -> false
    end
  end

  @spec rollback_seen(t(), non_neg_integer()) :: :ok | {:error, term()}
  def rollback_seen(%__MODULE__{engine: engine, db: db}, rollback_slot)
      when is_integer(rollback_slot) and rollback_slot >= 0 do
    start_key = @seen_slot_prefix <> <<rollback_slot + 1::64-big>>

    with {:ok, entries} <-
           engine.range_iter(db, start_key, prefix: @seen_slot_prefix, limit: 1_000_000) do
      if entries == [] do
        :ok
      else
        ops =
          Enum.flat_map(entries, fn {slot_key, _val} ->
            <<_prefix::binary-size(10), _slot::64-big, tx_hash::binary-size(32)>> = slot_key
            [{:delete, slot_key}, {:delete, @seen_prefix <> tx_hash}]
          end)

        engine.atomic_batch(db, ops, sync: false)
      end
    end
  end
end
