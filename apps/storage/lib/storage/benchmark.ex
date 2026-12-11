defmodule Storage.Benchmark do
  alias Storage.{CrashWorker, Immutable, LedgerStore, Volatile}

  @spec run(keyword()) :: {:ok, map()} | {:error, term()}
  def run(opts \\ []) when is_list(opts) do
    engine = Keyword.get(opts, :engine, Storage.Engine.RocksDB)
    k = Keyword.get(opts, :k, 2_160)
    apply_blocks = Keyword.get(opts, :apply_blocks, max(k, 2_500))
    lookup_count = Keyword.get(opts, :lookup_count, 10_000)
    oracle_imm_dir = Keyword.get(opts, :oracle_immutable_dir, default_oracle_immutable_dir())

    base_dir =
      Keyword.get_lazy(opts, :dir, fn ->
        Path.join(
          System.tmp_dir!(),
          "tonic_bench_#{System.unique_integer([:positive, :monotonic])}"
        )
      end)

    cleanup? = not Keyword.has_key?(opts, :dir)
    File.mkdir_p!(base_dir)

    try do
      {source_label, block_profiles} = load_block_profiles(oracle_imm_dir, apply_blocks)

      db_dir = Path.join(base_dir, "ledger_nosync")
      {:ok, store} = LedgerStore.open(db_dir, engine: engine, k: k)

      {apply_us, live_keys} =
        :timer.tc(fn ->
          seed_and_apply_blocks(store, block_profiles, false)
        end)

      blocks_per_sec = Float.round(apply_blocks / max(apply_us / 1_000_000.0, 0.000001), 2)

      sync_sample_count = min(apply_blocks, 250)
      sync_dir = Path.join(base_dir, "ledger_sync")
      {:ok, sync_store} = LedgerStore.open(sync_dir, engine: engine, k: k)

      {apply_sync_us, _} =
        :timer.tc(fn ->
          seed_and_apply_blocks(sync_store, Enum.take(block_profiles, sync_sample_count), true)
        end)

      :ok = LedgerStore.close(sync_store)

      blocks_per_sec_sync =
        Float.round(sync_sample_count / max(apply_sync_us / 1_000_000.0, 0.000001), 2)

      lookup_latencies_us = measure_random_lookups(store, live_keys, lookup_count)
      p50_us = percentile(lookup_latencies_us, 50)
      p99_us = percentile(lookup_latencies_us, 99)

      cp_dir = Path.join(base_dir, "checkpoint")
      {cp_us, :ok} = :timer.tc(fn -> LedgerStore.checkpoint(store, cp_dir) end)
      checkpoint_ms = Float.round(cp_us / 1_000.0, 3)

      disk_bytes = dir_size_bytes(db_dir)
      peak_rss_bytes = read_peak_rss_bytes()

      {rb_us, {:ok, _tip}} =
        :timer.tc(fn -> LedgerStore.rollback_steps(store, k, sync: false) end)

      rollback_k_ms = Float.round(rb_us / 1_000.0, 3)

      :ok = LedgerStore.close(store)

      {:ok, %{reopen_ms: reopen_after_kill9_ms, recovered_blocks: recovered_blocks}} =
        measure_reopen_after_kill9(base_dir, engine)

      {:ok,
       %{
         engine: inspect(engine),
         source: source_label,
         generated_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
         parameters: %{
           k: k,
           apply_blocks: apply_blocks,
           sync_sample_blocks: sync_sample_count,
           lookup_count: lookup_count,
           kill9_recovered_blocks: recovered_blocks
         },
         metrics: %{
           a_apply_blocks_per_sec: blocks_per_sec,
           a_apply_blocks_per_sec_sync: blocks_per_sec_sync,
           a_apply_total_ms: Float.round(apply_us / 1_000.0, 3),
           b_utxo_lookup_p50_us: p50_us,
           b_utxo_lookup_p99_us: p99_us,
           c_checkpoint_ms: checkpoint_ms,
           d_rollback_k_ms: rollback_k_ms,
           e_disk_size_bytes: disk_bytes,
           e_peak_rss_bytes: peak_rss_bytes,
           f_reopen_after_kill9_ms: reopen_after_kill9_ms
         }
       }}
    after
      if cleanup?, do: File.rm_rf(base_dir)
    end
  end

  defp default_oracle_immutable_dir do
    Path.expand("../../../../oracle/data/preprod/db/immutable", __DIR__)
  end

  defp load_block_profiles(oracle_imm_dir, needed) do
    if is_binary(oracle_imm_dir) and File.dir?(oracle_imm_dir) do
      case extract_real_preprod_profiles(oracle_imm_dir, needed) do
        profiles when length(profiles) >= needed ->
          {"real_preprod_blocks", Enum.take(profiles, needed)}

        _ ->
          {"synthetic_conway_profile", synthetic_profiles(needed)}
      end
    else
      {"synthetic_conway_profile", synthetic_profiles(needed)}
    end
  end

  defp extract_real_preprod_profiles(imm_dir, needed) do
    {:ok, imm} = Immutable.open(imm_dir)
    chunks = imm |> Immutable.chunks() |> Enum.drop(-1) |> Enum.reverse()

    Enum.reduce_while(chunks, [], fn chunk_no, acc ->
      if length(acc) >= needed do
        {:halt, acc}
      else
        case Immutable.iter_chunk(imm_dir, chunk_no, acc, fn {raw_bytes, entry}, inner ->
               if length(inner) >= needed do
                 inner
               else
                 {del_n, ins_n, avg_size} = summarize_block_shape(raw_bytes)
                 [{entry.block_or_ebb, entry.header_hash, del_n, ins_n, avg_size} | inner]
               end
             end) do
          {:ok, next_acc} -> {:cont, next_acc}
          {:error, _} -> {:cont, acc}
        end
      end
    end)
    |> Enum.reverse()
  end

  defp summarize_block_shape(raw_bytes) do
    sz = byte_size(raw_bytes)
    tx_est = max(1, div(sz, 450))
    del_n = min(tx_est * 2, 16)
    ins_n = min(tx_est * 2 + 2, 20)
    avg_size = min(max(div(sz, max(ins_n, 1)), 64), 512)
    {del_n, ins_n, avg_size}
  end

  defp synthetic_profiles(needed) do
    for bno <- 1..needed do
      {bno * 20, Crypto.blake2b_256(<<"bench-blk-", bno::64-big>>), 4, 6, 74}
    end
  end

  defp seed_and_apply_blocks(store, profiles, sync) do
    seed_entries =
      for i <- 1..15_000 do
        tx_in = <<0::192, i::64-big, 0::16-big>>
        tx_out = <<0, 57, i::64-big, :binary.copy(<<rem(i, 251)>>, 64)::binary>>
        {tx_in, tx_out}
      end

    :ok = LedgerStore.bulk_put_utxos(store, seed_entries, sync: true)
    seed_keys = Enum.map(seed_entries, &elem(&1, 0))

    {live_keys, _next_id} =
      profiles
      |> Enum.with_index(1)
      |> Enum.reduce({seed_keys, 15_001}, fn {{slot, hash, del_n, ins_n, out_sz}, bno},
                                             {keys, next_id} ->
        {to_delete, remaining} = Enum.split(keys, min(del_n, length(keys)))
        pad_len = max(out_sz - 10, 16)

        inserts =
          for j <- 0..(ins_n - 1) do
            id = next_id + j
            tx_in = <<bno::192, id::64-big, j::16-big>>
            tx_out = <<0, 57, id::64-big, :binary.copy(<<rem(id, 251)>>, pad_len)::binary>>
            {tx_in, tx_out}
          end

        :ok =
          LedgerStore.apply_block(
            store,
            %{slot: slot, block_no: bno, hash: hash},
            %{utxo_deletes: to_delete, utxo_inserts: inserts, epoch: div(bno, 500)},
            sync: sync
          )

        new_keys = Enum.map(inserts, &elem(&1, 0))
        {remaining ++ new_keys, next_id + ins_n}
      end)

    live_keys
  end

  defp measure_random_lookups(store, keys, count) do
    key_tuple = List.to_tuple(keys)
    n = tuple_size(key_tuple)
    :rand.seed(:exsss, {42, 42, 42})

    for _ <- 1..count do
      key = elem(key_tuple, :rand.uniform(n) - 1)
      {us, {:ok, _}} = :timer.tc(fn -> LedgerStore.get_utxo(store, key) end)
      us
    end
    |> Enum.sort()
  end

  defp percentile([], _p), do: 0

  defp percentile(sorted, p) do
    idx = min(max(ceil(length(sorted) * p / 100.0) - 1, 0), length(sorted) - 1)
    Enum.at(sorted, idx)
  end

  defp measure_reopen_after_kill9(base_dir, engine) do
    crash_dir = Path.join(base_dir, "kill9_bench")
    File.mkdir_p!(crash_dir)

    with {:ok, acked} <- CrashWorker.spawn_and_kill9_at(crash_dir, 60, 8) do
      imm_dir = Path.join(crash_dir, "immutable")
      vol_dir = Path.join(crash_dir, "volatile")
      led_dir = Path.join(crash_dir, "ledger")

      {us, {:ok, led}} =
        :timer.tc(fn ->
          {:ok, _imm} = Immutable.open(imm_dir, chunk_size: 25)
          {:ok, _vol} = Volatile.open(vol_dir, blocks_per_file: 15)
          LedgerStore.open(led_dir, engine: engine)
        end)

      :ok = LedgerStore.close(led)
      {:ok, stats} = CrashWorker.verify_recovered(crash_dir, acked)
      {:ok, %{reopen_ms: Float.round(us / 1_000.0, 3), recovered_blocks: stats.ledger_block_no}}
    end
  end

  defp dir_size_bytes(dir) do
    case File.ls(dir) do
      {:ok, entries} ->
        Enum.reduce(entries, 0, fn entry, acc ->
          path = Path.join(dir, entry)

          case File.stat(path) do
            {:ok, %{type: :directory}} -> acc + dir_size_bytes(path)
            {:ok, %{size: s}} -> acc + s
            _ -> acc
          end
        end)

      {:error, _} ->
        0
    end
  end

  defp read_peak_rss_bytes do
    case File.read("/proc/self/status") do
      {:ok, text} ->
        case Regex.run(~r/VmHWM:\s+(\d+)\s+kB/, text) do
          [_, kb] -> String.to_integer(kb) * 1024
          _ -> :erlang.memory(:total)
        end

      {:error, _} ->
        :erlang.memory(:total)
    end
  end
end
