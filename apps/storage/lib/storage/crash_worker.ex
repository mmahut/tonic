defmodule Storage.CrashWorker do
  alias Storage.{Immutable, LedgerStore, Volatile}

  @default_chunk_size 25
  @default_blocks_per_file 15

  @spec run(String.t(), keyword()) :: no_return()
  def run(dir, opts \\ []) when is_binary(dir) do
    max_blocks = Keyword.get(opts, :max_blocks, 500)
    sync = Keyword.get(opts, :sync, true)
    chunk_size = Keyword.get(opts, :chunk_size, @default_chunk_size)
    blocks_per_file = Keyword.get(opts, :blocks_per_file, @default_blocks_per_file)

    imm_dir = Path.join(dir, "immutable")
    vol_dir = Path.join(dir, "volatile")
    led_dir = Path.join(dir, "ledger")

    {:ok, imm} = Immutable.open(imm_dir, chunk_size: chunk_size)
    {:ok, vol} = Volatile.open(vol_dir, blocks_per_file: blocks_per_file)
    {:ok, led} = LedgerStore.open(led_dir, k: 2_160)

    {:ok, led_tip} = LedgerStore.tip(led)

    start_bno =
      case led_tip do
        :origin -> 0
        %{block_no: n} -> n
      end

    imm_tip_bno =
      case Immutable.tip(imm) do
        nil -> 0
        %{block_or_ebb: s} -> div(s, 5)
      end

    resume_bno = max(start_bno, imm_tip_bno)

    {vol, prev_hash} =
      if start_bno < resume_bno do
        Enum.reduce((start_bno + 1)..resume_bno, {vol, prev_block_hash(start_bno)}, fn b,
                                                                                       {v, ph} ->
          slot = b * 5
          hash = block_hash(b)
          payload = Cbor.encode({:array, [{:uint, 7}, {:bytes, <<"body-", b::64-big>>}]})
          tx_a = <<b::256, 0::16-big>>
          tx_b = <<b::256, 1::16-big>>
          utxo_val = <<"out-", b::64-big, :binary.copy(<<rem(b, 251)>>, 48)::binary>>

          {:ok, v2, _} =
            Volatile.put_block(v, %{
              slot: slot,
              block_no: b,
              hash: hash,
              prev_hash: ph,
              bytes: payload
            })

          :ok =
            LedgerStore.apply_block(
              led,
              %{slot: slot, block_no: b, hash: hash},
              %{utxo_inserts: [{tx_a, utxo_val}, {tx_b, utxo_val}], epoch: div(b, 100)},
              sync: sync
            )

          {v2, hash}
        end)
      else
        {vol, prev_block_hash(resume_bno)}
      end

    os_pid = System.pid()
    IO.puts("READY:#{os_pid}:#{resume_bno}")

    loop(resume_bno + 1, resume_bno + max_blocks, imm, vol, led, prev_hash, sync)
    :ok = LedgerStore.close(led)
    IO.puts("DONE:#{resume_bno + max_blocks}")
  end

  @spec run_suite(pos_integer(), keyword()) :: {:ok, map()} | {:error, term()}
  def run_suite(count \\ 100, opts \\ []) when is_integer(count) and count > 0 do
    max_concurrency = Keyword.get(opts, :max_concurrency, 10)
    double_crash_every = Keyword.get(opts, :double_crash_every, 5)
    seed = Keyword.get(opts, :seed, {101, 202, 303})

    base =
      Path.join(
        System.tmp_dir!(),
        "tonic_kill9_suite_#{System.unique_integer([:positive, :monotonic])}"
      )

    File.mkdir_p!(base)

    try do
      :rand.seed(:exsss, seed)

      specs =
        for run_idx <- 1..count do
          target1 = 6 + :rand.uniform(50)
          delay1 = :rand.uniform(12) - 1
          double? = rem(run_idx, double_crash_every) == 0
          target2_delta = 10 + :rand.uniform(25)
          delay2 = :rand.uniform(12) - 1
          {run_idx, target1, delay1, double?, target2_delta, delay2}
        end

      results =
        specs
        |> Task.async_stream(
          fn {run_idx, target1, delay1, double?, target2_delta, delay2} ->
            run_dir = Path.join(base, "run_#{run_idx}")
            File.mkdir_p!(run_dir)

            try do
              with {:ok, ack1} <- spawn_and_kill9_at(run_dir, target1, delay1),
                   {:ok, stats1} <- verify_recovered(run_dir, ack1) do
                if double? do
                  target2 = stats1.ledger_block_no + target2_delta

                  with {:ok, ack2} <- spawn_and_kill9_at(run_dir, target2, delay2),
                       {:ok, stats2} <- verify_recovered(run_dir, ack2) do
                    {:ok, Map.put(stats2, :double_crashed, true)}
                  end
                else
                  {:ok, Map.put(stats1, :double_crashed, false)}
                end
              end
            after
              File.rm_rf(run_dir)
            end
          end,
          max_concurrency: max_concurrency,
          timeout: 60_000
        )
        |> Enum.map(fn
          {:ok, res} -> res
          {:exit, reason} -> {:error, {:worker_exit, reason}}
        end)

      case Enum.find(results, &match?({:error, _}, &1)) do
        {:error, reason} ->
          {:error, reason}

        nil ->
          stats_list = Enum.map(results, fn {:ok, s} -> s end)
          led_counts = Enum.map(stats_list, & &1.ledger_block_no)
          multi_chunk = Enum.count(stats_list, &(&1.immutable_chunks > 1))
          multi_vol = Enum.count(stats_list, &(&1.volatile_files > 1))
          double_runs = Enum.count(stats_list, & &1.double_crashed)

          {:ok,
           %{
             runs: length(stats_list),
             min_blocks: Enum.min(led_counts),
             max_blocks: Enum.max(led_counts),
             multi_chunk_runs: multi_chunk,
             multi_volatile_file_runs: multi_vol,
             double_crash_runs: double_runs
           }}
      end
    after
      File.rm_rf(base)
    end
  end

  @spec spawn_and_kill9_at(String.t(), pos_integer(), non_neg_integer()) ::
          {:ok, non_neg_integer()} | {:error, term()}
  def spawn_and_kill9_at(dir, target_block, extra_delay_ms)
      when is_binary(dir) and is_integer(target_block) and is_integer(extra_delay_ms) do
    elixir_exe = System.find_executable("elixir")
    pa_args = Enum.flat_map(:code.get_path(), fn p -> ["-pa", to_string(p)] end)
    expr = "Storage.CrashWorker.run(#{inspect(dir)}, max_blocks: 2000, sync: true)"

    port =
      Port.open({:spawn_executable, elixir_exe}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        {:args, pa_args ++ ["-e", expr]}
      ])

    wait_target_and_kill(port, "", nil, 0, target_block, extra_delay_ms)
  end

  @spec verify_recovered(String.t(), non_neg_integer()) ::
          {:ok, map()} | {:error, term()}
  def verify_recovered(dir, min_acked \\ 0) when is_binary(dir) do
    imm_dir = Path.join(dir, "immutable")
    vol_dir = Path.join(dir, "volatile")
    led_dir = Path.join(dir, "ledger")

    with {:ok, imm} <- Immutable.open(imm_dir, chunk_size: @default_chunk_size),
         chunks = Immutable.chunks(imm),
         {:ok, imm_blocks} <- verify_all_chunks(imm_dir, chunks),
         {:ok, vol} <- Volatile.open(vol_dir, blocks_per_file: @default_blocks_per_file),
         :ok <- verify_all_volatile(vol),
         {:ok, led} <- LedgerStore.open(led_dir, k: 2_160) do
      try do
        with {:ok, tip} <- LedgerStore.tip(led),
             {:ok, {hash, count}} <- LedgerStore.utxo_set_hash(led) do
          bno =
            case tip do
              :origin -> 0
              %{block_no: n} -> n
            end

          vol_count = Volatile.count(vol)
          vol_files = map_size(vol.file_counts)

          cond do
            byte_size(hash) != 32 ->
              {:error, :invalid_utxo_hash}

            bno < min_acked ->
              {:error, {:lost_acked_ledger_block, bno, min_acked}}

            imm_blocks < min_acked ->
              {:error, {:lost_acked_immutable_block, imm_blocks, min_acked}}

            vol_count < min_acked ->
              {:error, {:lost_acked_volatile_block, vol_count, min_acked}}

            count != bno * 2 ->
              {:error, {:inconsistent_utxo_count, bno, count}}

            bno > 0 and not match?({:ok, _}, LedgerStore.get_utxo(led, <<bno::256, 1::16-big>>)) ->
              {:error, {:missing_tip_utxo, bno}}

            match?({:ok, _}, LedgerStore.get_utxo(led, <<bno + 1::256, 0::16-big>>)) ->
              {:error, {:uncommitted_utxo_present, bno + 1}}

            true ->
              {:ok,
               %{
                 immutable_blocks: imm_blocks,
                 immutable_chunks: length(chunks),
                 volatile_blocks: vol_count,
                 volatile_files: vol_files,
                 ledger_block_no: bno
               }}
          end
        end
      after
        LedgerStore.close(led)
      end
    end
  end

  defp loop(i, max_i, _imm, _vol, _led, _prev_hash, _sync) when i > max_i, do: :ok

  defp loop(i, max_i, imm, vol, led, prev_hash, sync) do
    slot = i * 5
    hash = block_hash(i)
    payload = Cbor.encode({:array, [{:uint, 7}, {:bytes, <<"body-", i::64-big>>}]})

    tx_a = <<i::256, 0::16-big>>
    tx_b = <<i::256, 1::16-big>>
    utxo_val = <<"out-", i::64-big, :binary.copy(<<rem(i, 251)>>, 48)::binary>>

    {:ok, imm2, _} = Immutable.append(imm, %{slot: slot, hash: hash, bytes: payload})

    {:ok, vol2, _} =
      Volatile.put_block(vol, %{
        slot: slot,
        block_no: i,
        hash: hash,
        prev_hash: prev_hash,
        bytes: payload
      })

    :ok =
      LedgerStore.apply_block(
        led,
        %{slot: slot, block_no: i, hash: hash},
        %{utxo_inserts: [{tx_a, utxo_val}, {tx_b, utxo_val}], epoch: div(i, 100)},
        sync: sync
      )

    IO.puts("ACK:#{i}")
    loop(i + 1, max_i, imm2, vol2, led, hash, sync)
  end

  defp block_hash(i), do: Crypto.blake2b_256(<<"crash-blk-", i::64-big>>)

  defp prev_block_hash(0), do: <<0::256>>
  defp prev_block_hash(i), do: block_hash(i)

  defp wait_target_and_kill(port, buf, os_pid, last_ack, target_block, extra_delay_ms) do
    receive do
      {^port, {:data, chunk}} ->
        acc = buf <> chunk

        pid2 =
          case os_pid do
            nil ->
              case Regex.run(~r/READY:(\d+):\d+/, acc) do
                [_, p] -> p
                nil -> nil
              end

            p ->
              p
          end

        ack2 =
          Regex.scan(~r/ACK:(\d+)/, acc)
          |> Enum.reduce(last_ack, fn [_, n_str], cur -> max(cur, String.to_integer(n_str)) end)

        if is_binary(pid2) and ack2 >= target_block do
          if extra_delay_ms > 0, do: Process.sleep(extra_delay_ms)
          System.cmd("kill", ["-9", pid2], stderr_to_stdout: true)
          final_ack = drain_port(port, ack2)
          {:ok, final_ack}
        else
          keep_tail =
            if byte_size(acc) > 128 do
              binary_part(acc, byte_size(acc) - 128, 128)
            else
              acc
            end

          wait_target_and_kill(port, keep_tail, pid2, ack2, target_block, extra_delay_ms)
        end

      {^port, {:exit_status, _status}} ->
        {:ok, last_ack}
    after
      30_000 ->
        if is_binary(os_pid), do: System.cmd("kill", ["-9", os_pid], stderr_to_stdout: true)
        Port.close(port)
        {:error, :crash_worker_timeout}
    end
  end

  defp drain_port(port, last_ack) do
    receive do
      {^port, {:exit_status, _status}} ->
        last_ack

      {^port, {:data, chunk}} ->
        next_ack =
          Regex.scan(~r/ACK:(\d+)/, chunk)
          |> Enum.reduce(last_ack, fn [_, n_str], cur -> max(cur, String.to_integer(n_str)) end)

        drain_port(port, next_ack)
    after
      5_000 ->
        Port.close(port)
        last_ack
    end
  end

  defp verify_all_chunks(dir, chunks) do
    Enum.reduce_while(chunks, {:ok, 0}, fn chunk_no, {:ok, acc} ->
      with {:ok, entries} <- Immutable.read_chunk_entries(dir, chunk_no),
           false <- Enum.any?(entries, & &1.is_ebb),
           {:ok, %{blocks: n}} <- Immutable.verify_chunk(dir, chunk_no) do
        {:cont, {:ok, acc + n}}
      else
        true -> {:halt, {:error, {:unexpected_ebb_in_chunk, chunk_no}}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  defp verify_all_volatile(vol) do
    vol.by_hash
    |> Map.keys()
    |> Enum.reduce_while(:ok, fn hash, :ok ->
      case Volatile.get_block(vol, hash) do
        {:ok, _bytes, _info} -> {:cont, :ok}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end
end
