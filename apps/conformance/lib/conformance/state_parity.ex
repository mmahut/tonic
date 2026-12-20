defmodule Conformance.StateParity do
  alias Conformance.DiffFuzz.{LtmClient, SoakRunner}
  alias Ledger.TxDecoder

  @mainnet_magic 764_824_073

  def run(opts) do
    cli = System.find_executable("cardano-cli") || Mix.raise("cardano-cli not found in PATH")
    network = Keyword.get(opts, :network, "mainnet")
    cnode_sock = Keyword.fetch!(opts, :cnode_socket)
    tonic_sock = Keyword.fetch!(opts, :tonic_socket)
    report_path = Path.expand(Keyword.fetch!(opts, :report_path))
    utxo_mode = Keyword.get(opts, :utxo_mode, default_utxo_mode(network))
    allow_behind? = Keyword.get(opts, :allow_behind, false)
    wait_sec = Keyword.get(opts, :wait_sync_seconds, 300)
    max_retries = Keyword.get(opts, :max_tip_retries, 8)
    sample_count = Keyword.get(opts, :sample_count, 20)
    explicit_tx_ins = Keyword.get(opts, :tx_ins, [])
    explicit_addrs = Keyword.get(opts, :addresses, [])

    net_args = network_args(network)
    magic = network_magic(network)

    Mix.shell().info("Waiting for equal live tip on #{network} (timeout=#{wait_sec}s)...")

    matched_tip =
      wait_for_equal_tip!(cli, net_args, cnode_sock, tonic_sock, allow_behind?, wait_sec)

    Mix.shell().info(
      "Synced at block=#{matched_tip["block"]} slot=#{matched_tip["slot"]} hash=#{matched_tip["hash"]}"
    )

    utxo_targets =
      case utxo_mode do
        :sample ->
          collect_utxo_samples(cnode_sock, magic, sample_count, explicit_tx_ins, explicit_addrs)

        _ ->
          %{tx_ins: explicit_tx_ins, addresses: explicit_addrs}
      end

    {tip_used, results, divergences} =
      fetch_and_compare_with_retry!(
        cli,
        net_args,
        cnode_sock,
        tonic_sock,
        utxo_mode,
        utxo_targets,
        report_path,
        allow_behind?,
        max_retries
      )

    report = %{
      "suite" => "state_parity",
      "network" => to_string(network),
      "utxo_mode" => Atom.to_string(utxo_mode),
      "tip" => tip_used,
      "utxo_samples_queried" => %{
        "tx_ins" => length(utxo_targets.tx_ins),
        "addresses" => length(utxo_targets.addresses)
      },
      "total_divergences" => divergences,
      "queries" => results
    }

    report_path |> Path.dirname() |> File.mkdir_p!()
    File.write!(report_path, JSON.encode!(report))

    Mix.shell().info(
      "state_parity (#{network}, block=#{tip_used["block"]}): divergences=#{divergences} -> #{report_path}"
    )

    report
  end

  def network_args("mainnet"), do: ["--mainnet"]
  def network_args("preview"), do: ["--testnet-magic", "2"]
  def network_args("preprod"), do: ["--testnet-magic", "1"]
  def network_args(magic) when is_binary(magic), do: ["--testnet-magic", magic]

  def network_args(magic) when is_integer(magic),
    do: ["--testnet-magic", Integer.to_string(magic)]

  def network_magic("mainnet"), do: @mainnet_magic
  def network_magic("preview"), do: 2
  def network_magic("preprod"), do: 1
  def network_magic(magic) when is_binary(magic), do: String.to_integer(magic)
  def network_magic(magic) when is_integer(magic), do: magic

  defp default_utxo_mode("mainnet"), do: :sample
  defp default_utxo_mode(_), do: :full

  defp wait_for_equal_tip!(cli, net_args, c_sock, t_sock, allow_behind?, wait_sec) do
    deadline = System.monotonic_time(:millisecond) + wait_sec * 1_000
    do_wait_equal_tip(cli, net_args, c_sock, t_sock, allow_behind?, deadline)
  end

  defp do_wait_equal_tip(cli, net_args, c_sock, t_sock, allow_behind?, deadline) do
    c_res = query_cli_json(cli, net_args, c_sock, ["conway", "query", "tip"])
    t_res = query_cli_json(cli, net_args, t_sock, ["conway", "query", "tip"])

    ready? =
      case {c_res, t_res} do
        {{:ok, c_tip}, {:ok, t_tip}} ->
          hash_eq? = c_tip["hash"] != nil and c_tip["hash"] == t_tip["hash"]
          c_synced? = allow_behind? or c_tip["syncProgress"] == "100.00"
          t_synced? = allow_behind? or t_tip["syncProgress"] == "100.00"
          if hash_eq? and c_synced? and t_synced?, do: c_tip, else: false

        _ ->
          false
      end

    if ready? do
      ready?
    else
      if System.monotonic_time(:millisecond) > deadline do
        Mix.raise(
          "Timed out waiting for equal synced tip (cnode=#{inspect(c_res)}, tonic=#{inspect(t_res)})"
        )
      else
        Process.sleep(2_000)
        do_wait_equal_tip(cli, net_args, c_sock, t_sock, allow_behind?, deadline)
      end
    end
  end

  defp collect_utxo_samples(c_sock, magic, sample_count, explicit_tx_ins, explicit_addrs) do
    mempool_tx_ins =
      case LtmClient.new("state-parity-sampler", c_sock, network_magic: magic)
           |> LtmClient.connect() do
        {:ok, client} ->
          try do
            txs = poll_mempool_txs(client, 15_000)

            txs
            |> Enum.flat_map(fn entry ->
              raw = if is_map(entry), do: entry.raw, else: entry

              case TxDecoder.decode_tx(raw) do
                {:ok, tx} ->
                  Enum.map(tx.body.inputs, fn {hash, idx} ->
                    Base.encode16(hash, case: :lower) <> "#" <> Integer.to_string(idx)
                  end)

                _ ->
                  []
              end
            end)
            |> Enum.uniq()
          after
            LtmClient.close(client)
          end

        _ ->
          []
      end

    tx_ins =
      (explicit_tx_ins ++ mempool_tx_ins)
      |> Enum.uniq()
      |> Enum.take(sample_count)

    %{tx_ins: tx_ins, addresses: Enum.uniq(explicit_addrs)}
  end

  defp poll_mempool_txs(client, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms

    with {:ok, _slot, acquired} <- LtmClient.acquire(client, 10_000) do
      do_poll_mempool_txs(acquired, deadline)
    else
      _ -> []
    end
  end

  defp do_poll_mempool_txs(client, deadline) do
    with {:ok, txs, next_client} <- LtmClient.drain_snapshot(client, 10_000) do
      case txs do
        [_ | _] ->
          _ = LtmClient.release(next_client)
          txs

        [] ->
          remaining = deadline - System.monotonic_time(:millisecond)

          if remaining <= 500 do
            _ = LtmClient.release(next_client)
            []
          else
            case LtmClient.await_acquire(next_client, min(remaining, 15_000)) do
              {:ok, _slot, reacquired} -> do_poll_mempool_txs(reacquired, deadline)
              _ -> []
            end
          end
      end
    else
      _ -> []
    end
  end

  defp fetch_and_compare_with_retry!(
         cli,
         net_args,
         c_sock,
         t_sock,
         utxo_mode,
         utxo_targets,
         report_path,
         allow_behind?,
         retries_left
       ) do
    c_before = query_cli_json!(cli, net_args, c_sock, ["conway", "query", "tip"])
    t_before = query_cli_json!(cli, net_args, t_sock, ["conway", "query", "tip"])

    if c_before["hash"] != t_before["hash"] do
      maybe_retry_snapshot!(
        cli,
        net_args,
        c_sock,
        t_sock,
        utxo_mode,
        utxo_targets,
        report_path,
        allow_behind?,
        retries_left,
        "tips differ before batch (#{c_before["block"]} vs #{t_before["block"]})"
      )
    else
      c_task =
        Task.async(fn ->
          fetch_all_queries(cli, net_args, c_sock, utxo_mode, utxo_targets, nil)
        end)

      t_task =
        Task.async(fn ->
          fetch_all_queries(cli, net_args, t_sock, utxo_mode, utxo_targets, 2)
        end)

      c_data = Task.await(c_task, 300_000)
      t_data = Task.await(t_task, 300_000)
      c_after = query_cli_json!(cli, net_args, c_sock, ["conway", "query", "tip"])
      t_after = query_cli_json!(cli, net_args, t_sock, ["conway", "query", "tip"])

      if c_after["hash"] == c_before["hash"] and t_after["hash"] == t_before["hash"] do
        {results, divs} = compare_queries(c_before, t_before, c_data, t_data, report_path)
        {c_before, results, divs}
      else
        maybe_retry_snapshot!(
          cli,
          net_args,
          c_sock,
          t_sock,
          utxo_mode,
          utxo_targets,
          report_path,
          allow_behind?,
          retries_left,
          "tip advanced mid-query (#{c_before["hash"]} -> #{c_after["hash"]} / #{t_after["hash"]})"
        )
      end
    end
  end

  defp maybe_retry_snapshot!(
         cli,
         net_args,
         c_sock,
         t_sock,
         utxo_mode,
         utxo_targets,
         report_path,
         allow_behind?,
         retries_left,
         reason
       ) do
    if retries_left <= 0 do
      Mix.raise("Failed to obtain atomic equal-tip state snapshot: #{reason}")
    else
      Mix.shell().info("Retrying state snapshot (#{reason}; retries_left=#{retries_left})...")
      wait_for_equal_tip!(cli, net_args, c_sock, t_sock, allow_behind?, 60)

      fetch_and_compare_with_retry!(
        cli,
        net_args,
        c_sock,
        t_sock,
        utxo_mode,
        utxo_targets,
        report_path,
        allow_behind?,
        retries_left - 1
      )
    end
  end

  defp fetch_all_queries(cli, net_args, sock, utxo_mode, utxo_targets, max_conc) do
    base_jobs = [
      {:protocol_parameters,
       fn -> query_cli_json(cli, net_args, sock, ["conway", "query", "protocol-parameters"]) end},
      {:treasury, fn -> query_treasury(cli, net_args, sock) end},
      {:stake_snapshot,
       fn ->
         query_cli_json(cli, net_args, sock, [
           "conway",
           "query",
           "stake-snapshot",
           "--all-stake-pools"
         ])
       end},
      {:stake_distribution,
       fn -> query_cli_json(cli, net_args, sock, ["conway", "query", "stake-distribution"]) end},
      {:stake_pools,
       fn -> query_cli_json(cli, net_args, sock, ["conway", "query", "stake-pools"]) end},
      {:gov_state,
       fn -> query_cli_json(cli, net_args, sock, ["conway", "query", "gov-state"]) end},
      {:drep_state,
       fn ->
         query_cli_json(cli, net_args, sock, ["conway", "query", "drep-state", "--all-dreps"])
       end}
    ]

    utxo_jobs =
      case utxo_mode do
        :none ->
          []

        :full ->
          [
            {:utxo_whole,
             fn ->
               query_cli_json(cli, net_args, sock, [
                 "conway",
                 "query",
                 "utxo",
                 "--whole-utxo",
                 "--output-json"
               ])
             end}
          ]

        :sample ->
          txin_args = Enum.flat_map(utxo_targets.tx_ins, fn txin -> ["--tx-in", txin] end)
          addr_args = Enum.flat_map(utxo_targets.addresses, fn addr -> ["--address", addr] end)

          [
            {:utxo_sample_tx_in,
             fn ->
               if txin_args != [] do
                 query_cli_json(
                   cli,
                   net_args,
                   sock,
                   ["conway", "query", "utxo"] ++ txin_args ++ ["--output-json"]
                 )
               else
                 {:skipped, "no_tx_in_samples"}
               end
             end},
            {:utxo_sample_address,
             fn ->
               if addr_args != [] do
                 query_cli_json(
                   cli,
                   net_args,
                   sock,
                   ["conway", "query", "utxo"] ++ addr_args ++ ["--output-json"]
                 )
               else
                 {:skipped, "no_address_samples"}
               end
             end}
          ]
      end

    jobs = base_jobs ++ utxo_jobs
    concurrency = max_conc || length(jobs)

    jobs
    |> Task.async_stream(fn {key, fun} -> {key, fun.()} end,
      max_concurrency: concurrency,
      timeout: 180_000,
      ordered: false
    )
    |> Map.new(fn {:ok, res} -> res end)
  end

  defp compare_queries(c_tip, t_tip, c_data, t_data, report_path) do
    tip_c = Map.take(c_tip, ["block", "epoch", "era", "hash", "slot"])
    tip_t = Map.take(t_tip, ["block", "epoch", "era", "hash", "slot"])

    all_keys =
      [:tip | Map.keys(c_data)]
      |> Enum.uniq()

    diffs_dir = Path.join(Path.dirname(report_path), "state_parity_diffs")

    Enum.reduce(all_keys, {%{}, 0}, fn key, {acc, divs} ->
      c_val = if key == :tip, do: {:ok, tip_c}, else: Map.fetch!(c_data, key)
      t_val = if key == :tip, do: {:ok, tip_t}, else: Map.fetch!(t_data, key)
      name = Atom.to_string(key)

      case {c_val, t_val} do
        {{:skipped, reason}, {:skipped, _}} ->
          {Map.put(acc, name, %{"status" => "skipped", "reason" => reason}), divs}

        {{:ok, ov}, {:ok, tv}} ->
          norm_key = if key == :stake_pools, do: :stake_address_info, else: key

          case SoakRunner.diff_state_maps(norm_key, ov, tv) do
            {:ok, _} ->
              summary = %{"status" => "match", "size" => summarize_size(ov)}
              {Map.put(acc, name, summary), divs}

            {:mismatch, %{oracle: no, tonic: nt}} ->
              File.mkdir_p!(diffs_dir)
              diff_file = Path.join(diffs_dir, "#{name}_diff.json")
              File.write!(diff_file, JSON.encode!(%{"oracle" => no, "tonic" => nt}))
              sample = summarize_diff(no, nt)

              {Map.put(acc, name, %{
                 "status" => "mismatch",
                 "diff_file" => diff_file,
                 "summary" => sample
               }), divs + 1}
          end

        {other_c, other_t} ->
          File.mkdir_p!(diffs_dir)
          diff_file = Path.join(diffs_dir, "#{name}_error.json")

          File.write!(
            diff_file,
            JSON.encode!(%{"oracle" => format_err(other_c), "tonic" => format_err(other_t)})
          )

          {Map.put(acc, name, %{
             "status" => "error",
             "oracle" => format_err(other_c),
             "tonic" => format_err(other_t),
             "diff_file" => diff_file
           }), divs + 1}
      end
    end)
  end

  defp summarize_size(val) when is_map(val), do: map_size(val)
  defp summarize_size(val) when is_list(val), do: length(val)
  defp summarize_size(_val), do: 1

  defp summarize_diff(o, t) when is_map(o) and is_map(t) do
    o_keys = MapSet.new(Map.keys(o))
    t_keys = MapSet.new(Map.keys(t))
    only_o = MapSet.difference(o_keys, t_keys) |> Enum.sort() |> Enum.take(10)
    only_t = MapSet.difference(t_keys, o_keys) |> Enum.sort() |> Enum.take(10)

    changed =
      MapSet.intersection(o_keys, t_keys)
      |> Enum.filter(fn k -> Map.fetch!(o, k) != Map.fetch!(t, k) end)
      |> Enum.sort()
      |> Enum.take(10)

    %{
      "oracle_keys" => map_size(o),
      "tonic_keys" => map_size(t),
      "only_oracle_sample" => only_o,
      "only_tonic_sample" => only_t,
      "changed_keys_sample" => changed
    }
  end

  defp summarize_diff(o, t) when is_list(o) and is_list(t) do
    %{"oracle_len" => length(o), "tonic_len" => length(t)}
  end

  defp summarize_diff(o, t), do: %{"oracle" => o, "tonic" => t}

  defp format_err({:ok, val}), do: %{"ok_size" => summarize_size(val)}
  defp format_err({:error, reason}), do: reason
  defp format_err({:skipped, reason}), do: %{"skipped" => reason}

  defp query_treasury(cli, net_args, sock) do
    {out, st} =
      System.cmd(
        cli,
        ["conway", "query", "treasury"] ++ net_args ++ ["--socket-path", sock],
        stderr_to_stdout: true
      )

    if st == 0 do
      {:ok, out |> String.trim() |> String.to_integer()}
    else
      {:error, String.trim(out)}
    end
  end

  defp query_cli_json(cli, net_args, sock, args) do
    {out, st} =
      System.cmd(cli, args ++ net_args ++ ["--socket-path", sock], stderr_to_stdout: true)

    if st == 0 do
      {:ok, JSON.decode!(out)}
    else
      {:error, String.trim(out)}
    end
  end

  defp query_cli_json!(cli, net_args, sock, args) do
    case query_cli_json(cli, net_args, sock, args) do
      {:ok, val} -> val
      {:error, msg} -> Mix.raise("cardano-cli query #{inspect(args)} failed: #{msg}")
    end
  end
end
