defmodule Conformance.StateParity do
  import Bitwise

  alias Conformance.DiffFuzz.{LtmClient, SoakRunner}
  alias Ledger.TxDecoder
  alias Network.Mux.{CborScanner, Framer, SDU}
  alias Network.Protocol.HandshakeN2C

  @lsq_proto_id 7
  @conway_era_idx 6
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
        magic,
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
              raw =
                if is_map(entry),
                  do: Map.get(entry, :raw_tx) || Map.get(entry, :raw),
                  else: entry

              case TxDecoder.decode_tx(raw) do
                {:ok, tx} ->
                  tx.body.inputs
                  |> TxDecoder.unwrap_set()
                  |> Enum.map(fn {hash, idx} ->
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
         magic,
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
        magic,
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
          fetch_all_queries(cli, net_args, t_sock, utxo_mode, utxo_targets, 4)
        end)

      c_data = Task.await(c_task, 300_000)
      t_data = Task.await(t_task, 300_000)
      c_after = query_cli_json!(cli, net_args, c_sock, ["conway", "query", "tip"])
      t_after = query_cli_json!(cli, net_args, t_sock, ["conway", "query", "tip"])

      if c_after["hash"] == c_before["hash"] and t_after["hash"] == t_before["hash"] do
        {results, divs} = compare_queries(c_before, t_before, c_data, t_data, report_path)

        if utxo_mode == :full do
          {utxo_res, utxo_div} =
            compare_full_utxo_pinned(c_sock, t_sock, magic, c_before, report_path)

          {c_before, Map.put(results, "utxo_whole", utxo_res), divs + utxo_div}
        else
          {c_before, results, divs}
        end
      else
        maybe_retry_snapshot!(
          cli,
          net_args,
          c_sock,
          t_sock,
          utxo_mode,
          utxo_targets,
          magic,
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
         magic,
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
        magic,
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
          []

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

  defp compare_full_utxo_pinned(c_sock, t_sock, magic, tip, report_path) do
    slot = tip["slot"]
    hash_bytes = Base.decode16!(tip["hash"], case: :lower)

    with {:ok, c_conn} <- n2c_lsq_acquire_point(c_sock, magic, slot, hash_bytes),
         {:ok, t_conn} <- n2c_lsq_acquire_point(t_sock, magic, slot, hash_bytes) do
      c_task = Task.async(fn -> n2c_lsq_query_whole_utxo_and_close(c_conn) end)
      t_task = Task.async(fn -> n2c_lsq_query_whole_utxo_and_close(t_conn) end)
      c_res = Task.await(c_task, 330_000)
      t_res = Task.await(t_task, 330_000)

      case {c_res, t_res} do
        {{:ok, c_map}, {:ok, t_map}} ->
          compare_whole_utxo_maps(c_map, t_map, report_path)

        other ->
          diffs_dir = Path.join(Path.dirname(report_path), "state_parity_diffs")
          File.mkdir_p!(diffs_dir)
          diff_file = Path.join(diffs_dir, "utxo_whole_error.json")

          File.write!(
            diff_file,
            JSON.encode!(%{
              "oracle" => format_err(elem(other, 0)),
              "tonic" => format_err(elem(other, 1))
            })
          )

          {%{
             "status" => "error",
             "oracle" => format_err(elem(other, 0)),
             "tonic" => format_err(elem(other, 1)),
             "diff_file" => diff_file
           }, 1}
      end
    else
      {:error, reason} ->
        diffs_dir = Path.join(Path.dirname(report_path), "state_parity_diffs")
        File.mkdir_p!(diffs_dir)
        diff_file = Path.join(diffs_dir, "utxo_whole_error.json")
        msg = inspect(reason)
        File.write!(diff_file, JSON.encode!(%{"error" => msg}))
        {%{"status" => "error", "error" => msg, "diff_file" => diff_file}, 1}
    end
  end

  defp n2c_lsq_acquire_point(sock_path, magic, slot, hash_bytes) do
    path_charlist = String.to_charlist(sock_path)

    with {:ok, sock} <-
           :gen_tcp.connect({:local, path_charlist}, 0, [:binary, active: false, packet: :raw]),
         {:ok, _hs} <- HandshakeN2C.execute(sock, network_magic: magic, timeout_ms: 10_000),
         acq_payload =
           Cbor.encode({:array, [{:uint, 0}, {:array, [{:uint, slot}, {:bytes, hash_bytes}]}]}),
         :ok <- n2c_send_lsq(sock, acq_payload),
         {:ok, acq_raw, rest_buf} <- n2c_recv_lsq(sock, <<>>, 15_000) do
      case Cbor.decode(acq_raw) do
        {:ok, %Cbor.Annotated{term: {:array, [%Cbor.Annotated{term: {:uint, 1}}]}}} ->
          {:ok, {sock, rest_buf}}

        {:ok, %Cbor.Annotated{term: other}} ->
          :gen_tcp.close(sock)
          {:error, {:acquire_rejected, inspect(other)}}

        {:error, reason} ->
          :gen_tcp.close(sock)
          {:error, {:acquire_decode_error, reason}}
      end
    else
      {:error, reason} -> {:error, {:connect_or_acquire_failed, reason}}
    end
  end

  defp n2c_lsq_query_whole_utxo_and_close({sock, rest_buf}) do
    query_payload =
      Cbor.encode(
        {:array,
         [
           {:uint, 3},
           {:array,
            [
              {:uint, 0},
              {:array, [{:uint, 0}, {:array, [{:uint, @conway_era_idx}, {:array, [{:uint, 7}]}]}]}
            ]}
         ]}
      )

    try do
      with :ok <- n2c_send_lsq(sock, query_payload),
           {:ok, result_raw, _rest} <- n2c_recv_lsq(sock, rest_buf, 300_000),
           :ok <- n2c_send_lsq(sock, Cbor.encode({:array, [{:uint, 7}]})),
           {:ok, utxo_map_raw} <- unwrap_lsq_result(result_raw) do
        {:ok, utxo_map_raw}
      end
    after
      :gen_tcp.close(sock)
    end
  end

  defp n2c_send_lsq(sock, payload) do
    case SDU.encode_chunks(@lsq_proto_id, :initiator, payload) do
      {:ok, frames} -> :gen_tcp.send(sock, frames)
      {:error, _} = err -> err
    end
  end

  defp n2c_recv_lsq(sock, buf, timeout_ms) do
    framer =
      Framer.new(@lsq_proto_id,
        ingress_limit: 4_294_967_295,
        max_depth: Cbor.block_max_depth(),
        max_nodes: :infinity,
        raw: true
      )

    do_n2c_recv_lsq(sock, buf, framer, timeout_ms)
  end

  defp do_n2c_recv_lsq(sock, buf, framer, timeout_ms) do
    with {:ok, sdus, rest} <- SDU.decode_stream(buf),
         {:ok, next_framer, maybe_item} <- push_lsq_sdus(sdus, framer) do
      case maybe_item do
        {:ok, item_raw} ->
          {:ok, item_raw, rest}

        :need_more ->
          case :gen_tcp.recv(sock, 0, timeout_ms) do
            {:ok, data} -> do_n2c_recv_lsq(sock, rest <> data, next_framer, timeout_ms)
            {:error, reason} -> {:error, {:recv_failed, reason}}
          end
      end
    end
  end

  defp push_lsq_sdus([], framer), do: {:ok, framer, :need_more}

  defp push_lsq_sdus([sdu | tail], framer) do
    if sdu.protocol_id == @lsq_proto_id and sdu.mode == :responder do
      case Framer.push(framer, sdu.payload, :one) do
        {:ok, [item_raw | _], next_framer} -> {:ok, next_framer, {:ok, item_raw}}
        {:ok, [], next_framer} -> push_lsq_sdus(tail, next_framer)
        {:error, _} = err -> err
      end
    else
      push_lsq_sdus(tail, framer)
    end
  end

  defp unwrap_lsq_result(<<0x82, 0x04, 0x81, rest::binary>>), do: {:ok, rest}

  defp unwrap_lsq_result(<<0x82, 0x04, 0x9F, rest::binary>>) when byte_size(rest) >= 1 do
    sz = byte_size(rest)

    if :binary.at(rest, sz - 1) == 0xFF do
      {:ok, :binary.part(rest, 0, sz - 1)}
    else
      {:error, :invalid_indefinite_lsq_result}
    end
  end

  defp unwrap_lsq_result(bin) do
    {:error,
     {:unexpected_lsq_result_prefix, Base.encode16(:binary.part(bin, 0, min(16, byte_size(bin))))}}
  end

  defp compare_whole_utxo_maps(c_map, t_map, _report_path) when c_map == t_map do
    {%{
       "status" => "match",
       "byte_exact" => true,
       "bytes" => byte_size(c_map)
     }, 0}
  end

  defp compare_whole_utxo_maps(c_map, t_map, report_path) do
    c_index = index_utxo_map_entries(c_map)
    t_index = index_utxo_map_entries(t_map)

    c_keys = MapSet.new(Map.keys(c_index))
    t_keys = MapSet.new(Map.keys(t_index))

    only_c = MapSet.difference(c_keys, t_keys) |> MapSet.to_list() |> Enum.sort()
    only_t = MapSet.difference(t_keys, c_keys) |> MapSet.to_list() |> Enum.sort()
    common = MapSet.intersection(c_keys, t_keys)

    mismatched_values =
      Enum.reduce(common, [], fn key, acc ->
        {c_off, c_len, c_hash} = Map.fetch!(c_index, key)
        {t_off, t_len, t_hash} = Map.fetch!(t_index, key)

        if c_hash == t_hash do
          acc
        else
          c_val = :binary.part(c_map, c_off, c_len)
          t_val = :binary.part(t_map, t_off, t_len)

          if cbor_canonical_equal?(c_val, t_val) do
            acc
          else
            [{key, c_val, t_val} | acc]
          end
        end
      end)
      |> Enum.reverse()

    if only_c == [] and only_t == [] and mismatched_values == [] do
      {%{
         "status" => "match",
         "byte_exact" => false,
         "utxo_count" => map_size(c_index),
         "oracle_bytes" => byte_size(c_map),
         "tonic_bytes" => byte_size(t_map)
       }, 0}
    else
      diffs_dir = Path.join(Path.dirname(report_path), "state_parity_diffs")
      File.mkdir_p!(diffs_dir)
      diff_file = Path.join(diffs_dir, "utxo_whole_diff.json")

      sample_only_c = Enum.take(only_c, 20) |> Enum.map(&format_tx_in_key/1)
      sample_only_t = Enum.take(only_t, 20) |> Enum.map(&format_tx_in_key/1)

      sample_changed =
        Enum.take(mismatched_values, 20)
        |> Enum.map(fn {k, cv, tv} ->
          %{
            "tx_in" => format_tx_in_key(k),
            "oracle_cbor" => Base.encode16(cv, case: :lower),
            "tonic_cbor" => Base.encode16(tv, case: :lower)
          }
        end)

      summary = %{
        "oracle_count" => map_size(c_index),
        "tonic_count" => map_size(t_index),
        "missing_in_tonic_count" => length(only_c),
        "extra_in_tonic_count" => length(only_t),
        "value_mismatch_count" => length(mismatched_values),
        "only_oracle_sample" => sample_only_c,
        "only_tonic_sample" => sample_only_t,
        "changed_sample" => sample_changed
      }

      File.write!(diff_file, JSON.encode!(summary))

      {%{
         "status" => "mismatch",
         "diff_file" => diff_file,
         "summary" => summary
       }, 1}
    end
  end

  defp index_utxo_map_entries(bin) do
    size = byte_size(bin)
    <<first, _::binary>> = bin
    major = first >>> 5
    ai = first &&& 0x1F

    if major != 5 do
      Mix.raise("Expected CBOR map for UTxOWhole, got major=#{major}")
    end

    if ai == 31 do
      scan_indef_utxo_map(bin, 1, size, %{})
    else
      {count, pos} = read_cbor_arg(ai, bin, 1)
      scan_fixed_utxo_map(bin, count, pos, size, %{})
    end
  end

  defp scan_indef_utxo_map(bin, pos, size, acc) do
    if pos < size and :binary.at(bin, pos) == 0xFF do
      acc
    else
      {key_raw, pos1} = scan_cbor_item(bin, pos)
      {val_off, val_len, pos2} = scan_cbor_span(bin, pos1)
      key = decode_tx_in_key(key_raw)
      hash = :crypto.hash(:sha256, :binary.part(bin, val_off, val_len))
      scan_indef_utxo_map(bin, pos2, size, Map.put(acc, key, {val_off, val_len, hash}))
    end
  end

  defp scan_fixed_utxo_map(_bin, 0, _pos, _size, acc), do: acc

  defp scan_fixed_utxo_map(bin, count, pos, size, acc) do
    {key_raw, pos1} = scan_cbor_item(bin, pos)
    {val_off, val_len, pos2} = scan_cbor_span(bin, pos1)
    key = decode_tx_in_key(key_raw)
    hash = :crypto.hash(:sha256, :binary.part(bin, val_off, val_len))
    scan_fixed_utxo_map(bin, count - 1, pos2, size, Map.put(acc, key, {val_off, val_len, hash}))
  end

  defp scan_cbor_item(bin, pos) do
    {off, len, next_pos} = scan_cbor_span(bin, pos)
    {:binary.part(bin, off, len), next_pos}
  end

  defp scan_cbor_span(bin, pos) do
    st = %CborScanner{pos: pos, stack: [1], max_depth: Cbor.block_max_depth(), depth: 0}

    case CborScanner.scan(st, bin) do
      {:complete, end_pos, _} -> {pos, end_pos - pos, end_pos}
      other -> Mix.raise("Failed to scan UTxO CBOR item at pos=#{pos}: #{inspect(other)}")
    end
  end

  defp decode_tx_in_key(<<0x82, 0x58, 32, txid::binary-size(32), v>>) when v <= 23 do
    {txid, v}
  end

  defp decode_tx_in_key(<<0x82, 0x58, 32, txid::binary-size(32), 24, v>>), do: {txid, v}

  defp decode_tx_in_key(<<0x82, 0x58, 32, txid::binary-size(32), 25, v::16-big>>), do: {txid, v}

  defp decode_tx_in_key(raw) do
    {:ok, %Cbor.Annotated{term: {:array, [%{term: {:bytes, txid}}, %{term: {:uint, idx}}]}}} =
      Cbor.decode(raw)

    {txid, idx}
  end

  defp format_tx_in_key({txid, idx}) do
    Base.encode16(txid, case: :lower) <> "#" <> Integer.to_string(idx)
  end

  defp cbor_canonical_equal?(a, b) do
    ua = upgrade_legacy_tx_out(a)
    ub = upgrade_legacy_tx_out(b)

    if ua == ub do
      true
    else
      case {Cbor.normalize(ua), Cbor.normalize(ub)} do
        {{:ok, na}, {:ok, nb}} -> na == nb
        _ -> false
      end
    end
  end

  defp upgrade_legacy_tx_out(<<0x82, _::binary>> = bin) do
    size = byte_size(bin)
    {a_off, a_len, p1} = scan_cbor_span(bin, 1)
    {v_off, v_len, p2} = scan_cbor_span(bin, p1)

    if p2 == size do
      <<0xA2, 0x00, :binary.part(bin, a_off, a_len)::binary, 0x01,
        :binary.part(bin, v_off, v_len)::binary>>
    else
      bin
    end
  end

  defp upgrade_legacy_tx_out(<<0x83, _::binary>> = bin) do
    size = byte_size(bin)
    {a_off, a_len, p1} = scan_cbor_span(bin, 1)
    {v_off, v_len, p2} = scan_cbor_span(bin, p1)
    {d_off, d_len, p3} = scan_cbor_span(bin, p2)

    if p3 == size do
      <<0xA3, 0x00, :binary.part(bin, a_off, a_len)::binary, 0x01,
        :binary.part(bin, v_off, v_len)::binary, 0x02, 0x82, 0x00,
        :binary.part(bin, d_off, d_len)::binary>>
    else
      bin
    end
  end

  defp upgrade_legacy_tx_out(bin), do: bin

  defp read_cbor_arg(ai, _bin, pos) when ai < 24, do: {ai, pos}
  defp read_cbor_arg(24, bin, pos), do: {:binary.at(bin, pos), pos + 1}

  defp read_cbor_arg(25, bin, pos) do
    <<_::binary-size(pos), v::16-big, _::binary>> = bin
    {v, pos + 2}
  end

  defp read_cbor_arg(26, bin, pos) do
    <<_::binary-size(pos), v::32-big, _::binary>> = bin
    {v, pos + 4}
  end

  defp read_cbor_arg(27, bin, pos) do
    <<_::binary-size(pos), v::64-big, _::binary>> = bin
    {v, pos + 8}
  end
end
