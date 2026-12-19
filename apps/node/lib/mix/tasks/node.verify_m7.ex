defmodule Mix.Tasks.Node.VerifyM7 do
  use Mix.Task

  alias TonicNode.{ChainDB, Config}

  @default_snapshot "oracle/data/preprod/saved_snapshots/141091162"
  @oracle_db "oracle/data/preprod/db"
  @oracle_socket "oracle/socket/preprod.socket"
  @oracle_host "127.0.0.1"
  @oracle_port 3001
  @keys_dir "oracle/data/keys"

  @impl Mix.Task
  def run(args) do
    Application.ensure_all_started(:tonic_crypto)
    Application.ensure_all_started(:network)

    {opts, _, _} =
      OptionParser.parse(args,
        strict: [
          snapshot_dir: :string,
          oracle_host: :string,
          oracle_port: :integer,
          oracle_socket: :string,
          sync_timeout_ms: :integer,
          peer_timeout_ms: :integer,
          no_submit: :boolean
        ]
      )

    node_bin = require_executable!("cardano-node")
    cli_bin = require_executable!("cardano-cli")
    config_dir = preprod_config_dir(node_bin)
    snapshot_dir = Keyword.get(opts, :snapshot_dir, @default_snapshot)
    oracle_host = Keyword.get(opts, :oracle_host, @oracle_host)
    oracle_port = Keyword.get_lazy(opts, :oracle_port, &detect_oracle_port/0)
    oracle_socket = Keyword.get(opts, :oracle_socket, @oracle_socket)
    sync_timeout_ms = Keyword.get(opts, :sync_timeout_ms, 600_000)
    peer_timeout_ms = Keyword.get(opts, :peer_timeout_ms, 240_000)

    if not File.dir?(snapshot_dir), do: Mix.raise("snapshot directory not found: #{snapshot_dir}")

    if not File.exists?(oracle_socket),
      do: Mix.raise("preprod oracle socket not found: #{oracle_socket}")

    rand = System.unique_integer([:positive])
    tmp_dir = "/tmp/tonic-m7-#{rand}"
    tonic_data = Path.join(tmp_dir, "tonic_db")
    tonic_sock = "/tmp/tonic-m7-node-#{rand}.sock"
    hpeer_dir = Path.join(tmp_dir, "hpeer")
    hpeer_sock = "/tmp/tonic-m7-hpeer-#{rand}.sock"
    work_dir = Path.join(tmp_dir, "txwork")

    File.mkdir_p!(tonic_data)
    File.mkdir_p!(work_dir)

    try do
      oracle_tip = query_cli_tip!(cli_bin, oracle_socket)

      Mix.shell().info(
        "Oracle tip: block=#{oracle_tip["block"]} slot=#{oracle_tip["slot"]} epoch=#{oracle_tip["epoch"]}"
      )

      {:ok, cfg} =
        Config.load(
          network: :preprod,
          config_path: Path.join(config_dir, "config.json"),
          data_dir: tonic_data,
          socket_path: tonic_sock,
          listen_host: {127, 0, 0, 1},
          listen_port: 0,
          metrics_host: {127, 0, 0, 1},
          metrics_port: 0,
          snapshot_dir: snapshot_dir,
          peers: [%{host: oracle_host, port: oracle_port, trusted: true}],
          validate_headers: true
        )

      t0 = System.monotonic_time(:millisecond)
      {:ok, sup} = TonicNode.start_link(config: cfg)
      pids = TonicNode.pids(sup)
      boot_ms = System.monotonic_time(:millisecond) - t0
      {:ok, init_tip} = ChainDB.tip(pids.chain_db)
      n2n_port = Network.N2N.Server.port(pids.n2n_server)
      metrics_port = wait_metrics_port!(pids.metrics)

      Mix.shell().info(
        "Check 1: Tonic booted from #{snapshot_dir} in #{boot_ms}ms at slot=#{elem(init_tip.point, 0)} block=#{init_tip.block_no} n2n_port=#{n2n_port} metrics_port=#{metrics_port}"
      )

      synced_tip = wait_until_synced!(pids.chain_db, cli_bin, oracle_socket, sync_timeout_ms)
      sync_ms = System.monotonic_time(:millisecond) - t0 - boot_ms
      blocks_synced = synced_tip.block_no - init_tip.block_no

      Mix.shell().info(
        "Check 1 PASSED: synced #{blocks_synced} real Conway blocks in #{sync_ms}ms to block=#{synced_tip.block_no} slot=#{elem(synced_tip.point, 0)}"
      )

      verify_cli_tip!(cli_bin, tonic_sock, oracle_socket, pids.chain_db)
      verify_cli_pparams!(cli_bin, tonic_sock)
      utxo = verify_cli_utxo!(cli_bin, tonic_sock)

      if Keyword.get(opts, :no_submit, false) do
        Mix.shell().info("Check 4 SKIPPED (--no-submit)")
      else
        verify_cli_tx_submit!(
          cli_bin,
          tonic_sock,
          oracle_socket,
          pids.mempool,
          work_dir,
          synced_tip,
          utxo
        )
      end

      verify_haskell_peer!(
        node_bin,
        cli_bin,
        config_dir,
        snapshot_dir,
        hpeer_dir,
        hpeer_sock,
        n2n_port,
        metrics_port,
        pids.chain_db,
        init_tip,
        synced_tip,
        peer_timeout_ms
      )

      if Process.alive?(sup), do: TonicNode.stop(sup)
      Mix.shell().info("M7 LIVE VERIFICATION: ALL CHECKS PASSED")
    after
      File.rm(tonic_sock)
      File.rm(hpeer_sock)
      File.rm_rf(tmp_dir)
    end
  end

  defp require_executable!(name) do
    case System.find_executable(name) do
      nil -> Mix.raise("#{name} not found in PATH")
      path -> path
    end
  end

  defp preprod_config_dir(node_bin) do
    dir = Path.expand("../share/cardano-node/preprod", Path.dirname(node_bin))

    if not File.exists?(Path.join(dir, "config.json")),
      do: Mix.raise("preprod config not found in #{dir}")

    dir
  end

  defp detect_oracle_port do
    log_path = "oracle/data/preprod/node.log"

    with true <- File.regular?(log_path),
         {:ok, content} <- File.read(log_path),
         matches when matches != [] <-
           Regex.scan(~r/TrServerStarted \[(?:0\.0\.0\.0|127\.0\.0\.1):(\d+)/, content),
         [_, port_str] <- List.last(matches),
         {port, ""} <- Integer.parse(port_str) do
      port
    else
      _ -> @oracle_port
    end
  end

  defp wait_metrics_port!(metrics_pid, attempts \\ 50) do
    case TonicNode.Metrics.port(metrics_pid) do
      p when is_integer(p) and p > 0 ->
        p

      _ when attempts > 0 ->
        Process.sleep(50)
        wait_metrics_port!(metrics_pid, attempts - 1)

      _ ->
        Mix.raise("metrics server failed to bind port")
    end
  end

  defp query_cli_tip!(cli_bin, socket_path) do
    {out, 0} =
      System.cmd(cli_bin, ["query", "tip", "--testnet-magic", "1", "--socket-path", socket_path],
        stderr_to_stdout: true
      )

    JSON.decode!(out)
  end

  defp wait_until_synced!(chain_db, cli_bin, oracle_socket, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_synced(chain_db, cli_bin, oracle_socket, deadline, nil)
  end

  defp do_wait_synced(chain_db, cli_bin, oracle_socket, deadline, last_bno) do
    {:ok, tip} = ChainDB.tip(chain_db)
    oracle = query_cli_tip!(cli_bin, oracle_socket)
    target_bno = oracle["block"]

    if tip != :origin and tip.block_no >= target_bno - 2 do
      tip
    else
      if System.monotonic_time(:millisecond) > deadline do
        Mix.raise("timed out syncing to oracle tip #{inspect(oracle)} (tonic=#{inspect(tip)})")
      end

      if tip.block_no != last_bno do
        Mix.shell().info(
          "  sync progress: tonic_block=#{tip.block_no} / oracle_block=#{target_bno}"
        )
      end

      Process.sleep(1_000)
      do_wait_synced(chain_db, cli_bin, oracle_socket, deadline, tip.block_no)
    end
  end

  defp verify_cli_tip!(cli_bin, tonic_sock, oracle_socket, chain_db) do
    {tonic_tip, oracle_tip} =
      wait_common_or_ahead_tip!(cli_bin, tonic_sock, oracle_socket, 15_000)

    cond do
      tonic_tip["era"] != "Conway" ->
        Mix.raise("Check 2 FAILED: expected era Conway, got #{inspect(tonic_tip)}")

      abs(tonic_tip["block"] - oracle_tip["block"]) > 5 ->
        Mix.raise(
          "Check 2 FAILED: tonic block #{tonic_tip["block"]} diverges from oracle #{oracle_tip["block"]}"
        )

      tonic_tip["epoch"] != oracle_tip["epoch"] ->
        Mix.raise(
          "Check 2 FAILED: tonic epoch #{tonic_tip["epoch"]} != oracle #{oracle_tip["epoch"]}"
        )

      abs(tonic_tip["slotInEpoch"] - oracle_tip["slotInEpoch"]) > 300 ->
        Mix.raise(
          "Check 2 FAILED: slotInEpoch mismatch #{inspect(tonic_tip)} vs #{inspect(oracle_tip)}"
        )

      true ->
        :ok
    end

    oracle_hash = String.downcase(oracle_tip["hash"] || "")

    tonic_hash_at_oracle =
      cond do
        tonic_tip["block"] == oracle_tip["block"] ->
          String.downcase(tonic_tip["hash"] || "")

        tonic_tip["block"] > oracle_tip["block"] ->
          case ChainDB.hash_at_block_no(chain_db, oracle_tip["block"]) do
            {:ok, %{hash: h}} -> Base.encode16(h, case: :lower)
            _ -> nil
          end

        true ->
          nil
      end

    if tonic_hash_at_oracle != oracle_hash or oracle_hash == "" do
      Mix.raise(
        "Check 2 FAILED: hash mismatch at block #{oracle_tip["block"]}: tonic=#{inspect(tonic_hash_at_oracle)} oracle=#{inspect(oracle_hash)}"
      )
    end

    Mix.shell().info(
      "Check 2 PASSED: cardano-cli query tip (hash=#{oracle_hash}) -> #{inspect(tonic_tip)}"
    )
  end

  defp wait_common_or_ahead_tip!(cli_bin, tonic_sock, oracle_socket, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_common_tip(cli_bin, tonic_sock, oracle_socket, deadline)
  end

  defp do_wait_common_tip(cli_bin, tonic_sock, oracle_socket, deadline) do
    tonic_tip = query_cli_tip!(cli_bin, tonic_sock)
    oracle_tip = query_cli_tip!(cli_bin, oracle_socket)

    if tonic_tip["block"] >= oracle_tip["block"] or System.monotonic_time(:millisecond) > deadline do
      {tonic_tip, oracle_tip}
    else
      Process.sleep(500)
      do_wait_common_tip(cli_bin, tonic_sock, oracle_socket, deadline)
    end
  end

  defp verify_cli_pparams!(cli_bin, tonic_sock) do
    {out, status} =
      System.cmd(
        cli_bin,
        ["query", "protocol-parameters", "--testnet-magic", "1", "--socket-path", tonic_sock],
        stderr_to_stdout: true
      )

    if status != 0 do
      Mix.raise("Check 3a FAILED: protocol-parameters exit #{status}: #{out}")
    end

    pp = JSON.decode!(out)

    if not is_integer(pp["txFeePerByte"]) or not is_integer(pp["maxTxSize"]) do
      Mix.raise("Check 3a FAILED: invalid protocol-parameters JSON: #{inspect(pp)}")
    end

    Mix.shell().info(
      "Check 3a PASSED: cardano-cli query protocol-parameters -> maxTxSize=#{pp["maxTxSize"]} txFeePerByte=#{pp["txFeePerByte"]}"
    )
  end

  defp verify_cli_utxo!(cli_bin, tonic_sock) do
    addr_path = Path.join(@keys_dir, "preview.addr")
    if not File.regular?(addr_path), do: Mix.raise("Check 3b FAILED: missing #{addr_path}")
    addr = addr_path |> File.read!() |> String.trim()

    {out_addr, status_addr} =
      System.cmd(
        cli_bin,
        ["query", "utxo", "--address", addr, "--testnet-magic", "1", "--socket-path", tonic_sock],
        stderr_to_stdout: true
      )

    if status_addr != 0 do
      Mix.raise("Check 3b FAILED: query utxo --address exit #{status_addr}: #{out_addr}")
    end

    utxos = JSON.decode!(out_addr)

    case Enum.max_by(utxos, fn {_k, v} -> get_in(v, ["value", "lovelace"]) || 0 end, fn -> nil end) do
      nil ->
        Mix.raise("Check 3b FAILED: no funded UTxOs found at #{addr} on Tonic")

      {tx_in, info} ->
        lovelace = get_in(info, ["value", "lovelace"])

        {out_in, status_in} =
          System.cmd(
            cli_bin,
            [
              "query",
              "utxo",
              "--tx-in",
              tx_in,
              "--testnet-magic",
              "1",
              "--socket-path",
              tonic_sock
            ],
            stderr_to_stdout: true
          )

        if status_in != 0 do
          Mix.raise("Check 3b FAILED: query utxo --tx-in #{tx_in} exit #{status_in}: #{out_in}")
        end

        utxos_in = JSON.decode!(out_in)

        if not Map.has_key?(utxos_in, tx_in) do
          Mix.raise("Check 3b FAILED: query utxo --tx-in missing #{tx_in}: #{out_in}")
        end

        Mix.shell().info(
          "Check 3b PASSED: cardano-cli query utxo -> #{tx_in} (#{lovelace} lovelace)"
        )

        %{addr: addr, tx_in: tx_in, lovelace: lovelace}
    end
  end

  defp verify_cli_tx_submit!(cli_bin, tonic_sock, oracle_socket, mempool, work_dir, tip, utxo) do
    skey_path = Path.join(@keys_dir, "payment.skey")
    if not File.regular?(skey_path), do: Mix.raise("Check 4 FAILED: missing #{skey_path}")

    tip_slot = elem(tip.point, 0)
    ttl = tip_slot + 1_000
    bogus_in = String.duplicate("0", 64) <> "#0"

    bad_raw = Path.join(work_dir, "bad.raw")
    bad_signed = Path.join(work_dir, "bad.signed")

    build_and_sign_tx!(
      cli_bin,
      bogus_in,
      utxo.addr,
      1_000_000,
      200_000,
      ttl,
      skey_path,
      bad_raw,
      bad_signed
    )

    {bad_out, bad_status} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "submit",
          "--testnet-magic",
          "1",
          "--socket-path",
          tonic_sock,
          "--tx-file",
          bad_signed
        ],
        stderr_to_stdout: true
      )

    if bad_status == 0 do
      Mix.raise("Check 4a FAILED: bogus tx unexpectedly accepted: #{bad_out}")
    end

    if String.contains?(bad_out, "DeserialiseFailure") or
         String.contains?(bad_out, "DecoderError") do
      Mix.raise("Check 4a FAILED: CBOR decode error on rejection: #{bad_out}")
    end

    if not String.contains?(bad_out, "BadInputsUTxO") do
      Mix.raise("Check 4a FAILED: expected BadInputsUTxO in rejection, got: #{bad_out}")
    end

    Mix.shell().info(
      "Check 4a PASSED: invalid tx cleanly rejected with BadInputsUTxO -> #{String.trim(bad_out)}"
    )

    fee = 250_000
    change = utxo.lovelace - fee

    if change < 1_000_000,
      do: Mix.raise("Check 4b FAILED: insufficient funds in #{utxo.tx_in} (#{utxo.lovelace})")

    good_raw = Path.join(work_dir, "good.raw")
    good_signed = Path.join(work_dir, "good.signed")

    build_and_sign_tx!(
      cli_bin,
      utxo.tx_in,
      utxo.addr,
      change,
      fee,
      ttl,
      skey_path,
      good_raw,
      good_signed
    )

    {txid_out, 0} =
      System.cmd(
        cli_bin,
        ["conway", "transaction", "txid", "--output-text", "--tx-file", good_signed],
        stderr_to_stdout: true
      )

    txid_hex = String.trim(txid_out)
    txid_bytes = Base.decode16!(txid_hex, case: :mixed)

    {good_out, good_status} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "submit",
          "--testnet-magic",
          "1",
          "--socket-path",
          tonic_sock,
          "--tx-file",
          good_signed
        ],
        stderr_to_stdout: true
      )

    if good_status != 0 do
      Mix.raise("Check 4b FAILED: valid tx rejected (#{good_status}): #{good_out}")
    end

    if not Mempool.has_tx?(mempool, txid_bytes) do
      Mix.raise("Check 4b FAILED: valid tx #{txid_hex} not present in Tonic mempool after submit")
    end

    prop_mode =
      wait_tx_propagated_to_oracle!(cli_bin, oracle_socket, txid_hex, utxo.tx_in, 60_000)

    Mix.shell().info(
      "Check 4b PASSED: valid tx submitted (#{txid_hex}), in_mempool=true, oracle_propagation=#{prop_mode} -> #{String.trim(good_out)}"
    )
  end

  defp wait_tx_propagated_to_oracle!(cli_bin, oracle_socket, txid_hex, spent_tx_in, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_tx_oracle(cli_bin, oracle_socket, txid_hex, spent_tx_in, deadline)
  end

  defp do_wait_tx_oracle(cli_bin, oracle_socket, txid_hex, spent_tx_in, deadline) do
    in_oracle_mp? =
      case System.cmd(
             cli_bin,
             [
               "query",
               "tx-mempool",
               "--testnet-magic",
               "1",
               "--socket-path",
               oracle_socket,
               "tx-exists",
               txid_hex
             ],
             stderr_to_stdout: true
           ) do
        {out, 0} ->
          case JSON.decode(out) do
            {:ok, %{"exists" => true}} -> true
            _ -> false
          end

        _ ->
          false
      end

    if in_oracle_mp? do
      :tx_mempool
    else
      spent_on_oracle? =
        case System.cmd(
               cli_bin,
               [
                 "query",
                 "utxo",
                 "--tx-in",
                 spent_tx_in,
                 "--testnet-magic",
                 "1",
                 "--socket-path",
                 oracle_socket
               ],
               stderr_to_stdout: true
             ) do
          {u_out, 0} ->
            case JSON.decode(u_out) do
              {:ok, m} when is_map(m) -> map_size(m) == 0
              _ -> false
            end

          _ ->
            false
        end

      if spent_on_oracle? do
        :confirmed_on_oracle
      else
        if System.monotonic_time(:millisecond) > deadline do
          Mix.raise(
            "Check 4b FAILED: tx #{txid_hex} did not propagate via TxSubmission2 to oracle within timeout"
          )
        end

        Process.sleep(1_000)
        do_wait_tx_oracle(cli_bin, oracle_socket, txid_hex, spent_tx_in, deadline)
      end
    end
  end

  defp build_and_sign_tx!(
         cli_bin,
         tx_in,
         addr,
         lovelace_out,
         fee,
         ttl,
         skey_path,
         raw_path,
         signed_path
       ) do
    {out1, s1} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "build-raw",
          "--tx-in",
          tx_in,
          "--tx-out",
          "#{addr}+#{lovelace_out}",
          "--invalid-hereafter",
          Integer.to_string(ttl),
          "--fee",
          Integer.to_string(fee),
          "--out-file",
          raw_path
        ],
        stderr_to_stdout: true
      )

    if s1 != 0, do: Mix.raise("transaction build-raw failed: #{out1}")

    {out2, s2} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "sign",
          "--tx-body-file",
          raw_path,
          "--signing-key-file",
          skey_path,
          "--testnet-magic",
          "1",
          "--out-file",
          signed_path
        ],
        stderr_to_stdout: true
      )

    if s2 != 0, do: Mix.raise("transaction sign failed: #{out2}")
  end

  defp verify_haskell_peer!(
         node_bin,
         cli_bin,
         config_dir,
         snapshot_dir,
         hpeer_dir,
         hpeer_sock,
         tonic_port,
         metrics_port,
         chain_db,
         init_tip,
         tonic_tip,
         timeout_ms
       ) do
    snap_name = Path.basename(snapshot_dir)
    snap_slot = String.to_integer(snap_name)
    {snap_chunk, _rel} = Storage.Immutable.slot_to_chunk_rel(snap_slot)
    db_dir = Path.join(hpeer_dir, "db")
    imm_dir = Path.join(db_dir, "immutable")
    vol_dir = Path.join(db_dir, "volatile")
    led_dir = Path.join([db_dir, "ledger", snap_name])
    File.mkdir_p!(imm_dir)
    File.mkdir_p!(vol_dir)
    File.mkdir_p!(led_dir)

    src_imm = Path.join(@oracle_db, "immutable")

    0..snap_chunk
    |> Enum.each(fn idx ->
      prefix = String.pad_leading(Integer.to_string(idx), 5, "0")

      for ext <- ["chunk", "primary", "secondary"] do
        name = "#{prefix}.#{ext}"
        src = Path.join(src_imm, name)
        if File.regular?(src), do: :ok = File.ln(src, Path.join(imm_dir, name))
      end
    end)

    for file <- ["meta", "state", "tables"] do
      File.cp!(Path.join(snapshot_dir, file), Path.join(led_dir, file))
    end

    File.cp!(Path.join(@oracle_db, "protocolMagicId"), Path.join(db_dir, "protocolMagicId"))
    File.write!(Path.join(db_dir, "clean"), "")

    cfg_path = Path.join(hpeer_dir, "config.json")
    topo_path = Path.join(hpeer_dir, "topology.json")
    log_path = Path.join(hpeer_dir, "node.log")

    base_cfg = config_dir |> Path.join("config.json") |> File.read!() |> JSON.decode!()

    hpeer_cfg =
      if Map.has_key?(base_cfg, "Configuration") do
        base_cfg
        |> put_in(
          ["Configuration", "Protocol", "ByronGenesisFile"],
          Path.join(config_dir, "byron-genesis.json")
        )
        |> put_in(
          ["Configuration", "Protocol", "ShelleyGenesisFile"],
          Path.join(config_dir, "shelley-genesis.json")
        )
        |> put_in(
          ["Configuration", "Protocol", "AlonzoGenesisFile"],
          Path.join(config_dir, "alonzo-genesis.json")
        )
        |> put_in(
          ["Configuration", "Protocol", "ConwayGenesisFile"],
          Path.join(config_dir, "conway-genesis.json")
        )
        |> put_in(["Configuration", "Consensus", "ConsensusMode"], "PraosMode")
        |> put_in(["Configuration", "Network", "PeerSharing"], false)
        |> put_in(["Configuration", "HermodTracing", "TraceOptions", "", "backends"], [
          "Stdout HumanFormatColoured"
        ])
      else
        base_cfg
        |> Map.put("ByronGenesisFile", Path.join(config_dir, "byron-genesis.json"))
        |> Map.put("ShelleyGenesisFile", Path.join(config_dir, "shelley-genesis.json"))
        |> Map.put("AlonzoGenesisFile", Path.join(config_dir, "alonzo-genesis.json"))
        |> Map.put("ConwayGenesisFile", Path.join(config_dir, "conway-genesis.json"))
        |> Map.put("ConsensusMode", "PraosMode")
        |> Map.put("PeerSharing", false)
        |> put_in(["TraceOptions", "", "backends"], ["Stdout HumanFormatColoured"])
      end

    hpeer_topo = %{
      "bootstrapPeers" => [],
      "localRoots" => [
        %{
          "accessPoints" => [%{"address" => "127.0.0.1", "port" => tonic_port}],
          "advertise" => false,
          "trustable" => true,
          "valency" => 1
        }
      ],
      "publicRoots" => [],
      "useLedgerAfterSlot" => -1
    }

    File.write!(cfg_path, JSON.encode!(hpeer_cfg))
    File.write!(topo_path, JSON.encode!(hpeer_topo))

    served_before = parse_metric(fetch_metrics(metrics_port), "tonic_blocks_served_total") || 0
    chunk_tail_est = div(max((snap_chunk + 1) * 21_600 - snap_slot, 0), 10) + 20
    min_served_delta = max(tonic_tip.block_no - init_tip.block_no - chunk_tail_est, 1)

    sh_bin = require_executable!("sh")

    cmd =
      "exec \"#{node_bin}\" run" <>
        " --config \"#{cfg_path}\"" <>
        " --topology \"#{topo_path}\"" <>
        " --database-path \"#{db_dir}\"" <>
        " --socket-path \"#{hpeer_sock}\"" <>
        " --host-addr 127.0.0.1" <>
        " --port 0" <>
        " >>\"#{log_path}\" 2>&1"

    port = Port.open({:spawn_executable, sh_bin}, [:binary, :exit_status, args: ["-c", cmd]])
    {:os_pid, os_pid} = Port.info(port, :os_pid)

    Mix.shell().info(
      "Check 5: started 2nd Haskell cardano-node os_pid=#{os_pid} connecting to Tonic port=#{tonic_port}"
    )

    try do
      {hpeer_tip, served_delta, metrics_body} =
        wait_haskell_peer_sync!(
          cli_bin,
          hpeer_sock,
          chain_db,
          tonic_tip,
          metrics_port,
          served_before,
          min_served_delta,
          timeout_ms,
          log_path
        )

      Mix.shell().info(
        "Check 5 PASSED: Haskell peer synced exclusively from Tonic (served_delta=#{served_delta}, hash=#{hpeer_tip["hash"]}) -> block=#{hpeer_tip["block"]} slot=#{hpeer_tip["slot"]}"
      )

      Mix.shell().info("Metrics excerpt:\n" <> extract_relevant_metrics(metrics_body))
    after
      System.cmd("kill", ["-TERM", Integer.to_string(os_pid)], stderr_to_stdout: true)
      Process.sleep(500)
      System.cmd("kill", ["-KILL", Integer.to_string(os_pid)], stderr_to_stdout: true)
      catch_port_close(port)
    end
  end

  defp wait_haskell_peer_sync!(
         cli_bin,
         hpeer_sock,
         chain_db,
         tonic_tip,
         metrics_port,
         served_before,
         min_served_delta,
         timeout_ms,
         log_path
       ) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    target_block = tonic_tip.block_no

    do_wait_hpeer(
      cli_bin,
      hpeer_sock,
      chain_db,
      target_block,
      metrics_port,
      served_before,
      min_served_delta,
      deadline,
      log_path
    )
  end

  defp do_wait_hpeer(
         cli_bin,
         hpeer_sock,
         chain_db,
         target_block,
         metrics_port,
         served_before,
         min_served_delta,
         deadline,
         log_path
       ) do
    if System.monotonic_time(:millisecond) > deadline do
      tail =
        if File.regular?(log_path),
          do: File.read!(log_path) |> String.slice(-2000, 2000),
          else: ""

      Mix.raise(
        "Check 5 FAILED: timed out waiting for Haskell peer to sync from Tonic.\nLog tail:\n#{tail}"
      )
    end

    with true <- File.exists?(hpeer_sock),
         {out, 0} <-
           System.cmd(
             cli_bin,
             ["query", "tip", "--testnet-magic", "1", "--socket-path", hpeer_sock],
             stderr_to_stdout: true
           ),
         {:ok, tip} <- JSON.decode(out),
         true <- is_integer(tip["block"]) and tip["block"] >= target_block,
         {:ok, %{hash: expected_hash}} <- ChainDB.hash_at_block_no(chain_db, tip["block"]),
         true <- String.downcase(tip["hash"] || "") == Base.encode16(expected_hash, case: :lower),
         metrics_body <- fetch_metrics(metrics_port),
         blocks_served when is_integer(blocks_served) <-
           parse_metric(metrics_body, "tonic_blocks_served_total"),
         served_delta = blocks_served - served_before,
         true <- served_delta >= min_served_delta do
      {tip, served_delta, metrics_body}
    else
      _ ->
        Process.sleep(1_000)

        do_wait_hpeer(
          cli_bin,
          hpeer_sock,
          chain_db,
          target_block,
          metrics_port,
          served_before,
          min_served_delta,
          deadline,
          log_path
        )
    end
  end

  defp fetch_metrics(port) do
    case :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 2_000) do
      {:ok, sock} ->
        :ok =
          :gen_tcp.send(
            sock,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
          )

        body = recv_all(sock, [])
        :gen_tcp.close(sock)
        body

      _ ->
        ""
    end
  end

  defp recv_all(sock, acc) do
    case :gen_tcp.recv(sock, 0, 2_000) do
      {:ok, chunk} -> recv_all(sock, [chunk | acc])
      {:error, :closed} -> IO.iodata_to_binary(Enum.reverse(acc))
      _ -> ""
    end
  end

  defp parse_metric(body, name) do
    case Regex.run(~r/^#{Regex.escape(name)}\s+(\d+)/m, body) do
      [_, val] -> String.to_integer(val)
      _ -> nil
    end
  end

  defp extract_relevant_metrics(body) do
    body
    |> String.split("\n")
    |> Enum.filter(fn line ->
      String.starts_with?(line, "tonic_chain_tip_") or
        String.starts_with?(line, "tonic_blocks_served_total") or
        String.starts_with?(line, "tonic_headers_served_total") or
        String.starts_with?(line, "tonic_peers_")
    end)
    |> Enum.join("\n")
  end

  defp catch_port_close(port) do
    Port.close(port)
  rescue
    _ -> :ok
  catch
    _, _ -> :ok
  end
end
