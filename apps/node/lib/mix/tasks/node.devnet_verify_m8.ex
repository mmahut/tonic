defmodule Mix.Tasks.Node.DevnetVerifyM8 do
  use Mix.Task

  alias Ledger.Rules.Bbody
  alias Plutus.{Flat, Syntax}
  alias TonicNode.{ChainDB, SoakRecorder}
  alias TonicNode.Forge.{Credentials, DoubleSignGuard, Scheduler}

  @testnet_magic 42
  @epoch_length 120
  @security_param 12
  @slots_per_kes_period 30
  @slot_length_ms 400

  @impl Mix.Task
  def run(args) do
    Application.ensure_all_started(:tonic_crypto)
    Application.ensure_all_started(:network)

    {opts, _, _} =
      OptionParser.parse(args,
        strict: [
          output: :string,
          epochs: :integer,
          timeout_ms: :integer,
          keep_tmp: :boolean
        ]
      )

    output_path = Keyword.get(opts, :output, "reports/m8-devnet-forging.json")
    target_epochs = Keyword.get(opts, :epochs, 3)
    timeout_ms = Keyword.get(opts, :timeout_ms, 360_000)
    keep_tmp = Keyword.get(opts, :keep_tmp, false)

    repo_dir = find_git_root()
    start_prov = capture_provenance!(repo_dir)
    started_at = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()

    node_bin = require_executable!("cardano-node")
    cli_bin = require_executable!("cardano-cli")
    mix_bin = require_executable!("mix")
    sh_bin = require_executable!("sh")
    cnode_version = cardano_node_version(node_bin)
    config_dir = preprod_config_dir(node_bin)

    rand = System.unique_integer([:positive])
    tmp_dir = "/tmp/tonic-m8-devnet-#{rand}"
    genesis_dir = Path.join(tmp_dir, "genesis")
    cnode_db = Path.join(tmp_dir, "cnode_db")
    tonic_db = Path.join(tmp_dir, "tonic_db")
    rollback_db = Path.join(tmp_dir, "rollback_verify_db")
    work_dir = Path.join(tmp_dir, "txwork")
    cnode_sock = "/tmp/tonic-m8-cnode-#{rand}.sock"
    tonic_sock = "/tmp/tonic-m8-tonic-#{rand}.sock"
    cnode_log = Path.join(tmp_dir, "cnode.log")
    tonic_log = Path.join(tmp_dir, "tonic.log")

    File.mkdir_p!(genesis_dir)
    File.mkdir_p!(cnode_db)
    File.mkdir_p!(tonic_db)
    File.mkdir_p!(rollback_db)
    File.mkdir_p!(work_dir)

    try do
      start_dt =
        DateTime.utc_now()
        |> DateTime.add(10, :second)
        |> DateTime.truncate(:second)

      start_iso = DateTime.to_iso8601(start_dt)
      sys_start_ms = DateTime.to_unix(start_dt, :millisecond)

      spec_path = Path.join(tmp_dir, "shelley.spec.json")
      write_shelley_spec!(spec_path)
      generate_devnet_genesis!(cli_bin, spec_path, start_iso, genesis_dir)
      shelley_json_path = Path.join(genesis_dir, "shelley-genesis.json")

      pool1_kes = Path.join([genesis_dir, "pools-keys", "pool1", "kes.skey"])
      pool1_vrf = Path.join([genesis_dir, "pools-keys", "pool1", "vrf.skey"])
      pool1_ocert = Path.join([genesis_dir, "pools-keys", "pool1", "opcert.cert"])

      pool2_kes = Path.join([genesis_dir, "pools-keys", "pool2", "kes.skey"])
      pool2_vrf = Path.join([genesis_dir, "pools-keys", "pool2", "vrf.skey"])
      pool2_ocert = Path.join([genesis_dir, "pools-keys", "pool2", "opcert.cert"])

      chmod_keys!([
        pool1_kes,
        pool1_vrf,
        pool2_kes,
        pool2_vrf,
        Path.join([genesis_dir, "utxo-keys", "utxo1", "utxo.skey"]),
        Path.join([genesis_dir, "utxo-keys", "utxo2", "utxo.skey"])
      ])

      {:ok, pool1_creds} =
        Credentials.load(
          kes_path: pool1_kes,
          vrf_path: pool1_vrf,
          ocert_path: pool1_ocert,
          max_kes_evolutions: 62
        )

      {:ok, pool2_creds} =
        Credentials.load(
          kes_path: pool2_kes,
          vrf_path: pool2_vrf,
          ocert_path: pool2_ocert,
          max_kes_evolutions: 62
        )

      tonic_pool_id_hex = Base.encode16(pool2_creds.pool_id, case: :lower)
      peer_pool_id_hex = Base.encode16(pool1_creds.pool_id, case: :lower)
      tonic_vkey_hex = Base.encode16(pool2_creds.cold_vkey, case: :lower)
      peer_vkey_hex = Base.encode16(pool1_creds.cold_vkey, case: :lower)

      cnode_port = reserve_ephemeral_port!()
      tonic_port = reserve_ephemeral_port!()
      tonic_metrics_port = reserve_ephemeral_port!()

      cnode_cfg_path = Path.join(tmp_dir, "cnode-config.json")
      cnode_topo_path = Path.join(tmp_dir, "cnode-topology.json")
      tonic_topo_path = Path.join(tmp_dir, "tonic-topology.json")
      write_cnode_config!(config_dir, genesis_dir, cnode_cfg_path)
      write_peer_topology!(tonic_port, cnode_topo_path)
      write_peer_topology!(cnode_port, tonic_topo_path)

      start_cardano_node!(
        sh_bin,
        node_bin,
        cnode_cfg_path,
        cnode_topo_path,
        cnode_db,
        cnode_sock,
        cnode_port,
        pool1_kes,
        pool1_vrf,
        pool1_ocert,
        cnode_log
      )

      tonic_run_spec = %{
        sh_bin: sh_bin,
        mix_bin: mix_bin,
        repo_dir: repo_dir,
        genesis_dir: genesis_dir,
        topo_path: tonic_topo_path,
        db_dir: tonic_db,
        sock_path: tonic_sock,
        port: tonic_port,
        metrics_port: tonic_metrics_port,
        kes_path: pool2_kes,
        vrf_path: pool2_vrf,
        ocert_path: pool2_ocert,
        log_path: tonic_log
      }

      start_tonic_node!(tonic_run_spec, false)
      wait_tonic_ready!(cli_bin, tonic_sock, tonic_metrics_port, tonic_log, timeout_ms)

      Mix.shell().info(
        "Started M8 local Conway devnet: cnode port=#{cnode_port}, tonic port=#{tonic_port} metrics=#{tonic_metrics_port}"
      )

      sched_ctx = %{
        cli_bin: cli_bin,
        cnode_sock: cnode_sock,
        shelley_json_path: shelley_json_path,
        tonic_pool_id_hex: tonic_pool_id_hex,
        tonic_vrf_path: pool2_vrf,
        peer_pool_id_hex: peer_pool_id_hex,
        peer_vrf_path: pool1_vrf
      }

      sched_state = %{
        queried_epochs: MapSet.new(),
        tonic_slots: MapSet.new(),
        peer_slots: MapSet.new()
      }

      sched_state =
        wait_both_forging!(
          cli_bin,
          cnode_sock,
          tonic_sock,
          tonic_log,
          cnode_log,
          sched_ctx,
          sched_state,
          timeout_ms
        )

      pparams_match? =
        verify_devnet_pparams_match!(
          cli_bin,
          cnode_sock,
          tonic_sock,
          Path.join(work_dir, "pparams.json")
        )

      Mix.shell().info(
        "Verified devnet Conway pparams & Plutus cost models match=#{pparams_match?}"
      )

      {tx_suite, sched_state} =
        run_devnet_tx_and_plutus_suite!(
          cli_bin,
          cnode_sock,
          tonic_sock,
          tonic_metrics_port,
          tonic_log,
          genesis_dir,
          work_dir,
          sched_ctx,
          sched_state,
          timeout_ms
        )

      Mix.shell().info(
        "Devnet tx suite complete: plain=#{tx_suite.plain_confirmed_in_tonic}, peer=#{tx_suite.peer_tx_adopted}, bad_tonic=#{tx_suite.invalid_rejected_by_tonic}, bad_peer=#{tx_suite.invalid_rejected_by_peer}, v3=#{tx_suite.v3_txid}, v2_ref=#{tx_suite.v2_txid}"
      )

      {last_forged_slot, sched_state} =
        wait_until_tonic_forged_in_epoch!(
          cli_bin,
          cnode_sock,
          tonic_sock,
          tonic_log,
          @epoch_length,
          1,
          sched_ctx,
          sched_state,
          timeout_ms
        )

      {restart_info, sched_state} =
        verify_kill9_and_restart!(
          tonic_run_spec,
          tonic_db,
          rollback_db,
          genesis_dir,
          pool2_creds.pool_id,
          last_forged_slot,
          cli_bin,
          cnode_sock,
          tonic_sock,
          tonic_metrics_port,
          tonic_log,
          sched_ctx,
          sched_state,
          timeout_ms
        )

      Mix.shell().info(
        "Verified kill -9 Scheduler double-sign refusal=#{restart_info.kill9_scheduler_refused?} and post-restart forging=#{restart_info.post_restart_forged} blocks"
      )

      target_slot = target_epochs * @epoch_length + 16

      {agreed_tip_hash, final_sched_state} =
        wait_for_slot_and_convergence!(
          cli_bin,
          cnode_sock,
          tonic_sock,
          target_slot,
          sys_start_ms,
          sched_ctx,
          sched_state,
          timeout_ms
        )

      post_restart_metrics = fetch_tonic_metrics!(tonic_metrics_port)
      stop_both_nodes_simultaneously!()

      {invalid_blocks, restart_window_disconnects, unexpected_peer_disconnects} =
        inspect_cnode_log!(
          cnode_log,
          restart_info.restart_start_utc,
          restart_info.restart_end_utc
        )

      logged_forged = parse_tonic_forged_logs!(tonic_log)
      logged_forged_slots = logged_forged |> Enum.map(& &1["slot"]) |> MapSet.new()

      {tonic_tip_hash, chain_evidence, chain_stats} =
        analyze_persisted_tonic_chain!(
          genesis_dir,
          tonic_db,
          agreed_tip_hash,
          pool2_creds.cold_vkey,
          pool1_creds.cold_vkey,
          tx_suite.v3_txid,
          tx_suite.v2_txid
        )

      total_forged =
        Map.get(restart_info.pre_crash_metrics, "tonic_forge_blocks_forged_total", 0) +
          Map.get(post_restart_metrics, "tonic_forge_blocks_forged_total", 0)

      total_blocks_rejected =
        Map.get(restart_info.pre_crash_metrics, "tonic_blocks_rejected_total", 0) +
          Map.get(post_restart_metrics, "tonic_blocks_rejected_total", 0)

      first_tonic_slot =
        case Enum.filter(chain_evidence, &(&1["issuer_vkey"] == tonic_vkey_hex)) do
          [first | _] -> first["slot"]
          [] -> 0
        end

      canonical_tonic_slots =
        chain_evidence
        |> Enum.filter(&(&1["issuer_vkey"] == tonic_vkey_hex))
        |> Enum.map(& &1["slot"])
        |> MapSet.new()

      forged_or_attempted_slots = MapSet.union(canonical_tonic_slots, logged_forged_slots)

      final_block_no = chain_stats.final_block_no
      final_slot = chain_stats.final_slot

      missed_leader_list =
        final_sched_state.tonic_slots
        |> Enum.filter(fn s ->
          s >= first_tonic_slot and s <= final_slot and
            (s < restart_info.restart_start_slot - 2 or s > restart_info.restart_end_slot + 2)
        end)
        |> Enum.reject(fn s ->
          MapSet.member?(forged_or_attempted_slots, s) or
            MapSet.member?(final_sched_state.peer_slots, s)
        end)
        |> Enum.sort()

      missed_leader_slots = length(missed_leader_list)
      epochs_completed = div(final_slot, @epoch_length)
      tips_match? = agreed_tip_hash != "" and tonic_tip_hash == agreed_tip_hash

      v3_confirmed_deep? =
        is_integer(chain_stats.v3_block_no) and
          final_block_no - chain_stats.v3_block_no >= @security_param

      v2_confirmed_deep? =
        is_integer(chain_stats.v2_block_no) and
          final_block_no - chain_stats.v2_block_no >= @security_param

      end_prov = capture_provenance!(repo_dir)

      if start_prov.commit != end_prov.commit or start_prov.digest != end_prov.digest or
           not start_prov.clean? or not end_prov.clean? do
        Mix.raise(
          "Provenance mismatch or dirty worktree during devnet run: start=#{inspect(start_prov)} end=#{inspect(end_prov)}"
        )
      end

      passed? =
        epochs_completed >= target_epochs and
          total_forged > 0 and
          chain_stats.tonic_blocks > 0 and
          chain_stats.peer_blocks > 0 and
          chain_stats.txs_in_tonic_blocks >= 3 and
          chain_stats.plutus_txs_in_tonic_blocks >= 2 and
          v3_confirmed_deep? and
          v2_confirmed_deep? and
          pparams_match? and
          tx_suite.plain_confirmed_in_tonic and
          tx_suite.peer_tx_adopted and
          tx_suite.invalid_rejected_by_tonic and
          tx_suite.invalid_rejected_by_peer and
          tx_suite.forged_after_invalid and
          chain_stats.kes_evolutions_observed >= 1 and
          restart_info.kill9_scheduler_refused? and
          restart_info.post_restart_forged > 0 and
          restart_window_disconnects >= 1 and
          unexpected_peer_disconnects == 0 and
          invalid_blocks == 0 and
          total_blocks_rejected == 0 and
          missed_leader_slots == 0 and
          tips_match?

      report = %{
        "milestone" => "m8",
        "stage" => "stage1_local_devnet",
        "network" => "devnet",
        "passed" => passed?,
        "started_at" => started_at,
        "generated_at" =>
          DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601(),
        "implementation_commit" => start_prov.commit,
        "implementation_tree_digest" => start_prov.digest,
        "worktree_clean" => start_prov.clean? and end_prov.clean?,
        "cardano_node_version" => cnode_version,
        "security_param" => @security_param,
        "epoch_length" => @epoch_length,
        "epochs_completed" => epochs_completed,
        "final_slot" => final_slot,
        "final_block_no" => final_block_no,
        "tonic_tip_hash" => tonic_tip_hash,
        "peer_tip_hash" => agreed_tip_hash,
        "tip_hashes_match" => tips_match?,
        "tonic_pool_id" => tonic_pool_id_hex,
        "peer_pool_id" => peer_pool_id_hex,
        "tonic_issuer_vkey" => tonic_vkey_hex,
        "peer_issuer_vkey" => peer_vkey_hex,
        "tonic_blocks_forged" => total_forged,
        "tonic_blocks_adopted_by_peer" => chain_stats.tonic_blocks,
        "peer_blocks_adopted_by_tonic" => chain_stats.peer_blocks,
        "tonic_blocks_forged_after_restart" => restart_info.post_restart_forged,
        "txs_confirmed_in_tonic_blocks" => chain_stats.txs_in_tonic_blocks,
        "plutus_txs_confirmed_in_tonic_blocks" => chain_stats.plutus_txs_in_tonic_blocks,
        "tonic_pparams_match_peer" => pparams_match?,
        "peer_tx_adopted_by_tonic" => tx_suite.peer_tx_adopted,
        "invalid_plutus_tx_rejected" =>
          tx_suite.invalid_rejected_by_tonic and tx_suite.invalid_rejected_by_peer,
        "invalid_plutus_rejected_by_tonic_phase2" => tx_suite.invalid_rejected_by_tonic,
        "invalid_plutus_rejected_by_peer_phase2" => tx_suite.invalid_rejected_by_peer,
        "tonic_forged_after_invalid_plutus" => tx_suite.forged_after_invalid,
        "plutus_v3_tx_confirmed_in_tonic_block" => v3_confirmed_deep?,
        "plutus_v2_ref_script_tx_confirmed_in_tonic_block" => v2_confirmed_deep?,
        "plutus_v3_txid" => tx_suite.v3_txid,
        "plutus_v2_ref_txid" => tx_suite.v2_txid,
        "kes_evolutions_observed" => chain_stats.kes_evolutions_observed,
        "double_sign_refused_after_restart" => restart_info.kill9_scheduler_refused?,
        "kill9_double_sign_refused_via_scheduler" => restart_info.kill9_scheduler_refused?,
        "restart_window_disconnects" => restart_window_disconnects,
        "unexpected_peer_disconnects" => unexpected_peer_disconnects,
        "invalid_blocks" => invalid_blocks,
        "tonic_blocks_rejected" => total_blocks_rejected,
        "missed_leader_slots" => missed_leader_slots,
        "missed_leader_slot_numbers" => missed_leader_list,
        "tonic_expected_leader_slots_count" => MapSet.size(final_sched_state.tonic_slots),
        "peer_expected_leader_slots_count" => MapSet.size(final_sched_state.peer_slots),
        "chain_evidence" => chain_evidence
      }

      File.mkdir_p!(Path.dirname(output_path))
      File.write!(output_path, JSON.encode!(report))

      Mix.shell().info("Wrote M8 Stage 1 devnet verification report to #{output_path}")
      Mix.shell().info(JSON.encode!(Map.drop(report, ["chain_evidence"])))

      if not passed? do
        Mix.raise("M8 Stage 1 local devnet verification FAILED (see #{output_path})")
      end
    after
      stop_both_nodes_simultaneously!()
      File.rm(cnode_sock)
      File.rm(tonic_sock)
      if not keep_tmp, do: File.rm_rf(tmp_dir)
    end
  end

  defp capture_provenance!(repo_dir) do
    {:ok, digest} = SoakRecorder.tree_digest(repo_dir)
    {:ok, commit} = SoakRecorder.code_commit(repo_dir)

    {status_out, status_code} =
      System.cmd("git", ["-C", repo_dir, "status", "--porcelain"], stderr_to_stdout: true)

    clean? = status_code == 0 and String.trim(status_out) == ""
    %{commit: commit, digest: digest, clean?: clean?}
  end

  defp require_executable!(name) do
    case System.find_executable(name) do
      nil -> Mix.raise("#{name} not found in PATH")
      path -> path
    end
  end

  defp cardano_node_version(node_bin) do
    {out, 0} = System.cmd(node_bin, ["--version"], stderr_to_stdout: true)
    out |> String.split("\n", trim: true) |> List.first("") |> String.trim()
  end

  defp preprod_config_dir(node_bin) do
    dir = Path.expand("../share/cardano-node/preprod", Path.dirname(node_bin))

    if not File.exists?(Path.join(dir, "config.json")),
      do: Mix.raise("preprod config not found in #{dir}")

    dir
  end

  defp reserve_ephemeral_port! do
    {:ok, sock} = :gen_tcp.listen(0, [:binary, {:ip, {127, 0, 0, 1}}, {:reuseaddr, true}])
    {:ok, port} = :inet.port(sock)
    :ok = :gen_tcp.close(sock)
    port
  end

  defp write_shelley_spec!(path) do
    spec = %{
      "activeSlotsCoeff" => 0.5,
      "epochLength" => @epoch_length,
      "genDelegs" => %{},
      "initialFunds" => %{},
      "maxKESEvolutions" => 62,
      "maxLovelaceSupply" => 1_000_000_000_000,
      "networkId" => "Testnet",
      "networkMagic" => @testnet_magic,
      "protocolParams" => %{
        "a0" => 0.3,
        "decentralisationParam" => 0,
        "eMax" => 18,
        "extraEntropy" => %{"tag" => "NeutralNonce"},
        "keyDeposit" => 2_000_000,
        "maxBlockBodySize" => 90_112,
        "maxBlockHeaderSize" => 1_100,
        "maxTxSize" => 16_384,
        "minFeeA" => 44,
        "minFeeB" => 155_381,
        "minPoolCost" => 0,
        "minUTxOValue" => 0,
        "nOpt" => 100,
        "poolDeposit" => 500_000_000,
        "protocolVersion" => %{"major" => 10, "minor" => 0},
        "rho" => 0.003,
        "tau" => 0.2
      },
      "securityParam" => @security_param,
      "slotLength" => 0.4,
      "slotsPerKESPeriod" => @slots_per_kes_period,
      "staking" => %{"pools" => %{}, "stake" => %{}},
      "systemStart" => "2026-01-01T00:00:00Z",
      "updateQuorum" => 1
    }

    File.write!(path, JSON.encode!(spec))
  end

  defp generate_devnet_genesis!(cli_bin, spec_path, start_iso, genesis_dir) do
    args = [
      "conway",
      "genesis",
      "create-testnet-data",
      "--spec-shelley",
      spec_path,
      "--genesis-keys",
      "1",
      "--utxo-keys",
      "2",
      "--pools",
      "2",
      "--stake-delegators",
      "2",
      "--total-supply",
      "1000000000000",
      "--delegated-supply",
      "500000000000",
      "--testnet-magic",
      Integer.to_string(@testnet_magic),
      "--start-time",
      start_iso,
      "--out-dir",
      genesis_dir
    ]

    {out, status} = System.cmd(cli_bin, args, stderr_to_stdout: true)

    if status != 0 do
      Mix.raise("create-testnet-data failed (#{status}): #{out}")
    end
  end

  defp chmod_keys!(paths) do
    Enum.each(paths, fn p ->
      File.chmod!(p, 0o600)
    end)
  end

  defp write_cnode_config!(config_dir, genesis_dir, out_path) do
    base = config_dir |> Path.join("config.json") |> File.read!() |> JSON.decode!()
    dijkstra_file = Path.join(genesis_dir, "dijkstra-genesis.json")

    cfg =
      base
      |> Map.drop([
        "ByronGenesisHash",
        "ShelleyGenesisHash",
        "AlonzoGenesisHash",
        "ConwayGenesisHash",
        "DijkstraGenesisHash",
        "CheckpointsFile",
        "CheckpointsFileHash"
      ])
      |> Map.put("ByronGenesisFile", Path.join(genesis_dir, "byron-genesis.json"))
      |> Map.put("ShelleyGenesisFile", Path.join(genesis_dir, "shelley-genesis.json"))
      |> Map.put("AlonzoGenesisFile", Path.join(genesis_dir, "alonzo-genesis.json"))
      |> Map.put("ConwayGenesisFile", Path.join(genesis_dir, "conway-genesis.json"))
      |> then(fn m ->
        if File.exists?(dijkstra_file),
          do: Map.put(m, "DijkstraGenesisFile", dijkstra_file),
          else: m
      end)
      |> Map.put("Protocol", "Cardano")
      |> Map.put("RequiresNetworkMagic", "RequiresMagic")
      |> Map.put("ConsensusMode", "PraosMode")
      |> Map.put("EnableP2P", true)
      |> Map.put("PeerSharing", false)
      |> Map.put("ExperimentalHardForksEnabled", true)
      |> Map.put("ExperimentalProtocolsEnabled", false)
      |> Map.put("TestShelleyHardForkAtEpoch", 0)
      |> Map.put("TestAllegraHardForkAtEpoch", 0)
      |> Map.put("TestMaryHardForkAtEpoch", 0)
      |> Map.put("TestAlonzoHardForkAtEpoch", 0)
      |> Map.put("TestBabbageHardForkAtEpoch", 0)
      |> Map.put("TestConwayHardForkAtEpoch", 0)
      |> Map.put("LastKnownBlockVersion-Major", 10)
      |> Map.put("LastKnownBlockVersion-Minor", 0)
      |> Map.put("LastKnownBlockVersion-Alt", 0)
      |> Map.put("TurnOnLogMetrics", false)
      |> Map.put("TargetNumberOfRootPeers", 5)
      |> Map.put("TargetNumberOfKnownPeers", 5)
      |> Map.put("TargetNumberOfEstablishedPeers", 5)
      |> Map.put("TargetNumberOfActivePeers", 5)
      |> put_in(["TraceOptions", "", "backends"], ["Stdout HumanFormatUncoloured"])
      |> put_in(
        ["TraceOptions", "ChainDB.AddBlockEvent.AddBlockValidation", "severity"],
        "Notice"
      )
      |> put_in(["TraceOptions", "Net.ConnectionManager.Remote", "severity"], "Info")
      |> put_in(["TraceOptions", "Net.Mux.Remote", "severity"], "Info")
      |> put_in(["TraceOptions", "Net.InboundGovernor.Remote", "severity"], "Info")

    File.write!(out_path, JSON.encode!(cfg))
  end

  defp write_peer_topology!(peer_port, out_path) do
    topo = %{
      "bootstrapPeers" => [],
      "localRoots" => [
        %{
          "accessPoints" => [%{"address" => "127.0.0.1", "port" => peer_port}],
          "advertise" => false,
          "trustable" => true,
          "valency" => 1
        }
      ],
      "publicRoots" => [],
      "useLedgerAfterSlot" => -1
    }

    File.write!(out_path, JSON.encode!(topo))
  end

  defp start_cardano_node!(
         sh_bin,
         node_bin,
         cfg_path,
         topo_path,
         db_dir,
         sock_path,
         port_num,
         kes_path,
         vrf_path,
         ocert_path,
         log_path
       ) do
    cmd =
      "exec \"#{node_bin}\" run" <>
        " --config \"#{cfg_path}\"" <>
        " --topology \"#{topo_path}\"" <>
        " --database-path \"#{db_dir}\"" <>
        " --socket-path \"#{sock_path}\"" <>
        " --host-addr 127.0.0.1" <>
        " --port #{port_num}" <>
        " --shelley-kes-key \"#{kes_path}\"" <>
        " --shelley-vrf-key \"#{vrf_path}\"" <>
        " --shelley-operational-certificate \"#{ocert_path}\"" <>
        " >\"#{log_path}\" 2>&1"

    port = Port.open({:spawn_executable, sh_bin}, [:binary, :exit_status, args: ["-c", cmd]])
    {:os_pid, os_pid} = Port.info(port, :os_pid)
    Process.put(:cnode_proc, {port, os_pid})
    {port, os_pid}
  end

  defp start_tonic_node!(spec, append_log?) do
    redir = if append_log?, do: ">>", else: ">"

    cmd =
      "cd \"#{spec.repo_dir}\" && exec \"#{spec.mix_bin}\" node.run --no-compile" <>
        " --network devnet" <>
        " --genesis-dir \"#{spec.genesis_dir}\"" <>
        " --topology \"#{spec.topo_path}\"" <>
        " --database-path \"#{spec.db_dir}\"" <>
        " --socket-path \"#{spec.sock_path}\"" <>
        " --host 127.0.0.1" <>
        " --port #{spec.port}" <>
        " --metrics-port #{spec.metrics_port}" <>
        " --shelley-kes-key \"#{spec.kes_path}\"" <>
        " --shelley-vrf-key \"#{spec.vrf_path}\"" <>
        " --shelley-operational-certificate \"#{spec.ocert_path}\"" <>
        " --producer-id 0" <>
        " #{redir}\"#{spec.log_path}\" 2>&1"

    port = Port.open({:spawn_executable, spec.sh_bin}, [:binary, :exit_status, args: ["-c", cmd]])
    {:os_pid, os_pid} = Port.info(port, :os_pid)
    Process.put(:tonic_proc, {port, os_pid})
    {port, os_pid}
  end

  defp stop_both_nodes_simultaneously! do
    c_proc = Process.delete(:cnode_proc)
    t_proc = Process.delete(:tonic_proc)

    pids =
      [t_proc, c_proc]
      |> Enum.reject(&is_nil/1)
      |> Enum.map(fn {_p, os_pid} -> Integer.to_string(os_pid) end)

    if pids != [] do
      _ = System.cmd("kill", ["-TERM" | pids], stderr_to_stdout: true)
      Enum.each(pids, &wait_os_pid_gone!(String.to_integer(&1), 5_000, true))
    end

    if c_proc, do: catch_port_close(elem(c_proc, 0))
    if t_proc, do: catch_port_close(elem(t_proc, 0))
    :ok
  end

  defp kill9_tonic! do
    case Process.delete(:tonic_proc) do
      {port, os_pid} ->
        _ = System.cmd("kill", ["-KILL", Integer.to_string(os_pid)], stderr_to_stdout: true)
        wait_os_pid_gone!(os_pid, 5_000, false)
        catch_port_close(port)
        :ok

      nil ->
        Mix.raise("No running Tonic OS process to kill -9")
    end
  end

  defp wait_os_pid_gone!(os_pid, timeout_ms, force_kill?) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_os_pid_gone(os_pid, deadline, force_kill?)
  end

  defp do_wait_os_pid_gone(os_pid, deadline, force_kill?) do
    if File.dir?("/proc/" <> Integer.to_string(os_pid)) do
      if System.monotonic_time(:millisecond) > deadline do
        if force_kill? do
          _ = System.cmd("kill", ["-KILL", Integer.to_string(os_pid)], stderr_to_stdout: true)
          Process.sleep(100)
        else
          Mix.raise("OS pid #{os_pid} still alive after SIGKILL")
        end
      else
        Process.sleep(50)
        do_wait_os_pid_gone(os_pid, deadline, force_kill?)
      end
    else
      :ok
    end
  end

  defp catch_port_close(port) do
    Port.close(port)
  catch
    _, _ -> :ok
  end

  defp wait_tonic_ready!(cli_bin, tonic_sock, metrics_port, tonic_log, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + min(timeout_ms, 60_000)
    do_wait_tonic_ready(cli_bin, tonic_sock, metrics_port, tonic_log, deadline)
  end

  defp do_wait_tonic_ready(cli_bin, tonic_sock, metrics_port, tonic_log, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      tail =
        if File.regular?(tonic_log),
          do: File.read!(tonic_log) |> String.slice(-2000, 2000),
          else: ""

      Mix.raise("Timed out waiting for Tonic OS process readiness.\nLog tail:\n#{tail}")
    end

    with {:ok, _tip} <- query_cli_tip(cli_bin, tonic_sock),
         {:ok, _metrics} <- fetch_tonic_metrics(metrics_port) do
      :ok
    else
      _ ->
        Process.sleep(250)
        do_wait_tonic_ready(cli_bin, tonic_sock, metrics_port, tonic_log, deadline)
    end
  end

  defp fetch_tonic_metrics!(port) do
    case fetch_tonic_metrics(port) do
      {:ok, metrics} ->
        metrics

      {:error, reason} ->
        Mix.raise("Failed to scrape Tonic metrics on port #{port}: #{inspect(reason)}")
    end
  end

  defp fetch_tonic_metrics(port) do
    with {:ok, sock} <-
           :gen_tcp.connect(
             {127, 0, 0, 1},
             port,
             [:binary, {:active, false}, {:packet, :raw}],
             2_000
           ) do
      try do
        req = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"

        with :ok <- :gen_tcp.send(sock, req),
             {:ok, raw} <- recv_all_tcp(sock, []) do
          body =
            case String.split(raw, "\r\n\r\n", parts: 2) do
              [_hdr, b] -> b
              _ -> raw
            end

          {:ok, parse_prometheus_text(body)}
        end
      after
        :gen_tcp.close(sock)
      end
    end
  end

  defp recv_all_tcp(sock, acc) do
    case :gen_tcp.recv(sock, 0, 2_000) do
      {:ok, chunk} -> recv_all_tcp(sock, [chunk | acc])
      {:error, :closed} -> {:ok, acc |> Enum.reverse() |> IO.iodata_to_binary()}
      {:error, reason} -> {:error, reason}
    end
  end

  defp parse_prometheus_text(body) do
    body
    |> String.split("\n", trim: true)
    |> Enum.reduce(%{}, fn line, acc ->
      trimmed = String.trim(line)

      if trimmed == "" or String.starts_with?(trimmed, "#") do
        acc
      else
        case String.split(trimmed, " ", parts: 2) do
          [k, v] ->
            case Integer.parse(String.trim(v)) do
              {int, ""} -> Map.put(acc, k, int)
              _ -> acc
            end

          _ ->
            acc
        end
      end
    end)
  end

  defp query_cli_tip(cli_bin, sock_path) do
    if File.exists?(sock_path) do
      case System.cmd(
             cli_bin,
             [
               "conway",
               "query",
               "tip",
               "--testnet-magic",
               Integer.to_string(@testnet_magic),
               "--socket-path",
               sock_path
             ],
             stderr_to_stdout: true
           ) do
        {out, 0} ->
          case JSON.decode(out) do
            {:ok, tip} when is_map(tip) -> {:ok, tip}
            _ -> :not_ready
          end

        _ ->
          :not_ready
      end
    else
      :not_ready
    end
  end

  defp maybe_collect_schedules(sched_ctx, sched_state, epoch)
       when is_integer(epoch) and epoch >= 0 do
    if MapSet.member?(sched_state.queried_epochs, epoch) do
      sched_state
    else
      with {:ok, t_slots} <-
             query_pool_schedule(
               sched_ctx,
               sched_ctx.tonic_pool_id_hex,
               sched_ctx.tonic_vrf_path
             ),
           {:ok, p_slots} <-
             query_pool_schedule(
               sched_ctx,
               sched_ctx.peer_pool_id_hex,
               sched_ctx.peer_vrf_path
             ) do
        %{
          sched_state
          | queried_epochs: MapSet.put(sched_state.queried_epochs, epoch),
            tonic_slots: MapSet.union(sched_state.tonic_slots, t_slots),
            peer_slots: MapSet.union(sched_state.peer_slots, p_slots)
        }
      else
        _ -> sched_state
      end
    end
  end

  defp maybe_collect_schedules(_sched_ctx, sched_state, _epoch), do: sched_state

  defp query_pool_schedule(sched_ctx, pool_id_hex, vrf_path) do
    {out, st} =
      System.cmd(
        sched_ctx.cli_bin,
        [
          "conway",
          "query",
          "leadership-schedule",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sched_ctx.cnode_sock,
          "--genesis",
          sched_ctx.shelley_json_path,
          "--stake-pool-id",
          pool_id_hex,
          "--vrf-signing-key-file",
          vrf_path,
          "--current",
          "--output-json"
        ],
        stderr_to_stdout: true
      )

    if st == 0 do
      case JSON.decode(out) do
        {:ok, list} when is_list(list) ->
          slots = list |> Enum.map(&Map.fetch!(&1, "slotNumber")) |> MapSet.new()
          {:ok, slots}

        _ ->
          {:error, :invalid_schedule_json}
      end
    else
      {:error, out}
    end
  end

  defp wait_both_forging!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_log,
         cnode_log,
         sched_ctx,
         sched_state,
         timeout_ms
       ) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms

    do_wait_both_forging(
      cli_bin,
      cnode_sock,
      tonic_sock,
      tonic_log,
      cnode_log,
      sched_ctx,
      sched_state,
      deadline
    )
  end

  defp do_wait_both_forging(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_log,
         cnode_log,
         sched_ctx,
         sched_state,
         deadline
       ) do
    if System.monotonic_time(:millisecond) > deadline do
      tail =
        if File.regular?(cnode_log),
          do: File.read!(cnode_log) |> String.slice(-2000, 2000),
          else: ""

      Mix.raise("Timed out waiting for both devnet nodes to produce blocks.\nLog tail:\n#{tail}")
    end

    next_sched =
      case query_cli_tip(cli_bin, cnode_sock) do
        {:ok, ctip} -> maybe_collect_schedules(sched_ctx, sched_state, ctip["epoch"])
        _ -> sched_state
      end

    with {:ok, ctip} <- query_cli_tip(cli_bin, cnode_sock),
         true <- is_integer(ctip["block"]) and ctip["block"] >= 4,
         {:ok, ttip} <- query_cli_tip(cli_bin, tonic_sock),
         true <- is_integer(ttip["block"]) and ttip["block"] >= 4,
         forged when forged != [] <- parse_tonic_forged_logs!(tonic_log) do
      next_sched
    else
      _ ->
        Process.sleep(400)

        do_wait_both_forging(
          cli_bin,
          cnode_sock,
          tonic_sock,
          tonic_log,
          cnode_log,
          sched_ctx,
          next_sched,
          deadline
        )
    end
  end

  defp verify_devnet_pparams_match!(cli_bin, cnode_sock, tonic_sock, out_path) do
    cnode_pp = query_pparams!(cli_bin, cnode_sock, out_path)
    tonic_pp = query_pparams!(cli_bin, tonic_sock)

    cnode_cms = Map.get(cnode_pp, "costModels", %{})
    tonic_cms = Map.get(tonic_pp, "costModels", %{})

    cm_counts_match? =
      Enum.all?(
        [{"PlutusV1", 166}, {"PlutusV2", 175}, {"PlutusV3", 251}],
        fn {k, expected_len} ->
          length(Map.get(cnode_cms, k, [])) == expected_len and
            length(Map.get(tonic_cms, k, [])) == expected_len and
            Map.get(cnode_cms, k) == Map.get(tonic_cms, k)
        end
      )

    compared_keys = [
      "utxoCostPerByte",
      "txFeePerByte",
      "txFeeFixed",
      "collateralPercentage",
      "maxCollateralInputs",
      "maxTxExecutionUnits",
      "maxBlockExecutionUnits",
      "executionUnitPrices",
      "minFeeRefScriptCostPerByte",
      "maxBlockBodySize",
      "maxBlockHeaderSize",
      "maxTxSize",
      "maxValueSize",
      "stakeAddressDeposit",
      "stakePoolDeposit",
      "poolRetireMaxEpoch",
      "minPoolCost",
      "protocolVersion"
    ]

    fields_match? =
      Enum.all?(compared_keys, fn k ->
        Map.get(cnode_pp, k) == Map.get(tonic_pp, k)
      end)

    if not (cm_counts_match? and fields_match?) do
      Mix.raise(
        "Devnet Tonic pparams mismatch vs cardano-node: tonic=#{inspect(Map.take(tonic_pp, compared_keys))} cnode=#{inspect(Map.take(cnode_pp, compared_keys))}"
      )
    end

    true
  end

  defp query_pparams!(cli_bin, sock_path, save_path \\ nil) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "query",
          "protocol-parameters",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sock_path
        ],
        stderr_to_stdout: true
      )

    if save_path, do: File.write!(save_path, out)
    JSON.decode!(out)
  end

  defp run_devnet_tx_and_plutus_suite!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_metrics_port,
         tonic_log,
         genesis_dir,
         work_dir,
         sched_ctx,
         sched_state,
         timeout_ms
       ) do
    utxo1_dir = Path.join([genesis_dir, "utxo-keys", "utxo1"])
    utxo2_dir = Path.join([genesis_dir, "utxo-keys", "utxo2"])
    addr1 = build_enterprise_addr!(cli_bin, Path.join(utxo1_dir, "utxo.vkey"))
    addr2 = build_enterprise_addr!(cli_bin, Path.join(utxo2_dir, "utxo.vkey"))
    skey1 = Path.join(utxo1_dir, "utxo.skey")
    skey2 = Path.join(utxo2_dir, "utxo.skey")

    v3_plutus_path = Path.join(work_dir, "plutus_v3_eq42.plutus")
    v2_plutus_path = Path.join(work_dir, "plutus_v2_eq.plutus")
    meta_path = Path.join(work_dir, "tx_meta.json")
    pparams_path = Path.join(work_dir, "pparams.json")

    write_plutus_v3_eq42_file!(v3_plutus_path)
    write_plutus_v2_datum_eq_redeemer_file!(v2_plutus_path)
    File.write!(meta_path, JSON.encode!(%{"674" => %{"msg" => ["tonic-m8-devnet"]}}))

    v3_addr = build_script_addr!(cli_bin, v3_plutus_path)
    v2_addr = build_script_addr!(cli_bin, v2_plutus_path)

    plain_txid =
      submit_plain_meta_tx_into_tonic_block!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        tonic_log,
        addr1,
        addr2,
        skey1,
        meta_path,
        work_dir,
        timeout_ms,
        12
      )

    peer_tx_adopted? =
      submit_peer_tx_to_cnode!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        addr2,
        addr1,
        skey2,
        work_dir,
        timeout_ms
      )

    %{
      v3_utxo: v3_utxo,
      v2_utxo: v2_utxo,
      ref_utxo: ref_utxo,
      coll_utxo: coll_utxo,
      fee_utxo: fee_utxo
    } =
      setup_plutus_utxos!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        addr1,
        skey1,
        v3_addr,
        v2_addr,
        v2_plutus_path,
        work_dir,
        timeout_ms
      )

    invalid_res =
      verify_invalid_plutus_rejected!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        tonic_metrics_port,
        v3_utxo,
        coll_utxo,
        v3_plutus_path,
        addr2,
        skey1,
        pparams_path,
        work_dir
      )

    {v3_txid, fee_utxo_after_v3} =
      confirm_plutus_v3_in_tonic_block!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        tonic_log,
        v3_addr,
        addr1,
        skey1,
        v3_plutus_path,
        v3_utxo,
        coll_utxo,
        fee_utxo,
        work_dir,
        timeout_ms,
        12
      )

    {v2_txid, _fee_utxo_after_v2} =
      confirm_plutus_v2_ref_in_tonic_block!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        tonic_log,
        v2_addr,
        addr1,
        skey1,
        v2_utxo,
        ref_utxo,
        coll_utxo,
        fee_utxo_after_v3,
        work_dir,
        timeout_ms,
        12
      )

    updated_sched =
      case query_cli_tip(cli_bin, cnode_sock) do
        {:ok, ctip} -> maybe_collect_schedules(sched_ctx, sched_state, ctip["epoch"])
        _ -> sched_state
      end

    {%{
       plain_confirmed_in_tonic: is_binary(plain_txid),
       peer_tx_adopted: peer_tx_adopted?,
       invalid_rejected_by_tonic: invalid_res.rejected_by_tonic,
       invalid_rejected_by_peer: invalid_res.rejected_by_peer,
       forged_after_invalid: invalid_res.forged_after_invalid,
       v3_txid: v3_txid,
       v2_txid: v2_txid
     }, updated_sched}
  end

  defp write_plutus_v3_eq42_file!(path) do
    src = """
    (program 1.1.0
      (lam ctx
        (force
          [ [ [ (force (builtin ifThenElse))
                [ [ (builtin equalsData)
                    [ (force (builtin headList))
                      [ (force (builtin tailList))
                        [ (force (force (builtin sndPair)))
                          [ (builtin unConstrData) ctx ]
                        ]
                      ]
                    ]
                  ]
                  (con data (I 42))
                ]
              ]
              (delay (con unit ()))
            ]
            (delay (error))
          ]
        )
      )
    )
    """

    {:ok, prog} = Syntax.parse(src, plutus_version: :v3, protocol_version: 10)
    {:ok, flat} = Flat.encode(prog)
    cbor_script = Cbor.encode({:bytes, flat})
    write_plutus_envelope!(path, "PlutusScriptV3", cbor_script)
  end

  defp write_plutus_v2_datum_eq_redeemer_file!(path) do
    src = """
    (program 1.0.0
      (lam d
        (lam r
          (lam ctx
            (force
              [ [ [ (force (builtin ifThenElse))
                    [ [ (builtin equalsData) d ] r ]
                  ]
                  (delay (con unit ()))
                ]
                (delay (error))
              ]
            )
          )
        )
      )
    )
    """

    {:ok, prog} = Syntax.parse(src, plutus_version: :v2, protocol_version: 10)
    {:ok, flat} = Flat.encode(prog)
    cbor_script = Cbor.encode({:bytes, flat})
    write_plutus_envelope!(path, "PlutusScriptV2", cbor_script)
  end

  defp write_plutus_envelope!(path, type_str, cbor_script) do
    env = %{
      "type" => type_str,
      "description" => "",
      "cborHex" => Base.encode16(cbor_script, case: :lower)
    }

    File.write!(path, JSON.encode!(env))
  end

  defp submit_plain_meta_tx_into_tonic_block!(
         _cli_bin,
         _cnode_sock,
         _tonic_sock,
         _tonic_log,
         _addr1,
         _addr2,
         _skey1,
         _meta_path,
         _work_dir,
         _timeout_ms,
         0
       ) do
    Mix.raise("Failed to get a live plain+metadata tx confirmed inside a Tonic-forged block")
  end

  defp submit_plain_meta_tx_into_tonic_block!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_log,
         addr1,
         addr2,
         skey1,
         meta_path,
         work_dir,
         timeout_ms,
         attempts
       ) do
    {tx_in, lovelace} = pick_utxo!(cli_bin, cnode_sock, addr1)

    if lovelace < 15_000_000,
      do: Mix.raise("Insufficient UTxO lovelace for devnet tx test: #{lovelace}")

    raw_path = Path.join(work_dir, "plain_#{attempts}.raw")
    signed_path = Path.join(work_dir, "plain_#{attempts}.signed")

    {txid_hex, _txid_bytes, _raw_tx} =
      build_and_sign_cli_tx!(
        cli_bin,
        cnode_sock,
        [
          "--tx-in",
          tx_in,
          "--tx-out",
          "#{addr2}+10000000",
          "--metadata-json-file",
          meta_path,
          "--change-address",
          addr1
        ],
        skey1,
        raw_path,
        signed_path
      )

    submit_tx_via_cli!(cli_bin, tonic_sock, signed_path)
    deadline = System.monotonic_time(:millisecond) + min(timeout_ms, 10_000)

    if wait_tx_confirmed(cli_bin, cnode_sock, txid_hex, deadline) != :ok do
      Mix.raise("Timed out waiting for plain+metadata tx #{txid_hex} confirmation")
    end

    if wait_tx_confirmed(cli_bin, tonic_sock, txid_hex, deadline) != :ok do
      Mix.raise("Timed out waiting for plain+metadata tx #{txid_hex} on Tonic N2C")
    end

    if tx_in_tonic_log?(tonic_log, txid_hex) do
      txid_hex
    else
      submit_plain_meta_tx_into_tonic_block!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        tonic_log,
        addr1,
        addr2,
        skey1,
        meta_path,
        work_dir,
        timeout_ms,
        attempts - 1
      )
    end
  end

  defp submit_peer_tx_to_cnode!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         addr2,
         addr1,
         skey2,
         work_dir,
         timeout_ms
       ) do
    {tx_in, lovelace} = pick_utxo!(cli_bin, cnode_sock, addr2)

    if lovelace < 7_000_000,
      do: Mix.raise("Insufficient utxo2 lovelace for bidirectional tx test: #{lovelace}")

    raw_path = Path.join(work_dir, "peer_tx.raw")
    signed_path = Path.join(work_dir, "peer_tx.signed")

    {txid_hex, _txid_bytes, _raw_tx} =
      build_and_sign_cli_tx!(
        cli_bin,
        cnode_sock,
        [
          "--tx-in",
          tx_in,
          "--tx-out",
          "#{addr1}+5000000",
          "--change-address",
          addr2
        ],
        skey2,
        raw_path,
        signed_path
      )

    submit_tx_via_cli!(cli_bin, cnode_sock, signed_path)
    deadline = System.monotonic_time(:millisecond) + min(timeout_ms, 15_000)

    with :ok <- wait_tx_confirmed(cli_bin, cnode_sock, txid_hex, deadline),
         :ok <- wait_tx_confirmed(cli_bin, tonic_sock, txid_hex, deadline) do
      true
    else
      _ -> Mix.raise("Timed out waiting for peer tx #{txid_hex} bidirectional adoption")
    end
  end

  defp setup_plutus_utxos!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         addr1,
         skey1,
         v3_addr,
         v2_addr,
         v2_plutus_path,
         work_dir,
         timeout_ms
       ) do
    {init_utxo, lovelace} = pick_utxo!(cli_bin, cnode_sock, addr1)

    if lovelace < 50_000_000,
      do: Mix.raise("Insufficient utxo1 funds for Plutus setup: #{lovelace}")

    raw_path = Path.join(work_dir, "plutus_setup.raw")
    signed_path = Path.join(work_dir, "plutus_setup.signed")

    {setup_txid_hex, _setup_txid_bytes, _raw} =
      build_and_sign_cli_tx!(
        cli_bin,
        cnode_sock,
        [
          "--tx-in",
          init_utxo,
          "--tx-out",
          "#{v3_addr}+5000000",
          "--tx-out-inline-datum-value",
          "42",
          "--tx-out",
          "#{v2_addr}+5000000",
          "--tx-out-inline-datum-value",
          "77",
          "--tx-out",
          "#{addr1}+10000000",
          "--tx-out-reference-script-file",
          v2_plutus_path,
          "--tx-out",
          "#{addr1}+5000000",
          "--change-address",
          addr1
        ],
        skey1,
        raw_path,
        signed_path
      )

    submit_tx_via_cli!(cli_bin, tonic_sock, signed_path)
    deadline = System.monotonic_time(:millisecond) + min(timeout_ms, 15_000)

    with :ok <- wait_tx_confirmed(cli_bin, cnode_sock, setup_txid_hex, deadline),
         :ok <- wait_tx_confirmed(cli_bin, tonic_sock, setup_txid_hex, deadline) do
      :ok
    else
      _ -> Mix.raise("Timed out waiting for Plutus setup tx #{setup_txid_hex}")
    end

    v3_utxo = find_tx_utxo!(cli_bin, cnode_sock, v3_addr, setup_txid_hex)
    v2_utxo = find_tx_utxo!(cli_bin, cnode_sock, v2_addr, setup_txid_hex)

    addr1_utxos =
      query_address_utxos!(cli_bin, cnode_sock, addr1)
      |> Enum.filter(fn {k, _v} -> String.starts_with?(k, setup_txid_hex <> "#") end)

    {ref_utxo, _} =
      Enum.find(addr1_utxos, fn {_k, v} -> v["referenceScript"] != nil end) ||
        Mix.raise("Missing Plutus reference script output in #{inspect(addr1_utxos)}")

    {coll_utxo, _} =
      Enum.find(addr1_utxos, fn {k, v} ->
        k != ref_utxo and get_in(v, ["value", "lovelace"]) == 5_000_000
      end) || Mix.raise("Missing collateral output in #{inspect(addr1_utxos)}")

    {fee_utxo, _} =
      addr1_utxos
      |> Enum.reject(fn {k, _v} -> k in [ref_utxo, coll_utxo] end)
      |> Enum.max_by(fn {_k, v} -> get_in(v, ["value", "lovelace"]) || 0 end)

    %{
      v3_utxo: v3_utxo,
      v2_utxo: v2_utxo,
      ref_utxo: ref_utxo,
      coll_utxo: coll_utxo,
      fee_utxo: fee_utxo
    }
  end

  defp verify_invalid_plutus_rejected!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_metrics_port,
         v3_utxo,
         coll_utxo,
         v3_plutus_path,
         addr2,
         skey1,
         pparams_path,
         work_dir
       ) do
    raw_path = Path.join(work_dir, "bad_plutus.raw")
    signed_path = Path.join(work_dir, "bad_plutus.signed")

    {build_out, build_st} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "build-raw",
          "--tx-in",
          v3_utxo,
          "--tx-in-script-file",
          v3_plutus_path,
          "--tx-in-inline-datum-present",
          "--tx-in-redeemer-value",
          "99",
          "--tx-in-execution-units",
          "(50000000,200000)",
          "--tx-in-collateral",
          coll_utxo,
          "--tx-out",
          "#{addr2}+4600000",
          "--fee",
          "400000",
          "--protocol-params-file",
          pparams_path,
          "--out-file",
          raw_path
        ],
        stderr_to_stdout: true
      )

    if build_st != 0,
      do: Mix.raise("build-raw invalid Plutus tx failed (#{build_st}): #{build_out}")

    sign_cli_tx!(cli_bin, raw_path, skey1, signed_path)

    {tonic_out, tonic_st} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "submit",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          tonic_sock,
          "--tx-file",
          signed_path
        ],
        stderr_to_stdout: true
      )

    rejected_by_tonic? =
      tonic_st != 0 and String.contains?(tonic_out, "ValidationTagMismatch")

    {cnode_out, cnode_st} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "submit",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          cnode_sock,
          "--tx-file",
          signed_path
        ],
        stderr_to_stdout: true
      )

    rejected_by_peer? =
      cnode_st != 0 and String.contains?(cnode_out, "ValidationTagMismatch")

    still_unspent? =
      v3_utxo in Map.keys(query_utxo_by_txin!(cli_bin, cnode_sock, v3_utxo)) and
        v3_utxo in Map.keys(query_utxo_by_txin!(cli_bin, tonic_sock, v3_utxo))

    if not (rejected_by_tonic? and rejected_by_peer? and still_unspent?) do
      Mix.raise(
        "Invalid Plutus rejection check failed: tonic=(#{tonic_st}) #{tonic_out}; cnode=(#{cnode_st}) #{cnode_out}; unspent=#{still_unspent?}"
      )
    end

    before_forged =
      Map.get(fetch_tonic_metrics!(tonic_metrics_port), "tonic_forge_blocks_forged_total", 0)

    forged_after? =
      wait_forged_increment(
        tonic_metrics_port,
        before_forged,
        System.monotonic_time(:millisecond) + 15_000
      )

    %{
      rejected_by_tonic: rejected_by_tonic? and still_unspent?,
      rejected_by_peer: rejected_by_peer? and still_unspent?,
      forged_after_invalid: forged_after?
    }
  end

  defp wait_forged_increment(metrics_port, prev_count, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      false
    else
      case fetch_tonic_metrics(metrics_port) do
        {:ok, %{"tonic_forge_blocks_forged_total" => cnt}} when cnt > prev_count ->
          true

        _ ->
          Process.sleep(300)
          wait_forged_increment(metrics_port, prev_count, deadline)
      end
    end
  end

  defp confirm_plutus_v3_in_tonic_block!(
         _cli_bin,
         _cnode_sock,
         _tonic_sock,
         _tonic_log,
         _v3_addr,
         _addr1,
         _skey1,
         _v3_plutus_path,
         _v3_utxo,
         _coll_utxo,
         _fee_utxo,
         _work_dir,
         _timeout_ms,
         0
       ) do
    Mix.raise("Failed to get a live Plutus V3 tx confirmed inside a Tonic-forged block")
  end

  defp confirm_plutus_v3_in_tonic_block!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_log,
         v3_addr,
         addr1,
         skey1,
         v3_plutus_path,
         cur_v3_utxo,
         coll_utxo,
         cur_fee_utxo,
         work_dir,
         timeout_ms,
         attempts
       ) do
    raw_path = Path.join(work_dir, "v3_spend_#{attempts}.raw")
    signed_path = Path.join(work_dir, "v3_spend_#{attempts}.signed")

    {txid_hex, _txid_bytes, _raw} =
      build_and_sign_cli_tx!(
        cli_bin,
        cnode_sock,
        [
          "--tx-in",
          cur_v3_utxo,
          "--tx-in-script-file",
          v3_plutus_path,
          "--tx-in-inline-datum-present",
          "--tx-in-redeemer-value",
          "42",
          "--tx-in",
          cur_fee_utxo,
          "--tx-in-collateral",
          coll_utxo,
          "--tx-out",
          "#{v3_addr}+5000000",
          "--tx-out-inline-datum-value",
          "42",
          "--change-address",
          addr1
        ],
        skey1,
        raw_path,
        signed_path
      )

    submit_tx_via_cli!(cli_bin, tonic_sock, signed_path)
    deadline = System.monotonic_time(:millisecond) + min(timeout_ms, 10_000)

    with :ok <- wait_tx_confirmed(cli_bin, cnode_sock, txid_hex, deadline),
         :ok <- wait_tx_confirmed(cli_bin, tonic_sock, txid_hex, deadline) do
      :ok
    else
      _ -> Mix.raise("Timed out waiting for Plutus V3 tx #{txid_hex} confirmation")
    end

    next_fee_utxo = find_tx_utxo!(cli_bin, cnode_sock, addr1, txid_hex)

    if tx_in_tonic_log?(tonic_log, txid_hex) do
      {txid_hex, next_fee_utxo}
    else
      next_v3_utxo = find_tx_utxo!(cli_bin, cnode_sock, v3_addr, txid_hex)

      confirm_plutus_v3_in_tonic_block!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        tonic_log,
        v3_addr,
        addr1,
        skey1,
        v3_plutus_path,
        next_v3_utxo,
        coll_utxo,
        next_fee_utxo,
        work_dir,
        timeout_ms,
        attempts - 1
      )
    end
  end

  defp confirm_plutus_v2_ref_in_tonic_block!(
         _cli_bin,
         _cnode_sock,
         _tonic_sock,
         _tonic_log,
         _v2_addr,
         _addr1,
         _skey1,
         _v2_utxo,
         _ref_utxo,
         _coll_utxo,
         _fee_utxo,
         _work_dir,
         _timeout_ms,
         0
       ) do
    Mix.raise(
      "Failed to get a live Plutus V2 reference-script tx confirmed inside a Tonic-forged block"
    )
  end

  defp confirm_plutus_v2_ref_in_tonic_block!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_log,
         v2_addr,
         addr1,
         skey1,
         cur_v2_utxo,
         ref_utxo,
         coll_utxo,
         cur_fee_utxo,
         work_dir,
         timeout_ms,
         attempts
       ) do
    raw_path = Path.join(work_dir, "v2_ref_spend_#{attempts}.raw")
    signed_path = Path.join(work_dir, "v2_ref_spend_#{attempts}.signed")

    {txid_hex, _txid_bytes, _raw} =
      build_and_sign_cli_tx!(
        cli_bin,
        cnode_sock,
        [
          "--tx-in",
          cur_v2_utxo,
          "--spending-tx-in-reference",
          ref_utxo,
          "--spending-plutus-script-v2",
          "--spending-reference-tx-in-inline-datum-present",
          "--spending-reference-tx-in-redeemer-value",
          "77",
          "--tx-in",
          cur_fee_utxo,
          "--tx-in-collateral",
          coll_utxo,
          "--tx-out",
          "#{v2_addr}+5000000",
          "--tx-out-inline-datum-value",
          "77",
          "--change-address",
          addr1
        ],
        skey1,
        raw_path,
        signed_path
      )

    submit_tx_via_cli!(cli_bin, tonic_sock, signed_path)
    deadline = System.monotonic_time(:millisecond) + min(timeout_ms, 10_000)

    with :ok <- wait_tx_confirmed(cli_bin, cnode_sock, txid_hex, deadline),
         :ok <- wait_tx_confirmed(cli_bin, tonic_sock, txid_hex, deadline) do
      :ok
    else
      _ -> Mix.raise("Timed out waiting for Plutus V2 ref tx #{txid_hex} confirmation")
    end

    next_fee_utxo = find_tx_utxo!(cli_bin, cnode_sock, addr1, txid_hex)

    if tx_in_tonic_log?(tonic_log, txid_hex) do
      {txid_hex, next_fee_utxo}
    else
      next_v2_utxo = find_tx_utxo!(cli_bin, cnode_sock, v2_addr, txid_hex)

      confirm_plutus_v2_ref_in_tonic_block!(
        cli_bin,
        cnode_sock,
        tonic_sock,
        tonic_log,
        v2_addr,
        addr1,
        skey1,
        next_v2_utxo,
        ref_utxo,
        coll_utxo,
        next_fee_utxo,
        work_dir,
        timeout_ms,
        attempts - 1
      )
    end
  end

  defp build_and_sign_cli_tx!(cli_bin, sock_path, tx_args, skey_path, raw_path, signed_path) do
    base_args = [
      "conway",
      "transaction",
      "build",
      "--testnet-magic",
      Integer.to_string(@testnet_magic),
      "--socket-path",
      sock_path
    ]

    {out, st} =
      System.cmd(cli_bin, base_args ++ tx_args ++ ["--out-file", raw_path],
        stderr_to_stdout: true
      )

    if st != 0 do
      Mix.raise("cardano-cli transaction build failed (#{st}): #{out}")
    end

    sign_cli_tx!(cli_bin, raw_path, skey_path, signed_path)

    {txid_out, 0} =
      System.cmd(
        cli_bin,
        ["conway", "transaction", "txid", "--output-text", "--tx-file", signed_path],
        stderr_to_stdout: true
      )

    txid_hex = String.trim(txid_out)
    txid_bytes = Base.decode16!(txid_hex, case: :mixed)
    signed_env = signed_path |> File.read!() |> JSON.decode!()
    raw_tx = signed_env["cborHex"] |> String.trim() |> Base.decode16!(case: :mixed)
    {txid_hex, txid_bytes, raw_tx}
  end

  defp sign_cli_tx!(cli_bin, raw_path, skey_path, signed_path) do
    {out, st} =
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
          Integer.to_string(@testnet_magic),
          "--out-file",
          signed_path
        ],
        stderr_to_stdout: true
      )

    if st != 0, do: Mix.raise("cardano-cli transaction sign failed (#{st}): #{out}")
  end

  defp submit_tx_via_cli!(cli_bin, sock_path, signed_path) do
    {sub_out, sub_st} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "submit",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sock_path,
          "--tx-file",
          signed_path
        ],
        stderr_to_stdout: true
      )

    if sub_st != 0 do
      Mix.raise("cardano-cli transaction submit via #{sock_path} failed (#{sub_st}): #{sub_out}")
    end
  end

  defp build_script_addr!(cli_bin, script_path) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "address",
          "build",
          "--payment-script-file",
          script_path,
          "--testnet-magic",
          Integer.to_string(@testnet_magic)
        ],
        stderr_to_stdout: true
      )

    String.trim(out)
  end

  defp query_address_utxos!(cli_bin, sock_path, addr) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "query",
          "utxo",
          "--address",
          addr,
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sock_path
        ],
        stderr_to_stdout: true
      )

    JSON.decode!(out)
  end

  defp query_utxo_by_txin!(cli_bin, sock_path, txin) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "query",
          "utxo",
          "--tx-in",
          txin,
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sock_path
        ],
        stderr_to_stdout: true
      )

    JSON.decode!(out)
  end

  defp find_tx_utxo!(cli_bin, sock_path, addr, txid_hex) do
    utxos = query_address_utxos!(cli_bin, sock_path, addr)

    case Enum.find(utxos, fn {k, _v} -> String.starts_with?(k, txid_hex <> "#") end) do
      {k, _v} -> k
      nil -> Mix.raise("UTxO for tx #{txid_hex} not found at #{addr}")
    end
  end

  defp build_enterprise_addr!(cli_bin, vkey_path) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "address",
          "build",
          "--payment-verification-key-file",
          vkey_path,
          "--testnet-magic",
          Integer.to_string(@testnet_magic)
        ],
        stderr_to_stdout: true
      )

    String.trim(out)
  end

  defp pick_utxo!(cli_bin, sock_path, addr) do
    query_address_utxos!(cli_bin, sock_path, addr)
    |> Enum.max_by(fn {_k, v} -> get_in(v, ["value", "lovelace"]) || 0 end)
    |> then(fn {k, v} -> {k, get_in(v, ["value", "lovelace"])} end)
  end

  defp wait_tx_confirmed(cli_bin, sock_path, txid_hex, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      :timeout
    else
      {out, st} =
        System.cmd(
          cli_bin,
          [
            "conway",
            "query",
            "utxo",
            "--tx-in",
            "#{txid_hex}#0",
            "--testnet-magic",
            Integer.to_string(@testnet_magic),
            "--socket-path",
            sock_path
          ],
          stderr_to_stdout: true
        )

      case {st, JSON.decode(out)} do
        {0, {:ok, m}} when is_map(m) and map_size(m) > 0 ->
          :ok

        _ ->
          Process.sleep(400)
          wait_tx_confirmed(cli_bin, sock_path, txid_hex, deadline)
      end
    end
  end

  defp tx_in_tonic_log?(tonic_log, txid_hex) do
    parse_tonic_forged_logs!(tonic_log)
    |> Enum.any?(fn entry ->
      txid_hex in Map.get(entry, "tx_ids", [])
    end)
  end

  defp parse_tonic_forged_logs!(tonic_log) do
    if not File.regular?(tonic_log) do
      Mix.raise("Missing tonic log file at #{tonic_log}")
    end

    tonic_log
    |> File.read!()
    |> String.split("\n", trim: true)
    |> Enum.flat_map(fn line ->
      case String.split(line, "{", parts: 2) do
        [_prefix, rest] ->
          case JSON.decode("{" <> rest) do
            {:ok, %{"event" => "block_forged"} = entry} -> [entry]
            _ -> []
          end

        _ ->
          []
      end
    end)
  end

  defp wait_until_tonic_forged_in_epoch!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_log,
         epoch_len,
         min_epoch,
         sched_ctx,
         sched_state,
         timeout_ms
       ) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    min_slot = min_epoch * epoch_len

    do_wait_epoch(
      cli_bin,
      cnode_sock,
      tonic_sock,
      tonic_log,
      min_slot,
      sched_ctx,
      sched_state,
      deadline
    )
  end

  defp do_wait_epoch(
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_log,
         min_slot,
         sched_ctx,
         sched_state,
         deadline
       ) do
    if System.monotonic_time(:millisecond) > deadline do
      Mix.raise("Timed out waiting for slot >= #{min_slot} with Tonic block forged")
    end

    next_sched =
      case query_cli_tip(cli_bin, cnode_sock) do
        {:ok, ctip} -> maybe_collect_schedules(sched_ctx, sched_state, ctip["epoch"])
        _ -> sched_state
      end

    with {:ok, ttip} <- query_cli_tip(cli_bin, tonic_sock),
         true <- is_integer(ttip["slot"]) and ttip["slot"] >= min_slot,
         forged when forged != [] <- parse_tonic_forged_logs!(tonic_log),
         last_forged = List.last(forged),
         true <- is_integer(last_forged["slot"]) and last_forged["slot"] >= min_slot do
      {last_forged["slot"], next_sched}
    else
      _ ->
        Process.sleep(400)

        do_wait_epoch(
          cli_bin,
          cnode_sock,
          tonic_sock,
          tonic_log,
          min_slot,
          sched_ctx,
          next_sched,
          deadline
        )
    end
  end

  defp verify_kill9_and_restart!(
         tonic_run_spec,
         tonic_db,
         rollback_db,
         genesis_dir,
         pool_id,
         last_forged_slot,
         cli_bin,
         cnode_sock,
         tonic_sock,
         tonic_metrics_port,
         tonic_log,
         sched_ctx,
         sched_state,
         timeout_ms
       ) do
    pre_crash_metrics = fetch_tonic_metrics!(tonic_metrics_port)
    {:ok, pre_ctip} = query_cli_tip(cli_bin, cnode_sock)
    sched_state = maybe_collect_schedules(sched_ctx, sched_state, pre_ctip["epoch"])
    restart_start_utc = DateTime.utc_now()
    restart_start_slot = pre_ctip["slot"]

    kill9_tonic!()
    File.cp!(Path.join(tonic_db, "forged_slots.dat"), Path.join(rollback_db, "forged_slots.dat"))

    {:ok, check_sup} =
      TonicNode.start_link(
        network: :devnet,
        genesis_dir: genesis_dir,
        data_dir: rollback_db,
        listen_port: nil,
        socket_path: nil,
        metrics_port: nil,
        peers: [],
        kes_path: tonic_run_spec.kes_path,
        vrf_path: tonic_run_spec.vrf_path,
        ocert_path: tonic_run_spec.ocert_path,
        producer_id: 0,
        auto_tick: false
      )

    kill9_refused? =
      try do
        check_pids = TonicNode.pids(check_sup)
        {:ok, rec} = DoubleSignGuard.last_forged(check_pids.double_sign_guard, pool_id)

        refusal =
          Enum.find_value(0..rec.last_slot, fn s ->
            case Scheduler.check_slot(check_pids.forge_scheduler, s) do
              {:ok, {:skipped, {:double_sign_prevented, :slot_not_strictly_increasing, _, _}}} ->
                true

              _ ->
                nil
            end
          end)

        rec.last_slot >= last_forged_slot and refusal == true
      after
        TonicNode.stop(check_sup)
      end

    File.rm(tonic_sock)
    start_tonic_node!(tonic_run_spec, true)
    wait_tonic_ready!(cli_bin, tonic_sock, tonic_metrics_port, tonic_log, timeout_ms)

    restart_end_utc = DateTime.utc_now()
    {:ok, post_ctip} = query_cli_tip(cli_bin, cnode_sock)
    sched_state = maybe_collect_schedules(sched_ctx, sched_state, post_ctip["epoch"])
    restart_end_slot = post_ctip["slot"]

    post_forged =
      wait_post_restart_forged!(
        cli_bin,
        cnode_sock,
        tonic_metrics_port,
        2,
        sched_ctx,
        sched_state,
        timeout_ms
      )

    {post_restart_forged_count, next_sched} = post_forged

    {%{
       pre_crash_metrics: pre_crash_metrics,
       kill9_scheduler_refused?: kill9_refused?,
       restart_start_utc: restart_start_utc,
       restart_end_utc: restart_end_utc,
       restart_start_slot: restart_start_slot,
       restart_end_slot: restart_end_slot,
       post_restart_forged: post_restart_forged_count
     }, next_sched}
  end

  defp wait_post_restart_forged!(
         cli_bin,
         cnode_sock,
         metrics_port,
         min_blocks,
         sched_ctx,
         sched_state,
         timeout_ms
       ) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms

    do_wait_post_restart_forged(
      cli_bin,
      cnode_sock,
      metrics_port,
      min_blocks,
      sched_ctx,
      sched_state,
      deadline
    )
  end

  defp do_wait_post_restart_forged(
         cli_bin,
         cnode_sock,
         metrics_port,
         min_blocks,
         sched_ctx,
         sched_state,
         deadline
       ) do
    if System.monotonic_time(:millisecond) > deadline do
      Mix.raise("Timed out waiting for Tonic to forge >= #{min_blocks} blocks after restart")
    end

    next_sched =
      case query_cli_tip(cli_bin, cnode_sock) do
        {:ok, ctip} -> maybe_collect_schedules(sched_ctx, sched_state, ctip["epoch"])
        _ -> sched_state
      end

    case fetch_tonic_metrics(metrics_port) do
      {:ok, %{"tonic_forge_blocks_forged_total" => cnt}} when cnt >= min_blocks ->
        {cnt, next_sched}

      _ ->
        Process.sleep(400)

        do_wait_post_restart_forged(
          cli_bin,
          cnode_sock,
          metrics_port,
          min_blocks,
          sched_ctx,
          next_sched,
          deadline
        )
    end
  end

  defp wait_for_slot_and_convergence!(
         cli_bin,
         cnode_sock,
         tonic_sock,
         target_slot,
         sys_start_ms,
         sched_ctx,
         sched_state,
         timeout_ms
       ) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms

    do_wait_slot_conv(
      cli_bin,
      cnode_sock,
      tonic_sock,
      target_slot,
      sys_start_ms,
      sched_ctx,
      sched_state,
      deadline
    )
  end

  defp do_wait_slot_conv(
         cli_bin,
         cnode_sock,
         tonic_sock,
         target_slot,
         sys_start_ms,
         sched_ctx,
         sched_state,
         deadline
       ) do
    if System.monotonic_time(:millisecond) > deadline do
      Mix.raise(
        "Timed out waiting for epoch completion and tip convergence at slot #{target_slot}"
      )
    end

    ctip_res = query_cli_tip(cli_bin, cnode_sock)

    next_sched =
      case ctip_res do
        {:ok, ctip} -> maybe_collect_schedules(sched_ctx, sched_state, ctip["epoch"])
        _ -> sched_state
      end

    phase_ms = rem(max(System.system_time(:millisecond) - sys_start_ms, 0), @slot_length_ms)

    with {:ok, ctip} <- ctip_res,
         true <- is_integer(ctip["slot"]) and ctip["slot"] >= target_slot,
         {:ok, ttip} <- query_cli_tip(cli_bin, tonic_sock),
         true <- is_integer(ttip["slot"]) and ttip["slot"] >= target_slot,
         c_hash = String.downcase(ctip["hash"] || ""),
         t_hash = String.downcase(ttip["hash"] || ""),
         true <- c_hash != "" and c_hash == t_hash and phase_ms >= 90 and phase_ms <= 260 do
      {c_hash, next_sched}
    else
      _ ->
        Process.sleep(150)

        do_wait_slot_conv(
          cli_bin,
          cnode_sock,
          tonic_sock,
          target_slot,
          sys_start_ms,
          sched_ctx,
          next_sched,
          deadline
        )
    end
  end

  defp analyze_persisted_tonic_chain!(
         genesis_dir,
         tonic_db,
         agreed_tip_hash,
         tonic_cold_vk,
         peer_cold_vk,
         v3_txid_hex,
         v2_txid_hex
       ) do
    {:ok, sup} =
      TonicNode.start_link(
        network: :devnet,
        genesis_dir: genesis_dir,
        data_dir: tonic_db,
        listen_port: nil,
        socket_path: nil,
        metrics_port: nil,
        peers: []
      )

    try do
      pids = TonicNode.pids(sup)
      {:ok, ttip} = ChainDB.tip(pids.chain_db)
      if ttip == :origin, do: Mix.raise("Persisted Tonic ChainDB is unexpectedly at :origin")

      tonic_tip_hash = Base.encode16(elem(ttip.point, 1), case: :lower)

      if tonic_tip_hash != agreed_tip_hash do
        Mix.raise(
          "Persisted Tonic tip #{tonic_tip_hash} differs from agreed tip #{agreed_tip_hash}"
        )
      end

      {evidence, stats} =
        walk_and_verify_chain!(
          pids.chain_db,
          ttip.block_no,
          elem(ttip.point, 1),
          tonic_cold_vk,
          peer_cold_vk,
          Base.decode16!(v3_txid_hex, case: :lower),
          Base.decode16!(v2_txid_hex, case: :lower)
        )

      {tonic_tip_hash, evidence, stats}
    after
      TonicNode.stop(sup)
    end
  end

  defp walk_and_verify_chain!(
         chain_db,
         max_bno,
         tip_hash_bytes,
         tonic_cold_vk,
         peer_cold_vk,
         v3_txid_bytes,
         v2_txid_bytes
       ) do
    {rev_blocks, _expected_h, max_slot} =
      Enum.reduce(max_bno..0//-1, {[], tip_hash_bytes, nil}, fn bno, {acc, expected_h, max_s} ->
        {:ok, %{slot: s, hash: h}} = ChainDB.hash_at_block_no(chain_db, bno)

        if h != expected_h do
          Mix.raise(
            "ChainDB hash_at_block_no mismatch at block #{bno}: got #{Base.encode16(h, case: :lower)}, expected #{Base.encode16(expected_h, case: :lower)}"
          )
        end

        {:ok, raw} = ChainDB.get_block_by_point(chain_db, {s, h})
        {:ok, decoded} = Bbody.decode_block_raw(raw)

        if decoded.header.body.block_number != bno or decoded.header.body.slot != s do
          Mix.raise("Header slot/block_no mismatch at block #{bno}")
        end

        prev_h = decoded.header.body.prev_hash

        if bno == 0 and prev_h != nil do
          Mix.raise("Genesis block 0 has non-nil prev_hash")
        end

        if bno > 0 and not is_binary(prev_h) do
          Mix.raise("Block #{bno} has nil prev_hash")
        end

        ivk = decoded.header.body.issuer_vkey
        kes_p = div(s, @slots_per_kes_period)

        tx_ids_bytes = Enum.map(decoded.txs, & &1.tx_id)

        plutus_ids_bytes =
          decoded.txs
          |> Enum.filter(&(Ledger.TxDecoder.normalize_redeemers(&1.witness_set.redeemers) != []))
          |> Enum.map(& &1.tx_id)

        entry = %{
          "block_no" => bno,
          "slot" => s,
          "hash" => Base.encode16(h, case: :lower),
          "prev_hash" => if(prev_h, do: Base.encode16(prev_h, case: :lower), else: nil),
          "issuer_vkey" => Base.encode16(ivk, case: :lower),
          "kes_period" => kes_p,
          "tx_ids" => Enum.map(tx_ids_bytes, &Base.encode16(&1, case: :lower)),
          "plutus_tx_ids" => Enum.map(plutus_ids_bytes, &Base.encode16(&1, case: :lower)),
          :_raw_ivk => ivk,
          :_raw_plutus_ids => plutus_ids_bytes
        }

        {[entry | acc], prev_h, max_s || s}
      end)

    stats =
      Enum.reduce(
        rev_blocks,
        %{
          tonic_blocks: 0,
          peer_blocks: 0,
          txs_in_tonic_blocks: 0,
          plutus_txs_in_tonic_blocks: 0,
          tonic_kes_periods: MapSet.new(),
          v3_block_no: nil,
          v2_block_no: nil,
          final_block_no: max_bno,
          final_slot: max_slot
        },
        fn blk, acc ->
          ivk = blk[:_raw_ivk]
          plutus_raw = blk[:_raw_plutus_ids]

          cond do
            ivk == tonic_cold_vk ->
              %{
                acc
                | tonic_blocks: acc.tonic_blocks + 1,
                  txs_in_tonic_blocks: acc.txs_in_tonic_blocks + length(blk["tx_ids"]),
                  plutus_txs_in_tonic_blocks: acc.plutus_txs_in_tonic_blocks + length(plutus_raw),
                  tonic_kes_periods: MapSet.put(acc.tonic_kes_periods, blk["kes_period"]),
                  v3_block_no:
                    if(v3_txid_bytes in plutus_raw, do: blk["block_no"], else: acc.v3_block_no),
                  v2_block_no:
                    if(v2_txid_bytes in plutus_raw, do: blk["block_no"], else: acc.v2_block_no)
              }

            ivk == peer_cold_vk ->
              %{acc | peer_blocks: acc.peer_blocks + 1}

            true ->
              acc
          end
        end
      )

    kes_evolutions_observed = max(MapSet.size(stats.tonic_kes_periods) - 1, 0)
    clean_evidence = Enum.map(rev_blocks, &Map.drop(&1, [:_raw_ivk, :_raw_plutus_ids]))
    {clean_evidence, Map.put(stats, :kes_evolutions_observed, kes_evolutions_observed)}
  end

  defp inspect_cnode_log!(log_path, restart_start_utc, restart_end_utc) do
    if not File.regular?(log_path) do
      Mix.raise("Missing cardano-node log file at #{log_path}")
    end

    content = File.read!(log_path)

    if byte_size(content) == 0 do
      Mix.raise("cardano-node log file is empty at #{log_path}")
    end

    win_start = DateTime.to_unix(restart_start_utc, :second) - 2
    win_end = DateTime.to_unix(restart_end_utc, :second) + 10

    lines = String.split(content, "\n")

    invalid_lines =
      Enum.count(lines, fn line ->
        String.contains?(line, "InvalidBlock") or
          String.contains?(line, "HeaderProtocolError") or
          String.contains?(line, "HeaderEnvelopeError") or
          String.contains?(line, "ExtValidationError")
      end)

    {win_disc, unexpected_disc} =
      Enum.reduce(lines, {0, 0}, fn line, {in_win, out_win} ->
        if disconnect_log_line?(line) do
          case parse_cnode_log_unix_ts(line) do
            {:ok, ts} when ts >= win_start and ts <= win_end -> {in_win + 1, out_win}
            _ -> {in_win, out_win + 1}
          end
        else
          {in_win, out_win}
        end
      end)

    {invalid_lines, win_disc, unexpected_disc}
  end

  defp disconnect_log_line?(line) do
    String.contains?(line, "MuxBearerClosed") or
      String.contains?(line, "MuxError") or
      (String.contains?(line, "ConnectionManager.Remote") and
         (String.contains?(line, "TerminatedState") or
            String.contains?(line, "TransportError") or
            String.contains?(line, "Disconnected")))
  end

  defp parse_cnode_log_unix_ts(line) do
    case Regex.run(~r/^\[(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})/, line) do
      [_, d, t] ->
        case DateTime.from_iso8601("#{d}T#{t}Z") do
          {:ok, dt, _} -> {:ok, DateTime.to_unix(dt, :second)}
          _ -> :error
        end

      _ ->
        :error
    end
  end

  defp find_git_root do
    candidates = [
      File.cwd!(),
      Path.expand("../../../../..", __DIR__)
    ]

    Enum.find_value(candidates, File.cwd!(), fn start ->
      walk_for_git(Path.expand(start), 8)
    end)
  end

  defp walk_for_git(_dir, 0), do: nil

  defp walk_for_git(dir, remaining) do
    if File.exists?(Path.join(dir, ".git")) do
      dir
    else
      parent = Path.dirname(dir)
      if parent == dir, do: nil, else: walk_for_git(parent, remaining - 1)
    end
  end
end
