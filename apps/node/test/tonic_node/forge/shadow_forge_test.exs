defmodule TonicNode.Forge.ShadowForgeTest do
  use ExUnit.Case, async: false

  alias TonicNode.{ChainDB, Config}
  alias TonicNode.Forge.{Credentials, Scheduler}

  @moduletag timeout: 180_000
  @moduletag :cardano_node

  @testnet_magic 42
  @epoch_length 240
  @security_param 24
  @slots_per_kes_period 60

  test "shadow-forged blocks are adopted by isolated cardano-node, never reach upstream, and roll back cleanly" do
    node_bin = System.find_executable("cardano-node")
    cli_bin = System.find_executable("cardano-cli")
    assert node_bin != nil and cli_bin != nil

    config_dir =
      node_bin
      |> Path.dirname()
      |> Path.join("../share/cardano-node/preprod")
      |> Path.expand()

    rand = System.unique_integer([:positive])
    tmp_dir = Path.join(System.tmp_dir!(), "tonic-shadow-test-#{rand}")
    genesis_dir = Path.join(tmp_dir, "genesis")
    upstream_db = Path.join(tmp_dir, "upstream_db")
    isolated_db = Path.join(tmp_dir, "isolated_db")
    tonic_db = Path.join(tmp_dir, "tonic_db")
    upstream_sock = "/tmp/tonic-sf-up-#{rand}.sock"
    isolated_sock = "/tmp/tonic-sf-iso-#{rand}.sock"
    tonic_sock = "/tmp/tonic-sf-tonic-#{rand}.sock"
    upstream_log = Path.join(tmp_dir, "upstream.log")
    isolated_log = Path.join(tmp_dir, "isolated.log")

    File.mkdir_p!(genesis_dir)
    File.mkdir_p!(upstream_db)
    File.mkdir_p!(isolated_db)
    File.mkdir_p!(tonic_db)

    {:ok, procs} = Agent.start(fn -> %{} end)

    on_exit(fn ->
      stop_cnode(procs, :isolated)
      stop_cnode(procs, :upstream)
      if Process.alive?(procs), do: Agent.stop(procs)
      File.rm(upstream_sock)
      File.rm(isolated_sock)
      File.rm(tonic_sock)
      File.rm_rf!(tmp_dir)
    end)

    start_iso =
      DateTime.utc_now()
      |> DateTime.add(6, :second)
      |> DateTime.truncate(:second)
      |> DateTime.to_iso8601()

    spec_path = Path.join(tmp_dir, "shelley.spec.json")
    write_shelley_spec!(spec_path)
    generate_genesis!(cli_bin, spec_path, start_iso, genesis_dir)

    pool1_kes = Path.join([genesis_dir, "pools-keys", "pool1", "kes.skey"])
    pool1_vrf = Path.join([genesis_dir, "pools-keys", "pool1", "vrf.skey"])
    pool1_ocert = Path.join([genesis_dir, "pools-keys", "pool1", "opcert.cert"])

    pool2_kes = Path.join([genesis_dir, "pools-keys", "pool2", "kes.skey"])
    pool2_vrf = Path.join([genesis_dir, "pools-keys", "pool2", "vrf.skey"])
    pool2_ocert = Path.join([genesis_dir, "pools-keys", "pool2", "opcert.cert"])

    Enum.each([pool1_kes, pool1_vrf, pool2_kes, pool2_vrf], &File.chmod!(&1, 0o600))

    {:ok, pool1_creds} =
      Credentials.load(
        kes_path: Path.join([genesis_dir, "pools-keys", "pool1", "kes.skey"]),
        vrf_path: Path.join([genesis_dir, "pools-keys", "pool1", "vrf.skey"]),
        ocert_path: Path.join([genesis_dir, "pools-keys", "pool1", "opcert.cert"]),
        max_kes_evolutions: 62
      )

    {:ok, pool2_creds} =
      Credentials.load(
        kes_path: pool2_kes,
        vrf_path: pool2_vrf,
        ocert_path: pool2_ocert,
        max_kes_evolutions: 62
      )

    pool1_id_hex = Base.encode16(pool1_creds.pool_id, case: :lower)
    pool2_id_hex = Base.encode16(pool2_creds.pool_id, case: :lower)

    rebalance_genesis_stake!(
      Path.join(genesis_dir, "shelley-genesis.json"),
      pool1_id_hex,
      pool2_id_hex
    )

    upstream_port = reserve_port!()
    upstream_dummy_peer_port = reserve_port!()
    shadow_port = reserve_port!()
    isolated_port = reserve_port!()

    cfg_path = Path.join(tmp_dir, "cnode-config.json")
    upstream_topo = Path.join(tmp_dir, "upstream-topology.json")
    shadow_topo = Path.join(tmp_dir, "shadow-topology.json")
    isolated_topo = Path.join(tmp_dir, "isolated-topology.json")

    write_cnode_config!(config_dir, genesis_dir, cfg_path)
    write_topology!(upstream_dummy_peer_port, upstream_topo)
    write_topology!(upstream_port, shadow_topo)
    write_topology!(shadow_port, isolated_topo)

    start_cnode!(
      procs,
      :upstream,
      node_bin,
      cfg_path,
      upstream_topo,
      upstream_db,
      upstream_sock,
      upstream_port,
      upstream_log,
      [
        "--shelley-kes-key",
        pool1_kes,
        "--shelley-vrf-key",
        pool1_vrf,
        "--shelley-operational-certificate",
        pool1_ocert
      ]
    )

    wait_until(45_000, fn ->
      File.exists?(upstream_sock) and (query_tip_bno(cli_bin, upstream_sock) || -1) >= 1
    end)

    {:ok, tonic_cfg} =
      Config.load(
        network: :devnet,
        genesis_dir: genesis_dir,
        topology_path: shadow_topo,
        data_dir: tonic_db,
        socket_path: tonic_sock,
        listen_port: shadow_port,
        metrics_port: 0,
        kes_path: pool2_kes,
        vrf_path: pool2_vrf,
        ocert_path: pool2_ocert,
        producer_id: 0,
        shadow_forge: true
      )

    {:ok, sup} =
      TonicNode.start_link(
        config: tonic_cfg,
        print_leader_schedule: true
      )

    on_exit(fn ->
      if Process.alive?(sup) do
        try do
          Supervisor.stop(sup, :normal, 10_000)
        catch
          :exit, _ -> :ok
        end
      end
    end)

    pids = TonicNode.pids(sup)
    :ok = ChainDB.subscribe(pids.chain_db, self())

    start_cnode!(
      procs,
      :isolated,
      node_bin,
      cfg_path,
      isolated_topo,
      isolated_db,
      isolated_sock,
      isolated_port,
      isolated_log,
      []
    )

    wait_until(
      45_000,
      fn ->
        File.exists?(upstream_sock) and File.exists?(isolated_sock) and
          query_tip_bno(cli_bin, upstream_sock) != nil
      end,
      fn ->
        up_l = if File.exists?(upstream_log), do: File.read!(upstream_log), else: "no up log"
        iso_l = if File.exists?(isolated_log), do: File.read!(isolated_log), else: "no iso log"

        "up_tip=#{inspect(query_tip(cli_bin, upstream_sock))} up_log=#{String.slice(up_l, -1500..-1)} iso_log=#{String.slice(iso_l, -1500..-1)}"
      end
    )

    sched_path = Path.join(tonic_db, "leader_schedule.json")

    wait_until(60_000, fn ->
      File.exists?(sched_path)
    end)

    tonic_sched = sched_path |> File.read!() |> JSON.decode!()
    tonic_slots = tonic_sched["current"]["slots"] |> Enum.map(& &1["slot"]) |> MapSet.new()

    {cli_sched_out, 0} =
      System.cmd(
        cli_bin,
        [
          "query",
          "leadership-schedule",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          upstream_sock,
          "--genesis",
          Path.join(genesis_dir, "shelley-genesis.json"),
          "--stake-pool-id",
          pool2_id_hex,
          "--vrf-signing-key-file",
          pool2_vrf,
          "--current",
          "--output-json"
        ],
        stderr_to_stdout: true
      )

    cli_slots =
      cli_sched_out
      |> JSON.decode!()
      |> Enum.map(& &1["slotNumber"])
      |> MapSet.new()

    assert tonic_slots == cli_slots
    assert MapSet.size(tonic_slots) > 0

    wait_until(45_000, fn ->
      File.exists?(tonic_sock) and (query_tip_bno(cli_bin, tonic_sock) || -1) >= 1
    end)

    {canary_txid, canary_txin} = submit_canary_tx!(cli_bin, genesis_dir, tonic_sock, tmp_dir)

    assert {:ok, canary_txid_bin} = Base.decode16(canary_txid, case: :lower)

    assert Mempool.has_tx?(pids.mempool, canary_txid_bin)
    assert query_utxo_entry(cli_bin, upstream_sock, canary_txin) != nil

    forged_blocks =
      wait_until_value(120_000, fn ->
        st = Scheduler.status(pids.forge_scheduler)

        if st.blocks_forged >= 2 and File.exists?(isolated_log) do
          iso_txt = File.read!(isolated_log)
          adopted = collect_adopted_shadow_blocks(pids.chain_db, tonic_slots, pool2_creds.cold_vkey, iso_txt)
          if length(adopted) >= 2, do: adopted, else: nil
        else
          nil
        end
      end)

    assert length(forged_blocks) >= 2
    assert Scheduler.status(pids.forge_scheduler).shadow_forge == true

    upstream_txt = File.read!(upstream_log)

    for {shadow_slot, _shadow_bno, shadow_hash_hex} <- forged_blocks do
      assert MapSet.member?(tonic_slots, shadow_slot)
      refute String.contains?(upstream_txt, shadow_hash_hex)
    end

    refute String.contains?(upstream_txt, canary_txid)
    assert query_utxo_entry(cli_bin, upstream_sock, canary_txin) != nil

    max_shadow_bno = forged_blocks |> Enum.map(&elem(&1, 1)) |> Enum.max()
    shadow_hashes = MapSet.new(forged_blocks, &elem(&1, 2))

    wait_until(60_000, fn ->
      up_tip = query_tip(cli_bin, upstream_sock)
      iso_tip = query_tip(cli_bin, isolated_sock)

      is_map(up_tip) and is_map(iso_tip) and up_tip["block"] >= max_shadow_bno + 2 and
        iso_tip["hash"] == up_tip["hash"] and not MapSet.member?(shadow_hashes, iso_tip["hash"])
    end)

    final_up_log = File.read!(upstream_log)
    refute String.contains?(final_up_log, canary_txid)
    assert query_utxo_entry(cli_bin, upstream_sock, canary_txin) != nil

    final_iso_log = File.read!(isolated_log)
    refute String.contains?(final_iso_log, "InvalidBlock")
    refute String.contains?(final_iso_log, "MuxError")
    refute String.contains?(final_iso_log, "DecoderFailure")
    refute String.contains?(final_iso_log, "ExceededTimeLimit")
  end

  defp submit_canary_tx!(cli_bin, genesis_dir, tonic_sock, tmp_dir) do
    skey_path =
      [genesis_dir, "utxo-keys", "**", "*.skey"]
      |> Path.join()
      |> Path.wildcard()
      |> Enum.sort()
      |> List.first()

    assert skey_path != nil
    vkey_path = String.replace_suffix(skey_path, ".skey", ".vkey")

    {addr, 0} =
      System.cmd(
        cli_bin,
        [
          "address",
          "build",
          "--payment-verification-key-file",
          vkey_path,
          "--testnet-magic",
          Integer.to_string(@testnet_magic)
        ],
        stderr_to_stdout: true
      )

    addr = String.trim(addr)

    {utxo_out, 0} =
      System.cmd(
        cli_bin,
        [
          "query",
          "utxo",
          "--address",
          addr,
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          tonic_sock,
          "--output-json"
        ],
        stderr_to_stdout: true
      )

    utxos = JSON.decode!(utxo_out)
    {txin, entry} = utxos |> Enum.sort() |> List.first()
    lovelace = get_in(entry, ["value", "lovelace"])
    fee = 300_000
    change = lovelace - fee
    assert change >= 2_000_000

    raw_path = Path.join(tmp_dir, "canary.raw")
    signed_path = Path.join(tmp_dir, "canary.signed")

    {_, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "build-raw",
          "--tx-in",
          txin,
          "--tx-out",
          "#{addr}+#{change}",
          "--fee",
          Integer.to_string(fee),
          "--out-file",
          raw_path
        ],
        stderr_to_stdout: true
      )

    {_, 0} =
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

    {txid_out, 0} =
      System.cmd(
        cli_bin,
        ["conway", "transaction", "txid", "--tx-file", signed_path, "--output-text"],
        stderr_to_stdout: true
      )

    txid = String.trim(txid_out)

    {_, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "submit",
          "--tx-file",
          signed_path,
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          tonic_sock
        ],
        stderr_to_stdout: true
      )

    {txid, txin}
  end

  defp query_utxo_entry(cli_bin, sock, txin) do
    case System.cmd(
           cli_bin,
           [
             "query",
             "utxo",
             "--tx-in",
             txin,
             "--testnet-magic",
             Integer.to_string(@testnet_magic),
             "--socket-path",
             sock,
             "--output-json"
           ],
           stderr_to_stdout: true
         ) do
      {out, 0} ->
        out |> JSON.decode!() |> Map.get(txin)

      _ ->
        nil
    end
  rescue
    _ -> nil
  end

  defp collect_adopted_shadow_blocks(chain_db, pool2_slots, pool2_vkey, iso_txt) do
    acc =
      case Process.get(:shadow_adopted_blocks) do
        nil -> %{}
        m -> m
      end

    acc =
      case ChainDB.tip(chain_db) do
        {:ok, %{point: {slot, hash}, block_no: bno}} ->
          maybe_record_shadow(acc, chain_db, pool2_slots, pool2_vkey, iso_txt, slot, bno, hash)

        _ ->
          acc
      end

    acc = drain_shadow_mailbox(acc, chain_db, pool2_slots, pool2_vkey, iso_txt)
    Process.put(:shadow_adopted_blocks, acc)

    acc
    |> Enum.map(fn {slot, {bno, hash_hex}} -> {slot, bno, hash_hex} end)
    |> Enum.filter(fn {_slot, _bno, hash_hex} -> String.contains?(iso_txt, hash_hex) end)
    |> Enum.sort_by(&elem(&1, 0))
  end

  defp drain_shadow_mailbox(acc, chain_db, pool2_slots, pool2_vkey, iso_txt) do
    receive do
      {:chain_update, %{point: {slot, hash}, block_no: bno}} ->
        next_acc =
          maybe_record_shadow(acc, chain_db, pool2_slots, pool2_vkey, iso_txt, slot, bno, hash)

        drain_shadow_mailbox(next_acc, chain_db, pool2_slots, pool2_vkey, iso_txt)
    after
      0 -> acc
    end
  end

  defp maybe_record_shadow(acc, chain_db, pool2_slots, pool2_vkey, _iso_txt, slot, bno, hash) do
    if MapSet.member?(pool2_slots, slot) and issued_by?(chain_db, {slot, hash}, pool2_vkey) do
      hash_hex = Base.encode16(hash, case: :lower)
      Map.put_new(acc, slot, {bno, hash_hex})
    else
      acc
    end
  end

  defp issued_by?(chain_db, point, expected_vkey) do
    case ChainDB.get_block_by_point(chain_db, point) do
      {:ok, raw_wrapped} ->
        case Consensus.decode_block_header(raw_wrapped) do
          {:ok, hdr, _} -> hdr.body.issuer_vkey == expected_vkey
          _ -> false
        end

      _ ->
        false
    end
  end

  defp query_tip(cli_bin, sock) do
    case System.cmd(
           cli_bin,
           [
             "query",
             "tip",
             "--testnet-magic",
             Integer.to_string(@testnet_magic),
             "--socket-path",
             sock
           ],
           stderr_to_stdout: true
         ) do
      {out, 0} -> JSON.decode!(out)
      _ -> nil
    end
  rescue
    _ -> nil
  end

  defp query_tip_bno(cli_bin, sock) do
    case query_tip(cli_bin, sock) do
      %{"block" => b} when is_integer(b) -> b
      _ -> nil
    end
  end

  defp wait_until(timeout_ms, fun, diag_fn \\ fn -> "" end) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_until(deadline, fun, diag_fn)
  end

  defp do_wait_until(deadline, fun, diag_fn) do
    if fun.() do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        flunk("shadow forge condition timed out: #{diag_fn.()}")
      else
        Process.sleep(200)
        do_wait_until(deadline, fun, diag_fn)
      end
    end
  end

  defp wait_until_value(timeout_ms, fun) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_until_value(deadline, fun)
  end

  defp do_wait_until_value(deadline, fun) do
    case fun.() do
      nil ->
        if System.monotonic_time(:millisecond) >= deadline do
          flunk("shadow forge value condition timed out")
        else
          Process.sleep(100)
          do_wait_until_value(deadline, fun)
        end

      val ->
        val
    end
  end

  defp rebalance_genesis_stake!(shelley_path, pool1_id_hex, pool2_id_hex) do
    sj = shelley_path |> File.read!() |> JSON.decode!()
    creds = get_in(sj, ["extraConfig", "stakeCredentials", "data"]) || %{}
    funds = get_in(sj, ["extraConfig", "initialFunds", "data"]) || %{}

    pool1_creds =
      creds
      |> Enum.filter(fn {_k, v} -> v == pool1_id_hex end)
      |> Enum.map(&elem(&1, 0))
      |> MapSet.new()

    pool2_creds =
      creds
      |> Enum.filter(fn {_k, v} -> v == pool2_id_hex end)
      |> Enum.map(&elem(&1, 0))
      |> MapSet.new()

    new_funds =
      Map.new(funds, fn {addr, amt} ->
        suffix = String.slice(addr, -56, 56)

        cond do
          MapSet.member?(pool1_creds, suffix) -> {addr, 360_000_000_000}
          MapSet.member?(pool2_creds, suffix) -> {addr, 90_000_000_000}
          true -> {addr, amt}
        end
      end)

    updated = put_in(sj, ["extraConfig", "initialFunds", "data"], new_funds)
    File.write!(shelley_path, JSON.encode!(updated))
  end

  defp reserve_port! do
    {:ok, sock} = :gen_tcp.listen(0, [:binary, {:ip, {127, 0, 0, 1}}, {:reuseaddr, true}])
    {:ok, port} = :inet.port(sock)
    :gen_tcp.close(sock)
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

  defp generate_genesis!(cli_bin, spec_path, start_iso, genesis_dir) do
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

    {out, 0} = System.cmd(cli_bin, args, stderr_to_stdout: true)
    out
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
      |> put_in(["TraceOptions", "", "backends"], ["Stdout HumanFormatUncoloured"])
      |> put_in(["TraceOptions", "ChainDB"], %{"severity" => "Info"})
      |> put_in(["TraceOptions", "ChainDB.AddBlockEvent.AddBlockValidation"], %{
        "severity" => "Info"
      })
      |> put_in(["TraceOptions", "ChainSync.Client"], %{"severity" => "Info"})
      |> put_in(["TraceOptions", "BlockFetch.Client"], %{"severity" => "Info"})
      |> update_in(["TraceOptions"], fn opts ->
        opts
        |> Map.put("ChainDB.AddBlockEvent.AddBlockValidation.ValidCandidate", %{
          "severity" => "Info"
        })
        |> Map.put("ChainDB.AddBlockEvent.AddedBlockToQueue", %{"severity" => "Info"})
        |> Map.put("ChainDB.AddBlockEvent.AddedBlockToVolatileDB", %{"severity" => "Info"})
      end)

    File.write!(out_path, JSON.encode!(cfg))
  end

  defp write_topology!(peer_port, out_path) do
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

  defp start_cnode!(
         procs,
         key,
         node_bin,
         cfg_path,
         topo_path,
         db_dir,
         sock_path,
         port_num,
         log_path,
         extra_args
       ) do
    sh_bin = System.find_executable("sh")
    extra = Enum.map_join(extra_args, " ", &"\"#{&1}\"")

    cmd =
      "exec \"#{node_bin}\" run" <>
        " --config \"#{cfg_path}\"" <>
        " --topology \"#{topo_path}\"" <>
        " --database-path \"#{db_dir}\"" <>
        " --socket-path \"#{sock_path}\"" <>
        " --host-addr 127.0.0.1" <>
        " --port #{port_num}" <>
        if(extra == "", do: "", else: " " <> extra) <>
        " >\"#{log_path}\" 2>&1"

    port = Port.open({:spawn_executable, sh_bin}, [:binary, :exit_status, args: ["-c", cmd]])
    {:os_pid, os_pid} = Port.info(port, :os_pid)
    Agent.update(procs, &Map.put(&1, key, {port, os_pid}))
    :ok
  end

  defp stop_cnode(procs, key) do
    entry =
      if Process.alive?(procs) do
        Agent.get_and_update(procs, &Map.pop(&1, key))
      else
        nil
      end

    case entry do
      {port, os_pid} ->
        _ = System.cmd("kill", ["-TERM", Integer.to_string(os_pid)], stderr_to_stdout: true)
        wait_pid_gone(os_pid, 3_000)

        case System.cmd("kill", ["-0", Integer.to_string(os_pid)], stderr_to_stdout: true) do
          {_, 0} ->
            _ = System.cmd("kill", ["-KILL", Integer.to_string(os_pid)], stderr_to_stdout: true)
            wait_pid_gone(os_pid, 1_000)

          _ ->
            :ok
        end

        try do
          Port.close(port)
        catch
          _, _ -> :ok
        end

      nil ->
        :ok
    end
  end

  defp wait_pid_gone(_os_pid, remaining) when remaining <= 0, do: :ok

  defp wait_pid_gone(os_pid, remaining) do
    case System.cmd("kill", ["-0", Integer.to_string(os_pid)], stderr_to_stdout: true) do
      {_, 0} ->
        Process.sleep(100)
        wait_pid_gone(os_pid, remaining - 100)

      _ ->
        :ok
    end
  end
end
