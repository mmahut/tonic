defmodule TonicNode.DevnetRewardParityTest do
  use ExUnit.Case, async: false

  @moduletag timeout: 180_000
  @moduletag :cardano_node

  @testnet_magic 42
  @epoch_length 40
  @security_param 2
  @slots_per_kes_period 129_600

  test "F11/F12/F13/Tag29: devnet matches cardano-node 11.1.3 UTxO, rewards, snapshots, treasury, DRep expiry through epoch 5 and adopts full withdrawal block" do
    node_bin = System.find_executable("cardano-node")
    cli_bin = System.find_executable("cardano-cli")
    assert node_bin != nil and cli_bin != nil

    rand = System.unique_integer([:positive])
    tmp_dir = Path.join(System.tmp_dir!(), "tonic-reward-parity-#{rand}")
    genesis_dir = Path.join(tmp_dir, "genesis")
    cnode_db = Path.join(tmp_dir, "cnode_db")
    tonic_db = Path.join(tmp_dir, "tonic_db")
    cnode_sock = Path.join(tmp_dir, "cnode.sock")
    tonic_sock = Path.join(tmp_dir, "tonic.sock")
    cnode_cfg = Path.join(tmp_dir, "cnode_config.json")
    cnode_topo = Path.join(tmp_dir, "cnode_topo.json")
    cnode_log = Path.join(tmp_dir, "cnode.log")

    File.mkdir_p!(cnode_db)
    File.mkdir_p!(tonic_db)
    {:ok, procs} = Agent.start(fn -> %{} end)

    on_exit(fn ->
      stop_cnode(procs, :cnode)
      if Process.alive?(procs), do: Agent.stop(procs)
      File.rm_rf!(tmp_dir)
    end)

    start_time =
      DateTime.utc_now()
      |> DateTime.add(4, :second)
      |> Calendar.strftime("%Y-%m-%dT%H:%M:%SZ")

    {gen_out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "genesis",
          "create-testnet-data",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--pools",
          "1",
          "--stake-delegators",
          "2",
          "--utxo-keys",
          "2",
          "--drep-keys",
          "1",
          "--total-supply",
          "20000000000000000",
          "--delegated-supply",
          "13500000000000000",
          "--start-time",
          start_time,
          "--out-dir",
          genesis_dir
        ],
        stderr_to_stdout: true
      )

    _ = gen_out

    shelley_path = Path.join(genesis_dir, "shelley-genesis.json")

    sj =
      shelley_path
      |> File.read!()
      |> JSON.decode!()
      |> Map.put("activeSlotsCoeff", 0.5)
      |> Map.put("epochLength", @epoch_length)
      |> Map.put("securityParam", @security_param)
      |> Map.put("slotLength", 0.2)
      |> Map.put("slotsPerKESPeriod", @slots_per_kes_period)
      |> update_in(["protocolParams"], &Map.put(&1, "protocolVersion", %{"major" => 10, "minor" => 0}))

    File.write!(shelley_path, JSON.encode!(sj))

    cnode_port = free_port!()
    dummy_peer_port = free_port!()
    write_cnode_config!(node_bin, genesis_dir, cnode_cfg)
    write_topology!(dummy_peer_port, cnode_topo)

    :ok =
      start_cnode!(
        procs,
        :cnode,
        node_bin,
        cnode_cfg,
        cnode_topo,
        cnode_db,
        cnode_sock,
        cnode_port,
        cnode_log,
        [
          "--shelley-kes-key",
          Path.join(genesis_dir, "pools-keys/pool1/kes.skey"),
          "--shelley-vrf-key",
          Path.join(genesis_dir, "pools-keys/pool1/vrf.skey"),
          "--shelley-operational-certificate",
          Path.join(genesis_dir, "pools-keys/pool1/opcert.cert")
        ]
      )

    wait_until!(60, 100, "cardano-node socket ready", fn ->
      File.exists?(cnode_sock) and query_tip(cli_bin, cnode_sock) != nil
    end)

    {:ok, cfg} =
      TonicNode.Config.load(
        network: :devnet,
        genesis_dir: genesis_dir,
        data_dir: tonic_db,
        socket_path: tonic_sock,
        listen_host: {127, 0, 0, 1},
        listen_port: 0,
        peers: [%{host: "127.0.0.1", port: cnode_port, trusted: true}],
        validate_headers: true
      )

    {:ok, tonic_sup} = TonicNode.start_link(config: cfg)

    on_exit(fn ->
      if Process.alive?(tonic_sup) do
        try do
          GenServer.stop(tonic_sup, :normal, 5_000)
        catch
          :exit, _ -> :ok
        end
      end
    end)

    wait_until!(
      120,
      300,
      fn ->
        "both nodes reach epoch 5 inside stable slot window (cnode=#{inspect(query_tip(cli_bin, cnode_sock))}, tonic=#{inspect(query_tip(cli_bin, tonic_sock))})"
      end,
      fn ->
        case {query_tip(cli_bin, cnode_sock), query_tip(cli_bin, tonic_sock)} do
          {%{"epoch" => ce, "slot" => cs}, %{"epoch" => te}}
          when is_integer(ce) and ce >= 5 and ce == te ->
            rem(cs, @epoch_length) in 2..16

          _ ->
            false
        end
      end
    )

    del1_stake_addr =
      cli!(cli_bin, [
        "conway",
        "stake-address",
        "build",
        "--stake-verification-key-file",
        Path.join(genesis_dir, "stake-delegators/delegator1/staking.vkey"),
        "--testnet-magic",
        Integer.to_string(@testnet_magic)
      ])
      |> String.trim()

    del2_stake_addr =
      cli!(cli_bin, [
        "conway",
        "stake-address",
        "build",
        "--stake-verification-key-file",
        Path.join(genesis_dir, "stake-delegators/delegator2/staking.vkey"),
        "--testnet-magic",
        Integer.to_string(@testnet_magic)
      ])
      |> String.trim()

    %{
      epoch: eq_epoch,
      del1_rewards: del1_rewards,
      cnode_utxos: cnode_utxos,
      tonic_utxos: tonic_utxos
    } = query_epoch_parity_pair!(cli_bin, cnode_sock, tonic_sock, del1_stake_addr, del2_stake_addr)

    assert eq_epoch >= 5
    assert del1_rewards > 0
    assert cnode_utxos == tonic_utxos

    assert Enum.any?(tonic_utxos, fn {_txin, out} ->
             not String.starts_with?(out["address"], "addr") and
               get_in(out, ["value", "lovelace"]) == 3_000_000_000
           end)

    utxo1_vkey = Path.join(genesis_dir, "utxo-keys/utxo1/utxo.vkey")
    utxo1_skey = Path.join(genesis_dir, "utxo-keys/utxo1/utxo.skey")
    del1_skey = Path.join(genesis_dir, "stake-delegators/delegator1/staking.skey")

    utxo1_addr =
      cli!(cli_bin, [
        "conway",
        "address",
        "build",
        "--payment-verification-key-file",
        utxo1_vkey,
        "--testnet-magic",
        Integer.to_string(@testnet_magic)
      ])
      |> String.trim()

    {utxo1_txin, _} =
      tonic_utxos
      |> Enum.find(fn {_txin, out} -> out["address"] == utxo1_addr end)

    tx_raw = Path.join(tmp_dir, "withdraw.raw")
    tx_signed = Path.join(tmp_dir, "withdraw.signed")

    _ =
      cli!(cli_bin, [
        "conway",
        "transaction",
        "build",
        "--testnet-magic",
        Integer.to_string(@testnet_magic),
        "--socket-path",
        cnode_sock,
        "--tx-in",
        utxo1_txin,
        "--change-address",
        utxo1_addr,
        "--withdrawal",
        "#{del1_stake_addr}+#{del1_rewards}",
        "--out-file",
        tx_raw
      ])

    _ =
      cli!(cli_bin, [
        "conway",
        "transaction",
        "sign",
        "--tx-body-file",
        tx_raw,
        "--signing-key-file",
        utxo1_skey,
        "--signing-key-file",
        del1_skey,
        "--testnet-magic",
        Integer.to_string(@testnet_magic),
        "--out-file",
        tx_signed
      ])

    txid_raw =
      cli!(cli_bin, [
        "conway",
        "transaction",
        "txid",
        "--tx-file",
        tx_signed
      ])
      |> String.trim()

    txid =
      case JSON.decode(txid_raw) do
        {:ok, %{"txhash" => hash}} -> hash
        _ -> txid_raw
      end

    _ =
      cli!(cli_bin, [
        "conway",
        "transaction",
        "submit",
        "--tx-file",
        tx_signed,
        "--testnet-magic",
        Integer.to_string(@testnet_magic),
        "--socket-path",
        cnode_sock
      ])

    expected_out = "#{txid}#0"

    wait_until!(60, 300, "withdrawal tx #{expected_out} adopted by both cnode and Tonic", fn ->
      c_utxo = query_utxo_json(cli_bin, cnode_sock, utxo1_addr)
      t_utxo = query_utxo_json(cli_bin, tonic_sock, utxo1_addr)
      Map.has_key?(c_utxo, expected_out) and Map.has_key?(t_utxo, expected_out)
    end)

    tonic_tip_after = query_tip(cli_bin, tonic_sock)
    cnode_tip_after = query_tip(cli_bin, cnode_sock)

    if tonic_tip_after["epoch"] == eq_epoch and cnode_tip_after["epoch"] == eq_epoch do
      [t_del1] = query_stake_info(cli_bin, tonic_sock, del1_stake_addr)
      [c_del1] = query_stake_info(cli_bin, cnode_sock, del1_stake_addr)
      assert t_del1["rewardAccountBalance"] == 0
      assert c_del1["rewardAccountBalance"] == 0
    end
  end

  defp query_epoch_parity_pair!(cli_bin, cnode_sock, tonic_sock, del1_addr, del2_addr, attempts \\ 10) do
    t1_c = query_tip(cli_bin, cnode_sock)
    t1_t = query_tip(cli_bin, tonic_sock)
    ep = t1_c["epoch"]

    queries = [
      {:c_snap, fn -> query_json!(cli_bin, cnode_sock, ["conway", "query", "stake-snapshot", "--all-stake-pools"]) end},
      {:t_snap, fn -> query_json!(cli_bin, tonic_sock, ["conway", "query", "stake-snapshot", "--all-stake-pools"]) end},
      {:c_d1, fn -> query_stake_info(cli_bin, cnode_sock, del1_addr) end},
      {:t_d1, fn -> query_stake_info(cli_bin, tonic_sock, del1_addr) end},
      {:c_d2, fn -> query_stake_info(cli_bin, cnode_sock, del2_addr) end},
      {:t_d2, fn -> query_stake_info(cli_bin, tonic_sock, del2_addr) end},
      {:c_treas, fn -> cli_query!(cli_bin, cnode_sock, ["conway", "query", "treasury"]) |> String.trim() end},
      {:t_treas, fn -> cli_query!(cli_bin, tonic_sock, ["conway", "query", "treasury"]) |> String.trim() end},
      {:c_drep, fn -> query_json!(cli_bin, cnode_sock, ["conway", "query", "drep-state", "--all-dreps"]) end},
      {:t_drep, fn -> query_json!(cli_bin, tonic_sock, ["conway", "query", "drep-state", "--all-dreps"]) end},
      {:c_utxos, fn -> query_json!(cli_bin, cnode_sock, ["conway", "query", "utxo", "--whole-utxo", "--output-json"]) end},
      {:t_utxos, fn -> query_json!(cli_bin, tonic_sock, ["conway", "query", "utxo", "--whole-utxo", "--output-json"]) end}
    ]

    results =
      queries
      |> Task.async_stream(fn {key, fun} -> {key, fun.()} end,
        max_concurrency: 4,
        timeout: 15_000,
        ordered: true
      )
      |> Map.new(fn {:ok, {key, val}} -> {key, val} end)

    t2_c = query_tip(cli_bin, cnode_sock)
    t2_t = query_tip(cli_bin, tonic_sock)

    if t1_c["epoch"] == t1_t["epoch"] and t2_c["epoch"] == ep and t2_t["epoch"] == ep do
      assert results.t_snap["pools"] == results.c_snap["pools"]
      assert results.t_snap["total"] == results.c_snap["total"]
      assert results.t_d1 == results.c_d1
      assert results.t_d2 == results.c_d2
      assert results.t_treas == results.c_treas
      assert String.to_integer(results.t_treas) > 0
      assert results.t_drep == results.c_drep

      %{
        epoch: ep,
        del1_rewards: hd(results.t_d1)["rewardAccountBalance"],
        cnode_utxos: results.c_utxos,
        tonic_utxos: results.t_utxos
      }
    else
      if attempts > 1 do
        wait_until!(20, 300, "stable epoch window for parity retry", fn ->
          case {query_tip(cli_bin, cnode_sock), query_tip(cli_bin, tonic_sock)} do
            {%{"epoch" => ce, "slot" => cs}, %{"epoch" => te}}
            when is_integer(ce) and ce >= 5 and ce == te ->
              rem(cs, @epoch_length) in 2..16

            _ ->
              false
          end
        end)

        query_epoch_parity_pair!(cli_bin, cnode_sock, tonic_sock, del1_addr, del2_addr, attempts - 1)
      else
        flunk("epoch kept advancing while comparing parity between cardano-node and Tonic")
      end
    end
  end

  defp query_tip(cli_bin, sock_path) do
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
      {out, 0} -> JSON.decode!(out)
      _ -> nil
    end
  end

  defp query_stake_info(cli_bin, sock_path, addr) do
    query_json!(cli_bin, sock_path, ["conway", "query", "stake-address-info", "--address", addr])
  end

  defp query_utxo_json(cli_bin, sock_path, addr) do
    query_json!(cli_bin, sock_path, [
      "conway",
      "query",
      "utxo",
      "--address",
      addr,
      "--output-json"
    ])
  end

  defp query_json!(cli_bin, sock_path, args) do
    cli_query!(cli_bin, sock_path, args) |> JSON.decode!()
  end

  defp cli_query!(cli_bin, sock_path, args) do
    cli!(cli_bin, args ++ ["--testnet-magic", Integer.to_string(@testnet_magic), "--socket-path", sock_path])
  end

  defp cli!(cli_bin, args) do
    {out, status} = System.cmd(cli_bin, args, stderr_to_stdout: true)
    assert status == 0, "cardano-cli failed (#{status}): #{inspect(args)}\n#{out}"
    out
  end

  defp free_port! do
    {:ok, ls} = :gen_tcp.listen(0, [:binary, {:ip, {127, 0, 0, 1}}, {:reuseaddr, true}])
    {:ok, port} = :inet.port(ls)
    :ok = :gen_tcp.close(ls)
    port
  end

  defp wait_until!(max_seconds, poll_ms, label, fun) do
    deadline = System.monotonic_time(:millisecond) + max_seconds * 1_000
    do_wait_until(deadline, poll_ms, label, fun)
  end

  defp do_wait_until(deadline, poll_ms, label, fun) do
    if fun.() do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        msg = if is_function(label, 0), do: label.(), else: label
        flunk("timed out waiting for: #{msg}")
      else
        Process.sleep(poll_ms)
        do_wait_until(deadline, poll_ms, label, fun)
      end
    end
  end

  defp write_cnode_config!(node_bin, genesis_dir, out_path) do
    preprod_cfg =
      node_bin
      |> Path.dirname()
      |> Path.join("../share/cardano-node/preprod/config.json")
      |> Path.expand()

    base =
      if File.exists?(preprod_cfg) do
        preprod_cfg |> File.read!() |> JSON.decode!()
      else
        %{"TraceOptions" => %{"" => %{"backends" => ["Stdout HumanFormatUncoloured"]}}}
      end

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
        Process.sleep(50)
        wait_pid_gone(os_pid, remaining - 50)

      _ ->
        :ok
    end
  end
end
