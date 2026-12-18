defmodule TonicNode.PeerSharingIntegrationTest do
  use ExUnit.Case, async: false

  alias TonicNode.{Config, Metrics, SyncManager, TestChainHelper}

  test "Config.load resolves PeerSharing from config.json, CLI option, and disables for forging nodes" do
    tmp = Path.join(System.tmp_dir!(), "tonic-ps-cfg-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    shelley_path = Path.join(tmp, "shelley-genesis.json")
    config_path = Path.join(tmp, "config.json")

    File.write!(
      shelley_path,
      JSON.encode!(%{
        "networkMagic" => 1,
        "networkId" => "Testnet",
        "systemStart" => "2022-06-01T00:00:00Z",
        "securityParam" => 2160,
        "epochLength" => 432_000,
        "slotsPerKESPeriod" => 129_600,
        "maxKESEvolutions" => 62,
        "updateQuorum" => 5,
        "maxLovelaceSupply" => 45_000_000_000_000_000
      })
    )

    File.write!(
      config_path,
      JSON.encode!(%{
        "Protocol" => "Cardano",
        "ShelleyGenesisFile" => "shelley-genesis.json",
        "PeerSharing" => true
      })
    )

    assert {:ok, default_cfg} = Config.load(network: :preprod)
    assert default_cfg.peer_sharing == false

    assert {:ok, flag_cfg} = Config.load(network: :preprod, peer_sharing: true)
    assert flag_cfg.peer_sharing == true

    assert {:ok, json_cfg} = Config.load(config_path: config_path, data_dir: tmp)
    assert json_cfg.peer_sharing == true

    assert {:ok, disabled_override} =
             Config.load(config_path: config_path, data_dir: tmp, peer_sharing: false)

    assert disabled_override.peer_sharing == false

    assert {:ok, shadow_cfg} =
             Config.load(
               config_path: config_path,
               data_dir: tmp,
               shadow_forge: true,
               peer_sharing: true
             )

    assert shadow_cfg.peer_sharing == false

    assert {:ok, forging_cfg} =
             Config.load(
               network: :preview,
               peer_sharing: true,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert",
               allow_preview_forging: true
             )

    assert forging_cfg.peer_sharing == false
  end

  test "Tonic nodes discover connected peers via N2N PeerSharing, filter requester IP, and record metrics" do
    tmp = Path.join(System.tmp_dir!(), "tonic-ps-node-#{System.unique_integer([:positive])}")
    File.mkdir_p!(Path.join(tmp, "a"))
    File.mkdir_p!(Path.join(tmp, "b"))
    File.mkdir_p!(Path.join(tmp, "c"))
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg_c} =
      Config.load(
        network: :preprod,
        data_dir: Path.join(tmp, "c"),
        listen_host: {127, 0, 0, 2},
        listen_port: 0,
        metrics_port: 0,
        validate_headers: false,
        peer_sharing: true
      )

    {:ok, sup_c} =
      TonicNode.start_link(
        config: cfg_c,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        allow_private_peers: true
      )

    port_c = Network.N2N.Server.port(TonicNode.pids(sup_c).n2n_server)

    {:ok, cfg_a} =
      Config.load(
        network: :preprod,
        data_dir: Path.join(tmp, "a"),
        listen_host: {127, 0, 0, 1},
        listen_port: 0,
        metrics_port: 0,
        peers: [%{host: "127.0.0.2", port: port_c, trusted: true}],
        validate_headers: false,
        peer_sharing: true
      )

    {:ok, sup_a} =
      TonicNode.start_link(
        config: cfg_a,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        allow_private_peers: true
      )

    pids_a = TonicNode.pids(sup_a)
    port_a = Network.N2N.Server.port(pids_a.n2n_server)

    wait_until(fn ->
      SyncManager.share_peers(pids_a.sync_manager, 10, remote_ip: {198, 51, 100, 99}) != []
    end)

    assert SyncManager.share_peers(pids_a.sync_manager, 10, remote_ip: {127, 0, 0, 2}) == []

    assert [%{ip: {127, 0, 0, 2}, port: ^port_c}] =
             SyncManager.share_peers(pids_a.sync_manager, 10, remote_ip: {127, 0, 0, 1})

    {:ok, cfg_b} =
      Config.load(
        network: :preprod,
        data_dir: Path.join(tmp, "b"),
        listen_host: {127, 0, 0, 1},
        listen_port: 0,
        metrics_port: 0,
        peers: [%{host: "127.0.0.1", port: port_a, trusted: true}],
        validate_headers: false,
        peer_sharing: true
      )

    {:ok, sup_b} =
      TonicNode.start_link(
        config: cfg_b,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        allow_private_peers: true
      )

    pids_b = TonicNode.pids(sup_b)

    wait_until(fn ->
      {{127, 0, 0, 2}, port_c} in SyncManager.discovered_peers(pids_b.sync_manager)
    end)

    snap_a = Metrics.snapshot(pids_a.metrics)
    snap_b = Metrics.snapshot(pids_b.metrics)

    assert snap_a[:tonic_peer_sharing_requests_total] >= 1
    assert snap_a[:tonic_peer_sharing_peers_shared_total] >= 1
    assert snap_b[:tonic_peer_sharing_peers_discovered_total] >= 1

    [peer_a] = SyncManager.peer_pids(pids_b.sync_manager)

    assert {:ok, [%{ip: {127, 0, 0, 2}, port: ^port_c}]} =
             SyncManager.request_peers(pids_b.sync_manager, peer_a, 5)

    TonicNode.stop(sup_b)
    TonicNode.stop(sup_a)
    TonicNode.stop(sup_c)
  end

  test "SyncManager Dynamic P2P Governor promotes discovered cold peers, cools down failures, and fails over" do
    tmp = Path.join(System.tmp_dir!(), "tonic-ps-gov-#{System.unique_integer([:positive])}")
    File.mkdir_p!(Path.join(tmp, "a"))
    File.mkdir_p!(Path.join(tmp, "b"))
    File.mkdir_p!(Path.join(tmp, "c"))
    File.mkdir_p!(Path.join(tmp, "d"))
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg_c} =
      Config.load(
        network: :preprod,
        data_dir: Path.join(tmp, "c"),
        listen_host: {127, 0, 0, 2},
        listen_port: 0,
        metrics_port: 0,
        validate_headers: false,
        peer_sharing: true
      )

    {:ok, sup_c} =
      TonicNode.start_link(
        config: cfg_c,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        allow_private_peers: true
      )

    port_c = Network.N2N.Server.port(TonicNode.pids(sup_c).n2n_server)

    {:ok, cfg_d} =
      Config.load(
        network: :preprod,
        data_dir: Path.join(tmp, "d"),
        listen_host: {127, 0, 0, 3},
        listen_port: 0,
        metrics_port: 0,
        validate_headers: false,
        peer_sharing: true
      )

    {:ok, sup_d} =
      TonicNode.start_link(
        config: cfg_d,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        allow_private_peers: true
      )

    port_d = Network.N2N.Server.port(TonicNode.pids(sup_d).n2n_server)

    {:ok, cfg_a} =
      Config.load(
        network: :preprod,
        data_dir: Path.join(tmp, "a"),
        listen_host: {127, 0, 0, 1},
        listen_port: 0,
        metrics_port: 0,
        peers: [
          %{host: "127.0.0.2", port: port_c, trusted: true},
          %{host: "127.0.0.3", port: port_d, trusted: true}
        ],
        validate_headers: false,
        peer_sharing: true
      )

    {:ok, sup_a} =
      TonicNode.start_link(
        config: cfg_a,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        allow_private_peers: true
      )

    pids_a = TonicNode.pids(sup_a)
    port_a = Network.N2N.Server.port(pids_a.n2n_server)

    wait_until(fn ->
      length(SyncManager.share_peers(pids_a.sync_manager, 10, remote_ip: {198, 51, 100, 99})) >= 2
    end)

    {:ok, cfg_b} =
      Config.load(
        network: :preprod,
        data_dir: Path.join(tmp, "b"),
        listen_host: {127, 0, 0, 1},
        listen_port: 0,
        metrics_port: 0,
        peers: [%{host: "127.0.0.1", port: port_a, trusted: true}],
        validate_headers: false,
        peer_sharing: true,
        target_dynamic_peers: 1
      )

    {:ok, sup_b} =
      TonicNode.start_link(
        config: cfg_b,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        allow_private_peers: true,
        governor_interval_ms: 50
      )

    pids_b = TonicNode.pids(sup_b)

    wait_until(fn ->
      length(SyncManager.dynamic_peer_pids(pids_b.sync_manager)) == 1
    end)

    [dyn_pid] = SyncManager.dynamic_peer_pids(pids_b.sync_manager)
    dyn_status = Network.Peer.status(dyn_pid)

    if dyn_status.port == port_c do
      TonicNode.stop(sup_c)
    else
      TonicNode.stop(sup_d)
    end

    wait_until(fn ->
      case SyncManager.dynamic_peer_pids(pids_b.sync_manager) do
        [new_pid] -> new_pid != dyn_pid
        _ -> false
      end
    end)

    TonicNode.stop(sup_b)
    TonicNode.stop(sup_a)
    if dyn_status.port == port_c, do: TonicNode.stop(sup_d), else: TonicNode.stop(sup_c)
  end

  @tag :tmp_dir
  test "Config.load controls dynamic peers via topology.json useLedgerAfterSlot and peerSnapshotFile",
       %{tmp_dir: tmp} do
    snapshot_path = Path.join(tmp, "peer-snapshot.json")

    File.write!(
      snapshot_path,
      JSON.encode!(%{
        "bigLedgerPools" => [
          %{"relays" => [%{"address" => "198.51.100.20", "port" => 3001}]}
        ]
      })
    )

    topo_ledger_path = Path.join(tmp, "topology-ledger.json")

    File.write!(
      topo_ledger_path,
      JSON.encode!(%{
        "bootstrapPeers" => [%{"address" => "198.51.100.1", "port" => 3001}],
        "useLedgerAfterSlot" => 0,
        "peerSnapshotFile" => "peer-snapshot.json"
      })
    )

    assert {:ok, cfg_default} =
             Config.load(
               network: :preprod,
               data_dir: Path.join(tmp, "d1"),
               topology_path: topo_ledger_path
             )

    assert cfg_default.use_ledger_after_slot == 0
    assert [%{host: "198.51.100.20", port: 3001, source: :peer_snapshot}] = cfg_default.peer_snapshot_peers
    assert cfg_default.target_dynamic_peers == 4

    config_json_path = Path.join(tmp, "config.json")
    File.write!(config_json_path, JSON.encode!(%{"TargetNumberOfActivePeers" => 12}))

    assert {:ok, cfg_target} =
             Config.load(
               network: :preprod,
               data_dir: Path.join(tmp, "d2"),
               config_path: config_json_path,
               topology_path: topo_ledger_path
             )

    assert cfg_target.target_dynamic_peers == 12

    topo_disabled_path = Path.join(tmp, "topology-disabled.json")

    File.write!(
      topo_disabled_path,
      JSON.encode!(%{
        "bootstrapPeers" => [%{"address" => "198.51.100.1", "port" => 3001}],
        "useLedgerAfterSlot" => -1
      })
    )

    assert {:ok, cfg_disabled} =
             Config.load(
               network: :preprod,
               data_dir: Path.join(tmp, "d3"),
               topology_path: topo_disabled_path
             )

    assert cfg_disabled.use_ledger_after_slot == -1
    assert cfg_disabled.peer_snapshot_peers == []
    assert cfg_disabled.target_dynamic_peers == 0
  end

  @tag :tmp_dir
  test "SyncManager discovers and connects to ledger and peer-snapshot peers when peer_sharing is false",
       %{tmp_dir: tmp} do
    start_node = fn name ->
      {:ok, cfg} =
        Config.load(
          network: :preprod,
          data_dir: Path.join(tmp, name),
          listen_host: {127, 0, 0, 1},
          listen_port: 0,
          metrics_port: 0,
          peers: [],
          validate_headers: false,
          peer_sharing: false
        )

      {:ok, sup} =
        TonicNode.start_link(
          config: cfg,
          initial_ledger_state: TestChainHelper.base_ledger_state()
        )

      {sup, Network.N2N.Server.port(TonicNode.pids(sup).n2n_server)}
    end

    {sup_a, port_a} = start_node.("node_a")
    {sup_c, port_c} = start_node.("node_c")
    {sup_d, port_d} = start_node.("node_d")

    File.write!(
      Path.join(tmp, "peer-snapshot.json"),
      JSON.encode!(%{
        "bigLedgerPools" => [
          %{"relays" => [%{"address" => "127.0.0.1", "port" => port_d}]}
        ]
      })
    )

    topo_path = Path.join(tmp, "topology.json")

    File.write!(
      topo_path,
      JSON.encode!(%{
        "localRoots" => [
          %{
            "accessPoints" => [%{"address" => "127.0.0.1", "port" => port_a}],
            "advertise" => false,
            "trustable" => true,
            "valency" => 1
          }
        ],
        "useLedgerAfterSlot" => 0,
        "peerSnapshotFile" => "peer-snapshot.json"
      })
    )

    base_ledger = TestChainHelper.base_ledger_state()

    ledger_with_relays = %{
      base_ledger
      | pools: %{
          <<1::224>> => %{
            relays: [
              {:single_host_addr, port_c, <<127, 0, 0, 1>>, nil}
            ]
          }
        }
    }

    {:ok, cfg_b} =
      Config.load(
        network: :preprod,
        data_dir: Path.join(tmp, "node_b"),
        topology_path: topo_path,
        listen_host: {127, 0, 0, 1},
        listen_port: 0,
        metrics_port: 0,
        validate_headers: false,
        peer_sharing: false,
        target_dynamic_peers: 2
      )

    {:ok, sup_b} =
      TonicNode.start_link(
        config: cfg_b,
        initial_ledger_state: ledger_with_relays,
        allow_private_peers: true,
        governor_interval_ms: 50
      )

    pids_b = TonicNode.pids(sup_b)

    assert {:ok, 0, [%{host: {127, 0, 0, 1}, port: ^port_c}]} =
             TonicNode.ChainDB.ledger_relays(pids_b.chain_db)

    wait_until(fn ->
      discovered = SyncManager.discovered_peers(pids_b.sync_manager)
      {{127, 0, 0, 1}, port_c} in discovered and {{127, 0, 0, 1}, port_d} in discovered
    end)

    wait_until(fn ->
      length(SyncManager.dynamic_peer_pids(pids_b.sync_manager)) == 2
    end)

    ports =
      pids_b.sync_manager
      |> SyncManager.dynamic_peer_pids()
      |> Enum.map(&Network.Peer.status(&1).port)
      |> Enum.sort()

    assert Enum.sort([port_c, port_d]) == ports

    TonicNode.stop(sup_b)
    TonicNode.stop(sup_a)
    TonicNode.stop(sup_c)
    TonicNode.stop(sup_d)
  end

  @tag :tmp_dir
  test "ChainDB.ledger_relays extracts single_host_addr ipv4/ipv6 and single_host_name relays",
       %{tmp_dir: tmp} do
    base_ledger = TestChainHelper.base_ledger_state()

    ledger_with_relays = %{
      base_ledger
      | pools: %{
          <<1::224>> => %{
            relays: [
              {:single_host_addr, 3001, <<198, 51, 100, 1>>, <<0::112, 1::16>>},
              {:single_host_name, 3002, "relay.example.invalid"},
              {:multi_host_name, "multi.example.invalid"}
            ]
          },
          <<2::224>> => %{
            relays: [
              {:single_host_addr, 3001, <<198, 51, 100, 1>>, nil}
            ]
          }
        }
    }

    {:ok, cfg} = Config.load(network: :preprod, data_dir: Path.join(tmp, "db"))

    {:ok, db} =
      TonicNode.ChainDB.start_link(
        config: cfg,
        initial_ledger_state: ledger_with_relays
      )

    assert {:ok, 0, relays} = TonicNode.ChainDB.ledger_relays(db)

    assert length(relays) == 3
    assert %{host: {198, 51, 100, 1}, port: 3001} in relays
    assert %{host: {0, 0, 0, 0, 0, 0, 0, 1}, port: 3001} in relays
    assert %{host: "relay.example.invalid", port: 3002} in relays

    GenServer.stop(db)
  end

  defp wait_until(fun, attempts \\ 80)

  defp wait_until(fun, attempts) when attempts > 0 do
    if fun.() do
      :ok
    else
      Process.sleep(50)
      wait_until(fun, attempts - 1)
    end
  end

  defp wait_until(_fun, 0), do: raise("condition did not succeed in time")
end
