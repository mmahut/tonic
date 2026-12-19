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
