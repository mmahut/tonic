defmodule TonicNode.RelayIntegrationTest do
  use ExUnit.Case, async: false

  alias TonicNode.{ChainDB, Config, TestChainHelper}

  test "two full TonicNode relays sync blocks over N2N TCP, propagate txs via TxSubmission2, and answer N2C cardano-cli queries" do
    tmp = Path.join(System.tmp_dir!(), "tonic-relay-#{System.unique_integer([:positive])}")
    sock_a = "/tmp/tonic-node-a-#{System.unique_integer([:positive])}.sock"
    sock_b = "/tmp/tonic-node-b-#{System.unique_integer([:positive])}.sock"
    File.mkdir_p!(Path.join(tmp, "a"))
    File.mkdir_p!(Path.join(tmp, "b"))

    on_exit(fn ->
      File.rm(sock_a)
      File.rm(sock_b)
      File.rm_rf!(tmp)
    end)

    seed_a = :binary.copy(<<0x11>>, 32)
    seed_b = :binary.copy(<<0x22>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TestChainHelper.key_addr(seed_b)

    in0 = {:binary.copy(<<1>>, 32), 0}
    in1 = {:binary.copy(<<2>>, 32), 0}

    init_utxos = %{
      in0 => TestChainHelper.make_utxo_out(addr_a, 10_000_000),
      in1 => TestChainHelper.make_utxo_out(addr_a, 10_000_000)
    }

    b1 = TestChainHelper.build_conway_block(1, 141_214_600, nil, [])

    {tx1_id, _tx1_raw, _, _} = tx1 = TestChainHelper.build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])
    b2 = TestChainHelper.build_conway_block(2, 141_214_603, b1.hash, [tx1])

    {:ok, cfg_a} =
      Config.load(
        network: :devnet,
        data_dir: Path.join(tmp, "a"),
        socket_path: sock_a,
        listen_host: {127, 0, 0, 1},
        listen_port: 0,
        metrics_port: 0,
        validate_headers: false
      )

    {:ok, sup_a} =
      TonicNode.start_link(
        config: cfg_a,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    pids_a = TonicNode.pids(sup_a)
    port_a = Network.N2N.Server.port(pids_a.n2n_server)

    assert {:ok, :adopted, _} = ChainDB.add_block(pids_a.chain_db, b1.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(pids_a.chain_db, b2.raw_wrapped, validate_header: false)

    {:ok, cfg_b} =
      Config.load(
        network: :devnet,
        data_dir: Path.join(tmp, "b"),
        socket_path: sock_b,
        listen_host: {127, 0, 0, 1},
        listen_port: 0,
        peers: [%{host: "127.0.0.1", port: port_a, trusted: true}],
        validate_headers: false
      )

    {:ok, sup_b} =
      TonicNode.start_link(
        config: cfg_b,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos,
        validate_header: false
      )

    pids_b = TonicNode.pids(sup_b)

    wait_until(fn ->
      {:ok, tip_b} = ChainDB.tip(pids_b.chain_db)
      tip_b.point == {b2.slot, b2.hash}
    end)

    assert {:ok, %{value: %{coin: 9_800_000}}} = ChainDB.get_utxo(pids_b.chain_db, {tx1_id, 0})

    {tx_mp_id, tx_mp_raw, _, _} =
      TestChainHelper.build_signed_tx([in1], [{addr_b, 9_800_000}], 200_000, [seed_a])

    assert {:ok, _} = Mempool.add_tx(pids_a.mempool, tx_mp_raw)

    wait_until(fn ->
      Mempool.has_tx?(pids_b.mempool, tx_mp_id)
    end)

    if cli = System.find_executable("cardano-cli") do
      {tip_out, tip_status} =
        System.cmd(
          cli,
          [
            "query",
            "tip",
            "--testnet-magic",
            Integer.to_string(cfg_b.network_magic),
            "--socket-path",
            sock_b
          ],
          stderr_to_stdout: true
        )

      assert tip_status == 0, "cardano-cli query tip failed: #{tip_out}"
      parsed = JSON.decode!(tip_out)
      assert parsed["block"] == 2
      assert parsed["slot"] == 141_214_603
      assert parsed["era"] == "Conway"
      assert parsed["hash"] == Base.encode16(b2.hash, case: :lower)

      {pp_out, pp_status} =
        System.cmd(
          cli,
          [
            "query",
            "protocol-parameters",
            "--testnet-magic",
            Integer.to_string(cfg_b.network_magic),
            "--socket-path",
            sock_b
          ],
          stderr_to_stdout: true
        )

      assert pp_status == 0, "cardano-cli query protocol-parameters failed: #{pp_out}"
    end

    TonicNode.stop(sup_b)
    TonicNode.stop(sup_a)
  end

  test "SoakRecorder tracks persisted boot_count across restarts and writes structured report" do
    tmp = Path.join(System.tmp_dir!(), "tonic-soak-rec-#{System.unique_integer([:positive])}")
    report_path = Path.join(tmp, "m7-relay-soak.json")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    b1 = TestChainHelper.build_conway_block(1, 141_214_600, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 141_214_610, b1.hash, [])

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        data_dir: tmp,
        soak_report_path: report_path,
        validate_headers: false
      )

    {:ok, sup1} = TonicNode.start_link(config: cfg, initial_ledger_state: TestChainHelper.base_ledger_state())
    pids1 = TonicNode.pids(sup1)
    assert TonicNode.SoakRecorder.boot_count(pids1.soak_recorder) == 1
    assert {:ok, :adopted, _} = ChainDB.add_block(pids1.chain_db, b1.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(pids1.chain_db, b2.raw_wrapped, validate_header: false)
    {:ok, rpt1} = TonicNode.SoakRecorder.write_report(pids1.soak_recorder)
    assert rpt1["boot_count"] == 1
    assert rpt1["restarts"] == 0
    assert rpt1["start_tip"]["slot"] == b1.slot
    assert rpt1["end_tip"]["slot"] == b2.slot
    assert rpt1["blocks_adopted"] == 2
    assert File.regular?(report_path)
    TonicNode.stop(sup1)

    {:ok, sup2} = TonicNode.start_link(config: cfg)
    pids2 = TonicNode.pids(sup2)
    assert TonicNode.SoakRecorder.boot_count(pids2.soak_recorder) == 2
    {:ok, rpt2} = TonicNode.SoakRecorder.write_report(pids2.soak_recorder)
    assert rpt2["boot_count"] == 2
    assert rpt2["restarts"] == 1
    TonicNode.stop(sup2)
  end

  test "Finding #3: outbound-only producer serves adopted blocks over outbound duplex connection" do
    tmp = Path.join(System.tmp_dir!(), "tonic-outbound-duplex-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    b1 = TestChainHelper.build_conway_block(1, 141_214_600, nil, [])

    {:ok, cfg_empty} =
      Config.load(
        network: :devnet,
        data_dir: Path.join(tmp, "empty"),
        listen_port: nil,
        metrics_port: 0,
        validate_headers: false
      )

    {:ok, sup_empty} =
      TonicNode.start_link(
        config: cfg_empty,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    pids_empty = TonicNode.pids(sup_empty)

    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, packet: :raw, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)
    parent = self()

    acceptor =
      spawn_link(fn ->
        {:ok, sock} = :gen_tcp.accept(listen, 5_000)

        {:ok, hs} =
          Network.Protocol.Handshake.accept(sock,
            network_magic: cfg_empty.network_magic,
            initiator_only: false,
            peer_sharing: 1
          )

        {:ok, mux} = Network.Mux.start_link(socket: sock, handshake: hs, auto_activate: false)
        :ok = :gen_tcp.controlling_process(sock, mux)
        {:ok, _ka} = Network.Protocol.KeepAliveServer.start_link(mux: mux)

        {:ok, _cs_srv} =
          Network.Protocol.ChainSyncServer.start_link(
            mux: mux,
            mode: :headers,
            provider: {ChainDB, pids_empty.chain_db}
          )

        {:ok, _bf_srv} =
          Network.Protocol.BlockFetchServer.start_link(
            mux: mux,
            provider: {ChainDB, pids_empty.chain_db}
          )

        {:ok, _tx_srv} =
          Network.Protocol.TxSubmission2.Server.start_link(
            mux: mux,
            provider: {Mempool, pids_empty.mempool},
            max_unacked: 10
          )

        {:ok, cs} = Network.Protocol.ChainSync.start_link(mux: mux, consumer: parent)
        {:ok, bf} = Network.Protocol.BlockFetch.start_link(mux: mux)
        :ok = Network.Mux.activate(mux)
        send(parent, {:accepted, hs.version_data.initiator_only, cs, bf})

        receive do
          :stop -> :ok
        after
          10_000 -> :ok
        end
      end)

    {:ok, cfg_b} =
      Config.load(
        network: :devnet,
        data_dir: Path.join(tmp, "node_b"),
        listen_port: nil,
        metrics_port: 0,
        peers: [%{host: "127.0.0.1", port: port, trusted: true}],
        validate_headers: false
      )

    {:ok, sup_b} =
      TonicNode.start_link(
        config: cfg_b,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initiator_only: false
      )

    pids_b = TonicNode.pids(sup_b)

    assert_receive {:accepted, false, cs, bf}, 5_000

    assert {:ok, :adopted, _tip} =
             ChainDB.add_block(pids_b.chain_db, b1.raw_wrapped, validate_header: false)

    assert {:ok, {:found, :origin, _tip}} = Network.Protocol.ChainSync.find_intersect(cs, [:origin])
    assert {:ok, {:roll_backward, :origin, _tip}} = Network.Protocol.ChainSync.request_next(cs)
    assert {:ok, {:roll_forward, hdr, _tip}} = Network.Protocol.ChainSync.request_next(cs)
    assert hdr.hash == b1.hash
    assert {:ok, fetched} = Network.Protocol.BlockFetch.fetch_block(bf, {b1.slot, b1.hash})
    assert fetched.hash == b1.hash

    Process.unlink(acceptor)
    send(acceptor, :stop)
    :gen_tcp.close(listen)
    TonicNode.stop(sup_b)
    TonicNode.stop(sup_empty)
  end

  defp wait_until(fun, attempts \\ 300) do
    if fun.() do
      :ok
    else
      if attempts <= 1 do
        flunk("condition not met before timeout")
      else
        Process.sleep(50)
        wait_until(fun, attempts - 1)
      end
    end
  end
end
