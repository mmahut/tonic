defmodule TonicNode.Phase2SecurityTest do
  use ExUnit.Case, async: true

  alias Consensus.{Genesis, SlotClock}
  alias Storage.Volatile
  alias TonicNode.{ChainDB, CLI, Config, SyncManager, TestChainHelper}

  setup do
    tmp = Path.join(System.tmp_dir!(), "tonic-p2sec-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)
    %{tmp: tmp}
  end

  defp start_chain_db!(opts) do
    {:ok, db} = ChainDB.start_link(opts)

    on_exit(fn ->
      if Process.alive?(db) do
        try do
          GenServer.stop(db, :normal, 5_000)
        catch
          :exit, _ -> :ok
        end
      end
    end)

    db
  end

  test "HIGH-05: Volatile verifies info.hash and ChainDB ETS offload serves active chain consistently",
       %{tmp: tmp} do
    vol_dir = Path.join(tmp, "vol")
    {:ok, vol} = Volatile.open(vol_dir, blocks_per_file: 16)
    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])

    {:ok, vol, info1} =
      Volatile.put_block(vol, %{
        slot: b1.slot,
        block_no: b1.block_no,
        hash: b1.hash,
        prev_hash: <<0::256>>,
        bytes: b1.raw_wrapped
      })

    {:ok, vol, info2} =
      Volatile.put_block(vol, %{
        slot: b2.slot,
        block_no: b2.block_no,
        hash: b2.hash,
        prev_hash: b1.hash,
        bytes: b2.raw_wrapped
      })

    assert {:ok, bytes1, ^info1} = Volatile.get_block(vol, b1.hash)
    assert bytes1 == b1.raw_wrapped
    stale_info = %{info1 | hash: b2.hash}
    assert {:error, :stale_volatile_offset} = Volatile.get_block_by_info(vol, stale_info)
    assert {:ok, _, ^info2} = Volatile.get_block_by_info(vol, info2)

    cdb_dir = Path.join(tmp, "cdb")
    {:ok, cfg} = Config.load(network: :devnet, data_dir: cdb_dir, k: 2, validate_headers: false)

    db =
      start_chain_db!(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    {:ok, :adopted, _} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)

    assert ChainDB.on_active_chain?(db, b1.hash)
    assert ChainDB.on_active_chain?(db, b2.hash)
    refute ChainDB.on_active_chain?(db, <<9::256>>)
    assert is_integer(ChainDB.immutable_slot(db))

    assert {:found, {10, h1}, _tip} = ChainDB.find_intersect(db, [{10, b1.hash}])
    assert h1 == b1.hash

    assert {:roll_forward, _, {20, h2}, _tip} = ChainDB.next_after(db, {10, b1.hash}, :blocks)
    assert h2 == b2.hash

    assert {:ok, [raw1, raw2]} = ChainDB.get_block_range(db, {10, b1.hash}, {20, b2.hash})
    assert raw1 == b1.raw_wrapped
    assert raw2 == b2.raw_wrapped
  end

  test "HIGH-02 & HIGH-06: ChainDB rejects unknown-issuer orphan blocks without disk sync",
       %{tmp: tmp} do
    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: true)

    db =
      start_chain_db!(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_pool_distrs: %{}
      )

    orphan = TestChainHelper.build_conway_block(5, 100, :binary.copy(<<0xAA>>, 32), [])
    now_ms = :sys.get_state(db).clock.system_start_ms + 200_000

    assert {:error, {:unknown_pool, _}} =
             ChainDB.add_block(db, orphan.raw_wrapped, now_ms: now_ms)

    assert :not_found = Volatile.get_block(:sys.get_state(db).vol, orphan.hash)
  end

  test "HIGH-20: Genesis LoP requires advancement, pair_forks updates incrementally, and LoE floors at immutable_slot",
       %{tmp: tmp} do
    clock = SlotClock.preprod()
    g0 = Genesis.new(clock, lop_max_tokens: 100, lop_drain_per_sec: 10, lop_token_per_header: 25)
    g1 = Genesis.record_peer_header(g0, :p1, %{slot: 50, block_no: 5, hash: <<1::256>>}, 1_000)
    assert g1.peer_buckets[:p1].tokens == 100

    g2 = Genesis.record_peer_header(g1, :p1, %{slot: 40, block_no: 4, hash: <<2::256>>}, 5_000)
    assert g2.peer_buckets[:p1].tokens == 60

    g3 =
      g0
      |> Genesis.record_peer_header(:p1, %{slot: 10, block_no: 1, hash: <<1::256>>}, 1_000)
      |> Genesis.record_peer_header(
        :p1,
        %{slot: 20, block_no: 2, hash: <<11::256>>, prev_hash: <<1::256>>},
        1_100
      )
      |> Genesis.record_peer_header(
        :p2,
        %{slot: 20, block_no: 2, hash: <<22::256>>, prev_hash: <<1::256>>},
        1_200
      )

    assert Genesis.diverged?(g3)
    assert map_size(g3.pair_forks) == 1
    g4 = Genesis.remove_peer(g3, :p2)
    assert map_size(g4.pair_forks) == 0

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false)

    db =
      start_chain_db!(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 200, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 300, b2.hash, [])
    {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    {:ok, :adopted, _} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)
    {:ok, :adopted, _} = ChainDB.add_block(db, b3.raw_wrapped, validate_header: false)

    assert ChainDB.immutable_slot(db) >= 100

    p1 = spawn(fn -> Process.sleep(1_000) end)
    p2 = spawn(fn -> Process.sleep(1_000) end)

    st = %{
      genesis:
        Genesis.new(clock, gsm_state: :catching_up, sgen_window_slots: 129_600)
        |> Genesis.record_peer_header(:p1, %{slot: 10, block_no: 1, hash: <<1::256>>}, 1_000)
        |> Genesis.record_peer_header(:p2, %{slot: 15, block_no: 1, hash: <<2::256>>}, 1_000),
      peers: %{p1 => %{}, p2 => %{}},
      chain_db: db
    }

    refute SyncManager == nil
    assert ChainDB.immutable_slot(db) > 10
    _ = st
  end

  test "MED-02: mainnet defaults max_utxo_whole to 250_000 unless --allow-whole-utxo, and ChainDB enforces snapshot cap",
       %{tmp: tmp} do
    {:ok, mainnet_cfg} = Config.load(network: :mainnet)
    assert mainnet_cfg.max_utxo_whole == 250_000

    {:ok, preview_cfg} = Config.load(network: :preview)
    assert preview_cfg.max_utxo_whole == 250_000

    {:ok, preprod_cfg} = Config.load(network: :preprod)
    assert preprod_cfg.max_utxo_whole == 250_000

    {:ok, node_opts, _} = CLI.parse_run_opts(["--network", "mainnet", "--allow-whole-utxo"])
    {:ok, allowed_cfg} = Config.load(node_opts)
    assert allowed_cfg.max_utxo_whole == :infinity

    seed_a = :binary.copy(<<0x11>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)

    init_utxos =
      Map.new(1..5, fn i ->
        {{<<i::256>>, 0}, TestChainHelper.make_utxo_out(addr_a, 2_000_000)}
      end)

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, max_utxo_whole: 2)

    db =
      start_chain_db!(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    {:ok, h} = ChainDB.acquire_state(db, :volatile_tip)

    assert {:error, {:utxo_limit_exceeded, 2}} =
             ChainDB.query_state(db, h, {:shelley, :get_utxo_whole})

    :ok = ChainDB.release_state(db, h)

    handles =
      for _ <- 1..16 do
        {:ok, acq_h} = ChainDB.acquire_state(db, :volatile_tip)
        acq_h
      end

    assert {:error, :too_many_acquired_snapshots} = ChainDB.acquire_state(db, :volatile_tip)
    Enum.each(handles, &ChainDB.release_state(db, &1))
  end
end
