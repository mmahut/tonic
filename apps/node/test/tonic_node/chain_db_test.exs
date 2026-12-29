defmodule TonicNode.ChainDBTest do
  use ExUnit.Case, async: true

  alias TonicNode.{ChainDB, Config, TestChainHelper}

  setup do
    tmp = Path.join(System.tmp_dir!(), "tonic-cdb-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)
    %{tmp: tmp}
  end

  test "adopts blocks, commits UTxO deltas atomically, switches forks, promotes immutable, and reopens crash-safely",
       %{tmp: tmp} do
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

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    {tx1_id, _tx1_raw, _, _} =
      tx1 = TestChainHelper.build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [tx1])
    assert {:ok, :adopted, tip1} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    assert tip1.block_no == 1
    assert :not_found = ChainDB.get_utxo(db, in0)
    assert {:ok, %{value: %{coin: 9_800_000}}} = ChainDB.get_utxo(db, {tx1_id, 0})

    b2a = TestChainHelper.build_conway_block(2, 120, b1.hash, [])

    assert {:ok, :adopted, _tip2a} =
             ChainDB.add_block(db, b2a.raw_wrapped, validate_header: false)

    {tx2_id, _tx2_raw, _, _} =
      tx2 = TestChainHelper.build_signed_tx([in1], [{addr_b, 9_700_000}], 300_000, [seed_a])

    b2b = TestChainHelper.build_conway_block(2, 121, b1.hash, [tx2])
    b3b = TestChainHelper.build_conway_block(3, 140, b2b.hash, [])

    assert {:ok, :kept_fork, _} = ChainDB.add_block(db, b2b.raw_wrapped, validate_header: false)
    assert {:ok, %{value: %{coin: 10_000_000}}} = ChainDB.get_utxo(db, in1)

    assert {:ok, :switched_fork, tip3b} =
             ChainDB.add_block(db, b3b.raw_wrapped, validate_header: false)

    assert tip3b.hash == b3b.hash
    assert tip3b.block_no == 3
    assert :not_found = ChainDB.get_utxo(db, in1)
    assert {:ok, %{value: %{coin: 9_700_000}}} = ChainDB.get_utxo(db, {tx2_id, 0})

    b4 = TestChainHelper.build_conway_block(4, 160, b3b.hash, [])
    assert {:ok, :adopted, _tip4} = ChainDB.add_block(db, b4.raw_wrapped, validate_header: false)
    summary = ChainDB.state_summary(db)
    assert summary.immutable_tip != nil
    assert summary.immutable_tip.header_hash == b2b.hash

    assert {:ok, fetched_range} =
             ChainDB.get_block_range(db, {b1.slot, b1.hash}, {b4.slot, b4.hash})

    assert length(fetched_range) == 4

    GenServer.stop(db)

    {:ok, db2} = ChainDB.start_link(config: cfg)
    {:ok, reopened_tip} = ChainDB.tip(db2)
    assert reopened_tip.point == {b4.slot, b4.hash}
    assert reopened_tip.block_no == 4
    assert {:ok, %{value: %{coin: 9_700_000}}} = ChainDB.get_utxo(db2, {tx2_id, 0})
    assert {:ok, fetched2} = ChainDB.get_block_range(db2, {b1.slot, b1.hash}, {b4.slot, b4.hash})
    assert length(fetched2) == 4
    GenServer.stop(db2)
  end

  test "recovers uncheckpointed tail blocks cleanly after simulated abrupt crash", %{tmp: tmp} do
    seed_a = :binary.copy(<<0x33>>, 32)
    seed_b = :binary.copy(<<0x44>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TestChainHelper.key_addr(seed_b)

    in0 = {:binary.copy(<<10>>, 32), 0}
    in1 = {:binary.copy(<<11>>, 32), 0}

    init_utxos = %{
      in0 => TestChainHelper.make_utxo_out(addr_a, 10_000_000),
      in1 => TestChainHelper.make_utxo_out(addr_a, 10_000_000)
    }

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 10, validate_headers: false)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        checkpoint_interval: 10,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    {tx1_id, _tx1_raw, _, _} =
      tx1 = TestChainHelper.build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [tx1])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)

    {tx2_id, _tx2_raw, _, _} =
      tx2 = TestChainHelper.build_signed_tx([in1], [{addr_b, 9_700_000}], 300_000, [seed_a])

    b2 = TestChainHelper.build_conway_block(2, 120, b1.hash, [tx2])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)

    :sys.replace_state(db, fn s -> %{s | blocks_since_ckpt: 0} end)
    GenServer.stop(db)

    {:ok, db2} = ChainDB.start_link(config: cfg, checkpoint_interval: 10)
    {:ok, recovered_tip} = ChainDB.tip(db2)
    assert recovered_tip.point == {b2.slot, b2.hash}
    assert recovered_tip.block_no == 2
    assert :not_found = ChainDB.get_utxo(db2, in0)
    assert :not_found = ChainDB.get_utxo(db2, in1)
    assert {:ok, %{value: %{coin: 9_800_000}}} = ChainDB.get_utxo(db2, {tx1_id, 0})
    assert {:ok, %{value: %{coin: 9_700_000}}} = ChainDB.get_utxo(db2, {tx2_id, 0})
    assert ChainDB.ledger_state(db2).fees == 500_000
    GenServer.stop(db2)
  end

  test "bounds volatile_ledgers, adopts stored successors, handles unsupported N2C queries and dead acquirers",
       %{tmp: tmp} do
    seed_a = :binary.copy(<<0x55>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    in0 = {:binary.copy(<<20>>, 32), 0}
    init_utxos = %{in0 => TestChainHelper.make_utxo_out(addr_a, 10_000_000)}

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 120, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 140, b2.hash, [])
    b4 = TestChainHelper.build_conway_block(4, 160, b3.hash, [])
    b5 = TestChainHelper.build_conway_block(5, 180, b4.hash, [])
    b6 = TestChainHelper.build_conway_block(6, 200, b5.hash, [])

    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)

    assert {:ok, :stored_non_extending, tip_before} =
             ChainDB.add_block(db, b3.raw_wrapped, validate_header: false)

    assert tip_before.block_no == 1

    assert {:ok, :adopted, tip_after} =
             ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)

    assert tip_after.block_no == 3
    assert tip_after.hash == b3.hash

    for blk <- [b4, b5, b6] do
      assert {:ok, :adopted, _} = ChainDB.add_block(db, blk.raw_wrapped, validate_header: false)
    end

    cdb_state = :sys.get_state(db)
    assert map_size(cdb_state.volatile_ledgers) <= 3

    assert {:ok, h_vol} = ChainDB.acquire_state(db, {:point, {b5.slot, b5.hash}})

    assert {:ok, {b5.slot, b5.hash}} ==
             ChainDB.query_state(db, h_vol, {:shelley, :get_ledger_tip})

    assert {:error, :unsupported_query} == ChainDB.query_state(db, h_vol, :debug_ledger_config)

    assert {:error, :unsupported_query} ==
             ChainDB.query_state(db, h_vol, {:shelley, :unknown_query})

    assert {:ok, h_imm} = ChainDB.acquire_state(db, :immutable_tip)

    assert {:ok, {b4.slot, b4.hash}} ==
             ChainDB.query_state(db, h_imm, {:shelley, :get_ledger_tip})

    assert Process.alive?(db)
    :ok = ChainDB.release_state(db, h_vol)
    :ok = ChainDB.release_state(db, h_imm)

    parent = self()

    acquirer =
      spawn(fn ->
        {:ok, h} = ChainDB.acquire_state(db, :volatile_tip)
        send(parent, {:acquired, h})
        receive do: (:stop -> :ok)
      end)

    assert_receive {:acquired, dead_handle}, 1_000
    assert map_size(:sys.get_state(db).acquired) == 1
    Process.exit(acquirer, :kill)
    Process.sleep(30)
    assert map_size(:sys.get_state(db).acquired) == 0
    assert {:error, :not_acquired} == ChainDB.query_state(db, dead_handle, :get_chain_block_no)

    GenServer.stop(db)
  end

  test "recovers and switches shallow fork after restart, and reverts invalid fork on disk", %{
    tmp: tmp
  } do
    seed_a = :binary.copy(<<0x66>>, 32)
    seed_b = :binary.copy(<<0x77>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TestChainHelper.key_addr(seed_b)

    in0 = {:binary.copy(<<30>>, 32), 0}
    in1 = {:binary.copy(<<31>>, 32), 0}
    in_missing = {:binary.copy(<<99>>, 32), 0}

    init_utxos = %{
      in0 => TestChainHelper.make_utxo_out(addr_a, 10_000_000),
      in1 => TestChainHelper.make_utxo_out(addr_a, 10_000_000)
    }

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 5, validate_headers: false)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [])

    {tx1_id, _raw, _, _} =
      tx1 = TestChainHelper.build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])

    b2a = TestChainHelper.build_conway_block(2, 120, b1.hash, [tx1])

    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b2a.raw_wrapped, validate_header: false)
    GenServer.stop(db)

    {:ok, db2} = ChainDB.start_link(config: cfg)

    {tx_bad_id, _, _, _} =
      tx_bad = TestChainHelper.build_signed_tx([in1], [{addr_b, 9_800_000}], 200_000, [seed_a])

    b2_fork = TestChainHelper.build_conway_block(2, 121, b1.hash, [tx_bad])

    {_tx_inv_id, _, _, _} =
      tx_inv =
      TestChainHelper.build_signed_tx([in_missing], [{addr_b, 9_800_000}], 200_000, [seed_a])

    b3_bad = TestChainHelper.build_conway_block(3, 140, b2_fork.hash, [tx_inv])

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db2, b2_fork.raw_wrapped, validate_header: false)

    assert {:ok, :fork_invalid_reverted, tip_rev} =
             ChainDB.add_block(db2, b3_bad.raw_wrapped, validate_header: false)

    assert tip_rev.hash == b2a.hash
    assert :not_found = ChainDB.get_utxo(db2, {tx_bad_id, 0})
    assert {:ok, %{value: %{coin: 9_800_000}}} = ChainDB.get_utxo(db2, {tx1_id, 0})

    b2_win = TestChainHelper.build_conway_block(2, 122, b1.hash, [])
    b3_win = TestChainHelper.build_conway_block(3, 141, b2_win.hash, [])

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db2, b2_win.raw_wrapped, validate_header: false)

    assert {:ok, :switched_fork, win_tip} =
             ChainDB.add_block(db2, b3_win.raw_wrapped, validate_header: false)

    assert win_tip.hash == b3_win.hash
    assert :not_found = ChainDB.get_utxo(db2, {tx1_id, 0})
    assert {:ok, %{value: %{coin: 10_000_000}}} = ChainDB.get_utxo(db2, in0)
    GenServer.stop(db2)
  end

  test "F1: fork switch between ckpt_tip and store_tip after restart preserves exact Praos nonces",
       %{tmp: tmp} do
    dir_a = Path.join(tmp, "restarted")
    dir_b = Path.join(tmp, "uninterrupted")
    File.mkdir_p!(dir_a)
    File.mkdir_p!(dir_b)

    {:ok, cfg_a} = Config.load(network: :devnet, data_dir: dir_a, k: 8, validate_headers: false)
    {:ok, cfg_b} = Config.load(network: :devnet, data_dir: dir_b, k: 8, validate_headers: false)

    ls = TestChainHelper.base_ledger_state()

    {:ok, db} =
      ChainDB.start_link(config: cfg_a, checkpoint_interval: 3, initial_ledger_state: ls)

    {:ok, ref} =
      ChainDB.start_link(config: cfg_b, checkpoint_interval: 3, initial_ledger_state: ls)

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [])
    b4a = TestChainHelper.build_conway_block(4, 40, b3.hash, [])
    b5a = TestChainHelper.build_conway_block(5, 50, b4a.hash, [])

    b5b = TestChainHelper.build_conway_block(5, 51, b4a.hash, [])
    b6b = TestChainHelper.build_conway_block(6, 61, b5b.hash, [])

    for blk <- [b1, b2, b3, b4a, b5a] do
      assert {:ok, :adopted, _} = ChainDB.add_block(db, blk.raw_wrapped, validate_header: false)
      assert {:ok, :adopted, _} = ChainDB.add_block(ref, blk.raw_wrapped, validate_header: false)
    end

    GenServer.stop(db)
    {:ok, db2} = ChainDB.start_link(config: cfg_a, checkpoint_interval: 3)

    assert {:ok, :kept_fork, _} = ChainDB.add_block(db2, b5b.raw_wrapped, validate_header: false)

    assert {:ok, :switched_fork, tip_db} =
             ChainDB.add_block(db2, b6b.raw_wrapped, validate_header: false)

    assert {:ok, :kept_fork, _} = ChainDB.add_block(ref, b5b.raw_wrapped, validate_header: false)

    assert {:ok, :switched_fork, tip_ref} =
             ChainDB.add_block(ref, b6b.raw_wrapped, validate_header: false)

    assert tip_db.hash == b6b.hash
    assert tip_ref.hash == b6b.hash

    ps_db = :sys.get_state(db2).chain.praos_state
    ps_ref = :sys.get_state(ref).chain.praos_state
    assert ps_db == ps_ref

    GenServer.stop(db2)
    GenServer.stop(ref)
  end

  test "F9: after restart with checkpointed fork A, switches to longer valid fork B with validate_header: true",
       %{tmp: tmp} do
    alias Consensus.Praos.HeaderValidator
    alias Consensus.SlotClock
    alias TonicNode.Forge.{BlockBuilder, Credentials}

    cold_seed = :binary.copy(<<41>>, 32)
    vrf_seed = :binary.copy(<<42>>, 32)
    kes_seed = :binary.copy(<<43>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    ocert = {hot_vk, 0, 0, ocert_sig}

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk_608,
          vrf_skey: vrf_sk,
          operational_cert: ocert,
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 62
      )

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: 1_700_000_000_000,
        security_param: 6,
        active_slot_coeff: {1, 1},
        epoch_size: 20,
        slot_length_ms: 1_000,
        slots_per_kes_period: 100,
        max_kes_evolutions: 62
      )

    era_history = Config.build_era_history(clock)

    ls =
      Ledger.State.new(
        epoch: 0,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {10, 0}},
        pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
        vrf_key_hashes: %{vrf_hash => 1}
      )

    pds = %{0 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}}}

    forge_seq = fn slots, base_tip, base_ps, base_creds ->
      Enum.reduce(slots, {[], base_tip, base_ps, base_creds}, fn slot,
                                                                 {acc, tip, ps, cur_creds} ->
        {:ok, :leader, vrf_res} =
          Consensus.check_leader(cur_creds.vrf_skey, slot, ps.epoch_nonce, {1, 1}, {1, 1})

        {:ok, built, next_creds} =
          BlockBuilder.build_block(%{
            credentials: cur_creds,
            slot: slot,
            tip: tip,
            vrf_result: vrf_res,
            raw_praos_state: ps,
            ledger_state: ls,
            pool_distrs: pds,
            clock: clock,
            era_history: era_history,
            network_id: 0,
            utxo_lookup: fn _ -> :not_found end,
            mempool_entries: []
          })

        {:ok, hdr, _} = Consensus.decode_block_header(built.raw_wrapped)

        {:ok, next_ps, _} =
          Consensus.validate_header(hdr, ps, pds, clock: clock, expected_prev: tip, now_ms: nil)

        next_tip = %{slot: slot, block_no: built.block_no, hash: built.header_hash}
        {acc ++ [built.raw_wrapped], next_tip, next_ps, next_creds}
      end)
    end

    dir_db = Path.join(tmp, "f9_db")
    dir_ref = Path.join(tmp, "f9_ref")
    File.mkdir_p!(dir_db)
    File.mkdir_p!(dir_ref)

    {:ok, base_cfg} = Config.load(network: :devnet, k: 6, validate_headers: true)
    cfg_db = %{base_cfg | data_dir: dir_db, clock: clock, era_history: era_history}
    cfg_ref = %{base_cfg | data_dir: dir_ref, clock: clock, era_history: era_history}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg_db,
        checkpoint_interval: 2,
        initial_ledger_state: ls,
        initial_pool_distrs: pds
      )

    {:ok, ref} =
      ChainDB.start_link(
        config: cfg_ref,
        checkpoint_interval: 2,
        initial_ledger_state: ls,
        initial_pool_distrs: pds
      )

    init_ps = :sys.get_state(db).chain.praos_state
    {[b1], t1, ps1, c1} = forge_seq.([1], :origin, init_ps, creds)
    {[b2a, b3a], _t3a, _ps3a, _c3a} = forge_seq.([2, 3], t1, ps1, c1)
    {branch_b, tip_b_expected, ps_b_expected, _c4b} = forge_seq.([9, 10, 11], t1, ps1, c1)
    [b2b, b3b, b4b] = branch_b

    now_ms = SlotClock.slot_to_unix_ms(clock, 15)

    for raw <- [b1, b2a, b3a] do
      assert {:ok, :adopted, _} =
               ChainDB.add_block(db, raw, validate_header: true, now_ms: now_ms)
    end

    GenServer.stop(db)
    {:ok, db2} = ChainDB.start_link(config: cfg_db, checkpoint_interval: 2)

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db2, b2b, validate_header: true, now_ms: now_ms)

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db2, b3b, validate_header: true, now_ms: now_ms)

    assert {:ok, :switched_fork, switched_tip} =
             ChainDB.add_block(db2, b4b, validate_header: true, now_ms: now_ms)

    assert switched_tip == tip_b_expected

    for raw <- [b1, b2b, b3b, b4b] do
      assert {:ok, :adopted, _} =
               ChainDB.add_block(ref, raw, validate_header: true, now_ms: now_ms)
    end

    assert :sys.get_state(db2).chain.praos_state == ps_b_expected
    assert :sys.get_state(db2).chain.praos_state == :sys.get_state(ref).chain.praos_state

    GenServer.stop(db2)
    GenServer.stop(ref)
  end

  test "rejects CandidateTooSparse fork past intersection forecast horizon and sparse forward extension",
       %{tmp: tmp} do
    alias Consensus.Praos.HeaderValidator
    alias Consensus.SlotClock
    alias TonicNode.Forge.{BlockBuilder, Credentials}

    cold_seed = :binary.copy(<<61>>, 32)
    vrf_seed = :binary.copy(<<62>>, 32)
    kes_seed = :binary.copy(<<63>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk_608,
          vrf_skey: vrf_sk,
          operational_cert: {hot_vk, 0, 0, ocert_sig},
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 62
      )

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: 1_700_000_000_000,
        security_param: 2,
        active_slot_coeff: {1, 1},
        epoch_size: 200,
        slot_length_ms: 1_000,
        slots_per_kes_period: 100,
        max_kes_evolutions: 62
      )

    era_history = Config.build_era_history(clock)

    ls =
      Ledger.State.new(
        epoch: 0,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {10, 0}},
        pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
        vrf_key_hashes: %{vrf_hash => 1}
      )

    pds = %{0 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}}}

    forge_seq = fn slots, base_tip, base_ps, base_creds ->
      Enum.reduce(slots, {[], base_tip, base_ps, base_creds}, fn slot,
                                                                 {acc, tip, ps, cur_creds} ->
        {:ok, :leader, vrf_res} =
          Consensus.check_leader(cur_creds.vrf_skey, slot, ps.epoch_nonce, {1, 1}, {1, 1})

        {:ok, built, next_creds} =
          BlockBuilder.build_block(%{
            credentials: cur_creds,
            slot: slot,
            tip: tip,
            vrf_result: vrf_res,
            raw_praos_state: ps,
            ledger_state: ls,
            pool_distrs: pds,
            clock: clock,
            era_history: era_history,
            network_id: 0,
            utxo_lookup: fn _ -> :not_found end,
            mempool_entries: []
          })

        {:ok, hdr, _} = Consensus.decode_block_header(built.raw_wrapped)

        {:ok, next_ps, _} =
          Consensus.validate_header(hdr, ps, pds, clock: clock, expected_prev: tip, now_ms: nil)

        next_tip = %{slot: slot, block_no: built.block_no, hash: built.header_hash}
        {acc ++ [built.raw_wrapped], next_tip, next_ps, next_creds}
      end)
    end

    {:ok, base_cfg} = Config.load(network: :devnet, k: 2, validate_headers: true)

    cfg_db = %{
      base_cfg
      | data_dir: Path.join(tmp, "sparse_db"),
        clock: clock,
        era_history: era_history
    }

    {:ok, db} =
      ChainDB.start_link(config: cfg_db, initial_ledger_state: ls, initial_pool_distrs: pds)

    init_ps = :sys.get_state(db).chain.praos_state

    {[b1], t1, ps1, c1} = forge_seq.([1], :origin, init_ps, creds)
    {[a2, a3], t_a3, _ps_a3, _ca} = forge_seq.([2, 3], t1, ps1, c1)
    {[s2, s3_sparse], _t_s3, _ps_s3, _cs} = forge_seq.([4, 8], t1, ps1, c1)
    {[d2, d3, d4, d5_sparse], t_d5, _ps_d5, _cd} = forge_seq.([5, 6, 7, 15], t1, ps1, c1)

    now_ms = SlotClock.slot_to_unix_ms(clock, 30)

    for raw <- [b1, a2, a3] do
      assert {:ok, :adopted, _} =
               ChainDB.add_block(db, raw, validate_header: true, now_ms: now_ms)
    end

    assert {:ok, :kept_fork, kept_tip} =
             ChainDB.add_block(db, s2, validate_header: true, now_ms: now_ms)

    assert kept_tip.hash == t_a3.hash

    assert {:ok, :kept_fork, kept_tip2} =
             ChainDB.add_block(db, s3_sparse, validate_header: true, now_ms: now_ms)

    assert kept_tip2.hash == t_a3.hash

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db, d2, validate_header: true, now_ms: now_ms)

    assert {:ok, status_d3, _} =
             ChainDB.add_block(db, d3, validate_header: true, now_ms: now_ms)

    assert status_d3 in [:kept_fork, :switched_fork]

    expected_d4_status = if status_d3 == :switched_fork, do: :adopted, else: :switched_fork

    assert {:ok, ^expected_d4_status, switched_tip} =
             ChainDB.add_block(db, d4, validate_header: true, now_ms: now_ms)

    refute switched_tip.hash == t_d5.hash
    assert switched_tip.block_no == 3

    assert {:error, {:candidate_too_sparse, %{slot: 7, block_no: 3}, 15, 14}} =
             ChainDB.add_block(db, d5_sparse,
               validate_header: true,
               enforce_forecast_horizon: true,
               now_ms: now_ms
             )

    GenServer.stop(db)
  end

  defmodule FailingWriteEngine do
    @behaviour Storage.Engine

    @impl Storage.Engine
    def open(path, opts \\ []) do
      fail_ref = Keyword.fetch!(opts, :fail_ref)

      case Storage.Engine.RocksDB.open(path, Keyword.delete(opts, :fail_ref)) do
        {:ok, handle} -> {:ok, %{handle: handle, fail_ref: fail_ref}}
        other -> other
      end
    end

    @impl Storage.Engine
    def close(%{handle: h}), do: Storage.Engine.RocksDB.close(h)

    @impl Storage.Engine
    def get(%{handle: h}, k), do: Storage.Engine.RocksDB.get(h, k)

    @impl Storage.Engine
    def put(%{handle: h, fail_ref: ref}, k, v, opts \\ []) do
      if :atomics.get(ref, 1) == 1 do
        {:error, :enospc}
      else
        Storage.Engine.RocksDB.put(h, k, v, opts)
      end
    end

    @impl Storage.Engine
    def delete(%{handle: h}, k, opts \\ []), do: Storage.Engine.RocksDB.delete(h, k, opts)

    @impl Storage.Engine
    def atomic_batch(%{handle: h, fail_ref: ref}, ops, opts \\ []) do
      if :atomics.get(ref, 1) == 1 do
        {:error, :enospc}
      else
        Storage.Engine.RocksDB.atomic_batch(h, ops, opts)
      end
    end

    @impl Storage.Engine
    def range_iter(%{handle: h}, s, opts \\ []),
      do: Storage.Engine.RocksDB.range_iter(h, s, opts)

    @impl Storage.Engine
    def range_fold(%{handle: h}, s, acc, fun, opts \\ []),
      do: Storage.Engine.RocksDB.range_fold(h, s, acc, fun, opts)

    @impl Storage.Engine
    def snapshot(%{handle: h}), do: Storage.Engine.RocksDB.snapshot(h)

    @impl Storage.Engine
    def snapshot_get(%{handle: h}, snap, k),
      do: Storage.Engine.RocksDB.snapshot_get(h, snap, k)

    @impl Storage.Engine
    def snapshot_range_iter(%{handle: h}, snap, s, opts \\ []),
      do: Storage.Engine.RocksDB.snapshot_range_iter(h, snap, s, opts)

    @impl Storage.Engine
    def snapshot_range_fold(%{handle: h}, snap, s, acc, fun, opts \\ []),
      do: Storage.Engine.RocksDB.snapshot_range_fold(h, snap, s, acc, fun, opts)

    @impl Storage.Engine
    def release_snapshot(snap), do: Storage.Engine.RocksDB.release_snapshot(snap)
    @impl Storage.Engine
    def checkpoint(%{handle: h}, dest), do: Storage.Engine.RocksDB.checkpoint(h, dest)
  end

  test "shadow_forge creates marker file and live mode refuses to open shadow DB", %{tmp: tmp} do
    dir = Path.join(tmp, "shadow_marker_db")
    ls = Ledger.State.new(epoch: 0, network_id: 0)
    {:ok, base_cfg} = Config.load(network: :devnet, k: 4, validate_headers: false)

    {:ok, db} =
      ChainDB.start_link(
        config: %{base_cfg | data_dir: dir, shadow_forge: true},
        initial_ledger_state: ls
      )

    assert File.exists?(Path.join(dir, "shadow_forge.marker"))
    GenServer.stop(db)

    Process.flag(:trap_exit, true)

    log =
      ExUnit.CaptureLog.capture_log(fn ->
        assert {:error, :shadow_db_cannot_open_in_live_mode} =
                 ChainDB.start_link(config: %{base_cfg | data_dir: dir, shadow_forge: false})
      end)

    assert log =~ "shadow_db_cannot_open_in_live_mode"
  end

  test "aborts cleanly with storage_write_failed on LedgerStore write errors", %{tmp: tmp} do
    dir = Path.join(tmp, "failing_write_db")
    fail_ref = :atomics.new(1, [])
    ls = Ledger.State.new(epoch: 0, network_id: 0)
    {:ok, base_cfg} = Config.load(network: :devnet, k: 4, validate_headers: false)
    cfg = %{base_cfg | data_dir: dir}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: ls,
        ledger_store_opts: [engine: FailingWriteEngine, engine_opts: [fail_ref: fail_ref]]
      )

    b1 = TestChainHelper.build_conway_block(1, 0, nil, [])
    Process.flag(:trap_exit, true)
    :atomics.put(fail_ref, 1, 1)

    log =
      ExUnit.CaptureLog.capture_log(fn ->
        assert {:error, {:storage_write_failed, :apply_block, :enospc}} =
                 ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
      end)

    assert log =~ "storage_write_failed"

    assert_receive {:EXIT, ^db, {:shutdown, {:storage_write_failed, :apply_block, :enospc}}},
                   2_000
  end

  test "N5: aborts cleanly with storage_inconsistent when failed fork rollback cannot restore store",
       %{tmp: tmp} do
    seed_a = :binary.copy(<<0x51>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TestChainHelper.key_addr(:binary.copy(<<0x52>>, 32))
    in_good = {:binary.copy(<<11>>, 32), 0}
    in_bad = {:binary.copy(<<99>>, 32), 0}
    init_utxos = %{in_good => TestChainHelper.make_utxo_out(addr_a, 10_000_000)}
    ls = TestChainHelper.base_ledger_state()

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        data_dir: Path.join(tmp, "n5_db"),
        k: 6,
        validate_headers: false
      )

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        checkpoint_interval: 2,
        initial_ledger_state: ls,
        initial_utxos: init_utxos
      )

    tx1 = TestChainHelper.build_signed_tx([in_good], [{addr_b, 9_800_000}], 200_000, [seed_a])
    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [tx1])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [])

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db, b1.raw_wrapped, validate_header: false, checkpoint: true)

    assert {:ok, :adopted, _} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b3.raw_wrapped, validate_header: false)
    GenServer.stop(db)

    {:ok, db2} = ChainDB.start_link(config: cfg, checkpoint_interval: 10)
    st2 = :sys.get_state(db2)
    :ok = st2.store.engine.delete(st2.store.db, "undo:" <> <<2::64-big>>)

    tx_bad = TestChainHelper.build_signed_tx([in_bad], [{addr_b, 5_000_000}], 200_000, [seed_a])
    f2 = TestChainHelper.build_conway_block(2, 21, b1.hash, [tx_bad])
    f3 = TestChainHelper.build_conway_block(3, 31, f2.hash, [])
    f4 = TestChainHelper.build_conway_block(4, 41, f3.hash, [])

    assert {:ok, :kept_fork, _} = ChainDB.add_block(db2, f2.raw_wrapped, validate_header: false)
    assert {:ok, :kept_fork, _} = ChainDB.add_block(db2, f3.raw_wrapped, validate_header: false)
    :sys.replace_state(db2, fn s -> %{s | volatile_ledgers: %{}} end)

    assert {:ok, :fork_rollback_unavailable, _} =
             ChainDB.add_block(db2, f4.raw_wrapped, validate_header: false)

    {:ok, db3} =
      ChainDB.start_link(
        config: cfg |> Map.put(:data_dir, Path.join(tmp, "n5_db_restore")),
        checkpoint_interval: 2,
        initial_ledger_state: ls,
        initial_utxos: init_utxos
      )

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db3, b1.raw_wrapped, validate_header: false, checkpoint: true)

    assert {:ok, :adopted, _} = ChainDB.add_block(db3, b2.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db3, b3.raw_wrapped, validate_header: false)
    assert {:ok, :kept_fork, _} = ChainDB.add_block(db3, f2.raw_wrapped, validate_header: false)
    assert {:ok, :kept_fork, _} = ChainDB.add_block(db3, f3.raw_wrapped, validate_header: false)

    :sys.replace_state(db3, fn s ->
      %{
        s
        | volatile_ledgers: %{},
          vol: %{s.vol | by_hash: Map.update!(s.vol.by_hash, b3.hash, &%{&1 | offset: 999_999})}
      }
    end)

    Process.flag(:trap_exit, true)

    log =
      ExUnit.CaptureLog.capture_log(fn ->
        assert {:error, {:storage_inconsistent, _reason}} =
                 ChainDB.add_block(db3, f4.raw_wrapped, validate_header: false)
      end)

    assert log =~ "storage_inconsistent_abort"
    assert_receive {:EXIT, ^db3, {:shutdown, {:storage_inconsistent, _}}}, 2_000
    GenServer.stop(db2)
  end

  test "N6/N7/N13a: avoids tip Praos fallback in history, migrates legacy checkpoints, and checks checkpoint hash",
       %{tmp: tmp} do
    cold_seed = :binary.copy(<<0x61>>, 32)
    vrf_seed = :binary.copy(<<0x62>>, 32)
    kes_seed = :binary.copy(<<0x63>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(
        cold_seed,
        Consensus.Praos.HeaderValidator.ocert_signable(hot_vk, 0, 0)
      )

    {:ok, creds} =
      TonicNode.Forge.Credentials.from_raw(
        %{
          kes_skey: kes_sk_608,
          vrf_skey: vrf_sk,
          operational_cert: {hot_vk, 0, 0, ocert_sig},
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 62
      )

    now_ms = System.system_time(:millisecond)

    clock =
      Consensus.SlotClock.devnet(
        network_magic: 42,
        system_start_ms: now_ms - 60_000,
        security_param: 4,
        active_slot_coeff: {1, 1},
        epoch_size: 100,
        slot_length_ms: 1_000,
        slots_per_kes_period: 100,
        max_kes_evolutions: 62
      )

    era_history = Config.build_era_history(clock)

    ls =
      Ledger.State.new(
        epoch: 0,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {10, 0}},
        pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
        vrf_key_hashes: %{vrf_hash => 1}
      )

    pds = %{0 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}}}

    forge_seq = fn slots, init_tip, init_ps, init_creds ->
      Enum.reduce(slots, {[], init_tip, init_ps, init_creds}, fn slot,
                                                                 {acc, tip, ps, cur_creds} ->
        {:ok, :leader, vrf_res} =
          Consensus.check_leader(cur_creds.vrf_skey, slot, ps.epoch_nonce, {1, 1}, {1, 1})

        {:ok, built, next_creds} =
          TonicNode.Forge.BlockBuilder.build_block(%{
            credentials: cur_creds,
            slot: slot,
            tip: tip,
            vrf_result: vrf_res,
            raw_praos_state: ps,
            ledger_state: ls,
            pool_distrs: pds,
            clock: clock,
            era_history: era_history,
            network_id: 0,
            utxo_lookup: fn _ -> :not_found end,
            mempool_entries: []
          })

        {:ok, hdr, _} = Consensus.decode_block_header(built.raw_wrapped)

        {:ok, next_ps, _} =
          Consensus.validate_header(hdr, ps, pds, clock: clock, expected_prev: tip, now_ms: nil)

        next_tip = %{slot: slot, block_no: built.block_no, hash: built.header_hash}
        {acc ++ [built.raw_wrapped], next_tip, next_ps, next_creds}
      end)
    end

    dir_leg = Path.join(tmp, "n7_db")
    dir_ref = Path.join(tmp, "n7_ref")
    File.mkdir_p!(dir_leg)
    File.mkdir_p!(dir_ref)

    {:ok, base_cfg} = Config.load(network: :devnet, k: 2, validate_headers: true)
    cfg_leg = %{base_cfg | data_dir: dir_leg, clock: clock, era_history: era_history}
    cfg_ref = %{base_cfg | data_dir: dir_ref, clock: clock, era_history: era_history}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg_leg,
        checkpoint_interval: 2,
        initial_ledger_state: ls,
        initial_pool_distrs: pds
      )

    {:ok, ref} =
      ChainDB.start_link(
        config: cfg_ref,
        checkpoint_interval: 2,
        initial_ledger_state: ls,
        initial_pool_distrs: pds
      )

    init_ps = :sys.get_state(db).chain.praos_state
    {blocks, tip5, expected_ps5, creds5} = forge_seq.([1, 2, 3, 4, 5], :origin, init_ps, creds)
    now_eval_ms = Consensus.SlotClock.slot_to_unix_ms(clock, 10)

    for raw <- blocks do
      assert {:ok, :adopted, _} =
               ChainDB.add_block(db, raw, validate_header: true, now_ms: now_eval_ms)

      assert {:ok, :adopted, _} =
               ChainDB.add_block(ref, raw, validate_header: true, now_ms: now_eval_ms)
    end

    GenServer.stop(db)

    {:ok, store} = Storage.LedgerStore.open(Path.join(dir_leg, "ledger"), k: 2)
    :ok = store.engine.delete(store.db, "node:ckpt_praos_state")
    :ok = store.engine.delete(store.db, "node:imm_praos_state")
    Storage.LedgerStore.close(store)

    log_mig =
      ExUnit.CaptureLog.capture_log(fn ->
        {:ok, db2} = ChainDB.start_link(config: cfg_leg, checkpoint_interval: 2)
        st2 = :sys.get_state(db2)
        assert st2.chain.praos_state == expected_ps5
        assert Enum.any?(st2.chain.history, fn e -> e.praos_state == nil end)

        refute Enum.any?(st2.chain.history, fn e ->
                 e.tip != :origin and e.tip.hash != st2.tip.hash and
                   e.praos_state == st2.chain.praos_state
               end)

        GenServer.stop(db2)
      end)

    assert log_mig =~ "migrated_legacy_praos_checkpoint"

    {blocks_tail, _tip6, _ps6, _} = forge_seq.([6], tip5, expected_ps5, creds5)
    [raw_b6] = blocks_tail

    {:ok, db3} = ChainDB.start_link(config: cfg_leg, checkpoint_interval: 2)

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db3, raw_b6, validate_header: true, now_ms: now_eval_ms)

    GenServer.stop(db3)

    {:ok, store2} = Storage.LedgerStore.open(Path.join(dir_leg, "ledger"), k: 2)
    {:ok, tip_ckpt_bin} = TonicNode.StoreAccess.get_extra(store2, "node:ledger_state_tip")
    cur_ckpt_tip = :erlang.binary_to_term(tip_ckpt_bin)
    {:ok, ps_bin5} = TonicNode.StoreAccess.get_extra(store2, "node:ckpt_praos_state")
    {_, ps5_ckpt} = :erlang.binary_to_term(ps_bin5)
    tampered_tip = %{cur_ckpt_tip | hash: :binary.copy(<<0xAA>>, 32)}

    :ok =
      TonicNode.StoreAccess.put_extra(
        store2,
        "node:ckpt_praos_state",
        :erlang.term_to_binary({tampered_tip, ps5_ckpt})
      )

    :ok = store2.engine.delete(store2.db, "node:imm_praos_state")
    Storage.LedgerStore.close(store2)

    Process.flag(:trap_exit, true)

    assert {:error, {:praos_checkpoint_mismatch, ^cur_ckpt_tip, _}} =
             ChainDB.start_link(config: cfg_leg, checkpoint_interval: 2)

    GenServer.stop(ref)
  end

  test "recovers from Byron-to-Shelley handoff checkpoint with origin PraosState last_slot", %{
    tmp: tmp
  } do
    data_dir = Path.join(tmp, "byron_handoff_ckpt")
    File.mkdir_p!(data_dir)
    {:ok, cfg} = Config.load(network: :devnet, data_dir: data_dir, k: 2, validate_headers: false)

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 200, b1.hash, [])

    {:ok, db1} =
      ChainDB.start_link(
        config: cfg,
        checkpoint_interval: 10,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    assert {:ok, :adopted, _} = ChainDB.add_block(db1, b1.raw_wrapped, validate_header: false)
    db1_state = :sys.get_state(db1)
    tip1 = db1_state.tip
    net_tip1 = ChainDB.tip(db1)
    init_ps = db1_state.chain.praos_state
    GenServer.stop(db1)

    {:ok, store} = Storage.LedgerStore.open(Path.join(data_dir, "ledger"), k: 2)

    handoff_ps = %{init_ps | last_slot: :origin, epoch_nonce: {:nonce, <<1::256>>}}

    :ok =
      TonicNode.StoreAccess.put_extra_batch(
        store,
        [
          {"node:ledger_state_tip", :erlang.term_to_binary(tip1)},
          {"node:ckpt_praos_state", :erlang.term_to_binary({tip1, handoff_ps})}
        ],
        sync: true
      )

    Storage.LedgerStore.close(store)

    {:ok, db2} = ChainDB.start_link(config: cfg, checkpoint_interval: 10)
    assert ChainDB.tip(db2) == net_tip1
    assert {:ok, :adopted, _} = ChainDB.add_block(db2, b2.raw_wrapped, validate_header: false)
    net_tip2 = ChainDB.tip(db2)
    GenServer.stop(db2)

    {:ok, db3} = ChainDB.start_link(config: cfg, checkpoint_interval: 10)
    assert ChainDB.tip(db3) == net_tip2
    GenServer.stop(db3)
  end

  test "N11: TonicNode.Supervisor stops cleanly once on ChainDB storage write failure shutdown",
       %{
         tmp: tmp
       } do
    defmodule RoEngine do
      def open(path, opts \\ []), do: Storage.Engine.RocksDB.open(path, opts)
      def close(db), do: Storage.Engine.RocksDB.close(db)
      def get(db, k), do: Storage.Engine.RocksDB.get(db, k)
      def delete(db, k, opts \\ []), do: Storage.Engine.RocksDB.delete(db, k, opts)
      def atomic_batch(_db, _ops, _opts \\ []), do: {:error, :eacces}
      def put(_db, _k, _v, _opts \\ []), do: {:error, :eacces}
      def range_iter(db, s, opts \\ []), do: Storage.Engine.RocksDB.range_iter(db, s, opts)
      def snapshot(db), do: Storage.Engine.RocksDB.snapshot(db)
      def release_snapshot(db, snap), do: Storage.Engine.RocksDB.release_snapshot(db, snap)

      def get_from_snapshot(db, snap, k),
        do: Storage.Engine.RocksDB.get_from_snapshot(db, snap, k)

      def prefix_scan(db, prefix), do: Storage.Engine.RocksDB.prefix_scan(db, prefix)
    end

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [])
    data_dir = Path.join(tmp, "n11_sup")
    File.mkdir_p!(data_dir)
    {:ok, cfg} = Config.load(network: :devnet, data_dir: data_dir, k: 2, validate_headers: false)

    Process.flag(:trap_exit, true)

    {:ok, sup} =
      TonicNode.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    pids = TonicNode.pids(sup)
    sup_ref = Process.monitor(sup)
    db_ref = Process.monitor(pids.chain_db)

    :sys.replace_state(pids.chain_db, fn st ->
      %{st | store: %{st.store | engine: RoEngine}}
    end)

    assert {:error, {:storage_write_failed, :apply_block, :eacces}} =
             ChainDB.add_block(pids.chain_db, b1.raw_wrapped, validate_header: false)

    assert_receive {:DOWN, ^db_ref, :process, _,
                    {:shutdown, {:storage_write_failed, :apply_block, :eacces}}},
                   2_000

    assert_receive {:DOWN, ^sup_ref, :process, _, :shutdown}, 2_000
  end

  test "Finding #1: defaults initial ledger params from network clock and recomputes stale reward_update on reopen" do
    tmp = Path.join(System.tmp_dir!(), "tonic-f1-reopen-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, prev_cfg} = Config.load(network: :preview, peers: [])
    cfg = %{prev_cfg | data_dir: tmp}

    p1 = :binary.copy(<<1>>, 28)
    c1 = {0, :binary.copy(<<2>>, 28)}

    pool = %{
      owners: [elem(c1, 1)],
      pledge: 10_000_000_000,
      cost: 340_000_000,
      margin: {0, 1},
      reward_cred: c1,
      deposit: 500_000_000
    }

    stale_ls =
      Ledger.State.new(
        epoch: 1508,
        network_id: 0,
        reserves: 10_000_000_000_000_000,
        blocks_prev: %{p1 => 3_149},
        accounts: %{c1 => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil}},
        pools: %{p1 => pool},
        snapshots: %{
          mark: %{stake: %{c1 => 10_000_000_000}, delegations: %{c1 => p1}, pools: %{p1 => pool}},
          set: %{stake: %{c1 => 10_000_000_000}, delegations: %{c1 => p1}, pools: %{p1 => pool}},
          go: %{stake: %{c1 => 10_000_000_000}, delegations: %{c1 => p1}, pools: %{p1 => pool}},
          fee: 0
        },
        slots_per_epoch: 432_000,
        active_slot_coeff: {1, 20}
      )

    stale_ru = Ledger.EpochBoundary.compute_reward_update(stale_ls)
    stale_ls = %{stale_ls | reward_update: stale_ru}

    init_ps = %Consensus.Praos.State{
      last_slot: {:at, 130_350_000},
      ocert_counters: %{},
      evolving_nonce: :neutral,
      candidate_nonce: :neutral,
      epoch_nonce: :neutral,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    {:ok, db1} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: stale_ls,
        initial_tip: %{slot: 130_350_000, block_no: 1, hash: <<9::256>>},
        initial_praos_state: init_ps
      )

    GenServer.stop(db1)

    {:ok, db2} = ChainDB.start_link(config: cfg)
    reopened = ChainDB.ledger_state(db2)
    assert reopened.slots_per_epoch == 86_400
    assert reopened.active_slot_coeff == {1, 20}
    expected_ru = Ledger.EpochBoundary.compute_reward_update(%{reopened | reward_update: nil})
    assert reopened.reward_update == expected_ru
    assert reopened.reward_update.delta_r1 != stale_ru.delta_r1
    GenServer.stop(db2)
  end

  test "Finding #4: rejects empty origin on public network and imports snapshot over empty origin" do
    tmp = Path.join(System.tmp_dir!(), "tonic-f4-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    Process.flag(:trap_exit, true)

    {:ok, cfg_pub} =
      Config.load(network: :preview, data_dir: tmp, peers: [])

    assert {:error, {:snapshot_required_for_public_network, :preview}} =
             ChainDB.start_link(config: cfg_pub)

    {:ok, db_empty} = ChainDB.start_link(config: cfg_pub, allow_empty_origin: true)
    assert {:ok, %{point: :origin, block_no: 0}} = ChainDB.tip(db_empty)
    GenServer.stop(db_empty)

    missing_snap = Path.join(tmp, "missing_snapshot")
    cfg_with_snap = %{cfg_pub | snapshot_dir: missing_snap}
    assert {:error, _reason} = ChainDB.start_link(config: cfg_with_snap)
  end

  test "Finding #10: acquired historical point queries reflect UTxOs at that point without mutating store" do
    tmp = Path.join(System.tmp_dir!(), "tonic-f10-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    seed_a = :binary.copy(<<0xD1>>, 32)
    seed_b = :binary.copy(<<0xD2>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TestChainHelper.key_addr(seed_b)

    in0 = {:binary.copy(<<0xE1>>, 32), 0}
    init_utxos = %{in0 => TestChainHelper.make_utxo_out(addr_a, 10_000_000)}

    {tx1_id, _raw1, _, _} =
      tx1 = TestChainHelper.build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])

    out1 = {tx1_id, 0}

    {tx2_id, _raw2, _, _} =
      tx2 = TestChainHelper.build_signed_tx([out1], [{addr_a, 9_600_000}], 200_000, [seed_b])

    out2 = {tx2_id, 0}

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [tx1])
    b2 = TestChainHelper.build_conway_block(2, 120, b1.hash, [tx2])

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _tip2} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)

    {:ok, acq1} = ChainDB.acquire_state(db, {:point, {b1.slot, b1.hash}})

    assert {:ok, by_in} =
             ChainDB.query_state(db, acq1, {:shelley, {:get_utxo_by_tx_in, [in0, out1, out2]}})

    assert Map.has_key?(by_in, out1)
    refute Map.has_key?(by_in, in0)
    refute Map.has_key?(by_in, out2)

    assert {:ok, by_addr_b} =
             ChainDB.query_state(db, acq1, {:shelley, {:get_utxo_by_address, [addr_b]}})

    assert Map.keys(by_addr_b) == [out1]

    assert {:ok, whole1} = ChainDB.query_state(db, acq1, {:shelley, :get_utxo_whole})
    assert Map.keys(whole1) == [out1]
    :ok = ChainDB.release_state(db, acq1)

    assert {:ok, tip2_res} = ChainDB.tip(db)
    assert tip2_res == %{point: {b2.slot, b2.hash}, block_no: 2}
    assert :not_found = ChainDB.get_utxo(db, out1)
    assert {:ok, _} = ChainDB.get_utxo(db, out2)
    GenServer.stop(db)
  end

  test "Finding #6 and #8: advances imm_tip_entry and preserves non-zero anchor block_no across restarts" do
    tmp = Path.join(System.tmp_dir!(), "tonic-f6-f8-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    seed_a = :binary.copy(<<0xF1>>, 32)
    seed_b = :binary.copy(<<0xF2>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TestChainHelper.key_addr(seed_b)
    in0 = {:binary.copy(<<0xF3>>, 32), 0}
    init_utxos = %{in0 => TestChainHelper.make_utxo_out(addr_a, 10_000_000)}

    {tx1_id, _, _, _} =
      tx1 = TestChainHelper.build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])

    {tx2_id, _, _, _} =
      tx2 =
      TestChainHelper.build_signed_tx([{tx1_id, 0}], [{addr_a, 9_600_000}], 200_000, [seed_b])

    {tx3_id, _, _, _} =
      tx3 =
      TestChainHelper.build_signed_tx([{tx2_id, 0}], [{addr_b, 9_400_000}], 200_000, [seed_a])

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [tx1])
    b2 = TestChainHelper.build_conway_block(2, 120, b1.hash, [tx2])
    b3 = TestChainHelper.build_conway_block(3, 140, b2.hash, [tx3])
    b4 = TestChainHelper.build_conway_block(4, 160, b3.hash, [])

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db1} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    assert {:ok, :adopted, _} = ChainDB.add_block(db1, b1.raw_wrapped, validate_header: false)
    GenServer.stop(db1)

    {:ok, db2} = ChainDB.start_link(config: cfg)
    assert {:ok, :adopted, _} = ChainDB.add_block(db2, b2.raw_wrapped, validate_header: false)
    GenServer.stop(db2)

    {:ok, db3} = ChainDB.start_link(config: cfg)
    assert {:ok, :adopted, _} = ChainDB.add_block(db3, b3.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db3, b4.raw_wrapped, validate_header: false)
    GenServer.stop(db3)

    {:ok, db4} = ChainDB.start_link(config: cfg)
    {:ok, imm_acq} = ChainDB.acquire_state(db4, :immutable_tip)
    {:ok, imm_point} = ChainDB.query_state(db4, imm_acq, :get_chain_point)
    assert imm_point == {b2.slot, b2.hash}
    :ok = ChainDB.release_state(db4, imm_acq)

    st = :sys.get_state(db4)
    assert List.last(st.chain.history).tip.block_no == 2
    assert {:ok, %{value: %{coin: 9_400_000}}} = ChainDB.get_utxo(db4, {tx3_id, 0})
    GenServer.stop(db4)
  end

  test "Finding #7: adopt_stored_successors chooses deeper descendant branch over earlier sibling child" do
    tmp = Path.join(System.tmp_dir!(), "tonic-f7-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [])
    b2a = TestChainHelper.build_conway_block(2, 120, b1.hash, [])
    b2b = TestChainHelper.build_conway_block(2, 121, b1.hash, [])
    b3b = TestChainHelper.build_conway_block(3, 140, b2b.hash, [])

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, b2a.raw_wrapped, validate_header: false)

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, b2b.raw_wrapped, validate_header: false)

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, b3b.raw_wrapped, validate_header: false)

    assert {:ok, :adopted, final_tip} =
             ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)

    assert final_tip == %{slot: b3b.slot, block_no: 3, hash: b3b.hash}
    GenServer.stop(db)
  end

  test "Finding #11: run_shelley_query returns and filters GetProposals from drep_pulser_ratify snapshot" do
    tmp = Path.join(System.tmp_dir!(), "tonic-f11-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    id1 = {:binary.copy(<<0x11>>, 32), 0}
    id2 = {:binary.copy(<<0x22>>, 32), 1}

    p1 = %{
      id: id1,
      deposit: 10,
      return_account: <<0xE0, 1::224>>,
      action: :info_action,
      anchor: nil,
      proposed_in: 5,
      expires_after: 10
    }

    p2 = %{
      id: id2,
      deposit: 20,
      return_account: <<0xE0, 2::224>>,
      action: :info_action,
      anchor: nil,
      proposed_in: 6,
      expires_after: 11
    }

    ls = %{
      TestChainHelper.base_ledger_state()
      | drep_pulser_ratify: %{
          snapshot: %{proposals: [p1, p2], drep_distr: %{}, drep_state: %{}, pool_distr: %{}},
          ratify_state: nil
        }
    }

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} = ChainDB.start_link(config: cfg, initial_ledger_state: ls)
    {:ok, acq} = ChainDB.acquire_state(db, :volatile_tip)
    assert {:ok, [^p1, ^p2]} = ChainDB.query_state(db, acq, {:shelley, {:get_proposals, []}})
    assert {:ok, [^p2]} = ChainDB.query_state(db, acq, {:shelley, {:get_proposals, [id2]}})
    :ok = ChainDB.release_state(db, acq)
    GenServer.stop(db)
  end

  test "v1 review #1: leadership_check_context omits heavy state and forge_ctx_cache keeps multi-epoch entries",
       %{tmp: tmp} do
    pool_id = :binary.copy(<<0x21>>, 28)
    vrf_hash = :binary.copy(<<0x22>>, 32)

    base_ls = %{
      TestChainHelper.base_ledger_state()
      | pools: %{pool_id => %{vrf_key_hash: vrf_hash, stake: 1_000_000}},
        stake_distr: %{}
    }

    pds = %{
      0 => %{pool_id => %{stake: 1_000_000, total_stake: 2_000_000, vrf_hash: vrf_hash}},
      1 => %{pool_id => %{stake: 1_000_000, total_stake: 2_000_000, vrf_hash: vrf_hash}}
    }

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: base_ls,
        initial_pool_distrs: pds
      )

    {:ok, ctx0} = ChainDB.forging_context(db, 1)
    assert {:ok, light0} = ChainDB.leadership_check_context(db, 1, pool_id)
    assert light0.epoch_nonce == ctx0.praos_state.epoch_nonce
    assert light0.pool_entry == %{stake: 1_000_000, total_stake: 2_000_000, vrf_hash: vrf_hash}
    refute Map.has_key?(light0, :ledger_state)
    refute Map.has_key?(light0, :pool_distrs)

    next_ep_first = Consensus.SlotClock.epoch_first_slot(cfg.clock, 1)
    assert {:ok, _light1} = ChainDB.leadership_check_context(db, next_ep_first, pool_id)
    st = :sys.get_state(db)
    assert map_size(st.forge_ctx_cache) == 2

    GenServer.stop(db)
  end

  test "v1 review #5: throttles imm_tip_entry writes across promotions and catches up gap on reopen",
       %{tmp: tmp} do
    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [])
    b4 = TestChainHelper.build_conway_block(4, 40, b3.hash, [])
    b5 = TestChainHelper.build_conway_block(5, 50, b4.hash, [])
    b6 = TestChainHelper.build_conway_block(6, 60, b5.hash, [])

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        checkpoint_interval: 4,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    for b <- [b1, b2, b3, b4] do
      assert {:ok, :adopted, _} = ChainDB.add_block(db, b.raw_wrapped, validate_header: false)
    end

    st4 = :sys.get_state(db)
    assert st4.imm_tip_entry.tip.hash == b2.hash
    assert st4.imm_blocks_since_persist == 2
    assert {:ok, imm_tip_bin} = TonicNode.StoreAccess.get_extra(st4.store, "node:imm_tip")
    assert :erlang.binary_to_term(imm_tip_bin) == :origin

    assert {:ok, :adopted, _} = ChainDB.add_block(db, b5.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b6.raw_wrapped, validate_header: false)

    st6 = :sys.get_state(db)
    assert st6.imm_tip_entry.tip.hash == b4.hash
    assert st6.imm_blocks_since_persist == 0
    assert {:ok, imm_tip_bin6} = TonicNode.StoreAccess.get_extra(st6.store, "node:imm_tip")
    assert :erlang.binary_to_term(imm_tip_bin6).hash == b4.hash

    GenServer.stop(db)

    {:ok, raw_store} = Storage.LedgerStore.open(Path.join(tmp, "ledger"), k: cfg.k)
    init_ls = %{TestChainHelper.base_ledger_state() | utxo: %{}, snapshots: %{}}

    init_ps = %Consensus.Praos.State{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: :neutral,
      candidate_nonce: :neutral,
      epoch_nonce: :neutral,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    :ok =
      TonicNode.StoreAccess.put_extra_batch(
        raw_store,
        [
          {"node:imm_tip", :erlang.term_to_binary(:origin)},
          {"node:imm_ledger_state", :erlang.term_to_binary(init_ls)},
          {"node:imm_praos_state", :erlang.term_to_binary(init_ps)}
        ],
        sync: true
      )

    :ok = Storage.LedgerStore.close(raw_store)

    {:ok, db2} = ChainDB.start_link(config: cfg)
    {:ok, imm_acq} = ChainDB.acquire_state(db2, :immutable_tip)
    {:ok, imm_point} = ChainDB.query_state(db2, imm_acq, :get_chain_point)
    assert imm_point == {b4.slot, b4.hash}
    assert :sys.get_state(db2).imm_tip_entry.tip.hash == b4.hash
    :ok = ChainDB.release_state(db2, imm_acq)
    GenServer.stop(db2)
  end

  test "v1 review #7: rejects far-future slot before advancing epochs", %{tmp: tmp} do
    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: true, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    far_slot = 5_000_000
    far_blk = TestChainHelper.build_conway_block(1, far_slot, nil, [])

    assert {:error, {:slot_from_far_future, _early_by}} =
             ChainDB.add_block(db, far_blk.raw_wrapped,
               validate_header: true,
               now_ms: cfg.clock.system_start_ms
             )

    assert {:ok, %{point: :origin, block_no: 0}} = ChainDB.tip(db)
    GenServer.stop(db)
  end

  test "v1 review #17: recent_points spaces volatile history exponentially and preserves immutable anchor",
       %{tmp: tmp} do
    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 38, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    blocks =
      Enum.reduce(1..40, [], fn bno, acc ->
        prev_hash =
          case acc do
            [] -> nil
            [prev | _] -> prev.hash
          end

        blk = TestChainHelper.build_conway_block(bno, bno * 10, prev_hash, [])
        assert {:ok, :adopted, _} = ChainDB.add_block(db, blk.raw_wrapped, validate_header: false)
        [blk | acc]
      end)
      |> Enum.reverse()

    b2 = Enum.at(blocks, 1)
    b10 = Enum.at(blocks, 9)
    b40 = List.last(blocks)

    pts = ChainDB.recent_points(db, 16)
    assert length(pts) <= 16
    assert hd(pts) == {b40.slot, b40.hash}
    assert {b2.slot, b2.hash} in pts
    assert Enum.any?(pts, fn {slot, _h} -> slot <= b10.slot and slot > b2.slot end)

    GenServer.stop(db)
  end

  test "ChainDB acquires exclusive data_dir flock and rejects bad-body blocks before writing Volatile",
       %{tmp: tmp} do
    Process.flag(:trap_exit, true)

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    assert {:error, {:data_dir_locked, ^tmp}} =
             ChainDB.start_link(
               config: cfg,
               initial_ledger_state: TestChainHelper.base_ledger_state()
             )

    good = TestChainHelper.build_conway_block(1, 10, nil, [])

    bad_raw =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array,
            [
              {:raw, elem(Network.Point.decode_wrapped_block(good.raw_wrapped), 1).raw_header},
              {:array, [{:uint, 1}]},
              {:array, []},
              {:map, []},
              {:array, []}
            ]}
         ]}
      )

    {:ok, bad_dw} = Network.Point.decode_wrapped_block(bad_raw)
    assert {:error, _} = ChainDB.add_block(db, bad_raw, validate_header: false)
    assert ChainDB.state_summary(db).volatile_count == 0
    assert {:error, _} = Storage.FileLock.acquire(Path.join(tmp, "lock"))

    GenServer.stop(db)
    {:ok, lock_port} = Storage.FileLock.acquire(Path.join(tmp, "lock"))
    Storage.FileLock.release(lock_port)
    _ = bad_dw
  end

  test "caches and advances imm_overlay across post-restart promotions then clears it on catch-up",
       %{tmp: tmp} do
    seed_a = :binary.copy(<<0xE1>>, 32)
    seed_b = :binary.copy(<<0xE2>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TestChainHelper.key_addr(seed_b)

    in0 = {:binary.copy(<<0xE3>>, 32), 0}
    in1 = {:binary.copy(<<0xE4>>, 32), 0}

    init_utxos = %{
      in0 => TestChainHelper.make_utxo_out(addr_a, 10_000_000),
      in1 => TestChainHelper.make_utxo_out(addr_b, 20_000_000)
    }

    {tx1_id, _, _, _} =
      tx1 = TestChainHelper.build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])

    {tx2_id, _, _, _} =
      tx2 =
      TestChainHelper.build_signed_tx([{tx1_id, 0}], [{addr_a, 9_600_000}], 200_000, [seed_b])

    {tx3_id, _, _, _} =
      tx3 =
      TestChainHelper.build_signed_tx([{tx2_id, 0}], [{addr_b, 9_400_000}], 200_000, [seed_a])

    {tx4_id, _, _, _} =
      tx4 =
      TestChainHelper.build_signed_tx([{tx3_id, 0}], [{addr_a, 9_200_000}], 200_000, [seed_b])

    {tx5_id, _, _, _} =
      tx5 =
      TestChainHelper.build_signed_tx(
        [{tx4_id, 0}, in1],
        [{addr_b, 9_000_000}, {addr_a, 19_800_000}],
        400_000,
        [seed_a, seed_b]
      )

    {tx6_id, _, _, _} =
      tx6 =
      TestChainHelper.build_signed_tx([{tx5_id, 0}], [{addr_a, 8_800_000}], 200_000, [seed_b])

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [tx1])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [tx2])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [tx3])
    b4 = TestChainHelper.build_conway_block(4, 40, b3.hash, [tx4])
    b5 = TestChainHelper.build_conway_block(5, 50, b4.hash, [tx5])
    b6 = TestChainHelper.build_conway_block(6, 60, b5.hash, [tx6])

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 3, validate_headers: false, peers: [])

    {:ok, db1} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    for b <- [b1, b2, b3] do
      assert {:ok, :adopted, _} = ChainDB.add_block(db1, b.raw_wrapped, validate_header: false)
    end

    GenServer.stop(db1)

    {:ok, db2} = ChainDB.start_link(config: cfg)

    probe_keys = [
      in0,
      in1,
      {tx1_id, 0},
      {tx2_id, 0},
      {tx3_id, 0},
      {tx4_id, 0},
      {tx5_id, 0},
      {tx5_id, 1},
      {tx6_id, 0}
    ]

    lookup_with_overlay = fn store, snap, ov, tx_in ->
      raw_k = TonicNode.StoreAccess.encode_tx_in_key(tx_in)

      cond do
        Map.has_key?(ov.restored, raw_k) ->
          Ledger.MemPackTxOut.decode(Map.fetch!(ov.restored, raw_k))

        MapSet.member?(ov.deleted, raw_k) ->
          :not_found

        true ->
          TonicNode.StoreAccess.snapshot_get_utxo(store, snap, tx_in)
      end
    end

    assert {:ok, :adopted, _} = ChainDB.add_block(db2, b4.raw_wrapped, validate_header: false)
    st4 = :sys.get_state(db2)
    assert st4.imm_tip_entry.tip.hash == b1.hash
    assert st4.imm_overlay != nil
    assert st4.imm_overlay.store_tip == st4.tip
    assert st4.imm_overlay.imm_tip == st4.imm_tip_entry.tip

    {:ok, read_ov4} = Storage.LedgerStore.read_undo_overlay(st4.store, st4.imm_tip_entry.tip)
    {:ok, snap4} = TonicNode.StoreAccess.acquire_snapshot(st4.store)

    for k <- probe_keys do
      assert lookup_with_overlay.(st4.store, snap4, st4.imm_overlay.overlay, k) ==
               lookup_with_overlay.(st4.store, snap4, read_ov4, k)
    end

    :ok = TonicNode.StoreAccess.release_snapshot(st4.store, snap4)

    assert {:ok, :adopted, _} = ChainDB.add_block(db2, b5.raw_wrapped, validate_header: false)
    st5 = :sys.get_state(db2)
    assert st5.imm_tip_entry.tip.hash == b2.hash
    assert st5.imm_overlay != nil
    assert st5.imm_overlay.store_tip == st5.tip
    assert st5.imm_overlay.imm_tip == st5.imm_tip_entry.tip

    {:ok, read_ov5} = Storage.LedgerStore.read_undo_overlay(st5.store, st5.imm_tip_entry.tip)
    {:ok, snap5} = TonicNode.StoreAccess.acquire_snapshot(st5.store)

    for k <- probe_keys do
      assert lookup_with_overlay.(st5.store, snap5, st5.imm_overlay.overlay, k) ==
               lookup_with_overlay.(st5.store, snap5, read_ov5, k)
    end

    :ok = TonicNode.StoreAccess.release_snapshot(st5.store, snap5)

    {:ok, imm_acq} = ChainDB.acquire_state(db2, :immutable_tip)
    assert {:ok, {b2.slot, b2.hash}} == ChainDB.query_state(db2, imm_acq, :get_chain_point)
    :ok = ChainDB.release_state(db2, imm_acq)

    assert {:ok, :adopted, _} = ChainDB.add_block(db2, b6.raw_wrapped, validate_header: false)
    st6 = :sys.get_state(db2)
    assert st6.imm_tip_entry.tip.hash == b3.hash
    assert st6.imm_overlay == nil

    {:ok, imm_acq6} = ChainDB.acquire_state(db2, :immutable_tip)
    assert {:ok, {b3.slot, b3.hash}} == ChainDB.query_state(db2, imm_acq6, :get_chain_point)
    :ok = ChainDB.release_state(db2, imm_acq6)
    GenServer.stop(db2)
  end

  test "SnapshotUtil.pool_distr_from_snapshot excludes delegations to retired pools from total_stake" do
    p_active = :binary.copy(<<0x11>>, 28)
    p_retired = :binary.copy(<<0x22>>, 28)
    vrf_active = :binary.copy(<<0xAA>>, 32)
    c1 = {0, :binary.copy(<<0x01>>, 28)}
    c2 = {0, :binary.copy(<<0x02>>, 28)}

    snap = %{
      stake: %{c1 => 1_000_000, c2 => 9_000_000},
      delegations: %{c1 => p_active, c2 => p_retired},
      pools: %{p_active => %{vrf: vrf_active, num_delegators: 1}}
    }

    distr = TonicNode.SnapshotUtil.pool_distr_from_snapshot(snap)
    assert Map.keys(distr) == [p_active]
    assert distr[p_active] == %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_active}
  end

  test "recovers truncated immutable tail on restart, reconciles store behind immutable, and stops on lock port loss" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_cdb_crash_rec_#{System.unique_integer([:positive])}")

    backup_ledger = Path.join(tmp, "ledger_origin_backup")
    on_exit(fn -> File.rm_rf!(tmp) end)

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [])
    b4 = TestChainHelper.build_conway_block(4, 40, b3.hash, [])

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db0} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    GenServer.stop(db0)
    File.cp_r!(Path.join(tmp, "ledger"), backup_ledger)

    {:ok, db1} = ChainDB.start_link(config: cfg)

    for b <- [b1, b2, b3, b4] do
      assert {:ok, :adopted, _} = ChainDB.add_block(db1, b.raw_wrapped, validate_header: false)
    end

    assert %{immutable_tip: %{header_hash: h2}, tip: %{hash: h4}} = ChainDB.state_summary(db1)
    assert h2 == b2.hash
    assert h4 == b4.hash
    GenServer.stop(db1)

    chunk_path = Path.join([tmp, "immutable", "00000.chunk"])
    File.write!(chunk_path, <<"truncated-tail-junk">>, [:append])

    {:ok, db2} = ChainDB.start_link(config: cfg)
    assert {:ok, %{point: {40, ^h4}, block_no: 4}} = ChainDB.tip(db2)
    GenServer.stop(db2)

    File.rm_rf!(Path.join(tmp, "ledger"))
    File.cp_r!(backup_ledger, Path.join(tmp, "ledger"))

    {:ok, db3} = ChainDB.start_link(config: cfg)

    assert %{immutable_tip: %{header_hash: ^h2}, tip: %{slot: 20, block_no: 2, hash: ^h2}} =
             ChainDB.state_summary(db3)

    Process.flag(:trap_exit, true)
    ref = Process.monitor(db3)
    %{lock_port: port} = :sys.get_state(db3)
    send(db3, {port, {:exit_status, 1}})
    assert_receive {:DOWN, ^ref, :process, ^db3, {:data_dir_lock_lost, {:exit_status, 1}}}, 1_000
    Storage.FileLock.release(port)
  end

  test "enforces volatile orphan and total caps before persisting non-extending blocks while adopting forward blocks" do
    tmp = Path.join(System.tmp_dir!(), "tonic_cdb_vol_caps_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{},
        max_volatile_orphans: 2,
        max_volatile_blocks: 3
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)

    o1 = TestChainHelper.build_conway_block(10, 100, :binary.copy(<<0xAA>>, 32), [])
    o2 = TestChainHelper.build_conway_block(11, 110, :binary.copy(<<0xBB>>, 32), [])
    o3 = TestChainHelper.build_conway_block(12, 120, :binary.copy(<<0xCC>>, 32), [])

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, o1.raw_wrapped, validate_header: false)

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, o2.raw_wrapped, validate_header: false)

    assert Storage.Volatile.count(:sys.get_state(db).vol) == 3

    assert {:error, :volatile_orphan_limit} =
             ChainDB.add_block(db, o3.raw_wrapped, validate_header: false)

    assert Storage.Volatile.count(:sys.get_state(db).vol) == 3

    f1 = TestChainHelper.build_conway_block(1, 11, nil, [])

    assert {:error, :volatile_capacity_exceeded} =
             ChainDB.add_block(db, f1.raw_wrapped, validate_header: false)

    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)
    assert {:ok, %{block_no: 2}} = ChainDB.tip(db)
    GenServer.stop(db)
  end

  test "pre-validates fork headers before Volatile persistence and falls back to valid sibling leaf",
       %{tmp: tmp} do
    alias Consensus.Praos.HeaderValidator
    alias Consensus.SlotClock
    alias TonicNode.Forge.{BlockBuilder, Credentials}

    cold_seed = :binary.copy(<<71>>, 32)
    vrf_seed = :binary.copy(<<72>>, 32)
    kes_seed = :binary.copy(<<73>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk_608,
          vrf_skey: vrf_sk,
          operational_cert: {hot_vk, 0, 0, ocert_sig},
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 62
      )

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: 1_700_000_000_000,
        security_param: 6,
        active_slot_coeff: {1, 1},
        epoch_size: 100,
        slot_length_ms: 1_000,
        slots_per_kes_period: 100,
        max_kes_evolutions: 62
      )

    era_history = Config.build_era_history(clock)

    ls =
      Ledger.State.new(
        epoch: 0,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {10, 0}},
        pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
        vrf_key_hashes: %{vrf_hash => 1}
      )

    pds = %{0 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}}}

    {:ok, base_cfg} = Config.load(network: :devnet, k: 6, validate_headers: true)
    cfg = %{base_cfg | data_dir: tmp, clock: clock, era_history: era_history, peers: []}

    {:ok, db} =
      ChainDB.start_link(config: cfg, initial_ledger_state: ls, initial_pool_distrs: pds)

    init_ps = :sys.get_state(db).chain.praos_state
    now_ms = 1_700_000_050_000

    forge = fn slot, tip, ps, cur_creds, entries, utxo_fn ->
      {:ok, :leader, vrf_res} =
        Consensus.check_leader(cur_creds.vrf_skey, slot, ps.epoch_nonce, {1, 1}, {1, 1})

      {:ok, built, next_creds} =
        BlockBuilder.build_block(%{
          credentials: cur_creds,
          slot: slot,
          tip: tip,
          vrf_result: vrf_res,
          raw_praos_state: ps,
          ledger_state: ls,
          pool_distrs: pds,
          clock: clock,
          era_history: era_history,
          network_id: 0,
          utxo_lookup: utxo_fn,
          mempool_entries: entries
        })

      {:ok, hdr, _} = Consensus.decode_block_header(built.raw_wrapped)

      {:ok, next_ps, _} =
        Consensus.validate_header(hdr, ps, pds, clock: clock, expected_prev: tip, now_ms: now_ms)

      next_tip = %{slot: slot, block_no: built.block_no, hash: built.header_hash}
      {built, next_tip, next_ps, next_creds}
    end

    {a1, _t_a1, _ps_a1, _c1} = forge.(1, :origin, init_ps, creds, [], fn _ -> :not_found end)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, a1.raw_wrapped, now_ms: now_ms)

    {f1, t_f1, ps_f1, _cf1} = forge.(2, :origin, init_ps, creds, [], fn _ -> :not_found end)

    {:ok,
     %Cbor.Annotated{
       term:
         {:array,
          [era_t, %Cbor.Annotated{term: {:array, [hdr_a, bodies_a, wits_a, aux_a, inv_a]}}]}
     }} = Cbor.decode(f1.raw_wrapped)

    {:ok, %Cbor.Annotated{term: {:array, [hb_a, %Cbor.Annotated{term: {:bytes, sig_bytes}}]}}} =
      Cbor.decode(hdr_a.raw)

    tampered_sig = :binary.copy(<<0>>, byte_size(sig_bytes))
    bad_hdr = Cbor.encode({:array, [{:raw, hb_a.raw}, {:bytes, tampered_sig}]})

    bad_kes_raw =
      Cbor.encode(
        {:array,
         [
           {:raw, era_t.raw},
           {:array,
            [
              {:raw, bad_hdr},
              {:raw, bodies_a.raw},
              {:raw, wits_a.raw},
              {:raw, aux_a.raw},
              {:raw, inv_a.raw}
            ]}
         ]}
      )

    bad_kes_hash = Crypto.blake2b_256(bad_hdr)
    vol_before = Storage.Volatile.count(:sys.get_state(db).vol)
    assert {:error, :invalid_kes_signature} = ChainDB.add_block(db, bad_kes_raw, now_ms: now_ms)
    assert Storage.Volatile.count(:sys.get_state(db).vol) == vol_before
    assert :not_found == Storage.Volatile.get_info(:sys.get_state(db).vol, bad_kes_hash)

    {f2_good, t_f2_good, _ps_f2_good, _} =
      forge.(4, t_f1, ps_f1, creds, [], fn _ -> :not_found end)

    bad_seed = :binary.copy(<<0x91>>, 32)
    {_, _, addr_bad} = TestChainHelper.key_addr(bad_seed)
    {_, _, addr_dest} = TestChainHelper.key_addr(:binary.copy(<<0x92>>, 32))
    in_missing = {:binary.copy(<<0x93>>, 32), 0}

    {_, tx_bad_raw, _, _} =
      TestChainHelper.build_signed_tx([in_missing], [{addr_dest, 4_800_000}], 200_000, [bad_seed])

    {f2_invalid, t_f2_invalid, ps_f2_inv, _} =
      forge.(5, t_f1, ps_f1, creds, [%{raw_tx: tx_bad_raw}], fn
        ^in_missing -> {:ok, TestChainHelper.make_utxo_out(addr_bad, 5_000_000)}
        _ -> :not_found
      end)

    {f3_invalid, _, _, _} =
      forge.(6, t_f2_invalid, ps_f2_inv, creds, [], fn _ -> :not_found end)

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, f2_good.raw_wrapped, validate_header: false, now_ms: now_ms)

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, f2_invalid.raw_wrapped, validate_header: false, now_ms: now_ms)

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, f3_invalid.raw_wrapped, validate_header: false, now_ms: now_ms)

    assert {:ok, :switched_fork, new_tip} =
             ChainDB.add_block(db, f1.raw_wrapped, validate_header: true, now_ms: now_ms)

    assert new_tip == t_f2_good

    {f3_near, _, _, _} = forge.(10, t_f1, ps_f1, creds, [], fn _ -> :not_found end)

    near_now_ms = 1_700_000_000_000 + 9_200

    assert {:error, {:slot_from_near_future, _delay}} =
             ChainDB.add_block(db, f3_near.raw_wrapped, now_ms: near_now_ms)

    GenServer.stop(db)
  end

  test "rebuild_chain_selection keeps contiguous k+1 history when volatile holds more than k blocks" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_cdb_hist_slice_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp) end)

    clock_k4 =
      Consensus.SlotClock.devnet(
        network_magic: 42,
        security_param: 4,
        active_slot_coeff: {1, 1},
        epoch_size: 100,
        slot_length_ms: 1_000
      )

    era_history = Config.build_era_history(clock_k4)
    {:ok, base_cfg4} = Config.load(network: :devnet, k: 4, validate_headers: false, peers: [])
    cfg4 = %{base_cfg4 | data_dir: tmp, clock: clock_k4, era_history: era_history}

    {:ok, db1} =
      ChainDB.start_link(
        config: cfg4,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [])
    b4 = TestChainHelper.build_conway_block(4, 40, b3.hash, [])

    for b <- [b1, b2, b3, b4] do
      assert {:ok, :adopted, _} = ChainDB.add_block(db1, b.raw_wrapped, validate_header: false)
    end

    GenServer.stop(db1)

    clock_k2 = %{clock_k4 | security_param: 2}
    {:ok, base_cfg2} = Config.load(network: :devnet, k: 2, validate_headers: false, peers: [])
    cfg2 = %{base_cfg2 | data_dir: tmp, clock: clock_k2, era_history: era_history}

    {:ok, db2} = ChainDB.start_link(config: cfg2)
    history_hashes = :sys.get_state(db2).chain.history |> Enum.map(& &1.tip.hash)
    assert history_hashes == [b4.hash, b3.hash, b2.hash]
    GenServer.stop(db2)
  end

  test "ChainDB answers Conway GetPoolState, GetDRepStakeDistr, and GetSPOStakeDistr queries" do
    tmp = Path.join(System.tmp_dir!(), "tonic_cdb_conway_q_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    pool1 = :binary.copy(<<0x11>>, 28)
    pool2 = :binary.copy(<<0x22>>, 28)
    vrf1 = :binary.copy(<<0xA1>>, 32)
    vrf2 = :binary.copy(<<0xA2>>, 32)
    cred1 = {0, :binary.copy(<<0xB1>>, 28)}
    cred2 = {0, :binary.copy(<<0xB2>>, 28)}
    drep1 = {0, :binary.copy(<<0xC1>>, 28)}

    ls = %{
      TestChainHelper.base_ledger_state()
      | pools: %{
          pool1 => %{vrf: vrf1, pledge: 100, cost: 340, margin: {1, 20}, owners: [cred1]},
          pool2 => %{vrf: vrf2, pledge: 200, cost: 340, margin: {0, 1}, owners: [cred2]}
        },
        future_pools: %{
          pool2 => %{vrf: vrf2, pledge: 500, cost: 340, margin: {0, 1}, owners: [cred2]}
        },
        retiring: %{pool1 => 10},
        stake_distr: %{cred1 => 1_000_000, cred2 => 2_500_000},
        accounts: %{
          cred1 => %{deposit: 2_000_000, rewards: 500_000, pool: pool1, drep: drep1},
          cred2 => %{deposit: 2_000_000, rewards: 0, pool: pool2, drep: :always_abstain}
        }
    }

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} = ChainDB.start_link(config: cfg, initial_ledger_state: ls)
    {:ok, acq} = ChainDB.acquire_state(db, :volatile_tip)

    assert {:ok, %{pools: p_all, future_pools: fp_all, retiring: ret_all}} =
             ChainDB.query_state(db, acq, {:shelley, {:get_pool_state, nil}})

    assert map_size(p_all) == 2
    assert map_size(fp_all) == 1
    assert ret_all == %{pool1 => 10}

    assert {:ok, %{pools: p_sub, future_pools: %{}, retiring: %{^pool1 => 10}}} =
             ChainDB.query_state(db, acq, {:shelley, {:get_pool_state, [pool1]}})

    assert Map.keys(p_sub) == [pool1]

    assert {:ok, %{^drep1 => 1_500_000, :always_abstain => 2_500_000}} =
             ChainDB.query_state(db, acq, {:shelley, {:get_drep_stake_distr, []}})

    assert {:ok, %{^drep1 => 1_500_000}} =
             ChainDB.query_state(db, acq, {:shelley, {:get_drep_stake_distr, [drep1]}})

    assert {:ok, %{^pool1 => 1_500_000, ^pool2 => 2_500_000}} =
             ChainDB.query_state(db, acq, {:shelley, {:get_spo_stake_distr, []}})

    assert {:ok, %{^pool2 => 2_500_000}} =
             ChainDB.query_state(db, acq, {:shelley, {:get_spo_stake_distr, [pool2]}})

    :ok = ChainDB.release_state(db, acq)
    GenServer.stop(db)
  end

  test "default max_volatile_blocks includes full un-GCd volatile file headroom plus explicit override" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_cdb_vol_cap_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state()
      )

    state = :sys.get_state(db)
    assert state.max_volatile_blocks == state.vol.blocks_per_file + 1_024
    assert state.max_volatile_blocks >= 1_000 + 1_024
    GenServer.stop(db)

    tmp2 =
      Path.join(System.tmp_dir!(), "tonic_cdb_vol_cap2_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp2) end)

    {:ok, cfg2} =
      Config.load(network: :devnet, data_dir: tmp2, k: 2, validate_headers: false, peers: [])

    {:ok, db2} =
      ChainDB.start_link(
        config: cfg2,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        max_volatile_blocks: 42
      )

    assert :sys.get_state(db2).max_volatile_blocks == 42
    GenServer.stop(db2)
  end

  test "startup sweeps expired blocks from sealed mixed volatile files so stalled DB recovers in place" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_cdb_vol_gc_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db1} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{},
        max_volatile_blocks: 4
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [])
    b4 = TestChainHelper.build_conway_block(4, 40, b3.hash, [])

    for blk <- [b1, b2, b3, b4] do
      assert {:ok, :adopted, _} = ChainDB.add_block(db1, blk.raw_wrapped, validate_header: false)
    end

    assert Storage.Volatile.count(:sys.get_state(db1).vol) == 4
    GenServer.stop(db1)

    vol_dir = Path.join(tmp, "volatile")
    {:ok, vol} = Storage.Volatile.open(vol_dir, blocks_per_file: 4)
    o_high = TestChainHelper.build_conway_block(50, 500, :binary.copy(<<0x77>>, 32), [])

    {:ok, vol2, _} =
      Storage.Volatile.put_block(vol, %{
        slot: 500,
        block_no: 50,
        hash: o_high.hash,
        prev_hash: :binary.copy(<<0x77>>, 32),
        bytes: o_high.raw_wrapped
      })

    assert Storage.Volatile.count(vol2) == 5

    {:ok, db2} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{},
        max_volatile_blocks: 4
      )

    assert Storage.Volatile.count(:sys.get_state(db2).vol) == 3

    f4 = TestChainHelper.build_conway_block(4, 41, b3.hash, [])

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db2, f4.raw_wrapped, validate_header: false)

    GenServer.stop(db2)
  end

  test "recovers persisted ledger state missing newly added PParams and State struct fields" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_cdb_legacy_pp_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db1} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db1, b1.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db1, b2.raw_wrapped, validate_header: false)
    GenServer.stop(db1)

    {:ok, store} = Storage.LedgerStore.open(Path.join(tmp, "ledger"), k: 2)
    {:ok, ls_bin} = TonicNode.StoreAccess.get_extra(store, "node:ledger_state")
    ls = :erlang.binary_to_term(ls_bin)

    legacy_pp = Map.drop(ls.pparams, [:extra_entropy, :d, :min_utxo_value, :coins_per_utxo_word])

    legacy_dp = %{
      ratify_state: %{
        enact_state: %{
          committee_present: true,
          committee_members: %{},
          committee_quorum: {1, 1},
          constitution: ls.constitution,
          cur_pparams: legacy_pp,
          prev_pparams: legacy_pp,
          treasury: 0,
          withdrawals: %{},
          roots: ls.proposals_roots
        },
        enacted: [],
        expired: MapSet.new(),
        delayed: false
      }
    }

    legacy_ls =
      ls
      |> Map.drop([:ptrs, :ppup])
      |> Map.put(:pparams, legacy_pp)
      |> Map.put(:prev_pparams, legacy_pp)
      |> Map.put(:drep_pulser_ratify, legacy_dp)

    :ok =
      TonicNode.StoreAccess.put_extra(
        store,
        "node:ledger_state",
        :erlang.term_to_binary(legacy_ls),
        sync: true
      )

    :ok = Storage.LedgerStore.close(store)

    {:ok, db2} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    restored_state = :sys.get_state(db2).ledger_state
    assert restored_state.drep_pulser_ratify.ratify_state.enact_state.cur_pparams.d == {0, 1}
    assert restored_state.drep_pulser_ratify.ratify_state.enact_state.prev_pparams.d == {0, 1}

    b3 = TestChainHelper.build_conway_block(3, 130, b2.hash, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db2, b3.raw_wrapped, validate_header: false)
    assert {:ok, %{block_no: 3}} = ChainDB.tip(db2)
    GenServer.stop(db2)
  end

  test "ChainDB records permanently invalid fork leaves and rejects re-submission or descendants" do
    tmp = Path.join(System.tmp_dir!(), "tonic_cdb_inv_blk_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    seed_a = :binary.copy(<<0xA1>>, 32)
    seed_b = :binary.copy(<<0xB2>>, 32)
    {_, _, addr_a} = TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TestChainHelper.key_addr(seed_b)
    in0 = {:binary.copy(<<1>>, 32), 0}
    in_missing = {:binary.copy(<<99>>, 32), 0}
    utxos = %{in0 => TestChainHelper.make_utxo_out(addr_a, 10_000_000)}

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 5, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: utxos
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2_good = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b2_good.raw_wrapped, validate_header: false)

    tx_ok = TestChainHelper.build_signed_tx([in0], [{addr_b, 9_800_000}], 200_000, [seed_a])

    tx_bad =
      TestChainHelper.build_signed_tx([in_missing], [{addr_b, 9_800_000}], 200_000, [seed_a])

    b2_fork = TestChainHelper.build_conway_block(2, 21, b1.hash, [tx_ok])
    b3_bad = TestChainHelper.build_conway_block(3, 30, b2_fork.hash, [tx_bad])

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db, b2_fork.raw_wrapped, validate_header: false)

    assert {:ok, :fork_invalid_reverted, tip_rev} =
             ChainDB.add_block(db, b3_bad.raw_wrapped, validate_header: false)

    assert tip_rev.hash == b2_good.hash

    assert {:error, :known_invalid_block} =
             ChainDB.add_block(db, b3_bad.raw_wrapped, validate_header: false)

    b4_child = TestChainHelper.build_conway_block(4, 40, b3_bad.hash, [])

    assert {:error, :extends_invalid_block} =
             ChainDB.add_block(db, b4_child.raw_wrapped, validate_header: false)

    b5_grandchild = TestChainHelper.build_conway_block(5, 50, b4_child.hash, [])

    assert {:error, :extends_invalid_block} =
             ChainDB.add_block(db, b5_grandchild.raw_wrapped, validate_header: false)

    GenServer.stop(db)
  end

  test "ChainDB.sync_mempool epoch-ticks ledger_state when tip sits on last slot of epoch" do
    tmp = Path.join(System.tmp_dir!(), "tonic_cdb_mp_tick_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    gen_dir = Path.join(tmp, "gen")
    File.mkdir_p!(gen_dir)

    File.write!(
      Path.join(gen_dir, "shelley-genesis.json"),
      JSON.encode!(%{
        "networkMagic" => 777,
        "networkId" => "Testnet",
        "systemStart" => "2026-01-01T00:00:00Z",
        "activeSlotsCoeff" => 0.5,
        "securityParam" => 2,
        "epochLength" => 100,
        "slotLength" => 1
      })
    )

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        genesis_dir: gen_dir,
        data_dir: Path.join(tmp, "db"),
        validate_headers: false,
        peers: []
      )

    {:ok, db} = ChainDB.start_link(config: cfg)

    {:ok, mp} =
      Mempool.Server.start_link(
        clock: cfg.clock,
        network_id: cfg.network_id,
        era_history: cfg.era_history,
        utxo_lookup: ChainDB.utxo_lookup_fn(db)
      )

    :ok = ChainDB.set_mempool(db, mp)

    b1 = TestChainHelper.build_conway_block(0, 99, nil, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    :ok = ChainDB.sync_mempool(db)
    _ = Mempool.snapshot(mp)

    mp_state = :sys.get_state(mp)
    assert mp_state.slot == 100
    assert mp_state.base_state.epoch == 1
    assert ChainDB.ledger_state(db).epoch == 0

    GenServer.stop(mp)
    GenServer.stop(db)
  end

  test "get_utxo_whole returns more than 10,000 UTxOs without an artificial limit" do
    tmp = Path.join(System.tmp_dir!(), "tonic-whole-utxo-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    {_, _, addr} = TestChainHelper.key_addr(:binary.copy(<<0xC1>>, 32))
    out = TestChainHelper.make_utxo_out(addr, 1_000_000)
    tx_id = :binary.copy(<<0xC2>>, 32)
    init_utxos = Map.new(0..10_049, fn i -> {{tx_id, i}, out} end)

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    {:ok, acq} = ChainDB.acquire_state(db, :volatile_tip)
    assert {:ok, whole} = ChainDB.query_state(db, acq, {:shelley, :get_utxo_whole})
    assert map_size(whole) == 10_050
    :ok = ChainDB.release_state(db, acq)

    GenServer.stop(db)
  end

  test "get_stake_snapshots omits all-zero pools for all-pools query but preserves explicit filter" do
    tmp = Path.join(System.tmp_dir!(), "tonic-snaps-zero-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    active_pid = :binary.copy(<<0xA1>>, 28)
    zero_pid = :binary.copy(<<0xA2>>, 28)
    cred_active = {:key_hash, :binary.copy(<<0xB1>>, 28)}
    cred_zero = {:key_hash, :binary.copy(<<0xB2>>, 28)}

    base = TestChainHelper.base_ledger_state()

    vrf = :binary.copy(<<0xB3>>, 32)

    snap_active = %{
      stake: %{cred_active => 5_000_000, cred_zero => 0},
      delegations: %{cred_active => active_pid, cred_zero => zero_pid},
      pools: %{active_pid => %{vrf: vrf}, zero_pid => %{vrf: vrf}}
    }

    snap_empty = %{stake: %{}, delegations: %{}, pools: %{}}

    ls = %{
      base
      | snapshots: %{mark: snap_active, set: snap_empty, go: snap_empty}
    }

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} = ChainDB.start_link(config: cfg, initial_ledger_state: ls)
    {:ok, acq} = ChainDB.acquire_state(db, :volatile_tip)

    assert {:ok, all_snaps} =
             ChainDB.query_state(db, acq, {:shelley, {:get_stake_snapshots, nil}})

    assert Map.has_key?(all_snaps.pools, active_pid)
    refute Map.has_key?(all_snaps.pools, zero_pid)
    assert all_snaps.pools[active_pid] == %{mark: 5_000_000, set: 0, go: 0}

    assert {:ok, filtered} =
             ChainDB.query_state(db, acq, {:shelley, {:get_stake_snapshots, [zero_pid]}})

    assert filtered.pools == %{zero_pid => %{mark: 0, set: 0, go: 0}}
    :ok = ChainDB.release_state(db, acq)

    GenServer.stop(db)
  end

  test "query_state executes in-GenServer ledger queries and caller-process UTxO snapshot queries cleanly" do
    tmp = Path.join(System.tmp_dir!(), "tonic-query-split-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)
    key = :crypto.strong_rand_bytes(32)
    {_, _, addr} = TestChainHelper.key_addr(:binary.copy(<<0xC3>>, 32))
    out = TestChainHelper.make_utxo_out(addr, 7_500_000)
    init_utxos = %{{key, 0} => out}

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 4, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: init_utxos
      )

    {:ok, acq} = ChainDB.acquire_state(db, :volatile_tip)

    assert {:ok, :origin} = ChainDB.query_state(db, acq, :get_chain_block_no)

    assert {:ok, %{treasury: 0, reserves: 0}} =
             ChainDB.query_state(db, acq, {:shelley, :get_account_state})

    assert {:ok, by_in} =
             ChainDB.query_state(db, acq, {:shelley, {:get_utxo_by_tx_in, [{key, 0}]}})

    assert Map.has_key?(by_in, {key, 0})
    assert {:ok, whole} = ChainDB.query_state(db, acq, {:shelley, :get_utxo_whole})
    assert map_size(whole) == 1
    assert {:error, :unsupported_query} = ChainDB.query_state(db, acq, :unknown_query)

    :ok = ChainDB.release_state(db, acq)
    assert {:error, :not_acquired} = ChainDB.query_state(db, acq, :get_chain_block_no)

    assert {:error, :not_acquired} =
             ChainDB.query_state(db, acq, {:shelley, :get_utxo_whole})

    GenServer.stop(db)
  end

  test "returns :below_immutable_tip for unknown blocks older than immutable_slot", %{tmp: tmp} do
    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 200, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 300, b2.hash, [])
    b4 = TestChainHelper.build_conway_block(4, 400, b3.hash, [])

    {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    {:ok, :adopted, _} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)
    {:ok, :adopted, _} = ChainDB.add_block(db, b3.raw_wrapped, validate_header: false)
    {:ok, :adopted, _} = ChainDB.add_block(db, b4.raw_wrapped, validate_header: false)

    assert ChainDB.immutable_slot(db) >= 100
    old_blk = TestChainHelper.build_conway_block(0, 10, nil, [])

    assert {:error, :below_immutable_tip} =
             ChainDB.add_block(db, old_blk.raw_wrapped, validate_header: false)

    GenServer.stop(db)
  end

  test "preserves volatile block and invalid cache on near_future fork leaf", %{tmp: tmp} do
    alias Consensus.Praos.HeaderValidator
    alias Consensus.SlotClock
    alias TonicNode.Forge.{BlockBuilder, Credentials}

    cold_seed = :binary.copy(<<71>>, 32)
    vrf_seed = :binary.copy(<<72>>, 32)
    kes_seed = :binary.copy(<<73>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    ocert = {hot_vk, 0, 0, ocert_sig}

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk_608,
          vrf_skey: vrf_sk,
          operational_cert: ocert,
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 62
      )

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: 1_700_000_000_000,
        security_param: 6,
        active_slot_coeff: {1, 1},
        epoch_size: 40,
        slot_length_ms: 1_000,
        slots_per_kes_period: 100,
        max_kes_evolutions: 62
      )

    era_history = Config.build_era_history(clock)

    ls =
      Ledger.State.new(
        epoch: 0,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {10, 0}},
        pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
        vrf_key_hashes: %{vrf_hash => 1}
      )

    pds = %{0 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}}}

    forge_seq = fn slots, base_tip, base_ps, base_creds ->
      Enum.reduce(slots, {[], base_tip, base_ps, base_creds}, fn slot,
                                                                 {acc, tip, ps, cur_creds} ->
        {:ok, :leader, vrf_res} =
          Consensus.check_leader(cur_creds.vrf_skey, slot, ps.epoch_nonce, {1, 1}, {1, 1})

        {:ok, built, next_creds} =
          BlockBuilder.build_block(%{
            credentials: cur_creds,
            slot: slot,
            tip: tip,
            vrf_result: vrf_res,
            raw_praos_state: ps,
            ledger_state: ls,
            pool_distrs: pds,
            clock: clock,
            era_history: era_history,
            network_id: 0,
            utxo_lookup: fn _ -> :not_found end,
            mempool_entries: []
          })

        {:ok, hdr, _} = Consensus.decode_block_header(built.raw_wrapped)

        {:ok, next_ps, _} =
          Consensus.validate_header(hdr, ps, pds, clock: clock, expected_prev: tip, now_ms: nil)

        next_tip = %{slot: slot, block_no: built.block_no, hash: built.header_hash}
        {acc ++ [built], next_tip, next_ps, next_creds}
      end)
    end

    {:ok, base_cfg} = Config.load(network: :devnet, k: 6, validate_headers: true)

    cfg = %{
      base_cfg
      | data_dir: Path.join(tmp, "nf_fork"),
        clock: clock,
        era_history: era_history
    }

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: ls,
        initial_pool_distrs: pds
      )

    init_ps = :sys.get_state(db).chain.praos_state
    {[b1], t1, ps1, c1} = forge_seq.([1], :origin, init_ps, creds)
    {[b2a, b3a], _t3a, _ps3a, _c3a} = forge_seq.([2, 4], t1, ps1, c1)
    {[b2b, b3b, b4b, b5b], tip_b_expected, _psb, _cb} = forge_seq.([3, 6, 7, 8], t1, ps1, c1)

    now_early = SlotClock.slot_to_unix_ms(clock, 6)

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db, b1.raw_wrapped, validate_header: true, now_ms: now_early)

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db, b2a.raw_wrapped, validate_header: true, now_ms: now_early)

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db, b3a.raw_wrapped, validate_header: true, now_ms: now_early)

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db, b2b.raw_wrapped, validate_header: true, now_ms: now_early)

    assert {:ok, :stored_non_extending, _} =
             ChainDB.add_block(db, b4b.raw_wrapped, validate_header: false)

    assert {:error, {:slot_from_near_future, 1000}} =
             ChainDB.add_block(db, b3b.raw_wrapped, validate_header: true, now_ms: now_early)

    vol = :sys.get_state(db).vol
    assert {:ok, _, _} = Storage.Volatile.get_block(vol, b3b.header_hash)

    now_later = SlotClock.slot_to_unix_ms(clock, 10)

    assert {:ok, :switched_fork, switched_tip} =
             ChainDB.add_block(db, b5b.raw_wrapped, validate_header: true, now_ms: now_later)

    assert switched_tip == tip_b_expected
    GenServer.stop(db)
  end

  test "after restart reconstructs non-volatile intersection base ledger across epoch boundary fork",
       %{tmp: tmp} do
    alias Consensus.Praos.HeaderValidator
    alias Consensus.SlotClock
    alias TonicNode.Forge.{BlockBuilder, Credentials}

    cold_seed = :binary.copy(<<81>>, 32)
    vrf_seed = :binary.copy(<<82>>, 32)
    kes_seed = :binary.copy(<<83>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    ocert = {hot_vk, 0, 0, ocert_sig}

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk_608,
          vrf_skey: vrf_sk,
          operational_cert: ocert,
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 62
      )

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: 1_700_000_000_000,
        security_param: 8,
        active_slot_coeff: {1, 1},
        epoch_size: 10,
        slot_length_ms: 1_000,
        slots_per_kes_period: 100,
        max_kes_evolutions: 62
      )

    era_history = Config.build_era_history(clock)

    snap = %{
      pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
      stake: %{{0, pool_id} => 1_000_000},
      delegations: %{{0, pool_id} => pool_id}
    }

    ls =
      Ledger.State.new(
        epoch: 0,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {10, 0}},
        accounts: %{{0, pool_id} => %{pool: pool_id, deposit: 0, rewards: 0, drep: nil}},
        stake_distr: %{{0, pool_id} => 1_000_000},
        pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
        vrf_key_hashes: %{vrf_hash => 1},
        snapshots: %{mark: snap, set: snap, go: snap, fee: 0},
        active_slot_coeff: {1, 1},
        slots_per_epoch: 10
      )

    pds = %{
      0 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}},
      1 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}}
    }

    forge_seq = fn slots, base_tip, base_ps, base_creds ->
      Enum.reduce(slots, {[], base_tip, base_ps, base_creds}, fn slot,
                                                                 {acc, tip, ps, cur_creds} ->
        ep = SlotClock.slot_to_epoch(clock, slot)

        nonce =
          if ep > 0 and tip != :origin and SlotClock.slot_to_epoch(clock, tip.slot) < ep do
            ps.epoch_nonce
          else
            ps.epoch_nonce
          end

        {:ok, :leader, vrf_res} =
          Consensus.check_leader(cur_creds.vrf_skey, slot, nonce, {1, 1}, {1, 1})

        {:ok, built, next_creds} =
          BlockBuilder.build_block(%{
            credentials: cur_creds,
            slot: slot,
            tip: tip,
            vrf_result: vrf_res,
            raw_praos_state: ps,
            ledger_state: %{ls | epoch: ep},
            pool_distrs: pds,
            clock: clock,
            era_history: era_history,
            network_id: 0,
            utxo_lookup: fn _ -> :not_found end,
            mempool_entries: []
          })

        {:ok, hdr, _} = Consensus.decode_block_header(built.raw_wrapped)

        {:ok, next_ps, _} =
          Consensus.validate_header(hdr, ps, pds, clock: clock, expected_prev: tip, now_ms: nil)

        next_tip = %{slot: slot, block_no: built.block_no, hash: built.header_hash}
        {acc ++ [built.raw_wrapped], next_tip, next_ps, next_creds}
      end)
    end

    dir_db = Path.join(tmp, "reconstruct_db")
    dir_ref = Path.join(tmp, "reconstruct_ref")
    File.mkdir_p!(dir_db)
    File.mkdir_p!(dir_ref)

    {:ok, base_cfg} = Config.load(network: :devnet, k: 8, validate_headers: true)
    cfg_db = %{base_cfg | data_dir: dir_db, clock: clock, era_history: era_history}
    cfg_ref = %{base_cfg | data_dir: dir_ref, clock: clock, era_history: era_history}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg_db,
        checkpoint_interval: 2,
        initial_ledger_state: ls,
        initial_pool_distrs: pds
      )

    {:ok, ref} =
      ChainDB.start_link(
        config: cfg_ref,
        checkpoint_interval: 2,
        initial_ledger_state: ls,
        initial_pool_distrs: pds
      )

    init_ps = :sys.get_state(db).chain.praos_state
    {[b1], t1, ps1, c1} = forge_seq.([1], :origin, init_ps, creds)
    {[b2a, b3a], _t3a, _ps3a, _c3a} = forge_seq.([2, 3], t1, ps1, c1)
    {[b2b, b3b, b4b], tip_b_expected, ps_b_expected, _cb} = forge_seq.([4, 11, 12], t1, ps1, c1)

    now_ms = SlotClock.slot_to_unix_ms(clock, 15)

    for raw <- [b1, b2a, b3a] do
      assert {:ok, :adopted, _} =
               ChainDB.add_block(db, raw, validate_header: true, now_ms: now_ms)
    end

    GenServer.stop(db)
    {:ok, db2} = ChainDB.start_link(config: cfg_db, checkpoint_interval: 2)
    refute Map.has_key?(:sys.get_state(db2).volatile_ledgers, t1.hash)

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db2, b2b, validate_header: true, now_ms: now_ms)

    assert {:ok, :kept_fork, _} =
             ChainDB.add_block(db2, b3b, validate_header: true, now_ms: now_ms)

    assert {:ok, :switched_fork, switched_tip} =
             ChainDB.add_block(db2, b4b, validate_header: true, now_ms: now_ms)

    assert switched_tip == tip_b_expected

    for raw <- [b1, b2b, b3b, b4b] do
      assert {:ok, :adopted, _} =
               ChainDB.add_block(ref, raw, validate_header: true, now_ms: now_ms)
    end

    assert :sys.get_state(db2).chain.praos_state == ps_b_expected
    assert :sys.get_state(db2).chain.praos_state == :sys.get_state(ref).chain.praos_state

    GenServer.stop(db2)
    GenServer.stop(ref)
  end

  test "adopts same-slot Byron main block stored out-of-order before its epoch EBB", %{
    tmp: tmp
  } do
    {cfg, init_opts, genesis_hash} = byron_chain_setup(tmp)

    {:ok, db} = ChainDB.start_link([{:config, cfg} | init_opts])

    ebb1 = build_byron_ebb(genesis_hash, 1, 1)
    blk1 = build_byron_main(ebb1.hash, 1, 0, 2)

    assert {:ok, :stored_non_extending, :origin} =
             ChainDB.add_block(db, blk1.raw_wrapped, validate_header: false)

    assert {:ok, :adopted, tip_after} =
             ChainDB.add_block(db, ebb1.raw_wrapped, validate_header: false)

    assert tip_after.slot == blk1.slot
    assert tip_after.block_no == 2
    assert tip_after.hash == blk1.hash
    assert {:ok, %{point: {21_600, blk1_hash}, block_no: 2}} = ChainDB.tip(db)
    assert blk1_hash == blk1.hash

    assert {:ok, :duplicate, ^tip_after} =
             ChainDB.add_block(db, blk1.raw_wrapped, validate_header: false)

    assert {:ok, :duplicate, ^tip_after} =
             ChainDB.add_block(
               db,
               %{slot: blk1.slot, hash: blk1.hash, raw_wrapped: blk1.raw_wrapped},
               validate_header: false
             )

    GenServer.stop(db)
  end

  test "recovers stranded same-slot Byron successors in volatile on restart", %{tmp: tmp} do
    {cfg, init_opts, genesis_hash} = byron_chain_setup(tmp)

    {:ok, db1} = ChainDB.start_link([{:config, cfg} | init_opts])

    ebb1 = build_byron_ebb(genesis_hash, 1, 1)
    blk1 = build_byron_main(ebb1.hash, 1, 0, 2)
    blk2 = build_byron_main(blk1.hash, 1, 1, 3)

    assert {:ok, :adopted, tip_ebb} =
             ChainDB.add_block(db1, ebb1.raw_wrapped, validate_header: false)

    assert tip_ebb.hash == ebb1.hash
    GenServer.stop(db1)

    {:ok, vol} = Storage.Volatile.open(Path.join(tmp, "volatile"), recover_corrupt_files: true)

    {:ok, vol, _} =
      Storage.Volatile.put_block(
        vol,
        %{
          slot: blk1.slot,
          block_no: blk1.block_no,
          hash: blk1.hash,
          prev_hash: ebb1.hash,
          bytes: blk1.raw_wrapped
        },
        sync: true
      )

    {:ok, _vol, _} =
      Storage.Volatile.put_block(
        vol,
        %{
          slot: blk2.slot,
          block_no: blk2.block_no,
          hash: blk2.hash,
          prev_hash: blk1.hash,
          bytes: blk2.raw_wrapped
        },
        sync: true
      )

    {:ok, db2} = ChainDB.start_link(config: cfg)

    expected_slot = blk2.slot
    expected_hash = blk2.hash
    assert {:ok, %{point: {^expected_slot, ^expected_hash}, block_no: 3}} = ChainDB.tip(db2)

    assert {:ok, :duplicate, dup_tip} =
             ChainDB.add_block(db2, blk1.raw_wrapped, validate_header: false)

    assert dup_tip.hash == blk2.hash

    GenServer.stop(db2)
  end

  defp byron_chain_setup(tmp) do
    genesis_hash = :binary.copy(<<0xAA>>, 32)
    protocol_magic = 76_482_407_3

    byron_genesis = %{
      genesis_hash: genesis_hash,
      protocol_magic: protocol_magic,
      k: 10,
      epoch_slots: 21_600,
      boot_stakeholders: %{},
      heavy_delegations: %{},
      utxo: %{},
      bvd: %{
        max_header_size: 2_000_000,
        max_block_size: 2_000_000,
        max_tx_size: 4_096,
        max_proposal_size: 700,
        unlock_stake_epoch: 18_446_744_073_709_551_615
      }
    }

    byron_ls = Ledger.Byron.State.from_genesis(byron_genesis)
    byron_pbft = Consensus.Byron.State.from_genesis(byron_genesis)
    base_ls = TestChainHelper.base_ledger_state()

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 10, validate_headers: false)

    init_opts = [
      initial_ledger_state: %{base_ls | era: :byron, epoch: 0},
      initial_byron_state: byron_ls,
      initial_byron_pbft: byron_pbft
    ]

    {cfg, init_opts, genesis_hash}
  end

  defp build_byron_ebb(prev_hash, epoch, difficulty) do
    body_raw = Cbor.encode({:array, []})
    body_proof = Crypto.blake2b_256(body_raw)

    header =
      {:array,
       [
         {:uint, 76_482_407_3},
         {:bytes, prev_hash},
         {:bytes, body_proof},
         {:array, [{:uint, epoch}, {:array, [{:uint, difficulty}]}]},
         {:array, []}
       ]}

    raw_wrapped =
      Cbor.encode({:array, [{:uint, 0}, {:array, [header, {:raw, body_raw}, {:array, []}]}]})

    {:ok, dw} = Network.Point.decode_wrapped_block(raw_wrapped)
    Map.put(dw, :raw_wrapped, raw_wrapped)
  end

  defp build_byron_main(prev_hash, epoch, slot_in_epoch, block_no) do
    empty_list_raw = Cbor.encode({:array, []})
    tx_merkle = Codec.Byron.Block.tx_merkle_root([])
    wit_hash = Crypto.blake2b_256(empty_list_raw)
    dlg_raw = empty_list_raw
    upd_raw = Cbor.encode({:array, [{:array, []}, {:array, []}]})
    ssc_cbor = {:array, [{:uint, 3}, {:tag, 258, {:array, []}}]}
    extra_cbor = {:array, [{:map, []}]}

    header =
      {:array,
       [
         {:uint, 76_482_407_3},
         {:bytes, prev_hash},
         {:array,
          [
            {:array, [{:uint, 0}, {:bytes, tx_merkle}, {:bytes, wit_hash}]},
            {:array, [{:uint, 3}, {:bytes, Crypto.blake2b_256(Cbor.encode(ssc_cbor))}]},
            {:bytes, Crypto.blake2b_256(dlg_raw)},
            {:bytes, Crypto.blake2b_256(upd_raw)}
          ]},
         {:array,
          [
            {:array, [{:uint, epoch}, {:uint, slot_in_epoch}]},
            {:bytes, <<1::512>>},
            {:array, [{:uint, block_no}]},
            {:array,
             [
               {:uint, 2},
               {:array,
                [
                  {:array,
                   [{:uint, 0}, {:bytes, <<1::512>>}, {:bytes, <<2::512>>}, {:bytes, <<3::512>>}]},
                  {:bytes, <<4::512>>}
                ]}
             ]}
          ]},
         {:array,
          [
            {:array, [{:uint, 1}, {:uint, 0}, {:uint, 0}]},
            {:array, [{:text, "cardano-sl"}, {:uint, 1}]},
            {:map, []},
            {:bytes, Crypto.blake2b_256(Cbor.encode(extra_cbor))}
          ]}
       ]}

    body = {:array, [{:raw, empty_list_raw}, ssc_cbor, {:raw, dlg_raw}, {:raw, upd_raw}]}
    raw_wrapped = Cbor.encode({:array, [{:uint, 1}, {:array, [header, body, extra_cbor]}]})
    {:ok, dw} = Network.Point.decode_wrapped_block(raw_wrapped)
    Map.put(dw, :raw_wrapped, raw_wrapped)
  end
end

defmodule TonicNode.ChainDBReadViewTest do
  use ExUnit.Case, async: false

  alias TonicNode.{ChainDB, Config, TestChainHelper}

  test "wait-free immutable_slot, on_active_chain_fast?, and duplicate add_block skips read_view rebuild" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic-cdb-rv-#{System.unique_integer([:positive])}")

    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    b1 = TestChainHelper.build_conway_block(1, 100, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 200, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 300, b2.hash, [])

    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b3.raw_wrapped, validate_header: false)

    imm = ChainDB.immutable_slot(db)
    assert imm >= 100
    assert [{^db, rv}] = :ets.lookup(:tonic_chain_db_read_views, db)
    assert [{:immutable_slot, ^imm}] = :ets.lookup(rv, :immutable_slot)

    assert ChainDB.on_active_chain_fast?(db, b1.hash)
    assert ChainDB.on_active_chain_fast?(db, b2.hash)
    assert ChainDB.on_active_chain_fast?(db, b3.hash)
    refute ChainDB.on_active_chain_fast?(db, :binary.copy(<<0xEE>>, 32))
    refute ChainDB.on_active_chain_fast?(spawn(fn -> :ok end), b1.hash)

    [{:view, %{gen: gen_before}}] = :ets.lookup(rv, :view)

    assert {:ok, :duplicate, _tip} =
             ChainDB.add_block(
               db,
               %{slot: b2.slot, hash: b2.hash, raw_wrapped: <<0>>},
               validate_header: false
             )

    assert {:ok, :duplicate, _tip} =
             ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)

    [{:view, %{gen: gen_after}}] = :ets.lookup(rv, :view)
    assert gen_after == gen_before

    GenServer.stop(db)
  end

  test "chain_update subscribers always observe updated read_view via next_after" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic-cdb-sub-#{System.unique_integer([:positive])}")

    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    parent = self()

    sub =
      spawn_link(fn ->
        :ok = ChainDB.subscribe(db, self())
        send(parent, :subscribed)

        loop = fn self_fn, cursor ->
          receive do
            {:chain_update, tip} ->
              res = ChainDB.next_after(db, cursor, :headers)
              send(parent, {:sub_update, tip, res})

              case res do
                {:roll_forward, _item, next_cursor, _tip} -> self_fn.(self_fn, next_cursor)
                _ -> self_fn.(self_fn, cursor)
              end
          end
        end

        loop.(loop, :origin)
      end)

    assert_receive :subscribed, 5_000

    blocks =
      Enum.reduce(1..20, [], fn idx, acc ->
        prev_hash =
          case acc do
            [] -> nil
            [prev | _] -> prev.hash
          end

        blk = TestChainHelper.build_conway_block(idx, idx * 100, prev_hash, [])
        [blk | acc]
      end)
      |> Enum.reverse()

    for blk <- blocks do
      assert {:ok, :adopted, _tip} =
               ChainDB.add_block(db, blk.raw_wrapped, validate_header: false)

      expected_slot = blk.slot
      expected_hash = blk.hash

      assert_receive {:sub_update, %{point: {^expected_slot, ^expected_hash}},
                      {:roll_forward, _item, {^expected_slot, ^expected_hash},
                       %{point: {^expected_slot, ^expected_hash}}}},
                     5_000
    end

    prev_19 = Enum.at(blocks, 18)
    fork_20 = TestChainHelper.build_conway_block(20, 2_050, prev_19.hash, [])

    assert {:ok, :kept_fork, _tip} =
             ChainDB.add_block(db, fork_20.raw_wrapped, validate_header: false)

    refute_receive {:sub_update, _, _}, 100

    Process.unlink(sub)
    Process.exit(sub, :kill)
    GenServer.stop(db)
  end

  test "strips persisted legacy leios_seen_txs on bootstrap when leios_store is enabled" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic-cdb-leios-strip-#{System.unique_integer([:positive])}")

    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, base_cfg} = Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false)
    cfg = %{base_cfg | leios_params: %{}}

    {:ok, db1} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    assert :ok = GenServer.stop(db1)

    {:ok, store} = Storage.LedgerStore.open(Path.join(tmp, "ledger"))
    {:ok, ls_bin} = TonicNode.StoreAccess.get_extra(store, "node:ledger_state")
    ls = :erlang.binary_to_term(ls_bin)

    bloated_ls = %{
      ls
      | leios_seen_txs: MapSet.new([:crypto.strong_rand_bytes(32), :crypto.strong_rand_bytes(32)])
    }

    :ok =
      TonicNode.StoreAccess.put_extra(
        store,
        "node:ledger_state",
        :erlang.term_to_binary(bloated_ls)
      )

    :ok = Storage.LedgerStore.close(store)

    {:ok, db2} = ChainDB.start_link(config: cfg)
    restored = ChainDB.ledger_state(db2)
    assert restored.leios_seen_txs == MapSet.new()
    assert :ok = GenServer.stop(db2)
  end

  test "candidate sorting uses unrestricted VRF tiebreaker beyond 5 slots while incumbent switch keeps 5-slot rule" do
    alias Consensus.Praos.HeaderValidator
    alias Consensus.SlotClock
    alias TonicNode.Forge.{BlockBuilder, Credentials}

    tmp =
      Path.join(System.tmp_dir!(), "tonic-cdb-vrf-sort-#{System.unique_integer([:positive])}")

    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    cold_seed = :binary.copy(<<41>>, 32)
    vrf_seed = :binary.copy(<<42>>, 32)
    kes_seed = :binary.copy(<<43>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    ocert = {hot_vk, 0, 0, ocert_sig}

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk_608,
          vrf_skey: vrf_sk,
          operational_cert: ocert,
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 62
      )

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: 1_700_000_000_000,
        security_param: 6,
        active_slot_coeff: {1, 1},
        epoch_size: 20,
        slot_length_ms: 1_000,
        slots_per_kes_period: 100,
        max_kes_evolutions: 62
      )

    era_history = Config.build_era_history(clock)

    ls =
      Ledger.State.new(
        epoch: 0,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {10, 0}},
        pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
        vrf_key_hashes: %{vrf_hash => 1}
      )

    pds = %{0 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}}}

    forge_block = fn slot, base_tip, base_ps, base_creds ->
      {:ok, :leader, vrf_res} =
        Consensus.check_leader(base_creds.vrf_skey, slot, base_ps.epoch_nonce, {1, 1}, {1, 1})

      {:ok, built, next_creds} =
        BlockBuilder.build_block(%{
          credentials: base_creds,
          slot: slot,
          tip: base_tip,
          vrf_result: vrf_res,
          raw_praos_state: base_ps,
          ledger_state: ls,
          pool_distrs: pds,
          clock: clock,
          era_history: era_history,
          network_id: 0,
          utxo_lookup: fn _ -> :not_found end,
          mempool_entries: []
        })

      {:ok, hdr, _} = Consensus.decode_block_header(built.raw_wrapped)

      {:ok, next_ps, _} =
        Consensus.validate_header(hdr, base_ps, pds, clock: clock, expected_prev: base_tip, now_ms: nil)

      next_tip = %{slot: slot, block_no: built.block_no, hash: built.header_hash}
      {built, next_tip, next_ps, next_creds}
    end

    cfg_seed = Path.join(tmp, "seed")
    File.mkdir_p!(cfg_seed)
    {:ok, base_cfg} = Config.load(network: :devnet, k: 6, validate_headers: true)
    cfg_seed = %{base_cfg | data_dir: cfg_seed, clock: clock, era_history: era_history}

    {:ok, seed_db} =
      ChainDB.start_link(config: cfg_seed, initial_ledger_state: ls, initial_pool_distrs: pds)

    init_ps = :sys.get_state(seed_db).chain.praos_state
    GenServer.stop(seed_db)

    {b1, t1, ps1, c1} = forge_block.(1, :origin, init_ps, creds)
    {b2, t2, ps2, c2} = forge_block.(2, t1, ps1, c1)
    {b3, t3, _ps3, _c3} = forge_block.(3, t2, ps2, c2)
    {b14, t14, _ps14, _c14} = forge_block.(14, t2, ps2, c2)

    {:ok, hdr3, _} = Consensus.decode_block_header(b3.raw_wrapped)
    {:ok, hdr14, _} = Consensus.decode_block_header(b14.raw_wrapped)
    assert elem(hdr14.body.vrf_result, 0) < elem(hdr3.body.vrf_result, 0)

    now_ms = SlotClock.slot_to_unix_ms(clock, 20)

    for {label, first_child, second_child} <- [{"14_then_3", b14, b3}, {"3_then_14", b3, b14}] do
      dir = Path.join(tmp, label)
      File.mkdir_p!(dir)
      cfg = %{base_cfg | data_dir: dir, clock: clock, era_history: era_history}

      {:ok, db} =
        ChainDB.start_link(config: cfg, initial_ledger_state: ls, initial_pool_distrs: pds)

      assert {:ok, :adopted, ^t1} =
               ChainDB.add_block(db, b1.raw_wrapped, validate_header: true, now_ms: now_ms)

      assert {:ok, :stored_non_extending, ^t1} =
               ChainDB.add_block(db, first_child.raw_wrapped, validate_header: true, now_ms: now_ms)

      assert {:ok, :stored_non_extending, ^t1} =
               ChainDB.add_block(db, second_child.raw_wrapped, validate_header: true, now_ms: now_ms)

      assert {:ok, :adopted, ^t14} =
               ChainDB.add_block(db, b2.raw_wrapped, validate_header: true, now_ms: now_ms)

      assert {:ok, %{block_no: 2, point: {14, t14.hash}}} == ChainDB.tip(db)
      GenServer.stop(db)

      {:ok, reopened} = ChainDB.start_link(config: cfg)
      assert {:ok, %{block_no: 2, point: {14, t14.hash}}} == ChainDB.tip(reopened)
      GenServer.stop(reopened)
    end

    dir_ctrl = Path.join(tmp, "control")
    File.mkdir_p!(dir_ctrl)
    cfg_ctrl = %{base_cfg | data_dir: dir_ctrl, clock: clock, era_history: era_history}

    {:ok, db_ctrl} =
      ChainDB.start_link(config: cfg_ctrl, initial_ledger_state: ls, initial_pool_distrs: pds)

    assert {:ok, :adopted, ^t1} =
             ChainDB.add_block(db_ctrl, b1.raw_wrapped, validate_header: true, now_ms: now_ms)

    assert {:ok, :adopted, ^t2} =
             ChainDB.add_block(db_ctrl, b2.raw_wrapped, validate_header: true, now_ms: now_ms)

    assert {:ok, :adopted, ^t3} =
             ChainDB.add_block(db_ctrl, b3.raw_wrapped, validate_header: true, now_ms: now_ms)

    assert {:ok, :kept_fork, ^t3} =
             ChainDB.add_block(db_ctrl, b14.raw_wrapped, validate_header: true, now_ms: now_ms)

    assert {:ok, %{block_no: 2, point: {3, t3.hash}}} == ChainDB.tip(db_ctrl)
    GenServer.stop(db_ctrl)
  end

  test "rejects wrong-era wrapped block in Conway PV10 without blacklisting its header hash" do
    alias Consensus.Praos.HeaderValidator
    alias Consensus.SlotClock
    alias TonicNode.Forge.{BlockBuilder, Credentials}

    tmp =
      Path.join(System.tmp_dir!(), "tonic-cdb-era-check-#{System.unique_integer([:positive])}")

    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    cold_seed = :binary.copy(<<51>>, 32)
    vrf_seed = :binary.copy(<<52>>, 32)
    kes_seed = :binary.copy(<<53>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    ocert = {hot_vk, 0, 0, ocert_sig}

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk_608,
          vrf_skey: vrf_sk,
          operational_cert: ocert,
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 62
      )

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: 1_700_000_000_000,
        security_param: 6,
        active_slot_coeff: {1, 1},
        epoch_size: 20,
        slot_length_ms: 1_000,
        slots_per_kes_period: 100,
        max_kes_evolutions: 62
      )

    era_history = Config.build_era_history(clock)

    ls =
      Ledger.State.new(
        epoch: 0,
        network_id: 0,
        pparams: %Ledger.PParams{protocol_version: {10, 0}},
        pools: %{pool_id => %{id: pool_id, vrf: vrf_hash}},
        vrf_key_hashes: %{vrf_hash => 1}
      )

    pds = %{0 => %{pool_id => %{stake: 1_000_000, total_stake: 1_000_000, vrf_hash: vrf_hash}}}

    dir_db = Path.join(tmp, "db")
    File.mkdir_p!(dir_db)
    {:ok, base_cfg} = Config.load(network: :devnet, k: 6, validate_headers: true)
    cfg = %{base_cfg | data_dir: dir_db, clock: clock, era_history: era_history}

    {:ok, db} =
      ChainDB.start_link(config: cfg, initial_ledger_state: ls, initial_pool_distrs: pds)

    init_ps = :sys.get_state(db).chain.praos_state
    {:ok, :leader, vrf_res1} = Consensus.check_leader(creds.vrf_skey, 1, init_ps.epoch_nonce, {1, 1}, {1, 1})

    {:ok, built1, creds1} =
      BlockBuilder.build_block(%{
        credentials: creds,
        slot: 1,
        tip: :origin,
        vrf_result: vrf_res1,
        raw_praos_state: init_ps,
        ledger_state: ls,
        pool_distrs: pds,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: fn _ -> :not_found end,
        mempool_entries: []
      })

    {:ok, hdr1, _} = Consensus.decode_block_header(built1.raw_wrapped)
    {:ok, ps1, _} = Consensus.validate_header(hdr1, init_ps, pds, clock: clock, expected_prev: :origin, now_ms: nil)
    tip1 = %{slot: 1, block_no: built1.block_no, hash: built1.header_hash}

    {:ok, :leader, vrf_res2} = Consensus.check_leader(creds1.vrf_skey, 2, ps1.epoch_nonce, {1, 1}, {1, 1})

    {:ok, built2, _creds2} =
      BlockBuilder.build_block(%{
        credentials: creds1,
        slot: 2,
        tip: tip1,
        vrf_result: vrf_res2,
        raw_praos_state: ps1,
        ledger_state: ls,
        pool_distrs: pds,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: fn _ -> :not_found end,
        mempool_entries: []
      })

    {:ok, %Cbor.Annotated{term: {:array, [_era_a, inner_a]}}} = Cbor.decode(built1.raw_wrapped)
    babbage_wrapped1 = Cbor.encode({:array, [{:uint, 6}, {:raw, inner_a.raw}]})
    now_ms = SlotClock.slot_to_unix_ms(clock, 10)

    assert {:error, {:wrong_block_era, :babbage, :conway}} =
             ChainDB.add_block(db, babbage_wrapped1, validate_header: true, now_ms: now_ms)

    assert {:ok, :adopted, ^tip1} =
             ChainDB.add_block(db, built1.raw_wrapped, validate_header: true, now_ms: now_ms)

    {:ok, %Cbor.Annotated{term: {:array, [_era_a2, inner_a2]}}} = Cbor.decode(built2.raw_wrapped)
    babbage_wrapped2 = Cbor.encode({:array, [{:uint, 6}, {:raw, inner_a2.raw}]})

    {:ok, :leader, vrf_res3} = Consensus.check_leader(creds1.vrf_skey, 3, ps1.epoch_nonce, {1, 1}, {1, 1})

    {:ok, built3, _creds3} =
      BlockBuilder.build_block(%{
        credentials: creds1,
        slot: 3,
        tip: tip1,
        vrf_result: vrf_res3,
        raw_praos_state: ps1,
        ledger_state: ls,
        pool_distrs: pds,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: fn _ -> :not_found end,
        mempool_entries: []
      })

    tip3 = %{slot: 3, block_no: built3.block_no, hash: built3.header_hash}

    assert {:ok, :adopted, ^tip3} =
             ChainDB.add_block(db, built3.raw_wrapped, validate_header: true, now_ms: now_ms)

    {:ok, :leader, vrf_res4} = Consensus.check_leader(creds1.vrf_skey, 4, ps1.epoch_nonce, {1, 1}, {1, 1})

    {:ok, built4, _} =
      BlockBuilder.build_block(%{
        credentials: creds1,
        slot: 4,
        tip: tip1,
        vrf_result: vrf_res4,
        raw_praos_state: ps1,
        ledger_state: ls,
        pool_distrs: pds,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: fn _ -> :not_found end,
        mempool_entries: []
      })

    {:ok, %Cbor.Annotated{term: {:array, [_, inner_a4]}}} = Cbor.decode(built4.raw_wrapped)
    babbage_wrapped4 = Cbor.encode({:array, [{:uint, 6}, {:raw, inner_a4.raw}]})
    assert {:error, {:wrong_block_era, :babbage, :conway}} =
             ChainDB.add_block(db, babbage_wrapped4, validate_header: true, now_ms: now_ms)

    assert {:ok, status4, _tip4} =
             ChainDB.add_block(db, built4.raw_wrapped, validate_header: true, now_ms: now_ms)

    assert status4 in [:kept_fork, :switched_fork]

    assert {:error, {:wrong_block_era, :babbage, :conway}} =
             ChainDB.add_block(db, babbage_wrapped2, validate_header: true, now_ms: now_ms)

    GenServer.stop(db)
  end
end
