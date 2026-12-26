defmodule TonicNode.SyncManagerTest do
  use ExUnit.Case, async: true

  import ExUnit.CaptureLog

  alias Consensus.Praos.HeaderValidator
  alias Consensus.SlotClock
  alias TonicNode.{ChainDB, Config, Metrics, SyncManager}
  alias TonicNode.Forge.{BlockBuilder, Credentials}

  setup do
    tmp = Path.join(System.tmp_dir!(), "tonic-sm-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)
    %{tmp: tmp}
  end

  test "delays near-future headers instead of rejecting them and adopts once slot arrives", %{
    tmp: tmp
  } do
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

    now_ms = System.system_time(:millisecond)

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: now_ms - 850,
        security_param: 4,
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

    {:ok, base_cfg} = Config.load(network: :devnet, k: 4, validate_headers: true)
    cfg = %{base_cfg | data_dir: tmp, clock: clock, era_history: era_history, peers: []}

    {:ok, db} =
      ChainDB.start_link(config: cfg, initial_ledger_state: ls, initial_pool_distrs: pds)

    init_ps = :sys.get_state(db).chain.praos_state

    {:ok, :leader, vrf_res} =
      Consensus.check_leader(creds.vrf_skey, 1, init_ps.epoch_nonce, {1, 1}, {1, 1})

    {:ok, built, _} =
      BlockBuilder.build_block(%{
        credentials: creds,
        slot: 1,
        tip: :origin,
        vrf_result: vrf_res,
        raw_praos_state: init_ps,
        ledger_state: ls,
        pool_distrs: pds,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: fn _ -> :not_found end,
        mempool_entries: []
      })

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(config: cfg, chain_db: db, metrics: metrics, validate_header: true)

    peer_info = %{host: "127.0.0.1", port: 39_999}
    fake_peer = spawn(fn -> Process.sleep(5_000) end)

    :sys.replace_state(mgr, fn s ->
      %{s | peers: %{fake_peer => peer_info}, fetch_inflight: MapSet.new([fake_peer])}
    end)

    log =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {1, built.header_hash}, {:ok, [built.raw_wrapped]}}
        )

        wait_until(2_500, fn ->
          match?({:ok, %{block_no: 0, point: {1, _}}}, ChainDB.tip(db)) and
            :sys.get_state(mgr).fetch_inflight == MapSet.new()
        end)
      end)

    refute log =~ "block_rejected"
    assert {:ok, %{block_no: 0, point: {1, hash}}} = ChainDB.tip(db)
    assert hash == built.header_hash
    assert :sys.get_state(mgr).fetch_inflight == MapSet.new()

    Process.exit(fake_peer, :kill)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "F3: backs off exponentially per peer, caches invalid block hashes, resets on adoption, and skips cache for far-future",
       %{tmp: tmp} do
    alias TonicNode.TestChainHelper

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

    now_ms = System.system_time(:millisecond)

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: now_ms - 5_000,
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

    {:ok, base_cfg} = Config.load(network: :devnet, k: 4, validate_headers: true)
    cfg = %{base_cfg | data_dir: tmp, clock: clock, era_history: era_history, peers: []}

    {:ok, db} =
      ChainDB.start_link(config: cfg, initial_ledger_state: ls, initial_pool_distrs: pds)

    init_ps = :sys.get_state(db).chain.praos_state

    {:ok, :leader, vrf_res1} =
      Consensus.check_leader(creds.vrf_skey, 1, init_ps.epoch_nonce, {1, 1}, {1, 1})

    {:ok, valid_b1, _} =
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

    {:ok, :leader, vrf_far} =
      Consensus.check_leader(creds.vrf_skey, 50, init_ps.epoch_nonce, {1, 1}, {1, 1})

    {:ok, far_blk, _} =
      BlockBuilder.build_block(%{
        credentials: creds,
        slot: 50,
        tip: :origin,
        vrf_result: vrf_far,
        raw_praos_state: init_ps,
        ledger_state: ls,
        pool_distrs: pds,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: fn _ -> :not_found end,
        mempool_entries: []
      })

    bad_blk = TestChainHelper.build_conway_block(0, 1, nil, [])

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: true,
        initial_backoff_ms: 50,
        max_backoff_ms: 200
      )

    peer_info = %{host: "127.0.0.1", port: 39_998}
    fake_peer = spawn(fn -> Process.sleep(5_000) end)

    :sys.replace_state(mgr, fn s ->
      %{s | peers: %{fake_peer => peer_info}}
    end)

    log1 =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {1, bad_blk.hash}, {:ok, [bad_blk.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    assert log1 =~ "block_rejected"
    st1 = :sys.get_state(mgr)
    assert Map.get(st1.peer_backoff_ms, peer_info) == 50
    assert MapSet.member?(st1.invalid_hashes, bad_blk.hash)
    assert MapSet.member?(st1.peer_paused, fake_peer)

    wait_until(1_000, fn ->
      not MapSet.member?(:sys.get_state(mgr).peer_paused, fake_peer)
    end)

    st1b = :sys.get_state(mgr)
    refute MapSet.member?(st1b.peer_paused, fake_peer)

    log2 =
      capture_log(fn ->
        send(
          mgr,
          {:network_peer, fake_peer,
           {:roll_forward, %{slot: bad_blk.slot, hash: bad_blk.hash, block_no: 0}, %{block_no: 1}}}
        )

        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {1, bad_blk.hash}, {:ok, [bad_blk.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    refute log2 =~ "block_rejected"
    st2 = :sys.get_state(mgr)
    assert Map.get(st2.peer_backoff_ms, peer_info) == 200
    assert Map.get(st2.pending_by_peer, fake_peer) == nil

    wait_until(2_000, fn ->
      not MapSet.member?(:sys.get_state(mgr).peer_paused, fake_peer)
    end)

    log3 =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {50, far_blk.header_hash},
           {:ok, [far_blk.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    assert log3 =~ "slot_from_far_future"
    refute log3 =~ "block_rejected"
    st3 = :sys.get_state(mgr)
    refute MapSet.member?(st3.invalid_hashes, far_blk.header_hash)

    send(
      mgr,
      {:batch_fetched, fake_peer, :origin, {1, valid_b1.header_hash},
       {:ok, [valid_b1.raw_wrapped]}}
    )

    wait_until(1_000, fn ->
      Map.get(:sys.get_state(mgr).peer_backoff_ms, peer_info) == nil
    end)

    st4 = :sys.get_state(mgr)
    assert Map.get(st4.peer_backoff_ms, peer_info) == nil
    assert {:ok, %{block_no: 0, point: {1, h}}} = ChainDB.tip(db)
    assert h == valid_b1.header_hash

    Process.exit(fake_peer, :kill)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "forces initiator_only: true and peer_sharing: 0 on outbound handshakes in shadow_forge mode",
       %{
         tmp: tmp
       } do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)

    ls = Ledger.State.new(epoch: 0, network_id: 0)
    {:ok, base_cfg} = Config.load(network: :devnet, k: 4, validate_headers: false)

    cfg = %{
      base_cfg
      | data_dir: tmp,
        shadow_forge: true,
        peers: [%{host: "127.0.0.1", port: port}]
    }

    {:ok, db} = ChainDB.start_link(config: cfg, initial_ledger_state: ls)
    {:ok, metrics} = Metrics.start_link([])

    task =
      Task.async(fn ->
        {:ok, sock} = :gen_tcp.accept(listen, 5_000)
        {:ok, pkt} = :gen_tcp.recv(sock, 0, 5_000)
        :gen_tcp.close(sock)
        pkt
      end)

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        shadow_forge: true,
        initiator_only: false
      )

    assert :sys.get_state(mgr).initiator_only == true

    pkt = Task.await(task, 5_000)

    <<_ts::32-big, _dir_proto::16-big, payload_len::16-big, payload::binary-size(payload_len),
      _rest::binary>> = pkt

    {:ok, ann, ""} = Cbor.decode_prefix(payload)
    assert {:ok, {:propose_versions, versions}} = Network.Protocol.Handshake.decode_message(ann)
    assert map_size(versions) > 0

    Enum.each(versions, fn {_v, vd} ->
      assert vd.initiator_only == true
      assert vd.peer_sharing == 0
    end)

    :gen_tcp.close(listen)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "N2/N9: switches multi-batch forks without resync loop, skips caching transient errors, and backs off far-future peers",
       %{tmp: tmp} do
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

    now_ms = System.system_time(:millisecond)

    clock =
      SlotClock.devnet(
        network_magic: 42,
        system_start_ms: now_ms - 40_000,
        security_param: 8,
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

    {:ok, base_cfg} = Config.load(network: :devnet, k: 8, validate_headers: true)
    cfg = %{base_cfg | data_dir: tmp, clock: clock, era_history: era_history, peers: []}

    {:ok, db} =
      ChainDB.start_link(config: cfg, initial_ledger_state: ls, initial_pool_distrs: pds)

    init_ps = :sys.get_state(db).chain.praos_state

    {[a1, a2, a3], _ta3, _psa3, _} = forge_seq.([1, 2, 3], :origin, init_ps, creds)

    {:ok, hdr1, _} = Consensus.decode_block_header(a1.raw_wrapped)

    {:ok, ps1, _} =
      Consensus.validate_header(hdr1, init_ps, pds,
        clock: clock,
        expected_prev: :origin,
        now_ms: nil
      )

    t1 = %{slot: 1, block_no: 0, hash: a1.header_hash}

    {:ok, [b1, b2, b3, b4], _tb4, _psb4, _} =
      forge_seq.([5, 6, 7, 8], t1, ps1, creds)
      |> then(fn res -> {:ok, elem(res, 0), elem(res, 1), elem(res, 2), elem(res, 3)} end)

    now_eval_ms = SlotClock.slot_to_unix_ms(clock, 12)

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db, a1.raw_wrapped, validate_header: true, now_ms: now_eval_ms)

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db, a2.raw_wrapped, validate_header: true, now_ms: now_eval_ms)

    assert {:ok, :adopted, _} =
             ChainDB.add_block(db, a3.raw_wrapped, validate_header: true, now_ms: now_eval_ms)

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: true,
        batch_size: 2,
        initial_backoff_ms: 5_000,
        max_backoff_ms: 20_000,
        max_orphan_batches: 2
      )

    peer_info = %{host: "127.0.0.1", port: 39_997}
    fake_peer = spawn(fn -> Process.sleep(5_000) end)

    :sys.replace_state(mgr, fn s ->
      %{s | peers: %{fake_peer => peer_info}}
    end)

    send(
      mgr,
      {:batch_fetched, fake_peer, {1, a1.header_hash}, {6, b2.header_hash},
       {:ok, [b1.raw_wrapped, b2.raw_wrapped]}}
    )

    st1 = :sys.get_state(mgr)
    refute MapSet.member?(st1.peer_paused, fake_peer)
    assert Map.get(st1.peer_backoff_ms, peer_info) == nil
    assert Map.get(st1.non_extending_batches, fake_peer) == nil

    send(
      mgr,
      {:batch_fetched, fake_peer, {7, b3.header_hash}, {8, b4.header_hash},
       {:ok, [b3.raw_wrapped, b4.raw_wrapped]}}
    )

    st2 = :sys.get_state(mgr)
    refute MapSet.member?(st2.peer_paused, fake_peer)
    assert {:ok, %{point: {8, tip_hash}}} = ChainDB.tip(db)
    assert tip_hash == b4.header_hash

    {[orphan_blk1], _, _, _} =
      forge_seq.([25], %{slot: 20, block_no: 19, hash: :binary.copy(<<0x77>>, 32)}, ps1, creds)

    {[orphan_blk2], _, _, _} =
      forge_seq.([26], %{slot: 21, block_no: 20, hash: :binary.copy(<<0x78>>, 32)}, ps1, creds)

    log_dup =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, {8, b4.header_hash}, {8, b4.header_hash},
           {:ok, [b4.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    refute log_dup =~ "needs_resync"
    st_dup = :sys.get_state(mgr)
    refute MapSet.member?(st_dup.peer_paused, fake_peer)
    assert Map.get(st_dup.non_extending_batches, fake_peer) == nil

    log_orphan1 =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {25, orphan_blk1.header_hash},
           {:ok, [orphan_blk1.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    refute log_orphan1 =~ "needs_resync"
    st3a = :sys.get_state(mgr)
    refute MapSet.member?(st3a.peer_paused, fake_peer)
    assert Map.get(st3a.non_extending_batches, fake_peer) == 1

    log_orphan2 =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {26, orphan_blk2.header_hash},
           {:ok, [orphan_blk2.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    assert log_orphan2 =~ "needs_resync"
    st3 = :sys.get_state(mgr)
    assert MapSet.member?(st3.peer_paused, fake_peer)
    assert Map.get(st3.peer_backoff_ms, peer_info) == 5_000
    assert Map.get(st3.non_extending_batches, fake_peer) == nil

    :sys.replace_state(mgr, fn s ->
      %{s | peer_paused: MapSet.delete(s.peer_paused, fake_peer)}
    end)

    bad_ps = %{ps1 | epoch_nonce: {:nonce, Crypto.blake2b_256(<<"wrong_epoch_nonce">>)}}
    tip_b4 = %{slot: 8, block_no: 4, hash: b4.header_hash}
    {[bad_vrf_blk], _, _, _} = forge_seq.([9], tip_b4, bad_ps, creds)

    log_vrf =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {9, bad_vrf_blk.header_hash},
           {:ok, [bad_vrf_blk.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    assert log_vrf =~ "block_rejected"
    st_vrf = :sys.get_state(mgr)
    refute MapSet.member?(st_vrf.invalid_hashes, bad_vrf_blk.header_hash)

    :sys.replace_state(mgr, fn s ->
      %{s | peer_paused: MapSet.delete(s.peer_paused, fake_peer)}
    end)

    in_bad = {:binary.copy(<<0x88>>, 32), 0}
    bad_seed = :binary.copy(<<0x87>>, 32)
    {_, _, addr_bad} = TonicNode.TestChainHelper.key_addr(bad_seed)
    {_, _, addr_b} = TonicNode.TestChainHelper.key_addr(:binary.copy(<<0x89>>, 32))

    {_, tx_bad_raw, _, _} =
      TonicNode.TestChainHelper.build_signed_tx([in_bad], [{addr_b, 5_000_000}], 200_000, [
        bad_seed
      ])

    tip_b2 = %{slot: 6, block_no: 2, hash: b2.header_hash}
    {_, _, ps_b2, _} = forge_seq.([5, 6], t1, ps1, creds)
    {[c3, c4], tc4, ps_c4, creds_c4} = forge_seq.([13, 14], tip_b2, ps_b2, creds)

    {:ok, :leader, vrf_bad_tx} =
      Consensus.check_leader(creds_c4.vrf_skey, 15, ps_c4.epoch_nonce, {1, 1}, {1, 1})

    {:ok, c5_bad, _} =
      BlockBuilder.build_block(%{
        credentials: creds_c4,
        slot: 15,
        tip: tc4,
        vrf_result: vrf_bad_tx,
        raw_praos_state: ps_c4,
        ledger_state: ls,
        pool_distrs: pds,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: fn
          ^in_bad -> {:ok, TonicNode.TestChainHelper.make_utxo_out(addr_bad, 5_200_000)}
          _ -> :not_found
        end,
        mempool_entries: [%{raw_tx: tx_bad_raw}]
      })

    log_inv_fork =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, {6, b2.header_hash}, {14, c4.header_hash},
           {:ok, [c3.raw_wrapped, c4.raw_wrapped]}}
        )

        send(
          mgr,
          {:batch_fetched, fake_peer, {14, c4.header_hash}, {15, c5_bad.header_hash},
           {:ok, [c5_bad.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    assert log_inv_fork =~ "fork_invalid_reverted"
    assert log_inv_fork =~ "block_rejected"
    st_inv = :sys.get_state(mgr)
    assert MapSet.member?(st_inv.invalid_hashes, c5_bad.header_hash)

    :sys.replace_state(mgr, fn s ->
      %{s | peer_paused: MapSet.delete(s.peer_paused, fake_peer)}
    end)

    {[far_blk], _, _, _} =
      forge_seq.([90], %{slot: 8, block_no: 4, hash: b4.header_hash}, init_ps, creds)

    log_far =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {90, far_blk.header_hash},
           {:ok, [far_blk.raw_wrapped]}}
        )

        _ = :sys.get_state(mgr)
      end)

    assert log_far =~ "slot_from_far_future"
    st4 = :sys.get_state(mgr)
    assert MapSet.member?(st4.peer_paused, fake_peer)
    assert Map.get(st4.peer_backoff_ms, peer_info) >= 10_000
    refute MapSet.member?(st4.invalid_hashes, far_blk.header_hash)

    Process.exit(fake_peer, :kill)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "Finding #13: syncs mempool after partially-advancing batch halts on later error", %{
    tmp: tmp
  } do
    seed_a = :binary.copy(<<0xA7>>, 32)
    seed_b = :binary.copy(<<0xB8>>, 32)
    {_, _, addr_a} = TonicNode.TestChainHelper.key_addr(seed_a)
    {_, _, addr_b} = TonicNode.TestChainHelper.key_addr(seed_b)

    in1 = {:binary.copy(<<0xC9>>, 32), 0}
    init_utxos = %{in1 => TonicNode.TestChainHelper.make_utxo_out(addr_a, 10_000_000)}
    ls = TonicNode.TestChainHelper.base_ledger_state()

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        data_dir: tmp,
        k: 4,
        validate_headers: false,
        peers: []
      )

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: ls,
        initial_utxos: init_utxos
      )

    {:ok, mempool} =
      Mempool.Server.start_link(
        clock: cfg.clock,
        network_id: cfg.network_id,
        era_history: cfg.era_history,
        utxo_lookup: fn tx_in -> ChainDB.get_utxo(db, tx_in) end
      )

    :ok = ChainDB.set_mempool(db, mempool)

    {tx1_id, tx1_raw, _, _} =
      tx1 =
      TonicNode.TestChainHelper.build_signed_tx([in1], [{addr_b, 9_800_000}], 200_000, [seed_a])

    assert {:ok, %Mempool.Entry{tx_id: ^tx1_id}} =
             Mempool.Server.add_tx(mempool, tx1_raw, source: :local)

    assert %{entries: [%{tx_id: ^tx1_id}]} = Mempool.snapshot(mempool)

    b1 = TonicNode.TestChainHelper.build_conway_block(1, 10, nil, [tx1])
    bad_b2 = <<0, 1, 2, 3, 4>>

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        mempool: mempool,
        validate_header: false
      )

    fake_peer = spawn(fn -> Process.sleep(:infinity) end)

    _ =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {10, b1.hash}, {:ok, [b1.raw_wrapped, bad_b2]}}
        )

        _ = :sys.get_state(mgr)
      end)

    assert {:ok, %{point: {10, hash1}, block_no: 1}} = ChainDB.tip(db)
    assert hash1 == b1.hash
    assert %{entries: []} = Mempool.snapshot(mempool)
    Process.exit(fake_peer, :kill)
    GenServer.stop(mgr)
    GenServer.stop(mempool)
    GenServer.stop(db)
  end

  test "advertises peer_sharing: 0 on non-shadow outbound handshakes and extracts %{hash: h} on invalid block maps",
       %{tmp: tmp} do
    {:ok, listen} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(listen)

    ls = Ledger.State.new(epoch: 0, network_id: 0)
    {:ok, base_cfg} = Config.load(network: :devnet, k: 4, validate_headers: false)

    cfg = %{
      base_cfg
      | data_dir: tmp,
        shadow_forge: false,
        peers: [%{host: "127.0.0.1", port: port}]
    }

    {:ok, db} = ChainDB.start_link(config: cfg, initial_ledger_state: ls)
    {:ok, metrics} = Metrics.start_link([])

    task =
      Task.async(fn ->
        {:ok, sock} = :gen_tcp.accept(listen, 5_000)
        {:ok, pkt} = :gen_tcp.recv(sock, 0, 5_000)
        :gen_tcp.close(sock)
        pkt
      end)

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        shadow_forge: false,
        initiator_only: false
      )

    pkt = Task.await(task, 5_000)

    <<_ts::32-big, _dir_proto::16-big, payload_len::16-big, payload::binary-size(payload_len),
      _rest::binary>> = pkt

    {:ok, ann, ""} = Cbor.decode_prefix(payload)
    assert {:ok, {:propose_versions, versions}} = Network.Protocol.Handshake.decode_message(ann)

    Enum.each(versions, fn {_v, vd} ->
      assert vd.peer_sharing == 0
    end)

    bad_hash = :binary.copy(<<0xAB>>, 32)
    fake_peer = spawn(fn -> Process.sleep(:infinity) end)

    err_log =
      capture_log(fn ->
        send(
          mgr,
          {:batch_fetched, fake_peer, :origin, {5, bad_hash},
           {:ok, [%{hash: bad_hash, raw_wrapped: <<0, 1, 2, 3>>}]}}
        )

        _ = :sys.get_state(mgr)
      end)

    assert err_log =~ "block_rejected"
    assert err_log =~ Base.encode16(bad_hash, case: :lower)
    assert MapSet.member?(:sys.get_state(mgr).invalid_hashes, bad_hash)

    Process.exit(fake_peer, :kill)
    :gen_tcp.close(listen)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "does not poison invalid_hashes on transient body hash mismatch errors", %{tmp: tmp} do
    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TonicNode.TestChainHelper.base_ledger_state()
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        initial_backoff_ms: 50,
        max_backoff_ms: 100
      )

    fake_peer = spawn(fn -> Process.sleep(5_000) end)

    :sys.replace_state(mgr, fn s ->
      %{s | peers: %{fake_peer => %{host: "127.0.0.1", port: 39_999}}}
    end)

    good = TonicNode.TestChainHelper.build_conway_block(1, 10, nil, [])
    {:ok, dw} = Network.Point.decode_wrapped_block(good.raw_wrapped)

    tampered =
      Cbor.encode(
        {:array,
         [
           {:uint, 7},
           {:array,
            [
              {:raw, dw.raw_header},
              {:array, [{:uint, 1}]},
              {:array, []},
              {:map, []},
              {:array, []}
            ]}
         ]}
      )

    send(mgr, {:batch_fetched, fake_peer, :origin, {1, good.hash}, {:ok, [tampered]}})
    st = :sys.get_state(mgr)
    refute MapSet.member?(st.invalid_hashes, good.hash)

    Process.exit(fake_peer, :kill)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "trims same-slot mismatched hash on roll_backward, retains invalid_hashes across fork switch, evicts misbehaving peers, and resets stalled peers individually",
       %{tmp: tmp} do
    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TonicNode.TestChainHelper.base_ledger_state()
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        initial_backoff_ms: 40,
        max_backoff_ms: 200,
        max_peer_strikes: 2,
        watchdog_interval_ms: 60_000,
        stall_threshold_ms: 1_000,
        peer_stall_threshold_ms: 40
      )

    peer_info_bad = %{host: "127.0.0.1", port: 39_991}
    peer_info_good = %{host: "127.0.0.1", port: 39_992}
    bad_peer = spawn(fn -> Process.sleep(5_000) end)
    bad_ref = Process.monitor(bad_peer)
    test_pid = self()

    good_peer =
      spawn(fn ->
        loop = fn f ->
          receive do
            msg ->
              send(test_pid, {:good_peer_msg, msg})
              f.(f)
          end
        end

        loop.(loop)
      end)

    now_ms = System.system_time(:millisecond)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{bad_peer => peer_info_bad, good_peer => peer_info_good},
          peer_last_progress_ms: %{bad_peer => now_ms, good_peer => now_ms}
      }
    end)

    h1 = :binary.copy(<<1>>, 32)
    h2_keep = :binary.copy(<<2>>, 32)
    h2_drop = :binary.copy(<<3>>, 32)
    h3 = :binary.copy(<<4>>, 32)

    :sys.replace_state(mgr, fn s ->
      rev = [
        {{30, h3}, 3, 3},
        {{20, h2_drop}, 2, 2},
        {{20, h2_keep}, 2, 2},
        {{10, h1}, 1, 1}
      ]

      %{
        s
        | pending_by_peer: %{good_peer => rev},
          pending_counts: %{good_peer => 4},
          peer_last_progress_ms:
            Map.put(s.peer_last_progress_ms, good_peer, System.monotonic_time(:millisecond))
      }
    end)

    send(mgr, {:network_peer, good_peer, {:roll_backward, {20, h2_keep}, %{block_no: 2}}})
    st_rb = :sys.get_state(mgr)
    assert Enum.map(st_rb.pending_by_peer[good_peer], &elem(&1, 0)) == [{20, h2_keep}, {10, h1}]
    assert st_rb.pending_counts[good_peer] == 2

    tx_err_hash = :binary.copy(<<0xE1>>, 32)
    ctr_err_hash = :binary.copy(<<0xE2>>, 32)

    capture_log(fn ->
      send(
        mgr,
        {:batch_applied, good_peer, {:error, tx_err_hash, {:tx_failed, 0, "BadInputsUTxO"}}}
      )

      _ = :sys.get_state(mgr)

      :sys.replace_state(mgr, fn s ->
        %{s | peer_paused: MapSet.delete(s.peer_paused, good_peer)}
      end)

      send(mgr, {:batch_applied, good_peer, {:error, ctr_err_hash, {:counter_too_small, 0, 1}}})
      _ = :sys.get_state(mgr)
      send(mgr, {:batch_applied, good_peer, {:ok, true, true, true}})
      _ = :sys.get_state(mgr)
    end)

    st_inv = :sys.get_state(mgr)
    assert MapSet.member?(st_inv.invalid_hashes, tx_err_hash)
    assert MapSet.member?(st_inv.invalid_hashes, ctr_err_hash)
    assert st_inv.peer_strikes[good_peer] == nil

    stalled_peer =
      spawn(fn ->
        loop = fn f ->
          receive do
            msg ->
              send(test_pid, {:stalled_peer_msg, msg})
              f.(f)
          end
        end

        loop.(loop)
      end)

    mono_now = System.monotonic_time(:millisecond)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: Map.put(s.peers, stalled_peer, %{host: "127.0.0.1", port: 39_993}),
          fetch_inflight: MapSet.new([stalled_peer]),
          pending_by_peer: Map.delete(s.pending_by_peer, good_peer),
          pending_counts: Map.delete(s.pending_counts, good_peer),
          last_tip_advance_ms: mono_now,
          peer_last_progress_ms: %{
            stalled_peer => mono_now - 200,
            good_peer => mono_now,
            bad_peer => mono_now
          }
      }
    end)

    capture_log(fn ->
      send(mgr, :tip_watchdog)
      _ = :sys.get_state(mgr)
    end)

    assert_receive {:stalled_peer_msg, {:"$gen_cast", :reset_sync}}, 500
    refute_receive {:good_peer_msg, {:"$gen_cast", :reset_sync}}, 50
    refute MapSet.member?(:sys.get_state(mgr).fetch_inflight, stalled_peer)

    :sys.replace_state(mgr, fn s -> %{s | peer_paused: MapSet.delete(s.peer_paused, bad_peer)} end)

    capture_log(fn ->
      send(
        mgr,
        {:batch_applied, bad_peer, {:error, :binary.copy(<<0xF1>>, 32), {:tx_failed, 0, "e1"}}}
      )

      _ = :sys.get_state(mgr)

      :sys.replace_state(mgr, fn s ->
        %{s | peer_paused: MapSet.delete(s.peer_paused, bad_peer)}
      end)

      send(
        mgr,
        {:batch_applied, bad_peer, {:error, :binary.copy(<<0xF2>>, 32), {:tx_failed, 0, "e2"}}}
      )

      _ = :sys.get_state(mgr)
    end)

    assert_receive {:DOWN, ^bad_ref, :process, ^bad_peer, :shutdown}, 1_000
    st_evicted = :sys.get_state(mgr)
    assert Map.get(st_evicted.peer_backoff_ms, peer_info_bad) >= 40

    Process.exit(good_peer, :kill)
    Process.exit(stalled_peer, :kill)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "volatile capacity backpressure triggers delayed resync without rejecting blocks or evicting peers",
       %{tmp: tmp} do
    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TonicNode.TestChainHelper.base_ledger_state(),
        max_volatile_blocks: 0
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        initial_backoff_ms: 500,
        max_backoff_ms: 1_000,
        max_peer_strikes: 1,
        watchdog_interval_ms: 60_000,
        stall_threshold_ms: 60_000
      )

    peer_pid =
      spawn(fn ->
        receive do
          {:stop} -> :ok
        end
      end)

    peer_ref = Process.monitor(peer_pid)

    :sys.replace_state(mgr, fn s ->
      %{s | peers: %{peer_pid => %{host: "127.0.0.1", port: 39_998}}}
    end)

    fork_blk = TonicNode.TestChainHelper.build_conway_block(1, 10, :binary.copy(<<0x55>>, 32), [])

    assert {:error, :volatile_capacity_exceeded} =
             ChainDB.add_block(db, fork_blk.raw_wrapped, validate_header: false)

    capture_log(fn ->
      send(
        mgr,
        {:batch_applied, peer_pid, {:error, fork_blk.hash, :volatile_capacity_exceeded}}
      )

      _ = :sys.get_state(mgr)
    end)

    refute_receive {:DOWN, ^peer_ref, :process, ^peer_pid, _}, 100

    st = :sys.get_state(mgr)
    assert MapSet.member?(st.peer_paused, peer_pid)
    assert Map.get(st.peer_strikes, peer_pid) == nil
    refute MapSet.member?(st.invalid_hashes, fork_blk.hash)
    assert Metrics.snapshot(metrics)[:tonic_blocks_rejected_total] == 0

    send(peer_pid, {:stop})
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "ChainSync backpressure pauses and resumes peer without sync_reset", %{tmp: tmp} do
    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TonicNode.TestChainHelper.base_ledger_state()
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        batch_size: 128,
        watchdog_interval_ms: 60_000,
        stall_threshold_ms: 60_000
      )

    test_pid = self()

    fake_peer =
      spawn(fn ->
        loop = fn f ->
          receive do
            {:stop} ->
              :ok

            other ->
              send(test_pid, {:peer_msg, other})
              f.(f)
          end
        end

        loop.(loop)
      end)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{fake_peer => %{host: "127.0.0.1", port: 39_997}},
          fetch_inflight: MapSet.new([fake_peer])
      }
    end)

    for i <- 1..256 do
      send(
        mgr,
        {:network_peer, fake_peer,
         {:roll_forward, %{slot: i, hash: <<i::256>>, block_no: i}, %{block_no: 1000}}}
      )
    end

    _ = :sys.get_state(mgr)

    assert_receive {:peer_msg, {:"$gen_cast", :pause_sync}}, 500
    refute_receive {:peer_msg, {:"$gen_cast", :reset_sync}}, 50

    st_throttled = :sys.get_state(mgr)
    assert MapSet.member?(st_throttled.sync_throttled, fake_peer)
    refute MapSet.member?(st_throttled.peer_paused, fake_peer)
    assert Map.get(st_throttled.pending_counts, fake_peer) == 256

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | fetch_inflight: MapSet.delete(s.fetch_inflight, fake_peer),
          peers: %{fake_peer => %{host: "127.0.0.1", port: 39_997}}
      }
    end)

    send(mgr, {:batch_applied, fake_peer, {:ok, true, true, false}})
    _ = :sys.get_state(mgr)

    assert_receive {:peer_msg, {:"$gen_cast", :resume_sync}}, 500
    st_resumed = :sys.get_state(mgr)
    refute MapSet.member?(st_resumed.sync_throttled, fake_peer)
    assert Map.get(st_resumed.pending_counts, fake_peer) == 128

    send(fake_peer, {:stop})
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "Genesis mode gates fetches with LoE, disconnects sparser fork via GDD, and unblocks honest fetches",
       %{tmp: tmp} do
    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TonicNode.TestChainHelper.base_ledger_state()
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        genesis_mode: true,
        genesis_tick_ms: 60_000,
        genesis_opts: [sgen_window_slots: 100],
        batch_size: 2
      )

    test_pid = self()

    spawn_peer = fn name ->
      spawn(fn ->
        loop = fn f ->
          receive do
            {:stop} ->
              :ok

            msg ->
              send(test_pid, {name, msg})
              f.(f)
          end
        end

        loop.(loop)
      end)
    end

    honest = spawn_peer.(:honest)
    adv = spawn_peer.(:adv)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            honest => %{host: "127.0.0.1", port: 49_991},
            adv => %{host: "127.0.0.1", port: 49_992}
          },
          fetch_inflight: MapSet.new([honest, adv])
      }
    end)

    h1 = <<1::256>>
    h2 = <<2::256>>
    adv_b3 = <<113::256>>
    adv_b4 = <<114::256>>
    hon_b3 = <<213::256>>
    hon_b4 = <<214::256>>
    hon_b5 = <<215::256>>

    send(
      mgr,
      {:network_peer, honest,
       {:roll_forward, %{slot: 10, block_no: 1, hash: h1, prev_hash: nil}, %{block_no: 10}}}
    )

    send(
      mgr,
      {:network_peer, honest,
       {:roll_forward, %{slot: 20, block_no: 2, hash: h2, prev_hash: h1}, %{block_no: 10}}}
    )

    send(
      mgr,
      {:network_peer, adv,
       {:roll_forward, %{slot: 10, block_no: 1, hash: h1, prev_hash: nil}, %{block_no: 10}}}
    )

    send(
      mgr,
      {:network_peer, adv,
       {:roll_forward, %{slot: 20, block_no: 2, hash: h2, prev_hash: h1}, %{block_no: 10}}}
    )

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | pending_by_peer: %{},
          pending_counts: %{},
          fetch_inflight: MapSet.new()
      }
    end)

    send(
      mgr,
      {:network_peer, adv,
       {:roll_forward, %{slot: 70, block_no: 3, hash: adv_b3, prev_hash: h2}, %{block_no: 10}}}
    )

    send(
      mgr,
      {:network_peer, adv,
       {:roll_forward, %{slot: 120, block_no: 4, hash: adv_b4, prev_hash: adv_b3},
        %{block_no: 10}}}
    )

    send(
      mgr,
      {:network_peer, honest,
       {:roll_forward, %{slot: 40, block_no: 3, hash: hon_b3, prev_hash: h2}, %{block_no: 10}}}
    )

    st_loe = :sys.get_state(mgr)
    assert Consensus.Genesis.diverged?(st_loe.genesis)
    assert Consensus.Genesis.loe_anchor_slot(st_loe.genesis) == 20
    refute MapSet.member?(st_loe.fetch_inflight, honest)
    refute MapSet.member?(st_loe.fetch_inflight, adv)

    send(
      mgr,
      {:network_peer, honest,
       {:roll_forward, %{slot: 80, block_no: 4, hash: hon_b4, prev_hash: hon_b3}, %{block_no: 10}}}
    )

    st_mid = :sys.get_state(mgr)
    assert Map.has_key?(st_mid.peers, adv)
    refute MapSet.member?(st_mid.fetch_inflight, honest)
    assert st_mid.pending_counts[honest] == 2

    send(
      mgr,
      {:network_peer, honest,
       {:roll_forward, %{slot: 120, block_no: 5, hash: hon_b5, prev_hash: hon_b4},
        %{block_no: 10}}}
    )

    wait_until(1_000, fn ->
      not Process.alive?(adv)
    end)

    st_after = :sys.get_state(mgr)
    assert st_after.pending_counts[adv] == nil
    assert MapSet.member?(st_after.fetch_inflight, honest) or st_after.pending_counts[honest] < 3
    assert Map.get(st_after.peer_backoff_ms, %{host: "127.0.0.1", port: 49_992}, 0) > 0

    send(honest, {:stop})
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "prefetch_batch_ebs backfills missing snapshot-anchor eb_announcement", %{tmp: tmp} do
    build_dijkstra_raw = fn block_no, slot, prev_hash, eb_ann, leios_cert ->
      body_cbor =
        {:array,
         [
           {:array, []},
           Codec.Dijkstra.Block.encode_leios_cert(leios_cert),
           {:simple, 22}
         ]}

      body_bin = Cbor.Encoder.encode(body_cbor)

      hb_cbor =
        Codec.Dijkstra.Block.encode_header_body(%{
          block_number: block_no,
          slot: slot,
          prev_hash: prev_hash,
          issuer_vkey: :binary.copy(<<1>>, 32),
          vrf_vkey: :binary.copy(<<2>>, 32),
          vrf_result: {:binary.copy(<<3>>, 64), :binary.copy(<<4>>, 80)},
          block_body_size: byte_size(body_bin),
          block_body_hash: Crypto.blake2b_256(body_bin),
          operational_cert: {:binary.copy(<<5>>, 32), 0, 0, :binary.copy(<<6>>, 64)},
          protocol_version: {12, 0},
          has_leios_cert: leios_cert != nil,
          eb_announcement: eb_ann
        })

      hdr_cbor = {:array, [hb_cbor, {:bytes, :binary.copy(<<7>>, 448)}]}
      hb_bin = Cbor.Encoder.encode(hb_cbor)
      hash = Crypto.blake2b_256(hb_bin <> :binary.copy(<<7>>, 448))
      raw_wrapped = Cbor.Encoder.encode({:array, [{:uint, 8}, {:array, [hdr_cbor, body_cbor]}]})
      {hash, raw_wrapped}
    end

    snap_slot = 59_060
    eb_slot = snap_slot
    eb_raw = Cbor.Encoder.encode({:array, [{:uint, eb_slot}, {:array, []}]})
    eb_hash = Crypto.blake2b_256(eb_raw)

    {snap_hash, snap_raw} =
      build_dijkstra_raw.(100, snap_slot, :binary.copy(<<0>>, 32), {eb_hash, 815}, nil)

    cert = %{bitmap: <<1>>, agg_sig: :binary.copy(<<9>>, 48)}
    {_next_hash, next_raw} = build_dijkstra_raw.(101, 59_065, snap_hash, nil, cert)

    {:ok, cfg} = Config.load(network: :musashi, data_dir: tmp, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TonicNode.TestChainHelper.base_ledger_state()
      )

    :sys.replace_state(db, fn s -> %{s | snapshot_tip: %{slot: snap_slot, hash: snap_hash}} end)
    assert {^snap_slot, ^snap_hash} = ChainDB.initial_cursor(db)
    assert :not_found = ChainDB.get_leios_announcement(db, snap_hash)

    {:ok, metrics} = Metrics.start_link([])
    test_pid = self()

    fake_leios_fetch =
      spawn_link(fn ->
        loop = fn f ->
          receive do
            {:"$gen_call", from, {:fetch_eb, req_pt}} ->
              send(test_pid, {:fetched_eb, req_pt})
              GenServer.reply(from, {:ok, %{refs: [], raw_eb: eb_raw}})
              f.(f)

            _ ->
              f.(f)
          end
        end

        loop.(loop)
      end)

    fake_peer =
      spawn_link(fn ->
        loop = fn f ->
          receive do
            {:"$gen_call", from, {:fetch_range, pt, pt, _timeout}}
            when pt == {snap_slot, snap_hash} ->
              send(test_pid, {:fetched_anchor_block, pt})
              GenServer.reply(from, {:ok, [snap_raw]})
              f.(f)

            {:"$gen_call", from, :leios_fetch_pid} ->
              GenServer.reply(from, {:ok, fake_leios_fetch})
              f.(f)

            _ ->
              f.(f)
          end
        end

        loop.(loop)
      end)

    assert :ok = SyncManager.prefetch_batch_ebs([next_raw], fake_peer, db, metrics)
    assert_receive {:fetched_anchor_block, {^snap_slot, ^snap_hash}}, 500
    assert_receive {:fetched_eb, {^eb_slot, ^eb_hash}}, 500

    assert {:ok, %{slot: ^snap_slot, eb_hash: ^eb_hash, size: 815}} =
             ChainDB.get_leios_announcement(db, snap_hash)

    assert {:ok, %{refs: [], raw_eb: ^eb_raw}} = ChainDB.get_leios_eb(db, eb_hash)

    GenServer.stop(db)
  end

  test "drops dynamic peers and pauses static peers rolling forward below immutable_slot without rejecting",
       %{tmp: tmp} do
    alias TonicNode.TestChainHelper

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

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

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        initial_backoff_ms: 5_000,
        max_backoff_ms: 20_000
      )

    static_peer = spawn(fn -> Process.sleep(10_000) end)
    dyn_peer = spawn(fn -> Process.sleep(10_000) end)
    dyn_ref = Process.monitor(dyn_peer)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            static_peer => %{host: "127.0.0.1", port: 39_101},
            dyn_peer => %{host: "127.0.0.1", port: 39_102}
          },
          dynamic_peers: %{dyn_peer => %{ip: {127, 0, 0, 1}, port: 39_102, source: :ledger}}
      }
    end)

    lag_hdr = %{slot: 0, block_no: 0, hash: :binary.copy(<<9>>, 32), prev_hash: nil}

    log =
      capture_log(fn ->
        send(mgr, {:network_peer, static_peer, {:roll_forward, lag_hdr, %{block_no: 10}}})
        send(mgr, {:network_peer, dyn_peer, {:roll_forward, lag_hdr, %{block_no: 10}}})
        assert_receive {:DOWN, ^dyn_ref, :process, ^dyn_peer, _}, 1_000
      end)

    assert log =~ "peer_behind_immutable_tip"
    refute log =~ "block_rejected"
    assert Metrics.prometheus_text(metrics) =~ "tonic_blocks_rejected_total 0"

    mgr_state = :sys.get_state(mgr)
    assert MapSet.member?(mgr_state.peer_paused, static_peer)
    assert Map.get(mgr_state.pending_counts, static_peer, 0) == 0

    Process.exit(static_peer, :kill)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "tracks pending_oldest_slot across roll_forward, rollback, and LoE-gated batch dispatch",
       %{tmp: tmp} do
    alias TonicNode.TestChainHelper

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        genesis_mode: true,
        batch_size: 2
      )

    peer_loop = fn loop ->
      receive do
        {:"$gen_call", from, _msg} ->
          GenServer.reply(from, {:ok, []})
          loop.(loop)

        :stop ->
          :ok
      end
    end

    p1 = spawn(fn -> peer_loop.(peer_loop) end)
    p2 = spawn(fn -> peer_loop.(peer_loop) end)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            p1 => %{host: "127.0.0.1", port: 39_201},
            p2 => %{host: "127.0.0.1", port: 39_202}
          }
      }
    end)

    h10 = :binary.copy(<<1>>, 32)
    h20 = :binary.copy(<<2>>, 32)
    h30 = :binary.copy(<<3>>, 32)
    h40 = :binary.copy(<<4>>, 32)

    send(
      mgr,
      {:network_peer, p1, {:roll_forward, %{slot: 10, block_no: 1, hash: h10}, %{block_no: 4}}}
    )

    send(
      mgr,
      {:network_peer, p2,
       {:roll_forward, %{slot: 20, block_no: 2, hash: h20, prev_hash: h10}, %{block_no: 4}}}
    )

    send(
      mgr,
      {:network_peer, p2,
       {:roll_forward, %{slot: 30, block_no: 3, hash: h30, prev_hash: h20}, %{block_no: 4}}}
    )

    send(
      mgr,
      {:network_peer, p2,
       {:roll_forward, %{slot: 40, block_no: 4, hash: h40, prev_hash: h30}, %{block_no: 4}}}
    )

    st1 = :sys.get_state(mgr)
    assert st1.pending_oldest_slot[p2] == 20
    assert st1.pending_counts[p2] == 3
    refute MapSet.member?(st1.fetch_inflight, p2)

    send(mgr, {:network_peer, p2, {:roll_backward, {20, h20}, %{block_no: 4}}})
    st2 = :sys.get_state(mgr)
    assert st2.pending_oldest_slot[p2] == 20
    assert st2.pending_counts[p2] == 1

    send(
      mgr,
      {:network_peer, p2,
       {:roll_forward, %{slot: 30, block_no: 3, hash: h30, prev_hash: h20}, %{block_no: 4}}}
    )

    send(
      mgr,
      {:network_peer, p2,
       {:roll_forward, %{slot: 40, block_no: 4, hash: h40, prev_hash: h30}, %{block_no: 4}}}
    )

    send(
      mgr,
      {:network_peer, p1,
       {:roll_forward, %{slot: 25, block_no: 3, hash: h30, prev_hash: h20}, %{block_no: 4}}}
    )

    wait_until(1_000, fn ->
      st = :sys.get_state(mgr)
      st.pending_counts[p2] == 2 and st.pending_oldest_slot[p2] == 30
    end)

    send(p1, :stop)
    send(p2, :stop)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "deduplicates in-flight batch fetches across peers, drains applied headers, and fails over cleanly",
       %{tmp: tmp} do
    alias TonicNode.TestChainHelper

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        genesis_mode: false,
        batch_size: 2
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [])
    b4 = TestChainHelper.build_conway_block(4, 40, b3.hash, [])

    blocks_by_from = %{
      {b1.slot, b1.hash} => {:ok, [b1.raw_wrapped, b2.raw_wrapped]},
      {b3.slot, b3.hash} => {:ok, [b3.raw_wrapped, b4.raw_wrapped]}
    }

    test_pid = self()

    make_peer = fn name ->
      spawn(fn ->
        loop = fn self_fn ->
          receive do
            {:"$gen_call", from, {:fetch_range, from_pt, to_pt, _timeout}} ->
              send(test_pid, {:fetch_called, name, self(), from_pt, to_pt})

              receive do
                {:finish_fetch, mode} ->
                  case mode do
                    :ok ->
                      GenServer.reply(from, Map.fetch!(blocks_by_from, from_pt))

                    :error ->
                      GenServer.reply(from, {:error, :closed})
                  end
              end

              self_fn.(self_fn)

            {:"$gen_cast", _msg} ->
              self_fn.(self_fn)

            :stop ->
              :ok
          end
        end

        loop.(loop)
      end)
    end

    p1 = make_peer.(:p1)
    p2 = make_peer.(:p2)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            p1 => %{host: "127.0.0.1", port: 39_301},
            p2 => %{host: "127.0.0.1", port: 39_302}
          }
      }
    end)

    for peer <- [p1, p2] do
      send(
        mgr,
        {:network_peer, peer,
         {:roll_forward, %{slot: b1.slot, block_no: 1, hash: b1.hash, prev_hash: nil},
          %{block_no: 4}}}
      )

      send(
        mgr,
        {:network_peer, peer,
         {:roll_forward, %{slot: b2.slot, block_no: 2, hash: b2.hash, prev_hash: b1.hash},
          %{block_no: 4}}}
      )
    end

    assert_receive {:fetch_called, :p1, ^p1, {10, _}, {20, _}}, 1_000
    refute_receive {:fetch_called, :p2, ^p2, _, _}, 100

    st1 = :sys.get_state(mgr)
    assert MapSet.member?(st1.fetching_hashes, b1.hash)
    assert MapSet.member?(st1.fetching_hashes, b2.hash)
    assert MapSet.member?(st1.fetch_inflight, p1)
    refute MapSet.member?(st1.fetch_inflight, p2)

    send(p1, {:finish_fetch, :ok})

    wait_until(15_000, fn ->
      st = :sys.get_state(mgr)

      ChainDB.tip(db) == {:ok, %{point: {b2.slot, b2.hash}, block_no: 2}} and
        not MapSet.member?(st.fetching_hashes, b1.hash) and
        Map.get(st.pending_counts, p2, 0) == 0
    end)

    refute_receive {:fetch_called, :p2, ^p2, _, _}, 50

    for peer <- [p1, p2] do
      send(
        mgr,
        {:network_peer, peer,
         {:roll_forward, %{slot: b3.slot, block_no: 3, hash: b3.hash, prev_hash: b2.hash},
          %{block_no: 4}}}
      )

      send(
        mgr,
        {:network_peer, peer,
         {:roll_forward, %{slot: b4.slot, block_no: 4, hash: b4.hash, prev_hash: b3.hash},
          %{block_no: 4}}}
      )
    end

    assert_receive {:fetch_called, :p1, ^p1, {30, _}, {40, _}}, 1_000
    refute_receive {:fetch_called, :p2, ^p2, _, _}, 100

    send(mgr, {:network_peer, p1, {:disconnected, :closed}})

    assert_receive {:fetch_called, :p2, ^p2, {30, _}, {40, _}}, 1_000
    send(p2, {:finish_fetch, :ok})

    wait_until(15_000, fn ->
      ChainDB.tip(db) == {:ok, %{point: {b4.slot, b4.hash}, block_no: 4}}
    end)

    send(p1, {:finish_fetch, :error})
    send(p1, :stop)
    send(p2, :stop)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "maybe_unthrottle_peer uses dynamic low_water when Genesis is diverged", %{tmp: tmp} do
    alias TonicNode.TestChainHelper

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        genesis_mode: true,
        genesis_opts: [sgen_window_slots: 129_600],
        batch_size: 2
      )

    test_pid = self()

    make_peer = fn name ->
      spawn(fn ->
        loop = fn self_fn ->
          receive do
            {:"$gen_cast", msg} ->
              send(test_pid, {:cast, name, msg})
              self_fn.(self_fn)

            {:"$gen_call", from, _msg} ->
              GenServer.reply(from, {:ok, []})
              self_fn.(self_fn)

            :stop ->
              :ok
          end
        end

        loop.(loop)
      end)
    end

    p1 = make_peer.(:p1)
    p2 = make_peer.(:p2)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            p1 => %{host: "127.0.0.1", port: 39_401},
            p2 => %{host: "127.0.0.1", port: 39_402}
          }
      }
    end)

    h1 = :binary.copy(<<11>>, 32)
    h2a = :binary.copy(<<12>>, 32)
    h2b = :binary.copy(<<22>>, 32)

    send(
      mgr,
      {:network_peer, p1, {:roll_forward, %{slot: 10, block_no: 1, hash: h1}, %{block_no: 2}}}
    )

    send(
      mgr,
      {:network_peer, p2, {:roll_forward, %{slot: 10, block_no: 1, hash: h1}, %{block_no: 2}}}
    )

    send(
      mgr,
      {:network_peer, p1,
       {:roll_forward, %{slot: 20, block_no: 2, hash: h2a, prev_hash: h1}, %{block_no: 2}}}
    )

    send(
      mgr,
      {:network_peer, p2,
       {:roll_forward, %{slot: 25, block_no: 2, hash: h2b, prev_hash: h1}, %{block_no: 2}}}
    )

    wait_until(1_000, fn ->
      st = :sys.get_state(mgr)
      Consensus.Genesis.diverged?(st.genesis)
    end)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | sync_throttled: MapSet.put(s.sync_throttled, p1),
          pending_by_peer: Map.put(s.pending_by_peer, p1, []),
          pending_counts: Map.put(s.pending_counts, p1, 300),
          pending_oldest_slot: Map.delete(s.pending_oldest_slot, p1)
      }
    end)

    send(mgr, {:network_peer, p1, {:at_tip, %{block_no: 2}}})

    assert_receive {:cast, :p1, :resume_sync}, 1_000

    wait_until(1_000, fn ->
      st = :sys.get_state(mgr)
      not MapSet.member?(st.sync_throttled, p1)
    end)

    send(p1, :stop)
    send(p2, :stop)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "stalled peer reset preserves other peers inflight, ignores stale batch refs, and ref-counts fetching hashes",
       %{tmp: tmp} do
    alias TonicNode.TestChainHelper

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        genesis_mode: false,
        batch_size: 2,
        peer_stall_threshold_ms: 50,
        stall_check_interval_ms: 60_000
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    test_pid = self()

    make_peer = fn name ->
      spawn(fn ->
        loop = fn self_fn, pending_from ->
          receive do
            {:"$gen_call", from, {:fetch_range, from_pt, to_pt, _timeout}} ->
              send(test_pid, {:fetch_called, name, self(), from_pt, to_pt})
              self_fn.(self_fn, from)

            {:finish_fetch, res} ->
              if pending_from != nil, do: GenServer.reply(pending_from, res)
              self_fn.(self_fn, nil)

            {:"$gen_cast", msg} ->
              send(test_pid, {:cast, name, msg})
              self_fn.(self_fn, pending_from)

            :stop ->
              :ok
          end
        end

        loop.(loop, nil)
      end)
    end

    p1 = make_peer.(:p1)
    p2 = make_peer.(:p2)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            p1 => %{host: "127.0.0.1", port: 39_501},
            p2 => %{host: "127.0.0.1", port: 39_502}
          }
      }
    end)

    send(
      mgr,
      {:network_peer, p1,
       {:roll_forward, %{slot: b1.slot, block_no: 1, hash: b1.hash, prev_hash: nil},
        %{block_no: 2}}}
    )

    assert_receive {:fetch_called, :p1, ^p1, {10, _}, {10, _}}, 1_000

    send(
      mgr,
      {:network_peer, p2,
       {:roll_forward, %{slot: b2.slot, block_no: 2, hash: b2.hash, prev_hash: b1.hash},
        %{block_no: 2}}}
    )

    assert_receive {:fetch_called, :p2, ^p2, {20, _}, {20, _}}, 1_000

    now_ms = System.monotonic_time(:millisecond)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | last_observed_tip: elem(ChainDB.tip(db), 1),
          peer_last_progress_ms: %{p1 => now_ms - 500, p2 => now_ms},
          fetching_hash_counts: %{b1.hash => 2, b2.hash => 1},
          fetching_by_peer: %{p1 => [b1.hash], p2 => [b1.hash, b2.hash]},
          fetching_hashes: MapSet.new([b1.hash, b2.hash])
      }
    end)

    stale_ref = make_ref()
    send(mgr, :tip_watchdog)
    assert_receive {:cast, :p1, :reset_sync}, 1_000
    refute_receive {:cast, :p2, :reset_sync}, 50

    st_after_stall = :sys.get_state(mgr)
    refute MapSet.member?(st_after_stall.fetch_inflight, p1)
    assert MapSet.member?(st_after_stall.fetch_inflight, p2)
    assert MapSet.member?(st_after_stall.fetching_hashes, b1.hash)
    assert MapSet.member?(st_after_stall.fetching_hashes, b2.hash)

    send(mgr, {:batch_applied_ref, stale_ref, p1, {:ok, 1, {:error, :stale}}})
    send(p2, {:finish_fetch, {:ok, [b2.raw_wrapped]}})
    send(p1, {:finish_fetch, {:ok, [b1.raw_wrapped]}})

    wait_until(1_000, fn ->
      st = :sys.get_state(mgr)
      not MapSet.member?(st.fetch_inflight, p2) and st.fetching_hash_counts == %{}
    end)

    send(p1, :stop)
    send(p2, :stop)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "static disconnect clears stale pending and zombie messages do not re-add disconnected peers to Genesis",
       %{tmp: tmp} do
    alias TonicNode.TestChainHelper

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        genesis_mode: true,
        batch_size: 2
      )

    p1 = spawn(fn -> Process.sleep(10_000) end)
    zombie = spawn(fn -> Process.sleep(10_000) end)
    p2 = spawn(fn -> Process.sleep(10_000) end)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            p1 => %{host: "127.0.0.1", port: 39_601},
            p2 => %{host: "127.0.0.1", port: 39_602}
          },
          pending_by_peer: %{p1 => [{10, <<1::256>>, 1, nil}]},
          pending_counts: %{p1 => 1},
          pending_oldest_slot: %{p1 => 10}
      }
    end)

    send(mgr, {:network_peer, p1, {:disconnected, :closed}})

    send(
      mgr,
      {:network_peer, zombie,
       {:connected, %{version: 15, tip: %{slot: 10, block_no: 1, hash: <<2::256>>}}}}
    )

    send(
      mgr,
      {:network_peer, zombie,
       {:roll_forward, %{slot: 10, block_no: 1, hash: <<2::256>>, prev_hash: nil}, %{block_no: 1}}}
    )

    wait_until(1_000, fn ->
      st = :sys.get_state(mgr)
      Map.get(st.pending_counts, p1, 0) == 0 and not Map.has_key?(st.genesis.peer_tips, zombie)
    end)

    st = :sys.get_state(mgr)
    refute Map.has_key?(st.pending_by_peer, p1)
    refute Map.has_key?(st.pending_oldest_slot, p1)
    refute Map.has_key?(st.genesis.peer_tips, zombie)

    Process.exit(p1, :kill)
    Process.exit(zombie, :kill)
    Process.exit(p2, :kill)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "genesis_mode false dispatches ready peer after peer behind immutable tip triggers delayed resync",
       %{tmp: tmp} do
    alias TonicNode.TestChainHelper

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 1, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    b2 = TestChainHelper.build_conway_block(2, 20, b1.hash, [])
    b3 = TestChainHelper.build_conway_block(3, 30, b2.hash, [])
    b4 = TestChainHelper.build_conway_block(4, 40, b3.hash, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b2.raw_wrapped, validate_header: false)
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b3.raw_wrapped, validate_header: false)
    assert ChainDB.immutable_slot(db) >= 10

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        genesis_mode: false,
        batch_size: 2
      )

    test_pid = self()

    make_peer = fn name ->
      spawn(fn ->
        loop = fn self_fn ->
          receive do
            {:"$gen_call", from, {:fetch_range, from_pt, to_pt, _timeout}} ->
              send(test_pid, {:fetch_called, name, from_pt, to_pt})
              GenServer.reply(from, {:ok, [b4.raw_wrapped]})
              self_fn.(self_fn)

            {:"$gen_cast", _msg} ->
              self_fn.(self_fn)

            :stop ->
              :ok
          end
        end

        loop.(loop)
      end)
    end

    p_behind = make_peer.(:behind)
    p_good = make_peer.(:good)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            p_behind => %{host: "127.0.0.1", port: 39_701},
            p_good => %{host: "127.0.0.1", port: 39_702}
          },
          fetch_inflight: MapSet.new([p_behind]),
          fetching_hashes: MapSet.new([b4.hash]),
          fetching_hash_counts: %{b4.hash => 1},
          fetching_by_peer: %{p_behind => [b4.hash]}
      }
    end)

    send(
      mgr,
      {:network_peer, p_good,
       {:roll_forward, %{slot: 40, block_no: 4, hash: b4.hash, prev_hash: b3.hash},
        %{block_no: 4}}}
    )

    refute_receive {:fetch_called, :good, _, _}, 50

    send(
      mgr,
      {:network_peer, p_behind,
       {:roll_forward, %{slot: 1, block_no: 1, hash: <<88::256>>, prev_hash: nil}, %{block_no: 1}}}
    )

    assert_receive {:fetch_called, :good, {40, _}, {40, _}}, 1_000

    wait_until(1_000, fn ->
      ChainDB.tip(db) == {:ok, %{point: {b4.slot, b4.hash}, block_no: 4}}
    end)

    send(p_behind, :stop)
    send(p_good, :stop)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "static peer disconnecting mid-fetch clears fetch_inflight and resumes after reconnect",
       %{tmp: tmp} do
    alias TonicNode.TestChainHelper

    {:ok, cfg} =
      Config.load(network: :devnet, data_dir: tmp, k: 2, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: TestChainHelper.base_ledger_state(),
        initial_utxos: %{}
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        genesis_mode: false,
        batch_size: 2
      )

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    test_pid = self()

    p1 =
      spawn(fn ->
        loop = fn self_fn ->
          receive do
            {:"$gen_call", from, {:fetch_range, from_pt, to_pt, _timeout}} ->
              send(test_pid, {:fetch_called, from_pt, to_pt, from})

              receive do
                {:reply_fetch, res} -> GenServer.reply(from, res)
              end

              self_fn.(self_fn)

            {:"$gen_cast", _msg} ->
              self_fn.(self_fn)

            :stop ->
              :ok
          end
        end

        loop.(loop)
      end)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{p1 => %{host: "127.0.0.1", port: 39_501}},
          peer_paused: MapSet.put(s.peer_paused, p1)
      }
    end)

    send(mgr, {:network_peer, p1, {:connected, %{version: 15, tip: %{block_no: 1}}}})

    send(
      mgr,
      {:network_peer, p1,
       {:roll_forward, %{slot: b1.slot, block_no: 1, hash: b1.hash, prev_hash: nil},
        %{block_no: 1}}}
    )

    assert_receive {:fetch_called, {10, _}, {10, _}, _from1}, 1_000
    assert MapSet.member?(:sys.get_state(mgr).fetch_inflight, p1)

    send(mgr, {:network_peer, p1, {:disconnected, :shutdown}})

    wait_until(1_000, fn ->
      st = :sys.get_state(mgr)
      not MapSet.member?(st.fetch_inflight, p1) and not MapSet.member?(st.peer_paused, p1)
    end)

    send(p1, {:reply_fetch, {:error, :closed}})
    send(mgr, {:network_peer, p1, {:connected, %{version: 15, tip: %{block_no: 1}}}})

    send(
      mgr,
      {:network_peer, p1,
       {:roll_forward, %{slot: b1.slot, block_no: 1, hash: b1.hash, prev_hash: nil},
        %{block_no: 1}}}
    )

    assert_receive {:fetch_called, {10, _}, {10, _}, _from2}, 1_000
    send(p1, {:reply_fetch, {:ok, [b1.raw_wrapped]}})

    wait_until(2_000, fn ->
      ChainDB.tip(db) == {:ok, %{point: {b1.slot, b1.hash}, block_no: 1}}
    end)

    send(p1, :stop)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  test "SyncManager routes LeiosNotify EB/tx offers to the offering peer and deduplicates inflight fetches",
       %{tmp: tmp} do
    {:ok, cfg} = Config.load(network: :devnet, data_dir: tmp, validate_headers: false, peers: [])

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: %{TonicNode.TestChainHelper.base_ledger_state() | era: :dijkstra}
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, mgr} =
      SyncManager.start_link(
        config: cfg,
        chain_db: db,
        metrics: metrics,
        validate_header: false,
        watchdog_interval_ms: 60_000,
        stall_threshold_ms: 60_000
      )

    test_pid = self()
    raw_tx = <<0x84, 0xA0, 0x80, 0xF5, 0xF6>>
    {:ok, tx_hash} = Network.Protocol.LeiosFetch.tx_hash(raw_tx)
    refs = [{tx_hash, byte_size(raw_tx)}]
    raw_eb = Network.Protocol.LeiosFetch.canonical_eb_encode(refs)
    eb_hash = Crypto.blake2b_256(raw_eb)
    pt = {100, eb_hash}

    spawn_mock_leios_peer = fn label ->
      lf_pid =
        spawn(fn ->
          loop = fn f ->
            receive do
              {:"$gen_call", from, {:fetch_eb, req_pt}} ->
                send(test_pid, {:fetch_eb_called, label, req_pt, self()})

                receive do
                  {:reply_eb, res} -> GenServer.reply(from, res)
                end

                f.(f)

              {:"$gen_call", from, {:fetch_eb_txs, req_pt, indices, tx_count}} ->
                send(test_pid, {:fetch_txs_called, label, req_pt, indices, tx_count, self()})

                receive do
                  {:reply_txs, res} -> GenServer.reply(from, res)
                end

                f.(f)

              :stop ->
                :ok
            end
          end

          loop.(loop)
        end)

      peer_pid =
        spawn(fn ->
          loop = fn f ->
            receive do
              {:"$gen_call", from, :leios_fetch_pid} ->
                GenServer.reply(from, {:ok, lf_pid})
                f.(f)

              :stop ->
                send(lf_pid, :stop)
                :ok
            end
          end

          loop.(loop)
        end)

      {peer_pid, lf_pid}
    end

    {p1, lf1} = spawn_mock_leios_peer.(:p1)
    {p2, lf2} = spawn_mock_leios_peer.(:p2)
    {unknown_peer, _} = spawn_mock_leios_peer.(:unknown)

    :sys.replace_state(mgr, fn s ->
      %{
        s
        | peers: %{
            p1 => %{host: "127.0.0.1", port: 3010},
            p2 => %{host: "127.0.0.1", port: 39_602}
          }
      }
    end)

    send(mgr, {:leios_notify, unknown_peer, {:block_offer, pt, byte_size(raw_eb)}})
    _ = :sys.get_state(mgr)
    refute_receive {:fetch_eb_called, _, _, _}, 50

    send(mgr, {:leios_notify, p2, {:block_offer, pt, byte_size(raw_eb)}})
    assert_receive {:fetch_eb_called, :p2, ^pt, ^lf2}, 1_000
    refute_receive {:fetch_eb_called, :p1, _, _}, 50
    assert MapSet.member?(:sys.get_state(mgr).leios_eb_inflight, eb_hash)

    send(mgr, {:leios_notify, p1, {:block_offer, pt, byte_size(raw_eb)}})
    _ = :sys.get_state(mgr)
    refute_receive {:fetch_eb_called, _, _, _}, 50

    send(lf2, {:reply_eb, {:ok, %{refs: refs, raw_eb: raw_eb}}})

    wait_until(1_000, fn ->
      not MapSet.member?(:sys.get_state(mgr).leios_eb_inflight, eb_hash) and
        ChainDB.has_leios_eb?(db, eb_hash)
    end)

    send(mgr, {:leios_notify, p2, {:block_txs_offer, pt}})
    assert_receive {:fetch_txs_called, :p2, ^pt, [0], 1, ^lf2}, 1_000
    refute_receive {:fetch_txs_called, :p1, _, _, _, _}, 50
    assert MapSet.member?(:sys.get_state(mgr).leios_txs_inflight, eb_hash)

    send(mgr, {:leios_notify, p1, {:block_txs_offer, pt}})
    _ = :sys.get_state(mgr)
    refute_receive {:fetch_txs_called, _, _, _, _, _}, 50

    send(lf2, {:reply_txs, {:ok, [raw_tx]}})

    wait_until(1_000, fn ->
      not MapSet.member?(:sys.get_state(mgr).leios_txs_inflight, eb_hash) and
        ChainDB.has_leios_tx?(db, tx_hash)
    end)

    refute_received {:fetch_eb_called, :p1, _, _}
    refute_received {:fetch_txs_called, :p1, _, _, _, _}
    send(lf1, {:reply_eb, {:error, :unexpected}})

    send(p1, :stop)
    send(p2, :stop)
    send(unknown_peer, :stop)
    GenServer.stop(mgr)
    GenServer.stop(db)
  end

  defp wait_until(timeout_ms, fun) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_until(deadline, fun)
  end

  defp do_wait_until(deadline, fun) do
    if fun.() do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        flunk("condition timed out")
      else
        Process.sleep(10)
        do_wait_until(deadline, fun)
      end
    end
  end
end
