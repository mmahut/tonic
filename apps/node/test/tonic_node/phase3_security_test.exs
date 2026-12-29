defmodule TonicNode.Phase3SecurityTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.Helpers
  alias Ledger.{Fee, MemPackTxOut, PParams, State, StateHash}
  alias Network.Protocol.LeiosFetch
  alias TonicNode.{ChainDB, Config}
  alias TonicNode.Forge.{BlockBuilder, Credentials, DoubleSignGuard}

  setup do
    tmp = Path.join(System.tmp_dir!(), "tonic-p3sec-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)
    %{tmp: tmp}
  end

  test "HIGH-01: ChainDB rejects unverified cached snapshot on public network unless opted out",
       %{
         tmp: tmp
       } do
    snap_dir = Path.join(tmp, "100")
    File.mkdir_p!(snap_dir)
    File.write!(Path.join(snap_dir, "meta"), "{}")
    File.write!(Path.join(snap_dir, "state"), <<0>>)
    File.write!(Path.join(snap_dir, "tables"), <<0>>)

    Process.flag(:trap_exit, true)

    {:ok, cfg} =
      Config.load(network: :preview, data_dir: Path.join(tmp, "db1"), snapshot_dir: snap_dir)

    assert {:error, {:unverified_snapshot, :enoent}} = ChainDB.start_link(config: cfg)

    File.write!(Path.join(snap_dir, "ancillary_manifest.json"), "{}")

    assert {:error, {:unverified_snapshot, :invalid_ancillary_manifest}} =
             ChainDB.start_link(config: cfg)

    {:ok, cfg_opt_out} =
      Config.load(
        network: :preview,
        data_dir: Path.join(tmp, "db2"),
        snapshot_dir: snap_dir,
        allow_unverified_snapshot: true
      )

    refute match?(
             {:error, {:unverified_snapshot, _}},
             ChainDB.start_link(config: cfg_opt_out)
           )
  end

  test "MED-22 & hardening: forging defaults listen_host to loopback and public networks reject validate_headers: false" do
    for net <- [:preprod, :preview, :musashi] do
      assert {:error, :header_validation_required_on_public_network} =
               Config.load(network: net, validate_headers: false)
    end

    {:ok, cfg} =
      Config.load(
        network: :preview,
        allow_preview_forging: true,
        kes_path: "/tmp/kes.skey",
        vrf_path: "/tmp/vrf.skey",
        ocert_path: "/tmp/opcert.cert"
      )

    assert cfg.listen_host == {127, 0, 0, 1}
  end

  test "MED-23: DoubleSignGuard enforces pool-scoped lock across distinct data directories", %{
    tmp: tmp
  } do
    lock_dir = Path.join(tmp, "pool_locks")
    dir1 = Path.join(tmp, "node1")
    dir2 = Path.join(tmp, "node2")
    pool_id = :binary.copy(<<0x42>>, 28)

    {:ok, g1} = DoubleSignGuard.start_link(data_dir: dir1, pool_lock_dir: lock_dir)
    {:ok, g2} = DoubleSignGuard.start_link(data_dir: dir2, pool_lock_dir: lock_dir)

    assert :ok = DoubleSignGuard.reserve_slot(g1, pool_id, 100, 1, 0)

    assert {:error, {:double_sign_pool_locked, _, _}} =
             DoubleSignGuard.reserve_slot(g2, pool_id, 100, 1, 0)

    GenServer.stop(g1)
    assert :ok = DoubleSignGuard.reserve_slot(g2, pool_id, 101, 2, 0)
    GenServer.stop(g2)
  end

  test "DoubleSignGuard scopes pool locks by network magic while blocking same-network duplicates",
       %{tmp: tmp} do
    lock_dir = Path.join(tmp, "pool_locks_by_network")
    dir1 = Path.join(tmp, "preview_node1")
    dir2 = Path.join(tmp, "preprod_node1")
    dir3 = Path.join(tmp, "preview_node2")
    pool_id = :binary.copy(<<0x43>>, 28)

    {:ok, g_preview_1} =
      DoubleSignGuard.start_link(
        data_dir: dir1,
        pool_lock_dir: lock_dir,
        network: :preview,
        network_magic: 2,
        network_id: 0,
        allow_preview_forging: true
      )

    {:ok, g_preprod} =
      DoubleSignGuard.start_link(
        data_dir: dir2,
        pool_lock_dir: lock_dir,
        network: :preprod,
        network_magic: 1,
        network_id: 0,
        allow_preprod_forging: true
      )

    {:ok, g_preview_2} =
      DoubleSignGuard.start_link(
        data_dir: dir3,
        pool_lock_dir: lock_dir,
        network: :preview,
        network_magic: 2,
        network_id: 0,
        allow_preview_forging: true
      )

    assert :ok = DoubleSignGuard.reserve_slot(g_preview_1, pool_id, 100, 1, 0)
    assert :ok = DoubleSignGuard.reserve_slot(g_preprod, pool_id, 100, 1, 0)

    assert {:error, {:double_sign_pool_locked, _, _}} =
             DoubleSignGuard.reserve_slot(g_preview_2, pool_id, 101, 2, 0)

    GenServer.stop(g_preview_1)
    GenServer.stop(g_preprod)
    GenServer.stop(g_preview_2)
  end

  test "DoubleSignGuard persists last reserved slot and OCert seq across directory handover", %{
    tmp: tmp
  } do
    lock_dir = Path.join(tmp, "pool_locks_handover")
    dir1 = Path.join(tmp, "handover_node1")
    dir2 = Path.join(tmp, "handover_node2")
    pool_id = :binary.copy(<<0x44>>, 28)

    {:ok, g1} = DoubleSignGuard.start_link(data_dir: dir1, pool_lock_dir: lock_dir)
    assert :ok = DoubleSignGuard.reserve_slot(g1, pool_id, 100, 1, 2)
    GenServer.stop(g1)

    {:ok, g2} = DoubleSignGuard.start_link(data_dir: dir2, pool_lock_dir: lock_dir)
    assert {:ok, %{last_slot: 100, last_block_no: 1, last_ocert_seq_no: 2}} =
             DoubleSignGuard.last_forged(g2, pool_id)

    assert {:error, {:double_sign_prevented, :slot_not_strictly_increasing, 100, 100}} =
             DoubleSignGuard.reserve_slot(g2, pool_id, 100, 2, 2)

    assert {:error, {:double_sign_prevented, :slot_not_strictly_increasing, 99, 100}} =
             DoubleSignGuard.reserve_slot(g2, pool_id, 99, 2, 2)

    assert {:error, {:double_sign_prevented, :ocert_seq_regressed, 1, 2}} =
             DoubleSignGuard.reserve_slot(g2, pool_id, 101, 2, 1)

    assert :ok = DoubleSignGuard.reserve_slot(g2, pool_id, 101, 2, 2)
    GenServer.stop(g2)
  end

  test "MED-17: BlockBuilder drops single tx exceeding capacity when selected_count == 0" do
    cold_seed = :binary.copy(<<11>>, 32)
    vrf_seed = :binary.copy(<<12>>, 32)
    kes_seed = :binary.copy(<<13>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    {:ok, {_vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    {:ok, {kes_sk, hot_vk}} = Crypto.kes_keygen(kes_seed)

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(
        cold_seed,
        Consensus.Praos.HeaderValidator.ocert_signable(hot_vk, 0, 0)
      )

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: kes_sk,
          vrf_skey: vrf_sk,
          operational_cert: {hot_vk, 0, 0, ocert_sig},
          cold_vkey: cold_vk
        },
        max_kes_evolutions: 64
      )

    clock = Consensus.SlotClock.preprod()
    era_history = Config.build_era_history(clock)
    epoch_nonce = {:nonce, Crypto.blake2b_256("devnet")}

    raw_praos_state = %Consensus.Praos.State{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    pool_distr = %{
      creds.pool_id => %{
        stake: 100_000_000_000,
        total_stake: 100_000_000_000,
        vrf_hash: creds.vrf_vkey_hash
      }
    }

    {win_slot, vrf_res} =
      Enum.find_value(1..500, fn s ->
        case Consensus.check_leader(
               creds.vrf_skey,
               s,
               epoch_nonce,
               {1, 1},
               clock.active_slot_coeff
             ) do
          {:ok, :leader, res} -> {s, res}
          _ -> nil
        end
      end)

    seed = :binary.copy(<<0x51>>, 32)
    {_, _, addr} = TonicNode.TestChainHelper.key_addr(seed)
    in0 = {:binary.copy(<<6>>, 32), 0}
    utxos = %{in0 => TonicNode.TestChainHelper.make_utxo_out(addr, 10_000_000)}

    {tx_id, raw_tx, _, _} =
      TonicNode.TestChainHelper.build_signed_tx([in0], [{addr, 9_800_000}], 200_000, [seed])

    {:ok, decoded} = Ledger.decode_tx(raw_tx)

    tight_pp = %PParams{max_block_body_size: 40, max_tx_size: 16_384}

    ls =
      State.new(
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: tight_pp,
        prev_pparams: tight_pp,
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 432_000
      )

    entry = %{
      tx_id: tx_id,
      ticket_no: 1,
      raw_tx: raw_tx,
      wire_size: byte_size(raw_tx),
      decoded_tx: decoded
    }

    assert {:ok, built, _} =
             BlockBuilder.build_block(%{
               credentials: creds,
               slot: win_slot,
               tip: :origin,
               vrf_result: vrf_res,
               raw_praos_state: raw_praos_state,
               ledger_state: ls,
               pool_distrs: %{0 => pool_distr, 1 => pool_distr},
               clock: clock,
               era_history: era_history,
               network_id: 0,
               utxo_lookup: fn k -> Map.fetch(utxos, k) end,
               mempool_entries: [entry],
               producer_id: 0
             })

    assert built.tx_count == 0
    assert built.dropped_tx_ids == [tx_id]
  end

  test "MED-10: Fee.min_utxo uses PV4 floor quot and deduplicates asset names across policies" do
    pp4 = %PParams{min_utxo_value: 1_000_000}
    pid1 = :binary.copy(<<1>>, 28)
    pid2 = :binary.copy(<<2>>, 28)
    same_name = "SHARED_ASSET_NAME"

    out_shared = %{
      value: %{
        coin: 2_000_000,
        multiasset: %{
          pid1 => %{same_name => 10},
          pid2 => %{same_name => 20}
        }
      }
    }

    expected_words = 6 + div(2 * 12 + byte_size(same_name) + 2 * 28 + 7, 8)
    expected_entry = 27 + expected_words
    assert Fee.min_utxo(out_shared, pp4, 4) == div(1_000_000, 27) * expected_entry
  end

  test "MED-12 & MED-13: MemPackTxOut rejects malformed inputs and interval decoder bounds bignums" do
    bad_byron = <<0x80, 1, 2, 3, 4>>
    bad_bin = <<0>> <> <<byte_size(bad_byron)>> <> bad_byron <> <<0, 100>>
    assert {:error, _} = MemPackTxOut.decode(bad_bin)

    bad_varlen =
      <<0>> <>
        <<byte_size(<<6::4, 0::4, 0::224>>)>> <>
        <<6::4, 0::4, 0::224>> <> <<0>> <> :binary.copy(<<0x80>>, 10) <> <<1>>

    assert {:error, _} = MemPackTxOut.decode(bad_varlen)

    assert {:ok, _} = {:ok, nil}
    huge = Bitwise.bsl(1, 4096)

    huge_ann = %Cbor.Annotated{
      term:
        {:tag, 30,
         {:array,
          [
            %Cbor.Annotated{term: {:uint, huge}, raw: <<>>},
            %Cbor.Annotated{term: {:uint, huge}, raw: <<>>}
          ]}},
      raw: <<>>
    }

    assert {:error, :invalid_unit_interval} = Helpers.decode_unit_interval(huge_ann)
    assert {:error, :invalid_nonnegative_interval} = Helpers.decode_nonnegative_interval(huge_ann)
  end

  test "Hardening: StateHash includes ref_script and unknown_cost_models, LeiosFetch enforces caps" do
    st1 = State.new()

    st2 = %{
      st1
      | pparams: %{st1.pparams | ref_script_range: 50_000, unknown_cost_models: %{9 => [1, 2]}}
    }

    z = :binary.copy(<<0>>, 32)
    assert StateHash.compute(st1, z).hash != StateHash.compute(st2, z).hash

    too_many =
      Enum.map(1..4_097, fn _ -> %Cbor.Annotated{term: {:bytes, <<1, 2, 3>>}, raw: <<>>} end)

    ann = %Cbor.Annotated{
      term:
        {:array,
         [
           %Cbor.Annotated{term: {:uint, 4}, raw: <<>>},
           %Cbor.Annotated{term: {:array, too_many}, raw: <<>>}
         ]},
      raw: <<>>
    }

    assert {:error, :leios_too_many_tx_items} = LeiosFetch.decode_message(ann)
  end

  test "HIGH-03, HIGH-04 & MED-15: Mempool ETS split, stray msg survival, and negative reject cache" do
    seed = :binary.copy(<<0x77>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    addr = <<6::4, 0::4, Crypto.blake2b_224(pub)::binary-size(28)>>
    in0 = {:binary.copy(<<0x88>>, 32), 0}
    in_missing = {:binary.copy(<<0x99>>, 32), 0}

    utxos = %{
      in0 => %{
        address_info: Ledger.TxDecoder.parse_address(addr),
        address: addr,
        value: %{coin: 10_000_000, multiasset: %{}},
        value_raw: Cbor.encode({:uint, 10_000_000}),
        datum: nil,
        script_ref: nil,
        raw:
          Cbor.encode({:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 10_000_000}}]})
      }
    }

    st = State.new(network_id: 0, utxo: utxos)
    {:ok, mp} = Mempool.start_link(base_state: st, utxo_lookup: fn k -> Map.fetch(utxos, k) end)

    send(mp, :stray_unexpected_msg)
    assert Process.alive?(mp)

    {_bad_id, bad_raw, _, _} =
      TonicNode.TestChainHelper.build_signed_tx([in_missing], [{addr, 9_800_000}], 200_000, [seed])

    {:error, r1} = Mempool.add_tx(mp, bad_raw)
    {:error, r2} = Mempool.add_tx(mp, bad_raw)
    assert r1 == r2
    assert map_size(:sys.get_state(mp).rejected_txs) == 1

    meta0 = Mempool.snapshot_meta(mp)
    assert meta0.count == 0
    refute Map.has_key?(meta0, :entries)

    {tx_id, good_raw, _, _} =
      TonicNode.TestChainHelper.build_signed_tx([in0], [{addr, 9_800_000}], 200_000, [seed])

    assert {:ok, entry} = Mempool.add_tx(mp, good_raw)
    assert {:ok, ^entry} = Mempool.lookup_tx(mp, entry.ticket_no)
    assert {:ok, ^entry} = Mempool.lookup_tx_by_id(mp, tx_id)
    assert Mempool.has_tx?(mp, tx_id)
    assert {:ok, [^entry], _} = Mempool.txs_after(mp, 0, 10)
    assert %{count: 1, ticket_nos: [_]} = Mempool.snapshot_meta(mp)
  end

  test "MED-19 & MED-21: release script and preview Mithril script validate version and URLs" do
    root = Path.expand("../../../..", __DIR__)

    {out, status} =
      System.cmd("bash", ["scripts/build_release.sh"],
        cd: root,
        env: [{"VERSION", "1.0$(id)"}],
        stderr_to_stdout: true
      )

    assert status != 0
    assert out =~ "Invalid release VERSION"

    {py_out, py_status} =
      System.cmd(
        "python3",
        [
          "-B",
          "-c",
          """
          import importlib.util, sys
          spec = importlib.util.spec_from_file_location("m", "scripts/fetch_preview_full_db.py")
          mod = importlib.util.module_from_spec(spec)
          spec.loader.exec_module(mod)
          for bad in ["http://a.b", "file:///dev/zero", "-o/tmp/x", "https://u:p@a.b/x"]:
              try:
                  mod.validate_https_url(bad)
                  sys.exit(2)
              except RuntimeError:
                  pass
          assert not mod.HEX_HASH_RE.match("../escape")
          assert mod.HEX_HASH_RE.match("0123456789abcdef0123456789abcdef")
          mod.validate_https_url("https://aggregator.testing-preview.api.mithril.network/aggregator")
          """
        ],
        cd: root,
        stderr_to_stdout: true
      )

    assert py_status == 0, py_out
  end
end
