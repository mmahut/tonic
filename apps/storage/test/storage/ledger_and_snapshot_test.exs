defmodule Storage.LedgerAndSnapshotTest do
  use ExUnit.Case, async: true

  alias Storage.{Immutable, LedgerStore, Snapshot}

  setup do
    dir =
      Path.join(
        System.tmp_dir!(),
        "tonic_ledger_#{System.unique_integer([:positive, :monotonic])}"
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {:ok, dir: dir}
  end

  test "LedgerStore applies blocks atomically, nets same-block spend, rejects missing inputs, and rolls back non-destructively",
       %{
         dir: dir
       } do
    {:ok, store} = LedgerStore.open(Path.join(dir, "db"), k: 5)
    assert {:ok, :origin} = LedgerStore.tip(store)

    tx1 = <<1::256, 0::16-big>>
    tx2 = <<2::256, 0::16-big>>
    tx3 = <<3::256, 1::16-big>>
    tx4 = <<4::256, 0::16-big>>
    missing_tx = <<99::256, 0::16-big>>

    h1 = Crypto.blake2b_256("b1")
    h2 = Crypto.blake2b_256("b2")
    h3 = Crypto.blake2b_256("b3")
    unknown_hash = Crypto.blake2b_256("unknown")

    :ok =
      LedgerStore.apply_block(
        store,
        %{slot: 10, block_no: 1, hash: h1},
        %{utxo_inserts: [{tx1, "out1"}, {tx2, "out2"}], epoch: 1}
      )

    {:ok, {hash_after_b1, 2}} = LedgerStore.utxo_set_hash(store)
    assert {:ok, "out1"} = LedgerStore.get_utxo(store, tx1)

    assert {:error, {:missing_input, ^missing_tx}} =
             LedgerStore.apply_block(
               store,
               %{slot: 15, block_no: 2, hash: h2},
               %{utxo_deletes: [missing_tx], utxo_inserts: [{tx3, "out3"}]}
             )

    assert {:ok, %{hash: ^h1}} = LedgerStore.tip(store)

    assert {:error, {:reserved_key_prefix, "meta:tip"}} =
             LedgerStore.apply_block(
               store,
               %{slot: 15, block_no: 2, hash: h2},
               %{extra_puts: [{"meta:tip", "evil"}]}
             )

    :ok =
      LedgerStore.apply_block(
        store,
        %{slot: 20, block_no: 2, hash: h2},
        %{utxo_deletes: [tx1, tx4], utxo_inserts: [{tx3, "out3"}, {tx4, "same-blk"}], epoch: 1}
      )

    assert :not_found = LedgerStore.get_utxo(store, tx1)
    assert :not_found = LedgerStore.get_utxo(store, tx4)
    assert {:ok, "out3"} = LedgerStore.get_utxo(store, tx3)

    :ok =
      LedgerStore.apply_block(
        store,
        %{slot: 30, block_no: 3, hash: h3},
        %{utxo_deletes: [tx2], utxo_inserts: [{tx1, "out1_reborn"}], epoch: 2}
      )

    assert {:error, :target_not_found} = LedgerStore.rollback_to_hash(store, unknown_hash)
    assert {:ok, %{hash: ^h3, block_no: 3}} = LedgerStore.tip(store)
    assert {:ok, "out1_reborn"} = LedgerStore.get_utxo(store, tx1)

    assert {:error, :no_undo_history} = LedgerStore.rollback_steps(store, 10)
    assert {:ok, %{hash: ^h3, block_no: 3}} = LedgerStore.tip(store)

    {:ok, tip_after_rb} = LedgerStore.rollback_to_hash(store, h1)
    assert tip_after_rb == %{slot: 10, block_no: 1, hash: h1}
    assert {:ok, 1} = LedgerStore.epoch(store)
    assert {:ok, "out1"} = LedgerStore.get_utxo(store, tx1)
    assert {:ok, "out2"} = LedgerStore.get_utxo(store, tx2)
    assert :not_found = LedgerStore.get_utxo(store, tx3)
    assert {:ok, {^hash_after_b1, 2}} = LedgerStore.utxo_set_hash(store)

    :ok = LedgerStore.close(store)
  end

  test "LedgerStore enforces cumulative rollback <= k and blocks reopening incomplete snapshot import (B4)",
       %{
         dir: dir
       } do
    db_path = Path.join(dir, "db_k")
    {:ok, store} = LedgerStore.open(db_path, k: 3)

    Enum.each(1..6, fn i ->
      h = Crypto.blake2b_256("blk-#{i}")
      tx = <<i::256, 0::16-big>>

      :ok =
        LedgerStore.apply_block(
          store,
          %{slot: i * 10, block_no: i, hash: h},
          %{utxo_inserts: [{tx, "v#{i}"}]}
        )
    end)

    assert {:ok, %{block_no: 3}} = LedgerStore.rollback_steps(store, 3)
    assert {:error, :rollback_exceeds_k} = LedgerStore.rollback_one(store)
    :ok = LedgerStore.close(store)

    inc_path = Path.join(dir, "db_inc")
    {:ok, inc_store} = LedgerStore.open(inc_path)
    :ok = LedgerStore.begin_import(inc_store)
    :ok = LedgerStore.bulk_put_utxos(inc_store, [{<<1::256, 0::16-big>>, "partial"}], sync: true)
    :ok = LedgerStore.close(inc_store)

    assert {:error, :incomplete_snapshot_import} = LedgerStore.open(inc_path)
  end

  test "Snapshot validates meta CRC, rejects malformed tables without raising, and refuses non-empty store",
       %{
         dir: dir
       } do
    snap_dir = Path.join(dir, "500")
    File.mkdir_p!(snap_dir)

    tx_in1 = <<1::256, 0::16-big>>
    tx_out1 = <<0, 1, 2, 3>>
    tables_good = <<0x81, 0xBF, 0x58, 34, tx_in1::binary, 0x44, tx_out1::binary, 0xFF>>
    tables_path = Path.join(snap_dir, "tables")
    File.write!(tables_path, tables_good)

    assert {:ok, %{count: 1}} = Snapshot.hash_tables_file(tables_path)

    bad_trunc = Path.join(dir, "trunc")
    File.write!(bad_trunc, <<0x81, 0xBF, 0x58, 34, 1, 2, 3>>)
    assert {:error, :truncated_bstr} = Snapshot.hash_tables_file(bad_trunc)

    bad_trail = Path.join(dir, "trail")
    File.write!(bad_trail, tables_good <> <<0x00>>)
    assert {:error, :trailing_bytes_in_tables} = Snapshot.hash_tables_file(bad_trail)

    bad_keylen = Path.join(dir, "keylen")
    File.write!(bad_keylen, <<0x81, 0xBF, 0x44, 1, 2, 3, 4, 0x44, 1, 2, 3, 4, 0xFF>>)
    assert {:error, {:invalid_tx_in_key_length, 4}} = Snapshot.hash_tables_file(bad_keylen)

    bad_nested = Path.join(dir, "nested")
    File.write!(bad_nested, <<0x81, 0xBF, 0x5F, 0x5F, 0xFF, 0xFF, 0xFF>>)
    assert {:error, :nested_indefinite_bstr} = Snapshot.hash_tables_file(bad_nested)

    bad_meta = Path.join(snap_dir, "meta")

    File.write!(
      bad_meta,
      JSON.encode!(%{"backend" => "lsm", "tablesCodecVersion" => 1, "checksum" => 0})
    )

    assert {:error, :invalid_snapshot_meta} = Snapshot.parse_meta_file(bad_meta)
  end

  test "verifies real cardano-node 11.x UTxO-HD snapshot meta, state_cbor, and partial prefix when present",
       %{
         dir: dir
       } do
    oracle_db = Path.expand("../../../../oracle/data/preprod/db", __DIR__)
    oracle_ledger = Path.join(oracle_db, "ledger")

    if File.dir?(oracle_ledger) do
      snap_dirs =
        oracle_ledger
        |> File.ls!()
        |> Enum.flat_map(fn name ->
          case Integer.parse(name) do
            {slot, ""} -> [{slot, Path.join(oracle_ledger, name)}]
            _ -> []
          end
        end)
        |> Enum.filter(fn {_slot, p} -> File.regular?(Path.join(p, "meta")) end)
        |> Enum.sort_by(&elem(&1, 0))

      chosen =
        case snap_dirs do
          [_, _ | _] -> Enum.at(snap_dirs, -2)
          [single] -> single
          [] -> nil
        end

      case chosen do
        nil ->
          :ok

        {dir_slot, snap_dir} ->
          {:ok, meta} = Snapshot.parse_meta_file(Path.join(snap_dir, "meta"))
          assert meta.backend == "utxohd-mem"
          assert meta.tables_codec_version == 1

          {:ok, store} = LedgerStore.open(Path.join(dir, "imported"))

          assert {:error, :partial_import_disallowed} =
                   Snapshot.import_snapshot(store, snap_dir, max_utxos: 1_000)

          {:ok, stats} =
            Snapshot.import_snapshot(store, snap_dir, max_utxos: 1_000, allow_partial: true)

          assert stats.utxo_count == 1_000
          assert stats.tip.slot == dir_slot
          assert stats.epoch > 0
          assert stats.account.treasury > 0
          assert stats.pool_count > 0
          assert {:ok, state_bin} = LedgerStore.state_cbor(store)
          assert byte_size(state_bin) > 1024

          assert {:error, :store_not_empty} =
                   Snapshot.import_snapshot(store, snap_dir,
                     max_utxos: 1_000,
                     allow_partial: true
                   )

          oracle_imm = Path.join(oracle_db, "immutable")

          if File.dir?(oracle_imm) do
            {:ok, imm} = Immutable.open(oracle_imm)

            case Immutable.get_by_slot(imm, stats.tip.slot) do
              {:ok, _raw, entry} -> assert entry.header_hash == stats.tip.hash
              :not_found -> :ok
            end
          end

          :ok = LedgerStore.close(store)
      end
    end
  end

  test "Finding #9 and #10: multi-block rollback is a single atomic batch and read_undo_overlay reconstructs historical UTxOs",
       %{dir: dir} do
    defmodule SpyFailEngine do
      @behaviour Storage.Engine

      def open(path, opts) do
        Storage.Engine.RocksDB.open(path, opts)
      end

      def close(db), do: Storage.Engine.RocksDB.close(db)
      def get(db, key), do: Storage.Engine.RocksDB.get(db, key)
      def put(db, key, val, opts \\ []), do: Storage.Engine.RocksDB.put(db, key, val, opts)
      def delete(db, key, opts \\ []), do: Storage.Engine.RocksDB.delete(db, key, opts)
      def checkpoint(db, path), do: Storage.Engine.RocksDB.checkpoint(db, path)
      def snapshot(db), do: Storage.Engine.RocksDB.snapshot(db)
      def release_snapshot(snap), do: Storage.Engine.RocksDB.release_snapshot(snap)
      def snapshot_get(db, snap, key), do: Storage.Engine.RocksDB.snapshot_get(db, snap, key)

      def range_iter(db, range, opts \\ []),
        do: Storage.Engine.RocksDB.range_iter(db, range, opts)

      def snapshot_range_iter(db, snap, range, opts \\ []),
        do: Storage.Engine.RocksDB.snapshot_range_iter(db, snap, range, opts)

      def range_fold(db, range, acc, fun, opts \\ []),
        do: Storage.Engine.RocksDB.range_fold(db, range, acc, fun, opts)

      def snapshot_range_fold(db, snap, range, acc, fun, opts \\ []),
        do: Storage.Engine.RocksDB.snapshot_range_fold(db, snap, range, acc, fun, opts)

      def atomic_batch(db, ops, opts \\ []) do
        Process.put(:spy_batches, [ops | Process.get(:spy_batches, [])])

        if Process.get(:spy_fail_next_batch, false) do
          Process.put(:spy_fail_next_batch, false)
          {:error, :injected_batch_failure}
        else
          Storage.Engine.RocksDB.atomic_batch(db, ops, opts)
        end
      end
    end

    {:ok, store} = LedgerStore.open(Path.join(dir, "spy_mem"), engine: SpyFailEngine, k: 5)

    tx0 = <<10::256, 0::16-big>>
    tx1 = <<11::256, 0::16-big>>
    tx2 = <<12::256, 0::16-big>>
    tx3 = <<13::256, 0::16-big>>

    h1 = Crypto.blake2b_256("rb-1")
    h2 = Crypto.blake2b_256("rb-2")
    h3 = Crypto.blake2b_256("rb-3")
    t1 = %{slot: 10, block_no: 1, hash: h1}
    t2 = %{slot: 20, block_no: 2, hash: h2}
    t3 = %{slot: 30, block_no: 3, hash: h3}

    :ok =
      LedgerStore.apply_block(store, t1, %{utxo_inserts: [{tx0, "u0"}, {tx1, "u1"}], epoch: 1})

    :ok =
      LedgerStore.apply_block(store, t2, %{
        utxo_deletes: [tx0],
        utxo_inserts: [{tx2, "u2"}],
        epoch: 1
      })

    :ok =
      LedgerStore.apply_block(store, t3, %{
        utxo_deletes: [tx1],
        utxo_inserts: [{tx3, "u3"}],
        epoch: 2
      })

    {:ok, ov1} = LedgerStore.read_undo_overlay(store, t1)
    assert MapSet.member?(ov1.deleted, tx2)
    assert MapSet.member?(ov1.deleted, tx3)
    assert Map.get(ov1.restored, tx0) == "u0"
    assert Map.get(ov1.restored, tx1) == "u1"
    assert {:ok, ^t3} = LedgerStore.tip(store)

    assert {:error, :point_too_old} =
             LedgerStore.read_undo_overlay(store, %{slot: 99, block_no: 9, hash: <<99::256>>})

    Process.put(:spy_batches, [])
    Process.put(:spy_fail_next_batch, true)
    assert {:error, :injected_batch_failure} = LedgerStore.rollback_to_hash(store, h1)
    assert {:ok, ^t3} = LedgerStore.tip(store)
    assert {:ok, "u3"} = LedgerStore.get_utxo(store, tx3)
    assert :not_found = LedgerStore.get_utxo(store, tx0)

    Process.put(:spy_batches, [])
    assert {:ok, ^t1} = LedgerStore.rollback_to_hash(store, h1)
    assert length(Process.get(:spy_batches)) == 1
    assert {:ok, 1} = LedgerStore.epoch(store)
    assert {:ok, "u0"} = LedgerStore.get_utxo(store, tx0)
    assert {:ok, "u1"} = LedgerStore.get_utxo(store, tx1)
    assert :not_found = LedgerStore.get_utxo(store, tx2)
    assert :not_found = LedgerStore.get_utxo(store, tx3)
    :ok = LedgerStore.close(store)
  end

  test "Finding #24: wipe preserves import_in_progress marker when requested", %{dir: dir} do
    db_dir = Path.join(dir, "wipe_marker_db")
    {:ok, store} = LedgerStore.open(db_dir)
    :ok = LedgerStore.begin_import(store)
    :ok = LedgerStore.wipe(store, preserve_import_marker: true)
    :ok = LedgerStore.close(store)

    assert {:error, :incomplete_snapshot_import} = LedgerStore.open(db_dir)
  end

  test "splits extra undo from utxo undo and decodes legacy and split undo overlays accurately",
       %{dir: dir} do
    {:ok, store} = LedgerStore.open(Path.join(dir, "split_undo_db"), k: 5)

    tx0 = <<20::256, 0::16-big>>
    tx1 = <<21::256, 0::16-big>>
    tx2 = <<22::256, 0::16-big>>

    h1 = Crypto.blake2b_256("su-1")
    h2 = Crypto.blake2b_256("su-2")
    h3 = Crypto.blake2b_256("su-3")
    t1 = %{slot: 10, block_no: 1, hash: h1}
    t2 = %{slot: 20, block_no: 2, hash: h2}
    t3 = %{slot: 30, block_no: 3, hash: h3}

    :ok =
      LedgerStore.apply_block(store, t1, %{
        utxo_inserts: [{tx0, "u0"}],
        extra_puts: [{"node:ckpt", "ckpt-1"}],
        epoch: 1
      })

    :ok =
      LedgerStore.apply_block(store, t2, %{
        utxo_deletes: [tx0],
        utxo_inserts: [{tx1, "u1"}],
        extra_puts: [{"node:ckpt", "ckpt-2"}],
        epoch: 1
      })

    assert {:ok, undo2_bin} = store.engine.get(store.db, <<"undo:", 2::64-big>>)
    assert {:ok, undox2_bin} = store.engine.get(store.db, <<"undox:", 2::64-big>>)
    refute String.contains?(undo2_bin, "ckpt-1")
    assert String.contains?(undox2_bin, "ckpt-1")

    :ok =
      LedgerStore.apply_block(store, t3, %{
        utxo_deletes: [tx1],
        utxo_inserts: [{tx2, "u2"}],
        epoch: 1
      })

    assert :not_found = store.engine.get(store.db, <<"undox:", 3::64-big>>)

    {:ok, ov1} = LedgerStore.read_undo_overlay(store, t1)
    assert MapSet.member?(ov1.deleted, tx1)
    assert MapSet.member?(ov1.deleted, tx2)
    assert Map.get(ov1.restored, tx0) == "u0"

    assert {:ok, ^t1} = LedgerStore.rollback_to_hash(store, h1)
    assert {:ok, "ckpt-1"} = store.engine.get(store.db, "node:ckpt")
    assert {:ok, "u0"} = LedgerStore.get_utxo(store, tx0)
    assert :not_found = LedgerStore.get_utxo(store, tx1)
    assert :not_found = LedgerStore.get_utxo(store, tx2)
    assert :not_found = store.engine.get(store.db, <<"undo:", 2::64-big>>)
    assert :not_found = store.engine.get(store.db, <<"undox:", 2::64-big>>)

    large_blob = :binary.copy(<<"Z">>, 131_072)
    :ok = store.engine.put(store.db, "node:ckpt", "ckpt-legacy", [])

    legacy_ins = ["utxo:" <> tx1, "node:ckpt_new"]
    legacy_res = [{"node:ckpt", large_blob}, {"utxo:" <> tx0, "u0"}]

    legacy_undo_bin =
      IO.iodata_to_binary([
        <<1::8, 10::64-big, 1::64-big, h1::binary, 20::64-big, 2::64-big, h2::binary, 1::64-big,
          length(legacy_ins)::32-big>>,
        Enum.map(legacy_ins, fn k -> <<byte_size(k)::32-big, k::binary>> end),
        <<length(legacy_res)::32-big>>,
        Enum.map(legacy_res, fn {k, v} ->
          <<byte_size(k)::32-big, k::binary, byte_size(v)::32-big, v::binary>>
        end)
      ])

    :ok =
      store.engine.atomic_batch(
        store.db,
        [
          {:delete, "utxo:" <> tx0},
          {:put, "utxo:" <> tx1, "u1"},
          {:put, "node:ckpt_new", "v2"},
          {:put, "meta:tip", <<20::64-big, 2::64-big, h2::binary>>},
          {:put, "meta:undo_seq", <<2::64-big>>},
          {:put, <<"undo:", 2::64-big>>, legacy_undo_bin}
        ],
        []
      )

    {:ok, ov_legacy} = LedgerStore.read_undo_overlay(store, t1)
    assert MapSet.equal?(ov_legacy.deleted, MapSet.new([tx1]))
    assert ov_legacy.restored == %{tx0 => "u0"}

    assert {:ok, ^t1} = LedgerStore.rollback_one(store)
    assert {:ok, ^large_blob} = store.engine.get(store.db, "node:ckpt")
    assert :not_found = store.engine.get(store.db, "node:ckpt_new")
    assert {:ok, "u0"} = LedgerStore.get_utxo(store, tx0)
    :ok = LedgerStore.close(store)
  end

  test "LedgerStore.rollback_to_origin rolls back multiple blocks atomically and commit_import writes extra_puts atomically",
       %{dir: dir} do
    db_path = Path.join(dir, "rb_origin")
    {:ok, store} = LedgerStore.open(db_path, k: 10)
    tx0 = <<30::256, 0::16-big>>
    tx1 = <<31::256, 0::16-big>>
    tx2 = <<32::256, 0::16-big>>
    h1 = Crypto.blake2b_256("rbo-1")
    h2 = Crypto.blake2b_256("rbo-2")

    :ok = LedgerStore.bulk_put_utxos(store, [{tx0, "u0"}], sync: true)
    :ok = LedgerStore.set_metadata(store, %{epoch: 0})

    :ok =
      LedgerStore.apply_block(
        store,
        %{slot: 10, block_no: 1, hash: h1},
        %{utxo_deletes: [tx0], utxo_inserts: [{tx1, "u1"}], epoch: 1}
      )

    :ok =
      LedgerStore.apply_block(
        store,
        %{slot: 20, block_no: 2, hash: h2},
        %{utxo_deletes: [tx1], utxo_inserts: [{tx2, "u2"}], epoch: 2}
      )

    assert {:ok, :origin} = LedgerStore.rollback_to_origin(store)
    assert {:ok, :origin} = LedgerStore.tip(store)
    assert {:ok, 0} = LedgerStore.epoch(store)
    assert {:ok, "u0"} = LedgerStore.get_utxo(store, tx0)
    assert :not_found = LedgerStore.get_utxo(store, tx1)
    assert :not_found = LedgerStore.get_utxo(store, tx2)
    assert {:ok, :origin} = LedgerStore.rollback_to_origin(store)
    :ok = LedgerStore.close(store)

    imp_path = Path.join(dir, "atomic_import")
    {:ok, imp_store} = LedgerStore.open(imp_path)
    :ok = LedgerStore.begin_import(imp_store)
    :ok = LedgerStore.bulk_put_utxos(imp_store, [{tx0, "u0"}], sync: true)
    :ok = LedgerStore.close(imp_store)

    assert {:error, :incomplete_snapshot_import} = LedgerStore.open(imp_path)

    {:ok, imp_store2} = LedgerStore.open(imp_path, allow_incomplete_import: true)
    t1 = %{slot: 10, block_no: 1, hash: h1}

    assert :ok =
             LedgerStore.commit_import(imp_store2, %{
               tip: t1,
               epoch: 1,
               extra_puts: [{"node:extra", "val-1"}]
             })

    :ok = LedgerStore.close(imp_store2)

    {:ok, reopened} = LedgerStore.open(imp_path)
    assert {:ok, ^t1} = LedgerStore.tip(reopened)
    assert {:ok, "val-1"} = reopened.engine.get(reopened.db, "node:extra")
    :ok = LedgerStore.close(reopened)
  end

  test "Snapshot.import_snapshot with defer_commit keeps incomplete marker until commit_import",
       %{dir: dir} do
    oracle_ledger = Path.expand("../../../../oracle/data/preprod/db/ledger", __DIR__)

    if File.dir?(oracle_ledger) do
      snap_dirs =
        oracle_ledger
        |> File.ls!()
        |> Enum.flat_map(fn name ->
          case Integer.parse(name) do
            {slot, ""} -> [{slot, Path.join(oracle_ledger, name)}]
            _ -> []
          end
        end)
        |> Enum.filter(fn {_slot, p} -> File.regular?(Path.join(p, "meta")) end)
        |> Enum.sort_by(&elem(&1, 0))

      if snap_dirs != [] do
        {_slot, snap_dir} = List.first(snap_dirs)
        db_path = Path.join(dir, "defer_snap")
        {:ok, store} = LedgerStore.open(db_path)

        {:ok, stats} =
          Snapshot.import_snapshot(store, snap_dir,
            max_utxos: 100,
            allow_partial: true,
            defer_commit: true
          )

        assert is_map(stats.commit_meta)
        :ok = LedgerStore.close(store)

        assert {:error, :incomplete_snapshot_import} = LedgerStore.open(db_path)

        {:ok, store2} = LedgerStore.open(db_path, allow_incomplete_import: true)

        assert :ok =
                 LedgerStore.commit_import(
                   store2,
                   Map.put(stats.commit_meta, :extra_puts, [{"node:snap_done", "1"}])
                 )

        :ok = LedgerStore.close(store2)

        {:ok, reopened} = LedgerStore.open(db_path)
        assert {:ok, "1"} = reopened.engine.get(reopened.db, "node:snap_done")
        :ok = LedgerStore.close(reopened)
      end
    end
  end

  test "SEC-14: parse_state_binary fails closed on malformed cert_state and snapshots sections" do
    bad_es = {:array, [{:array, [{:uint, 10}, {:uint, 20}]}, {:uint, 0}, {:uint, 0}]}
    bad_nes = {:array, [{:uint, 5}, {:uint, 0}, {:uint, 0}, bad_es]}
    bad_era_st = {:array, [{:array, []}, bad_nes]}
    bad_era_wrap = {:array, [{:uint, 6}, bad_era_st]}

    bad_telescope =
      {:array, [{:array, [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, bad_era_wrap]}]}

    bad_bin = Cbor.encode({:array, [{:uint, 1}, {:array, [bad_telescope]}]})

    assert {:error, :malformed_ledger_state} = Snapshot.parse_state_binary(bad_bin)

    empty_map = {:map, []}

    valid_cert =
      {:array,
       [
         {:array,
          [
            {:array, [empty_map]},
            {:array, [empty_map, empty_map, empty_map, empty_map]},
            {:array, [{:array, [empty_map]}]}
          ]}
       ]}

    bad_snaps_es = {:array, [{:array, [{:uint, 10}, {:uint, 20}]}, valid_cert, {:uint, 0}]}
    bad_snaps_nes = {:array, [{:uint, 5}, {:uint, 0}, {:uint, 0}, bad_snaps_es]}
    bad_snaps_era_wrap = {:array, [{:uint, 6}, {:array, [{:array, []}, bad_snaps_nes]}]}

    bad_snaps_tel =
      {:array, [{:array, [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, bad_snaps_era_wrap]}]}

    assert {:error, :malformed_snapshots} =
             Cbor.encode({:array, [{:uint, 1}, {:array, [bad_snaps_tel]}]})
             |> Snapshot.parse_state_binary()
  end
end
