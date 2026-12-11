defmodule Storage.EngineTest do
  use ExUnit.Case, async: true

  alias Storage.Engine.RocksDB

  @tag :tmp_dir
  test "RocksDB satisfies full Storage.Engine behaviour contract", %{tmp_dir: dir} do
    db_path = Path.join(dir, "ledger")
    assert {:ok, db} = RocksDB.open(db_path)

    assert :not_found = RocksDB.get(db, "k1")
    assert :ok = RocksDB.put(db, "k1", "v1", sync: true)
    assert {:ok, "v1"} = RocksDB.get(db, "k1")
    assert :ok = RocksDB.delete(db, "k1", sync: true)
    assert :not_found = RocksDB.get(db, "k1")

    assert :ok =
             RocksDB.atomic_batch(
               db,
               [
                 {:put, "utxo:01", "a"},
                 {:put, "utxo:02", "b"},
                 {:put, "utxo:03", "c"},
                 {:put, "pool:01", "p"}
               ],
               sync: true
             )

    assert {:ok, [{"utxo:01", "a"}, {"utxo:02", "b"}, {"utxo:03", "c"}]} =
             RocksDB.range_iter(db, nil, prefix: "utxo:")

    assert {:ok, [{"utxo:02", "b"}]} =
             RocksDB.range_iter(db, "utxo:02", prefix: "utxo:", limit: 1)

    assert {:ok, [{"utxo:01", "a"}, {"utxo:02", "b"}, {"utxo:03", "c"}]} =
             RocksDB.range_iter(db, "aaaa", prefix: "utxo:")

    assert {:ok, 3} =
             RocksDB.range_fold(db, nil, 0, fn {_k, _v}, acc -> acc + 1 end, prefix: "utxo:")

    assert {:ok, snap} = RocksDB.snapshot(db)
    assert :ok = RocksDB.put(db, "utxo:02", "b_updated", sync: true)
    assert :ok = RocksDB.put(db, "utxo:04", "d", sync: true)

    assert {:ok, "b"} = RocksDB.snapshot_get(db, snap, "utxo:02")
    assert :not_found = RocksDB.snapshot_get(db, snap, "utxo:04")

    assert {:ok, [{"utxo:01", "a"}, {"utxo:02", "b"}, {"utxo:03", "c"}]} =
             RocksDB.snapshot_range_iter(db, snap, nil, prefix: "utxo:")

    assert {:ok, "abc"} =
             RocksDB.snapshot_range_fold(
               db,
               snap,
               nil,
               "",
               fn {_k, v}, acc -> acc <> v end,
               prefix: "utxo:"
             )

    assert :ok = RocksDB.release_snapshot(snap)
    assert {:ok, "b_updated"} = RocksDB.get(db, "utxo:02")

    cp_path = Path.join(dir, "checkpoint_1")
    assert :ok = RocksDB.checkpoint(db, cp_path)
    assert :ok = RocksDB.delete(db, "utxo:01", sync: true)
    assert :ok = RocksDB.close(db)

    assert {:ok, cp_db} = RocksDB.open(cp_path)
    assert {:ok, "a"} = RocksDB.get(cp_db, "utxo:01")
    assert {:ok, "b_updated"} = RocksDB.get(cp_db, "utxo:02")
    assert :ok = RocksDB.close(cp_db)
  end
end
