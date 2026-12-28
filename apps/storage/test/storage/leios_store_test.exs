defmodule Storage.LeiosStoreTest do
  use ExUnit.Case, async: true

  alias Storage.LeiosStore

  @tag :tmp_dir
  test "persists EBs, transactions, announcements, and handles seen tx slot rollback", %{
    tmp_dir: dir
  } do
    path = Path.join(dir, "leios")
    assert {:ok, store} = LeiosStore.open(path)

    eb_hash = :crypto.strong_rand_bytes(32)
    rb_hash = :crypto.strong_rand_bytes(32)
    tx1 = :crypto.strong_rand_bytes(32)
    tx2 = :crypto.strong_rand_bytes(32)
    tx3 = :crypto.strong_rand_bytes(32)
    raw1 = <<1, 2, 3, 4>>
    raw2 = <<5, 6, 7, 8>>

    assert false == LeiosStore.has_eb?(store, eb_hash)

    assert :ok =
             LeiosStore.put_eb(store, eb_hash, %{slot: 100, eb_hash: eb_hash, refs: [{tx1, 4}]})

    assert true == LeiosStore.has_eb?(store, eb_hash)
    assert {:ok, %{slot: 100, eb_hash: ^eb_hash}} = LeiosStore.get_eb(store, eb_hash)

    assert :ok = LeiosStore.put_txs(store, [{tx1, raw1}, {tx2, raw2}])
    assert true == LeiosStore.has_tx?(store, tx1)
    assert {:ok, ^raw2} = LeiosStore.get_tx(store, tx2)
    assert false == LeiosStore.has_tx?(store, tx3)

    assert :ok =
             LeiosStore.put_announcement(store, rb_hash, %{slot: 99, eb_hash: eb_hash, size: 123})

    assert {:ok, %{slot: 99, eb_hash: ^eb_hash, size: 123}} =
             LeiosStore.get_announcement(store, rb_hash)

    assert :ok = LeiosStore.mark_seen_txs(store, 100, [tx1])
    assert :ok = LeiosStore.mark_seen_txs(store, 105, [tx2, tx3])
    assert true == LeiosStore.seen_tx?(store, tx1)
    assert true == LeiosStore.seen_tx?(store, tx2)
    assert true == LeiosStore.seen_tx?(store, tx3)
    assert false == LeiosStore.seen_before_slot?(store, tx1, 100)
    assert true == LeiosStore.seen_before_slot?(store, tx1, 101)
    assert false == LeiosStore.seen_before_slot?(store, tx2, 105)
    assert true == LeiosStore.seen_before_slot?(store, tx2, 106)
    assert false == LeiosStore.seen_before_slot?(store, :crypto.strong_rand_bytes(32), 200)

    assert :ok = LeiosStore.rollback_seen(store, 100)
    assert true == LeiosStore.seen_tx?(store, tx1)
    assert false == LeiosStore.seen_tx?(store, tx2)
    assert false == LeiosStore.seen_tx?(store, tx3)
    assert false == LeiosStore.seen_before_slot?(store, tx2, 200)

    assert :ok = LeiosStore.close(store)
  end
end
