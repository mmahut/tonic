defmodule Storage.VolatileTest do
  use ExUnit.Case, async: true

  alias Storage.{Immutable, Volatile}

  setup do
    dir =
      Path.join(
        System.tmp_dir!(),
        "tonic_vol_#{System.unique_integer([:positive, :monotonic])}"
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {:ok, dir: dir}
  end

  test "tracks competing forks, rolls files, recovers active tail, detects gaps, promotes, and rejects historical corruption",
       %{
         dir: dir
       } do
    vol_dir = Path.join(dir, "volatile")
    imm_dir = Path.join(dir, "immutable")
    {:ok, db} = Volatile.open(vol_dir, blocks_per_file: 2)
    {:ok, imm} = Immutable.open(imm_dir, chunk_size: 100)
    genesis = <<0::256>>

    h1 = Crypto.blake2b_256("v1")
    h2a = Crypto.blake2b_256("v2a")
    h2b = Crypto.blake2b_256("v2b")
    h3b = Crypto.blake2b_256("v3b")
    h4b = Crypto.blake2b_256("v4b")

    {:ok, db, _} =
      Volatile.put_block(db, %{slot: 10, block_no: 1, hash: h1, prev_hash: genesis, bytes: "b1"})

    {:ok, db, _} =
      Volatile.put_block(db, %{slot: 20, block_no: 2, hash: h2a, prev_hash: h1, bytes: "b2a"})

    {:ok, db, _} =
      Volatile.put_block(db, %{slot: 21, block_no: 2, hash: h2b, prev_hash: h1, bytes: "b2b"})

    {:ok, db, _} =
      Volatile.put_block(db, %{slot: 30, block_no: 3, hash: h3b, prev_hash: h2b, bytes: "b3b"})

    {:ok, db, _} =
      Volatile.put_block(db, %{slot: 40, block_no: 4, hash: h4b, prev_hash: h3b, bytes: "b4b"})

    assert Volatile.count(db) == 5
    assert length(Volatile.successors(db, h1)) == 2

    [best | _] = Volatile.tips(db)
    assert best.hash == h4b

    assert {:ok, chain} = Volatile.chain_to_tip(db, h4b, :origin)
    assert Enum.map(chain, & &1.hash) == [h1, h2b, h3b, h4b]

    assert {:ok, "b4b", _} = Volatile.get_block(db, h4b)

    File.write!(Volatile.block_file_path(vol_dir, 2), <<"TNV1", 0, 0, 1, 0, "partial">>, [:append])

    {:ok, reopened} = Volatile.open(vol_dir, blocks_per_file: 2)
    assert Volatile.count(reopened) == 5
    assert {:ok, "b4b", _} = Volatile.get_block(reopened, h4b)

    {:ok, vol_after, imm_after, promoted} = Volatile.promote_to_immutable(reopened, imm, h4b, 2)
    assert promoted == 2
    assert Immutable.tip(imm_after).header_hash == h2b
    assert {:ok, "b1", _} = Immutable.get_by_slot(imm_after, 10)
    assert {:ok, "b2b", _} = Immutable.get_by_slot(imm_after, 21)

    assert {:error, {:missing_ancestor, ^h1}} = Volatile.chain_to_tip(vol_after, h4b, :origin)
    assert {:ok, tail_chain} = Volatile.chain_to_tip(vol_after, h4b, h2b)
    assert Enum.map(tail_chain, & &1.hash) == [h3b, h4b]

    File.write!(Volatile.block_file_path(vol_dir, 1), "corrupt-middle", [:append])
    assert {:error, {:corrupt_volatile_file, 1, _}} = Volatile.open(vol_dir, blocks_per_file: 2)
  end

  test "N11: put_block returns {:error, reason} instead of raising on unwritable file", %{
    dir: dir
  } do
    vol_dir = Path.join(dir, "ro_vol")
    {:ok, db} = Volatile.open(vol_dir, blocks_per_file: 4)
    genesis = <<0::256>>
    h1 = Crypto.blake2b_256("v-ro-1")
    h2 = Crypto.blake2b_256("v-ro-2")

    {:ok, db, info} =
      Volatile.put_block(db, %{slot: 1, block_no: 0, hash: h1, prev_hash: genesis, bytes: "b1"})

    file_path = Volatile.block_file_path(vol_dir, info.file_id)
    File.chmod!(file_path, 0o444)
    on_exit(fn -> File.chmod(file_path, 0o644) end)

    assert {:error, reason} =
             Volatile.put_block(db, %{slot: 2, block_no: 1, hash: h2, prev_hash: h1, bytes: "b2"})

    assert reason in [:eacces, :eperm, :erofs]
  end

  test "recovers truncated file when trailing empty file exists and repairs corrupt non-tail file with option",
       %{dir: dir} do
    vol_dir = Path.join(dir, "empty_tail_vol")
    {:ok, db} = Volatile.open(vol_dir, blocks_per_file: 1)
    genesis = <<0::256>>
    h1 = Crypto.blake2b_256("et-1")
    h2 = Crypto.blake2b_256("et-2")

    {:ok, db, _} =
      Volatile.put_block(db, %{slot: 1, block_no: 0, hash: h1, prev_hash: genesis, bytes: "b1"})

    {:ok, _db, _} =
      Volatile.put_block(db, %{slot: 2, block_no: 1, hash: h2, prev_hash: h1, bytes: "b2"})

    File.write!(Volatile.block_file_path(vol_dir, 1), <<"TNV1", 0, 0, 1>>, [:append])
    File.write!(Volatile.block_file_path(vol_dir, 2), <<>>)

    {:ok, reopened} = Volatile.open(vol_dir, blocks_per_file: 1)
    assert Volatile.count(reopened) == 2
    refute File.exists?(Volatile.block_file_path(vol_dir, 2))

    File.write!(Volatile.block_file_path(vol_dir, 0), <<"bad-tail">>, [:append])
    assert {:error, {:corrupt_volatile_file, 0, _}} = Volatile.open(vol_dir, blocks_per_file: 1)

    assert {:ok, recovered} =
             Volatile.open(vol_dir, blocks_per_file: 1, recover_corrupt_files: true)

    assert Volatile.count(recovered) == 2
  end

  test "supports unsynced batched puts followed by explicit sync and reopen", %{dir: dir} do
    vol_dir = Path.join(dir, "batch_sync_vol")
    {:ok, db} = Volatile.open(vol_dir, blocks_per_file: 4)
    genesis = <<0::256>>
    h1 = Crypto.blake2b_256("bs-1")
    h2 = Crypto.blake2b_256("bs-2")

    {:ok, db, _} =
      Volatile.put_block(db, %{slot: 1, block_no: 0, hash: h1, prev_hash: genesis, bytes: "b1"},
        sync: false
      )

    {:ok, db, _} =
      Volatile.put_block(db, %{slot: 2, block_no: 1, hash: h2, prev_hash: h1, bytes: "b2"},
        sync: false
      )

    assert :ok = Volatile.sync(db)

    {:ok, reopened} = Volatile.open(vol_dir, blocks_per_file: 4)
    assert Volatile.count(reopened) == 2
    assert {:ok, "b1", _} = Volatile.get_block(reopened, h1)
    assert {:ok, "b2", _} = Volatile.get_block(reopened, h2)
  end
end
