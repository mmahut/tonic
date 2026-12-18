defmodule Storage.ImmutableTest do
  use ExUnit.Case, async: true

  alias Storage.Engine.RocksDB
  alias Storage.Immutable

  setup do
    dir =
      Path.join(
        System.tmp_dir!(),
        "tonic_imm_#{System.unique_integer([:positive, :monotonic])}"
      )

    on_exit(fn -> File.rm_rf(dir) end)
    {:ok, dir: dir}
  end

  test "append, lookup by slot and persisted Engine hash index, cross chunks, and reopen", %{
    dir: dir
  } do
    {:ok, eng} = RocksDB.open(Path.join(dir, "idx"))
    imm_dir = Path.join(dir, "immutable")
    {:ok, db} = Immutable.open(imm_dir, chunk_size: 100, engine: {RocksDB, eng})
    assert Immutable.tip(db) == nil

    h1 = Crypto.blake2b_256("block-1")
    h2 = Crypto.blake2b_256("block-2")
    h3 = Crypto.blake2b_256("block-3")

    hdr = Cbor.encode({:array, [{:uint, 1}, {:bytes, "hdr"}]})
    b1 = Cbor.encode({:array, [{:uint, 7}, {:array, [{:raw, hdr}, {:bytes, "body"}]}]})

    {:ok, db, e1} = Immutable.append(db, %{slot: 5, hash: h1, bytes: b1})
    {:ok, db, e2} = Immutable.append(db, %{slot: 50, hash: h2, bytes: "payload-two"})
    {:ok, db, e3} = Immutable.append(db, %{slot: 105, hash: h3, bytes: "payload-three"})

    assert e1.chunk_no == 0 and e1.rel_slot == 6
    assert binary_part(b1, e1.header_offset, e1.header_size) == hdr
    assert e2.chunk_no == 0 and e2.rel_slot == 51
    assert e3.chunk_no == 1 and e3.rel_slot == 6
    assert Immutable.chunks(db) == [0, 1]
    assert Immutable.tip(db).header_hash == h3

    assert {:error, :non_monotonic_slot} =
             Immutable.append(db, %{slot: 105, hash: Crypto.blake2b_256("dup"), bytes: "x"})

    assert {:ok, ^b1, ^e1} = Immutable.get_by_slot(db, 5)
    assert {:ok, "payload-two", ^e2} = Immutable.get_by_hash(db, h2)
    assert {:ok, "payload-three", ^e3} = Immutable.get_by_slot(db, 105)
    assert :not_found = Immutable.get_by_slot(db, 6)

    assert {:ok, %{blocks: 2}} = Immutable.verify_chunk(imm_dir, 0)
    assert {:ok, %{blocks: 1}} = Immutable.verify_chunk(imm_dir, 1)

    {:ok, reopened} = Immutable.open(imm_dir, chunk_size: 100, engine: {RocksDB, eng})
    assert reopened.hash_index == %{}
    assert Immutable.tip(reopened).header_hash == h3
    assert {:ok, "payload-two", _} = Immutable.get_by_hash(reopened, h2)
    :ok = RocksDB.close(eng)
  end

  test "M1: orphaned new chunk without primary is cleaned up and never resurrects as fake EBB", %{
    dir: dir
  } do
    {:ok, db} = Immutable.open(dir, chunk_size: 10)
    h1 = Crypto.blake2b_256("slot-3")
    h2 = Crypto.blake2b_256("slot-13")
    b1 = Cbor.encode({:array, [{:uint, 7}, {:bytes, "b1"}]})
    b2 = Cbor.encode({:array, [{:uint, 7}, {:bytes, "b2"}]})

    {:ok, db, _} = Immutable.append(db, %{slot: 3, hash: h1, bytes: b1})
    {:ok, _db, _} = Immutable.append(db, %{slot: 13, hash: h2, bytes: b2})

    File.rm!(Immutable.chunk_path(dir, 1, "primary"))

    {:ok, recovered} = Immutable.open(dir, chunk_size: 10)
    assert Immutable.chunks(recovered) == [0]
    assert Immutable.tip(recovered).header_hash == h1
    refute File.exists?(Immutable.chunk_path(dir, 1, "chunk"))
    refute File.exists?(Immutable.chunk_path(dir, 1, "secondary"))

    {:ok, recovered2, e2} = Immutable.append(recovered, %{slot: 13, hash: h2, bytes: b2})
    assert e2.rel_slot == 4 and e2.is_ebb == false
    assert {:ok, [only_entry]} = Immutable.read_chunk_entries(dir, 1)
    assert only_entry.rel_slot == 4 and only_entry.is_ebb == false
    assert {:ok, %{blocks: 1}} = Immutable.verify_chunk(dir, 1)
    assert Immutable.tip(recovered2).header_hash == h2
  end

  test "crash recovery truncates partial trailing writes and respects foreign lock file", %{
    dir: dir
  } do
    imm_dir = Path.join(dir, "immutable")
    {:ok, db} = Immutable.open(imm_dir, chunk_size: 100)
    h1 = Crypto.blake2b_256("good-1")
    h2 = Crypto.blake2b_256("good-2")
    b1 = Cbor.encode({:array, [{:uint, 7}, {:bytes, "block-one-bytes"}]})
    b2 = Cbor.encode({:array, [{:uint, 7}, {:bytes, "block-two-bytes"}]})

    {:ok, db, _} = Immutable.append(db, %{slot: 1, hash: h1, bytes: b1})
    {:ok, _db, _} = Immutable.append(db, %{slot: 2, hash: h2, bytes: b2})

    File.write!(Immutable.chunk_path(imm_dir, 0, "chunk"), "garbage-partial", [:append])
    File.write!(Immutable.chunk_path(imm_dir, 0, "secondary"), <<1, 2, 3, 4, 5>>, [:append])
    File.write!(Immutable.chunk_path(imm_dir, 0, "primary"), <<9, 9>>, [:append])

    {:ok, recovered} = Immutable.open(imm_dir, chunk_size: 100)
    assert Immutable.tip(recovered).header_hash == h2
    assert {:ok, %{blocks: 2}} = Immutable.verify_chunk(imm_dir, 0)
    assert {:ok, ^b2, _} = Immutable.get_by_slot(recovered, 2)

    File.write!(Path.join(dir, "lock"), "")
    File.write!(Immutable.chunk_path(imm_dir, 0, "chunk"), "extra", [:append])
    size_before = File.stat!(Immutable.chunk_path(imm_dir, 0, "chunk")).size
    {:ok, _ro} = Immutable.open(imm_dir, chunk_size: 100)
    assert File.stat!(Immutable.chunk_path(imm_dir, 0, "chunk")).size == size_before
  end

  test "opens and CRC-verifies real cardano-node preprod immutable chunk fast when present" do
    oracle_imm = Path.expand("../../../../oracle/data/preprod/db/immutable", __DIR__)

    if File.dir?(oracle_imm) do
      {open_us, {:ok, db}} = :timer.tc(fn -> Immutable.open(oracle_imm) end)
      assert open_us < 2_000_000
      assert db.hash_index == %{}

      chunks = Immutable.chunks(db)

      case Enum.drop(chunks, -1) |> List.last() do
        nil ->
          :ok

        chunk_no ->
          {:ok, entries} = Immutable.read_chunk_entries(oracle_imm, chunk_no)
          assert length(entries) > 0

          assert {:ok, %{blocks: count, bytes: bytes}} =
                   Immutable.verify_chunk(oracle_imm, chunk_no)

          assert count == length(entries)
          assert bytes > 0

          first = hd(entries)

          assert {:ok, raw_block, ^first} =
                   Immutable.get_by_chunk_rel(oracle_imm, chunk_no, first.rel_slot)

          assert byte_size(raw_block) == first.block_size

          header_slice = binary_part(raw_block, first.header_offset, first.header_size)
          assert Crypto.blake2b_256(header_slice) == first.header_hash
      end
    end
  end

  test "N11: append returns {:error, reason} instead of raising on unwritable chunk file", %{
    dir: dir
  } do
    imm_dir = Path.join(dir, "ro_imm")
    {:ok, db} = Immutable.open(imm_dir, chunk_size: 100)
    h1 = Crypto.blake2b_256("imm-ro-1")
    h2 = Crypto.blake2b_256("imm-ro-2")

    {:ok, db, _} = Immutable.append(db, %{slot: 1, hash: h1, bytes: "block-1"})
    chunk_file = Immutable.chunk_path(imm_dir, 0, "chunk")
    File.chmod!(chunk_file, 0o444)
    on_exit(fn -> File.chmod(chunk_file, 0o644) end)

    assert {:error, reason} = Immutable.append(db, %{slot: 2, hash: h2, bytes: "block-2"})
    assert reason in [:eacces, :eperm, :erofs]
  end

  test "Storage.Fs.sync_dir returns :ok on a valid directory", %{dir: dir} do
    sync_dir = Path.join(dir, "fsync_dir")
    File.mkdir_p!(sync_dir)
    assert :ok = Storage.Fs.sync_dir(sync_dir)
  end

  test "appends EBB and regular block sharing slot 0 monotonically", %{dir: dir} do
    imm_dir = Path.join(dir, "ebb_imm")
    {:ok, db} = Immutable.open(imm_dir, chunk_size: 100, index_hashes: true)
    h_ebb = Crypto.blake2b_256("ebb-slot-0")
    h_blk = Crypto.blake2b_256("blk-slot-0")
    b_ebb = Cbor.encode({:array, [{:uint, 0}, {:bytes, "ebb"}]})
    b_blk = Cbor.encode({:array, [{:uint, 1}, {:bytes, "blk"}]})

    assert {:ok, db, e_ebb} =
             Immutable.append(db, %{slot: 0, hash: h_ebb, bytes: b_ebb, is_ebb: true})

    assert e_ebb.rel_slot == 0
    assert e_ebb.is_ebb == true

    assert {:ok, db, e_blk} =
             Immutable.append(db, %{slot: 0, hash: h_blk, bytes: b_blk, is_ebb: false})

    assert e_blk.rel_slot == 1
    assert e_blk.is_ebb == false
    assert {:ok, ^b_ebb, _} = Immutable.get_by_hash(db, h_ebb)
    assert {:ok, ^b_blk, _} = Immutable.get_by_hash(db, h_blk)
    assert {:ok, ^b_blk, _} = Immutable.get_by_slot(db, 0)
    assert {:ok, %{blocks: 2}} = Immutable.verify_chunk(imm_dir, 0)

    {:ok, reopened} = Immutable.open(imm_dir, chunk_size: 100, index_hashes: true)
    assert Immutable.tip(reopened).header_hash == h_blk
    assert {:ok, ^b_ebb, _} = Immutable.get_by_hash(reopened, h_ebb)
    assert {:ok, ^b_blk, _} = Immutable.get_by_hash(reopened, h_blk)
  end
end
