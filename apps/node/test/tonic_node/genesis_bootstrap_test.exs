defmodule TonicNode.GenesisBootstrapTest do
  use ExUnit.Case, async: false

  alias TonicNode.{ChainDB, Config, PublicGenesis}

  @bundle_dir "/nix/store/ygviwwvgx177x52k72cqg5r4hg1dm6mv-cardano-node-bundle-11.1.3/share/cardano-node"
  @preprod_imm_dir "/home/spark/code/tonic/oracle/data/preprod/db/immutable"

  defp tmp_dir(prefix) do
    dir = Path.join(System.tmp_dir!(), "#{prefix}_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    dir
  end

  defp read_chunk_blocks(imm_dir, chunk) do
    chunk_bin = File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".chunk"))

    sec_bin =
      File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".secondary"))

    entries =
      for <<block_offset::64-big, _::16, _::16, _::32, header_hash::binary-size(32),
            _::64 <- sec_bin>> do
        {block_offset, header_hash}
      end

    offsets = Enum.map(entries, &elem(&1, 0)) |> Enum.drop(1) |> Kernel.++([byte_size(chunk_bin)])

    Enum.zip(entries, offsets)
    |> Enum.map(fn {{offset, expected_hash}, next_offset} ->
      {binary_part(chunk_bin, offset, next_offset - offset), expected_hash}
    end)
  end

  test "PublicGenesis loads Preview, Preprod, and Mainnet configs cleanly with verified hashes" do
    if File.exists?(Path.join(@bundle_dir, "preview/config.json")) do
      {:ok, prev_cfg} =
        Config.load(
          network: :preview,
          config_path: Path.join(@bundle_dir, "preview/config.json")
        )

      {:ok, prev_gen} = PublicGenesis.load(prev_cfg)
      assert prev_gen.mode == :post_byron
      assert prev_gen.byron_state == nil
      assert prev_gen.byron_pbft == nil
      assert prev_gen.ledger_state.era == :alonzo
      assert prev_gen.ledger_state.pparams.protocol_version == {6, 0}
      assert prev_gen.ledger_state.pparams.d == {1, 1}
      assert map_size(prev_gen.utxos) > 0

      {:ok, prep_cfg} =
        Config.load(
          network: :preprod,
          config_path: Path.join(@bundle_dir, "preprod/config.json")
        )

      {:ok, prep_gen} = PublicGenesis.load(prep_cfg)
      assert prep_gen.mode == :byron
      assert prep_gen.byron_state != nil
      assert prep_gen.byron_pbft != nil
      assert prep_gen.ledger_state.era == :byron
      assert {:nonce, _} = prep_gen.praos_state.epoch_nonce

      {:ok, main_cfg} =
        Config.load(
          network: :mainnet,
          config_path: Path.join(@bundle_dir, "mainnet/config.json")
        )

      {:ok, main_gen} = PublicGenesis.load(main_cfg)
      assert main_gen.mode == :byron
      assert main_gen.ledger_state.era == :byron
      assert main_gen.ledger_state.network_id == 1
      assert map_size(main_gen.byron_state.utxo) == 14_505
    end
  end

  test "ChainDB boots fresh from Preprod genesis, survives Byron restart, hands off to Shelley, and restarts cleanly" do
    cfg_path = Path.join(@bundle_dir, "preprod/config.json")

    if File.exists?(cfg_path) and File.exists?(Path.join(@preprod_imm_dir, "00000.chunk")) do
      data_dir = tmp_dir("tonic_preprod_genesis")

      on_exit(fn ->
        File.rm_rf(data_dir)
      end)

      {:ok, cfg} =
        Config.load(
          network: :preprod,
          config_path: cfg_path,
          data_dir: data_dir,
          validate_headers: true
        )

      {:ok, db1} = ChainDB.start_link(config: cfg, checkpoint_interval: 16)
      assert {:ok, %{point: :origin, block_no: 0}} = ChainDB.tip(db1)

      byron_blocks = Enum.flat_map(0..3, &read_chunk_blocks(@preprod_imm_dir, &1))
      assert length(byron_blocks) == 46

      for {raw, expected_hash} <- byron_blocks do
        assert {:ok, :adopted, tip} = ChainDB.add_block(db1, raw, sync: false)
        assert tip.hash == expected_hash
      end

      assert {:ok, %{block_no: 45} = tip_ep3} = ChainDB.tip(db1)
      assert ChainDB.ledger_state(db1).epoch == 3
      assert ChainDB.ledger_state(db1).era == :byron

      :ok = GenServer.stop(db1, :normal)

      {:ok, db2} = ChainDB.start_link(config: cfg, checkpoint_interval: 16)
      assert {:ok, ^tip_ep3} = ChainDB.tip(db2)
      assert ChainDB.ledger_state(db2).era == :byron

      shelley_blocks = read_chunk_blocks(@preprod_imm_dir, 4)
      assert length(shelley_blocks) == 1_080

      for {raw, expected_hash} <- shelley_blocks do
        assert {:ok, :adopted, tip} = ChainDB.add_block(db2, raw, sync: false)
        assert tip.hash == expected_hash
      end

      ls_ep4 = ChainDB.ledger_state(db2)
      assert ls_ep4.era == :shelley
      assert ls_ep4.epoch == 4
      assert map_size(ls_ep4.pools) == 3
      assert map_size(ls_ep4.ppup.proposals) == 7
      assert {:ok, tip_ep4} = ChainDB.tip(db2)

      :ok = GenServer.stop(db2, :normal)

      {:ok, db3} = ChainDB.start_link(config: cfg, checkpoint_interval: 16)
      assert {:ok, ^tip_ep4} = ChainDB.tip(db3)
      ls_restarted = ChainDB.ledger_state(db3)
      assert ls_restarted.era == :shelley
      assert ls_restarted.epoch == 4
      assert map_size(ls_restarted.pools) == 3
      :ok = GenServer.stop(db3, :normal)
    end
  end

  test "non-extending post-Byron block during Byron sync preserves byron_state until handoff" do
    cfg_path = Path.join(@bundle_dir, "preprod/config.json")

    if File.exists?(cfg_path) and File.exists?(Path.join(@preprod_imm_dir, "00004.chunk")) do
      data_dir = tmp_dir("tonic_preprod_out_of_order")

      on_exit(fn ->
        File.rm_rf(data_dir)
      end)

      {:ok, cfg} =
        Config.load(
          network: :preprod,
          config_path: cfg_path,
          data_dir: data_dir,
          validate_headers: true
        )

      {:ok, db} = ChainDB.start_link(config: cfg, checkpoint_interval: 16)

      byron_blocks = Enum.flat_map(0..3, &read_chunk_blocks(@preprod_imm_dir, &1))
      shelley_blocks = read_chunk_blocks(@preprod_imm_dir, 4)

      {first_byron, remaining_byron} = Enum.split(byron_blocks, 31)
      {first_shelley, next_shelley} = hd(shelley_blocks)

      for {raw, expected_hash} <- first_byron do
        assert {:ok, :adopted, tip} = ChainDB.add_block(db, raw, sync: false)
        assert tip.hash == expected_hash
      end

      assert {:ok, :stored_non_extending, tip_before} =
               ChainDB.add_block(db, first_shelley, sync: false)

      assert tip_before.block_no == 30
      assert ChainDB.ledger_state(db).era == :byron
      assert :sys.get_state(db).byron_state != nil

      for {raw, expected_hash} <- remaining_byron do
        assert {:ok, :adopted, tip} = ChainDB.add_block(db, raw, sync: false)
        assert tip.hash == expected_hash or tip.hash == next_shelley
      end

      if ChainDB.ledger_state(db).era == :byron do
        assert {:ok, :adopted, _tip} =
                 ChainDB.add_block(db, elem(Enum.at(shelley_blocks, 1), 0), sync: false)
      else
        assert {:ok, %{point: {86_400, tip_hash}}} = ChainDB.tip(db)
        assert tip_hash == next_shelley
      end

      assert ChainDB.ledger_state(db).era == :shelley
      assert ChainDB.ledger_state(db).epoch == 4
      assert :sys.get_state(db).byron_state == nil

      :ok = GenServer.stop(db, :normal)
    end
  end
end
