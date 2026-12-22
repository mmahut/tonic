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

  test "ChainDB promotes Byron EBB and slot 0 block to Immutable without non_monotonic_slot" do
    cfg_path = Path.join(@bundle_dir, "preprod/config.json")

    if File.exists?(cfg_path) and File.exists?(Path.join(@preprod_imm_dir, "00000.chunk")) do
      data_dir = tmp_dir("tonic_ebb_promote")

      on_exit(fn ->
        File.rm_rf(data_dir)
      end)

      {:ok, base_cfg} =
        Config.load(
          network: :preprod,
          config_path: cfg_path,
          data_dir: data_dir
        )

      cfg = %{base_cfg | k: 1}
      {:ok, db1} = ChainDB.start_link(config: cfg, checkpoint_interval: 16)

      {ebb_raw, ebb_hash} = hd(read_chunk_blocks(@preprod_imm_dir, 0))
      assert {:ok, :adopted, tip0} = ChainDB.add_block(db1, ebb_raw, sync: false)
      assert tip0.hash == ebb_hash

      {blk1_raw, blk1_hash} = build_empty_byron_block(ebb_hash, 0, 0, 1)

      assert {:ok, :adopted, tip1} =
               ChainDB.add_block(db1, blk1_raw, sync: false, validate_header: false)

      assert tip1.hash == blk1_hash
      assert tip1.slot == 0

      {blk2_raw, blk2_hash} = build_empty_byron_block(blk1_hash, 0, 1, 2)

      assert {:ok, :adopted, tip2} =
               ChainDB.add_block(db1, blk2_raw, sync: false, validate_header: false)

      assert tip2.hash == blk2_hash
      assert {:ok, %{point: {0, ^blk1_hash}, block_no: 1}} = ChainDB.immutable_tip(db1)

      {blk3_raw, blk3_hash} = build_empty_byron_block(blk2_hash, 0, 2, 3)

      assert {:ok, :adopted, tip3} =
               ChainDB.add_block(db1, blk3_raw, sync: false, validate_header: false)

      assert tip3.hash == blk3_hash

      assert {:ok, %{point: {1, ^blk2_hash}, block_no: 2}} = ChainDB.immutable_tip(db1)

      :ok = GenServer.stop(db1, :normal)

      {:ok, db2} = ChainDB.start_link(config: cfg, checkpoint_interval: 16)
      assert {:ok, %{point: {2, ^blk3_hash}, block_no: 3}} = ChainDB.tip(db2)
      assert {:ok, %{point: {1, ^blk2_hash}, block_no: 2}} = ChainDB.immutable_tip(db2)
      :ok = GenServer.stop(db2, :normal)
    end
  end

  defp build_empty_byron_block(prev_hash, epoch, slot_in_epoch, block_no) do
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
    {raw_wrapped, dw.hash}
  end

  test "DevnetGenesis applies alonzo extraConfig costModels only to cur_pparams at epoch 0" do
    gen_dir = tmp_dir("tonic_devnet_extra_cms")

    on_exit(fn ->
      File.rm_rf(gen_dir)
    end)

    shelley = %{
      "systemStart" => "2026-01-01T00:00:00Z",
      "slotLength" => 1,
      "activeSlotsCoeff" => 0.5,
      "epochLength" => 100,
      "securityParam" => 10,
      "networkMagic" => 42,
      "networkId" => "Testnet",
      "protocolParams" => %{"protocolVersion" => %{"major" => 10, "minor" => 0}}
    }

    alonzo = %{
      "costModels" => %{"PlutusV1" => [1, 2, 3]},
      "extraConfig" => %{"costModels" => %{"PlutusV1" => [1, 2, 3], "PlutusV2" => [4, 5, 6]}}
    }

    conway = %{
      "plutusV3CostModel" => [7, 8, 9]
    }

    File.write!(Path.join(gen_dir, "shelley-genesis.json"), JSON.encode!(shelley))
    File.write!(Path.join(gen_dir, "alonzo-genesis.json"), JSON.encode!(alonzo))
    File.write!(Path.join(gen_dir, "conway-genesis.json"), JSON.encode!(conway))

    {:ok, loaded} = TonicNode.DevnetGenesis.load(gen_dir)
    ls = loaded.ledger_state

    assert Map.keys(ls.pparams.cost_models) |> Enum.sort() == [:v1, :v2, :v3]
    assert ls.pparams.cost_models[:v2] == [4, 5, 6]
    assert Map.keys(ls.prev_pparams.cost_models) |> Enum.sort() == [:v1, :v3]
    refute Map.has_key?(ls.prev_pparams.cost_models, :v2)

    enact_st = ls.drep_pulser_ratify.ratify_state.enact_state
    assert Map.keys(enact_st.cur_pparams.cost_models) |> Enum.sort() == [:v1, :v3]
    assert Map.keys(enact_st.prev_pparams.cost_models) |> Enum.sort() == [:v1, :v3]
  end
end
