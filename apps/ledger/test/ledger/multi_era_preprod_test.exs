defmodule Ledger.MultiEraPreprodTest do
  use ExUnit.Case, async: true

  alias Codec.Byron
  alias Consensus.Praos.State, as: PraosState
  alias Consensus.SlotClock
  alias Consensus.Tpraos.{HeaderValidator, Overlay}
  alias Ledger.{EpochBoundary, Fee, PParams, State}
  alias Ledger.Byron.Genesis, as: ByronGenesis
  alias Ledger.Byron.Rules, as: ByronRules
  alias Ledger.Byron.State, as: ByronState
  alias Ledger.Byron.Update, as: ByronUpdate
  alias Ledger.Rules.{Bbody, Certs, Ppup}

  @preprod_imm_dir "/home/spark/code/tonic/oracle/data/preprod/db/immutable"
  @preprod_cfg_dir "/nix/store/ygviwwvgx177x52k72cqg5r4hg1dm6mv-cardano-node-bundle-11.1.3/share/cardano-node/preprod"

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

  defp pool_distr_from_snapshot(%{stake: stake_map, delegations: delegs_map, pools: snap_pools}) do
    {stakes_by_pool, total_stake, delegs_seen} =
      Enum.reduce(delegs_map, {%{}, 0, MapSet.new()}, fn {cred, pid}, {acc, tot, seen} ->
        if Map.has_key?(snap_pools, pid) do
          coin = Map.get(stake_map, cred, 0)
          {Map.update(acc, pid, coin, &(&1 + coin)), tot + coin, MapSet.put(seen, pid)}
        else
          {acc, tot, seen}
        end
      end)

    denom = max(total_stake, 1)

    Enum.reduce(snap_pools, %{}, fn {pid, pool}, acc ->
      num_del = Map.get(pool, :num_delegators, 0)
      p_stake = Map.get(stakes_by_pool, pid, 0)

      if num_del > 0 or MapSet.member?(delegs_seen, pid) or p_stake > 0 do
        Map.put(acc, pid, %{stake: p_stake, total_stake: denom, vrf_hash: pool.vrf})
      else
        acc
      end
    end)
  end

  test "Ppup validates proposers, epochs, PV progression, and adopts quorum updates" do
    gk1 = <<1::224>>
    gk2 = <<2::224>>
    gk3 = <<3::224>>

    state =
      State.new(
        epoch: 4,
        update_quorum: 2,
        pparams: %PParams{protocol_version: {2, 0}, d: {1, 1}},
        prev_pparams: %PParams{protocol_version: {2, 0}, d: {1, 1}},
        gen_delegs: %{
          gk1 => %{delegate: <<11::224>>, vrf: <<21::256>>},
          gk2 => %{delegate: <<12::224>>, vrf: <<22::256>>}
        }
      )

    ctx = %{next_epoch_first_slot: 518_400, stability_window: 86_400}

    assert {:error, "NonGenesisUpdatePPUP"} =
             Ppup.apply_update(state, {%{gk3 => %{14 => {3, 0}}}, 4}, 100_000, ctx)

    assert {:error, "PPUpdateWrongEpoch"} =
             Ppup.apply_update(state, {%{gk1 => %{14 => {3, 0}}}, 5}, 100_000, ctx)

    assert {:error, "PVCannotFollowPPUP"} =
             Ppup.apply_update(state, {%{gk1 => %{14 => {4, 0}}}, 4}, 100_000, ctx)

    assert {:ok, s1} =
             Ppup.apply_update(
               state,
               {%{gk1 => %{14 => {3, 0}, 12 => {1, 2}}}, 4},
               100_000,
               ctx
             )

    assert {:ok, s2} =
             Ppup.apply_update(
               s1,
               {%{gk2 => %{14 => {3, 0}, 12 => {1, 2}}}, 4},
               100_020,
               ctx
             )

    adopted = Ppup.adopt_epoch_ppup(s2)
    assert adopted.pparams.protocol_version == {3, 0}
    assert adopted.pparams.d == {1, 2}
    assert adopted.ppup.proposals == %{}

    assert {:ok, s_future} =
             Ppup.apply_update(
               state,
               {%{gk1 => %{14 => {2, 1}}}, 5},
               500_000,
               ctx
             )

    rolled = Ppup.adopt_epoch_ppup(s_future)
    assert rolled.pparams.protocol_version == {2, 0}
    assert Map.has_key?(rolled.ppup.proposals, gk1)
  end

  test "Ppup enforces 2*stability_window cutoff and votedFuturePParams block size guard" do
    gk1 = <<1::224>>
    gk2 = <<2::224>>

    state =
      State.new(
        epoch: 20,
        update_quorum: 2,
        pparams: %PParams{
          protocol_version: {7, 0},
          max_tx_size: 16_384,
          max_block_header_size: 1_100,
          max_block_body_size: 90_112
        },
        prev_pparams: %PParams{protocol_version: {7, 0}},
        gen_delegs: %{
          gk1 => %{delegate: <<11::224>>, vrf: <<21::256>>},
          gk2 => %{delegate: <<12::224>>, vrf: <<22::256>>}
        }
      )

    ctx = %{next_epoch_first_slot: 1_814_400, stability_window: 25_920}
    upd = %{14 => {8, 0}}

    assert {:ok, s_cur} = Ppup.apply_update(state, {%{gk1 => upd}, 20}, 1_762_559, ctx)
    assert Map.has_key?(s_cur.ppup.proposals, gk1)

    assert {:error, "PPUpdateWrongEpoch"} =
             Ppup.apply_update(state, {%{gk1 => upd}, 21}, 1_762_559, ctx)

    assert {:error, "PPUpdateWrongEpoch"} =
             Ppup.apply_update(state, {%{gk1 => upd}, 20}, 1_762_560, ctx)

    assert {:ok, s_edge} = Ppup.apply_update(state, {%{gk1 => upd}, 21}, 1_762_560, ctx)
    assert Map.has_key?(s_edge.ppup.future_proposals, gk1)

    assert {:ok, s_preview} = Ppup.apply_update(state, {%{gk1 => upd}, 21}, 1_775_612, ctx)
    assert Map.has_key?(s_preview.ppup.future_proposals, gk1)

    bad_upd = %{1 => 90_000}
    assert {:ok, b1} = Ppup.apply_update(state, {%{gk1 => bad_upd}, 20}, 1_700_000, ctx)
    assert {:ok, b2} = Ppup.apply_update(b1, {%{gk2 => bad_upd}, 20}, 1_700_010, ctx)
    not_adopted = Ppup.adopt_epoch_ppup(b2)
    assert not_adopted.pparams.max_tx_size == 16_384
  end

  test "Certs and EpochBoundary handle gen_deleg and MIR in pre-Conway and reject MIR in Conway" do
    gk1 = <<1::224>>
    cred = {0, <<9::224>>}

    state =
      State.new(
        epoch: 4,
        reserves: 1_000_000,
        treasury: 200_000,
        accounts: %{cred => %{deposit: 2_000_000, rewards: 100, pool: nil, drep: nil}},
        pparams: %PParams{protocol_version: {5, 0}, d: {0, 1}},
        prev_pparams: %PParams{protocol_version: {5, 0}, d: {0, 1}},
        gen_delegs: %{gk1 => %{delegate: <<11::224>>, vrf: <<21::256>>}}
      )

    assert {:error, "MIRTransferNotCurrentlyAllowed"} =
             Certs.apply_certs(
               %{state | pparams: %PParams{protocol_version: {4, 0}, d: {0, 1}}},
               [{:mir, :reserves, {:other_pot, 50_000}}],
               %{}
             )

    certs = [
      {:gen_deleg, gk1, <<99::224>>, <<88::256>>},
      {:mir, :reserves, {:other_pot, 50_000}},
      {:mir, :treasury, {:stake_creds, [{cred, 10_000}]}}
    ]

    assert {:ok, s1, []} = Certs.apply_certs(state, certs, %{slot: 100, stability_window: 50})
    assert s1.future_gen_delegs[{150, gk1}] == %{delegate: <<99::224>>, vrf: <<88::256>>}

    s2 = EpochBoundary.apply_new_epoch(s1, 5)
    assert s2.gen_delegs[gk1] == %{delegate: <<99::224>>, vrf: <<88::256>>}
    assert s2.future_gen_delegs == %{}
    assert s2.reserves == 950_000
    assert s2.treasury == 240_000
    assert s2.accounts[cred].rewards == 10_100

    assert {:error, "InsufficientForInstantaneousRewardsMIR"} =
             Certs.apply_certs(state, [{:mir, :treasury, {:other_pot, 500_000}}], %{})

    conway_st = %{state | pparams: %PParams{protocol_version: {9, 0}}}

    assert {:error, "MIRCertificateNotSupportedInConway"} =
             Certs.apply_certs(conway_st, [{:mir, :reserves, {:other_pot, 10}}], %{})
  end

  test "Fee.min_utxo and PParams HFC upgrades compute expected era values" do
    shelley_pp =
      PParams.from_shelley_genesis(%{
        "protocolParams" => %{
          "minFeeA" => 44,
          "minFeeB" => 155_381,
          "minUTxOValue" => 1_000_000,
          "decentralisationParam" => 1,
          "protocolVersion" => %{"major" => 2, "minor" => 0}
        }
      })

    assert shelley_pp.min_utxo_value == 1_000_000
    assert shelley_pp.d == {1, 1}
    assert shelley_pp.protocol_version == {2, 0}

    ada_out = %{value: %{coin: 1_000_000, multiasset: %{}}, datum: nil, raw: <<1, 2, 3>>}

    ma_out = %{
      value: %{coin: 1_500_000, multiasset: %{<<1::224>> => %{"tok" => 1}}},
      datum: {:hash, <<7::256>>},
      raw: <<1, 2, 3, 4>>
    }

    assert Fee.min_utxo(ada_out, shelley_pp, 2) == 1_000_000
    assert Fee.min_utxo(ada_out, shelley_pp, 4) == 1_000_000
    assert Fee.min_utxo(ma_out, shelley_pp, 4) > 1_000_000

    alonzo_pp = PParams.upgrade_to_alonzo(shelley_pp, %{"lovelacePerUTxOWord" => 34_482})
    assert alonzo_pp.coins_per_utxo_word == 34_482
    assert Fee.min_utxo(ada_out, alonzo_pp, 5) == 29 * 34_482
    assert Fee.min_utxo(ma_out, alonzo_pp, 5) > 29 * 34_482

    babbage_pp = PParams.upgrade_to_babbage(alonzo_pp)
    assert babbage_pp.coins_per_utxo_byte == 4_310
    assert babbage_pp.d == {0, 1}
    assert Fee.min_utxo(ada_out, babbage_pp, 7) == (160 + 3) * 4_310

    conway_pp =
      PParams.upgrade_to_conway(babbage_pp, %{
        "minFeeRefScriptCostPerByte" => 15,
        "plutusV3CostModel" => [1, 2, 3]
      })

    assert conway_pp.ref_script_base == {15, 1}
    assert conway_pp.cost_models[:v3] == [1, 2, 3]
  end

  @tag :slow
  @tag timeout: 600_000
  test "replays Preprod chunks 0..70 across Byron, Shelley, Allegra, Mary, and Alonzo" do
    if File.exists?(Path.join(@preprod_imm_dir, "00000.chunk")) and
         File.exists?(Path.join(@preprod_cfg_dir, "byron-genesis.json")) do
      shelley_raw = File.read!(Path.join(@preprod_cfg_dir, "shelley-genesis.json"))
      shelley_gen = JSON.decode!(shelley_raw)
      alonzo_gen = JSON.decode!(File.read!(Path.join(@preprod_cfg_dir, "alonzo-genesis.json")))
      conway_gen = JSON.decode!(File.read!(Path.join(@preprod_cfg_dir, "conway-genesis.json")))
      {:ok, byron_gen} = ByronGenesis.load(Path.join(@preprod_cfg_dir, "byron-genesis.json"))

      byron_blocks = Enum.flat_map(0..3, &read_chunk_blocks(@preprod_imm_dir, &1))

      byron_state =
        Enum.reduce(byron_blocks, ByronState.from_genesis(byron_gen), fn {raw, _}, st ->
          {:ok, blk} = Byron.decode_wrapped_block(raw, epoch_slots: byron_gen.epoch_slots)
          {:ok, next_st} = ByronRules.apply_block(blk, st)
          next_st
        end)

      byron_ep4 = ByronUpdate.apply_epoch_boundary(byron_state, 4)
      assert byron_ep4.shelley_transition_epoch == 4

      {:ok, init_ledger} =
        State.from_byron_handoff(byron_ep4, shelley_gen,
          alonzo_genesis: alonzo_gen,
          conway_genesis: conway_gen
        )

      init_nonce = {:nonce, Crypto.blake2b_256(shelley_raw)}

      init_praos = %PraosState{
        last_slot: :origin,
        ocert_counters: %{},
        evolving_nonce: init_nonce,
        candidate_nonce: init_nonce,
        epoch_nonce: init_nonce,
        previous_epoch_nonce: :neutral,
        lab_nonce: :neutral,
        last_epoch_block_nonce: :neutral
      }

      clock = SlotClock.preprod()
      stability_window = SlotClock.stability_window(clock)
      post_byron_blocks = Enum.flat_map(4..70, &read_chunk_blocks(@preprod_imm_dir, &1))
      assert length(post_byron_blocks) == 72_414

      {final_ps, final_ls, _prev, epoch_snapshots} =
        Enum.reduce(post_byron_blocks, {init_praos, init_ledger, nil, %{}}, fn {raw,
                                                                                expected_hash},
                                                                               {ps, ls, prev_info,
                                                                                ep_snaps} ->
          {:ok, dec} = Bbody.decode_block_raw(raw)
          slot = dec.header.body.slot
          new_epoch = SlotClock.slot_to_epoch(clock, slot)

          {ls, ep_snaps} =
            if new_epoch > ls.epoch do
              ls_rupd =
                if map_size(ls.blocks_prev) > 0,
                  do: %{ls | reward_update: EpochBoundary.compute_reward_update(ls)},
                  else: ls

              ls2 = EpochBoundary.apply_new_epoch(ls_rupd, new_epoch)
              snap = {ls2.era, ls2.pparams.protocol_version, ls2.pparams.d, map_size(ls2.pools)}
              {ls2, Map.put(ep_snaps, ls2.epoch, snap)}
            else
              {ls, ep_snaps}
            end

          pd = pool_distr_from_snapshot(ls.snapshots.set)
          ep_first = SlotClock.epoch_first_slot(clock, new_epoch)
          is_overlay = Overlay.is_overlay_slot?(ep_first, ls.pparams.d, slot)

          assert {:ok, ps2, hhash} =
                   HeaderValidator.validate_header(dec.header, ps, pd,
                     clock: clock,
                     gen_delegs: ls.gen_delegs,
                     d: ls.pparams.d,
                     extra_entropy: ls.pparams.extra_entropy,
                     expected_prev: prev_info,
                     ledger_pv_major: elem(ls.pparams.protocol_version, 0),
                     max_header_size: ls.pparams.max_block_header_size,
                     max_body_size: ls.pparams.max_block_body_size
                   )

          assert hhash == expected_hash

          ctx = %{
            slot: slot,
            epoch: new_epoch,
            network_id: ls.network_id,
            is_overlay: is_overlay,
            next_epoch_first_slot: SlotClock.epoch_first_slot(clock, new_epoch + 1),
            stability_window: stability_window
          }

          assert {:ok, ls2} = Bbody.apply_block(dec, ls, ctx)
          next_prev = %{slot: slot, block_no: dec.header.body.block_number, hash: hhash}
          {ps2, ls2, next_prev, ep_snaps}
        end)

      assert epoch_snapshots[5] == {:allegra, {3, 0}, {1, 1}, 3}
      assert epoch_snapshots[6] == {:mary, {4, 0}, {0, 1}, 3}
      assert epoch_snapshots[7] == {:alonzo, {5, 0}, {0, 1}, 3}
      assert final_ls.epoch == 7
      assert final_ls.era == :alonzo
      assert final_ls.pparams.coins_per_utxo_word == 34_482
      assert final_ps.last_slot == {:at, 1_533_596}
    end
  end

  test "ScriptIntegrity uses 0x80 empty redeemers before Conway and 0xA0 in Conway" do
    datums = <<0x81, 0xD8, 0x79, 0x80>>

    expected_pre_conway =
      Base.decode16!("2f50ea2546f8ce020ca45bfcf2abeb02ff18af2283466f888ae489184b3d2d39",
        case: :lower
      )

    expected_conway =
      Base.decode16!("244926529564c04ffdea89005076a6b6aac5e4a2f38182cd48bfbc734b3be296",
        case: :lower
      )

    assert {:ok, ^expected_pre_conway} =
             Ledger.ScriptIntegrity.compute(nil, datums, [], %Ledger.PParams{
               protocol_version: {6, 0}
             })

    assert {:ok, ^expected_pre_conway} =
             Ledger.ScriptIntegrity.compute(nil, datums, [], %Ledger.PParams{
               protocol_version: {7, 0}
             })

    assert {:ok, ^expected_conway} =
             Ledger.ScriptIntegrity.compute(nil, datums, [], %Ledger.PParams{
               protocol_version: {9, 0}
             })

    assert {:ok, ^expected_conway} =
             Ledger.ScriptIntegrity.compute(nil, datums, [], %Ledger.PParams{
               protocol_version: {10, 0}
             })

    assert {:ok, ^expected_pre_conway} =
             Ledger.ScriptIntegrity.compute(<<0x80>>, datums, [], %Ledger.PParams{
               protocol_version: {9, 0}
             })

    assert {:ok, ^expected_conway} =
             Ledger.ScriptIntegrity.compute(<<0xA0>>, datums, [], %Ledger.PParams{
               protocol_version: {7, 0}
             })
  end

  test "ScriptIntegrity ignores empty CBOR datum collections like cardano-ledger" do
    redeemers = Base.decode16!("81840100d87980821a000e98121a0fd0e896", case: :lower)
    pp = %Ledger.PParams{protocol_version: {7, 0}, cost_models: %{v2: List.duplicate(0, 175)}}

    assert {:ok, nil_datums_hash} = Ledger.ScriptIntegrity.compute(redeemers, nil, [:v2], pp)

    for empty_datums <- [
          <<0x80>>,
          <<0x9F, 0xFF>>,
          <<0xD9, 0x01, 0x02, 0x80>>,
          <<0xD9, 0x01, 0x02, 0x9F, 0xFF>>
        ] do
      assert {:ok, ^nil_datums_hash} =
               Ledger.ScriptIntegrity.compute(redeemers, empty_datums, [:v2], pp)

      assert {:ok, nil} =
               Ledger.ScriptIntegrity.compute(<<0x80>>, empty_datums, [], pp)

      assert {:ok, nil} =
               Ledger.ScriptIntegrity.compute(<<0x9F, 0xFF>>, empty_datums, [], pp)
    end
  end
end
