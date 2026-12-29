defmodule Ledger.ByronPreprodTest do
  use ExUnit.Case, async: true

  alias Codec.Byron
  alias Codec.Byron.Address
  alias Consensus.Byron.Pbft
  alias Consensus.Byron.State, as: PbftState
  alias Ledger.Byron.{Genesis, Rules, State, Update}

  defp make_pk_addr(xpub, pm) do
    attrs_cbor =
      if pm == 764_824_073,
        do: {:map, []},
        else: {:map, [{{:uint, 2}, {:bytes, Cbor.encode({:uint, pm})}}]}

    attrs_raw = Cbor.encode(attrs_cbor)
    root = Address.key_hash_with_attrs(xpub, attrs_raw)
    Address.encode_address(root, attrs_cbor, 0)
  end

  defp make_test_state(utxo) do
    %State{
      epoch: 0,
      slot: 0,
      k: 5,
      epoch_slots: 50,
      protocol_magic: 42,
      protocol_magic_raw: Cbor.encode({:uint, 42}),
      boot_stakeholders: MapSet.new(),
      delegations: %{},
      delegate_to_genesis: %{},
      scheduled_delegations: [],
      utxo: utxo,
      bvd: %{
        max_tx_size: 4_096,
        max_proposal_size: 700,
        softfork_rule: %{
          init_thd: 900_000_000_000_000,
          min_thd: 600_000_000_000_000,
          thd_decrement: 50_000_000_000_000
        },
        tx_fee_policy: %{summand: 155_381_000_000_000, multiplier: 43_946_000_000}
      },
      adopted_protocol_version: {0, 0, 0},
      proposals: %{},
      votes: %{},
      confirmed_proposals: %{},
      endorsements: %{},
      candidates: [],
      shelley_transition_epoch: nil,
      last_header_hash: <<0::256>>
    }
  end

  test "validates Byron PK spend, enforces fee/missing/duplicate/bad-sig checks, and allows 0-fee AVVM redeem" do
    pm = 42
    pm_raw = Cbor.encode({:uint, pm})
    seed1 = :crypto.strong_rand_bytes(32)
    {:ok, pk1} = Crypto.ed25519_derive_public(seed1)
    xpub1 = pk1 <> :crypto.strong_rand_bytes(32)
    addr1 = make_pk_addr(xpub1, pm)

    redeem_seed = :crypto.strong_rand_bytes(32)
    {:ok, rvk} = Crypto.ed25519_derive_public(redeem_seed)
    raddr = Address.redeem_address(rvk, pm)

    tx_in_1 = {Crypto.blake2b_256(addr1), 0}
    tx_in_r = {Crypto.blake2b_256(raddr), 0}

    state =
      make_test_state(%{
        tx_in_1 => %{address_raw: addr1, coin: 1_000_000},
        tx_in_r => %{address_raw: raddr, coin: 5_000_000}
      })

    dest_addr = make_pk_addr(:crypto.strong_rand_bytes(64), pm)

    build_pk_tx = fn out_coin, bad_sig? ->
      {tid, idx} = tx_in_1
      in_inner = Cbor.encode({:array, [{:bytes, tid}, {:uint, idx}]})
      tx_in = {:array, [{:uint, 0}, {:tag, 24, {:bytes, in_inner}}]}
      tx_out = {:array, [{:raw, dest_addr}, {:uint, out_coin}]}
      tx_cbor = {:array, [{:array, [tx_in]}, {:array, [tx_out]}, {:map, []}]}
      tx_raw = Cbor.encode(tx_cbor)
      tx_id = Crypto.blake2b_256(tx_raw)
      sig_msg = <<0x01>> <> pm_raw <> Cbor.encode({:bytes, tx_id})
      {:ok, real_sig} = Crypto.ed25519_sign(seed1, sig_msg)
      sig = if bad_sig?, do: <<0::512>>, else: real_sig
      wit_inner = Cbor.encode({:array, [{:bytes, xpub1}, {:bytes, sig}]})
      wits_cbor = {:array, [{:array, [{:uint, 0}, {:tag, 24, {:bytes, wit_inner}}]}]}
      {:ok, ann} = Cbor.decode(Cbor.encode({:array, [{:raw, tx_raw}, wits_cbor]}))
      {:ok, tx_aux} = Byron.decode_tx_aux(ann)
      tx_aux
    end

    ok_tx = build_pk_tx.(700_000, false)
    assert :ok = Rules.validate_tx(ok_tx, state)

    low_fee_tx = build_pk_tx.(999_000, false)
    assert {:error, {:byron_fee_too_small, _, 1_000}} = Rules.validate_tx(low_fee_tx, state)

    bad_sig_tx = build_pk_tx.(700_000, true)
    assert {:error, :byron_witness_wrong_signature} = Rules.validate_tx(bad_sig_tx, state)

    missing_tx = put_in(ok_tx.tx.inputs, [{:utxo, <<99::256>>, 0}])
    assert {:error, {:byron_missing_input, _}} = Rules.validate_tx(missing_tx, state)

    {r_tid, r_idx} = tx_in_r

    r_in =
      {:array,
       [
         {:uint, 0},
         {:tag, 24, {:bytes, Cbor.encode({:array, [{:bytes, r_tid}, {:uint, r_idx}]})}}
       ]}

    r_out = {:array, [{:raw, dest_addr}, {:uint, 5_000_000}]}
    r_tx_raw = Cbor.encode({:array, [{:array, [r_in]}, {:array, [r_out]}, {:map, []}]})
    r_tx_id = Crypto.blake2b_256(r_tx_raw)

    {:ok, r_sig} =
      Crypto.ed25519_sign(redeem_seed, <<0x02>> <> pm_raw <> Cbor.encode({:bytes, r_tx_id}))

    r_wit_inner = Cbor.encode({:array, [{:bytes, rvk}, {:bytes, r_sig}]})
    r_wits = {:array, [{:array, [{:uint, 2}, {:tag, 24, {:bytes, r_wit_inner}}]}]}
    {:ok, r_ann} = Cbor.decode(Cbor.encode({:array, [{:raw, r_tx_raw}, r_wits]}))
    {:ok, r_tx_aux} = Byron.decode_tx_aux(r_ann)
    assert :ok = Rules.validate_tx(r_tx_aux, state)

    issuer_seed = :crypto.strong_rand_bytes(32)
    {:ok, issuer_pk32} = Crypto.ed25519_derive_public(issuer_seed)
    issuer_xpub = issuer_pk32 <> :crypto.strong_rand_bytes(32)
    issuer_hash = Address.key_hash(issuer_xpub)

    block_state = %{
      state
      | boot_stakeholders: MapSet.new([issuer_hash]),
        delegations: %{issuer_hash => issuer_hash},
        delegate_to_genesis: %{issuer_hash => issuer_hash}
    }

    synthetic_block = %{
      is_ebb: false,
      header_hash: :crypto.strong_rand_bytes(32),
      header: %{
        epoch: 0,
        slot: 1,
        pubkey: issuer_xpub,
        block_version: {0, 0, 0}
      },
      body: %{
        tx_payload: %{txs: [ok_tx, r_tx_aux]},
        delegations: [],
        update: %{proposal: nil, votes: []}
      }
    }

    assert {:ok, next_state} = Rules.apply_block(synthetic_block, block_state)
    refute Map.has_key?(next_state.utxo, tx_in_1)
    refute Map.has_key?(next_state.utxo, tx_in_r)
    assert %{coin: 700_000} = Map.get(next_state.utxo, {ok_tx.tx_id, 0})
    assert %{coin: 5_000_000} = Map.get(next_state.utxo, {r_tx_aux.tx_id, 0})
    assert {:error, {:byron_missing_input, _}} = Rules.validate_tx(ok_tx, next_state)
    assert {:error, {:byron_missing_input, _}} = Rules.validate_tx(r_tx_aux, next_state)
  end

  test "replays all 46 real Preprod Byron blocks and derives Shelley transition at epoch 4" do
    imm_dir = "/home/spark/code/tonic/oracle/data/preprod/db/immutable"

    genesis_path =
      "/nix/store/ygviwwvgx177x52k72cqg5r4hg1dm6mv-cardano-node-bundle-11.1.3/share/cardano-node/preprod/byron-genesis.json"

    if File.exists?(Path.join(imm_dir, "00000.chunk")) and File.exists?(genesis_path) do
      assert {:ok, genesis} =
               Genesis.load(genesis_path,
                 expected_hash: "d4b8de7a11d929a323373cbab6c1a9bdc931beffff11db111cf9d57356ee1937"
               )

      pbft0 = PbftState.from_genesis(genesis)
      ledger0 = State.from_genesis(genesis)

      raw_blocks =
        Enum.flat_map(0..3, fn chunk ->
          chunk_bin =
            File.read!(Path.join(imm_dir, String.pad_leading("#{chunk}", 5, "0") <> ".chunk"))

          {:ok, entries} = Storage.Immutable.read_chunk_entries(imm_dir, chunk)

          Enum.map(entries, fn e ->
            {binary_part(chunk_bin, e.block_offset, e.block_size), e.header_hash}
          end)
        end)

      {final_pbft, final_ledger, count} =
        Enum.reduce(raw_blocks, {pbft0, ledger0, 0}, fn {raw_blk, expected_hash},
                                                        {p_st, l_st, n} ->
          assert {:ok, blk} =
                   Byron.decode_wrapped_block(raw_blk, epoch_slots: genesis.epoch_slots)

          assert blk.header_hash == expected_hash
          assert {:ok, next_p} = Pbft.validate_block(blk, p_st)
          assert {:ok, next_l} = Rules.apply_block(blk, l_st)
          {next_p, next_l, n + 1}
        end)

      assert count == 46
      assert final_pbft.chain_difficulty == 45
      assert final_ledger.epoch == 3
      assert final_ledger.adopted_protocol_version == {1, 0, 0}
      assert final_ledger.shelley_transition_epoch == nil

      epoch4_ledger = Update.apply_epoch_boundary(final_ledger, 4)
      assert epoch4_ledger.epoch == 4
      assert epoch4_ledger.adopted_protocol_version == {2, 0, 0}
      assert epoch4_ledger.shelley_transition_epoch == 4

      assert {:ok, handoff} = State.to_shelley_handoff(epoch4_ledger)
      assert handoff.transition_epoch == 4
      assert handoff.total_utxo_lovelace == 30_000_000_000_000_000
      assert handoff.last_header_hash == final_pbft.last_hash
      assert map_size(handoff.utxo) == 1
    end
  end

  test "loads Mainnet byron-genesis.json with exact genesis hash, delegations, and AVVM UTxO" do
    mainnet_genesis =
      "/nix/store/ygviwwvgx177x52k72cqg5r4hg1dm6mv-cardano-node-bundle-11.1.3/share/cardano-node/mainnet/byron-genesis.json"

    if File.exists?(mainnet_genesis) do
      assert {:ok, genesis} =
               Genesis.load(mainnet_genesis,
                 expected_hash: "5f20df933584822601f9e3f8c024eb5eb252fe8cefb24d1317dc3d432e940ebb"
               )

      assert genesis.k == 2_160
      assert genesis.epoch_slots == 21_600
      assert genesis.protocol_magic == 764_824_073
      assert map_size(genesis.boot_stakeholders) == 7
      assert map_size(genesis.heavy_delegations) == 7
      assert map_size(genesis.utxo) == 14_505

      total = Enum.reduce(genesis.utxo, 0, fn {_k, v}, acc -> acc + v.coin end)
      assert total == 31_112_484_745_000_000
    end
  end

  test "accepts 0-lovelace Byron outputs, drops them on Shelley handoff, and rejects overflow" do
    pm = 42
    pm_raw = Cbor.encode({:uint, pm})
    seed1 = :crypto.strong_rand_bytes(32)
    {:ok, pk1} = Crypto.ed25519_derive_public(seed1)
    xpub1 = pk1 <> :crypto.strong_rand_bytes(32)
    addr1 = make_pk_addr(xpub1, pm)
    dest_addr = make_pk_addr(:crypto.strong_rand_bytes(64), pm)
    tx_in_1 = {Crypto.blake2b_256(addr1), 0}

    state = make_test_state(%{tx_in_1 => %{address_raw: addr1, coin: 1_000_000}})

    build_tx = fn coins ->
      {tid, idx} = tx_in_1
      in_inner = Cbor.encode({:array, [{:bytes, tid}, {:uint, idx}]})
      tx_in = {:array, [{:uint, 0}, {:tag, 24, {:bytes, in_inner}}]}

      tx_outs =
        Enum.map(coins, fn coin ->
          {:array, [{:raw, dest_addr}, {:uint, coin}]}
        end)

      tx_cbor = {:array, [{:array, [tx_in]}, {:array, tx_outs}, {:map, []}]}
      tx_raw = Cbor.encode(tx_cbor)
      tx_id = Crypto.blake2b_256(tx_raw)
      sig_msg = <<0x01>> <> pm_raw <> Cbor.encode({:bytes, tx_id})
      {:ok, real_sig} = Crypto.ed25519_sign(seed1, sig_msg)
      wit_inner = Cbor.encode({:array, [{:bytes, xpub1}, {:bytes, real_sig}]})
      wits_cbor = {:array, [{:array, [{:uint, 0}, {:tag, 24, {:bytes, wit_inner}}]}]}
      {:ok, ann} = Cbor.decode(Cbor.encode({:array, [{:raw, tx_raw}, wits_cbor]}))
      {:ok, tx_aux} = Byron.decode_tx_aux(ann)
      tx_aux
    end

    zero_out_tx = build_tx.([0, 700_000])
    assert :ok = Rules.validate_tx(zero_out_tx, state)

    next_utxo =
      state.utxo
      |> Map.delete(tx_in_1)
      |> Map.put({zero_out_tx.tx_id, 0}, %{address_raw: dest_addr, coin: 0})
      |> Map.put({zero_out_tx.tx_id, 1}, %{address_raw: dest_addr, coin: 700_000})

    handoff_state = %{state | utxo: next_utxo, shelley_transition_epoch: 1}
    assert {:ok, handoff} = State.to_shelley_handoff(handoff_state)
    assert map_size(handoff.utxo) == 1
    refute Map.has_key?(handoff.utxo, {zero_out_tx.tx_id, 0})
    assert Map.has_key?(handoff.utxo, {zero_out_tx.tx_id, 1})
    assert handoff.total_utxo_lovelace == 700_000

    too_large_tx = build_tx.([45_000_000_000_000_001])
    assert {:error, :byron_invalid_output_coin} = Rules.validate_tx(too_large_tx, state)

    overflow_tx = build_tx.([30_000_000_000_000_000, 30_000_000_000_000_000])
    assert {:error, :byron_lovelace_overflow} = Rules.validate_tx(overflow_tx, state)
  end

  test "Byron governance rejects boot-key signers and duplicate votes, endorses by delegate, and advances far epochs in O(1)" do
    pm = 42
    pm_raw = Cbor.encode({:uint, pm})
    boot_seed = :crypto.strong_rand_bytes(32)
    del_seed = :crypto.strong_rand_bytes(32)
    {:ok, boot_pk32} = Crypto.ed25519_derive_public(boot_seed)
    {:ok, del_pk32} = Crypto.ed25519_derive_public(del_seed)
    boot_xpub = boot_pk32 <> :crypto.strong_rand_bytes(32)
    del_xpub = del_pk32 <> :crypto.strong_rand_bytes(32)
    boot_kh = Address.key_hash(boot_xpub)
    del_kh = Address.key_hash(del_xpub)

    state = %{
      make_test_state(%{})
      | boot_stakeholders: MapSet.new([boot_kh]),
        delegations: %{boot_kh => del_kh},
        delegate_to_genesis: %{del_kh => boot_kh}
    }

    prop_id = :crypto.strong_rand_bytes(32)
    prop_body_raw = Cbor.encode({:array, [{:uint, 1}]})
    {:ok, boot_prop_sig} = Crypto.ed25519_sign(boot_seed, <<0x04>> <> pm_raw <> prop_body_raw)

    boot_proposal = %{
      proposal_id: prop_id,
      size: 64,
      issuer_pk: boot_xpub,
      signature: boot_prop_sig,
      body_signed_raw: prop_body_raw,
      block_version: {2, 0, 0},
      bvd_mod: %{}
    }

    assert {:error, {:unknown_byron_governance_signer, ^boot_kh}} =
             Ledger.Byron.Update.apply_proposal(boot_proposal, 1, state)

    {:ok, del_prop_sig} = Crypto.ed25519_sign(del_seed, <<0x04>> <> pm_raw <> prop_body_raw)
    del_proposal = %{boot_proposal | issuer_pk: del_xpub, signature: del_prop_sig}

    assert {:ok, st_with_prop} = Ledger.Byron.Update.apply_proposal(del_proposal, 1, state)

    vote_signed_raw = Cbor.encode({:array, [{:bytes, prop_id}, true]})
    {:ok, boot_vote_sig} = Crypto.ed25519_sign(boot_seed, <<0x06>> <> pm_raw <> vote_signed_raw)

    boot_vote = %{
      proposal_id: prop_id,
      voter_pk: boot_xpub,
      decision: true,
      signature: boot_vote_sig,
      signed_raw: vote_signed_raw
    }

    assert {:error, {:unknown_byron_governance_signer, ^boot_kh}} =
             Ledger.Byron.Update.apply_vote(boot_vote, 2, st_with_prop)

    {:ok, del_vote_sig} = Crypto.ed25519_sign(del_seed, <<0x06>> <> pm_raw <> vote_signed_raw)
    del_vote = %{boot_vote | voter_pk: del_xpub, signature: del_vote_sig}

    assert {:ok, st_voted} = Ledger.Byron.Update.apply_vote(del_vote, 2, st_with_prop)

    assert {:error, {:voting_vote_already_cast, ^prop_id}} =
             Ledger.Byron.Update.apply_vote(del_vote, 3, st_voted)

    far_ebb = %{
      is_ebb: true,
      epoch: 100_000,
      slot: 100_000 * state.epoch_slots,
      header_hash: :crypto.strong_rand_bytes(32)
    }

    assert {:ok, st_far} = Rules.apply_block(far_ebb, st_voted)
    assert st_far.epoch == 100_000

    unmapped_xpub = :crypto.strong_rand_bytes(64)
    endorse_slot = 2 + 2 * state.k + 1

    fake_header_block = %{
      is_ebb: false,
      header_hash: :crypto.strong_rand_bytes(32),
      header: %{
        epoch: 1,
        slot: endorse_slot,
        pubkey: :crypto.strong_rand_bytes(64),
        block_version: {2, 0, 0},
        block_signature: {:heavy, %{delegate_pk: unmapped_xpub}, <<0::512>>}
      },
      body: %{
        tx_payload: %{txs: []},
        delegations: [],
        update: %{proposal: nil, votes: []}
      }
    }

    assert {:ok, st_unendorsed} = Rules.apply_block(fake_header_block, st_voted)
    assert st_unendorsed.endorsements == %{}

    valid_delegate_block =
      put_in(fake_header_block.header.block_signature, {:heavy, %{delegate_pk: del_xpub}, <<0::512>>})

    assert {:ok, st_endorsed} = Rules.apply_block(valid_delegate_block, st_voted)
    assert MapSet.member?(Map.get(st_endorsed.endorsements, {2, 0, 0}, MapSet.new()), boot_kh)
  end
end
