defmodule Ledger.LeiosEbTest do
  use ExUnit.Case, async: true

  alias Ledger.State
  alias Ledger.Rules.{Certs, LeiosEb, Utxow}

  defp base_state do
    st =
      State.new(
        network_id: 0,
        slots_per_epoch: 21_600,
        active_slot_coeff: {1, 20},
        max_lovelace_supply: 45_000_000_000_000_000
      )

    %{st | era: :dijkstra, epoch: 50, pparams: %{st.pparams | protocol_version: {12, 0}}}
  end

  defp make_utxo_out(addr, coin) do
    {:ok, out} =
      Ledger.TxDecoder.decode_utxo_output(Cbor.encode({:array, [{:bytes, addr}, {:uint, coin}]}))

    out
  end

  defp encode_dijkstra_tx(body_entries, signers, valid?) do
    body_raw = Cbor.encode({:map, body_entries})
    tx_id = Crypto.blake2b_256(body_raw)

    vkeys =
      Enum.map(signers, fn {sk, pk} ->
        sig = :crypto.sign(:eddsa, :none, tx_id, [sk, :ed25519])
        {:array, [{:bytes, pk}, {:bytes, sig}]}
      end)

    wits_raw = Cbor.encode({:map, [{{:uint, 0}, {:array, vkeys}}]})
    raw_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, {:simple, 22}, valid?]})
    {:ok, tx} = LeiosEb.decode_eb_tx(raw_tx)
    tx
  end

  test "apply_eb rejects invalid/failing txs and enforces limits while skipping seen valid txs" do
    tx_in1 = {:crypto.strong_rand_bytes(32), 0}
    tx_in2 = {:crypto.strong_rand_bytes(32), 0}
    tx_in_bad = {:crypto.strong_rand_bytes(32), 9}

    {pk, sk} = :crypto.generate_key(:eddsa, :ed25519)
    kh = Crypto.blake2b_224(pk)
    addr = <<0x60>> <> kh

    out1 = make_utxo_out(addr, 10_000_000)
    out2 = make_utxo_out(addr, 10_000_000)

    build_tx = fn {h, ix}, fee, amount_out, valid? ->
      entries = [
        {{:uint, 0}, {:array, [{:array, [{:bytes, h}, {:uint, ix}]}]}},
        {{:uint, 1}, {:array, [{:array, [{:bytes, addr}, {:uint, amount_out}]}]}},
        {{:uint, 2}, {:uint, fee}}
      ]

      encode_dijkstra_tx(entries, [{sk, pk}], valid?)
    end

    tx_valid = build_tx.(tx_in1, 200_000, 9_800_000, true)
    tx_seen = build_tx.(tx_in2, 200_000, 9_800_000, true)
    tx_invalid_tag = build_tx.(tx_in2, 200_000, 9_800_000, false)
    tx_missing_input = build_tx.(tx_in_bad, 200_000, 9_800_000, true)

    st = %{
      base_state()
      | utxo: %{tx_in1 => out1, tx_in2 => out2},
        leios_seen_txs: MapSet.new([tx_seen.tx_id])
    }

    ctx = %{slot: 1_084_400, epoch: 50, network_id: 0, era_history: nil}

    assert {:error, {:invalid_eb_tx_flag, _}} = LeiosEb.apply_eb([tx_invalid_tag], st, ctx)

    assert {:error, {:eb_tx_failed, _, "BadInputsUTxO"}} =
             LeiosEb.apply_eb([tx_missing_input], st, ctx)

    st_tiny_limit =
      put_in(st.pparams.leios, %{max_eb_txs_size: 10})

    assert {:error, {:eb_txs_size_too_big, _, 10}} =
             LeiosEb.apply_eb([tx_valid], st_tiny_limit, ctx)

    assert {:ok, next_st, applied_ids} = LeiosEb.apply_eb([tx_seen, tx_valid], st, ctx)

    assert applied_ids == [tx_valid.tx_id]
    assert MapSet.member?(next_st.leios_seen_txs, tx_valid.tx_id)
    assert not Map.has_key?(next_st.utxo, tx_in1)
    assert Map.has_key?(next_st.utxo, tx_in2)
    assert Map.has_key?(next_st.utxo, {tx_valid.tx_id, 0})
  end

  test "pool_reg_dijkstra updates pool_bls_keys and exempts owners on BLS-only re-registration" do
    {pool_pk, pool_sk} = :crypto.generate_key(:eddsa, :ed25519)
    {owner_pk, _owner_sk} = :crypto.generate_key(:eddsa, :ed25519)
    pool_id = Crypto.blake2b_224(pool_pk)
    owner_kh = Crypto.blake2b_224(owner_pk)
    vrf = :crypto.strong_rand_bytes(32)
    sk_bls = 42_424_242
    {:ok, bls_key} = Consensus.Leios.BlsCert.derive_vkey(sk_bls)
    {:ok, bls_pop} = Consensus.Leios.BlsCert.sign_pop(sk_bls)
    leios_key = {bls_key, bls_pop}
    reward_acct = <<0xE0>> <> owner_kh
    tx_in = {:crypto.strong_rand_bytes(32), 0}

    {sp_pk, sp_sk} = :crypto.generate_key(:eddsa, :ed25519)
    sp_kh = Crypto.blake2b_224(sp_pk)
    sp_addr = <<0x60>> <> sp_kh

    sp_out = make_utxo_out(sp_addr, 10_000_000)

    pool_params = %{
      id: pool_id,
      vrf: vrf,
      pledge: 1_000_000,
      cost: 340_000_000,
      margin: {1, 20},
      reward_account: reward_acct,
      reward_cred: {0, owner_kh},
      owners: [owner_kh],
      relays: [],
      metadata: nil,
      deposit: 500_000_000
    }

    st = %{
      base_state()
      | pools: %{pool_id => pool_params},
        vrf_key_hashes: %{vrf => 1},
        utxo: %{tx_in => sp_out}
    }

    cert =
      {:pool_reg_dijkstra, pool_id, vrf, leios_key, 1_000_000, 340_000_000, {1, 20}, reward_acct,
       {true, [owner_kh]}, [], nil}

    assert {:ok, st_after_cert, []} = Certs.apply_certs(st, [cert])
    assert Map.get(st_after_cert.pool_bls_keys, pool_id) == %{vkey: bls_key, registered_epoch: 50}

    dijkstra_cert_cbor = Codec.Conway.Certificates.encode_certificate(cert)

    tx =
      encode_dijkstra_tx(
        [
          {{:uint, 0}, {:array, [{:array, [{:bytes, elem(tx_in, 0)}, {:uint, 0}]}]}},
          {{:uint, 1}, {:array, [{:array, [{:bytes, sp_addr}, {:uint, 9_800_000}]}]}},
          {{:uint, 2}, {:uint, 200_000}},
          {{:uint, 4}, {:array, [dijkstra_cert_cbor]}}
        ],
        [{sp_sk, sp_pk}, {pool_sk, pool_pk}],
        true
      )

    ctx = %{slot: 1_084_400, epoch: 50, network_id: 0, era_history: nil}
    assert {:ok, _} = Utxow.validate_and_apply(tx, st, ctx, %{initial_state: st})
  end

  test "apply_new_epoch rotates leios_set_seats for both snapshot maps and binary bls keys" do
    p1 = <<1::224>>
    p2 = <<2::224>>
    p3 = <<3::224>>
    k1 = :crypto.strong_rand_bytes(96)
    k2 = :crypto.strong_rand_bytes(96)
    k3 = :crypto.strong_rand_bytes(96)

    c1 = {0, <<11::224>>}
    c2 = {0, <<12::224>>}
    c3 = {0, <<13::224>>}

    st = %{
      base_state()
      | pool_bls_keys: %{p1 => %{vkey: k3, registered_epoch: 50}},
        snapshots: %{
          mark: %{
            stake: %{c1 => 300, c2 => 200, c3 => 100},
            delegations: %{c1 => p1, c2 => p2, c3 => p3},
            pools: %{
              p1 => %{id: p1, bls: %{vkey: k1, registered_epoch: 48}},
              p2 => %{id: p2, bls: k2}
            }
          },
          set: %{stake: %{}, delegations: %{}, pools: %{}},
          go: %{stake: %{}, delegations: %{}, pools: %{}},
          fee: 0
        }
    }

    st_ep51 = Ledger.EpochBoundary.apply_new_epoch(st, 51)

    assert st_ep51.leios_set_seats == [
             %{bls_vkey: k1, weight: {3, 5}},
             %{bls_vkey: k2, weight: {2, 5}}
           ]

    snap_dir = Path.expand("../../../../data/musashi/db/ledger/1088634", __DIR__)

    if File.exists?(Path.join(snap_dir, "state")) do
      {:ok, %{state: snap_st}} = Ledger.SnapshotLoader.load(snap_dir)
      expected = snap_st.leios_set_seats
      st_for_rot = %{snap_st | snapshots: %{snap_st.snapshots | mark: snap_st.snapshots.set}}
      rotated = Ledger.EpochBoundary.apply_new_epoch(st_for_rot, snap_st.epoch + 1)
      assert length(rotated.leios_set_seats) == 146
      assert rotated.leios_set_seats == expected
    end

    ep56_dir = Path.expand("../../../../data/musashi/db/ledger/1231151", __DIR__)
    ep57_dir = Path.expand("../../../../data/musashi/db/ledger/1235506", __DIR__)

    if File.exists?(Path.join(ep56_dir, "state")) and File.exists?(Path.join(ep57_dir, "state")) do
      {:ok, %{state: s56}} =
        Ledger.SnapshotLoader.load(ep56_dir, slots_per_epoch: 21_600, active_slot_coeff: {1, 20})

      {:ok, %{state: s57}} =
        Ledger.SnapshotLoader.load(ep57_dir, slots_per_epoch: 21_600, active_slot_coeff: {1, 20})

      assert s56.pparams.min_pool_margin == {3, 200}
      assert s56.pparams.leios.max_eb_refs_size == 308_000
      assert s56.pparams.leios.max_eb_txs_size == 2_000_000
      assert length(s56.proposals) == 1

      ru_calc = Ledger.EpochBoundary.compute_reward_update(s56)
      assert ru_calc.delta_t == s56.reward_update.delta_t
      assert ru_calc.delta_r == s56.reward_update.delta_r
      assert ru_calc.delta_f == s56.reward_update.delta_f

      sum_rs = fn rs ->
        rs
        |> Enum.map(fn {k, v} -> {k, Enum.reduce(v, 0, fn {_, _, c}, a -> a + c end)} end)
        |> Enum.filter(fn {_k, amt} -> amt > 0 end)
        |> Map.new()
      end

      assert sum_rs.(ru_calc.rs) == sum_rs.(s56.reward_update.rs)

      s57_calc = Ledger.EpochBoundary.apply_new_epoch(s56, 57)
      assert s57_calc.treasury == s57.treasury
      assert s57_calc.reserves == s57.reserves
      assert s57_calc.deposited == s57.deposited
      assert s57_calc.pparams.leios == s57.pparams.leios
      assert s57_calc.proposals_roots == s57.proposals_roots
    end
  end

  test "rejects pool_reg_dijkstra below protocol version 12" do
    st = base_state()
    conway_st = %{st | era: :conway, pparams: %{st.pparams | protocol_version: {10, 0}}}
    pool_id = :binary.copy(<<1>>, 28)
    vrf = :binary.copy(<<2>>, 32)
    reward_acct = <<0xE0>> <> :binary.copy(<<3>>, 28)

    cert =
      {:pool_reg_dijkstra, pool_id, vrf, nil, 1_000_000, 340_000_000, {1, 20}, reward_acct,
       {true, []}, [], nil}

    assert {:error, "InvalidCertificate"} = Certs.apply_certs(conway_st, [cert])
  end

  test "maybe_rotate_leios_seats includes zero-stake pools from set snapshot as zero-weight seats" do
    p1 = <<1::224>>
    p2 = <<2::224>>
    p_zero = <<4::224>>
    k1 = :crypto.strong_rand_bytes(96)
    k2 = :crypto.strong_rand_bytes(96)
    c1 = {0, <<11::224>>}
    c2 = {0, <<12::224>>}

    st = %{
      base_state()
      | pool_bls_keys: %{p_zero => %{vkey: :crypto.strong_rand_bytes(96), registered_epoch: 50}},
        snapshots: %{
          mark: %{
            stake: %{c1 => 300, c2 => 200},
            delegations: %{c1 => p1, c2 => p2},
            pools: %{
              p1 => %{id: p1, bls: %{vkey: k1, registered_epoch: 48}},
              p2 => %{id: p2, bls: k2},
              p_zero => %{id: p_zero}
            }
          },
          set: %{stake: %{}, delegations: %{}, pools: %{}},
          go: %{stake: %{}, delegations: %{}, pools: %{}},
          fee: 0
        }
    }

    st_ep51 = Ledger.EpochBoundary.apply_new_epoch(st, 51)

    assert st_ep51.leios_set_seats == [
             %{bls_vkey: k1, weight: {3, 5}},
             %{bls_vkey: k2, weight: {2, 5}},
             %{bls_vkey: nil, weight: {0, 1}}
           ]
  end

  test "pool_reg_dijkstra exempts owners for legacy pool maps missing relays/metadata but enforces when present" do
    {pool_pk, pool_sk} = :crypto.generate_key(:eddsa, :ed25519)
    {owner_pk, _owner_sk} = :crypto.generate_key(:eddsa, :ed25519)
    pool_id = Crypto.blake2b_224(pool_pk)
    owner_kh = Crypto.blake2b_224(owner_pk)
    vrf = :crypto.strong_rand_bytes(32)
    sk_bls = 42_424_243
    {:ok, bls_key} = Consensus.Leios.BlsCert.derive_vkey(sk_bls)
    {:ok, bls_pop} = Consensus.Leios.BlsCert.sign_pop(sk_bls)
    leios_key = {bls_key, bls_pop}
    reward_acct = <<0xE0>> <> owner_kh
    tx_in = {:crypto.strong_rand_bytes(32), 0}

    {sp_pk, sp_sk} = :crypto.generate_key(:eddsa, :ed25519)
    sp_kh = Crypto.blake2b_224(sp_pk)
    sp_addr = <<0x60>> <> sp_kh
    sp_out = make_utxo_out(sp_addr, 10_000_000)

    relays = [{:single_host_name, 4000, "relay.example.net"}]
    metadata = {"https://example.net/md.json", :crypto.strong_rand_bytes(32)}

    legacy_pool = %{
      id: pool_id,
      vrf: vrf,
      pledge: 1_000_000,
      cost: 340_000_000,
      margin: {1, 20},
      reward_cred: {0, owner_kh},
      owners: [owner_kh],
      deposit: 500_000_000
    }

    legacy_st = %{
      base_state()
      | pools: %{pool_id => legacy_pool},
        vrf_key_hashes: %{vrf => 1},
        utxo: %{tx_in => sp_out}
    }

    cert =
      {:pool_reg_dijkstra, pool_id, vrf, leios_key, 1_000_000, 340_000_000, {1, 20}, reward_acct,
       {true, [owner_kh]}, relays, metadata}

    dijkstra_cert_cbor = Codec.Conway.Certificates.encode_certificate(cert)

    tx =
      encode_dijkstra_tx(
        [
          {{:uint, 0}, {:array, [{:array, [{:bytes, elem(tx_in, 0)}, {:uint, 0}]}]}},
          {{:uint, 1}, {:array, [{:array, [{:bytes, sp_addr}, {:uint, 9_800_000}]}]}},
          {{:uint, 2}, {:uint, 200_000}},
          {{:uint, 4}, {:array, [dijkstra_cert_cbor]}}
        ],
        [{sp_sk, sp_pk}, {pool_sk, pool_pk}],
        true
      )

    ctx = %{slot: 1_084_400, epoch: 50, network_id: 0, era_history: nil}
    assert {:ok, _} = Utxow.validate_and_apply(tx, legacy_st, ctx, %{initial_state: legacy_st})

    modern_pool = Map.merge(legacy_pool, %{relays: [], metadata: nil})

    modern_st = %{
      legacy_st
      | pools: %{pool_id => modern_pool}
    }

    assert {:error, "MissingVerificationKeyWitnessesUTXOW"} =
             Utxow.validate_and_apply(tx, modern_st, ctx, %{initial_state: modern_st})
  end

  test "apply_eb with track_in_state: false deduplicates intra-EB and via seen_fn without growing state" do
    {pk, sk} = :crypto.generate_key(:eddsa, :ed25519)
    kh = Crypto.blake2b_224(pk)
    addr = <<0x60>> <> kh

    tx_in1 = {:crypto.strong_rand_bytes(32), 0}
    tx_in2 = {:crypto.strong_rand_bytes(32), 0}
    out1 = make_utxo_out(addr, 10_000_000)
    out2 = make_utxo_out(addr, 10_000_000)

    build_tx = fn {h, ix} ->
      encode_dijkstra_tx(
        [
          {{:uint, 0}, {:array, [{:array, [{:bytes, h}, {:uint, ix}]}]}},
          {{:uint, 1}, {:array, [{:array, [{:bytes, addr}, {:uint, 9_800_000}]}]}},
          {{:uint, 2}, {:uint, 200_000}}
        ],
        [{sk, pk}],
        true
      )
    end

    tx1 = build_tx.(tx_in1)
    tx2 = build_tx.(tx_in2)

    st = %{base_state() | utxo: %{tx_in1 => out1, tx_in2 => out2}}
    ctx = %{slot: 1_084_400, epoch: 50, network_id: 0, era_history: nil}
    seen_set = MapSet.new([tx2.tx_id])

    assert {:ok, next_st, applied_ids} =
             LeiosEb.apply_eb([tx2, tx1], st, ctx,
               seen_fn: &MapSet.member?(seen_set, &1),
               track_in_state: false
             )

    assert applied_ids == [tx1.tx_id]
    assert next_st.leios_seen_txs == MapSet.new()
    assert not Map.has_key?(next_st.utxo, tx_in1)
    assert Map.has_key?(next_st.utxo, tx_in2)
    assert Map.has_key?(next_st.utxo, {tx1.tx_id, 0})

    assert {:error, {:duplicate_eb_tx, dup_id}} =
             LeiosEb.apply_eb([tx1, tx1], st, ctx, track_in_state: false)

    assert dup_id == tx1.tx_id
  end

  test "DIJ-05: snapshot isolation, target_epoch key-age boundary, empty seats, and future_pools promotion" do
    p1 = <<1::224>>
    p2 = <<2::224>>
    k1 = :crypto.strong_rand_bytes(96)
    k1_live = :crypto.strong_rand_bytes(96)
    k2 = :crypto.strong_rand_bytes(96)
    c1 = {0, <<11::224>>}
    c2 = {0, <<12::224>>}

    base = %{
      base_state()
      | epoch: 50,
        slots_per_epoch: 100,
        max_kes_evolutions: 2,
        slots_per_kes_period: 100,
        pool_bls_keys: %{p1 => %{vkey: k1_live, registered_epoch: 50}},
        snapshots: %{
          mark: %{
            stake: %{c1 => 300, c2 => 200},
            delegations: %{c1 => p1, c2 => p2},
            pools: %{
              p1 => %{id: p1, bls: %{vkey: k1, registered_epoch: 47}},
              p2 => %{id: p2, bls: %{vkey: k2, registered_epoch: 48}}
            }
          },
          set: %{stake: %{}, delegations: %{}, pools: %{}},
          go: %{stake: %{}, delegations: %{}, pools: %{}},
          fee: 0
        }
    }

    st51 = Ledger.EpochBoundary.apply_new_epoch(base, 51)
    assert st51.epoch == 51

    assert st51.leios_set_seats == [
             %{bls_vkey: nil, weight: {3, 5}},
             %{bls_vkey: k2, weight: {2, 5}}
           ]

    st_no_stake = %{
      base_state()
      | epoch: 50,
        leios_set_seats: [%{bls_vkey: k1, weight: {1, 1}}],
        snapshots: %{
          mark: %{stake: %{}, delegations: %{}, pools: %{}},
          set: %{stake: %{}, delegations: %{}, pools: %{}},
          go: %{stake: %{}, delegations: %{}, pools: %{}},
          fee: 0
        }
    }

    st_empty = Ledger.EpochBoundary.apply_new_epoch(st_no_stake, 51)
    assert st_empty.leios_set_seats == []

    vrf_old = :binary.copy(<<7>>, 32)
    vrf_new = :binary.copy(<<8>>, 32)

    st_future = %{
      base_state()
      | epoch: 50,
        pools: %{p1 => %{id: p1, vrf: vrf_old, deposit: 500_000_000}},
        future_pools: %{p1 => %{id: p1, vrf: vrf_new}},
        pool_bls_keys: %{p1 => %{vkey: k1, registered_epoch: 50}}
    }

    st_promoted = Ledger.EpochBoundary.apply_new_epoch(st_future, 51)
    assert st_promoted.future_pools == %{}
    assert st_promoted.pools[p1].vrf == vrf_new
    assert st_promoted.snapshots.mark.pools[p1].vrf == vrf_new
    assert st_promoted.snapshots.mark.pools[p1].bls == %{vkey: k1, registered_epoch: 50}
  end

  test "PParams.apply_update handles Dijkstra keys 38 and 49..56" do
    pp = %Ledger.PParams{protocol_version: {12, 0}}

    updated =
      Ledger.PParams.apply_update(pp, %{
        38 => {3, 2},
        49 => 10,
        50 => {2, 1},
        51 => 5,
        52 => 100,
        53 => 42,
        54 => {1, 10},
        55 => 7,
        56 => 9
      })

    assert updated.max_pledge_leverage == {3, 2}
    assert updated.peras.min_candidate_block_age == 10
    assert updated.peras.healing_factor == {2, 1}
    assert updated.peras.cert_boost == 5
    assert updated.peras.target_committee_size == 100
    assert updated.peras.bootstrap_round == 42
    assert updated.peras.quorum_threshold_safety_margin == {1, 10}
    assert updated.ref_inputs_cost_per_multi_asset_byte == 7
    assert updated.ref_inputs_cost_per_datum_byte == 9

    cleared = Ledger.PParams.apply_update(updated, %{38 => nil, 53 => nil})
    assert cleared.max_pledge_leverage == nil
    assert cleared.peras.bootstrap_round == nil
  end
end
