defmodule TonicNode.DijkstraForgeTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.Block
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Consensus.Leios.{BlsCert, Committee}
  alias Consensus.Praos.HeaderValidator
  alias Consensus.Praos.State, as: PraosState
  alias Consensus.SlotClock
  alias Ledger.{PParams, State, TxDecoder}
  alias Network.Point
  alias TonicNode.{ChainDB, Config, TestChainHelper}
  alias TonicNode.Forge.{BlockBuilder, Credentials}
  alias TonicNode.Leios.VotePool

  defp make_creds_material do
    cold_seed = :binary.copy(<<11>>, 32)
    vrf_seed = :binary.copy(<<12>>, 32)
    kes_seed = :binary.copy(<<13>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    {:ok, {kes_sk, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk
    msg = HeaderValidator.ocert_signable(hot_vk, 0, 0)
    {:ok, ocert_sig} = Crypto.ed25519_sign(cold_seed, msg)

    %{
      cold_vk: cold_vk,
      vrf_sk: vrf_sk,
      vrf_vk: vrf_vk,
      kes_sk: kes_sk,
      kes_sk_608: kes_sk_608,
      hot_vk: hot_vk,
      ocert: {hot_vk, 0, 0, ocert_sig}
    }
  end

  defp find_winning_slot(creds, epoch_nonce, stake_ratio, coeff, start_slot) do
    Enum.find_value(start_slot..(start_slot + 500), fn s ->
      case Consensus.check_leader(creds.vrf_skey, s, epoch_nonce, stake_ratio, coeff) do
        {:ok, :leader, res} -> {s, res}
        {:ok, :not_leader} -> nil
      end
    end)
  end

  test "Credentials.load parses single and array BLS key envelopes and redacts scalars" do
    tmp = Path.join(System.tmp_dir!(), "tonic_bls_creds_#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    mat = make_creds_material()
    kes_path = Path.join(tmp, "kes.skey")
    vrf_path = Path.join(tmp, "vrf.skey")
    ocert_path = Path.join(tmp, "opcert.cert")
    bls_single = Path.join(tmp, "bls_single.skey")
    bls_array = Path.join(tmp, "bls_array.skey")

    File.write!(
      kes_path,
      JSON.encode!(%{
        "type" => "KesSigningKey_ed25519_kes_2^6",
        "description" => "",
        "cborHex" => Cbor.encode({:bytes, mat.kes_sk_608}) |> Base.encode16(case: :lower)
      })
    )

    File.write!(
      vrf_path,
      JSON.encode!(%{
        "type" => "VrfSigningKey_PraosVRF",
        "description" => "",
        "cborHex" => Cbor.encode({:bytes, mat.vrf_sk}) |> Base.encode16(case: :lower)
      })
    )

    File.write!(
      ocert_path,
      JSON.encode!(%{
        "type" => "NodeOperationalCertificate",
        "description" => "",
        "cborHex" =>
          {:array, [Block.encode_operational_cert(mat.ocert), {:bytes, mat.cold_vk}]}
          |> Cbor.encode()
          |> Base.encode16(case: :lower)
      })
    )

    sk1_bytes = <<424_242::256-big>>
    sk2_bytes = <<535_353::256-big>>
    sk1_hex = Cbor.encode({:bytes, sk1_bytes}) |> Base.encode16(case: :lower)
    sk2_hex = Cbor.encode({:bytes, sk2_bytes}) |> Base.encode16(case: :lower)

    env1 = %{
      "type" => "BlsSigningKey_bls12-381-BLS-Signature-Minimal-Signature-Size",
      "description" => "",
      "cborHex" => sk1_hex
    }

    env2 = %{
      "type" => "BlsSigningKey_bls12-381-BLS-Signature-Minimal-Signature-Size",
      "description" => "",
      "cborHex" => sk2_hex
    }

    File.write!(bls_single, JSON.encode!(env1))
    File.write!(bls_array, JSON.encode!([env1, env2]))
    Enum.each([kes_path, vrf_path, bls_single, bls_array], &File.chmod!(&1, 0o600))

    assert {:ok, c1} =
             Credentials.load(
               kes_path: kes_path,
               vrf_path: vrf_path,
               ocert_path: ocert_path,
               bls_path: bls_single,
               max_kes_evolutions: 64
             )

    {:ok, expected_vk1} = BlsCert.derive_vkey(sk1_bytes)
    assert [%{skey: 424_242, vkey: ^expected_vk1}] = c1.bls_keys
    refute inspect(c1) =~ "424242"

    assert {:ok, c2} =
             Credentials.load(
               kes_path: kes_path,
               vrf_path: vrf_path,
               ocert_path: ocert_path,
               bls_path: bls_array,
               max_kes_evolutions: 64
             )

    {:ok, expected_vk2} = BlsCert.derive_vkey(sk2_bytes)
    assert [%{skey: 424_242, vkey: ^expected_vk1}, %{skey: 535_353, vkey: ^expected_vk2}] =
             c2.bls_keys
  end

  test "Config validates Musashi forging flag" do
    assert {:error, {:public_network_forging_forbidden, 164}} =
             Config.validate_forge_allowed(:musashi, 164, 0, true, [])

    assert :ok =
             Config.validate_forge_allowed(:musashi, 164, 0, true, allow_musashi_forging: true)
  end

  test "BlockBuilder builds Dijkstra RB with and without leios_cert and ChainDB serves era 7 header" do
    mat = make_creds_material()

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: mat.kes_sk,
          vrf_skey: mat.vrf_sk,
          operational_cert: mat.ocert,
          cold_vkey: mat.cold_vk
        },
        max_kes_evolutions: 64
      )

    clock =
      SlotClock.devnet(
        epoch_size: 40,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 2},
        slots_per_kes_period: 10,
        system_start_ms: System.system_time(:millisecond) - 120_000
      )

    clock = %{clock | max_major_pv: 12}

    era_history = Config.build_era_history(clock)
    epoch_nonce = {:nonce, Crypto.blake2b_256("dijkstra-forge-test")}

    raw_praos_state = %PraosState{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    pool_distr = %{
      creds.pool_id => %{
        stake: 100_000_000_000,
        total_stake: 100_000_000_000,
        vrf_hash: creds.vrf_vkey_hash
      }
    }

    pool_distrs = %{0 => pool_distr, 1 => pool_distr}

    spend_seed = :binary.copy(<<21>>, 32)
    {_pk1, _pkh1, addr1} = TestChainHelper.key_addr(spend_seed, 0)
    {_pk2, _pkh2, addr2} = TestChainHelper.key_addr(:binary.copy(<<22>>, 32), 0)
    tx_in = {:binary.copy(<<55>>, 32), 0}
    initial_utxos = %{tx_in => TestChainHelper.make_utxo_out(addr1, 10_000_000)}

    utxo_lookup = fn ref ->
      case Map.fetch(initial_utxos, ref) do
        {:ok, v} -> {:ok, v}
        :error -> :not_found
      end
    end

    {_id, _conway_raw, body_raw, wits_raw} =
      TestChainHelper.build_signed_tx([tx_in], [{addr2, 9_500_000}], 500_000, [spend_seed])

    dijkstra_tx_raw =
      Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, {:simple, 22}, {:simple, 21}]})

    {:ok, decoded_tx} = TxDecoder.decode_tx(dijkstra_tx_raw)

    ledger_state =
      State.new(
        era: :dijkstra,
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: %PParams{protocol_version: {12, 0}},
        prev_pparams: %PParams{protocol_version: {12, 0}},
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 40
      )

    tmp = Path.join(System.tmp_dir!(), "tonic_dijkstra_db_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        network_magic: 42,
        data_dir: tmp,
        peers: []
      )

    cfg = %{cfg | clock: clock, era_history: era_history}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_tip: :origin,
        initial_ledger_state: ledger_state,
        initial_praos_state: raw_praos_state,
        initial_pool_distrs: pool_distrs,
        initial_utxos: initial_utxos
      )

    {slot1, vrf1} = find_winning_slot(creds, epoch_nonce, {1, 1}, clock.active_slot_coeff, 1)

    {:ok, built1, creds2} =
      BlockBuilder.build_block(%{
        credentials: creds,
        slot: slot1,
        tip: :origin,
        vrf_result: vrf1,
        raw_praos_state: raw_praos_state,
        ledger_state: ledger_state,
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: utxo_lookup,
        mempool_entries: [%{raw_tx: dijkstra_tx_raw, decoded_tx: decoded_tx}],
        verify_bbody: true
      })

    assert built1.era_tag == 8
    assert built1.has_leios_cert == false
    assert built1.tx_count == 1
    {:ok, dw1} = Point.decode_wrapped_block(built1.raw_wrapped)
    assert dw1.era == :dijkstra
    assert dw1.hash == built1.header_hash

    assert {:ok, :adopted, tip1} =
             ChainDB.add_block(db, built1.raw_wrapped, prevalidated: built1.prevalidated)

    assert tip1.hash == built1.header_hash
    assert {:roll_forward, %{era_tag: 7, raw: served_hdr}, _, _} = ChainDB.next_after(db, :origin, :headers)
    assert served_hdr == built1.raw_header

    cert = %{bitmap: <<0x80>>, agg_sig: <<0x80>> <> :binary.copy(<<1>>, 47)}
    {:ok, decoded_hdr, _} = Consensus.decode_block_header(built1.raw_wrapped)

    {:ok, ps_after_1, _} =
      Consensus.validate_header(
        decoded_hdr,
        raw_praos_state,
        pool_distrs,
        clock: clock,
        expected_prev: :origin,
        ledger_view: Consensus.Praos.HeaderValidator.default_ledger_view(clock),
        max_major_pv: clock.max_major_pv
      )

    {slot2, vrf2} = find_winning_slot(creds2, epoch_nonce, {1, 1}, clock.active_slot_coeff, slot1 + 1)

    {:ok, built2, _creds3} =
      BlockBuilder.build_block(%{
        credentials: creds2,
        slot: slot2,
        tip: tip1,
        vrf_result: vrf2,
        raw_praos_state: ps_after_1,
        ledger_state: ChainDB.ledger_state(db),
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: ChainDB.utxo_lookup_fn(db),
        mempool_entries: [%{raw_tx: dijkstra_tx_raw, decoded_tx: decoded_tx}],
        leios_cert: cert,
        verify_bbody: true
      })

    assert built2.has_leios_cert == true
    assert built2.tx_count == 0
    assert built2.prevalidated == nil
    {:ok, ann2} = Cbor.decode(built2.raw_wrapped)
    {:array, [%Cbor.Annotated{term: {:uint, 8}}, blk_a]} = ann2.term
    {:ok, dblk2} = DijkstraBlock.decode_block(blk_a)
    assert dblk2.header.body.has_leios_cert == true
    assert dblk2.leios_cert.bitmap == cert.bitmap
    assert dblk2.leios_cert.agg_sig == cert.agg_sig

    GenServer.stop(db)
  end

  defmodule MockVoteChainDB do
    use GenServer

    def start_link(committee), do: GenServer.start_link(__MODULE__, committee)
    def leios_committee(pid), do: GenServer.call(pid, :leios_committee)

    @impl true
    def init(committee), do: {:ok, committee}

    @impl true
    def handle_call(:leios_committee, _from, committee) do
      {:reply, {:ok, committee, []}, committee}
    end
  end

  test "VotePool verifies votes, casts own seat vote, broadcasts, and aggregates quorum cert" do
    sk0 = 111
    sk1 = 222
    sk2 = 333
    sk3 = 444

    {:ok, pk0} = BlsCert.derive_vkey(sk0)
    {:ok, pk1} = BlsCert.derive_vkey(sk1)
    {:ok, pk2} = BlsCert.derive_vkey(sk2)
    {:ok, pk3} = BlsCert.derive_vkey(sk3)
    {:ok, pk3_comp} = Crypto.Pure.Bls12381.G2.compress_bytes(pk3)

    {:ok, comm} =
      Committee.from_seats([
        %{bls_vkey: pk0, weight: {1, 4}},
        %{bls_vkey: pk1, weight: {1, 4}},
        %{bls_vkey: pk2, weight: {1, 4}},
        %{bls_vkey: pk3, weight: {1, 4}}
      ])

    {:ok, mock_db} = MockVoteChainDB.start_link(comm)

    {:ok, vp} =
      VotePool.start_link(
        chain_db: mock_db,
        bls_keys: [%{skey: sk3, vkey: pk3, vkey_compressed: pk3_comp}]
      )

    :ok = VotePool.subscribe(vp, self())
    rb_hash = Crypto.blake2b_256("rb-for-vote-pool")

    {:ok, s0} = BlsCert.sign_vote(rb_hash, sk0)
    {:ok, s1} = BlsCert.sign_vote(rb_hash, sk1)
    bad_sig = <<0x80>> <> :binary.copy(<<0>>, 47)

    :ok =
      VotePool.record_votes(vp, [
        %{rb_hash: rb_hash, voter_id: 0, signature: s0},
        %{rb_hash: rb_hash, voter_id: 1, signature: bad_sig},
        %{rb_hash: rb_hash, voter_id: 1, signature: s1}
      ])

    assert_receive {:leios_event, {:votes, [%{voter_id: 0}, %{voter_id: 1}]}}, 1_000
    assert :not_found = VotePool.cert_for(vp, rb_hash)

    :ok = VotePool.maybe_vote(vp, rb_hash)
    assert_receive {:leios_event, {:votes, [%{rb_hash: ^rb_hash, voter_id: 3}]}}, 1_000
    assert {:ok, cert} = VotePool.cert_for(vp, rb_hash)
    assert :ok = BlsCert.verify(rb_hash, cert, comm)
  end

  test "ChainDB validates certified Leios EB transactions against announcing EB slot rather than certifying RB slot" do
    mat = make_creds_material()

    {:ok, creds} =
      Credentials.from_raw(
        %{
          kes_skey: mat.kes_sk,
          vrf_skey: mat.vrf_sk,
          operational_cert: mat.ocert,
          cold_vkey: mat.cold_vk
        },
        max_kes_evolutions: 64
      )

    clock =
      SlotClock.devnet(
        epoch_size: 400,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 2},
        slots_per_kes_period: 100,
        system_start_ms: System.system_time(:millisecond) - 120_000
      )

    clock = %{clock | max_major_pv: 12}
    era_history = Config.build_era_history(clock)
    epoch_nonce = {:nonce, Crypto.blake2b_256("dijkstra-eb-slot-test")}

    raw_praos_state = %PraosState{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    pool_distr = %{
      creds.pool_id => %{
        stake: 100_000_000_000,
        total_stake: 100_000_000_000,
        vrf_hash: creds.vrf_vkey_hash
      }
    }

    pool_distrs = %{0 => pool_distr, 1 => pool_distr}

    seed1 = :binary.copy(<<31>>, 32)
    seed2 = :binary.copy(<<32>>, 32)
    {_pk1, _pkh1, addr1} = TestChainHelper.key_addr(seed1, 0)
    {_pk2, _pkh2, addr2} = TestChainHelper.key_addr(seed2, 0)
    in_valid = {:binary.copy(<<61>>, 32), 0}
    in_expired = {:binary.copy(<<62>>, 32), 0}

    initial_utxos = %{
      in_valid => TestChainHelper.make_utxo_out(addr1, 10_000_000),
      in_expired => TestChainHelper.make_utxo_out(addr2, 10_000_000)
    }

    ledger_state =
      State.new(
        era: :dijkstra,
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: %PParams{protocol_version: {12, 0}},
        prev_pparams: %PParams{protocol_version: {12, 0}},
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 400
      )

    tmp = Path.join(System.tmp_dir!(), "tonic_eb_slot_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        network_magic: 42,
        data_dir: tmp,
        peers: []
      )

    cfg = %{cfg | clock: clock, era_history: era_history}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_tip: :origin,
        initial_ledger_state: ledger_state,
        initial_praos_state: raw_praos_state,
        initial_pool_distrs: pool_distrs,
        initial_utxos: initial_utxos
      )

    build_dijkstra_tx = fn {h, ix}, recipient, fee, out_amt, ttl, sign_seed ->
      body_raw =
        Cbor.encode(
          {:map,
           [
             {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, h}, {:uint, ix}]}]}}},
             {{:uint, 1},
              {:array, [{:map, [{{:uint, 0}, {:bytes, recipient}}, {{:uint, 1}, {:uint, out_amt}}]}]}},
             {{:uint, 2}, {:uint, fee}},
             {{:uint, 3}, {:uint, ttl}}
           ]}
        )

      tx_id = Crypto.blake2b_256(body_raw)
      {:ok, pub} = Crypto.ed25519_derive_public(sign_seed)
      {:ok, sig} = Crypto.ed25519_sign(sign_seed, tx_id)
      wits_raw = Cbor.encode({:map, [{{:uint, 0}, {:array, [{:array, [{:bytes, pub}, {:bytes, sig}]}]}}]})
      raw_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, {:simple, 22}, true]})
      {tx_id, Crypto.blake2b_256(raw_tx), raw_tx}
    end

    {slot1, vrf1} = find_winning_slot(creds, epoch_nonce, {1, 1}, clock.active_slot_coeff, 10)
    {tx1_id, tx1_eb_hash, tx1_raw} = build_dijkstra_tx.(in_valid, addr2, 500_000, 9_500_000, slot1 + 5, seed1)
    {tx2_id, tx2_eb_hash, tx2_raw} = build_dijkstra_tx.(in_expired, addr1, 500_000, 9_500_000, slot1, seed2)

    eb_refs = [{tx1_eb_hash, byte_size(tx1_raw)}, {tx2_eb_hash, byte_size(tx2_raw)}]
    raw_eb = Network.Protocol.LeiosFetch.canonical_eb_encode(eb_refs)
    eb_hash = Crypto.blake2b_256(raw_eb)

    :ok = ChainDB.put_leios_txs(db, [{tx1_eb_hash, tx1_raw}, {tx2_eb_hash, tx2_raw}])
    :ok = ChainDB.put_leios_eb(db, eb_hash, %{slot: slot1, eb_hash: eb_hash, refs: eb_refs, raw_eb: raw_eb})

    {:ok, built1, creds2} =
      BlockBuilder.build_block(%{
        credentials: creds,
        slot: slot1,
        tip: :origin,
        vrf_result: vrf1,
        raw_praos_state: raw_praos_state,
        ledger_state: ledger_state,
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: ChainDB.utxo_lookup_fn(db),
        mempool_entries: [],
        eb_announcement: {eb_hash, byte_size(raw_eb)},
        verify_bbody: true
      })

    assert {:ok, :adopted, tip1} =
             ChainDB.add_block(db, built1.raw_wrapped, validate_header: false)

    {:ok, decoded_hdr, _} = Consensus.decode_block_header(built1.raw_wrapped)

    {:ok, ps_after_1, _} =
      Consensus.validate_header(
        decoded_hdr,
        raw_praos_state,
        pool_distrs,
        clock: clock,
        expected_prev: :origin,
        ledger_view: Consensus.Praos.HeaderValidator.default_ledger_view(clock),
        max_major_pv: clock.max_major_pv
      )

    {slot2, vrf2} = find_winning_slot(creds2, epoch_nonce, {1, 1}, clock.active_slot_coeff, slot1 + 12)
    cert = %{bitmap: <<0x80>>, agg_sig: <<0x80>> <> :binary.copy(<<1>>, 47)}

    {:ok, built2, _creds3} =
      BlockBuilder.build_block(%{
        credentials: creds2,
        slot: slot2,
        tip: tip1,
        vrf_result: vrf2,
        raw_praos_state: ps_after_1,
        ledger_state: ChainDB.ledger_state(db),
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: ChainDB.utxo_lookup_fn(db),
        mempool_entries: [],
        leios_cert: cert,
        verify_bbody: false
      })

    assert {:ok, :adopted, _tip2} =
             ChainDB.add_block(db, built2.raw_wrapped, validate_header: false)

    lookup = ChainDB.utxo_lookup_fn(db)
    assert :not_found = lookup.(in_valid)
    assert {:ok, _} = lookup.(tx1_id |> then(&{&1, 0}))
    assert {:ok, _} = lookup.(in_expired)
    assert :not_found = lookup.({tx2_id, 0})

    GenServer.stop(db)
  end
end
