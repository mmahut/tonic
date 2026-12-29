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
  alias TonicNode.Forge.{BlockBuilder, Credentials, DoubleSignGuard, Scheduler}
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

    {:ok, decoded_tx} = TxDecoder.decode_tx(dijkstra_tx_raw, era: :dijkstra)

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

    assert {:roll_forward, %{era_tag: 7, raw: served_hdr}, _, _} =
             ChainDB.next_after(db, :origin, :headers)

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

    {slot2, vrf2} =
      find_winning_slot(creds2, epoch_nonce, {1, 1}, clock.active_slot_coeff, slot1 + 1)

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
    pk3_comp = pk3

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
              {:array,
               [{:map, [{{:uint, 0}, {:bytes, recipient}}, {{:uint, 1}, {:uint, out_amt}}]}]}},
             {{:uint, 2}, {:uint, fee}},
             {{:uint, 3}, {:uint, ttl}}
           ]}
        )

      tx_id = Crypto.blake2b_256(body_raw)
      {:ok, pub} = Crypto.ed25519_derive_public(sign_seed)
      {:ok, sig} = Crypto.ed25519_sign(sign_seed, tx_id)

      wits_raw =
        Cbor.encode({:map, [{{:uint, 0}, {:array, [{:array, [{:bytes, pub}, {:bytes, sig}]}]}}]})

      raw_tx = Cbor.encode({:array, [{:raw, body_raw}, {:raw, wits_raw}, {:simple, 22}, true]})
      {tx_id, Crypto.blake2b_256(raw_tx), raw_tx}
    end

    {slot1, vrf1} = find_winning_slot(creds, epoch_nonce, {1, 1}, clock.active_slot_coeff, 10)

    {tx1_id, tx1_eb_hash, tx1_raw} =
      build_dijkstra_tx.(in_valid, addr2, 500_000, 9_500_000, slot1 + 5, seed1)

    {tx2_id, tx2_eb_hash, tx2_raw} =
      build_dijkstra_tx.(in_expired, addr1, 500_000, 9_500_000, slot1 + 2, seed2)

    eb_refs = [{tx1_eb_hash, byte_size(tx1_raw)}, {tx2_eb_hash, byte_size(tx2_raw)}]
    raw_eb = Network.Protocol.LeiosFetch.canonical_eb_encode(eb_refs)
    eb_hash = Crypto.blake2b_256(raw_eb)

    :ok = ChainDB.put_leios_txs(db, [{tx1_eb_hash, tx1_raw}, {tx2_eb_hash, tx2_raw}])

    :ok =
      ChainDB.put_leios_eb(db, eb_hash, %{
        slot: slot1,
        eb_hash: eb_hash,
        refs: eb_refs,
        raw_eb: raw_eb
      })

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

    {slot2, vrf2} =
      find_winning_slot(creds2, epoch_nonce, {1, 1}, clock.active_slot_coeff, slot1 + 12)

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
    assert {:ok, _} = lookup.({tx1_id, 0})
    assert :not_found = lookup.(in_expired)
    assert {:ok, _} = lookup.({tx2_id, 0})

    GenServer.stop(db)
  end

  test "ChainDB rejects Leios cert that is too young or crosses epoch boundary and accepts valid age" do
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
        epoch_size: 50,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 1},
        slots_per_kes_period: 100,
        system_start_ms: System.system_time(:millisecond) - 120_000
      )

    clock = %{clock | max_major_pv: 12}
    era_history = Config.build_era_history(clock)
    epoch_nonce = {:nonce, Crypto.blake2b_256("dijkstra-cert-timing-chaindb")}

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

    pool_distrs = %{0 => pool_distr, 1 => pool_distr, 2 => pool_distr}

    sk_bls = 777
    {:ok, pk_bls} = BlsCert.derive_vkey(sk_bls)

    ledger_state =
      State.new(
        era: :dijkstra,
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: %PParams{
          protocol_version: {12, 0},
          leios: %{
            announcement_period_ms: 1_000,
            vote_period_ms: 4_000,
            diffusion_period_ms: 7_000,
            quorum_threshold: {3, 4}
          }
        },
        prev_pparams: %PParams{protocol_version: {12, 0}},
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 50
      )

    ledger_state = %{ledger_state | leios_set_seats: [%{bls_vkey: pk_bls, weight: {1, 1}}]}

    tmp =
      Path.join(System.tmp_dir!(), "tonic_cert_timing_db_#{System.unique_integer([:positive])}")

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
        initial_utxos: %{}
      )

    slot1 = 20
    eb_raw = Network.Protocol.LeiosFetch.canonical_eb_encode([])
    eb_hash = Crypto.blake2b_256(eb_raw)

    :ok =
      ChainDB.put_leios_eb(db, eb_hash, %{slot: slot1, eb_hash: eb_hash, refs: [], raw_eb: eb_raw})

    {:ok, :leader, vrf1} =
      Consensus.check_leader(creds.vrf_skey, slot1, epoch_nonce, {1, 1}, {1, 1})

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
        eb_announcement: {eb_hash, byte_size(eb_raw)},
        verify_bbody: true
      })

    assert {:ok, :adopted, tip1} =
             ChainDB.add_block(db, built1.raw_wrapped, validate_header: true)

    {:ok, sig} = BlsCert.sign_vote(tip1.hash, sk_bls)
    {:ok, comm} = Committee.from_seats(ledger_state.leios_set_seats)
    {:ok, cert} = BlsCert.aggregate_cert(%{0 => sig}, comm, tau: {3, 4})

    {:ok, hdr1, _} = Consensus.decode_block_header(built1.raw_wrapped)

    {:ok, ps_after_1, _} =
      Consensus.validate_header(
        hdr1,
        raw_praos_state,
        pool_distrs,
        clock: clock,
        expected_prev: :origin,
        ledger_view: HeaderValidator.default_ledger_view(clock),
        max_major_pv: clock.max_major_pv
      )

    slot_young = slot1 + 13

    {:ok, :leader, vrf_young} =
      Consensus.check_leader(creds2.vrf_skey, slot_young, epoch_nonce, {1, 1}, {1, 1})

    {:ok, built_young, _} =
      BlockBuilder.build_block(%{
        credentials: creds2,
        slot: slot_young,
        tip: tip1,
        vrf_result: vrf_young,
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

    assert {:error, {:leios_cert_too_young, ^slot1, ^slot_young, 34}} =
             ChainDB.add_block(db, built_young.raw_wrapped, validate_header: true)

    slot_cross_epoch = 55
    ticked_ep = PraosState.tick(ps_after_1, slot_cross_epoch, clock)

    {:ok, :leader, vrf_ep} =
      Consensus.check_leader(
        creds2.vrf_skey,
        slot_cross_epoch,
        ticked_ep.epoch_nonce,
        {1, 1},
        {1, 1}
      )

    {:ok, built_ep, _} =
      BlockBuilder.build_block(%{
        credentials: creds2,
        slot: slot_cross_epoch,
        tip: tip1,
        vrf_result: vrf_ep,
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

    assert {:error, {:leios_cert_across_epoch_boundary, ^slot1, ^slot_cross_epoch}} =
             ChainDB.add_block(db, built_ep.raw_wrapped, validate_header: true)

    slot_valid = slot1 + 14

    {:ok, :leader, vrf_valid} =
      Consensus.check_leader(creds2.vrf_skey, slot_valid, epoch_nonce, {1, 1}, {1, 1})

    {:ok, built_valid, _} =
      BlockBuilder.build_block(%{
        credentials: creds2,
        slot: slot_valid,
        tip: tip1,
        vrf_result: vrf_valid,
        raw_praos_state: ps_after_1,
        ledger_state: ChainDB.ledger_state(db),
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: ChainDB.utxo_lookup_fn(db),
        mempool_entries: [],
        leios_cert: cert,
        verify_bbody: true
      })

    assert {:ok, :adopted, _tip2} =
             ChainDB.add_block(db, built_valid.raw_wrapped, validate_header: true)

    GenServer.stop(db)
  end

  test "Forge.Scheduler skips leios_cert before minCertificationSlot and includes it once eligible" do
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
        epoch_size: 200,
        slot_length_ms: 1_000,
        active_slot_coeff: {1, 1},
        slots_per_kes_period: 100,
        system_start_ms: System.system_time(:millisecond) - 120_000
      )

    clock = %{clock | max_major_pv: 12}
    era_history = Config.build_era_history(clock)
    epoch_nonce = {:nonce, Crypto.blake2b_256("dijkstra-sched-cert-timing")}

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

    sk_bls = 888
    {:ok, pk_bls} = BlsCert.derive_vkey(sk_bls)

    leios_params = %{
      announcement_period_ms: 1_000,
      vote_period_ms: 4_000,
      diffusion_period_ms: 7_000,
      quorum_threshold: {3, 4}
    }

    ledger_state =
      State.new(
        era: :dijkstra,
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: %PParams{protocol_version: {12, 0}, leios: leios_params},
        prev_pparams: %PParams{protocol_version: {12, 0}, leios: leios_params},
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 200
      )

    ledger_state = %{ledger_state | leios_set_seats: [%{bls_vkey: pk_bls, weight: {1, 1}}]}

    tmp =
      Path.join(
        System.tmp_dir!(),
        "tonic_sched_cert_timing_#{System.unique_integer([:positive])}"
      )

    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        network_magic: 42,
        data_dir: tmp,
        peers: []
      )

    cfg = %{cfg | clock: clock, era_history: era_history, leios_params: leios_params}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_tip: :origin,
        initial_ledger_state: ledger_state,
        initial_praos_state: raw_praos_state,
        initial_pool_distrs: pool_distrs,
        initial_utxos: %{}
      )

    {:ok, vp} = VotePool.start_link(chain_db: db, leios_params: leios_params)
    guard_dir = Path.join(tmp, "guard")
    {:ok, guard} = DoubleSignGuard.start_link(data_dir: guard_dir, pool_lock_dir: Path.join(tmp, "pool_locks"))

    {:ok, sched} =
      Scheduler.start_link(
        clock: clock,
        network: :devnet,
        network_id: 0,
        credentials: creds,
        guard: guard,
        chain_db: db,
        vote_pool: vp,
        leios_params: leios_params,
        data_dir: tmp,
        auto_tick: false,
        shadow_forge: false
      )

    slot1 = 10
    :ok = VotePool.subscribe(vp, self())
    assert {:ok, {:forged, f1}} = Scheduler.check_slot(sched, slot1)
    assert {_eb_h, _eb_sz} = f1.eb_announcement
    f1_hash = f1.header_hash
    assert_receive {:leios_event, {:block_announcement, %{hash: ^f1_hash}}}, 1_000

    eb_raw = Network.Protocol.LeiosFetch.canonical_eb_encode([])
    eb_hash = Crypto.blake2b_256(eb_raw)

    :ok =
      ChainDB.put_leios_eb(db, eb_hash, %{slot: slot1, eb_hash: eb_hash, refs: [], raw_eb: eb_raw})

    :ok =
      ChainDB.put_leios_announcement(db, f1.header_hash, %{
        slot: slot1,
        eb_hash: eb_hash,
        size: byte_size(eb_raw)
      })

    {:ok, vote_sig} = BlsCert.sign_vote(f1.header_hash, sk_bls)
    :ok = VotePool.record_votes(vp, [%{rb_hash: f1.header_hash, voter_id: 0, signature: vote_sig}])
    assert {:ok, _cert} = VotePool.cert_for(vp, f1.header_hash)

    assert {:ok, {:forged, f_young}} = Scheduler.check_slot(sched, slot1 + 5)
    assert f_young.has_leios_cert == false

    :ok =
      ChainDB.put_leios_announcement(db, f_young.header_hash, %{
        slot: slot1 + 5,
        eb_hash: eb_hash,
        size: byte_size(eb_raw)
      })

    {:ok, vote_sig2} = BlsCert.sign_vote(f_young.header_hash, sk_bls)

    :ok =
      VotePool.record_votes(vp, [%{rb_hash: f_young.header_hash, voter_id: 0, signature: vote_sig2}])

    assert {:ok, _cert2} = VotePool.cert_for(vp, f_young.header_hash)

    assert {:ok, {:forged, f_eligible}} = Scheduler.check_slot(sched, slot1 + 5 + 14)
    assert f_eligible.has_leios_cert == true

    GenServer.stop(sched)
    GenServer.stop(guard)
    GenServer.stop(vp)
    GenServer.stop(db)
  end

  test "BlockBuilder updates prevalidated last_eb_announcement and accounts for sub_transactions_norm" do
    build_forged_eb_and_subtx()
  end

  defp build_forged_eb_and_subtx do
    alias Codec.Conway.Block, as: ConwayBlock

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
    epoch_nonce = {:nonce, Crypto.blake2b_256("dijkstra-subtx-test")}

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
    {pk2, _pkh2, addr2} = TestChainHelper.key_addr(seed2, 0)
    {pk1, _, _} = TestChainHelper.key_addr(seed1, 0)

    top_in = {:binary.copy(<<61>>, 32), 0}
    sub_in = {:binary.copy(<<62>>, 32), 0}
    sub_ref_in = {:binary.copy(<<63>>, 32), 0}

    native_script_raw = Cbor.encode({:array, [{:uint, 0}, {:bytes, :binary.copy(<<77>>, 28)}]})
    script_ref_raw = Cbor.encode({:array, [{:uint, 0}, {:raw, native_script_raw}]})

    ref_out = %{
      TestChainHelper.make_utxo_out(addr2, 2_000_000)
      | script_ref: {{:native, %{raw: native_script_raw}}, script_ref_raw}
    }

    initial_utxos = %{
      top_in => TestChainHelper.make_utxo_out(addr1, 10_000_000),
      sub_in => TestChainHelper.make_utxo_out(addr2, 5_000_000),
      sub_ref_in => ref_out
    }

    utxo_lookup = fn ref ->
      case Map.fetch(initial_utxos, ref) do
        {:ok, v} -> {:ok, v}
        :error -> :not_found
      end
    end

    sub_out_term = {:map, [{{:uint, 0}, {:bytes, addr1}}, {{:uint, 1}, {:uint, 5_000_000}}]}

    sub_body_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0},
            {:tag, 258, {:array, [{:array, [{:bytes, elem(sub_in, 0)}, {:uint, 0}]}]}}},
           {{:uint, 1}, {:array, [sub_out_term]}},
           {{:uint, 18},
            {:tag, 258, {:array, [{:array, [{:bytes, elem(sub_ref_in, 0)}, {:uint, 0}]}]}}}
         ]}
      )

    sub_id = Crypto.blake2b_256(sub_body_raw)
    {:ok, sub_sig} = Crypto.ed25519_sign(seed2, sub_id)

    sub_wits_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0},
            {:tag, 258, {:array, [{:array, [{:bytes, pk2}, {:bytes, sub_sig}]}]}}}
         ]}
      )

    sub_raw_term = {:array, [{:raw, sub_body_raw}, {:raw, sub_wits_raw}, {:simple, 22}]}

    top_out_term = {:map, [{{:uint, 0}, {:bytes, addr2}}, {{:uint, 1}, {:uint, 9_500_000}}]}

    top_body_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0},
            {:tag, 258, {:array, [{:array, [{:bytes, elem(top_in, 0)}, {:uint, 0}]}]}}},
           {{:uint, 1}, {:array, [top_out_term]}},
           {{:uint, 2}, {:uint, 500_000}},
           {{:uint, 23}, {:tag, 258, {:array, [sub_raw_term]}}}
         ]}
      )

    top_id = Crypto.blake2b_256(top_body_raw)
    {:ok, top_sig} = Crypto.ed25519_sign(seed1, top_id)

    top_wits_raw =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0},
            {:tag, 258, {:array, [{:array, [{:bytes, pk1}, {:bytes, top_sig}]}]}}}
         ]}
      )

    dijkstra_tx_raw =
      Cbor.encode(
        {:array, [{:raw, top_body_raw}, {:raw, top_wits_raw}, {:simple, 22}, {:simple, 21}]}
      )

    {:ok, decoded_tx} = TxDecoder.decode_tx(dijkstra_tx_raw, era: :dijkstra)

    ledger_state =
      State.new(
        era: :dijkstra,
        epoch: 0,
        network_id: 0,
        pools: %{creds.pool_id => %{id: creds.pool_id, vrf: creds.vrf_vkey_hash}},
        vrf_key_hashes: %{creds.vrf_vkey_hash => 1},
        pparams: %PParams{protocol_version: {12, 0}, max_ref_scripts_size_per_block: 204_800},
        prev_pparams: %PParams{
          protocol_version: {12, 0},
          max_ref_scripts_size_per_block: 204_800
        },
        reserves: 1_000_000_000_000,
        active_slot_coeff: clock.active_slot_coeff,
        slots_per_epoch: 40
      )

    tmp =
      Path.join(System.tmp_dir!(), "tonic_dijkstra_subtx_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp) end)

    {:ok, cfg} = Config.load(network: :devnet, network_magic: 42, data_dir: tmp, peers: [])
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
    eb_hash = Crypto.blake2b_256("dummy-eb")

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
        eb_announcement: {eb_hash, 42},
        mempool_entries: [%{raw_tx: dijkstra_tx_raw, decoded_tx: decoded_tx}],
        verify_bbody: true
      })

    assert built1.tx_count == 1
    assert built1.eb_announcement == {eb_hash, 42}
    assert Map.has_key?(built1.prevalidated.initial_fetched, sub_in)
    assert Map.has_key?(built1.prevalidated.initial_fetched, sub_ref_in)
    refute Map.has_key?(built1.prevalidated.final_utxo, sub_in)

    assert built1.prevalidated.next_ledger.last_eb_announcement == %{
             eb_hash: eb_hash,
             eb_size: 42,
             slot: slot1,
             block_header_hash: built1.header_hash,
             eb_is_applied: false
           }

    assert {:ok, :adopted, tip1} =
             ChainDB.add_block(db, built1.raw_wrapped, prevalidated: built1.prevalidated)

    assert ChainDB.ledger_state(db).last_eb_announcement ==
             built1.prevalidated.next_ledger.last_eb_announcement

    {:ok, hdr1, _} = Consensus.decode_block_header(built1.raw_wrapped)

    {:ok, ps1, _} =
      Consensus.validate_header(hdr1, raw_praos_state, pool_distrs,
        clock: clock,
        expected_prev: :origin,
        ledger_view: Consensus.Praos.HeaderValidator.default_ledger_view(clock),
        max_major_pv: clock.max_major_pv
      )

    {slot2, vrf2} =
      find_winning_slot(creds2, epoch_nonce, {1, 1}, clock.active_slot_coeff, slot1 + 1)

    {:ok, built2, _creds3} =
      BlockBuilder.build_block(%{
        credentials: creds2,
        slot: slot2,
        tip: tip1,
        vrf_result: vrf2,
        raw_praos_state: ps1,
        ledger_state: ChainDB.ledger_state(db),
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: utxo_lookup,
        eb_announcement: nil,
        mempool_entries: [],
        verify_bbody: true
      })

    assert built2.prevalidated.next_ledger.last_eb_announcement == nil
    assert {:ok, :adopted, _tip2} =
             ChainDB.add_block(db, built2.raw_wrapped, prevalidated: built2.prevalidated)
    assert ChainDB.ledger_state(db).last_eb_announcement == nil

    _ = ConwayBlock
    GenServer.stop(db)
  end

  test "DIJ-10 & SEC-05: Scheduler broadcasts forged eb_announcement and VotePool enqueue_votes caches bad votes" do
    sk0 = 515
    {:ok, pk0} = BlsCert.derive_vkey(sk0)
    {:ok, comm} = Committee.from_seats([%{bls_vkey: pk0, weight: {1, 1}}])
    {:ok, mock_db} = MockVoteChainDB.start_link(comm)
    {:ok, vp} = VotePool.start_link(chain_db: mock_db)
    :ok = VotePool.subscribe(vp, self())

    rb_hash = Crypto.blake2b_256("sec05-vote-pool-test")
    bad_sig = <<0x80>> <> :binary.copy(<<0>>, 47)
    {:ok, good_sig} = BlsCert.sign_vote(rb_hash, sk0)

    VotePool.enqueue_votes(vp, [
      %{rb_hash: rb_hash, voter_id: 99, signature: bad_sig},
      %{rb_hash: rb_hash, voter_id: 0, signature: bad_sig}
    ])

    :ok = VotePool.record_votes(vp, [])
    assert :not_found = VotePool.cert_for(vp, rb_hash)

    inv_key = {rb_hash, 0, bad_sig}
    assert wait_until_vp(vp, fn st -> MapSet.member?(st.invalid_votes, inv_key) end)

    VotePool.enqueue_votes(vp, [
      %{rb_hash: rb_hash, voter_id: 0, signature: bad_sig},
      %{rb_hash: rb_hash, voter_id: 0, signature: good_sig}
    ])

    assert_receive {:leios_event, {:votes, [%{rb_hash: ^rb_hash, voter_id: 0, signature: ^good_sig}]}},
                   1_000

    assert {:ok, _cert} = VotePool.cert_for(vp, rb_hash)

    VotePool.broadcast_event(
      vp,
      {:block_announcement, %{era_tag: 7, raw: <<1, 2>>, hash: rb_hash, eb_hash: rb_hash}}
    )

    assert_receive {:leios_event, {:block_announcement, %{eb_hash: ^rb_hash}}}, 1_000
    GenServer.stop(vp)
  end

  defp wait_until_vp(vp, pred, attempts \\ 40) do
    st = :sys.get_state(vp)

    if pred.(st) do
      true
    else
      if attempts <= 1 do
        false
      else
        Process.sleep(20)
        wait_until_vp(vp, pred, attempts - 1)
      end
    end
  end
end
