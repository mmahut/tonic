defmodule TonicNode.Phase4SecurityTest do
  use ExUnit.Case, async: true

  alias Codec.Byron.Address, as: ByronAddress
  alias Codec.Conway.Certificates
  alias Codec.Dijkstra, as: CodecDijkstra
  alias Codec.Dijkstra.Block, as: DijkstraBlock
  alias Consensus.Byron.Pbft
  alias Consensus.Byron.State, as: ByronState
  alias Consensus.Leios.{BlsCert, Committee}
  alias Consensus.Praos.HeaderValidator
  alias Consensus.Praos.State, as: PraosState
  alias Consensus.SlotClock
  alias Crypto.Pure.Bls12381.G2
  alias Crypto.Pure.Curve25519
  alias Crypto.Pure.Ed25519
  alias Ledger.Byron.Rules, as: ByronRules
  alias Ledger.Byron.State, as: ByronLedgerState
  alias Ledger.{EpochBoundary, PParams, State, TxDecoder}
  alias Ledger.Rules.{Bbody, Certs, Utxo, Utxow}
  alias Network.Protocol.LeiosFetch
  alias TonicNode.{ChainDB, Config}
  alias TonicNode.Forge.{BlockBuilder, Credentials}
  alias TonicNode.Leios.VotePool

  setup do
    tmp = Path.join(System.tmp_dir!(), "tonic-p4sec-#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)
    %{tmp: tmp}
  end

  defp make_creds_material do
    cold_seed = :binary.copy(<<11>>, 32)
    vrf_seed = :binary.copy(<<12>>, 32)
    kes_seed = :binary.copy(<<13>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    {:ok, {kes_sk, hot_vk}} = Crypto.kes_keygen(kes_seed)
    msg = HeaderValidator.ocert_signable(hot_vk, 0, 0)
    {:ok, ocert_sig} = Crypto.ed25519_sign(cold_seed, msg)

    %{
      cold_vk: cold_vk,
      vrf_sk: vrf_sk,
      vrf_vk: vrf_vk,
      kes_sk: kes_sk,
      ocert: {hot_vk, 0, 0, ocert_sig}
    }
  end

  test "HIGH-09: verify_byron accepts Donna s + L reduction while rejecting high-3 bits" do
    seed = :crypto.strong_rand_bytes(32)
    {:ok, pk} = Crypto.ed25519_derive_public(seed)
    msg = "phase4-donna-vector"
    {:ok, sig} = Crypto.ed25519_sign(seed, msg)

    <<r_bytes::binary-size(32), s_bytes::binary-size(32)>> = sig
    s_plus_l = :binary.decode_unsigned(s_bytes, :little) + Curve25519.l()
    s_plus_l_bytes = <<s_plus_l::little-unsigned-size(256)>>
    sig_plus_l = r_bytes <> s_plus_l_bytes

    refute Ed25519.verify(pk, msg, sig_plus_l)
    assert Ed25519.verify_byron(pk, msg, sig_plus_l)

    <<prefix::binary-size(63), last>> = sig
    bad_sig = <<prefix::binary, Bitwise.bor(last, 0x20)>>
    refute Ed25519.verify_byron(pk, msg, bad_sig)
  end

  test "MED-08: Byron state defaults pbft_threshold to {11, 50} and honours dynamic BVD sizes" do
    bs =
      ByronState.from_genesis(%{
        genesis_hash: <<0::256>>,
        protocol_magic: 1,
        k: 2160,
        epoch_slots: 21_600,
        boot_stakeholders: %{},
        heavy_delegations: %{},
        bvd: %{max_header_size: 2_000_000, max_block_size: 2_000_000}
      })

    assert bs.pbft_threshold == {11, 50}

    block = %{
      is_ebb: false,
      raw_block: :binary.copy(<<1>>, 400),
      header: %{
        protocol_magic: bs.protocol_magic,
        prev_hash: bs.last_hash,
        slot: 1,
        block_no: 0,
        raw: :binary.copy(<<1>>, 200)
      },
      body: %{tx_payload: [], raw: :binary.copy(<<2>>, 200)}
    }

    assert {:error, {:byron_header_too_large, 200, 100}} =
             Pbft.validate_block(block, bs, max_header_size: 100, max_block_size: 500)
  end

  test "MED-09: Byron validation rejects oversized attributes and wrong address network magic" do
    large_attrs = Cbor.encode({:map, [{{:uint, 99}, {:bytes, :binary.copy(<<1>>, 130)}}]})
    in_txid = :binary.copy(<<1>>, 32)

    addr_payload =
      Cbor.encode(
        {:array,
         [
           {:bytes, :binary.copy(<<2>>, 28)},
           {:map, [{{:uint, 2}, {:bytes, Cbor.encode({:uint, 2})}}]},
           {:uint, 0}
         ]}
      )

    addr_crc = :erlang.crc32(addr_payload)

    bad_magic_addr_raw =
      Cbor.encode({:array, [{:tag, 24, {:bytes, addr_payload}}, {:uint, addr_crc}]})

    {:ok, addr} = ByronAddress.decode(bad_magic_addr_raw)

    st =
      ByronLedgerState.from_genesis(%{
        genesis_hash: <<0::256>>,
        protocol_magic: 1,
        k: 2160,
        epoch_slots: 21_600,
        boot_stakeholders: %{},
        heavy_delegations: %{},
        utxo: %{},
        bvd: %{max_tx_size: 4_096, max_header_size: 2_000_000, max_block_size: 2_000_000}
      })

    tx_aux_attrs = %{
      tx: %{
        inputs: [{:utxo, in_txid, 0}],
        outputs: [%{address: addr, address_raw: bad_magic_addr_raw, coin: 1_000}],
        attrs_raw: large_attrs
      },
      witnesses: [:dummy],
      size: 200,
      tx_id: :binary.copy(<<3>>, 32)
    }

    assert {:error, :byron_unknown_tx_attributes} = ByronRules.validate_tx(tx_aux_attrs, st)

    small_attrs = Cbor.encode({:map, []})
    tx_aux_magic = put_in(tx_aux_attrs, [:tx, :attrs_raw], small_attrs)

    assert {:error, {:byron_network_magic_mismatch, 1, 2}} =
             ByronRules.validate_tx(tx_aux_magic, st)

    assert is_map(st.key_epoch_delegations)
  end

  test "HIGH-13: apply_update maps key 3 -> :v4 only at PV >= 12 and upgrade_to_dijkstra promotes key 3" do
    cms_raw = %{0 => [1, 2], 3 => [10, 20, 30]}
    pp_pre = %PParams{protocol_version: {10, 0}}
    updated_pre = PParams.apply_update(pp_pre, %{18 => cms_raw})
    assert updated_pre.cost_models[:v1] == [1, 2]
    assert updated_pre.cost_models[:v4] == nil
    assert updated_pre.unknown_cost_models[3] == [10, 20, 30]

    pp_post = %PParams{protocol_version: {12, 0}}
    updated_post = PParams.apply_update(pp_post, %{18 => cms_raw})
    assert updated_post.cost_models[:v1] == [1, 2]
    assert updated_post.cost_models[:v4] == [10, 20, 30]
    refute Map.has_key?(updated_post.unknown_cost_models, 3)

    upgraded = PParams.upgrade_to_dijkstra(updated_pre)
    assert upgraded.cost_models[:v4] == [10, 20, 30]
    refute Map.has_key?(upgraded.unknown_cost_models, 3)
  end

  test "CRIT-04: BlsCert and Committee reject identity points and enforce PoP + uniqueness" do
    {:ok, zero_pk} = G2.uncompress_bytes(<<0xC0>> <> :binary.copy(<<0>>, 95))
    zero_sig = <<0xC0>> <> :binary.copy(<<0>>, 47)
    {:ok, pk1} = BlsCert.derive_vkey(101)
    {:ok, comm} = Committee.from_seats([%{bls_vkey: pk1, weight: {1, 1}}])

    assert {:error, _} =
             Committee.from_seats([%{bls_vkey: zero_pk, weight: {1, 1}}])

    assert {:error, _} =
             Committee.from_seats([
               %{bls_vkey: pk1, weight: {1, 2}},
               %{bls_vkey: pk1, weight: {1, 2}}
             ])

    assert {:error, _} =
             BlsCert.verify(<<1::256>>, %{bitmap: <<0x80>>, agg_sig: zero_sig}, comm)

    assert {:error, _} = BlsCert.verify_pop(zero_pk, zero_sig)
    assert {:ok, pop1} = BlsCert.sign_pop(101)
    assert :ok = BlsCert.verify_pop(pk1, pop1)

    st =
      State.new(
        era: :dijkstra,
        epoch: 1,
        network_id: 0,
        pparams: %PParams{protocol_version: {12, 0}, min_pool_cost: 0, pool_deposit: 0}
      )

    pool1 = :crypto.strong_rand_bytes(28)
    pool2 = :crypto.strong_rand_bytes(28)
    vrf = :crypto.strong_rand_bytes(32)
    reward = <<0xE0>> <> :binary.copy(<<1>>, 28)

    cert_missing_pop =
      {:pool_reg_dijkstra, pool1, vrf, pk1, 0, 0, {0, 1}, reward, {false, []}, [], nil}

    assert {:error, "BlsKeyInvalidProofOfPossession"} = Certs.apply_certs(st, [cert_missing_pop])

    cert1 =
      {:pool_reg_dijkstra, pool1, vrf, {pk1, pop1}, 0, 0, {0, 1}, reward, {false, []}, [], nil}

    assert {:ok, st1, _} = Certs.apply_certs(st, [cert1])

    cert_dup =
      {:pool_reg_dijkstra, pool2, vrf, {pk1, pop1}, 0, 0, {0, 1}, reward, {false, []}, [], nil}

    assert {:error, "BlsKeyAlreadyRegistered"} = Certs.apply_certs(st1, [cert_dup])
  end

  test "MED-24: VotePool redacts secret BLS keys in inspect and :sys.get_status", %{tmp: tmp} do
    {:ok, cfg} = Config.load(network: :devnet, network_magic: 42, data_dir: tmp, peers: [])
    {:ok, db} = ChainDB.start_link(config: cfg)

    {:ok, vp} =
      VotePool.start_link(
        chain_db: db,
        bls_keys: [%{skey: 999_888_777, vkey: <<1::768>>, vkey_compressed: <<2::384>>}]
      )

    {_status, _pid, _mod, details} = :sys.get_status(vp)
    rendered = inspect(details)
    refute rendered =~ "999_888_777"
    refute rendered =~ "999888777"
    GenServer.stop(vp)
    GenServer.stop(db)
  end

  test "MED-25 & HIGH-18: Bbody populates last_eb_announcement and rejects txs with leios_cert" do
    eb_hash = :binary.copy(<<9>>, 32)
    body_bytes = Cbor.encode({:array, [{:array, []}, {:simple, 22}, {:simple, 22}]})
    body_hash = Crypto.blake2b_256(body_bytes)

    hb_bytes =
      Cbor.encode(
        {:array,
         [
           {:uint, 10},
           {:uint, 50},
           {:bytes, :binary.copy(<<1>>, 32)},
           {:bytes, :binary.copy(<<2>>, 32)},
           {:bytes, :binary.copy(<<3>>, 32)},
           {:array, [{:bytes, :binary.copy(<<4>>, 64)}, {:bytes, :binary.copy(<<5>>, 80)}]},
           {:uint, byte_size(body_bytes)},
           {:bytes, body_hash},
           {:array,
            [
              {:bytes, :binary.copy(<<6>>, 32)},
              {:uint, 0},
              {:uint, 0},
              {:bytes, :binary.copy(<<7>>, 64)}
            ]},
           {:array, [{:uint, 12}, {:uint, 0}]},
           {:simple, 20},
           {:array, [{:bytes, eb_hash}, {:uint, 128}]}
         ]}
      )

    hdr_bytes = Cbor.encode({:array, [{:raw, hb_bytes}, {:bytes, :binary.copy(<<8>>, 448)}]})
    block_bytes = Cbor.encode({:array, [{:raw, hdr_bytes}, {:raw, body_bytes}]})
    wrapped_raw = Cbor.encode({:array, [{:uint, 8}, {:raw, block_bytes}]})

    {:ok, decoded} = Bbody.decode_block_raw(wrapped_raw)

    st =
      State.new(
        era: :dijkstra,
        network_id: 0,
        pparams: %PParams{protocol_version: {12, 0}, max_block_body_size: 65_536}
      )

    assert {:ok, next_st} = Bbody.apply_block(decoded, st, %{is_overlay: true})
    assert next_st.last_eb_announcement.eb_hash == eb_hash
    assert next_st.last_eb_announcement.eb_size == 128
    assert next_st.last_eb_announcement.slot == 50
    assert next_st.last_eb_announcement.eb_is_applied == false

    bad_block =
      decoded
      |> put_in([:header, :body, :has_leios_cert], true)
      |> Map.put(:leios_cert, %{bitmap: <<1>>, agg_sig: :binary.copy(<<2>>, 48)})
      |> Map.put(:txs, [%{tx_id: <<1::256>>}])

    assert {:error, :leios_cert_block_body_has_txs} =
             Bbody.apply_block(bad_block, st, %{is_overlay: true})
  end

  test "HIGH-16: Codec.Dijkstra threads opts cleanly, rejects 32-byte VRF, and rejects is_valid=false mempool tx" do
    assert Process.get(:tonic_codec_allow_indefinite) == nil

    body_bin = Cbor.encode({:map, [{{:uint, 0}, {:array, []}}, {{:uint, 1}, {:array, []}}]})
    wits_bin = Cbor.encode({:map, []})

    tx4_false =
      Cbor.encode({:array, [{:raw, body_bin}, {:raw, wits_bin}, {:simple, 20}, {:simple, 22}]})

    assert {:error, _} = TxDecoder.decode_tx(tx4_false, era: :dijkstra)

    bad_hb =
      Cbor.encode(
        {:array,
         [
           {:uint, 1},
           {:uint, 1},
           {:bytes, :binary.copy(<<1>>, 32)},
           {:bytes, :binary.copy(<<2>>, 32)},
           {:bytes, :binary.copy(<<3>>, 32)},
           {:array, [{:bytes, :binary.copy(<<4>>, 32)}, {:bytes, :binary.copy(<<5>>, 80)}]},
           {:uint, 3},
           {:bytes, :binary.copy(<<6>>, 32)},
           {:array,
            [
              {:bytes, :binary.copy(<<7>>, 32)},
              {:uint, 0},
              {:uint, 0},
              {:bytes, :binary.copy(<<8>>, 64)}
            ]},
           {:array, [{:uint, 12}, {:uint, 0}]},
           {:simple, 20},
           {:simple, 22}
         ]}
      )

    {:ok, hb_ann} = Cbor.decode(bad_hb)
    assert {:error, _} = CodecDijkstra.decode_rule("header-body", hb_ann)

    {:ok, cert_ann} =
      Cbor.decode(
        Cbor.encode(
          {:array, [{:bytes, :binary.copy(<<1>>, 8193)}, {:bytes, :binary.copy(<<2>>, 48)}]}
        )
      )

    assert {:error, :invalid_leios_cert} = DijkstraBlock.decode_leios_cert(cert_ann)
  end

  test "MED-14: Conway/Dijkstra governance intervals, cert tags, and Byron address strictness" do
    pos_gt_one =
      Cbor.encode({:map, [{{:uint, 50}, {:tag, 30, {:array, [{:uint, 2}, {:uint, 1}]}}}]})

    assert {:ok, [{50, {2, 1}}]} = CodecDijkstra.decode("protocol-param-update", pos_gt_one)

    too_small =
      Cbor.encode(
        {:map,
         [{{:uint, 50}, {:tag, 30, {:array, [{:uint, 1}, {:uint, 10_000_000_000_000_000_001}]}}}]}
      )

    assert {:error, :invalid_positive_interval} =
             CodecDijkstra.decode("protocol-param-update", too_small)

    cert5 =
      Cbor.encode(
        {:array, [{:uint, 5}, {:bytes, <<1::224>>}, {:bytes, <<2::224>>}, {:bytes, <<3::256>>}]}
      )

    {:ok, cert5_ann} = Cbor.decode(cert5)
    assert {:error, _} = Certificates.decode_certificate(cert5_ann, :conway)

    indef_byron = <<0x9F, 0x58, 0x01, 0x00, 0x1A, 0x00, 0x00, 0x00, 0x00, 0xFF>>
    assert {:error, _} = ByronAddress.decode(indef_byron)
  end

  test "HIGH-17: Dijkstra collateral return ptr check, non-distinct batch ref size, and MalformedGuardDatums" do
    ptr_addr = <<0x40>> <> :binary.copy(<<1>>, 28) <> <<0x01, 0x00, 0x00>>
    ptr_info = TxDecoder.parse_address(ptr_addr)
    assert ptr_info.type == :pointer

    {pk, sk} = :crypto.generate_key(:eddsa, :ed25519)
    kh = Crypto.blake2b_224(pk)
    addr = <<0x60>> <> kh
    in_ref = {:binary.copy(<<5>>, 32), 0}
    datum_cbor = Cbor.encode({:uint, 42})

    body_bin =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0}, {:array, [{:array, [{:bytes, elem(in_ref, 0)}, {:uint, 0}]}]}},
           {{:uint, 1}, {:array, [{:array, [{:bytes, addr}, {:uint, 9_800_000}]}]}},
           {{:uint, 2}, {:uint, 200_000}},
           {{:uint, 13}, {:array, [{:array, [{:bytes, elem(in_ref, 0)}, {:uint, 0}]}]}},
           {{:uint, 16}, {:array, [{:bytes, ptr_addr}, {:uint, 1_000_000}]}}
         ]}
      )

    tx_id = Crypto.blake2b_256(body_bin)
    {:ok, sig} = Ed25519.sign(sk, tx_id)

    wits_bin =
      Cbor.encode({:map, [{{:uint, 0}, {:array, [{:array, [{:bytes, pk}, {:bytes, sig}]}]}}]})

    raw_tx = Cbor.encode({:array, [{:raw, body_bin}, {:raw, wits_bin}, {:simple, 22}]})

    {:ok, tx} = TxDecoder.decode_tx(raw_tx, era: :dijkstra)

    out = %{
      address_raw: addr,
      address_info: %{
        type: :enterprise,
        payment_cred: {0, kh},
        stake_cred: nil,
        network_id: 0,
        byron_attrs_size: 0
      },
      value: %{coin: 10_000_000, multiasset: %{}},
      datum: nil,
      script_ref: {{:plutus_v3, :binary.copy(<<0xAA>>, 50)}, :binary.copy(<<0xBB>>, 53)}
    }

    st =
      State.new(
        era: :dijkstra,
        network_id: 0,
        utxo: %{in_ref => out},
        pparams: %PParams{
          protocol_version: {12, 0},
          min_fee_a: 0,
          min_fee_b: 0,
          coins_per_utxo_byte: 0,
          max_tx_size: 16_384,
          max_collateral_inputs: 3,
          collateral_percentage: 150,
          max_val_size: 5_000
        }
      )

    assert {:error, "PtrPresentInCollateralReturn"} = Utxo.validate(tx, st, 10)
    assert Utxo.compute_batch_ref_scripts_size(tx, [tx], st.utxo) == 100

    bad_guard_body =
      Cbor.encode(
        {:map,
         [
           {{:uint, 0}, {:array, [{:array, [{:bytes, elem(in_ref, 0)}, {:uint, 0}]}]}},
           {{:uint, 1}, {:array, [{:array, [{:bytes, addr}, {:uint, 9_800_000}]}]}},
           {{:uint, 2}, {:uint, 200_000}},
           {{:uint, 14}, {:array, [{:array, [{:uint, 0}, {:bytes, kh}]}]}},
           {{:uint, 24}, {:map, [{{:array, [{:uint, 0}, {:bytes, kh}]}, {:raw, datum_cbor}}]}}
         ]}
      )

    bg_id = Crypto.blake2b_256(bad_guard_body)
    {:ok, bg_sig} = Ed25519.sign(sk, bg_id)

    bg_wits =
      Cbor.encode({:map, [{{:uint, 0}, {:array, [{:array, [{:bytes, pk}, {:bytes, bg_sig}]}]}}]})

    bg_raw = Cbor.encode({:array, [{:raw, bad_guard_body}, {:raw, bg_wits}, {:simple, 22}]})

    {:ok, bg_tx} = TxDecoder.decode_tx(bg_raw, era: :dijkstra)

    assert {:error, "MalformedGuardDatums"} =
             Utxow.validate_and_apply(bg_tx, st, %{slot: 10}, %{})
  end

  test "HIGH-18: ChainDB fails closed on certified RB without EB announcement or committee", %{
    tmp: tmp
  } do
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

    epoch_nonce = {:nonce, Crypto.blake2b_256("p4-high18")}

    praos_state = %PraosState{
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
    {:ok, pk_bls} = BlsCert.derive_vkey(5050)
    {:ok, sig_bls} = BlsCert.sign_vote(<<1::256>>, 5050)
    {:ok, comm} = Committee.from_seats([%{bls_vkey: pk_bls, weight: {1, 1}}])
    {:ok, cert} = BlsCert.aggregate_cert(%{0 => sig_bls}, comm, tau: {3, 4})

    leios_params = %{
      announcement_period_ms: 1_000,
      vote_period_ms: 4_000,
      diffusion_period_ms: 7_000,
      quorum_threshold: {3, 4}
    }

    ls =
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

    db1_dir = Path.join(tmp, "db1")
    File.mkdir_p!(db1_dir)
    {:ok, cfg} = Config.load(network: :devnet, network_magic: 42, data_dir: db1_dir, peers: [])
    cfg = %{cfg | clock: clock, era_history: era_history, leios_params: leios_params}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_tip: :origin,
        initial_ledger_state: ls,
        initial_praos_state: praos_state,
        initial_pool_distrs: pool_distrs,
        initial_utxos: %{}
      )

    {:ok, :leader, vrf1} = Consensus.check_leader(creds.vrf_skey, 10, epoch_nonce, {1, 1}, {1, 1})

    {:ok, built1, creds2} =
      BlockBuilder.build_block(%{
        credentials: creds,
        slot: 10,
        tip: :origin,
        vrf_result: vrf1,
        raw_praos_state: praos_state,
        ledger_state: ls,
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: ChainDB.utxo_lookup_fn(db),
        mempool_entries: [],
        verify_bbody: true
      })

    assert {:ok, :adopted, tip1} =
             ChainDB.add_block(db, built1.raw_wrapped, validate_header: true)

    {:ok, hdr1, _} = Consensus.decode_block_header(built1.raw_wrapped)

    {:ok, ps_after_1, _} =
      Consensus.validate_header(
        hdr1,
        praos_state,
        pool_distrs,
        clock: clock,
        expected_prev: :origin,
        ledger_view: HeaderValidator.default_ledger_view(clock),
        max_major_pv: clock.max_major_pv
      )

    {:ok, :leader, vrf2} =
      Consensus.check_leader(creds2.vrf_skey, 24, epoch_nonce, {1, 1}, {1, 1})

    {:ok, built2, _} =
      BlockBuilder.build_block(%{
        credentials: creds2,
        slot: 24,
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
        verify_bbody: true
      })

    assert {:error, :leios_cert_without_eb_announcement} =
             ChainDB.add_block(db, built2.raw_wrapped, validate_header: true)

    GenServer.stop(db)

    tmp2 = Path.join(tmp, "db2")
    File.mkdir_p!(tmp2)
    {:ok, cfg2} = Config.load(network: :devnet, network_magic: 42, data_dir: tmp2, peers: [])
    cfg2 = %{cfg2 | clock: clock, era_history: era_history, leios_params: leios_params}

    {:ok, db2} =
      ChainDB.start_link(
        config: cfg2,
        initial_tip: :origin,
        initial_ledger_state: ls,
        initial_praos_state: praos_state,
        initial_pool_distrs: pool_distrs,
        initial_utxos: %{}
      )

    eb_raw = LeiosFetch.canonical_eb_encode([])
    eb_hash = Crypto.blake2b_256(eb_raw)

    :ok =
      ChainDB.put_leios_eb(db2, eb_hash, %{slot: 10, eb_hash: eb_hash, refs: [], raw_eb: eb_raw})

    {:ok, built1_ann, creds2_ann} =
      BlockBuilder.build_block(%{
        credentials: creds,
        slot: 10,
        tip: :origin,
        vrf_result: vrf1,
        raw_praos_state: praos_state,
        ledger_state: ls,
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: ChainDB.utxo_lookup_fn(db2),
        mempool_entries: [],
        eb_announcement: {eb_hash, byte_size(eb_raw)},
        verify_bbody: true
      })

    assert {:ok, :adopted, tip1_ann} =
             ChainDB.add_block(db2, built1_ann.raw_wrapped, validate_header: true)

    {:ok, hdr1_ann, _} = Consensus.decode_block_header(built1_ann.raw_wrapped)

    {:ok, ps_after_ann, _} =
      Consensus.validate_header(
        hdr1_ann,
        praos_state,
        pool_distrs,
        clock: clock,
        expected_prev: :origin,
        ledger_view: HeaderValidator.default_ledger_view(clock),
        max_major_pv: clock.max_major_pv
      )

    {:ok, :leader, vrf2_ann} =
      Consensus.check_leader(creds2_ann.vrf_skey, 24, epoch_nonce, {1, 1}, {1, 1})

    {:ok, built2_ann, _} =
      BlockBuilder.build_block(%{
        credentials: creds2_ann,
        slot: 24,
        tip: tip1_ann,
        vrf_result: vrf2_ann,
        raw_praos_state: ps_after_ann,
        ledger_state: ChainDB.ledger_state(db2),
        pool_distrs: pool_distrs,
        clock: clock,
        era_history: era_history,
        network_id: 0,
        utxo_lookup: ChainDB.utxo_lookup_fn(db2),
        mempool_entries: [],
        leios_cert: cert,
        verify_bbody: true
      })

    assert {:error, :missing_leios_committee} =
             ChainDB.add_block(db2, built2_ann.raw_wrapped, validate_header: true)

    GenServer.stop(db2)
  end

  test "Mainnet AVVM: Shelley -> Allegra transition returns unredeemed Byron type-2 UTxOs to reserves" do
    avvm_addr = ByronAddress.redeem_address(:binary.copy(<<0xAA>>, 32), 764_824_073)
    normal_root = :binary.copy(<<0xBB>>, 28)
    normal_payload = Cbor.encode({:array, [{:bytes, normal_root}, {:map, []}, {:uint, 0}]})

    normal_addr =
      Cbor.encode(
        {:array, [{:tag, 24, {:bytes, normal_payload}}, {:uint, :erlang.crc32(normal_payload)}]}
      )

    avvm_in_spent = {:binary.copy(<<1>>, 32), 0}
    avvm_in_unredeemed = {:binary.copy(<<2>>, 32), 0}
    normal_in = {:binary.copy(<<3>>, 32), 0}

    {dest_pk, _dest_sk} = :crypto.generate_key(:eddsa, :ed25519)
    dest_addr = <<0x61>> <> Crypto.blake2b_224(dest_pk)

    byron_utxo = %{
      avvm_in_spent => %{address_raw: avvm_addr, coin: 5_000_000},
      avvm_in_unredeemed => %{address_raw: avvm_addr, coin: 12_000_000},
      normal_in => %{address_raw: normal_addr, coin: 20_000_000}
    }

    byron_state = %ByronLedgerState{
      epoch: 208,
      slot: 4_492_800,
      k: 2160,
      epoch_slots: 21_600,
      protocol_magic: 764_824_073,
      protocol_magic_raw: Cbor.encode({:uint, 764_824_073}),
      boot_stakeholders: MapSet.new(),
      delegations: %{},
      delegate_to_genesis: %{},
      scheduled_delegations: [],
      utxo: byron_utxo,
      bvd: %{max_tx_size: 4_096, max_header_size: 2_000_000, max_block_size: 2_000_000},
      adopted_protocol_version: {1, 0, 0},
      proposals: %{},
      votes: %{},
      confirmed_proposals: %{},
      endorsements: %{},
      candidates: [],
      shelley_transition_epoch: 208,
      last_header_hash: <<0::256>>
    }

    shelley_gen = %{
      "networkId" => "Mainnet",
      "maxLovelaceSupply" => 45_000_000_000_000_000,
      "epochLength" => 432_000,
      "activeSlotsCoeff" => 0.05,
      "protocolParams" => %{"protocolVersion" => %{"major" => 2, "minor" => 0}}
    }

    {:ok, shelley_st} = State.from_byron_handoff(byron_state, shelley_gen)
    assert map_size(shelley_st.stashed_avvm_utxos) == 2

    redeem_vk = :binary.copy(<<0xAA>>, 32)

    shelley_st_spent = %{
      shelley_st
      | utxo:
          shelley_st.utxo
          |> Map.delete(avvm_in_spent)
          |> Map.put({:binary.copy(<<4>>, 32), 0}, %{
            address_raw: dest_addr,
            address_info: %{
              type: :enterprise,
              payment_cred: {0, Crypto.blake2b_224(dest_pk)},
              stake_cred: nil,
              network_id: 1,
              byron_attrs_size: 0
            },
            value: %{coin: 4_800_000, multiasset: %{}},
            datum: nil,
            script_ref: nil
          }),
        stashed_avvm_utxos: Map.drop(shelley_st.stashed_avvm_utxos, [avvm_in_spent])
    }

    assert byte_size(redeem_vk) == 32
    assert map_size(shelley_st_spent.stashed_avvm_utxos) == 1

    allegra_pp = %{shelley_st_spent.pparams | protocol_version: {3, 0}}

    st_before_hf = %{
      shelley_st_spent
      | gen_delegs: %{"g1" => %{delegate: <<1::224>>, vrf: <<2::256>>}},
        update_quorum: 1,
        ppup: %{proposals: %{"g1" => %{14 => {3, 0}}}, future_proposals: %{}}
    }

    st_after_hf = EpochBoundary.apply_new_epoch(st_before_hf, 209)
    assert st_after_hf.era == :allegra
    assert st_after_hf.pparams == allegra_pp or st_after_hf.pparams.protocol_version == {3, 0}
    assert st_after_hf.stashed_avvm_utxos == %{}
    refute Map.has_key?(st_after_hf.utxo, avvm_in_unredeemed)
    assert Map.has_key?(st_after_hf.utxo, normal_in)
    assert st_after_hf.reserves == shelley_st_spent.reserves + 12_000_000
  end

  test "ChainDB startup preloads persisted app module atoms for :safe deserialization" do
    tmp_dir =
      Path.join(System.tmp_dir!(), "tonic_p4_safe_atoms_#{System.unique_integer([:positive])}")

    File.mkdir_p!(tmp_dir)
    on_exit(fn -> File.rm_rf(tmp_dir) end)

    {:ok, config} =
      TonicNode.Config.load(network: :devnet, data_dir: tmp_dir, k: 2, validate_headers: false)

    {:ok, db} =
      TonicNode.ChainDB.start_link(
        config: config,
        initial_ledger_state: TonicNode.TestChainHelper.base_ledger_state()
      )

    atom_etf = fn name ->
      <<131, 119, byte_size(name)::8, name::binary>>
    end

    persisted_atom_names = [
      "single_host_addr",
      "single_host_name",
      "multi_host_name",
      "delta_r1",
      "delta_r2",
      "delta_t",
      "delta_r",
      "delta_f",
      "paid_rewards",
      "leader",
      "member",
      "mark",
      "set",
      "go",
      "num_delegators",
      "alonzo_json",
      "conway_json",
      "shelley_json",
      "shelley_raw",
      "byron_k",
      "byron_epoch_slots"
    ]

    for name <- persisted_atom_names do
      decoded = :erlang.binary_to_term(atom_etf.(name), [:safe])
      assert Atom.to_string(decoded) == name
    end

    unknown_name = "unknown_uninterned_persisted_atom_guard_#{System.unique_integer([:positive])}"

    assert_raise ArgumentError, fn ->
      :erlang.binary_to_term(atom_etf.(unknown_name), [:safe])
    end

    if Process.alive?(db) do
      try do
        GenServer.stop(db, :normal, 5_000)
      catch
        :exit, _ -> :ok
      end
    end
  end

  test "Consensus.decode_block_header accepts wrapped blocks exceeding 256 CBOR nodes" do
    {_, _, addr} = TonicNode.TestChainHelper.key_addr(:binary.copy(<<0x33>>, 32))
    outputs = Enum.map(1..120, fn _ -> {addr, 1_500_000} end)

    txs =
      Enum.map(1..4, fn idx ->
        in_ref = {:binary.copy(<<idx>>, 32), 0}
        seed = :binary.copy(<<0x40 + idx>>, 32)
        TonicNode.TestChainHelper.build_signed_tx([in_ref], outputs, 200_000, [seed])
      end)

    built = TonicNode.TestChainHelper.build_conway_block(10, 1_000, nil, txs)

    {:ok, hdr, _body_parts} = Consensus.decode_block_header(built.raw_wrapped)
    assert hdr.body.block_number == 10
    assert hdr.body.slot == 1_000
  end
end
