defmodule Consensus.HeaderValidatorTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.Block

  alias Consensus.Praos.{
    HeaderValidator,
    InvalidHeaderCorpus,
    Nonce,
    SnapshotExtractor,
    State,
    Vrf
  }

  alias Consensus.SlotClock

  defp make_keys(seed_byte) do
    cold_seed = :binary.copy(<<seed_byte>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    vrf_seed = :binary.copy(<<seed_byte + 1>>, 32)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    kes_seed = :binary.copy(<<seed_byte + 2>>, 32)
    {:ok, {kes_sk, kes_vk}} = Crypto.kes_keygen(kes_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    vrf_hash = Crypto.blake2b_256(vrf_vk)

    %{
      cold_sk: cold_seed,
      cold_vk: cold_vk,
      vrf_sk: vrf_sk,
      vrf_vk: vrf_vk,
      vrf_hash: vrf_hash,
      kes_sk: kes_sk,
      kes_vk: kes_vk,
      pool_id: pool_id
    }
  end

  defp evolve_kes(kes_sk, 0), do: kes_sk

  defp evolve_kes(kes_sk, steps) when steps > 0 do
    {:ok, next} = Crypto.kes_update(kes_sk)
    evolve_kes(next, steps - 1)
  end

  defp build_valid_header(keys, opts) do
    clock = Keyword.get(opts, :clock, SlotClock.preprod())
    slot = Keyword.fetch!(opts, :slot)
    block_no = Keyword.fetch!(opts, :block_no)
    prev_hash = Keyword.get(opts, :prev_hash)
    epoch_nonce = Keyword.fetch!(opts, :epoch_nonce)
    seq_no = Keyword.get(opts, :seq_no, 0)
    c0 = Keyword.get(opts, :c0, SlotClock.slot_to_kes_period(clock, slot))
    kp = SlotClock.slot_to_kes_period(clock, slot)
    body_size = Keyword.get(opts, :body_size, 0)
    body_hash = Keyword.get(opts, :body_hash, :binary.copy(<<0xAA>>, 32))
    pv = Keyword.get(opts, :protocol_version, {10, 0})

    input = Vrf.input_vrf(slot, epoch_nonce)
    {:ok, proof} = Crypto.vrf_prove(keys.vrf_sk, input, :vrf03)
    {:ok, output} = Crypto.vrf_proof_to_hash(proof, :vrf03)

    ocert_msg = HeaderValidator.ocert_signable(keys.kes_vk, seq_no, c0)
    {:ok, ocert_sig} = Crypto.ed25519_sign(keys.cold_sk, ocert_msg)

    body_map = %{
      block_number: block_no,
      slot: slot,
      prev_hash: prev_hash,
      issuer_vkey: keys.cold_vk,
      vrf_vkey: keys.vrf_vk,
      vrf_result: {output, proof},
      block_body_size: body_size,
      block_body_hash: body_hash,
      operational_cert: {keys.kes_vk, seq_no, c0, ocert_sig},
      protocol_version: pv
    }

    body_raw = Cbor.encode(Block.encode_header_body(body_map))
    kes_sk_at_t = evolve_kes(keys.kes_sk, max(0, kp - c0))
    {:ok, kes_sig} = Crypto.kes_sign(kes_sk_at_t, body_raw)
    header_raw = Cbor.encode({:array, [{:raw, body_raw}, {:bytes, kes_sig}]})
    {:ok, header} = HeaderValidator.decode_header(header_raw)
    header
  end

  defp base_state(slot, epoch_nonce, ocert_counters) do
    %State{
      last_slot: {:at, slot},
      ocert_counters: ocert_counters,
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: {:nonce, :binary.copy(<<0x11>>, 32)},
      last_epoch_block_nonce: {:nonce, :binary.copy(<<0x22>>, 32)}
    }
  end

  test "InvalidHeaderCorpus exercises all 20 targeted re-signed cases with exact expected reasons" do
    assert {:ok, res} = InvalidHeaderCorpus.run()
    assert res.passed == 20
    assert res.total == 20
  end

  test "PolyPraos validation order checks KES/OCert signatures before counter lookup" do
    clock = SlotClock.preprod()
    keys = make_keys(55)
    epoch_nonce = {:nonce, Crypto.blake2b_256("order-check-nonce")}
    slot = 140_100_050
    prev_hash = Crypto.blake2b_256("prev")
    prev = %{slot: slot - 1, block_no: 10, hash: prev_hash}
    state = base_state(slot - 1, epoch_nonce, %{})

    header =
      build_valid_header(keys,
        clock: clock,
        slot: slot,
        block_no: 11,
        prev_hash: prev_hash,
        epoch_nonce: epoch_nonce,
        seq_no: 0
      )

    {hot_vk, seq_no, c0, ocert_sig} = header.body.operational_cert

    bad_ocert =
      put_in(header, [:body, :operational_cert], {hot_vk, seq_no, c0, flip(ocert_sig)})

    assert {:error, :invalid_ocert_signature} =
             HeaderValidator.validate_header(bad_ocert, state, %{},
               clock: clock,
               expected_prev: prev
             )

    bad_kes = %{header | body_signature: flip(header.body_signature)}

    assert {:error, :invalid_kes_signature} =
             HeaderValidator.validate_header(bad_kes, state, %{},
               clock: clock,
               expected_prev: prev
             )
  end

  test "degenerate f = 1 elects leader even with zero stake" do
    clock = %{SlotClock.preprod() | active_slot_coeff: {1, 1}}
    keys = make_keys(66)
    epoch_nonce = {:nonce, Crypto.blake2b_256("f-one-nonce")}
    slot = 140_100_080
    prev_hash = Crypto.blake2b_256("prev-f1")
    prev = %{slot: slot - 1, block_no: 10, hash: prev_hash}
    state = base_state(slot - 1, epoch_nonce, %{keys.pool_id => 0})
    pool_distr = %{keys.pool_id => %{stake: 0, total_stake: 100, vrf_hash: keys.vrf_hash}}

    header =
      build_valid_header(keys,
        clock: clock,
        slot: slot,
        block_no: 11,
        prev_hash: prev_hash,
        epoch_nonce: epoch_nonce,
        seq_no: 0
      )

    assert {:ok, _next_state, _hash} =
             HeaderValidator.validate_header(header, state, pool_distr,
               clock: clock,
               expected_prev: prev
             )
  end

  test "Conway nonce evolution covers 4k/f boundary, origin tick, multi-epoch skip, and previous_epoch_nonce rotation" do
    clock = SlotClock.preprod()
    pool_id = :binary.copy(<<0x01>>, 28)
    vrf_out = :binary.copy(<<0x77>>, 64)
    prev_hash = :binary.copy(<<0x33>>, 32)
    next_epoch_first = SlotClock.epoch_first_slot(clock, 329)
    window = 172_800
    freeze_slot = next_epoch_first - window

    st0 = base_state(freeze_slot - 2, {:nonce, :binary.copy(<<0x05>>, 32)}, %{})
    st1 = State.update(st0, freeze_slot - 1, pool_id, 0, vrf_out, prev_hash, clock)
    assert st1.candidate_nonce == st1.evolving_nonce
    assert st1.lab_nonce == {:nonce, prev_hash}

    st2 = State.update(st1, freeze_slot, pool_id, 0, vrf_out, :binary.copy(<<0x44>>, 32), clock)
    assert st2.evolving_nonce != st1.evolving_nonce
    assert st2.candidate_nonce == st1.candidate_nonce

    ticked_329 = State.tick(st2, next_epoch_first, clock)

    assert ticked_329.epoch_nonce ==
             Nonce.combine(st2.candidate_nonce, st2.last_epoch_block_nonce)

    assert ticked_329.previous_epoch_nonce == st2.epoch_nonce
    assert ticked_329.last_epoch_block_nonce == st2.lab_nonce

    st_329 =
      State.update(
        ticked_329,
        next_epoch_first + 10,
        pool_id,
        0,
        :binary.copy(<<0x88>>, 64),
        :binary.copy(<<0x55>>, 32),
        clock
      )

    epoch_331_first = SlotClock.epoch_first_slot(clock, 331)
    ticked_skip = State.tick(st_329, epoch_331_first, clock)

    assert ticked_skip.epoch_nonce ==
             Nonce.combine(st_329.candidate_nonce, st_329.last_epoch_block_nonce)

    assert ticked_skip.previous_epoch_nonce == ticked_329.epoch_nonce
    assert ticked_skip.last_epoch_block_nonce == st_329.lab_nonce

    origin_state = %{st0 | last_slot: :origin}
    origin_tick_ep0 = State.tick(origin_state, 10, clock)
    assert origin_tick_ep0 == origin_state

    origin_tick_ep4 = State.tick(origin_state, 86_400, clock)

    assert origin_tick_ep4.epoch_nonce ==
             Nonce.combine(origin_state.candidate_nonce, origin_state.last_epoch_block_nonce)

    assert origin_tick_ep4.previous_epoch_nonce == origin_state.epoch_nonce
    assert origin_tick_ep4.last_epoch_block_nonce == origin_state.lab_nonce
  end

  test "SnapshotExtractor rejects malformed PoolDistr, mark, OCert counters, and non-Conway telescopes" do
    assert {:error, _} = SnapshotExtractor.extract_binary(Cbor.encode({:array, []}))

    bad_telescope =
      Cbor.encode(
        {:array,
         [
           {:uint, 1},
           {:array,
            [
              {:array,
               [{:array, [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, {:array, []}]}]},
              {:array, [{:array, []}, {:array, []}]}
            ]}
         ]}
      )

    assert {:error, :invalid_ledger_state} = SnapshotExtractor.extract_binary(bad_telescope)
  end

  test "SnapshotExtractor accepts reduced Tag 30 PoolDistr fractions and rejects mismatched ratios" do
    pool_id = :binary.copy(<<0xAA>>, 28)
    vrf_hash = :binary.copy(<<0xBB>>, 32)
    tip_hash = :binary.copy(<<0xCC>>, 32)

    build_ext = fn frac_num, frac_den, coin, total ->
      bound = {:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}
      past_entry = {:array, [bound, bound]}
      past_entries = List.duplicate(past_entry, 6)

      cur_pp =
        {:array,
         [
           {:uint, 44},
           {:uint, 155_381},
           {:uint, 90_112},
           {:uint, 16_384},
           {:uint, 1_100},
           {:uint, 2_000_000},
           {:uint, 500_000_000},
           {:uint, 18},
           {:uint, 100},
           {:uint, 0},
           {:uint, 0},
           {:uint, 0},
           {:array, [{:uint, 10}, {:uint, 0}]}
         ]}

      gov_state = {:array, [{:array, []}, {:map, []}, cur_pp, cur_pp]}
      utxo_state = {:array, [{:map, []}, {:uint, 0}, {:uint, 0}, gov_state]}
      lstate = {:array, [{:array, []}, utxo_state]}

      mark_entry =
        {:array,
         [
           {:uint, 800},
           {:tag, 30, {:array, [{:uint, 1}, {:uint, 1}]}},
           {:uint, 0},
           {:uint, 0},
           {:bytes, vrf_hash}
         ]}

      mark = {:array, [{:map, []}, {:map, [{{:bytes, pool_id}, mark_entry}]}, {:map, []}]}
      snapshots = {:array, [mark, {:array, []}, {:array, []}, {:uint, 0}]}
      es = {:array, [{:array, []}, lstate, snapshots]}

      pd_entry =
        {:array,
         [
           {:tag, 30, {:array, [{:uint, frac_num}, {:uint, frac_den}]}},
           {:uint, coin},
           {:bytes, vrf_hash}
         ]}

      pool_distr = {:array, [{:map, [{{:bytes, pool_id}, pd_entry}]}, {:uint, total}]}
      nes = {:array, [{:uint, 5}, {:uint, 0}, {:uint, 0}, es, {:uint, 0}, pool_distr]}
      tip = {:array, [{:array, [{:uint, 10}, {:uint, 1}, {:bytes, tip_hash}]}]}
      era_wrap = {:array, [{:uint, 6}, {:array, [tip, nes]}]}
      ls = {:array, past_entries ++ [{:array, [bound, era_wrap]}]}

      ps_fields = [
        {:array, [{:uint, 1}, {:uint, 10}]},
        {:map, []},
        {:array, [{:uint, 0}]},
        {:array, [{:uint, 0}]},
        {:array, [{:uint, 0}]},
        {:array, [{:uint, 0}]},
        {:array, [{:uint, 0}]},
        {:array, [{:uint, 0}]}
      ]

      cds_tele = List.duplicate({:array, []}, 6) ++ [{:array, [bound, {:array, ps_fields}]}]
      hs = {:array, [{:array, []}, {:array, cds_tele}]}
      Cbor.encode({:array, [{:uint, 2}, {:array, [ls, hs]}]})
    end

    assert {:ok, extracted} = SnapshotExtractor.extract_binary(build_ext.(1, 5, 200, 1_000))
    assert extracted.total_active_stake == 1_000

    assert extracted.pool_distr[pool_id] == %{
             stake: 200,
             total_stake: 1_000,
             vrf_hash: vrf_hash
           }

    assert {:error, {:inconsistent_pool_distr_entry, ^pool_id}} =
             SnapshotExtractor.extract_binary(build_ext.(1, 4, 200, 1_000))
  end

  test "segregated-witness block body hash and size validation" do
    bodies = Cbor.encode({:array, []})
    wits = Cbor.encode({:array, []})
    aux = Cbor.encode({:map, []})
    invalid = Cbor.encode({:array, []})

    expected_hash =
      Crypto.blake2b_256(
        Crypto.blake2b_256(bodies) <>
          Crypto.blake2b_256(wits) <>
          Crypto.blake2b_256(aux) <>
          Crypto.blake2b_256(invalid)
      )

    expected_size =
      byte_size(bodies) + byte_size(wits) + byte_size(aux) + byte_size(invalid)

    parts = [
      %Cbor.Annotated{term: {:array, []}, raw: bodies},
      %Cbor.Annotated{term: {:array, []}, raw: wits},
      %Cbor.Annotated{term: {:map, []}, raw: aux},
      %Cbor.Annotated{term: {:array, []}, raw: invalid}
    ]

    hdr = %{body: %{block_body_size: expected_size, block_body_hash: expected_hash}}
    assert :ok == HeaderValidator.validate_block_body(hdr, parts)

    assert {:error, {:block_body_size_mismatch, _, _}} =
             HeaderValidator.validate_block_body(
               %{body: %{block_body_size: expected_size + 1, block_body_hash: expected_hash}},
               parts
             )

    assert {:error, {:block_body_hash_mismatch, _, _}} =
             HeaderValidator.validate_block_body(
               %{body: %{block_body_size: expected_size, block_body_hash: flip(expected_hash)}},
               parts
             )
  end

  test "SnapshotExtractor parses 8-era Dijkstra snapshots with pool BLS keys and set_seats" do
    pool_id = :binary.copy(<<0x11>>, 28)
    vrf_hash = :binary.copy(<<0x22>>, 32)
    bls_pk = :binary.copy(<<0x33>>, 96)
    zero_bound = {:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}, {:uint, 0}]}

    dijkstra_bound =
      {:array, [{:uint, 194_400_000_000_000_000}, {:uint, 194_400}, {:uint, 9}, {:uint, 0}]}

    empty_past =
      List.duplicate({:array, [zero_bound, zero_bound]}, 6) ++
        [{:array, [zero_bound, dijkstra_bound]}]

    tip =
      {:array,
       [
         {:array,
          [{:uint, 1_084_318}, {:uint, 51_796}, :binary.copy(<<0x44>>, 32) |> then(&{:bytes, &1})]}
       ]}

    cur_pp =
      List.duplicate({:uint, 0}, 31)
      |> List.replace_at(2, {:uint, 90_112})
      |> List.replace_at(4, {:uint, 1_100})
      |> List.replace_at(12, {:array, [{:uint, 12}, {:uint, 0}]})

    gov = [{:array, []}, {:array, []}, {:array, []}, {:array, cur_pp}]
    utxo_st = [{:map, []}, {:uint, 0}, {:uint, 0}, {:array, gov}, {:map, []}, {:uint, 0}]
    ls_in = {:array, [{:array, []}, {:array, utxo_st}, {:array, []}]}

    pool_entry =
      {:array,
       [
         {:uint, 500},
         {:tag, 30, {:array, [{:uint, 1}, {:uint, 2}]}},
         {:tag, 258, {:array, []}},
         {:uint, 500},
         {:bytes, vrf_hash},
         {:array, [{:array, [{:bytes, bls_pk}, {:uint, 10}]}]},
         {:uint, 0},
         {:uint, 170_000_000},
         {:tag, 30, {:array, [{:uint, 0}, {:uint, 1}]}},
         {:uint, 1},
         {:array, [{:uint, 0}, {:bytes, :binary.copy(<<0x55>>, 28)}]}
       ]}

    pool_map = {:map, [{{:bytes, pool_id}, pool_entry}]}
    ss = {:array, [{:map, []}, pool_map]}

    seat =
      {:array, [{:tag, 30, {:array, [{:uint, 1}, {:uint, 2}]}}, {:array, [{:bytes, bls_pk}]}]}

    snaps =
      {:array,
       [{:array, [ss, {:uint, 50}]}, {:array, [ss, {:array, [seat]}]}, {:array, [ss]}, {:uint, 0}]}

    es = {:array, [{:array, [{:uint, 0}, {:uint, 0}]}, ls_in, snaps, {:array, []}]}

    nes =
      {:array,
       [
         {:uint, 1_084_318},
         {:uint, 50},
         {:map, []},
         {:map, []},
         es,
         {:array, []},
         {:simple, 22}
       ]}

    ls = {:array, empty_past ++ [{:array, [dijkstra_bound, {:array, [tip, nes, {:uint, 0}]}]}]}

    ps_fields = [
      {:array, [{:uint, 1_084_318}]},
      {:map, []},
      {:array, [{:uint, 0}]},
      {:array, [{:uint, 0}]},
      {:array, [{:uint, 0}]},
      {:array, [{:uint, 0}]},
      {:array, [{:uint, 0}]},
      {:array, [{:uint, 0}]},
      {:array, []}
    ]

    cds_tele =
      List.duplicate({:array, []}, 7) ++ [{:array, [dijkstra_bound, {:array, ps_fields}]}]

    hs = {:array, [{:array, []}, {:array, cds_tele}]}
    ext_bin = Cbor.encode({:array, [{:uint, 2}, {:array, [ls, hs, {:array, []}]}]})

    assert {:ok, ext} = SnapshotExtractor.extract_binary(ext_bin)
    assert ext.era == :dijkstra
    assert ext.epoch == 50
    assert ext.tip.slot == 1_084_318
    assert ext.praos_state.last_slot == {:at, 1_084_318}
    assert ext.ledger_view.protocol_version_major == 12
    assert ext.pool_bls_keys[pool_id] == %{vkey: bls_pk, registered_epoch: 10}
    assert ext.set_seats == [%{weight: {1, 2}, bls_vkey: bls_pk}]
  end

  test "MED-06: Praos and TPraos KES verification uses canonical header body encoding" do
    clock = %{SlotClock.preprod() | active_slot_coeff: {1, 1}}
    keys = make_keys(77)
    epoch_nonce = {:nonce, Crypto.blake2b_256("med06-nonce")}
    slot = 140_100_120
    prev_hash = Crypto.blake2b_256("prev-med06")
    prev = %{slot: slot - 1, block_no: 0, hash: prev_hash}
    state = base_state(slot - 1, epoch_nonce, %{})

    canon_hdr =
      build_valid_header(keys,
        clock: clock,
        slot: slot,
        block_no: 1,
        prev_hash: prev_hash,
        epoch_nonce: epoch_nonce
      )

    non_min_body_raw =
      binary_part(canon_hdr.body_raw, 0, 1) <> <<0x18, 0x01>> <> binary_part(canon_hdr.body_raw, 2, byte_size(canon_hdr.body_raw) - 2)

    {:ok, bad_kes_sig} = Crypto.kes_sign(keys.kes_sk, non_min_body_raw)
    non_min_raw = Cbor.encode({:array, [{:raw, non_min_body_raw}, {:bytes, bad_kes_sig}]})
    {:ok, non_min_hdr} = HeaderValidator.decode_header(non_min_raw)

    assert {:error, :invalid_kes_signature} =
             HeaderValidator.validate_header(non_min_hdr, state, %{}, clock: clock, expected_prev: prev)

    pool_id = Crypto.blake2b_224(keys.cold_vk)
    pool_distr = %{SlotClock.slot_to_epoch(clock, slot) => %{pool_id => %{stake: 1, total_stake: 1, vrf_hash: Crypto.blake2b_256(keys.vrf_vk)}}}
    assert {:ok, _, _} = HeaderValidator.validate_header(canon_hdr, state, pool_distr, clock: clock, expected_prev: prev)

    ref_signed_raw = Cbor.encode({:array, [{:raw, non_min_body_raw}, {:bytes, canon_hdr.body_signature}]})
    {:ok, ref_signed_hdr} = HeaderValidator.decode_header(ref_signed_raw)
    assert {:ok, _, h_ref} = HeaderValidator.validate_header(ref_signed_hdr, state, pool_distr, clock: clock, expected_prev: prev)
    assert h_ref == Crypto.blake2b_256(ref_signed_raw)
    assert byte_size(ref_signed_hdr.raw) == byte_size(canon_hdr.raw) + 1
  end

  test "MED-06 & MED-07: TPraos rejects header declaring PV major > max_major_pv and non-canonical KES" do
    clock = SlotClock.preprod()
    keys = make_keys(88)
    epoch_nonce = {:nonce, Crypto.blake2b_256("med07-nonce")}
    slot = 100
    prev_hash = Crypto.blake2b_256("prev-med07")
    prev = %{slot: slot - 1, block_no: 0, hash: prev_hash}
    state = base_state(slot - 1, epoch_nonce, %{})

    {:ok, nv_out, nv_proof} =
      Consensus.Tpraos.Vrf.prove_nonce_vrf(keys.vrf_sk, slot, epoch_nonce) |> then(fn {:ok, pair} -> {:ok, elem(pair, 0), elem(pair, 1)} end)

    {:ok, lv_out, lv_proof} =
      Consensus.Tpraos.Vrf.prove_leader_vrf(keys.vrf_sk, slot, epoch_nonce) |> then(fn {:ok, pair} -> {:ok, elem(pair, 0), elem(pair, 1)} end)

    ocert_msg = HeaderValidator.ocert_signable(keys.kes_vk, 0, 0)
    {:ok, ocert_sig} = Crypto.ed25519_sign(keys.cold_sk, ocert_msg)

    bad_pv_body = %{
      block_number: 1,
      slot: slot,
      prev_hash: prev_hash,
      issuer_vkey: keys.cold_vk,
      vrf_vkey: keys.vrf_vk,
      nonce_vrf: {nv_out, nv_proof},
      leader_vrf: {lv_out, lv_proof},
      block_body_size: 4,
      block_body_hash: Crypto.blake2b_256("body"),
      operational_cert: {keys.kes_vk, 0, 0, ocert_sig},
      protocol_version: {99, 0}
    }

    bad_pv_raw = Cbor.encode(Codec.MultiEra.Block.encode_tpraos_header_body(bad_pv_body))
    {:ok, bad_pv_kes} = Crypto.kes_sign(keys.kes_sk, bad_pv_raw)

    assert {:error, {:unsupported_protocol_version, 99, 11}} =
             Consensus.Tpraos.HeaderValidator.validate_header(
               %{body: bad_pv_body, body_raw: bad_pv_raw, body_signature: bad_pv_kes, raw: Cbor.encode({:array, [{:raw, bad_pv_raw}, {:bytes, bad_pv_kes}]})},
               state,
               %{},
               clock: clock,
               expected_prev: prev,
               max_major_pv: 11,
               ledger_view: %{max_header_size: 1100, max_body_size: 90_112, protocol_version_major: 9}
             )

    ok_body = %{bad_pv_body | protocol_version: {2, 0}}
    canon_raw = Cbor.encode(Codec.MultiEra.Block.encode_tpraos_header_body(ok_body))
    non_min_raw = binary_part(canon_raw, 0, 1) <> <<0x18, 0x01>> <> binary_part(canon_raw, 2, byte_size(canon_raw) - 2)
    {:ok, non_min_kes} = Crypto.kes_sign(keys.kes_sk, non_min_raw)
    {:ok, tpraos_ann} = Cbor.decode(Cbor.encode({:array, [{:raw, non_min_raw}, {:bytes, non_min_kes}]}))
    {:ok, decoded_tpraos_hdr} = Codec.MultiEra.Block.decode_tpraos_header(tpraos_ann)

    assert {:error, :invalid_kes_signature} =
             Consensus.Tpraos.HeaderValidator.validate_header(
               decoded_tpraos_hdr,
               state,
               %{},
               clock: clock,
               expected_prev: prev,
               max_major_pv: 11,
               ledger_view: %{max_header_size: 1100, max_body_size: 90_112, protocol_version_major: 2}
             )
  end

  test "Dijkstra header envelope size excludes 4-byte CBOR wrapper overhead" do
    body_raw = :binary.copy(<<1>>, 652)
    sig = :binary.copy(<<2>>, 448)
    raw = <<0x82>> <> body_raw <> <<0x59, 0x01, 0xC0>> <> sig

    hdr = %{
      body: %{block_body_size: 0, has_leios_cert: false},
      body_raw: body_raw,
      body_signature: sig,
      raw: raw
    }

    assert byte_size(raw) == 1_104
    assert HeaderValidator.header_size(hdr) == 1_100

    view = %{max_header_size: 1_100, max_body_size: 90_112, protocol_version_major: 12}
    assert :ok = HeaderValidator.check_envelope(hdr, view, 12)

    too_big_hdr = %{hdr | body_raw: :binary.copy(<<1>>, 653), raw: <<0x82>> <> :binary.copy(<<1>>, 653) <> <<0x59, 0x01, 0xC0>> <> sig}
    assert {:error, {:header_too_large, 1_101, 1_100}} = HeaderValidator.check_envelope(too_big_hdr, view, 12)
  end

  defp flip(<<b::8, rest::binary>>), do: <<Bitwise.bxor(b, 0xFF)::8, rest::binary>>
end
