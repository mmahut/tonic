defmodule Consensus.Praos.LeaderScheduleTest do
  use ExUnit.Case, async: true

  alias Consensus.Praos.{HeaderValidator, LeaderSchedule, State, Vrf}
  alias Consensus.SlotClock

  test "Vrf.prove_vrf round-trips through Vrf.verify_vrf and HeaderValidator" do
    {:ok, {vrf_pk, vrf_sk}} = Crypto.vrf_keypair_from_seed(:binary.copy(<<0x12>>, 32))
    nonce = {:nonce, :binary.copy(<<0x34>>, 32)}

    assert {:ok, {out, proof}} = Vrf.prove_vrf(vrf_sk, 42, nonce)
    assert byte_size(out) == 64
    assert byte_size(proof) == 80
    assert {:ok, ^out} = Vrf.verify_vrf(vrf_pk, 42, nonce, out, proof)
    assert {:error, :invalid_vrf_proof} = Vrf.verify_vrf(vrf_pk, 43, nonce, out, proof)
  end

  test "LeaderSchedule.check_slot agrees with HeaderValidator across stake fractions and epochs" do
    clock = SlotClock.devnet(system_start_ms: 1_700_000_000_000, epoch_size: 100, slot_length_ms: 200, active_slot_coeff: {1, 4})
    assert SlotClock.slot_to_epoch(clock, 0) == 0
    assert SlotClock.slot_to_epoch(clock, 99) == 0
    assert SlotClock.slot_to_epoch(clock, 100) == 1
    assert SlotClock.slot_to_unix_ms(clock, 5) == 1_700_000_001_000

    {:ok, {vrf_pk, vrf_sk}} = Crypto.vrf_keypair_from_seed(:binary.copy(<<0x2A>>, 32))
    {:ok, cold_pk} = Crypto.ed25519_derive_public(:binary.copy(<<0x3B>>, 32))
    cold_sk = :binary.copy(<<0x3B>>, 32)
    {:ok, {kes_sk0, hot_vk}} = Crypto.kes_keygen(:binary.copy(<<0x4C>>, 32))
    ocert_msg = HeaderValidator.ocert_signable(hot_vk, 0, 0)
    {:ok, ocert_sig} = Crypto.ed25519_sign(cold_sk, ocert_msg)
    pool_id = Crypto.blake2b_224(cold_pk)
    vrf_hash = Crypto.blake2b_256(vrf_pk)

    nonce = {:nonce, Crypto.blake2b_256("devnet-genesis")}
    assert {:ok, :not_leader} = LeaderSchedule.check_slot(vrf_sk, 0, nonce, {0, 100}, {1, 4})

    {:ok, winners} = LeaderSchedule.epoch_schedule(vrf_sk, 0..199, nonce, {50, 100}, {1, 4})
    assert length(winners) > 0
    assert {:ok, all_won} = LeaderSchedule.epoch_schedule(vrf_sk, 0..19, nonce, {1, 1}, {1, 1})
    assert length(all_won) == 20

    winner_slots = MapSet.new(winners, &elem(&1, 0))
    pool_distr = %{pool_id => %{stake: 50, total_stake: 100, vrf_hash: vrf_hash}}

    base_praos = %State{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: nonce,
      candidate_nonce: nonce,
      epoch_nonce: nonce,
      previous_epoch_nonce: nonce,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    for slot <- 0..49 do
      assert {:ok, {out, proof}} = Vrf.prove_vrf(vrf_sk, slot, nonce)

      body_raw =
        Cbor.encode(
          Codec.Conway.Block.encode_header_body(%{
            block_number: slot,
            slot: slot,
            prev_hash: nil,
            issuer_vkey: cold_pk,
            vrf_vkey: vrf_pk,
            vrf_result: {out, proof},
            block_body_size: 4,
            block_body_hash: :binary.copy(<<0>>, 32),
            operational_cert: {hot_vk, 0, 0, ocert_sig},
            protocol_version: {10, 0}
          })
        )

      {:ok, kes_sig} = Crypto.kes_sign(kes_sk0, body_raw)
      {:ok, body_ann} = Cbor.decode(body_raw)

      header = %{
        body: elem(Codec.Conway.Block.decode_header_body(body_ann), 1),
        body_signature: kes_sig,
        body_raw: body_raw,
        raw: Cbor.encode({:array, [{:raw, body_raw}, {:bytes, kes_sig}]})
      }

      res = HeaderValidator.validate_header(header, base_praos, pool_distr, clock: clock)

      if MapSet.member?(winner_slots, slot) do
        assert {:ok, _, _} = res
      else
        assert {:error, :vrf_leader_value_too_big} = res
      end
    end
  end

  test "LeaderSchedule.check_slot agrees with HeaderValidator for f = 1 with zero stake" do
    clock =
      SlotClock.devnet(
        system_start_ms: 1_700_000_000_000,
        epoch_size: 100,
        slot_length_ms: 200,
        active_slot_coeff: {1, 1}
      )

    {:ok, {vrf_pk, vrf_sk}} = Crypto.vrf_keypair_from_seed(:binary.copy(<<0x2A>>, 32))
    {:ok, cold_pk} = Crypto.ed25519_derive_public(:binary.copy(<<0x3B>>, 32))
    cold_sk = :binary.copy(<<0x3B>>, 32)
    {:ok, {kes_sk0, hot_vk}} = Crypto.kes_keygen(:binary.copy(<<0x4C>>, 32))
    ocert_msg = HeaderValidator.ocert_signable(hot_vk, 0, 0)
    {:ok, ocert_sig} = Crypto.ed25519_sign(cold_sk, ocert_msg)
    pool_id = Crypto.blake2b_224(cold_pk)
    vrf_hash = Crypto.blake2b_256(vrf_pk)

    nonce = {:nonce, Crypto.blake2b_256("devnet-genesis")}
    pool_distr = %{pool_id => %{stake: 0, total_stake: 1, vrf_hash: vrf_hash}}

    base_praos = %State{
      last_slot: :origin,
      ocert_counters: %{},
      evolving_nonce: nonce,
      candidate_nonce: nonce,
      epoch_nonce: nonce,
      previous_epoch_nonce: nonce,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    assert {:ok, :leader, {out, proof}} =
             LeaderSchedule.check_slot(vrf_sk, 0, nonce, {0, 1}, {1, 1})

    assert {:ok, all_zero_stake} =
             LeaderSchedule.epoch_schedule(vrf_sk, 0..4, nonce, {0, 1}, {1, 1})

    assert Enum.map(all_zero_stake, &elem(&1, 0)) == [0, 1, 2, 3, 4]

    body_raw =
      Cbor.encode(
        Codec.Conway.Block.encode_header_body(%{
          block_number: 0,
          slot: 0,
          prev_hash: nil,
          issuer_vkey: cold_pk,
          vrf_vkey: vrf_pk,
          vrf_result: {out, proof},
          block_body_size: 4,
          block_body_hash: :binary.copy(<<0>>, 32),
          operational_cert: {hot_vk, 0, 0, ocert_sig},
          protocol_version: {10, 0}
        })
      )

    {:ok, kes_sig} = Crypto.kes_sign(kes_sk0, body_raw)
    {:ok, body_ann} = Cbor.decode(body_raw)

    header = %{
      body: elem(Codec.Conway.Block.decode_header_body(body_ann), 1),
      body_signature: kes_sig,
      body_raw: body_raw,
      raw: Cbor.encode({:array, [{:raw, body_raw}, {:bytes, kes_sig}]})
    }

    assert {:ok, _, _} = HeaderValidator.validate_header(header, base_praos, pool_distr, clock: clock)
  end
end
