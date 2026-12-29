defmodule Consensus.ChainSelectionTest do
  use ExUnit.Case, async: true

  alias Codec.Conway.Block
  alias Consensus.ChainSelection
  alias Consensus.Praos.{HeaderValidator, State, Vrf}
  alias Consensus.SlotClock

  test "prefer_candidate? enforces longest chain, OCert same-issuer tie-break, and Conway RestrictedVRFTiebreaker 5" do
    clock = SlotClock.preprod()
    issuer_a = :binary.copy(<<0xAA>>, 32)
    issuer_b = :binary.copy(<<0xBB>>, 32)
    vrf_low = :binary.copy(<<0x10>>, 64)
    vrf_high = :binary.copy(<<0x20>>, 64)

    ours = %{
      slot: 140_100_010,
      block_no: 500,
      hash: :binary.copy(<<0x01>>, 32),
      issuer_vkey: issuer_a,
      ocert_seq_no: 3,
      vrf_output: vrf_high
    }

    assert ChainSelection.prefer_candidate?(:origin, ours, clock)
    assert ChainSelection.prefer_candidate?(ours, %{ours | block_no: 501}, clock)
    refute ChainSelection.prefer_candidate?(ours, %{ours | block_no: 499}, clock)

    assert ChainSelection.prefer_candidate?(
             ours,
             %{ours | ocert_seq_no: 4, vrf_output: :binary.copy(<<0xFF>>, 64)},
             clock
           )

    refute ChainSelection.prefer_candidate?(
             ours,
             %{ours | ocert_seq_no: 2, vrf_output: :binary.copy(<<0x00>>, 64)},
             clock
           )

    assert ChainSelection.prefer_candidate?(
             ours,
             %{ours | issuer_vkey: issuer_b, slot: 140_100_015, vrf_output: vrf_low},
             clock
           )

    refute ChainSelection.prefer_candidate?(
             ours,
             %{ours | issuer_vkey: issuer_b, slot: 140_100_016, vrf_output: vrf_low},
             clock
           )

    refute ChainSelection.prefer_candidate?(
             ours,
             %{ours | issuer_vkey: issuer_b, slot: 140_100_010, vrf_output: vrf_high},
             clock
           )

    babbage_ours = %{ours | slot: 10_000_000}

    assert ChainSelection.prefer_candidate?(
             babbage_ours,
             %{babbage_ours | issuer_vkey: issuer_b, slot: 10_000_100, vrf_output: vrf_low},
             clock
           )
  end

  test "switch_fork rolls back up to k, adopts valid preferred prefix, and rejects forks deeper than k" do
    clock = %{SlotClock.preprod() | security_param: 2}
    keys = make_keys(77)
    epoch_nonce = {:nonce, Crypto.blake2b_256("fork-epoch-nonce")}
    base_slot = 140_100_000
    base_hash = Crypto.blake2b_256("anchor")

    init_state = %State{
      last_slot: {:at, base_slot},
      ocert_counters: %{keys.pool_id => 0},
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: :neutral,
      last_epoch_block_nonce: :neutral
    }

    pool_distr = %{keys.pool_id => %{stake: 1, total_stake: 1, vrf_hash: keys.vrf_hash}}
    anchor_tip = %{slot: base_slot, block_no: 10, hash: base_hash}
    chain0 = ChainSelection.new(clock, anchor_tip, init_state)

    [s1, s2, s3, s4, s5, s6, s7] =
      find_eligible_slots(keys, base_slot + 1, epoch_nonce, {1, 1}, clock, 7)

    h1 = build_header(keys, s1, 11, base_hash, epoch_nonce, clock)
    {:ok, chain1, hash1} = ChainSelection.apply_header(chain0, h1, pool_distr)
    h2 = build_header(keys, s2, 12, hash1, epoch_nonce, clock)
    {:ok, chain2, hash2} = ChainSelection.apply_header(chain1, h2, pool_distr)

    f1 = build_header(keys, s3, 11, base_hash, epoch_nonce, clock)
    f1_hash = HeaderValidator.header_hash(f1)
    f2 = build_header(keys, s4, 12, f1_hash, epoch_nonce, clock)
    f2_hash = HeaderValidator.header_hash(f2)
    f3 = build_header(keys, s5, 13, f2_hash, epoch_nonce, clock)
    f3_hash = HeaderValidator.header_hash(f3)

    bad_tail = %{
      build_header(keys, s6, 14, f3_hash, epoch_nonce, clock)
      | body_signature: :binary.copy(<<0xFF>>, 448)
    }

    assert {:ok, :switched_prefix, switched, :invalid_kes_signature} =
             ChainSelection.switch_fork(chain2, base_hash, [f1, f2, f3, bad_tail], pool_distr)

    assert switched.tip.block_no == 13
    assert switched.tip.hash == f3_hash

    bad_short = %{
      build_header(keys, s7, 13, f2_hash, epoch_nonce, clock)
      | body_signature: :binary.copy(<<0xFF>>, 448)
    }

    assert {:error, :invalid_kes_signature} =
             ChainSelection.switch_fork(switched, f2_hash, [bad_short], pool_distr)

    short_fork = [build_header(keys, s6, 13, f2_hash, epoch_nonce, clock)]

    assert {:ok, :kept, kept} =
             ChainSelection.switch_fork(switched, f2_hash, short_fork, pool_distr)

    assert kept.tip.hash == f3_hash

    assert {:error, :fork_exceeds_security_param} =
             ChainSelection.switch_fork(switched, base_hash, [h1, h2], pool_distr)

    assert hash2 != f3_hash
  end

  test "equal-length Praos tiebreaker compares raw 64-byte OutputVRF rather than Vrf.leader_hash" do
    clock = SlotClock.preprod()

    candidates =
      for i <- 1..100 do
        v = Crypto.blake2b_512(<<"vrf", i::32>>)
        {v, Vrf.leader_hash(v)}
      end

    {ours_vrf, cand_vrf} =
      Enum.find_value(candidates, fn {v1, h1} ->
        Enum.find_value(candidates, fn {v2, h2} ->
          if v1 > v2 and h1 < h2, do: {v1, v2}, else: nil
        end)
      end)

    assert cand_vrf < ours_vrf
    assert Vrf.leader_hash(cand_vrf) > Vrf.leader_hash(ours_vrf)

    ours = %{
      slot: 140_100_005,
      block_no: 100,
      hash: :binary.copy(<<0x01>>, 32),
      issuer_vkey: :binary.copy(<<0xAA>>, 32),
      ocert_seq_no: 0,
      vrf_output: ours_vrf
    }

    cand = %{
      slot: 140_100_005,
      block_no: 100,
      hash: :binary.copy(<<0x02>>, 32),
      issuer_vkey: :binary.copy(<<0xBB>>, 32),
      ocert_seq_no: 0,
      vrf_output: cand_vrf
    }

    assert ChainSelection.prefer_candidate?(ours, cand, clock)
    refute ChainSelection.prefer_candidate?(cand, ours, clock)
  end

  test "compare_candidates uses unrestricted VRF tiebreaker beyond 5 slots while prefer_candidate? stays restricted" do
    clock = SlotClock.preprod()
    vrf_low = :binary.copy(<<0x10>>, 64)
    vrf_high = :binary.copy(<<0x20>>, 64)

    cand_early = %{
      slot: 140_100_003,
      block_no: 100,
      hash: :binary.copy(<<0x01>>, 32),
      issuer_vkey: :binary.copy(<<0xAA>>, 32),
      ocert_seq_no: 0,
      vrf_output: vrf_high
    }

    cand_late = %{
      slot: 140_100_014,
      block_no: 100,
      hash: :binary.copy(<<0x02>>, 32),
      issuer_vkey: :binary.copy(<<0xBB>>, 32),
      ocert_seq_no: 0,
      vrf_output: vrf_low
    }

    assert ChainSelection.compare_candidates(cand_late, cand_early) == :gt
    assert ChainSelection.compare_candidates(cand_early, cand_late) == :lt
    refute ChainSelection.prefer_candidate?(cand_early, cand_late, clock)
    refute ChainSelection.prefer_candidate?(cand_late, cand_early, clock)

    assert ChainSelection.compare_candidates(%{cand_early | block_no: 101}, cand_late) == :gt
    assert ChainSelection.compare_candidates(cand_late, %{cand_early | block_no: 101}) == :lt

    same_slot_a = %{cand_early | slot: 140_100_005, ocert_seq_no: 1, vrf_output: vrf_low}
    same_slot_b = %{cand_early | slot: 140_100_005, ocert_seq_no: 2, vrf_output: vrf_high}
    assert ChainSelection.compare_candidates(same_slot_b, same_slot_a) == :gt
    assert ChainSelection.compare_candidates(same_slot_a, same_slot_b) == :lt
  end

  defp make_keys(seed_byte) do
    cold_seed = :binary.copy(<<seed_byte>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    vrf_seed = :binary.copy(<<seed_byte + 1>>, 32)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    kes_seed = :binary.copy(<<seed_byte + 2>>, 32)
    {:ok, {kes_sk, kes_vk}} = Crypto.kes_keygen(kes_seed)

    %{
      cold_sk: cold_seed,
      cold_vk: cold_vk,
      vrf_sk: vrf_sk,
      vrf_vk: vrf_vk,
      vrf_hash: Crypto.blake2b_256(vrf_vk),
      kes_sk: kes_sk,
      kes_vk: kes_vk,
      pool_id: Crypto.blake2b_224(cold_vk)
    }
  end

  defp find_eligible_slots(keys, start_slot, epoch_nonce, ratio, clock, count) do
    start_slot..(start_slot + 2_000)
    |> Enum.filter(fn s ->
      input = Vrf.input_vrf(s, epoch_nonce)
      {:ok, proof} = Crypto.vrf_prove(keys.vrf_sk, input, :vrf03)
      {:ok, output} = Crypto.vrf_proof_to_hash(proof, :vrf03)
      Consensus.check_leader_nat_value(Vrf.leader_value(output), ratio, clock.active_slot_coeff)
    end)
    |> Enum.take(count)
  end

  defp build_header(keys, slot, block_no, prev_hash, epoch_nonce, clock) do
    c0 = SlotClock.slot_to_kes_period(clock, slot)
    input = Vrf.input_vrf(slot, epoch_nonce)
    {:ok, proof} = Crypto.vrf_prove(keys.vrf_sk, input, :vrf03)
    {:ok, output} = Crypto.vrf_proof_to_hash(proof, :vrf03)
    ocert_msg = HeaderValidator.ocert_signable(keys.kes_vk, 0, c0)
    {:ok, ocert_sig} = Crypto.ed25519_sign(keys.cold_sk, ocert_msg)

    body_map = %{
      block_number: block_no,
      slot: slot,
      prev_hash: prev_hash,
      issuer_vkey: keys.cold_vk,
      vrf_vkey: keys.vrf_vk,
      vrf_result: {output, proof},
      block_body_size: 0,
      block_body_hash: :binary.copy(<<0x55>>, 32),
      operational_cert: {keys.kes_vk, 0, c0, ocert_sig},
      protocol_version: {10, 0}
    }

    body_raw = Cbor.encode(Block.encode_header_body(body_map))
    {:ok, kes_sig} = Crypto.kes_sign(keys.kes_sk, body_raw)
    raw = Cbor.encode({:array, [{:raw, body_raw}, {:bytes, kes_sig}]})
    {:ok, header} = HeaderValidator.decode_header(raw)
    header
  end
end
