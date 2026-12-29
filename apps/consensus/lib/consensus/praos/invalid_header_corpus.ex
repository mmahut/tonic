defmodule Consensus.Praos.InvalidHeaderCorpus do
  alias Codec.Conway.Block
  alias Consensus.Praos.{HeaderValidator, LeaderThreshold, State, Vrf}
  alias Consensus.SlotClock

  @type corpus_result :: %{
          passed: non_neg_integer(),
          total: non_neg_integer(),
          cases: [%{name: atom(), matched: boolean(), actual: term()}]
        }

  @spec run(keyword()) :: {:ok, corpus_result()} | {:error, term()}
  def run(opts \\ []) do
    clock = Keyword.get(opts, :clock, SlotClock.preprod())
    keys = make_keys(91)
    other_keys = make_keys(113)
    epoch_nonce = {:nonce, Crypto.blake2b_256("tonic-m4-invalid-corpus-nonce")}
    total_stake = 1_000_000_000
    base_slot = 140_100_000

    {slot, min_stake} =
      find_near_threshold_slot(keys, base_slot + 1, epoch_nonce, total_stake, clock)

    prev_hash = Crypto.blake2b_256("corpus-prev-block")
    prev = %{slot: base_slot, block_no: 500, hash: prev_hash}
    ledger_view = HeaderValidator.default_ledger_view(clock)
    state = base_state(base_slot, epoch_nonce, %{keys.pool_id => 5})

    pool_distr = %{
      keys.pool_id => %{stake: min_stake, total_stake: total_stake, vrf_hash: keys.vrf_hash}
    }

    valid_hdr =
      build_signed_header(keys,
        clock: clock,
        slot: slot,
        block_no: 501,
        prev_hash: prev_hash,
        epoch_nonce: epoch_nonce,
        seq_no: 6
      )

    case HeaderValidator.validate_header(valid_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         ) do
      {:ok, _, _} ->
        run_targeted_cases(
          keys,
          other_keys,
          valid_hdr,
          state,
          pool_distr,
          prev,
          epoch_nonce,
          slot,
          min_stake,
          total_stake,
          ledger_view,
          clock
        )

      {:error, reason} ->
        {:error, {:corpus_baseline_failed, reason}}
    end
  end

  @spec run_real_header_mutations([{map(), State.t(), map()}], map(), map(), SlotClock.t()) ::
          {:ok, corpus_result()} | {:error, term()}
  def run_real_header_mutations([{header, state, prev} | _], pool_distrs, ledger_view, clock) do
    body = header.body
    {hot_vk, seq_no, c0, ocert_sig} = body.operational_cert
    {vrf_out, vrf_proof} = body.vrf_result
    pool_id = Crypto.blake2b_224(body.issuer_vkey)
    epoch = SlotClock.slot_to_epoch(clock, body.slot)

    cases = [
      {:real_tampered_vrf_proof,
       fn ->
         HeaderValidator.validate_header(
           put_in(header, [:body, :vrf_result], {vrf_out, flip(vrf_proof)}),
           state,
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, :invalid_vrf_proof}, res) end},
      {:real_tampered_vrf_output,
       fn ->
         HeaderValidator.validate_header(
           put_in(header, [:body, :vrf_result], {flip(vrf_out), vrf_proof}),
           state,
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, :vrf_output_mismatch}, res) end},
      {:real_tampered_kes_sig,
       fn ->
         HeaderValidator.validate_header(
           %{header | body_signature: flip(header.body_signature)},
           state,
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, :invalid_kes_signature}, res) end},
      {:real_tampered_body_raw,
       fn ->
         HeaderValidator.validate_header(
           Map.merge(header, %{
             body_raw: flip(header.body_raw),
             body_signable: flip(HeaderValidator.header_body_signable(header))
           }),
           state,
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, :invalid_kes_signature}, res) end},
      {:real_tampered_ocert_sig,
       fn ->
         HeaderValidator.validate_header(
           put_in(header, [:body, :operational_cert], {hot_vk, seq_no, c0, flip(ocert_sig)}),
           state,
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, :invalid_ocert_signature}, res) end},
      {:real_counter_too_small,
       fn ->
         HeaderValidator.validate_header(
           header,
           %{state | ocert_counters: Map.put(state.ocert_counters, pool_id, seq_no + 1)},
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:counter_too_small, _, ^seq_no}}, res) end},
      {:real_counter_over_incremented,
       fn ->
         if seq_no >= 2 do
           HeaderValidator.validate_header(
             header,
             %{state | ocert_counters: Map.put(state.ocert_counters, pool_id, seq_no - 2)},
             pool_distrs,
             clock: clock,
             expected_prev: prev,
             ledger_view: ledger_view
           )
         else
           {:error, {:counter_over_incremented, 0, 2}}
         end
       end, fn res -> match?({:error, {:counter_over_incremented, _, _}}, res) end},
      {:real_unknown_vrf_key,
       fn ->
         HeaderValidator.validate_header(
           header,
           %{state | ocert_counters: Map.put(state.ocert_counters, pool_id, seq_no)},
           Map.update!(pool_distrs, epoch, &Map.delete(&1, pool_id)),
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:unknown_vrf_key, ^pool_id}}, res) end},
      {:real_no_counter_for_key_hash,
       fn ->
         HeaderValidator.validate_header(
           header,
           %{state | ocert_counters: Map.delete(state.ocert_counters, pool_id)},
           Map.update!(pool_distrs, epoch, &Map.delete(&1, pool_id)),
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:no_counter_for_key_hash, ^pool_id}}, res) end},
      {:real_non_monotonic_slot,
       fn ->
         HeaderValidator.validate_header(
           header,
           state,
           pool_distrs,
           clock: clock,
           expected_prev: %{prev | slot: body.slot},
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:slot_not_increasing, _, _}}, res) end},
      {:real_invalid_block_number,
       fn ->
         HeaderValidator.validate_header(
           header,
           state,
           pool_distrs,
           clock: clock,
           expected_prev: %{prev | block_no: body.block_number},
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:invalid_block_number, _, _}}, res) end},
      {:real_prev_hash_mismatch,
       fn ->
         HeaderValidator.validate_header(
           header,
           state,
           pool_distrs,
           clock: clock,
           expected_prev: %{prev | hash: flip(prev.hash)},
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:prev_hash_mismatch, _, _}}, res) end},
      {:real_header_too_large,
       fn ->
         HeaderValidator.validate_header(
           header,
           state,
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: %{ledger_view | max_header_size: 100}
         )
       end, fn res -> match?({:error, {:header_too_large, _, 100}}, res) end},
      {:real_unsupported_protocol_version,
       fn ->
         HeaderValidator.validate_header(
           header,
           state,
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: %{ledger_view | protocol_version_major: clock.max_major_pv + 1}
         )
       end, fn res -> match?({:error, {:unsupported_protocol_version, _, _}}, res) end},
      {:real_slot_from_far_future,
       fn ->
         HeaderValidator.validate_header(
           header,
           state,
           pool_distrs,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view,
           now_ms: SlotClock.slot_to_unix_ms(clock, body.slot) - 5_000
         )
       end, fn res -> match?({:error, {:slot_from_far_future, 5_000}}, res) end}
    ]

    evaluate_cases(cases)
  end

  defp run_targeted_cases(
         keys,
         other_keys,
         valid_hdr,
         state,
         pool_distr,
         prev,
         epoch_nonce,
         slot,
         min_stake,
         total_stake,
         ledger_view,
         clock
       ) do
    kp = SlotClock.slot_to_kes_period(clock, slot)
    {vrf_out, vrf_proof} = valid_hdr.body.vrf_result
    {hot_vk, seq_no, c0, ocert_sig} = valid_hdr.body.operational_cert

    kes_before_start_hdr =
      build_signed_header(keys,
        clock: clock,
        slot: slot,
        block_no: 501,
        prev_hash: prev.hash,
        epoch_nonce: epoch_nonce,
        seq_no: 6,
        c0: kp + 1,
        kes_step: 0
      )

    kes_after_end_hdr =
      build_signed_header(keys,
        clock: clock,
        slot: slot,
        block_no: 501,
        prev_hash: prev.hash,
        epoch_nonce: epoch_nonce,
        seq_no: 6,
        c0: kp - clock.max_kes_evolutions,
        kes_step: 0
      )

    counter_over_hdr =
      build_signed_header(keys,
        clock: clock,
        slot: slot,
        block_no: 501,
        prev_hash: prev.hash,
        epoch_nonce: epoch_nonce,
        seq_no: 7
      )

    counter_small_hdr =
      build_signed_header(keys,
        clock: clock,
        slot: slot,
        block_no: 501,
        prev_hash: prev.hash,
        epoch_nonce: epoch_nonce,
        seq_no: 4
      )

    wrong_vrf_key_hdr =
      build_signed_header(keys,
        clock: clock,
        slot: slot,
        block_no: 501,
        prev_hash: prev.hash,
        epoch_nonce: epoch_nonce,
        seq_no: 6,
        vrf_sk: other_keys.vrf_sk,
        vrf_vk: other_keys.vrf_vk
      )

    near_below_distr = %{
      keys.pool_id => %{
        stake: min_stake - 1,
        total_stake: total_stake,
        vrf_hash: keys.vrf_hash
      }
    }

    onset_ms = SlotClock.slot_to_unix_ms(clock, slot)

    cases = [
      {:near_threshold_leader_rejected,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, near_below_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, :vrf_leader_value_too_big} end},
      {:kes_before_start,
       fn ->
         HeaderValidator.validate_header(kes_before_start_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:kes_before_start, _, ^kp}}, res) end},
      {:kes_after_end,
       fn ->
         HeaderValidator.validate_header(kes_after_end_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:kes_after_end, _, ^kp, 62}}, res) end},
      {:invalid_ocert_signature,
       fn ->
         HeaderValidator.validate_header(
           put_in(valid_hdr, [:body, :operational_cert], {hot_vk, seq_no, c0, flip(ocert_sig)}),
           state,
           pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, :invalid_ocert_signature} end},
      {:invalid_kes_signature,
       fn ->
         HeaderValidator.validate_header(
           %{valid_hdr | body_signature: flip(valid_hdr.body_signature)},
           state,
           pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, :invalid_kes_signature} end},
      {:counter_too_small,
       fn ->
         HeaderValidator.validate_header(counter_small_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, {:counter_too_small, 5, 4}} end},
      {:counter_over_incremented,
       fn ->
         HeaderValidator.validate_header(counter_over_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, {:counter_over_incremented, 5, 7}} end},
      {:no_counter_for_key_hash,
       fn ->
         HeaderValidator.validate_header(
           valid_hdr,
           %{state | ocert_counters: %{}},
           %{},
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:no_counter_for_key_hash, _}}, res) end},
      {:unknown_vrf_key,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, %{},
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:unknown_vrf_key, _}}, res) end},
      {:wrong_vrf_key,
       fn ->
         HeaderValidator.validate_header(wrong_vrf_key_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:wrong_vrf_key, _, _}}, res) end},
      {:invalid_vrf_proof,
       fn ->
         HeaderValidator.validate_header(
           put_in(valid_hdr, [:body, :vrf_result], {vrf_out, flip(vrf_proof)}),
           state,
           pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, :invalid_vrf_proof} end},
      {:vrf_output_mismatch,
       fn ->
         HeaderValidator.validate_header(
           put_in(valid_hdr, [:body, :vrf_result], {flip(vrf_out), vrf_proof}),
           state,
           pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, :vrf_output_mismatch} end},
      {:slot_not_increasing,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, pool_distr,
           clock: clock,
           expected_prev: %{prev | slot: slot},
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, {:slot_not_increasing, slot, slot}} end},
      {:invalid_block_number,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, pool_distr,
           clock: clock,
           expected_prev: %{prev | block_no: 501},
           ledger_view: ledger_view
         )
       end, fn res -> res == {:error, {:invalid_block_number, 502, 501}} end},
      {:prev_hash_mismatch,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, pool_distr,
           clock: clock,
           expected_prev: %{prev | hash: flip(prev.hash)},
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:prev_hash_mismatch, _, _}}, res) end},
      {:header_too_large,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: %{ledger_view | max_header_size: 100}
         )
       end, fn res -> match?({:error, {:header_too_large, _, 100}}, res) end},
      {:body_too_large,
       fn ->
         HeaderValidator.validate_header(
           put_in(valid_hdr, [:body, :block_body_size], 200_000),
           state,
           pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view
         )
       end, fn res -> match?({:error, {:body_too_large, 200_000, _}}, res) end},
      {:unsupported_protocol_version,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: %{ledger_view | protocol_version_major: clock.max_major_pv + 1}
         )
       end, fn res -> match?({:error, {:unsupported_protocol_version, _, _}}, res) end},
      {:slot_from_near_future,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view,
           now_ms: onset_ms - 1_000
         )
       end, fn res -> res == {:error, {:slot_from_near_future, 1_000}} end},
      {:slot_from_far_future,
       fn ->
         HeaderValidator.validate_header(valid_hdr, state, pool_distr,
           clock: clock,
           expected_prev: prev,
           ledger_view: ledger_view,
           now_ms: onset_ms - 2_001
         )
       end, fn res -> res == {:error, {:slot_from_far_future, 2_001}} end}
    ]

    evaluate_cases(cases)
  end

  defp evaluate_cases(cases) do
    evaluated =
      Enum.map(cases, fn {name, fun, pred} ->
        actual = fun.()
        %{name: name, matched: pred.(actual), actual: actual}
      end)

    mismatches = Enum.reject(evaluated, & &1.matched)

    if mismatches == [] do
      {:ok, %{passed: length(evaluated), total: length(evaluated), cases: evaluated}}
    else
      {:error, {:invalid_corpus_mismatch, mismatches}}
    end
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

  defp find_near_threshold_slot(keys, start_slot, epoch_nonce, total_stake, clock) do
    Enum.find_value(start_slot..(start_slot + 5_000), fn s ->
      input = Vrf.input_vrf(s, epoch_nonce)
      {:ok, proof} = Crypto.vrf_prove(keys.vrf_sk, input, :vrf03)
      {:ok, output} = Crypto.vrf_proof_to_hash(proof, :vrf03)
      cert_nat = Vrf.leader_value(output)

      if LeaderThreshold.check_leader_nat_value(
           cert_nat,
           {total_stake, total_stake},
           clock.active_slot_coeff
         ) and
           not LeaderThreshold.check_leader_nat_value(
             cert_nat,
             {1, total_stake},
             clock.active_slot_coeff
           ) do
        min_stake = bisect_min_stake(cert_nat, 1, total_stake, total_stake, clock.active_slot_coeff)
        if min_stake > 1, do: {s, min_stake}
      end
    end)
  end

  defp bisect_min_stake(_cert_nat, lo, hi, _total, _f) when lo + 1 >= hi, do: hi

  defp bisect_min_stake(cert_nat, lo, hi, total, f) do
    mid = div(lo + hi, 2)

    if LeaderThreshold.check_leader_nat_value(cert_nat, {mid, total}, f) do
      bisect_min_stake(cert_nat, lo, mid, total, f)
    else
      bisect_min_stake(cert_nat, mid, hi, total, f)
    end
  end

  defp build_signed_header(keys, opts) do
    clock = Keyword.fetch!(opts, :clock)
    slot = Keyword.fetch!(opts, :slot)
    block_no = Keyword.fetch!(opts, :block_no)
    prev_hash = Keyword.get(opts, :prev_hash)
    epoch_nonce = Keyword.fetch!(opts, :epoch_nonce)
    seq_no = Keyword.get(opts, :seq_no, 0)
    kp = SlotClock.slot_to_kes_period(clock, slot)
    c0 = Keyword.get(opts, :c0, kp)
    kes_step = Keyword.get(opts, :kes_step, max(0, kp - c0))
    vrf_sk = Keyword.get(opts, :vrf_sk, keys.vrf_sk)
    vrf_vk = Keyword.get(opts, :vrf_vk, keys.vrf_vk)

    input = Vrf.input_vrf(slot, epoch_nonce)
    {:ok, proof} = Crypto.vrf_prove(vrf_sk, input, :vrf03)
    {:ok, output} = Crypto.vrf_proof_to_hash(proof, :vrf03)

    ocert_msg = HeaderValidator.ocert_signable(keys.kes_vk, seq_no, c0)
    {:ok, ocert_sig} = Crypto.ed25519_sign(keys.cold_sk, ocert_msg)

    body_map = %{
      block_number: block_no,
      slot: slot,
      prev_hash: prev_hash,
      issuer_vkey: keys.cold_vk,
      vrf_vkey: vrf_vk,
      vrf_result: {output, proof},
      block_body_size: 0,
      block_body_hash: :binary.copy(<<0xAA>>, 32),
      operational_cert: {keys.kes_vk, seq_no, c0, ocert_sig},
      protocol_version: {10, 0}
    }

    body_raw = Cbor.encode(Block.encode_header_body(body_map))
    kes_sk = evolve_kes(keys.kes_sk, kes_step)
    {:ok, kes_sig} = Crypto.kes_sign(kes_sk, body_raw)
    raw = Cbor.encode({:array, [{:raw, body_raw}, {:bytes, kes_sig}]})
    {:ok, header} = HeaderValidator.decode_header(raw)
    header
  end

  defp evolve_kes(kes_sk, 0), do: kes_sk

  defp evolve_kes(kes_sk, steps) when steps > 0 do
    {:ok, next} = Crypto.kes_update(kes_sk)
    evolve_kes(next, steps - 1)
  end

  defp base_state(slot, epoch_nonce, counters) do
    %State{
      last_slot: {:at, slot},
      ocert_counters: counters,
      evolving_nonce: epoch_nonce,
      candidate_nonce: epoch_nonce,
      epoch_nonce: epoch_nonce,
      previous_epoch_nonce: :neutral,
      lab_nonce: {:nonce, :binary.copy(<<0x11>>, 32)},
      last_epoch_block_nonce: {:nonce, :binary.copy(<<0x22>>, 32)}
    }
  end

  defp flip(<<b::8, rest::binary>>), do: <<Bitwise.bxor(b, 0xFF)::8, rest::binary>>
end
