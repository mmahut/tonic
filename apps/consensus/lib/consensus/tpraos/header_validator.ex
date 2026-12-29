defmodule Consensus.Tpraos.HeaderValidator do
  alias Consensus.Praos.{HeaderValidator, LeaderThreshold, State}
  alias Consensus.SlotClock
  alias Consensus.Tpraos.{Overlay, Vrf}

  @spec validate_header(
          map(),
          State.t(),
          HeaderValidator.pool_distr_source(),
          keyword()
        ) :: {:ok, State.t(), <<_::256>>} | {:error, term()}
  def validate_header(header, %State{} = state, pool_distr_source, opts \\ [])
      when is_map(header) and is_list(opts) do
    clock = Keyword.get(opts, :clock, SlotClock.preprod())
    expected_prev = Keyword.get(opts, :expected_prev)
    now_ms = Keyword.get(opts, :now_ms)
    max_major_pv = Keyword.get(opts, :max_major_pv, clock.max_major_pv)
    expected_era = Keyword.get(opts, :expected_era)
    ledger_view = HeaderValidator.resolve_ledger_view(opts, clock)
    gen_delegs = Keyword.get(opts, :gen_delegs, %{})
    d = Keyword.get(opts, :d, {0, 1})
    extra_entropy = Keyword.get(opts, :extra_entropy, :neutral)

    body = header.body
    slot = body.slot
    {hot_vk, seq_no, start_kes_period, ocert_sig} = body.operational_cert
    {nonce_out, nonce_proof} = body.nonce_vrf
    {leader_out, leader_proof} = body.leader_vrf
    issuer_hash = Crypto.blake2b_224(body.issuer_vkey)
    epoch = SlotClock.slot_to_epoch(clock, slot)
    epoch_first_slot = SlotClock.epoch_first_slot(clock, epoch)

    {hdr_pv_major, _} = body.protocol_version

    with :ok <- HeaderValidator.check_future_slot(clock, slot, now_ms),
         :ok <- HeaderValidator.check_continuity(body, expected_prev),
         :ok <- HeaderValidator.check_expected_era(header, expected_era),
         :ok <-
           HeaderValidator.check_envelope(
             header,
             %{ledger_view | protocol_version_major: hdr_pv_major},
             max_major_pv
           ),
         ticked = State.tick(state, slot, clock, extra_entropy),
         :ok <- HeaderValidator.check_kes_period(clock, slot, start_kes_period),
         :ok <-
           HeaderValidator.check_ocert_signature(
             body.issuer_vkey,
             hot_vk,
             seq_no,
             start_kes_period,
             ocert_sig
           ),
         :ok <-
           HeaderValidator.check_kes_signature(
             hot_vk,
             SlotClock.slot_to_kes_period(clock, slot) - start_kes_period,
             HeaderValidator.header_body_signable(header),
             header.body_signature
           ),
         {:ok, verified_nonce_output} <-
           verify_slot_leader(
             Overlay.lookup(epoch_first_slot, gen_delegs, d, clock.active_slot_coeff, slot),
             body,
             issuer_hash,
             seq_no,
             ticked,
             pool_distr_source,
             epoch,
             clock,
             nonce_out,
             nonce_proof,
             leader_out,
             leader_proof
           ) do
      next_state =
        State.update_tpraos(
          ticked,
          slot,
          issuer_hash,
          seq_no,
          verified_nonce_output,
          body.prev_hash,
          clock
        )

      {:ok, next_state, HeaderValidator.header_hash(header)}
    end
  end

  defp verify_slot_leader(
         :non_active_slot,
         body,
         _issuer_hash,
         _seq_no,
         _ticked,
         _pool_distr_source,
         _epoch,
         _clock,
         _nonce_out,
         _nonce_proof,
         _leader_out,
         _leader_proof
       ) do
    {:error, {:non_active_overlay_slot, body.slot}}
  end

  defp verify_slot_leader(
         {:active_slot, _gkey, %{delegate: expected_del, vrf: expected_vrf}},
         body,
         issuer_hash,
         seq_no,
         ticked,
         _pool_distr_source,
         _epoch,
         _clock,
         nonce_out,
         nonce_proof,
         leader_out,
         leader_proof
       ) do
    with :ok <- check_genesis_delegate(issuer_hash, expected_del),
         :ok <- check_tpraos_ocert_counter(ticked.ocert_counters, issuer_hash, seq_no),
         :ok <- HeaderValidator.check_vrf_key(body.vrf_vkey, expected_vrf),
         {:ok, verified_nonce_output} <-
           Vrf.verify_nonce_vrf(
             body.vrf_vkey,
             body.slot,
             ticked.epoch_nonce,
             nonce_out,
             nonce_proof
           ),
         {:ok, _verified_leader_output} <-
           Vrf.verify_leader_vrf(
             body.vrf_vkey,
             body.slot,
             ticked.epoch_nonce,
             leader_out,
             leader_proof
           ) do
      {:ok, verified_nonce_output}
    end
  end

  defp verify_slot_leader(
         :not_overlay,
         body,
         issuer_hash,
         seq_no,
         ticked,
         pool_distr_source,
         epoch,
         clock,
         nonce_out,
         nonce_proof,
         leader_out,
         leader_proof
       ) do
    with {:ok, pool_distr} <- HeaderValidator.resolve_pool_distr(pool_distr_source, epoch),
         {:ok, pool} <- HeaderValidator.lookup_pool(pool_distr, issuer_hash),
         :ok <- check_tpraos_ocert_counter(ticked.ocert_counters, issuer_hash, seq_no),
         :ok <- HeaderValidator.check_vrf_key(body.vrf_vkey, pool.vrf_hash),
         {:ok, verified_nonce_output} <-
           Vrf.verify_nonce_vrf(
             body.vrf_vkey,
             body.slot,
             ticked.epoch_nonce,
             nonce_out,
             nonce_proof
           ),
         {:ok, verified_leader_output} <-
           Vrf.verify_leader_vrf(
             body.vrf_vkey,
             body.slot,
             ticked.epoch_nonce,
             leader_out,
             leader_proof
           ),
         :ok <-
           check_tpraos_leader_eligibility(
             verified_leader_output,
             pool.stake,
             pool.total_stake,
             clock.active_slot_coeff
           ) do
      {:ok, verified_nonce_output}
    end
  end

  defp check_genesis_delegate(actual, expected) when actual == expected, do: :ok
  defp check_genesis_delegate(actual, expected), do: {:error, {:wrong_genesis_delegate, expected, actual}}

  defp check_tpraos_ocert_counter(counters, issuer_hash, seq_no) do
    current = Map.get(counters, issuer_hash, 0)

    if seq_no < current do
      {:error, {:counter_too_small, current, seq_no}}
    else
      :ok
    end
  end

  defp check_tpraos_leader_eligibility(_vrf_output, _stake, total_stake, {f_num, f_den})
       when f_num >= f_den and total_stake >= 0 do
    :ok
  end

  defp check_tpraos_leader_eligibility(_vrf_output, stake, total_stake, _f)
       when stake <= 0 or total_stake <= 0 do
    {:error, :vrf_leader_value_too_big}
  end

  defp check_tpraos_leader_eligibility(vrf_output, stake, total_stake, active_slot_coeff) do
    cert_nat = Vrf.leader_value_512(vrf_output)

    if LeaderThreshold.check_leader_nat_value_512(cert_nat, {stake, total_stake}, active_slot_coeff) do
      :ok
    else
      {:error, :vrf_leader_value_too_big}
    end
  end
end
