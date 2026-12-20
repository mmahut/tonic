defmodule Ledger.StateHash do
  alias Ledger.{PParams, Rational, State, TxDecoder}

  @spec compute(State.t(), binary()) :: %{hash: binary(), sections: %{atom() => binary()}}
  def compute(%State{} = state, utxo_hash) when is_binary(utxo_hash) and byte_size(utxo_hash) == 32 do
    sections = %{
      utxo: utxo_hash,
      scalars: hash_term(canonical_scalars(state)),
      accounts: hash_term(canonical_accounts(state.accounts)),
      pools: hash_term(canonical_pools(state.pools, true)),
      future_pools: hash_term(canonical_pools(state.future_pools, false)),
      retiring: hash_term(canonical_sorted_pairs(state.retiring)),
      vrf_key_hashes: hash_term(canonical_sorted_pairs(state.vrf_key_hashes)),
      dreps: hash_term(canonical_dreps(state.dreps)),
      committee: hash_term(canonical_committee(state)),
      committee_state: hash_term(canonical_sorted_pairs(state.committee_state)),
      constitution: hash_term(canonical_constitution(state.constitution)),
      proposals_roots: hash_term(canonical_roots(state.proposals_roots)),
      proposals: hash_term(Enum.map(state.proposals, &canonical_proposal/1)),
      pparams: hash_term(canonical_pparams(state.pparams)),
      prev_pparams: hash_term(canonical_pparams(state.prev_pparams)),
      snapshots: hash_term(canonical_snapshots(state.snapshots)),
      blocks_prev: hash_term(canonical_sorted_pairs(state.blocks_prev)),
      blocks_cur: hash_term(canonical_sorted_pairs(state.blocks_cur)),
      stake_distr: hash_term(canonical_sorted_pairs(state.stake_distr)),
      reward_update: hash_term(canonical_reward_update(state.reward_update)),
      drep_pulser: hash_term(canonical_pulser(state.drep_pulser_ratify))
    }

    ordered_hashes =
      sections
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {k, h} -> [Atom.to_string(k), ":", h] end)
      |> IO.iodata_to_binary()

    %{hash: Crypto.blake2b_256(ordered_hashes), sections: sections}
  end

  defp hash_term(term) do
    term
    |> :erlang.term_to_binary([:deterministic])
    |> Crypto.blake2b_256()
  end

  defp canonical_scalars(st) do
    {
      st.epoch,
      st.treasury,
      st.reserves,
      st.fees,
      st.deposited,
      st.donation,
      st.drep_dormant_epochs
    }
  end

  defp canonical_accounts(accounts) do
    accounts
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map(fn {cred, a} ->
      {cred, a.deposit, a.rewards, a.pool, a.drep}
    end)
  end

  defp canonical_pools(pools, include_deposit?) do
    pools
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map(fn {pid, p} ->
      rc =
        case p do
          %{reward_cred: cred} when not is_nil(cred) -> cred
          %{reward_account: raw} when is_binary(raw) -> elem(TxDecoder.parse_reward_account(raw), 1)
          _ -> nil
        end

      margin = normalize_rat(Map.get(p, :margin, {0, 1}))
      owners = p |> Map.get(:owners, []) |> Enum.sort()

      if include_deposit? do
        {pid, p.vrf, p.pledge, p.cost, margin, rc, owners, Map.get(p, :deposit)}
      else
        {pid, p.vrf, p.pledge, p.cost, margin, rc, owners}
      end
    end)
  end

  defp canonical_dreps(dreps) do
    dreps
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map(fn {cred, d} ->
      delegs =
        d
        |> Map.get(:delegs, MapSet.new())
        |> MapSet.to_list()
        |> Enum.sort()

      {cred, d.expiry, d.deposit, d.anchor, delegs}
    end)
  end

  defp canonical_committee(st) do
    {
      st.committee_present,
      canonical_sorted_pairs(st.committee_members),
      normalize_rat(st.committee_quorum)
    }
  end

  defp canonical_constitution(c) do
    {c.anchor, c.guardrails_script}
  end

  defp canonical_roots(r) do
    {
      r.protocol_parameters,
      r.hard_fork,
      r.constitutional_committee,
      r.constitution
    }
  end

  defp canonical_proposal(p) do
    {
      p.id,
      p.deposit,
      p.return_account,
      canonical_action(p.action),
      p.anchor,
      p.proposed_in,
      p.expires_after,
      canonical_sorted_pairs(p.committee_votes),
      canonical_sorted_pairs(p.drep_votes),
      canonical_sorted_pairs(p.spo_votes)
    }
  end

  defp canonical_action({:update_committee, prev, rem_set, add_list, quorum}) do
    {:update_committee, prev, rem_set |> TxDecoder.unwrap_set() |> Enum.sort(),
     Enum.sort(add_list), normalize_rat(quorum)}
  end

  defp canonical_action({:parameter_change, prev, ppu, policy}) do
    {:parameter_change, prev, Enum.sort(ppu), policy}
  end

  defp canonical_action({:treasury_withdrawals, wdrls, policy}) do
    {:treasury_withdrawals, Enum.sort(wdrls), policy}
  end

  defp canonical_action(other), do: other

  defp canonical_pparams(%PParams{} = pp) do
    {
      pp.min_fee_a,
      pp.min_fee_b,
      pp.max_block_body_size,
      pp.max_tx_size,
      pp.max_block_header_size,
      pp.key_deposit,
      pp.pool_deposit,
      pp.pool_retire_max_epoch,
      pp.n_opt,
      normalize_rat(pp.a0),
      normalize_rat(pp.rho),
      normalize_rat(pp.tau),
      pp.protocol_version,
      pp.min_pool_cost,
      pp.coins_per_utxo_byte,
      canonical_sorted_pairs(pp.cost_models),
      normalize_rat(pp.price_mem),
      normalize_rat(pp.price_step),
      {pp.max_tx_ex_units.mem, pp.max_tx_ex_units.steps},
      {pp.max_block_ex_units.mem, pp.max_block_ex_units.steps},
      pp.max_val_size,
      pp.collateral_percentage,
      pp.max_collateral_inputs,
      canonical_rat_map(pp.pool_voting_thresholds),
      canonical_rat_map(pp.drep_voting_thresholds),
      pp.committee_min_size,
      pp.committee_max_term_length,
      pp.gov_action_lifetime,
      pp.gov_action_deposit,
      pp.drep_deposit,
      pp.drep_activity,
      pp.ref_script_range,
      normalize_rat(pp.ref_script_base),
      normalize_rat(pp.ref_script_multiplier),
      canonical_sorted_pairs(pp.unknown_cost_models || %{}),
      canonical_leios_pparams(pp.leios)
    }
  end

  defp canonical_leios_pparams(nil), do: nil

  defp canonical_leios_pparams(%{} = leios) do
    leios
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map(fn {k, v} -> {k, normalize_rat(v)} end)
  end

  defp canonical_leios_pparams(other), do: other

  defp canonical_snapshots(snaps) do
    {
      snaps.fee,
      canonical_one_snapshot(snaps.mark),
      canonical_one_snapshot(snaps.set),
      canonical_one_snapshot(snaps.go)
    }
  end

  defp canonical_one_snapshot(snap) do
    {
      canonical_sorted_pairs(snap.stake),
      canonical_sorted_pairs(snap.delegations),
      canonical_pools(snap.pools, false)
    }
  end

  defp canonical_reward_update(nil), do: nil

  defp canonical_reward_update(ru) do
    rs =
      ru.rs
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {cred, entries} -> {cred, Enum.sort(entries)} end)

    {ru.delta_t, ru.delta_r, ru.delta_f, rs}
  end

  defp canonical_pulser(nil), do: nil

  defp canonical_pulser(%{snapshot: snap, ratify_state: rs}) do
    es = rs.enact_state

    {
      {
        Enum.map(snap.proposals, &canonical_proposal/1),
        canonical_sorted_pairs(snap.drep_distr),
        canonical_dreps(snap.drep_state),
        canonical_sorted_pairs(snap.pool_distr)
      },
      {
        {
          es.committee_present,
          canonical_sorted_pairs(es.committee_members),
          normalize_rat(es.committee_quorum),
          canonical_constitution(es.constitution),
          canonical_pparams(es.cur_pparams),
          canonical_pparams(es.prev_pparams),
          es.treasury,
          canonical_sorted_pairs(es.withdrawals),
          canonical_roots(es.roots)
        },
        Enum.map(rs.enacted, &canonical_proposal/1),
        rs.expired |> MapSet.to_list() |> Enum.sort(),
        rs.delayed
      }
    }
  end

  defp canonical_rat_map(map) do
    map
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map(fn {k, v} -> {k, normalize_rat(v)} end)
  end

  defp canonical_sorted_pairs(map) do
    Enum.sort_by(map, &elem(&1, 0))
  end

  defp normalize_rat({n, d}) when is_integer(n) and is_integer(d) and d > 0 do
    Rational.new(n, d)
  end

  defp normalize_rat(other), do: other
end
