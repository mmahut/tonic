defmodule Ledger.EpochBoundary do
  alias Ledger.{PParams, Rational, State, TxDecoder}
  alias Ledger.Rules.Ppup

  @network_group_keys MapSet.new([
                        2,
                        3,
                        4,
                        20,
                        21,
                        22,
                        24,
                        34,
                        35,
                        36,
                        37,
                        40,
                        41,
                        42,
                        43,
                        44,
                        45,
                        46,
                        47,
                        48,
                        49,
                        50,
                        51,
                        52,
                        53,
                        54
                      ])
  @economic_group_keys MapSet.new([0, 1, 5, 6, 10, 11, 16, 17, 19, 33, 39, 55, 56])
  @technical_group_keys MapSet.new([7, 8, 9, 18, 23, 38])
  @governance_group_keys MapSet.new([25, 26, 27, 28, 29, 30, 31, 32])
  @security_group_keys MapSet.new([
                         0,
                         1,
                         2,
                         3,
                         4,
                         17,
                         21,
                         22,
                         30,
                         33,
                         34,
                         35,
                         36,
                         37,
                         40,
                         41,
                         42,
                         43,
                         44,
                         45,
                         46,
                         47,
                         48,
                         49,
                         50,
                         51,
                         52,
                         53,
                         54,
                         55,
                         56
                       ])

  @spec rupd_ready?(non_neg_integer(), non_neg_integer(), non_neg_integer()) :: boolean()
  def rupd_ready?(slot, ep_start, rupd_offset), do: slot - ep_start > rupd_offset

  @spec compute_reward_update(State.t()) :: map()
  def compute_reward_update(%State{} = state) do
    pp = state.prev_pparams
    go = state.snapshots.go
    reserves = state.reserves
    blocks_prev = state.blocks_prev

    total_stake = state.max_lovelace_supply - reserves
    total_blocks = Enum.reduce(blocks_prev, 0, fn {_p, n}, acc -> acc + n end)

    expected_blocks =
      Rational.floor_int(
        Rational.mul(state.active_slot_coeff, Rational.from_int(state.slots_per_epoch))
      )

    if expected_blocks <= 0 do
      raise ArgumentError, "expected_blocks must be positive, got #{expected_blocks}"
    end

    {d_num, d_den} =
      if PParams.major_version(state.pparams) >= 7, do: {0, 1}, else: pp.d || {0, 1}

    high_d? = d_num * 10 >= d_den * 8
    prev_pv_major = PParams.major_version(pp)

    eta =
      if high_d? do
        {1, 1}
      else
        one_minus_d = Rational.sub({1, 1}, {d_num, d_den})

        eff_expected =
          Rational.floor_int(
            Rational.mul(
              Rational.mul(one_minus_d, state.active_slot_coeff),
              Rational.from_int(state.slots_per_epoch)
            )
          )

        if eff_expected <= 0 do
          {1, 1}
        else
          min_rat({1, 1}, Rational.new(total_blocks, eff_expected))
        end
      end

    delta_r1 =
      Rational.floor_int(Rational.mul(Rational.mul(eta, pp.rho), Rational.from_int(reserves)))

    reward_pot = state.snapshots.fee + delta_r1
    delta_t1 = Rational.floor_int(Rational.mul(pp.tau, Rational.from_int(reward_pot)))
    r = reward_pot - delta_t1

    {pool_stakes, delegators_by_pool, active_stake} = aggregate_snapshot(go)

    rs =
      if total_blocks == 0 or total_stake <= 0 or active_stake <= 0 or pp.n_opt == 0 do
        %{}
      else
        Enum.reduce(go.pools, %{}, fn {pool_id, pool_params}, acc ->
          blocks_made = Map.get(blocks_prev, pool_id, 0)
          pool_stake = Map.get(pool_stakes, pool_id, 0)

          if blocks_made == 0 or pool_stake == 0 do
            acc
          else
            delegators = Map.get(delegators_by_pool, pool_id, [])
            owners_set = MapSet.new(Map.get(pool_params, :owners, []))

            owner_stake =
              Enum.reduce(delegators, 0, fn {cred, stk}, s_acc ->
                if owner_cred?(cred, owners_set), do: s_acc + stk, else: s_acc
              end)

            pledge = Map.get(pool_params, :pledge, 0)

            if owner_stake < pledge do
              reward_cred = pool_reward_cred(pool_params)

              if prev_pv_major < 3 and Map.has_key?(state.accounts, reward_cred) do
                Map.update(acc, reward_cred, [{:leader, pool_id, 0}], fn xs ->
                  [{:leader, pool_id, 0} | xs]
                end)
              else
                acc
              end
            else
              max_p = max_pool_reward(r, pool_stake, pledge, total_stake, pp.a0, pp.n_opt)

              apparent_perf =
                if high_d? do
                  {1, 1}
                else
                  beta = Rational.new(blocks_made, total_blocks)
                  sigma_a = Rational.new(pool_stake, active_stake)
                  Rational.div_r(beta, sigma_a)
                end

              pool_r = Rational.floor_int(Rational.mul(apparent_perf, Rational.from_int(max_p)))

              distribute_pool_reward(
                acc,
                pool_id,
                pool_params,
                pool_r,
                pool_stake,
                owner_stake,
                delegators,
                owners_set,
                prev_pv_major,
                state.accounts,
                Map.get(pp, :min_pool_margin) || {0, 1}
              )
            end
          end
        end)
      end

    paid_rewards =
      Enum.reduce(rs, 0, fn {_cred, entries}, acc ->
        acc + sum_cred_rewards(entries, prev_pv_major)
      end)

    delta_r2 = r - paid_rewards

    %{
      delta_t: delta_t1,
      delta_r: delta_r2 - delta_r1,
      delta_r1: delta_r1,
      delta_r2: delta_r2,
      rs: rs,
      delta_f: -state.snapshots.fee,
      paid_rewards: paid_rewards
    }
  end

  @spec max_pool_reward(
          non_neg_integer(),
          non_neg_integer(),
          non_neg_integer(),
          pos_integer(),
          Rational.t(),
          pos_integer()
        ) :: non_neg_integer()
  def max_pool_reward(r, pool_stake, owner_stake, total_stake, a0, n_opt) do
    z0 = Rational.new(1, n_opt)
    sigma = Rational.new(pool_stake, total_stake)
    s = Rational.new(owner_stake, total_stake)
    sigma_p = min_rat(sigma, z0)
    s_p = min_rat(s, z0)

    z0_minus_sigma_p = Rational.sub(z0, sigma_p)
    inner_frac = Rational.div_r(Rational.mul(s_p, z0_minus_sigma_p), z0)
    bracket = Rational.sub(sigma_p, inner_frac)
    second_term = Rational.div_r(Rational.mul(Rational.mul(s_p, a0), bracket), z0)
    sum_term = Rational.add(sigma_p, second_term)
    one_plus_a0 = Rational.add({1, 1}, a0)
    factor = Rational.div_r(Rational.mul(Rational.from_int(r), sum_term), one_plus_a0)
    Rational.floor_int(factor)
  end

  @spec apply_new_epoch(State.t(), non_neg_integer(), map()) :: State.t()
  def apply_new_epoch(%State{} = state, new_epoch, opts \\ %{}) do
    if new_epoch <= state.epoch do
      state
    else
      pv_major = PParams.major_version(state.pparams)

      cond do
        pv_major < 9 ->
          apply_pre_conway_new_epoch(state, new_epoch, opts)

        dijkstra_epoch_transition?(state) ->
          state
          |> apply_reward_update_filtered()
          |> apply_new_epoch_dijkstra(new_epoch, opts)

        true ->
          state
          |> apply_reward_update_filtered()
          |> apply_new_epoch_conway(new_epoch, opts)
      end
    end
  end

  defp apply_pre_conway_new_epoch(%State{} = state, new_epoch, opts) do
    st0_raw = state |> apply_reward_update_filtered() |> apply_inst_rewards()

    st0 =
      if PParams.major_version(Ppup.adopt_epoch_ppup(st0_raw).pparams) >= 9 do
        drop_pointers(st0_raw)
      else
        st0_raw
      end

    st1 = take_snapshot(st0, Map.get(opts, :stake_distr))
    st2 = pool_reap(st1, new_epoch)
    st3 = Ppup.adopt_epoch_ppup(st2)
    st4 = apply_donation_to_treasury(st3)
    st5 = adopt_future_gen_delegs(st4, new_epoch * st4.slots_per_epoch)
    st6 = apply_hfc_transition(st5)

    st7 = %{
      st6
      | epoch: new_epoch,
        blocks_prev: st6.blocks_cur,
        blocks_cur: %{},
        reward_update: nil
    }

    if PParams.major_version(st7.pparams) >= 9 do
      st8 = %{st7 | drep_dormant_epochs: st7.drep_dormant_epochs + 1}
      pulser = compute_drep_pulser(st8, new_epoch, opts)
      %{st8 | drep_pulser_ratify: pulser}
    else
      st7
    end
  end

  defp apply_new_epoch_conway(%State{} = st1, new_epoch, opts) do
    st2 = take_snapshot(st1, Map.get(opts, :stake_distr))
    st3 = pool_reap(st2, new_epoch)
    st4 = apply_pulser_and_epoch_gov(st3, new_epoch)
    st5 = apply_donation_to_treasury(st4)
    st6 = apply_hardfork(st5)

    st7 = %{
      st6
      | epoch: new_epoch,
        blocks_prev: st6.blocks_cur,
        blocks_cur: %{},
        reward_update: nil
    }

    st8 = maybe_rotate_leios_seats(st7)
    pulser = compute_drep_pulser(st8, new_epoch, opts)
    %{st8 | drep_pulser_ratify: pulser}
  end

  defp apply_inst_rewards(%State{inst_rewards: ir} = state) do
    if map_size(ir.reserves) == 0 and map_size(ir.treasury) == 0 and
         ir.delta_reserves == 0 and ir.delta_treasury == 0 do
      state
    else
      {accts1, res_paid} = credit_inst_pot(state.accounts, ir.reserves)
      {accts2, treas_paid} = credit_inst_pot(accts1, ir.treasury)
      tot_r = res_paid + ir.delta_reserves
      tot_t = treas_paid + ir.delta_treasury
      cleared_ir = %{reserves: %{}, treasury: %{}, delta_reserves: 0, delta_treasury: 0}

      if tot_r <= state.reserves and tot_t <= state.treasury do
        %{
          state
          | accounts: accts2,
            reserves: state.reserves - tot_r,
            treasury: state.treasury - tot_t,
            inst_rewards: cleared_ir
        }
      else
        %{state | inst_rewards: cleared_ir}
      end
    end
  end

  defp credit_inst_pot(accounts, payouts) do
    Enum.reduce(payouts, {accounts, 0}, fn {cred, amt}, {accts, paid} ->
      case Map.get(accts, cred) do
        nil -> {accts, paid}
        acct -> {Map.put(accts, cred, %{acct | rewards: acct.rewards + amt}), paid + amt}
      end
    end)
  end

  @spec adopt_future_gen_delegs(State.t(), non_neg_integer()) :: State.t()
  def adopt_future_gen_delegs(%State{future_gen_delegs: fg} = state, cutoff_slot) do
    if map_size(fg) == 0 do
      state
    else
      {due, pending} =
        Enum.split_with(fg, fn {{slot, _gh}, _pair} -> slot <= cutoff_slot end)

      next_gd =
        Enum.reduce(due, state.gen_delegs, fn {{_slot, gh}, pair}, acc ->
          Map.put(acc, gh, pair)
        end)

      %{state | gen_delegs: next_gd, future_gen_delegs: Map.new(pending)}
    end
  end

  defp apply_hfc_transition(%State{pparams: cur_pp, prev_pparams: prev_pp} = state) do
    old_maj = PParams.major_version(prev_pp)
    new_maj = PParams.major_version(cur_pp)

    if old_maj == new_maj do
      state
    else
      upgraded_pp =
        cur_pp
        |> maybe_upgrade_alonzo(old_maj, new_maj, state.alonzo_genesis)
        |> maybe_upgrade_babbage(old_maj, new_maj)
        |> maybe_upgrade_conway(old_maj, new_maj, state.conway_genesis)
        |> maybe_upgrade_dijkstra(old_maj, new_maj)

      upgraded_prev_pp =
        prev_pp
        |> maybe_upgrade_alonzo(old_maj, new_maj, state.alonzo_genesis)
        |> maybe_upgrade_babbage(old_maj, new_maj)
        |> maybe_upgrade_conway(old_maj, new_maj, state.conway_genesis)
        |> maybe_upgrade_dijkstra(old_maj, new_maj)

      base_state = %{
        state
        | pparams: upgraded_pp,
          prev_pparams: upgraded_prev_pp,
          era: State.era_for_pv_major(new_maj)
      }

      base_state =
        if old_maj < 3 and new_maj >= 3 do
          return_redeem_addrs_to_reserves(base_state)
        else
          base_state
        end

      if old_maj < 9 and new_maj >= 9 do
        base_state
        |> drop_pointers()
        |> init_conway_governance_from_genesis(state.conway_genesis)
      else
        apply_hardfork(base_state)
      end
    end
  end

  @spec return_redeem_addrs_to_reserves(State.t()) :: State.t()
  def return_redeem_addrs_to_reserves(%State{} = state) do
    stashed = Map.get(state, :stashed_avvm_utxos, %{})

    to_return =
      if map_size(stashed) > 0 do
        stashed
      else
        State.collect_byron_redeem_utxos(state.utxo)
      end

    if map_size(to_return) == 0 do
      Map.put(state, :stashed_avvm_utxos, %{})
    else
      return_coin = Enum.reduce(to_return, 0, fn {_k, c}, acc -> acc + c end)
      next_utxo = Map.drop(state.utxo, Map.keys(to_return))

      %{state | utxo: next_utxo, reserves: state.reserves + return_coin}
      |> Map.put(:stashed_avvm_utxos, %{})
    end
  end

  defp maybe_upgrade_alonzo(pp, old_maj, new_maj, alonzo_genesis)
       when old_maj < 5 and new_maj >= 5 do
    PParams.upgrade_to_alonzo(pp, alonzo_genesis)
  end

  defp maybe_upgrade_alonzo(pp, _old_maj, _new_maj, _alonzo_genesis), do: pp

  defp maybe_upgrade_babbage(pp, old_maj, new_maj)
       when old_maj < 7 and new_maj >= 7 do
    PParams.upgrade_to_babbage(pp)
  end

  defp maybe_upgrade_babbage(pp, _old_maj, _new_maj), do: pp

  defp maybe_upgrade_conway(pp, old_maj, new_maj, conway_genesis)
       when old_maj < 9 and new_maj >= 9 do
    PParams.upgrade_to_conway(pp, conway_genesis)
  end

  defp maybe_upgrade_conway(pp, _old_maj, _new_maj, _conway_genesis), do: pp

  defp maybe_upgrade_dijkstra(pp, old_maj, new_maj)
       when old_maj < 12 and new_maj >= 12 do
    PParams.upgrade_to_dijkstra(pp)
  end

  defp maybe_upgrade_dijkstra(pp, _old_maj, _new_maj), do: pp

  defp init_conway_governance_from_genesis(%State{} = state, nil), do: state

  defp init_conway_governance_from_genesis(%State{} = state, cg) when is_map(cg) do
    comm = Map.get(cg, "committee", %{})
    thresh = Map.get(comm, "threshold", %{"numerator" => 1, "denominator" => 1})
    quorum = Rational.new(Map.get(thresh, "numerator", 1), Map.get(thresh, "denominator", 1))

    members =
      comm
      |> Map.get("members", %{})
      |> Map.new(fn {k, exp} ->
        cred =
          case String.split(k, "-", parts: 2) do
            ["scriptHash", hex] -> {1, Base.decode16!(hex, case: :lower)}
            ["keyHash", hex] -> {0, Base.decode16!(hex, case: :lower)}
            [_, hex] -> {0, Base.decode16!(hex, case: :lower)}
          end

        {cred, exp}
      end)

    const = Map.get(cg, "constitution", %{})
    anc = Map.get(const, "anchor")

    anchor =
      case anc do
        %{"dataHash" => h, "url" => u} -> %{url: u, data_hash: Base.decode16!(h, case: :lower)}
        _ -> nil
      end

    script =
      case Map.get(const, "script") do
        hex when is_binary(hex) -> Base.decode16!(hex, case: :lower)
        _ -> nil
      end

    %{
      state
      | committee_present: true,
        committee_members: members,
        committee_quorum: quorum,
        constitution: %{anchor: anchor, guardrails_script: script}
    }
  end

  defp apply_new_epoch_dijkstra(%State{} = st1, new_epoch, opts) do
    st2 = pool_reap_dijkstra(st1, new_epoch)
    st3 = apply_pulser_and_epoch_gov(st2, new_epoch)
    st4 = apply_donation_to_treasury(st3)
    st5 = apply_hardfork(st4)
    st6 = take_snapshot(st5, Map.get(opts, :stake_distr))
    pulser = compute_drep_pulser(st6, new_epoch, opts)

    st7 = %{
      st6
      | epoch: new_epoch,
        blocks_prev: st6.blocks_cur,
        blocks_cur: %{},
        reward_update: nil,
        drep_pulser_ratify: pulser
    }

    maybe_rotate_leios_seats(st7)
  end

  defp dijkstra_epoch_transition?(%State{era: :dijkstra}), do: true

  defp dijkstra_epoch_transition?(%State{} = state) do
    PParams.major_version(state.pparams) >= 12 or
      PParams.major_version(extract_ratify_state(state).enact_state.cur_pparams) >= 12
  end

  defp maybe_rotate_leios_seats(%State{era: :dijkstra} = state) do
    set_snap = Map.get(state.snapshots, :set, %{})
    stake_map = Map.get(set_snap, :stake, %{})
    delegs = Map.get(set_snap, :delegations, %{})
    set_pools = Map.get(set_snap, :pools, %{})
    check_pool_membership? = map_size(set_pools) > 0

    pool_stakes =
      Enum.reduce(delegs, %{}, fn {cred, pool_id}, acc ->
        stk = Map.get(stake_map, cred, 0)

        if stk > 0 and (not check_pool_membership? or Map.has_key?(set_pools, pool_id)) do
          Map.update(acc, pool_id, stk, &(&1 + stk))
        else
          acc
        end
      end)

    pool_ids =
      if check_pool_membership?, do: Map.keys(set_pools), else: Map.keys(pool_stakes)

    target_epoch = state.epoch
    max_key_age = leios_max_key_age_epochs(state)
    max_seats = get_in(state.pparams.leios || %{}, [:committee_size]) || 900

    eligible =
      Enum.map(pool_ids, fn pool_id ->
        stake = Map.get(pool_stakes, pool_id, 0)

        vkey =
          case get_in(set_pools, [pool_id, :bls]) do
            %{vkey: vkey, registered_epoch: reg_epoch}
            when is_binary(vkey) and is_integer(reg_epoch) ->
              if target_epoch < reg_epoch + max_key_age, do: vkey, else: nil

            %{vkey: vkey} when is_binary(vkey) ->
              vkey

            vkey when is_binary(vkey) ->
              vkey

            _ ->
              nil
          end

        {pool_id, stake, vkey}
      end)

    total_stake = Enum.reduce(eligible, 0, fn {_pid, stk, _vkey}, acc -> acc + stk end)

    if eligible == [] or total_stake <= 0 or max_seats <= 0 do
      %{state | leios_set_seats: []}
    else
      sorted =
        eligible
        |> Enum.sort(fn {id_a, stk_a, _}, {id_b, stk_b, _} ->
          if stk_a != stk_b, do: stk_a > stk_b, else: id_a <= id_b
        end)
        |> Enum.take(max_seats)

      seats =
        Enum.map(sorted, fn {_pid, stk, vkey} ->
          weight =
            if stk == 0 do
              {0, 1}
            else
              g = Integer.gcd(stk, total_stake)
              {div(stk, g), div(total_stake, g)}
            end

          %{bls_vkey: vkey, weight: weight}
        end)

      %{state | leios_set_seats: seats}
    end
  end

  defp maybe_rotate_leios_seats(%State{} = state), do: state

  defp leios_max_key_age_epochs(%State{} = state) do
    slots_per_epoch = max(state.slots_per_epoch || 1, 1)
    max_kes = Map.get(state, :max_kes_evolutions) || 62
    spkp = Map.get(state, :slots_per_kes_period) || 129_600
    kes_slots = max_kes * spkp
    div(kes_slots + slots_per_epoch - 1, slots_per_epoch) + 2
  end

  @spec apply_reward_update_filtered(State.t()) :: State.t()
  def apply_reward_update_filtered(%State{reward_update: nil} = state), do: state

  def apply_reward_update_filtered(%State{reward_update: ru} = state) do
    prev_pv_major = PParams.major_version(state.prev_pparams)

    {accounts, unreg_sum} =
      Enum.reduce(ru.rs, {state.accounts, 0}, fn {cred, entries}, {accts, unreg} ->
        total_for_cred = sum_cred_rewards(entries, prev_pv_major)

        case Map.get(accts, cred) do
          nil ->
            {accts, unreg + total_for_cred}

          acct ->
            {Map.put(accts, cred, %{acct | rewards: acct.rewards + total_for_cred}), unreg}
        end
      end)

    %{
      state
      | accounts: accounts,
        treasury: state.treasury + ru.delta_t + unreg_sum,
        reserves: state.reserves + ru.delta_r,
        fees: state.fees + ru.delta_f,
        reward_update: nil
    }
  end

  @spec take_snapshot(State.t(), map() | nil) :: State.t()
  def take_snapshot(%State{} = state, precomputed_stake_distr \\ nil) do
    utxo_stake_by_cred = precomputed_stake_distr || effective_stake_distr(state)

    {stake_map, delegs_map, delegators_by_pool} =
      Enum.reduce(state.accounts, {%{}, %{}, %{}}, fn {cred, acct}, {s_acc, d_acc, by_p} ->
        case acct.pool do
          nil ->
            {s_acc, d_acc, by_p}

          pool_id ->
            if Map.has_key?(state.pools, pool_id) do
              next_by_p = Map.update(by_p, pool_id, MapSet.new([cred]), &MapSet.put(&1, cred))
              total = Map.get(utxo_stake_by_cred, cred, 0) + acct.rewards

              if total > 0 do
                {Map.put(s_acc, cred, total), Map.put(d_acc, cred, pool_id), next_by_p}
              else
                {s_acc, d_acc, next_by_p}
              end
            else
              {s_acc, d_acc, by_p}
            end
        end
      end)

    snap_pools =
      Map.new(state.pools, fn {pid, pool} ->
        delegs = Map.get(delegators_by_pool, pid, MapSet.new())

        self_owners =
          pool
          |> Map.get(:owners, [])
          |> Enum.filter(&MapSet.member?(delegs, {0, &1}))

        pool_entry =
          pool
          |> Map.put(:owners, self_owners)
          |> Map.put(:num_delegators, MapSet.size(delegs))

        pool_entry =
          case Map.get(state.pool_bls_keys || %{}, pid) do
            nil -> pool_entry
            bls -> Map.put(pool_entry, :bls, bls)
          end

        {pid, pool_entry}
      end)

    new_mark = %{
      stake: stake_map,
      delegations: delegs_map,
      pools: snap_pools
    }

    new_snaps = %{
      mark: new_mark,
      set: state.snapshots.mark,
      go: state.snapshots.set,
      fee: state.fees
    }

    %{state | snapshots: new_snaps}
  end

  @spec pool_reap(State.t(), non_neg_integer()) :: State.t()
  def pool_reap(%State{} = state, new_epoch) do
    {promoted_pools, dangling_vrfs} =
      Enum.reduce(state.future_pools, {state.pools, []}, fn {pid, fparams}, {acc_pools, d_vrfs} ->
        case Map.fetch(acc_pools, pid) do
          :error ->
            {acc_pools, d_vrfs}

          {:ok, existing} ->
            existing_dep = Map.get(existing, :deposit, state.pparams.pool_deposit)
            old_vrf = Map.get(existing, :vrf)
            new_vrf = Map.get(fparams, :vrf)

            next_d_vrfs =
              if old_vrf != nil and new_vrf != nil and old_vrf != new_vrf do
                [old_vrf | d_vrfs]
              else
                d_vrfs
              end

            {Map.put(acc_pools, pid, Map.put(fparams, :deposit, existing_dep)), next_d_vrfs}
        end
      end)

    {remaining_pools, remaining_retiring, cleaned_accounts, treasury, refunded_total,
     retired_vrfs,
     _retiring_now} =
      reap_retiring_pools(
        promoted_pools,
        state.retiring,
        state.accounts,
        state.treasury,
        new_epoch,
        state.pparams.pool_deposit
      )

    next_vrf_hashes =
      state.vrf_key_hashes
      |> Map.drop(dangling_vrfs)
      |> remove_vrf_occurrences(retired_vrfs)

    %{
      state
      | pools: remaining_pools,
        future_pools: %{},
        retiring: remaining_retiring,
        vrf_key_hashes: next_vrf_hashes,
        accounts: cleaned_accounts,
        treasury: treasury,
        deposited: state.deposited - refunded_total
    }
  end

  defp pool_reap_dijkstra(%State{} = state, new_epoch) do
    promoted_pools =
      Enum.reduce(state.future_pools, state.pools, fn {pid, fparams}, acc_pools ->
        case Map.fetch(acc_pools, pid) do
          :error ->
            acc_pools

          {:ok, existing} ->
            existing_dep = Map.get(existing, :deposit, state.pparams.pool_deposit)
            Map.put(acc_pools, pid, Map.put(fparams, :deposit, existing_dep))
        end
      end)

    {remaining_pools, remaining_retiring, cleaned_accounts, treasury, refunded_total,
     _retired_vrfs,
     retiring_now} =
      reap_retiring_pools(
        promoted_pools,
        state.retiring,
        state.accounts,
        state.treasury,
        new_epoch,
        state.pparams.pool_deposit
      )

    retiring_set = MapSet.new(retiring_now)

    released_vrfs =
      Enum.flat_map(state.pools, fn {pid, pool} ->
        active_vrf = Map.get(pool, :vrf)
        retiring? = MapSet.member?(retiring_set, pid)

        case Map.fetch(state.future_pools, pid) do
          :error ->
            if retiring? and active_vrf != nil, do: [active_vrf], else: []

          {:ok, fparams} ->
            future_vrf = Map.get(fparams, :vrf)

            rel_active =
              if active_vrf != nil and active_vrf != future_vrf, do: [active_vrf], else: []

            rel_future = if retiring? and future_vrf != nil, do: [future_vrf], else: []
            rel_active ++ rel_future
        end
      end)

    next_vrf_hashes = remove_vrf_occurrences(state.vrf_key_hashes, released_vrfs)
    remaining_bls = Map.drop(state.pool_bls_keys || %{}, retiring_now)

    %{
      state
      | pools: remaining_pools,
        future_pools: %{},
        retiring: remaining_retiring,
        vrf_key_hashes: next_vrf_hashes,
        pool_bls_keys: remaining_bls,
        accounts: cleaned_accounts,
        treasury: treasury,
        deposited: state.deposited - refunded_total
    }
  end

  defp reap_retiring_pools(pools, retiring, accounts, treasury, new_epoch, default_deposit) do
    retiring_now =
      retiring
      |> Enum.filter(fn {_pid, e} -> e == new_epoch end)
      |> Enum.map(&elem(&1, 0))

    retiring_set = MapSet.new(retiring_now)

    {accounts_after_refund, next_treasury, refunded_total, retired_vrfs} =
      Enum.reduce(retiring_now, {accounts, treasury, 0, []}, fn pid,
                                                                {accts, treas, ref, r_vrfs} ->
        case Map.get(pools, pid) do
          nil ->
            {accts, treas, ref, r_vrfs}

          pool ->
            dep = Map.get(pool, :deposit, default_deposit)
            reward_cred = pool_reward_cred(pool)
            vrf = Map.get(pool, :vrf)
            next_vrfs = if vrf != nil, do: [vrf | r_vrfs], else: r_vrfs

            case Map.get(accts, reward_cred) do
              nil ->
                {accts, treas + dep, ref + dep, next_vrfs}

              acct ->
                {Map.put(accts, reward_cred, %{acct | rewards: acct.rewards + dep}), treas,
                 ref + dep, next_vrfs}
            end
        end
      end)

    cleaned_accounts =
      if retiring_now == [] do
        accounts_after_refund
      else
        Map.new(accounts_after_refund, fn {cred, acct} ->
          if MapSet.member?(retiring_set, acct.pool) do
            {cred, %{acct | pool: nil}}
          else
            {cred, acct}
          end
        end)
      end

    {Map.drop(pools, retiring_now), Map.drop(retiring, retiring_now), cleaned_accounts,
     next_treasury, refunded_total, retired_vrfs, retiring_now}
  end

  @spec compute_drep_pulser(State.t(), non_neg_integer(), map()) :: map()
  def compute_drep_pulser(%State{} = state, ratify_epoch, opts \\ %{}) do
    stake_distr = Map.get(opts, :stake_distr) || effective_stake_distr(state)
    {base_pool_stakes, base_active} = mark_voting_pool_distr(state.snapshots.mark)
    proposal_deposits = compute_proposal_deposits(state.proposals)

    {computed_drep_distr, {pool_stakes, total_voting_stake}} =
      compute_voting_distributions(
        state.accounts,
        stake_distr,
        state.dreps,
        proposal_deposits,
        base_pool_stakes,
        base_active
      )

    drep_distr = Map.get(opts, :drep_distr) || computed_drep_distr

    ratify_env = %{
      epoch: ratify_epoch,
      drep_distr: drep_distr,
      dreps: state.dreps,
      pool_stakes: pool_stakes,
      total_voting_stake: total_voting_stake,
      committee_state: state.committee_state,
      accounts: state.accounts,
      pools: state.pools
    }

    init_enact = %{
      committee_present: state.committee_present,
      committee_members: state.committee_members,
      committee_quorum: state.committee_quorum,
      constitution: state.constitution,
      cur_pparams: state.pparams,
      prev_pparams: state.prev_pparams,
      treasury: state.treasury,
      withdrawals: %{},
      roots: state.proposals_roots
    }

    ratify_state = run_ratify(ratify_env, init_enact, state.proposals)

    %{
      snapshot: %{
        proposals: state.proposals,
        drep_distr: drep_distr,
        drep_state: state.dreps,
        pool_distr: pool_stakes
      },
      ratify_state: ratify_state
    }
  end

  defp apply_pulser_and_epoch_gov(%State{} = state, new_epoch) do
    old_cur_pparams = state.pparams
    rs = extract_ratify_state(state)
    es = rs.enact_state

    st_w = apply_enacted_withdrawals(state, es.withdrawals)

    {kept_proposals, removed_proposals, updated_roots} =
      proposals_apply_enactment(rs.enacted, rs.expired, st_w.proposals, st_w.proposals_roots)

    st_ref =
      Enum.reduce(removed_proposals, st_w, fn prop, st ->
        refund_proposal_deposit(st, prop)
      end)

    active_committee_keys =
      if es.committee_present do
        Map.keys(es.committee_members)
      else
        []
      end

    pruned_committee_state = Map.take(st_ref.committee_state, active_committee_keys)

    next_dormant =
      if Enum.any?(kept_proposals, fn p -> p.expires_after >= new_epoch end) do
        st_ref.drep_dormant_epochs
      else
        st_ref.drep_dormant_epochs + 1
      end

    pparams_changed? =
      Enum.any?(rs.enacted, fn prop ->
        match?(%{action: {:parameter_change, _, _, _}}, prop) or
          match?(%{action: {:hard_fork, _, _}}, prop)
      end)

    next_pparams = if pparams_changed?, do: es.cur_pparams, else: old_cur_pparams

    %{
      st_ref
      | proposals: kept_proposals,
        proposals_roots: updated_roots,
        committee_present: es.committee_present,
        committee_members: es.committee_members,
        committee_quorum: es.committee_quorum,
        committee_state: pruned_committee_state,
        constitution: es.constitution,
        pparams: next_pparams,
        prev_pparams: old_cur_pparams,
        drep_dormant_epochs: next_dormant
    }
  end

  defp extract_ratify_state(%State{drep_pulser_ratify: %{ratify_state: rs}}), do: rs

  defp extract_ratify_state(%State{} = state) do
    %{
      enact_state: %{
        committee_present: state.committee_present,
        committee_members: state.committee_members,
        committee_quorum: state.committee_quorum,
        constitution: state.constitution,
        cur_pparams: state.pparams,
        prev_pparams: state.prev_pparams,
        treasury: 0,
        withdrawals: %{},
        roots: state.proposals_roots
      },
      enacted: [],
      expired: MapSet.new(),
      delayed: false
    }
  end

  defp apply_enacted_withdrawals(state, withdrawals) when map_size(withdrawals) == 0, do: state

  defp apply_enacted_withdrawals(state, withdrawals) do
    {accounts, paid_total} =
      Enum.reduce(withdrawals, {state.accounts, 0}, fn {cred, amt}, {accts, paid} ->
        case Map.get(accts, cred) do
          nil ->
            {accts, paid}

          acct ->
            {Map.put(accts, cred, %{acct | rewards: acct.rewards + amt}), paid + amt}
        end
      end)

    %{state | accounts: accounts, treasury: state.treasury - paid_total}
  end

  defp proposals_apply_enactment(enacted, expired_set, proposals, roots) do
    {after_expired, expired_removed} = proposals_remove_with_descendants(proposals, expired_set)

    {kept, enacted_removed, sib_removed, final_roots} =
      Enum.reduce(enacted, {after_expired, [], [], roots}, fn gas,
                                                              {cur_props, en_acc, rem_acc, r_acc} ->
        id = gas.id

        case action_purpose_and_parent(gas.action) do
          nil ->
            {enacted_items, rest} = Enum.split_with(cur_props, &(&1.id == id))
            {rest, en_acc ++ enacted_items, rem_acc, r_acc}

          {purpose, parent} ->
            sibling_ids =
              cur_props
              |> Enum.filter(fn p ->
                p.id != id and
                  case action_purpose_and_parent(p.action) do
                    {^purpose, ^parent} -> true
                    _ -> false
                  end
              end)
              |> MapSet.new(& &1.id)

            {without_siblings, sib_items} =
              proposals_remove_with_descendants(cur_props, sibling_ids)

            {enacted_items, rest} = Enum.split_with(without_siblings, &(&1.id == id))
            next_roots = Map.put(r_acc, purpose, id)
            {rest, en_acc ++ enacted_items, rem_acc ++ sib_items, next_roots}
        end
      end)

    {kept, expired_removed ++ enacted_removed ++ sib_removed, final_roots}
  end

  defp proposals_remove_with_descendants(proposals, initial_ids) do
    if MapSet.size(initial_ids) == 0 do
      {proposals, []}
    else
      remove_set = expand_descendants(proposals, initial_ids)
      {removed, kept} = Enum.split_with(proposals, &MapSet.member?(remove_set, &1.id))
      {kept, removed}
    end
  end

  defp expand_descendants(proposals, remove_set) do
    next_set =
      Enum.reduce(proposals, remove_set, fn prop, acc ->
        if MapSet.member?(acc, prop.id) do
          acc
        else
          case action_purpose_and_parent(prop.action) do
            {_purpose, parent} when not is_nil(parent) ->
              if MapSet.member?(acc, parent), do: MapSet.put(acc, prop.id), else: acc

            _ ->
              acc
          end
        end
      end)

    if MapSet.size(next_set) == MapSet.size(remove_set) do
      next_set
    else
      expand_descendants(proposals, next_set)
    end
  end

  defp apply_hardfork(%State{pparams: cur_pp, prev_pparams: prev_pp} = state) do
    if cur_pp.protocol_version == prev_pp.protocol_version do
      state
    else
      case cur_pp.protocol_version do
        {10, _} -> update_drep_delegations(state)
        {11, _} -> populate_vrf_key_hashes(state)
        {12, _} -> %{state | era: :dijkstra}
        _ -> state
      end
    end
  end

  defp update_drep_delegations(%State{} = state) do
    reset_dreps =
      Map.new(state.dreps, fn {cred, entry} ->
        {cred, Map.put(entry, :delegs, MapSet.new())}
      end)

    {next_dreps, next_accounts} =
      Enum.reduce(state.accounts, {reset_dreps, %{}}, fn {stake_cred, acct}, {ds, accts} ->
        case acct.drep do
          {:key_hash, h} ->
            reconcile_drep_deleg(ds, accts, stake_cred, acct, {0, h})

          {:script_hash, h} ->
            reconcile_drep_deleg(ds, accts, stake_cred, acct, {1, h})

          _ ->
            {ds, Map.put(accts, stake_cred, acct)}
        end
      end)

    %{state | dreps: next_dreps, accounts: next_accounts}
  end

  defp reconcile_drep_deleg(ds, accts, stake_cred, acct, drep_cred) do
    case Map.fetch(ds, drep_cred) do
      :error ->
        {ds, Map.put(accts, stake_cred, %{acct | drep: nil})}

      {:ok, entry} ->
        updated_entry = %{entry | delegs: MapSet.put(entry.delegs, stake_cred)}
        {Map.put(ds, drep_cred, updated_entry), Map.put(accts, stake_cred, acct)}
    end
  end

  defp populate_vrf_key_hashes(%State{} = state) do
    vrfs1 =
      Enum.reduce(state.pools, state.vrf_key_hashes, fn {_pid, p}, acc ->
        case Map.get(p, :vrf) do
          nil -> acc
          vrf -> Map.update(acc, vrf, 1, &(&1 + 1))
        end
      end)

    vrfs2 =
      Enum.reduce(state.future_pools, vrfs1, fn {_pid, p}, acc ->
        case Map.get(p, :vrf) do
          nil -> acc
          vrf -> Map.update(acc, vrf, 1, &(&1 + 1))
        end
      end)

    %{state | vrf_key_hashes: vrfs2}
  end

  defp remove_vrf_occurrences(vrf_map, vrfs) do
    Enum.reduce(vrfs, vrf_map, fn vrf, acc ->
      case Map.get(acc, vrf) do
        nil -> acc
        1 -> Map.delete(acc, vrf)
        n when n > 1 -> Map.put(acc, vrf, n - 1)
      end
    end)
  end

  defp compute_proposal_deposits(proposals) do
    Enum.reduce(proposals, %{}, fn prop, acc ->
      {_net, cred} = TxDecoder.parse_reward_account(prop.return_account)
      Map.update(acc, cred, prop.deposit, &(&1 + prop.deposit))
    end)
  end

  defp compute_voting_distributions(
         accounts,
         stake_distr,
         dreps,
         proposal_deposits,
         base_pool_stakes,
         base_active
       ) do
    Enum.reduce(accounts, {%{}, {base_pool_stakes, base_active}}, fn {cred, acct},
                                                                     {drep_acc, {p_acc, p_tot}} ->
      inst_stake = Map.get(stake_distr, cred, 0)
      prop_dep = Map.get(proposal_deposits, cred, 0)

      next_drep_acc =
        case acct.drep do
          nil ->
            drep_acc

          drep ->
            total = inst_stake + prop_dep + acct.rewards

            cond do
              drep in [:always_abstain, :always_no_confidence] ->
                Map.update(drep_acc, drep, total, &(&1 + total))

              Map.has_key?(dreps, drep_to_cred(drep)) ->
                Map.update(drep_acc, drep, total, &(&1 + total))

              true ->
                drep_acc
            end
        end

      next_pool_pair =
        case acct.pool do
          pool_id when not is_nil(pool_id) and prop_dep > 0 ->
            case Map.fetch(p_acc, pool_id) do
              {:ok, existing} ->
                {Map.put(p_acc, pool_id, existing + prop_dep), p_tot + prop_dep}

              :error ->
                {p_acc, p_tot}
            end

          _ ->
            {p_acc, p_tot}
        end

      {next_drep_acc, next_pool_pair}
    end)
  end

  defp run_ratify(env, init_enact, proposals) do
    sorted_props = Enum.sort_by(proposals, &action_priority(&1.action))

    {final_enact, enacted_rev, expired_set, delayed} =
      Enum.reduce(sorted_props, {init_enact, [], MapSet.new(), false}, fn prop,
                                                                          {es, en_acc, exp_acc,
                                                                           del} ->
        if prev_action_matches_root?(es.roots, prop.action) and
             valid_committee_term?(prop.action, es.cur_pparams, env.epoch) and
             not del and
             withdrawal_can_withdraw?(prop.action, es.treasury) and
             accepted_by_everyone?(env, es, prop) do
          next_es = enact_action(es, prop)
          next_del = delaying_action?(prop.action)
          {next_es, [prop | en_acc], exp_acc, next_del}
        else
          next_exp =
            if prop.expires_after < env.epoch do
              MapSet.put(exp_acc, prop.id)
            else
              exp_acc
            end

          {es, en_acc, next_exp, del}
        end
      end)

    %{
      enact_state: %{final_enact | treasury: 0},
      enacted: Enum.reverse(enacted_rev),
      expired: expired_set,
      delayed: delayed
    }
  end

  defp valid_committee_term?({:update_committee, _, _, added, _}, pp, cur_epoch) do
    max_term = cur_epoch + pp.committee_max_term_length
    Enum.all?(added, fn {_cred, term} -> term <= max_term end)
  end

  defp valid_committee_term?(_action, _pp, _cur_epoch), do: true

  defp withdrawal_can_withdraw?({:treasury_withdrawals, wdrls, _}, treasury) do
    total = Enum.reduce(wdrls, 0, fn {_acct, amt}, acc -> acc + amt end)
    total <= treasury
  end

  defp withdrawal_can_withdraw?(_action, _treasury), do: true

  defp accepted_by_everyone?(_env, _es, %{action: :info_action}), do: false

  defp accepted_by_everyone?(env, es, prop) do
    committee_accepted?(env, es, prop) and
      spo_accepted?(env, es, prop) and
      drep_accepted?(env, es, prop)
  end

  defp committee_accepted?(env, es, prop) do
    case committee_threshold(env, es, prop.action) do
      :no_threshold ->
        false

      {0, _} ->
        true

      quorum ->
        {yes, total} =
          Enum.reduce(es.committee_members, {0, 0}, fn {cold, expiry}, {y, tot} ->
            if env.epoch > expiry do
              {y, tot}
            else
              case Map.get(env.committee_state, cold) do
                {:authorized, hot} ->
                  case Map.get(prop.committee_votes, hot) do
                    1 -> {y + 1, tot + 1}
                    2 -> {y, tot}
                    _ -> {y, tot + 1}
                  end

                _ ->
                  {y, tot}
              end
            end
          end)

        total > 0 and Rational.compare(Rational.new(yes, total), quorum) != :lt
    end
  end

  defp committee_threshold(_env, _es, {:no_confidence, _}), do: {0, 1}
  defp committee_threshold(_env, _es, {:update_committee, _, _, _, _}), do: {0, 1}
  defp committee_threshold(_env, _es, :info_action), do: :no_threshold

  defp committee_threshold(env, es, _action) do
    if not es.committee_present do
      :no_threshold
    else
      pv_major = PParams.major_version(es.cur_pparams)
      active_size = active_committee_size(es.committee_members, env.committee_state, env.epoch)

      if pv_major < 10 or active_size >= es.cur_pparams.committee_min_size do
        es.committee_quorum
      else
        :no_threshold
      end
    end
  end

  defp active_committee_size(members, committee_state, cur_epoch) do
    Enum.count(members, fn {cold, expiry} ->
      is_integer(expiry) and cur_epoch <= expiry and
        match?({:authorized, _}, Map.get(committee_state, cold))
    end)
  end

  defp drep_accepted?(env, es, prop) do
    case drep_threshold(es, prop.action) do
      :no_threshold ->
        false

      {0, _} ->
        true

      thresh ->
        {yes, total} =
          Enum.reduce(env.drep_distr, {0, 0}, fn
            {:always_abstain, _stk}, acc ->
              acc

            {:always_no_confidence, stk}, {y, t} ->
              if match?({:no_confidence, _}, prop.action),
                do: {y + stk, t + stk},
                else: {y, t + stk}

            {drep_id, stk}, {y, t} ->
              cred = drep_to_cred(drep_id)

              case Map.get(env.dreps, cred) do
                %{expiry: exp} when exp >= env.epoch ->
                  case Map.get(prop.drep_votes, cred) do
                    1 -> {y + stk, t + stk}
                    2 -> {y, t}
                    _ -> {y, t + stk}
                  end

                _ ->
                  {y, t}
              end
          end)

        total > 0 and Rational.compare(Rational.new(yes, total), thresh) != :lt
    end
  end

  defp spo_accepted?(env, es, prop) do
    case spo_threshold(es, prop.action) do
      :no_threshold ->
        false

      {0, _} ->
        true

      thresh ->
        pv_major = PParams.major_version(es.cur_pparams)
        is_bootstrap = pv_major < 10
        is_hard_fork = match?({:hard_fork, _, _}, prop.action)
        is_no_conf = match?({:no_confidence, _}, prop.action)

        {yes, abstain} =
          Enum.reduce(env.pool_stakes, {0, 0}, fn {pid, stk}, {y, a} ->
            case Map.get(prop.spo_votes, pid) do
              1 ->
                {y + stk, a}

              2 ->
                {y, a + stk}

              0 ->
                {y, a}

              nil ->
                cond do
                  is_hard_fork ->
                    {y, a}

                  is_bootstrap ->
                    {y, a + stk}

                  true ->
                    case default_stake_pool_vote(pid, env.pools, env.accounts) do
                      :always_abstain ->
                        {y, a + stk}

                      :always_no_confidence ->
                        if is_no_conf, do: {y + stk, a}, else: {y, a}

                      :default_no ->
                        {y, a}
                    end
                end
            end
          end)

        denom = env.total_voting_stake - abstain
        denom > 0 and Rational.compare(Rational.new(yes, denom), thresh) != :lt
    end
  end

  defp default_stake_pool_vote(pool_id, pools, accounts) do
    case Map.get(pools, pool_id) do
      nil ->
        :default_no

      pool ->
        reward_cred = pool_reward_cred(pool)

        case Map.get(accounts, reward_cred) do
          %{drep: :always_abstain} -> :always_abstain
          %{drep: :always_no_confidence} -> :always_no_confidence
          _ -> :default_no
        end
    end
  end

  defp drep_threshold(_es, :info_action), do: :no_threshold

  defp drep_threshold(es, action) do
    pv_major = PParams.major_version(es.cur_pparams)

    if pv_major < 10 do
      {0, 1}
    else
      vt = es.cur_pparams.drep_voting_thresholds

      case action do
        {:no_confidence, _} ->
          Map.fetch!(vt, :motion_no_confidence)

        {:update_committee, _, _, _, _} ->
          if es.committee_present do
            Map.fetch!(vt, :committee_normal)
          else
            Map.fetch!(vt, :committee_no_confidence)
          end

        {:new_constitution, _, _} ->
          Map.fetch!(vt, :update_constitution)

        {:hard_fork, _, _} ->
          Map.fetch!(vt, :hard_fork_initiation)

        {:treasury_withdrawals, _, _} ->
          Map.fetch!(vt, :treasury_withdrawal)

        {:parameter_change, _, ppu, _} ->
          pparams_update_drep_threshold(vt, ppu)
      end
    end
  end

  defp pparams_update_drep_threshold(vt, ppu) do
    keys = Enum.map(ppu, fn {k, _} -> k end)

    groups =
      []
      |> maybe_add_group(keys, @network_group_keys, :pp_network_group)
      |> maybe_add_group(keys, @economic_group_keys, :pp_economic_group)
      |> maybe_add_group(keys, @technical_group_keys, :pp_technical_group)
      |> maybe_add_group(keys, @governance_group_keys, :pp_governance_group)

    Enum.reduce(groups, {0, 1}, fn group, acc ->
      max_rat(acc, Map.fetch!(vt, group))
    end)
  end

  defp maybe_add_group(acc, keys, key_set, group_name) do
    if Enum.any?(keys, &MapSet.member?(key_set, &1)), do: [group_name | acc], else: acc
  end

  defp spo_threshold(_es, :info_action), do: :no_threshold
  defp spo_threshold(_es, {:new_constitution, _, _}), do: {0, 1}
  defp spo_threshold(_es, {:treasury_withdrawals, _, _}), do: {0, 1}

  defp spo_threshold(es, action) do
    vt = es.cur_pparams.pool_voting_thresholds

    case action do
      {:no_confidence, _} ->
        Map.fetch!(vt, :motion_no_confidence)

      {:update_committee, _, _, _, _} ->
        if es.committee_present do
          Map.fetch!(vt, :committee_normal)
        else
          Map.fetch!(vt, :committee_no_confidence)
        end

      {:hard_fork, _, _} ->
        Map.fetch!(vt, :hard_fork_initiation)

      {:parameter_change, _, ppu, _} ->
        if Enum.any?(ppu, fn {k, _} -> MapSet.member?(@security_group_keys, k) end) do
          Map.fetch!(vt, :security_voting_threshold)
        else
          {0, 1}
        end
    end
  end

  defp enact_action(es, %{id: id, action: {:no_confidence, _}}) do
    roots = %{es.roots | constitutional_committee: id}

    %{
      es
      | committee_present: false,
        committee_members: %{},
        committee_quorum: {0, 1},
        roots: roots
    }
  end

  defp enact_action(es, %{id: id, action: {:update_committee, _, removed, added, quorum}}) do
    rem_list = TxDecoder.unwrap_set(removed)
    base_members = if es.committee_present, do: es.committee_members, else: %{}
    members = base_members |> Map.drop(rem_list) |> Map.merge(Map.new(added))
    roots = %{es.roots | constitutional_committee: id}

    %{
      es
      | committee_present: true,
        committee_members: members,
        committee_quorum: quorum,
        roots: roots
    }
  end

  defp enact_action(es, %{id: id, action: {:new_constitution, _, {anchor, guardrails}}}) do
    roots = %{es.roots | constitution: id}
    const = %{anchor: anchor, guardrails_script: guardrails}
    %{es | constitution: const, roots: roots}
  end

  defp enact_action(es, %{id: id, action: {:hard_fork, _, new_pv}}) do
    roots = %{es.roots | hard_fork: id}
    pp = %{es.cur_pparams | protocol_version: new_pv}
    %{es | cur_pparams: pp, roots: roots}
  end

  defp enact_action(es, %{id: id, action: {:parameter_change, _, ppu, _}}) do
    roots = %{es.roots | protocol_parameters: id}
    pp = PParams.apply_update(es.cur_pparams, Map.new(ppu))
    %{es | cur_pparams: pp, roots: roots}
  end

  defp enact_action(es, %{action: {:treasury_withdrawals, wdrls, _}}) do
    {next_wdrls, total} =
      Enum.reduce(wdrls, {es.withdrawals, 0}, fn {raw_acct, amt}, {w_acc, sum} ->
        {_net, cred} = TxDecoder.parse_reward_account(raw_acct)
        {Map.update(w_acc, cred, amt, &(&1 + amt)), sum + amt}
      end)

    %{es | withdrawals: next_wdrls, treasury: es.treasury - total}
  end

  defp enact_action(es, _prop), do: es

  defp apply_donation_to_treasury(%State{donation: 0} = state), do: state

  defp apply_donation_to_treasury(%State{donation: d} = state) do
    %{state | treasury: state.treasury + d, donation: 0}
  end

  defp distribute_pool_reward(
         acc,
         pool_id,
         pool_params,
         pool_r,
         pool_stake,
         owner_stake,
         delegators,
         owners_set,
         prev_pv_major,
         accounts,
         min_margin
       ) do
    forgo_prefilter? = prev_pv_major >= 7
    cost = Map.get(pool_params, :cost, 0)
    margin = max_rat(Map.get(pool_params, :margin, {0, 1}), min_margin)
    reward_cred = pool_reward_cred(pool_params)

    {leader_r, member_entries} =
      if pool_r <= cost do
        {pool_r, []}
      else
        rem_r = pool_r - cost
        one_minus_m = Rational.sub({1, 1}, margin)
        owner_frac = Rational.new(owner_stake, pool_stake)

        leader_share =
          Rational.add(margin, Rational.mul(one_minus_m, owner_frac))

        leader = cost + Rational.floor_int(Rational.mul(Rational.from_int(rem_r), leader_share))

        members =
          Enum.flat_map(delegators, fn {cred, stk} ->
            if owner_cred?(cred, owners_set) do
              []
            else
              m_frac = Rational.new(stk, pool_stake)

              m_r =
                Rational.floor_int(
                  Rational.mul(Rational.from_int(rem_r), Rational.mul(one_minus_m, m_frac))
                )

              if m_r > 0 and (forgo_prefilter? or Map.has_key?(accounts, cred)) do
                [{cred, {:member, pool_id, m_r}}]
              else
                []
              end
            end
          end)

        {leader, members}
      end

    acc1 =
      if (leader_r > 0 or prev_pv_major < 3) and
           (forgo_prefilter? or Map.has_key?(accounts, reward_cred)) do
        Map.update(acc, reward_cred, [{:leader, pool_id, leader_r}], fn xs ->
          [{:leader, pool_id, leader_r} | xs]
        end)
      else
        acc
      end

    Enum.reduce(member_entries, acc1, fn {cred, entry}, a ->
      Map.update(a, cred, [entry], fn xs -> [entry | xs] end)
    end)
  end

  defp sum_cred_rewards([], _pv_major), do: 0

  defp sum_cred_rewards(entries, pv_major) when pv_major < 3 do
    {_kind, _pid, amt} =
      Enum.min_by(entries, fn {kind, pid, _amt} ->
        {if(kind == :leader, do: 0, else: 1), pid}
      end)

    amt
  end

  defp sum_cred_rewards(entries, _pv_major) do
    Enum.reduce(entries, 0, fn {_kind, _pid, amt}, acc -> acc + amt end)
  end

  defp mark_voting_pool_distr(snap) do
    {ps, _dp, active} = aggregate_snapshot(snap)

    ps_with_zero_delegated =
      Enum.reduce(snap.pools, ps, fn {pid, pool}, acc ->
        if Map.get(pool, :num_delegators, 0) > 0 do
          Map.put_new(acc, pid, 0)
        else
          acc
        end
      end)

    {ps_with_zero_delegated, max(active, 1)}
  end

  defp aggregate_snapshot(snap) do
    Enum.reduce(snap.delegations, {%{}, %{}, 0}, fn {cred, pool_id}, {ps, dp, active} ->
      if Map.has_key?(snap.pools, pool_id) do
        stk = Map.get(snap.stake, cred, 0)

        if stk > 0 do
          {
            Map.update(ps, pool_id, stk, &(&1 + stk)),
            Map.update(dp, pool_id, [{cred, stk}], &[{cred, stk} | &1]),
            active + stk
          }
        else
          {ps, dp, active}
        end
      else
        {ps, dp, active}
      end
    end)
  end

  defp owner_cred?({0, kh}, owners_set), do: MapSet.member?(owners_set, kh)
  defp owner_cred?(_, _owners_set), do: false

  defp pool_reward_cred(%{reward_cred: cred}) when not is_nil(cred), do: cred

  defp pool_reward_cred(%{reward_account: raw}) when is_binary(raw) do
    elem(TxDecoder.parse_reward_account(raw), 1)
  end

  defp pool_reward_cred(pool) do
    raise ArgumentError, "pool missing reward credential: #{inspect(pool)}"
  end

  defp drop_pointers(%State{} = state) do
    state
    |> Map.put(:ptrs, %{})
    |> Map.put(:cred_ptrs, %{})
    |> Map.put(:ptr_stake_distr, %{})
  end

  defp effective_stake_distr(%State{stake_distr: sd, utxo: utxo, pparams: pp} = state) do
    base_sd =
      if map_size(sd) > 0 or map_size(utxo) == 0 do
        sd
      else
        compute_utxo_stake_distr(utxo)
      end

    if PParams.major_version(pp) < 9 do
      ptr_sd =
        if map_size(sd) > 0 or map_size(utxo) == 0 do
          Map.get(state, :ptr_stake_distr, %{})
        else
          compute_utxo_ptr_stake_distr(utxo)
        end

      ptrs = Map.get(state, :ptrs, %{})

      Enum.reduce(ptr_sd, base_sd, fn {ptr, coin}, acc ->
        case Map.get(ptrs, ptr) do
          nil -> acc
          cred -> Map.update(acc, cred, coin, &(&1 + coin))
        end
      end)
    else
      base_sd
    end
  end

  defp compute_utxo_stake_distr(utxo) do
    Enum.reduce(utxo, %{}, fn {_ref, out}, acc ->
      case out.address_info.stake_cred do
        nil -> acc
        cred -> Map.update(acc, cred, out.value.coin, &(&1 + out.value.coin))
      end
    end)
  end

  defp compute_utxo_ptr_stake_distr(utxo) do
    Enum.reduce(utxo, %{}, fn
      {_ref, %{address_info: %{type: :pointer, pointer: ptr}, value: %{coin: coin}}}, acc ->
        Map.update(acc, ptr, coin, &(&1 + coin))

      _entry, acc ->
        acc
    end)
  end

  defp action_priority({:no_confidence, _}), do: 0
  defp action_priority({:update_committee, _, _, _, _}), do: 1
  defp action_priority({:new_constitution, _, _}), do: 2
  defp action_priority({:hard_fork, _, _}), do: 3
  defp action_priority({:parameter_change, _, _, _}), do: 4
  defp action_priority({:treasury_withdrawals, _, _}), do: 5
  defp action_priority(:info_action), do: 6

  defp delaying_action?({:no_confidence, _}), do: true
  defp delaying_action?({:update_committee, _, _, _, _}), do: true
  defp delaying_action?({:new_constitution, _, _}), do: true
  defp delaying_action?({:hard_fork, _, _}), do: true
  defp delaying_action?(_), do: false

  defp action_purpose_and_parent({:no_confidence, prev}), do: {:constitutional_committee, prev}

  defp action_purpose_and_parent({:update_committee, prev, _, _, _}),
    do: {:constitutional_committee, prev}

  defp action_purpose_and_parent({:new_constitution, prev, _}), do: {:constitution, prev}
  defp action_purpose_and_parent({:hard_fork, prev, _}), do: {:hard_fork, prev}

  defp action_purpose_and_parent({:parameter_change, prev, _, _}),
    do: {:protocol_parameters, prev}

  defp action_purpose_and_parent(_), do: nil

  defp prev_action_matches_root?(roots, action) do
    case action_purpose_and_parent(action) do
      nil -> true
      {purpose, prev} -> prev == Map.fetch!(roots, purpose)
    end
  end

  defp refund_proposal_deposit(st, prop) do
    {_net, cred} = TxDecoder.parse_reward_account(prop.return_account)
    dep = prop.deposit

    case Map.get(st.accounts, cred) do
      nil ->
        %{st | treasury: st.treasury + dep, deposited: st.deposited - dep}

      acct ->
        accounts = Map.put(st.accounts, cred, %{acct | rewards: acct.rewards + dep})
        %{st | accounts: accounts, deposited: st.deposited - dep}
    end
  end

  defp drep_to_cred({:key_hash, h}), do: {0, h}
  defp drep_to_cred({:script_hash, h}), do: {1, h}

  defp min_rat(a, b) do
    if Rational.compare(a, b) == :gt, do: b, else: a
  end

  defp max_rat(a, b) do
    if Rational.compare(a, b) == :lt, do: b, else: a
  end
end
