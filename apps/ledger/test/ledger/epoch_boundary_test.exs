defmodule Ledger.EpochBoundaryTest do
  use ExUnit.Case, async: true

  alias Ledger.{EpochBoundary, PParams, State}

  test "max_pool_reward and reward update preserve lovelace conservation" do
    p1 = :binary.copy(<<1>>, 28)
    c1 = {0, :binary.copy(<<2>>, 28)}
    c2 = {0, :binary.copy(<<3>>, 28)}

    pool = %{
      owners: [elem(c1, 1)],
      pledge: 100_000_000_000,
      cost: 340_000_000,
      margin: {5, 100},
      reward_cred: c1,
      deposit: 500_000_000
    }

    pp = %PParams{rho: {3, 1_000}, tau: {2, 10}, a0: {3, 10}, n_opt: 500}

    st = %State{
      epoch: 10,
      treasury: 1_000_000_000,
      reserves: 10_000_000_000_000_000,
      fees: 50_000_000,
      deposited: 504_000_000,
      donation: 10_000_000,
      blocks_prev: %{p1 => 21_600},
      blocks_cur: %{p1 => 10_000},
      accounts: %{
        c1 => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil},
        c2 => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil}
      },
      pools: %{p1 => pool},
      retiring: %{p1 => 11},
      pparams: pp,
      prev_pparams: pp,
      snapshots: %{
        mark: %{stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000}, delegations: %{c1 => p1, c2 => p1}, pools: %{p1 => pool}},
        set: %{stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000}, delegations: %{c1 => p1, c2 => p1}, pools: %{p1 => pool}},
        go: %{stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000}, delegations: %{c1 => p1, c2 => p1}, pools: %{p1 => pool}},
        fee: 50_000_000
      }
    }

    ru = EpochBoundary.compute_reward_update(st)
    assert ru.delta_t > 0
    assert ru.delta_r < 0
    assert ru.delta_f == -50_000_000
    assert ru.paid_rewards > 0

    st_with_ru = %{st | reward_update: ru}
    next = EpochBoundary.apply_new_epoch(st_with_ru, 11, %{stake_distr: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000}})

    assert next.epoch == 11
    assert next.donation == 0
    assert next.pools == %{}
    assert next.retiring == %{}
    assert next.accounts[c1].pool == nil
    assert next.accounts[c2].pool == nil
    assert next.accounts[c1].rewards > 500_000_000
    assert next.accounts[c2].rewards > 0
    assert next.blocks_prev == %{p1 => 10_000}
    assert next.blocks_cur == %{}
    assert next.drep_dormant_epochs == 1

    before_total =
      st.treasury + st.reserves + st.fees + st.deposited + st.donation +
        st.accounts[c1].rewards + st.accounts[c2].rewards

    after_total =
      next.treasury + next.reserves + next.fees + next.deposited + next.donation +
        next.accounts[c1].rewards + next.accounts[c2].rewards

    assert before_total == after_total
  end

  test "three consecutive epoch boundaries rotate snapshots, enact governance, and conserve lovelace" do
    p1 = :binary.copy(<<1>>, 28)
    c1 = {0, :binary.copy(<<2>>, 28)}
    c2 = {0, :binary.copy(<<3>>, 28)}
    ret_acct = <<0xE0, elem(c1, 1)::binary>>

    pool = %{
      owners: [elem(c1, 1)],
      pledge: 100_000_000_000,
      cost: 340_000_000,
      margin: {5, 100},
      reward_cred: c1,
      deposit: 500_000_000
    }

    pp = %PParams{rho: {3, 1_000}, tau: {2, 10}, a0: {3, 10}, n_opt: 500}

    prop_exp = %{
      id: {:binary.copy(<<9>>, 32), 0},
      deposit: 1_000_000_000,
      return_account: ret_acct,
      action: :info_action,
      anchor: {"", <<0::256>>},
      proposed_in: 10,
      expires_after: 11,
      committee_votes: %{},
      drep_votes: %{},
      spo_votes: %{}
    }

    stake_distr = %{c1 => 200_000_000_000, c2 => 50_000_000_000_000}

    st0 = %State{
      epoch: 10,
      treasury: 1_000_000_000,
      reserves: 10_000_000_000_000_000,
      fees: 50_000_000,
      deposited: 1_504_000_000,
      donation: 0,
      blocks_prev: %{p1 => 21_600},
      blocks_cur: %{p1 => 21_600},
      accounts: %{
        c1 => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil},
        c2 => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil}
      },
      pools: %{p1 => pool},
      proposals: [prop_exp],
      pparams: pp,
      prev_pparams: pp,
      snapshots: %{
        mark: %{stake: stake_distr, delegations: %{c1 => p1, c2 => p1}, pools: %{p1 => pool}},
        set: %{stake: stake_distr, delegations: %{c1 => p1, c2 => p1}, pools: %{p1 => pool}},
        go: %{stake: stake_distr, delegations: %{c1 => p1, c2 => p1}, pools: %{p1 => pool}},
        fee: 50_000_000
      }
    }

    total_pot = fn s ->
      s.treasury + s.reserves + s.fees + s.deposited + s.donation +
        Enum.reduce(s.accounts, 0, fn {_, a}, acc -> acc + a.rewards end)
    end

    init_total = total_pot.(st0)

    st1 =
      st0
      |> then(&%{&1 | reward_update: EpochBoundary.compute_reward_update(&1)})
      |> EpochBoundary.apply_new_epoch(11, %{stake_distr: stake_distr})

    assert st1.epoch == 11
    assert length(st1.proposals) == 1
    assert total_pot.(st1) == init_total

    st2 =
      %{st1 | blocks_cur: %{p1 => 21_600}, fees: st1.fees + 25_000_000}
      |> then(&%{&1 | reward_update: EpochBoundary.compute_reward_update(&1)})
      |> EpochBoundary.apply_new_epoch(12, %{stake_distr: stake_distr})

    assert st2.epoch == 12
    assert length(st2.proposals) == 1
    assert total_pot.(st2) == init_total + 25_000_000

    st3 =
      %{st2 | blocks_cur: %{p1 => 21_600}, fees: st2.fees + 25_000_000}
      |> then(&%{&1 | reward_update: EpochBoundary.compute_reward_update(&1)})
      |> EpochBoundary.apply_new_epoch(13, %{stake_distr: stake_distr})

    assert st3.epoch == 13
    assert st3.proposals == []
    assert st3.deposited == 504_000_000
    assert total_pot.(st3) == init_total + 50_000_000
  end

  test "Finding #16: rupd_ready?/3 uses strict inequality at rupd_offset" do
    refute EpochBoundary.rupd_ready?(130_325_759, 130_291_200, 34_560)
    refute EpochBoundary.rupd_ready?(130_325_760, 130_291_200, 34_560)
    assert EpochBoundary.rupd_ready?(130_325_761, 130_291_200, 34_560)
  end

  test "pre-Babbage PV < 7 pre-filters unregistered rewards to reserves while PV >= 7 sends to treasury" do
    p1 = :binary.copy(<<1>>, 28)
    unreg_owner = :binary.copy(<<2>>, 28)
    unreg_owner_cred = {0, unreg_owner}
    unreg_member_cred = {0, :binary.copy(<<3>>, 28)}
    reg_member_cred = {0, :binary.copy(<<4>>, 28)}

    pool = %{
      owners: [unreg_owner],
      pledge: 0,
      cost: 340_000_000,
      margin: {5, 100},
      reward_cred: unreg_owner_cred,
      deposit: 500_000_000
    }

    stake_map = %{
      unreg_owner_cred => 100_000_000_000,
      unreg_member_cred => 50_000_000_000_000,
      reg_member_cred => 50_000_000_000_000
    }

    delegs = %{
      unreg_owner_cred => p1,
      unreg_member_cred => p1,
      reg_member_cred => p1
    }

    base_state = fn pv ->
      pp = %PParams{protocol_version: pv, rho: {3, 1_000}, tau: {2, 10}, a0: {3, 10}, n_opt: 500}

      %State{
        epoch: 3,
        treasury: 1_000_000_000,
        reserves: 10_000_000_000_000_000,
        fees: 50_000_000,
        deposited: 502_000_000,
        blocks_prev: %{p1 => 21_600},
        blocks_cur: %{},
        accounts: %{
          reg_member_cred => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil}
        },
        pools: %{p1 => pool},
        pparams: pp,
        prev_pparams: pp,
        snapshots: %{
          mark: %{stake: stake_map, delegations: delegs, pools: %{p1 => pool}},
          set: %{stake: stake_map, delegations: delegs, pools: %{p1 => pool}},
          go: %{stake: stake_map, delegations: delegs, pools: %{p1 => pool}},
          fee: 50_000_000
        }
      }
    end

    st_pv6 = base_state.({6, 0})
    ru_pv6 = EpochBoundary.compute_reward_update(st_pv6)
    assert Map.keys(ru_pv6.rs) == [reg_member_cred]
    next_pv6 = EpochBoundary.apply_new_epoch(%{st_pv6 | reward_update: ru_pv6}, 4, %{stake_distr: stake_map})
    assert next_pv6.treasury == st_pv6.treasury + ru_pv6.delta_t
    assert next_pv6.reserves > st_pv6.reserves + ru_pv6.delta_r - 1

    st_pv7 = base_state.({7, 0})
    ru_pv7 = EpochBoundary.compute_reward_update(st_pv7)
    assert Map.has_key?(ru_pv7.rs, unreg_owner_cred)
    assert Map.has_key?(ru_pv7.rs, unreg_member_cred)
    assert Map.has_key?(ru_pv7.rs, reg_member_cred)
    next_pv7 = EpochBoundary.apply_new_epoch(%{st_pv7 | reward_update: ru_pv7}, 4, %{stake_distr: stake_map})
    assert next_pv7.treasury > st_pv7.treasury + ru_pv7.delta_t
    assert next_pv7.accounts[reg_member_cred].rewards == next_pv6.accounts[reg_member_cred].rewards
    assert next_pv6.reserves - next_pv7.reserves == next_pv7.treasury - next_pv6.treasury
  end

  test "d >= 0.8 sets apparent_perf to 1 and PV < 3 keeps single min reward" do
    p1 = :binary.copy(<<1>>, 28)
    p2 = :binary.copy(<<2>>, 28)
    c1 = {0, :binary.copy(<<5>>, 28)}
    c2 = {0, :binary.copy(<<6>>, 28)}

    pool1 = %{owners: [elem(c1, 1)], pledge: 0, cost: 340_000_000, margin: {0, 1}, reward_cred: c1, deposit: 500_000_000}
    pool2 = %{owners: [], pledge: 0, cost: 340_000_000, margin: {0, 1}, reward_cred: c1, deposit: 500_000_000}

    pp_d8 = %PParams{protocol_version: {2, 0}, d: {4, 5}, rho: {3, 1_000}, tau: {2, 10}, a0: {3, 10}, n_opt: 500}
    pp_d0 = %{pp_d8 | d: {0, 1}}

    snap_pools = %{p1 => pool1, p2 => pool2}
    stake_map = %{c1 => 50_000_000_000_000, c2 => 50_000_000_000_000}
    delegs = %{c1 => p1, c2 => p2}

    st_d8 = %State{
      epoch: 1,
      treasury: 1_000_000_000,
      reserves: 10_000_000_000_000_000,
      fees: 50_000_000,
      deposited: 1_004_000_000,
      blocks_prev: %{p1 => 1, p2 => 10_000},
      accounts: %{
        c1 => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil},
        c2 => %{rewards: 0, deposit: 2_000_000, pool: p2, drep: nil}
      },
      pools: snap_pools,
      pparams: pp_d8,
      prev_pparams: pp_d8,
      snapshots: %{
        mark: %{stake: stake_map, delegations: delegs, pools: snap_pools},
        set: %{stake: stake_map, delegations: delegs, pools: snap_pools},
        go: %{stake: stake_map, delegations: delegs, pools: snap_pools},
        fee: 50_000_000
      }
    }

    ru_d8 = EpochBoundary.compute_reward_update(st_d8)
    ru_d0 = EpochBoundary.compute_reward_update(%{st_d8 | pparams: pp_d0, prev_pparams: pp_d0})
    assert length(ru_d8.rs[c1]) == 2
    [{:leader, ^p2, p2_r}, {:leader, ^p1, p1_r}] = ru_d8.rs[c1]
    [{:member, ^p2, c2_r}] = ru_d8.rs[c2]
    assert p1_r == p2_r + c2_r
    assert ru_d8.paid_rewards == p1_r + c2_r
    refute ru_d0.rs[c1] == ru_d8.rs[c1]

    next_pv2 = EpochBoundary.apply_new_epoch(%{st_d8 | reward_update: ru_d8}, 2, %{stake_distr: stake_map})
    assert next_pv2.accounts[c1].rewards == p1_r
    assert next_pv2.accounts[c2].rewards == c2_r
    assert st_d8.reserves + st_d8.treasury + st_d8.fees ==
             next_pv2.reserves + next_pv2.treasury + next_pv2.fees +
               next_pv2.accounts[c1].rewards + next_pv2.accounts[c2].rewards
  end
end
