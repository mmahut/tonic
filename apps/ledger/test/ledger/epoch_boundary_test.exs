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

  test "Dijkstra min_pool_margin clamps effective pool margin during reward distribution" do
    p1 = :binary.copy(<<1>>, 28)
    c1 = {0, :binary.copy(<<2>>, 28)}
    c2 = {0, :binary.copy(<<3>>, 28)}

    pool_zero = %{
      owners: [elem(c1, 1)],
      pledge: 100_000_000_000,
      cost: 170_000_000,
      margin: {0, 1},
      reward_cred: c1,
      deposit: 500_000_000
    }

    pool_floored = %{pool_zero | margin: {3, 200}}
    pp_zero = %PParams{rho: {3, 1_000}, tau: {2, 10}, a0: {3, 10}, n_opt: 150}
    pp_floor = PParams.apply_update(pp_zero, %{39 => {3, 200}})
    assert pp_floor.min_pool_margin == {3, 200}
    assert PParams.min_pool_margin_from_genesis(%{"minPoolMargin" => 0.015}) == {3, 200}

    snaps_zero = %{
      mark: %{
        stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000},
        delegations: %{c1 => p1, c2 => p1},
        pools: %{p1 => pool_zero}
      },
      set: %{
        stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000},
        delegations: %{c1 => p1, c2 => p1},
        pools: %{p1 => pool_zero}
      },
      go: %{
        stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000},
        delegations: %{c1 => p1, c2 => p1},
        pools: %{p1 => pool_zero}
      },
      fee: 50_000_000
    }

    snaps_explicit = %{
      snaps_zero
      | go: %{snaps_zero.go | pools: %{p1 => pool_floored}}
    }

    base = %State{
      epoch: 56,
      treasury: 1_000_000_000,
      reserves: 14_000_000_000_000_000,
      fees: 50_000_000,
      deposited: 504_000_000,
      blocks_prev: %{p1 => 1_080},
      blocks_cur: %{},
      accounts: %{
        c1 => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil},
        c2 => %{rewards: 0, deposit: 2_000_000, pool: p1, drep: nil}
      },
      pools: %{p1 => pool_zero},
      pparams: pp_floor,
      prev_pparams: pp_floor,
      snapshots: snaps_zero
    }

    ru_clamped = EpochBoundary.compute_reward_update(base)

    ru_explicit =
      EpochBoundary.compute_reward_update(%{
        base
        | pparams: pp_zero,
          prev_pparams: pp_zero,
          snapshots: snaps_explicit
      })

    assert ru_clamped.rs == ru_explicit.rs
    assert ru_clamped.delta_t == ru_explicit.delta_t
    assert ru_clamped.delta_r == ru_explicit.delta_r
  end
end
