defmodule Ledger.EpochBoundaryTest do
  use ExUnit.Case, async: true

  alias Ledger.{EpochBoundary, PParams, State}
  alias Ledger.Rules.{Certs, Utxow}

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
        mark: %{
          stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000},
          delegations: %{c1 => p1, c2 => p1},
          pools: %{p1 => pool}
        },
        set: %{
          stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000},
          delegations: %{c1 => p1, c2 => p1},
          pools: %{p1 => pool}
        },
        go: %{
          stake: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000},
          delegations: %{c1 => p1, c2 => p1},
          pools: %{p1 => pool}
        },
        fee: 50_000_000
      }
    }

    ru = EpochBoundary.compute_reward_update(st)
    assert ru.delta_t > 0
    assert ru.delta_r < 0
    assert ru.delta_f == -50_000_000
    assert ru.paid_rewards > 0

    st_with_ru = %{st | reward_update: ru}

    next =
      EpochBoundary.apply_new_epoch(st_with_ru, 11, %{
        stake_distr: %{c1 => 200_000_000_000, c2 => 50_000_000_000_000}
      })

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

    next_pv6 =
      EpochBoundary.apply_new_epoch(%{st_pv6 | reward_update: ru_pv6}, 4, %{
        stake_distr: stake_map
      })

    assert next_pv6.treasury == st_pv6.treasury + ru_pv6.delta_t
    assert next_pv6.reserves > st_pv6.reserves + ru_pv6.delta_r - 1

    st_pv7 = base_state.({7, 0})
    ru_pv7 = EpochBoundary.compute_reward_update(st_pv7)
    assert Map.has_key?(ru_pv7.rs, unreg_owner_cred)
    assert Map.has_key?(ru_pv7.rs, unreg_member_cred)
    assert Map.has_key?(ru_pv7.rs, reg_member_cred)

    next_pv7 =
      EpochBoundary.apply_new_epoch(%{st_pv7 | reward_update: ru_pv7}, 4, %{
        stake_distr: stake_map
      })

    assert next_pv7.treasury > st_pv7.treasury + ru_pv7.delta_t

    assert next_pv7.accounts[reg_member_cred].rewards ==
             next_pv6.accounts[reg_member_cred].rewards

    assert next_pv6.reserves - next_pv7.reserves == next_pv7.treasury - next_pv6.treasury
  end

  test "d >= 0.8 sets apparent_perf to 1 and PV < 3 keeps single min reward" do
    p1 = :binary.copy(<<1>>, 28)
    p2 = :binary.copy(<<2>>, 28)
    c1 = {0, :binary.copy(<<5>>, 28)}
    c2 = {0, :binary.copy(<<6>>, 28)}

    pool1 = %{
      owners: [elem(c1, 1)],
      pledge: 0,
      cost: 340_000_000,
      margin: {0, 1},
      reward_cred: c1,
      deposit: 500_000_000
    }

    pool2 = %{
      owners: [],
      pledge: 0,
      cost: 340_000_000,
      margin: {0, 1},
      reward_cred: c1,
      deposit: 500_000_000
    }

    pp_d8 = %PParams{
      protocol_version: {2, 0},
      d: {4, 5},
      rho: {3, 1_000},
      tau: {2, 10},
      a0: {3, 10},
      n_opt: 500
    }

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

    next_pv2 =
      EpochBoundary.apply_new_epoch(%{st_d8 | reward_update: ru_d8}, 2, %{stake_distr: stake_map})

    assert next_pv2.accounts[c1].rewards == p1_r
    assert next_pv2.accounts[c2].rewards == c2_r

    assert st_d8.reserves + st_d8.treasury + st_d8.fees ==
             next_pv2.reserves + next_pv2.treasury + next_pv2.fees +
               next_pv2.accounts[c1].rewards + next_pv2.accounts[c2].rewards
  end

  test "pre-Conway pointer addresses track ptrs/ptr_stake_distr and resolve in snapshots" do
    p1 = :binary.copy(<<1>>, 28)
    cred = {0, :binary.copy(<<9>>, 28)}
    ptr = {2_940_289, 1, 0}
    seed = :binary.copy(<<0x22>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)
    in_ref = {:binary.copy(<<7>>, 32), 0}

    ent_raw = <<6::4, 0::4, pkh::binary-size(28)>>

    ent_addr = %{
      type: :enterprise,
      network_id: 0,
      payment_cred: {0, pkh},
      stake_cred: nil,
      raw: ent_raw,
      byron_attrs_size: 0
    }

    ptr_raw = <<4::4, 0::4, pkh::binary-size(28), 0x81, 0xB3, 0xBB, 0x01, 0x01, 0x00>>

    ptr_addr = %{
      type: :pointer,
      network_id: 0,
      payment_cred: {0, pkh},
      stake_cred: nil,
      pointer: ptr,
      raw: ptr_raw,
      byron_attrs_size: 0
    }

    mk_out = fn addr_info, coin ->
      %{
        address_info: addr_info,
        address: addr_info.raw,
        value: %{coin: coin, multiasset: %{}},
        value_raw: Cbor.encode({:uint, coin}),
        datum: nil,
        script_ref: nil,
        raw:
          Cbor.encode(
            {:map, [{{:uint, 0}, {:bytes, addr_info.raw}}, {{:uint, 1}, {:uint, coin}}]}
          )
      }
    end

    in_out = mk_out.(ent_addr, 35_000_200_000)
    ptr_out = mk_out.(ptr_addr, 35_000_000_000)

    pool1 = %{
      owners: [],
      pledge: 0,
      cost: 340_000_000,
      margin: {0, 1},
      reward_cred: cred,
      deposit: 500_000_000
    }

    st0 = %State{
      epoch: 109,
      era: :babbage,
      pparams: %PParams{protocol_version: {8, 0}, min_fee_a: 0, min_fee_b: 0},
      prev_pparams: %PParams{protocol_version: {8, 0}},
      pools: %{p1 => pool1},
      utxo: %{in_ref => in_out}
    }

    {:ok, st1, _} =
      Certs.apply_certs(
        st0,
        [{:reg_cert, cred}, {:deleg_pool, cred, p1}],
        %{slot: 2_940_289, tx_idx: 1}
      )

    assert st1.ptrs == %{ptr => cred}
    assert st1.cred_ptrs == %{cred => ptr}

    body_bin = Cbor.encode({:map, []})
    tx_id = Crypto.blake2b_256(body_bin)
    {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)

    tx = %{
      tx_id: tx_id,
      body_raw: body_bin,
      witness_raw: <<0xA0>>,
      witness_datums_raw: %{},
      is_valid: true,
      auxiliary_data: nil,
      aux_raw: nil,
      raw_size: 200,
      body: %{
        raw: body_bin,
        inputs: [in_ref],
        outputs_norm: [ptr_out],
        fee: 200_000,
        ttl: nil,
        certs: nil,
        withdrawals: nil,
        aux_data_hash: nil,
        validity_start: nil,
        mint: nil,
        script_data_hash: nil,
        collateral: nil,
        required_signers: nil,
        network_id: nil,
        collateral_return_norm: nil,
        total_collateral: nil,
        reference_inputs: nil,
        voting_procedures: nil,
        proposal_procedures: nil,
        current_treasury: nil,
        donation: nil
      },
      witness_set: %{
        raw: <<0xA0>>,
        vkeys: [{pub, sig}],
        native_scripts: [],
        bootstrap_witnesses: [],
        plutus_v1: [],
        plutus_data: [],
        datums_raw: nil,
        redeemers: nil,
        redeemers_raw: nil,
        plutus_v2: [],
        plutus_v3: []
      }
    }

    {:ok, st2} = Utxow.validate_and_apply(tx, st1, %{slot: 9_000_000}, %{initial_state: st1})
    assert st2.ptr_stake_distr == %{ptr => 35_000_000_000}

    st3 = EpochBoundary.take_snapshot(st2)
    assert st3.snapshots.mark.stake[cred] == 35_000_000_000

    {:ok, st_unreg_pre, _} =
      Certs.apply_certs(
        %{st2 | accounts: Map.put(st2.accounts, cred, %{st2.accounts[cred] | rewards: 0})},
        [{:unreg_cert, cred}]
      )

    assert st_unreg_pre.ptrs == %{}
    assert st_unreg_pre.cred_ptrs == %{}
  end

  test "Babbage to Conway hardfork drops pointers before snapshot" do
    p1 = :binary.copy(<<1>>, 28)
    cred = {0, :binary.copy(<<9>>, 28)}
    ptr = {2_940_289, 1, 0}
    gkey = :binary.copy(<<0xAA>>, 28)

    pool1 = %{
      owners: [],
      pledge: 0,
      cost: 340_000_000,
      margin: {0, 1},
      reward_cred: cred,
      deposit: 500_000_000
    }

    st_babbage = %State{
      epoch: 163,
      era: :babbage,
      update_quorum: 1,
      pparams: %PParams{
        protocol_version: {8, 0},
        max_tx_size: 16_384,
        max_block_header_size: 1_100,
        max_block_body_size: 90_112
      },
      prev_pparams: %PParams{protocol_version: {8, 0}},
      ppup: %{proposals: %{gkey => %{14 => {9, 0}}}, future_proposals: %{}},
      pools: %{p1 => pool1},
      accounts: %{cred => %{deposit: 2_000_000, rewards: 1_000_000, pool: p1, drep: nil}},
      stake_distr: %{},
      ptrs: %{ptr => cred},
      cred_ptrs: %{cred => ptr},
      ptr_stake_distr: %{ptr => 35_000_000_000}
    }

    st_conway = EpochBoundary.apply_new_epoch(st_babbage, 164)
    assert st_conway.era == :conway
    assert st_conway.ptrs == %{}
    assert st_conway.cred_ptrs == %{}
    assert st_conway.ptr_stake_distr == %{}
    assert st_conway.snapshots.mark.stake[cred] == 1_000_000
  end

  test "Alonzo to Babbage transition translates prev_pparams d to 0 and computes zero rupd on empty blocks_cur" do
    gkey = :binary.copy(<<0xBB>>, 28)
    empty_snap = %{stake: %{}, delegations: %{}, pools: %{}}

    alonzo_pp = %PParams{
      protocol_version: {6, 0},
      d: {1, 1},
      rho: {3, 1000},
      tau: {1, 5},
      a0: {3, 10},
      n_opt: 500,
      max_tx_size: 16_384,
      max_block_header_size: 1_100,
      max_block_body_size: 65_536
    }

    st_alonzo = %State{
      epoch: 1,
      era: :alonzo,
      update_quorum: 1,
      active_slot_coeff: {1, 20},
      slots_per_epoch: 86_400,
      max_lovelace_supply: 45_000_000_000_000_000,
      reserves: 15_000_000_000_000_000,
      treasury: 0,
      blocks_cur: %{},
      blocks_prev: %{},
      pparams: alonzo_pp,
      prev_pparams: alonzo_pp,
      ppup: %{proposals: %{gkey => %{12 => {0, 1}, 14 => {7, 0}}}, future_proposals: %{}},
      snapshots: %{mark: empty_snap, set: empty_snap, go: empty_snap, fee: 0}
    }

    st_babbage = EpochBoundary.apply_new_epoch(st_alonzo, 2)
    assert st_babbage.era == :babbage
    assert st_babbage.pparams.d == {0, 1}
    assert st_babbage.pparams.protocol_version == {7, 0}
    assert st_babbage.prev_pparams.d == {0, 1}
    assert st_babbage.prev_pparams.protocol_version == {6, 0}

    rupd = EpochBoundary.compute_reward_update(st_babbage)
    assert rupd.delta_r1 == 0
    assert rupd.delta_t == 0
    assert rupd.delta_r == 0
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

  test "Babbage to Conway transition increments drep_dormant_epochs and sets committee_present true even when members empty" do
    gkey = :binary.copy(<<0xAB>>, 28)
    empty_snap = %{stake: %{}, delegations: %{}, pools: %{}}

    babbage_pp = %PParams{
      protocol_version: {8, 0},
      d: {0, 1},
      rho: {3, 1000},
      tau: {1, 5},
      a0: {3, 10},
      n_opt: 500,
      max_tx_size: 16_384,
      max_block_header_size: 1_100,
      max_block_body_size: 65_536
    }

    st_babbage = %State{
      epoch: 10,
      era: :babbage,
      update_quorum: 1,
      active_slot_coeff: {1, 20},
      slots_per_epoch: 100,
      max_lovelace_supply: 45_000_000_000_000_000,
      reserves: 15_000_000_000_000_000,
      treasury: 0,
      blocks_cur: %{},
      blocks_prev: %{},
      pparams: babbage_pp,
      prev_pparams: babbage_pp,
      ppup: %{proposals: %{gkey => %{14 => {9, 0}}}, future_proposals: %{}},
      snapshots: %{mark: empty_snap, set: empty_snap, go: empty_snap, fee: 0},
      conway_genesis: %{
        "committee" => %{
          "members" => %{},
          "threshold" => %{"numerator" => 2, "denominator" => 3}
        }
      }
    }

    st_conway = EpochBoundary.apply_new_epoch(st_babbage, 11)
    assert st_conway.era == :conway
    assert st_conway.drep_dormant_epochs == 1
    assert st_conway.committee_present == true
    assert st_conway.committee_members == %{}
  end

  test "Conway RATIFY SPO denominator uses max(active, 1) when mark stake is 0 and proposals have deposits" do
    p1 = :binary.copy(<<0x11>>, 28)
    cred = {0, :binary.copy(<<0x22>>, 28)}
    ret_acct = <<0xE0, 0x22::8, :binary.copy(<<0x22>>, 27)::binary>>
    txid = :binary.copy(<<0x33>>, 32)
    empty_snap = %{stake: %{}, delegations: %{}, pools: %{}}

    pool = %{
      owners: [elem(cred, 1)],
      pledge: 0,
      cost: 340_000_000,
      margin: {0, 1},
      reward_cred: cred,
      deposit: 500_000_000
    }

    mark_snap = %{
      stake: %{},
      delegations: %{},
      pools: %{p1 => Map.put(pool, :num_delegators, 1)}
    }

    pp = %PParams{
      protocol_version: {10, 0},
      pool_voting_thresholds: %{
        motion_no_confidence: {1, 1},
        committee_normal: {1, 1},
        committee_no_confidence: {1, 1},
        hard_fork_initiation: {1, 1},
        security_relevant: {1, 1}
      },
      drep_voting_thresholds: %{
        motion_no_confidence: {0, 1},
        committee_normal: {0, 1},
        committee_no_confidence: {0, 1},
        update_constitution: {0, 1},
        hard_fork_initiation: {0, 1},
        pp_network_group: {0, 1},
        pp_economic_group: {0, 1},
        pp_technical_group: {0, 1},
        pp_governance_group: {0, 1},
        treasury_withdrawal: {0, 1}
      }
    }

    st = %State{
      epoch: 10,
      era: :conway,
      pools: %{p1 => pool},
      accounts: %{cred => %{deposit: 2_000_000, rewards: 0, pool: p1, drep: nil}},
      pparams: pp,
      prev_pparams: pp,
      proposals: [
        %{
          id: {txid, 0},
          deposit: 100_000_000_000,
          return_account: ret_acct,
          action: {:no_confidence, nil},
          spo_votes: %{p1 => 1},
          drep_votes: %{},
          committee_votes: %{},
          expires_after: 20
        }
      ],
      snapshots: %{mark: mark_snap, set: empty_snap, go: empty_snap, fee: 0}
    }

    pulser = EpochBoundary.compute_drep_pulser(st, 11)
    assert pulser.ratify_state.enacted == []
  end

  test "Shelley PV2 unmet pledge emits 0-coin LeaderReward discarding MemberReward on same cred" do
    p_unmet = :binary.copy(<<0x01>>, 28)
    p_met = :binary.copy(<<0x02>>, 28)
    shared_cred = {0, :binary.copy(<<0x0A>>, 28)}
    owner_met = {0, :binary.copy(<<0x0B>>, 28)}

    pool_unmet = %{
      owners: [elem(shared_cred, 1)],
      pledge: 100_000_000_000_000,
      cost: 0,
      margin: {0, 1},
      reward_cred: shared_cred,
      deposit: 500_000_000
    }

    pool_met = %{
      owners: [elem(owner_met, 1)],
      pledge: 1_000_000,
      cost: 0,
      margin: {0, 1},
      reward_cred: owner_met,
      deposit: 500_000_000
    }

    pp_v2 = %PParams{
      protocol_version: {2, 0},
      d: {0, 1},
      rho: {3, 1000},
      tau: {2, 10},
      a0: {3, 10},
      n_opt: 500
    }

    del_unmet = {0, :binary.copy(<<0x0C>>, 28)}

    go_snap = %{
      stake: %{
        shared_cred => 50_000_000_000,
        owner_met => 50_000_000_000,
        del_unmet => 10_000_000
      },
      delegations: %{shared_cred => p_met, owner_met => p_met, del_unmet => p_unmet},
      pools: %{p_unmet => pool_unmet, p_met => pool_met}
    }

    st = %State{
      epoch: 10,
      treasury: 0,
      reserves: 14_000_000_000_000_000,
      blocks_prev: %{p_unmet => 10, p_met => 10},
      accounts: %{
        shared_cred => %{rewards: 0, deposit: 2_000_000, pool: p_met, drep: nil},
        owner_met => %{rewards: 0, deposit: 2_000_000, pool: p_met, drep: nil},
        del_unmet => %{rewards: 0, deposit: 2_000_000, pool: p_unmet, drep: nil}
      },
      pools: %{p_unmet => pool_unmet, p_met => pool_met},
      pparams: pp_v2,
      prev_pparams: pp_v2,
      snapshots: %{mark: go_snap, set: go_snap, go: go_snap, fee: 0}
    }

    ru = EpochBoundary.compute_reward_update(st)
    assert Enum.any?(ru.rs[shared_cred], &(&1 == {:leader, p_unmet, 0}))

    st_rupd = %{st | reward_update: ru}
    st_after = EpochBoundary.apply_new_epoch(st_rupd, 11)
    assert st_after.accounts[shared_cred].rewards == 0
  end

  test "Pre-Conway NEWEPOCH runs RUPD before MIR and enforces MIR solvency (NoMirTransfer)" do
    cred = {0, :binary.copy(<<0x44>>, 28)}
    empty_snap = %{stake: %{}, delegations: %{}, pools: %{}}
    pp = %PParams{protocol_version: {6, 0}, d: {0, 1}}

    st = %State{
      epoch: 5,
      reserves: 1_000,
      treasury: 100,
      accounts: %{cred => %{deposit: 2_000_000, rewards: 0, pool: nil, drep: nil}},
      inst_rewards: %{
        reserves: %{cred => 950},
        treasury: %{},
        delta_reserves: 0,
        delta_treasury: 0
      },
      reward_update: %{delta_t: 0, delta_r: -100, rs: %{}, delta_f: 0},
      pparams: pp,
      prev_pparams: pp,
      snapshots: %{mark: empty_snap, set: empty_snap, go: empty_snap, fee: 0}
    }

    st_next = EpochBoundary.apply_new_epoch(st, 6)
    assert st_next.reserves == 900
    assert st_next.accounts[cred].rewards == 0

    assert st_next.inst_rewards == %{
             reserves: %{},
             treasury: %{},
             delta_reserves: 0,
             delta_treasury: 0
           }
  end

  test "Pre-Conway PPUP rejects same PV and clears incompatible future_proposals; adopt_future_gen_delegs uses exact slot" do
    gk = :binary.copy(<<0x55>>, 28)

    pp_v8 = %PParams{
      protocol_version: {8, 0},
      max_tx_size: 16_384,
      max_block_header_size: 1_100,
      max_block_body_size: 65_536
    }

    st = %State{
      epoch: 5,
      update_quorum: 1,
      slots_per_epoch: 100,
      gen_delegs: %{gk => %{delegate: <<1::224>>, vrf: <<2::256>>}},
      future_gen_delegs: %{{50, gk} => %{delegate: <<3::224>>, vrf: <<4::256>>}},
      pparams: pp_v8,
      prev_pparams: pp_v8,
      ppup: %{
        proposals: %{gk => %{14 => {8, 1}}},
        future_proposals: %{gk => %{14 => {8, 1}}}
      }
    }

    assert {:error, "PVCannotFollowPPUP"} =
             Ledger.Rules.Ppup.apply_update(st, {%{gk => %{14 => {8, 0}}}, 5}, 10, %{})

    adopted = Ledger.Rules.Ppup.adopt_epoch_ppup(st)
    assert adopted.pparams.protocol_version == {8, 1}
    assert adopted.ppup.proposals == %{}

    st_before = EpochBoundary.adopt_future_gen_delegs(st, 49)
    assert st_before.gen_delegs[gk].delegate == <<1::224>>
    assert map_size(st_before.future_gen_delegs) == 1

    st_at = EpochBoundary.adopt_future_gen_delegs(st, 50)
    assert st_at.gen_delegs[gk].delegate == <<3::224>>
    assert st_at.future_gen_delegs == %{}
  end

  test "Certs gen_deleg checks future_gen_delegs and MIR enforces deadline, PV<5 negatives, and PV5..8 additive merge" do
    gk1 = <<1::224>>
    gk2 = <<2::224>>
    cred = {0, <<9::224>>}
    del_dup = <<55::224>>
    vrf_dup = <<66::256>>

    st =
      State.new(
        epoch: 4,
        slots_per_epoch: 100,
        reserves: 1_000_000,
        treasury: 200_000,
        accounts: %{cred => %{deposit: 2_000_000, rewards: 0, pool: nil, drep: nil}},
        pparams: %PParams{protocol_version: {6, 0}, d: {0, 1}},
        prev_pparams: %PParams{protocol_version: {6, 0}, d: {0, 1}},
        gen_delegs: %{
          gk1 => %{delegate: <<11::224>>, vrf: <<21::256>>},
          gk2 => %{delegate: <<12::224>>, vrf: <<22::256>>}
        },
        future_gen_delegs: %{{480, gk1} => %{delegate: del_dup, vrf: vrf_dup}}
      )

    assert {:error, "DuplicateGenesisDelegateDELEG"} =
             Certs.apply_certs(st, [{:gen_deleg, gk2, del_dup, <<77::256>>}], %{slot: 420})

    assert {:error, "DuplicateGenesisVRFDELEG"} =
             Certs.apply_certs(st, [{:gen_deleg, gk2, <<78::224>>, vrf_dup}], %{slot: 420})

    assert {:error, "MIRCertificateTooLateinEpochDELEG"} =
             Certs.apply_certs(
               st,
               [{:mir, :reserves, {:stake_creds, [{cred, 100}]}}],
               %{slot: 480, stability_window: 20}
             )

    assert {:error, "MIRNegativesNotCurrentlyAllowed"} =
             Certs.apply_certs(
               %{st | pparams: %PParams{protocol_version: {4, 0}}},
               [{:mir, :reserves, {:stake_creds, [{cred, -10}]}}],
               %{slot: 420}
             )

    assert {:ok, s_add, []} =
             Certs.apply_certs(
               st,
               [
                 {:mir, :reserves, {:stake_creds, [{cred, 100}]}},
                 {:mir, :reserves, {:stake_creds, [{cred, 50}]}}
               ],
               %{slot: 420, stability_window: 20}
             )

    assert s_add.inst_rewards.reserves[cred] == 150

    assert {:error, "MIRProducesNegativeUpdate"} =
             Certs.apply_certs(
               s_add,
               [{:mir, :reserves, {:stake_creds, [{cred, -200}]}}],
               %{slot: 420, stability_window: 20}
             )
  end

  test "Alonzo/Babbage deduplicates identical script-witnessed certificates to first index" do
    {:ok, dummy_flat} =
      Plutus.Flat.encode({:program, {1, 0, 0}, {:lam, {:lam, {:con, :unit, :unit}}}})

    v2_cbor = Cbor.encode({:bytes, dummy_flat})
    sh = Crypto.blake2b_224(<<2>> <> v2_cbor)
    cred = {1, sh}
    pool = :binary.copy(<<0x77>>, 28)
    seed = :binary.copy(<<0x11>>, 32)
    {:ok, pub} = Crypto.ed25519_derive_public(seed)
    pkh = Crypto.blake2b_224(pub)

    cert = {:deleg_pool, cred, pool}

    redeemers = %{
      format: :array,
      entries: [
        %{
          tag: 2,
          index: 0,
          data: %{value: {:int, 0}, raw: <<0>>},
          ex_units: {1_000_000, 100_000_000}
        }
      ]
    }

    tx_in = {:binary.copy(<<0xAA>>, 32), 0}
    coll_in = {:binary.copy(<<0xBB>>, 32), 0}
    addr = <<6::4, 0::4, pkh::binary-size(28)>>

    out_cbor =
      Cbor.encode({:map, [{{:uint, 0}, {:bytes, addr}}, {{:uint, 1}, {:uint, 1_800_000}}]})

    out_norm = %{
      address_info: %{
        type: :enterprise,
        network_id: 0,
        payment_cred: {0, pkh},
        stake_cred: nil,
        raw: addr,
        byron_attrs_size: 0
      },
      address: addr,
      value: %{coin: 1_800_000, multiasset: %{}},
      value_raw: Cbor.encode({:uint, 1_800_000}),
      datum: nil,
      script_ref: nil,
      raw: out_cbor
    }

    redeemers_raw =
      Cbor.encode(
        {:array,
         [
           {:array,
            [
              {:uint, 2},
              {:uint, 0},
              {:uint, 0},
              {:array, [{:uint, 1_000_000}, {:uint, 100_000_000}]}
            ]}
         ]}
      )

    pp_v8 = %PParams{
      protocol_version: {8, 0},
      cost_models: %{v2: List.duplicate(1, 175)},
      max_tx_ex_units: %{mem: 10_000_000, steps: 10_000_000_000}
    }

    {:ok, sdh} = Ledger.ScriptIntegrity.compute(redeemers_raw, nil, [:v2], pp_v8)
    tx_id = Crypto.blake2b_256(<<"dup_cert">>)
    {:ok, sig} = Crypto.ed25519_sign(seed, tx_id)

    tx = %{
      tx_id: tx_id,
      raw: :binary.copy(<<0>>, 200),
      aux_raw: nil,
      is_valid: true,
      body: %{
        raw: :binary.copy(<<0>>, 100),
        inputs: [tx_in],
        outputs: [out_cbor],
        outputs_norm: [out_norm],
        fee: 10_000_000,
        ttl: nil,
        certs: [cert, cert],
        withdrawals: nil,
        aux_data_hash: nil,
        validity_start: nil,
        mint: nil,
        script_data_hash: sdh,
        collateral: [coll_in],
        required_signers: nil,
        network_id: nil,
        collateral_return: nil,
        collateral_return_norm: nil,
        total_collateral: nil,
        reference_inputs: [],
        voting_procedures: nil,
        proposal_procedures: nil,
        current_treasury: nil,
        donation: nil
      },
      witness_set: %{
        raw: :binary.copy(<<0>>, 100),
        vkeys: [{pub, sig}],
        native_scripts: [],
        bootstrap_witnesses: [],
        plutus_v1: [],
        plutus_v2: [v2_cbor],
        plutus_v3: [],
        plutus_v4: [],
        plutus_data: [],
        datums_raw: nil,
        redeemers: redeemers,
        redeemers_raw: redeemers_raw
      },
      auxiliary_data: nil
    }

    st = %State{
      era: :babbage,
      epoch: 10,
      network_id: 0,
      pparams: pp_v8,
      prev_pparams: pp_v8,
      utxo: %{
        tx_in => %{out_norm | value: %{coin: 11_800_000, multiasset: %{}}},
        coll_in => %{out_norm | value: %{coin: 20_000_000, multiasset: %{}}}
      }
    }

    assert {:ok, _} = Utxow.validate_and_apply(tx, st, %{slot: 10}, %{skip_phase2: true})

    pp_v9 = %{pp_v8 | protocol_version: {9, 0}}

    assert {:error, "MissingRedeemers"} =
             Utxow.validate_and_apply(
               tx,
               %{st | era: :conway, pparams: pp_v9, prev_pparams: pp_v9},
               %{slot: 10},
               %{skip_phase2: true}
             )
  end
end
