defmodule Ledger.GovernanceTest do
  use ExUnit.Case, async: true

  alias Ledger.{EpochBoundary, PParams, State}
  alias Ledger.Rules.Certs

  defp full_pparams(overrides \\ %{}) do
    base = %PParams{
      protocol_version: {10, 0},
      committee_min_size: 2,
      committee_max_term_length: 146,
      pool_voting_thresholds: %{
        motion_no_confidence: {51, 100},
        committee_normal: {51, 100},
        committee_no_confidence: {60, 100},
        hard_fork_initiation: {51, 100},
        security_voting_threshold: {51, 100}
      },
      drep_voting_thresholds: %{
        motion_no_confidence: {67, 100},
        committee_normal: {67, 100},
        committee_no_confidence: {60, 100},
        update_constitution: {75, 100},
        hard_fork_initiation: {60, 100},
        pp_network_group: {67, 100},
        pp_economic_group: {67, 100},
        pp_technical_group: {67, 100},
        pp_governance_group: {75, 100},
        treasury_withdrawal: {67, 100}
      }
    }

    Map.merge(base, overrides)
  end

  defp gaid(byte, idx \\ 0), do: {:binary.copy(<<byte>>, 32), idx}

  defp mk_prop(id, action, opts) do
    %{
      id: id,
      action: action,
      deposit: Keyword.get(opts, :deposit, 1_000),
      return_account:
        Keyword.get(opts, :return_account, <<0xE0, :binary.copy(<<1>>, 28)::binary>>),
      anchor: {"", <<0::256>>},
      proposed_in: Keyword.get(opts, :proposed_in, 100),
      expires_after: Keyword.get(opts, :expires_after, 106),
      committee_votes: Keyword.get(opts, :cc, %{}),
      drep_votes: Keyword.get(opts, :drep, %{}),
      spo_votes: Keyword.get(opts, :spo, %{})
    }
  end

  defp base_gov_state(overrides) do
    c1 = {0, :binary.copy(<<0x11>>, 28)}
    c2 = {0, :binary.copy(<<0x22>>, 28)}
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    a1 = {0, :binary.copy(<<0x01>>, 28)}
    p1 = :binary.copy(<<0x51>>, 28)

    pool1 = %{
      id: p1,
      vrf: :binary.copy(<<0x81>>, 32),
      pledge: 0,
      cost: 340_000_000,
      margin: {1, 100},
      reward_cred: a1,
      owners: [],
      deposit: 500_000_000
    }

    base = %State{
      epoch: 100,
      network_id: 0,
      treasury: 10_000,
      deposited: 1_000,
      stake_distr: %{a1 => 1_000},
      accounts: %{
        a1 => %{deposit: 2_000_000, rewards: 0, pool: p1, drep: {:key_hash, elem(d1, 1)}}
      },
      pools: %{p1 => pool1},
      dreps: %{d1 => %{deposit: 500_000_000, expiry: 120, anchor: nil, delegs: MapSet.new([a1])}},
      committee_present: true,
      committee_members: %{c1 => 200, c2 => 200},
      committee_quorum: {1, 2},
      committee_state: %{c1 => {:authorized, h1}, c2 => {:authorized, h2}},
      pparams: full_pparams(),
      prev_pparams: full_pparams()
    }

    Map.merge(base, overrides)
  end

  test "B3: 1-epoch pulser delay enacts epoch-100 proposal at 101->102, not 100->101" do
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}

    prop =
      mk_prop(gaid(1), {:parameter_change, nil, [{8, 777}], nil},
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1}
      )

    st100 = base_gov_state(%{proposals: [prop]})
    st101 = EpochBoundary.apply_new_epoch(st100, 101)
    assert st101.pparams.n_opt == 500
    assert length(st101.proposals) == 1

    st102 = EpochBoundary.apply_new_epoch(st101, 102)
    assert st102.pparams.n_opt == 777
    assert st102.prev_pparams.n_opt == 500
    assert st102.proposals == []
  end

  test "B4: ParameterChange uses exact SecurityGroup and max across all 4 DRep parameter groups" do
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    d2 = {0, :binary.copy(<<0xD2>>, 28)}
    a1 = {0, :binary.copy(<<0x01>>, 28)}
    a2 = {0, :binary.copy(<<0x02>>, 28)}
    p1 = :binary.copy(<<0x51>>, 28)

    prop_sec =
      mk_prop(gaid(1), {:parameter_change, nil, [{17, 9_999}], nil},
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1},
        spo: %{}
      )

    st_sec = base_gov_state(%{proposals: [prop_sec]})

    st_sec_102 =
      st_sec |> EpochBoundary.apply_new_epoch(101) |> EpochBoundary.apply_new_epoch(102)

    assert st_sec_102.pparams.coins_per_utxo_byte == 4_310

    prop_sec_spo = %{prop_sec | spo_votes: %{p1 => 1}}

    st_sec_yes =
      base_gov_state(%{proposals: [prop_sec_spo]})
      |> EpochBoundary.apply_new_epoch(101)
      |> EpochBoundary.apply_new_epoch(102)

    assert st_sec_yes.pparams.coins_per_utxo_byte == 9_999

    prop_gov =
      mk_prop(gaid(2), {:parameter_change, nil, [{29, 10}], nil},
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1, d2 => 0},
        deposit: 0
      )

    st_gov =
      base_gov_state(%{
        proposals: [prop_gov],
        stake_distr: %{a1 => 699, a2 => 301},
        accounts: %{
          a1 => %{deposit: 2_000_000, rewards: 0, pool: p1, drep: {:key_hash, elem(d1, 1)}},
          a2 => %{deposit: 2_000_000, rewards: 0, pool: p1, drep: {:key_hash, elem(d2, 1)}}
        },
        dreps: %{
          d1 => %{deposit: 500_000_000, expiry: 120, anchor: nil, delegs: MapSet.new([a1])},
          d2 => %{deposit: 500_000_000, expiry: 120, anchor: nil, delegs: MapSet.new([a2])}
        }
      })

    st_gov_102 =
      st_gov |> EpochBoundary.apply_new_epoch(101) |> EpochBoundary.apply_new_epoch(102)

    assert st_gov_102.pparams.gov_action_lifetime == 6
  end

  test "B5: enacting ParameterChange with list-form keys 18, 25, and 26 succeeds" do
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}

    ppu = [
      {18, [{2, [10, 20, 30]}]},
      {25, [{1, 2}, {1, 2}, {3, 5}, {1, 2}, {1, 2}]},
      {26, [{1, 2}, {1, 2}, {3, 5}, {3, 4}, {3, 5}, {2, 3}, {2, 3}, {2, 3}, {3, 4}, {2, 3}]}
    ]

    prop =
      mk_prop(gaid(5), {:parameter_change, nil, ppu, nil},
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1}
      )

    st102 =
      base_gov_state(%{proposals: [prop]})
      |> EpochBoundary.apply_new_epoch(101)
      |> EpochBoundary.apply_new_epoch(102)

    assert st102.pparams.cost_models.v3 == [10, 20, 30]
    assert st102.pparams.pool_voting_thresholds.committee_no_confidence == {3, 5}
    assert st102.pparams.drep_voting_thresholds.update_constitution == {3, 4}
  end

  test "B6: epoch boundary does not bump DRep expiries and increments dormant only when no active proposals" do
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    st = base_gov_state(%{drep_dormant_epochs: 3, proposals: []})
    st101 = EpochBoundary.apply_new_epoch(st, 101)
    assert st101.dreps[d1].expiry == 120
    assert st101.drep_dormant_epochs == 4
  end

  test "B8: pending child proposal survives when parent is pending and when parent is enacted" do
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    a1 = {0, :binary.copy(<<0x01>>, 28)}

    p1 = mk_prop(gaid(1), {:parameter_change, nil, [{8, 501}], nil}, deposit: 1_000)
    p2 = mk_prop(gaid(2), {:parameter_change, gaid(1), [{8, 502}], nil}, deposit: 1_000)

    st100 = base_gov_state(%{proposals: [p1, p2], deposited: 2_000})
    st101 = EpochBoundary.apply_new_epoch(st100, 101)
    st102 = EpochBoundary.apply_new_epoch(st101, 102)
    assert Enum.map(st102.proposals, & &1.id) == [gaid(1), gaid(2)]
    assert st102.accounts[a1].rewards == 0

    p1_yes = %{p1 | committee_votes: %{h1 => 1, h2 => 1}, drep_votes: %{d1 => 1}}

    st_en =
      base_gov_state(%{proposals: [p1_yes, p2], deposited: 2_000})
      |> EpochBoundary.apply_new_epoch(101)
      |> EpochBoundary.apply_new_epoch(102)

    assert Enum.map(st_en.proposals, & &1.id) == [gaid(2)]
    assert st_en.proposals_roots.protocol_parameters == gaid(1)
    assert st_en.accounts[a1].rewards == 1_000
  end

  test "B9: SPO default votes handle AlwaysAbstain, AlwaysNoConfidence, HardFork, and PV9 bootstrap" do
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    a1 = {0, :binary.copy(<<0x01>>, 28)}
    a2 = {0, :binary.copy(<<0x02>>, 28)}
    p1 = :binary.copy(<<0x51>>, 28)
    p2 = :binary.copy(<<0x52>>, 28)

    pool1 = %{
      id: p1,
      vrf: :binary.copy(<<1>>, 32),
      pledge: 0,
      cost: 0,
      margin: {0, 1},
      reward_cred: a1,
      owners: [],
      deposit: 0
    }

    pool2 = %{
      id: p2,
      vrf: :binary.copy(<<2>>, 32),
      pledge: 0,
      cost: 0,
      margin: {0, 1},
      reward_cred: a2,
      owners: [],
      deposit: 0
    }

    prop_nc =
      mk_prop(gaid(1), {:no_confidence, nil},
        drep: %{d1 => 1},
        spo: %{p2 => 1},
        deposit: 0
      )

    st_abstain =
      base_gov_state(%{
        proposals: [prop_nc],
        stake_distr: %{a1 => 600, a2 => 400},
        pools: %{p1 => pool1, p2 => pool2},
        accounts: %{
          a1 => %{deposit: 0, rewards: 0, pool: p1, drep: :always_abstain},
          a2 => %{deposit: 0, rewards: 0, pool: p2, drep: {:key_hash, elem(d1, 1)}}
        }
      })

    st_abstain_102 =
      st_abstain |> EpochBoundary.apply_new_epoch(101) |> EpochBoundary.apply_new_epoch(102)

    assert st_abstain_102.committee_present == false

    prop_hf =
      mk_prop(gaid(2), {:hard_fork, nil, {11, 0}},
        cc: %{{0, :binary.copy(<<0xA1>>, 28)} => 1, {0, :binary.copy(<<0xA2>>, 28)} => 1},
        drep: %{d1 => 1},
        spo: %{p2 => 1},
        deposit: 0
      )

    st_hf = %{st_abstain | proposals: [prop_hf]}
    st_hf_102 = st_hf |> EpochBoundary.apply_new_epoch(101) |> EpochBoundary.apply_new_epoch(102)
    assert st_hf_102.pparams.protocol_version == {10, 0}
  end

  test "B10: committee members without hot key do not count toward min_size and abstain" do
    c1 = {0, :binary.copy(<<0x11>>, 28)}
    c2 = {0, :binary.copy(<<0x22>>, 28)}
    c3 = {0, :binary.copy(<<0x33>>, 28)}
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}

    prop =
      mk_prop(gaid(1), {:parameter_change, nil, [{8, 600}], nil},
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1}
      )

    st_min3 =
      base_gov_state(%{
        proposals: [prop],
        committee_members: %{c1 => 200, c2 => 200, c3 => 200},
        committee_state: %{c1 => {:authorized, h1}, c2 => {:authorized, h2}},
        committee_quorum: {3, 4},
        pparams: full_pparams(%{committee_min_size: 3})
      })

    st_min3_102 =
      st_min3 |> EpochBoundary.apply_new_epoch(101) |> EpochBoundary.apply_new_epoch(102)

    assert st_min3_102.pparams.n_opt == 500

    st_min2 = %{st_min3 | pparams: full_pparams(%{committee_min_size: 2})}

    st_min2_102 =
      st_min2 |> EpochBoundary.apply_new_epoch(101) |> EpochBoundary.apply_new_epoch(102)

    assert st_min2_102.pparams.n_opt == 600
  end

  test "M7: HARDFORK PV9->PV10 drops dangling DReps and PV10->PV11 populates VRF hashes" do
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    d_ghost = {0, :binary.copy(<<0xEE>>, 28)}
    a1 = {0, :binary.copy(<<0x01>>, 28)}
    a2 = {0, :binary.copy(<<0x02>>, 28)}
    p1 = :binary.copy(<<0x51>>, 28)

    hf10 =
      mk_prop(gaid(10), {:hard_fork, nil, {10, 0}},
        cc: %{h1 => 1, h2 => 1},
        spo: %{p1 => 1}
      )

    st9 =
      base_gov_state(%{
        proposals: [hf10],
        pparams: full_pparams(%{protocol_version: {9, 0}}),
        prev_pparams: full_pparams(%{protocol_version: {9, 0}}),
        accounts: %{
          a1 => %{deposit: 2_000_000, rewards: 0, pool: p1, drep: {:key_hash, elem(d1, 1)}},
          a2 => %{deposit: 2_000_000, rewards: 0, pool: p1, drep: {:key_hash, elem(d_ghost, 1)}}
        }
      })

    st10 = st9 |> EpochBoundary.apply_new_epoch(101) |> EpochBoundary.apply_new_epoch(102)
    assert st10.pparams.protocol_version == {10, 0}
    assert st10.accounts[a2].drep == nil
    assert MapSet.member?(st10.dreps[d1].delegs, a1)

    hf11 =
      mk_prop(gaid(11), {:hard_fork, gaid(10), {11, 0}},
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1},
        spo: %{p1 => 1}
      )

    st11 =
      %{st10 | proposals: [hf11], vrf_key_hashes: %{}}
      |> EpochBoundary.apply_new_epoch(103)
      |> EpochBoundary.apply_new_epoch(104)

    assert st11.pparams.protocol_version == {11, 0}
    assert st11.vrf_key_hashes[:binary.copy(<<0x81>>, 32)] == 1
  end

  test "M10, M11, M12, M13, M14, M15, M16, M19 & m9: full ratification and POOLREAP edge cases" do
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    a1 = {0, :binary.copy(<<0x01>>, 28)}
    p1 = :binary.copy(<<0x51>>, 28)
    unreg_acct = <<0xE0, :binary.copy(<<0x99>>, 28)::binary>>
    reg_acct = <<0xE0, elem(a1, 1)::binary>>

    w1 =
      mk_prop(gaid(1), {:treasury_withdrawals, [{unreg_acct, 1_000}], nil},
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1},
        deposit: 0
      )

    w2 =
      mk_prop(gaid(2), {:treasury_withdrawals, [{reg_acct, 600}], nil},
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1},
        deposit: 0
      )

    st_m11 =
      base_gov_state(%{treasury: 1_000, deposited: 0, proposals: [w1, w2]})
      |> EpochBoundary.apply_new_epoch(101)
      |> EpochBoundary.apply_new_epoch(102)

    assert st_m11.treasury == 1_000
    assert Enum.map(st_m11.proposals, & &1.id) == [gaid(2)]
    assert st_m11.accounts[a1].rewards == 0

    nc_m12 =
      mk_prop(gaid(3), {:no_confidence, nil},
        deposit: 1_000_000,
        return_account: reg_acct,
        drep: %{d1 => 0},
        spo: %{p1 => 1}
      )

    st_m12 =
      base_gov_state(%{
        proposals: [nc_m12],
        stake_distr: %{},
        deposited: 1_000_000,
        accounts: %{a1 => %{deposit: 0, rewards: 0, pool: p1, drep: {:key_hash, elem(d1, 1)}}}
      })
      |> EpochBoundary.apply_new_epoch(101)
      |> EpochBoundary.apply_new_epoch(102)

    assert st_m12.committee_present == true

    bad_term =
      mk_prop(
        gaid(4),
        {:update_committee, nil, [], [{{0, :binary.copy(<<0x77>>, 28)}, 300}], {1, 2}},
        drep: %{d1 => 1},
        spo: %{p1 => 1}
      )

    st_m13 =
      base_gov_state(%{proposals: [bad_term]})
      |> EpochBoundary.apply_new_epoch(101)
      |> EpochBoundary.apply_new_epoch(102)

    assert st_m13.proposals != []

    nc_enact = mk_prop(gaid(6), {:no_confidence, nil}, drep: %{d1 => 1}, spo: %{p1 => 1})

    st_nc =
      base_gov_state(%{proposals: [nc_enact]})
      |> EpochBoundary.apply_new_epoch(101)
      |> EpochBoundary.apply_new_epoch(102)

    assert st_nc.committee_present == false
    assert st_nc.committee_state == %{}

    uc_prop =
      mk_prop(
        gaid(7),
        {:update_committee, gaid(6), [], [{{0, :binary.copy(<<0x77>>, 28)}, 200}], {1, 2}},
        drep: %{d1 => 1},
        spo: %{p1 => 1}
      )

    st_uc =
      %{
        st_nc
        | proposals: [uc_prop],
          deposited: 1_000,
          pparams:
            full_pparams(%{
              drep_voting_thresholds:
                Map.put(full_pparams().drep_voting_thresholds, :committee_no_confidence, {0, 1}),
              pool_voting_thresholds:
                Map.put(full_pparams().pool_voting_thresholds, :committee_no_confidence, {0, 1})
            }),
          stake_distr: %{}
      }
      |> EpochBoundary.apply_new_epoch(103)
      |> EpochBoundary.apply_new_epoch(104)

    assert st_uc.committee_present == true
    assert Map.has_key?(st_uc.committee_members, {0, :binary.copy(<<0x77>>, 28)})

    assert_raise ArgumentError, fn ->
      PParams.from_json(%{
        "stake_pool_voting_thresholds" => %{
          "bogus_threshold" => %{"numerator" => 1, "denominator" => 2}
        }
      })
    end

    ghost_pool = :binary.copy(<<0xFE>>, 28)

    st_reap =
      base_gov_state(%{
        future_pools: %{ghost_pool => %{id: ghost_pool, vrf: :binary.copy(<<9>>, 32)}},
        retiring: %{p1 => 100}
      })

    reaped = EpochBoundary.pool_reap(st_reap, 101)
    refute Map.has_key?(reaped.pools, ghost_pool)
    assert Map.has_key?(reaped.pools, p1)

    drep_st = base_gov_state(%{pparams: full_pparams(%{protocol_version: {9, 0}})})
    d2 = {0, :binary.copy(<<0xD2>>, 28)}

    drep_st =
      put_in(drep_st.dreps[d2], %{
        deposit: 500_000_000,
        expiry: 120,
        anchor: nil,
        delegs: MapSet.new()
      })

    {:ok, drep_st2, _} = Certs.apply_certs(drep_st, [{:deleg_drep, a1, {:key_hash, elem(d2, 1)}}])
    assert MapSet.member?(drep_st2.dreps[d1].delegs, a1)
    assert MapSet.member?(drep_st2.dreps[d2].delegs, a1)
  end

  test "PParams preserves unknown Word8 cost models across updates and bootstrap_address_root matches spec prefix" do
    pp = PParams.apply_update(%PParams{}, %{18 => %{0 => [1, 2], 3 => [9, 8], 7 => [42]}})
    assert pp.cost_models == %{v1: [1, 2]}
    assert pp.unknown_cost_models == %{3 => [9, 8], 7 => [42]}

    pp2 = PParams.apply_update(pp, %{18 => %{2 => [3, 4], 3 => [99]}})
    assert pp2.cost_models == %{v1: [1, 2], v3: [3, 4]}
    assert pp2.unknown_cost_models == %{3 => [99], 7 => [42]}

    vkey = :binary.copy(<<0xAA>>, 32)
    cc = :binary.copy(<<0xBB>>, 32)
    attrs_raw = Cbor.encode({:map, [{{:uint, 2}, {:bytes, <<0x1A, 0, 0, 0, 2>>}}]})

    expected =
      (<<0x83, 0x00, 0x82, 0x00, 0x58, 0x40>> <> vkey <> cc <> attrs_raw)
      |> Crypto.sha3_256()
      |> Crypto.blake2b_224()

    assert Ledger.TxDecoder.bootstrap_address_root(vkey, cc, attrs_raw) == expected
  end

  test "Dijkstra hardfork enacts gov deposit refund before SNAP so mark and next set include it" do
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    a1 = {0, :binary.copy(<<0x01>>, 28)}
    p1 = :binary.copy(<<0x51>>, 28)
    gov_dep = 100_000_000_000

    prop =
      mk_prop(gaid(40), {:hard_fork, nil, {12, 0}},
        deposit: gov_dep,
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1},
        spo: %{p1 => 1}
      )

    st100 =
      base_gov_state(%{
        pparams: full_pparams(%{protocol_version: {11, 2}}),
        prev_pparams: full_pparams(%{protocol_version: {11, 2}}),
        deposited: gov_dep,
        proposals: [prop]
      })

    st101 = EpochBoundary.apply_new_epoch(st100, 101)
    assert st101.era == :conway
    assert st101.snapshots.mark.stake[a1] == 1_000

    st102 = EpochBoundary.apply_new_epoch(st101, 102)
    assert st102.era == :dijkstra
    assert st102.pparams.protocol_version == {12, 0}
    assert st102.accounts[a1].rewards == gov_dep
    assert st102.snapshots.mark.stake[a1] == 1_000 + gov_dep

    st103 = EpochBoundary.apply_new_epoch(st102, 103)
    assert st103.snapshots.set.stake[a1] == 1_000 + gov_dep
  end

  test "Dijkstra epoch order runs POOLREAP then SNAP then POOLUPDATE" do
    a1 = {0, :binary.copy(<<0x01>>, 28)}
    a2 = {0, :binary.copy(<<0x02>>, 28)}
    p1 = :binary.copy(<<0x51>>, 28)
    p2 = :binary.copy(<<0x52>>, 28)
    old_vrf1 = :binary.copy(<<0x81>>, 32)
    new_vrf1 = :binary.copy(<<0x82>>, 32)
    vrf2 = :binary.copy(<<0x83>>, 32)
    bls2 = {:binary.copy(<<0x91>>, 48), :binary.copy(<<0x92>>, 96)}
    pool2_dep = 500_000_000

    pool2 = %{
      id: p2,
      vrf: vrf2,
      pledge: 0,
      cost: 340_000_000,
      margin: {1, 100},
      reward_cred: a2,
      owners: [],
      deposit: pool2_dep
    }

    st_base =
      base_gov_state(%{era: :dijkstra, pparams: full_pparams(%{protocol_version: {12, 0}})})

    pool1_updated = %{st_base.pools[p1] | cost: 999_000_000, vrf: new_vrf1}

    st = %{
      st_base
      | prev_pparams: full_pparams(%{protocol_version: {12, 0}}),
        deposited: pool2_dep,
        stake_distr: %{a1 => 1_000, a2 => 2_000},
        accounts:
          Map.put(
            st_base.accounts,
            a2,
            %{deposit: 2_000_000, rewards: 0, pool: p2, drep: nil}
          ),
        pools: Map.put(st_base.pools, p2, pool2),
        future_pools: %{p1 => pool1_updated},
        retiring: %{p2 => 101},
        vrf_key_hashes: %{old_vrf1 => 1, new_vrf1 => 1, vrf2 => 1},
        pool_bls_keys: %{p2 => bls2}
    }

    st101 = EpochBoundary.apply_new_epoch(st, 101)

    refute Map.has_key?(st101.snapshots.mark.pools, p2)
    refute Map.has_key?(st101.pools, p2)
    refute Map.has_key?(st101.pool_bls_keys, p2)
    assert st101.accounts[a2].pool == nil
    assert st101.accounts[a2].rewards == pool2_dep

    assert st101.snapshots.mark.pools[p1].cost == 340_000_000
    assert st101.snapshots.mark.pools[p1].vrf == old_vrf1
    assert st101.pools[p1].cost == 999_000_000
    assert st101.pools[p1].vrf == new_vrf1
    assert st101.future_pools == %{}
    refute Map.has_key?(st101.vrf_key_hashes, old_vrf1)
    refute Map.has_key?(st101.vrf_key_hashes, vrf2)
    assert st101.vrf_key_hashes[new_vrf1] == 1
  end

  test "Pre-Dijkstra Conway hardfork keeps SNAP before proposal deposit refund" do
    h1 = {0, :binary.copy(<<0xA1>>, 28)}
    h2 = {0, :binary.copy(<<0xA2>>, 28)}
    d1 = {0, :binary.copy(<<0xD1>>, 28)}
    a1 = {0, :binary.copy(<<0x01>>, 28)}
    p1 = :binary.copy(<<0x51>>, 28)
    gov_dep = 100_000_000_000

    prop =
      mk_prop(gaid(41), {:hard_fork, nil, {11, 0}},
        deposit: gov_dep,
        cc: %{h1 => 1, h2 => 1},
        drep: %{d1 => 1},
        spo: %{p1 => 1}
      )

    st100 =
      base_gov_state(%{
        pparams: full_pparams(%{protocol_version: {10, 0}}),
        prev_pparams: full_pparams(%{protocol_version: {10, 0}}),
        deposited: gov_dep,
        proposals: [prop]
      })

    st101 = EpochBoundary.apply_new_epoch(st100, 101)
    st102 = EpochBoundary.apply_new_epoch(st101, 102)
    assert st102.pparams.protocol_version == {11, 0}
    assert st102.accounts[a1].rewards == gov_dep
    assert st102.snapshots.mark.stake[a1] == 1_000
  end
end
