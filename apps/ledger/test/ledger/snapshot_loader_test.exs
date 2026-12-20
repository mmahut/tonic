defmodule Ledger.SnapshotLoaderTest do
  use ExUnit.Case, async: true

  alias Ledger.SnapshotLoader

  defp encode_rat({n, d}), do: {:tag, 30, {:array, [{:uint, n}, {:uint, d}]}}

  defp encode_pparams_cbor do
    rat0 = encode_rat({1, 2})

    {:array,
     [
       {:uint, 44},
       {:uint, 155_381},
       {:uint, 90_112},
       {:uint, 16_384},
       {:uint, 1_100},
       {:uint, 2_000_000},
       {:uint, 500_000_000},
       {:uint, 18},
       {:uint, 500},
       encode_rat({3, 10}),
       encode_rat({3, 1_000}),
       encode_rat({1, 5}),
       {:array, [{:uint, 10}, {:uint, 0}]},
       {:uint, 170_000_000},
       {:uint, 4_310},
       {:map, []},
       {:array, [rat0, rat0]},
       {:array, [{:uint, 14_000_000}, {:uint, 10_000_000_000}]},
       {:array, [{:uint, 62_000_000}, {:uint, 20_000_000_000}]},
       {:uint, 5_000},
       {:uint, 150},
       {:uint, 3},
       {:array, [rat0, rat0, rat0, rat0, rat0]},
       {:array, [rat0, rat0, rat0, rat0, rat0, rat0, rat0, rat0, rat0, rat0]},
       {:uint, 0},
       {:uint, 100},
       {:uint, 6},
       {:uint, 100_000_000_000},
       {:uint, 500_000_000},
       {:uint, 20},
       encode_rat({15, 1})
     ]}
  end

  defp encode_snapshot(pools_entries, :conway) do
    pp = encode_pparams_cbor()
    empty_snap = {:array, [{:map, []}, {:map, []}]}
    snaps = {:array, [empty_snap, empty_snap, empty_snap, {:uint, 0}]}
    vstate = {:array, [{:map, []}, {:map, []}, {:uint, 0}]}
    pstate = {:array, [{:map, []}, {:map, pools_entries}, {:map, []}, {:map, []}]}
    dstate = {:array, [{:map, []}, {:map, []}, {:map, []}, {:map, []}]}
    cert = {:array, [vstate, pstate, dstate]}

    gov =
      {:array,
       [
         {:array,
          [{:array, [{:array, []}, {:array, []}, {:array, []}, {:array, []}]}, {:array, []}]},
         {:array, []},
         {:array, [{:array, [{:text, ""}, {:bytes, :binary.copy(<<0>>, 32)}]}, {:simple, 22}]},
         pp,
         pp
       ]}

    utxo_st = {:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}, gov, {:map, []}, {:uint, 0}]}
    es = {:array, [{:array, [{:uint, 0}, {:uint, 0}]}, {:array, [cert, utxo_st]}, snaps]}
    nes = {:array, [{:uint, 674}, {:map, []}, {:map, []}, es, {:array, []}]}

    tip =
      {:array,
       [{:array, [{:uint, 205_804_796}, {:uint, 14_333_800}, {:bytes, :binary.copy(<<1>>, 32)}]}]}

    era_wrap = {:array, [{:uint, 0}, {:array, [tip, nes]}]}

    past =
      {:array,
       [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, {:array, [{:uint, 0}, {:array, []}]}]}

    telescope =
      List.duplicate(past, 6) ++
        [{:array, [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, era_wrap]}]

    ls = {:array, [{:array, telescope}]}
    Cbor.encode({:array, [{:uint, 2}, ls]})
  end

  defp encode_snapshot(pools_entries, :dijkstra) do
    pp = encode_pparams_cbor()
    empty_snap = {:array, [{:array, [{:map, []}, {:map, []}]}]}
    set_snap = {:array, [{:array, [{:map, []}, {:map, []}]}, {:array, []}]}
    snaps = {:array, [empty_snap, set_snap, empty_snap, {:uint, 0}]}
    vstate = {:array, [{:map, []}, {:map, []}, {:uint, 0}]}
    pstate = {:array, [{:map, []}, {:map, pools_entries}, {:map, []}, {:map, []}]}
    dstate = {:array, [{:map, []}, {:map, []}, {:map, []}, {:map, []}]}
    cert = {:array, [vstate, pstate, dstate]}

    gov =
      {:array,
       [
         {:array,
          [{:array, [{:array, []}, {:array, []}, {:array, []}, {:array, []}]}, {:array, []}]},
         {:array, []},
         {:array, [{:array, [{:text, ""}, {:bytes, :binary.copy(<<0>>, 32)}]}, {:simple, 22}]},
         pp,
         pp
       ]}

    utxo_st = {:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}, gov, {:map, []}, {:uint, 0}]}
    es = {:array, [{:array, [{:uint, 0}, {:uint, 0}]}, {:array, [cert, utxo_st]}, snaps]}
    nes = {:array, [{:uint, 0}, {:uint, 50}, {:map, []}, {:map, []}, es, {:array, []}]}

    tip =
      {:array,
       [{:array, [{:uint, 1_088_634}, {:uint, 51_000}, {:bytes, :binary.copy(<<2>>, 32)}]}]}

    era_wrap = {:array, [{:uint, 0}, {:array, [tip, nes]}]}

    past =
      {:array,
       [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, {:array, [{:uint, 0}, {:array, []}]}]}

    telescope =
      List.duplicate(past, 7) ++
        [{:array, [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, era_wrap]}]

    ls = {:array, [{:array, telescope}]}
    Cbor.encode({:array, [{:uint, 2}, ls]})
  end

  defp write_snapshot_dir(state_bin) do
    dir = Path.join(System.tmp_dir!(), "tonic-snap-loader-#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    File.write!(Path.join(dir, "state"), state_bin)
    File.write!(Path.join(dir, "tables"), <<>>)
    dir
  end

  test "loads 10-field Conway StakePoolState without misaligning margin as cost" do
    pid = :binary.copy(<<0xAA>>, 28)
    vrf = :binary.copy(<<0xBB>>, 32)
    cred_hash = :binary.copy(<<0xCC>>, 28)
    reward_cred = {:array, [{:uint, 0}, {:bytes, cred_hash}]}
    owners = {:tag, 258, {:array, [{:bytes, cred_hash}]}}
    delegators = {:tag, 258, {:array, [reward_cred]}}

    pool_cbor =
      {:array,
       [
         {:bytes, vrf},
         {:uint, 500_000_000},
         {:uint, 170_000_000},
         encode_rat({1, 100}),
         reward_cred,
         owners,
         {:array, []},
         {:simple, 22},
         {:uint, 500_000_000},
         delegators
       ]}

    dir = write_snapshot_dir(encode_snapshot([{{:bytes, pid}, pool_cbor}], :conway))
    on_exit(fn -> File.rm_rf(dir) end)

    assert {:ok, %{state: st}} = SnapshotLoader.load(dir, network_id: 1)
    assert st.era == :conway
    assert st.pool_bls_keys == %{}
    pool = Map.fetch!(st.pools, pid)
    assert pool.vrf == vrf
    assert pool.pledge == 500_000_000
    assert pool.cost == 170_000_000
    assert pool.margin == {1, 100}
    assert pool.deposit == 500_000_000
  end

  test "loads 11-field Dijkstra StakePoolState with optional BLS key" do
    pid = :binary.copy(<<0x11>>, 28)
    vrf = :binary.copy(<<0x22>>, 32)
    bls_vkey = :binary.copy(<<0x33>>, 48)
    cred_hash = :binary.copy(<<0x44>>, 28)
    reward_cred = {:array, [{:uint, 0}, {:bytes, cred_hash}]}
    owners = {:tag, 258, {:array, [{:bytes, cred_hash}]}}
    delegators = {:tag, 258, {:array, []}}
    bls_opt = {:array, [{:array, [{:bytes, bls_vkey}, {:uint, 50}]}]}

    pool_cbor =
      {:array,
       [
         {:bytes, vrf},
         bls_opt,
         {:uint, 10_000_000},
         {:uint, 170_000_000},
         encode_rat({1, 50}),
         reward_cred,
         owners,
         {:array, []},
         {:simple, 22},
         {:uint, 500_000_000},
         delegators
       ]}

    dir = write_snapshot_dir(encode_snapshot([{{:bytes, pid}, pool_cbor}], :dijkstra))
    on_exit(fn -> File.rm_rf(dir) end)

    assert {:ok, %{state: st}} = SnapshotLoader.load(dir, network_id: 0)
    assert st.era == :dijkstra
    assert Map.fetch!(st.pool_bls_keys, pid) == %{vkey: bls_vkey, registered_epoch: 50}
    pool = Map.fetch!(st.pools, pid)
    assert pool.pledge == 10_000_000
    assert pool.cost == 170_000_000
    assert pool.margin == {1, 50}
    assert pool.deposit == 500_000_000
  end

  test "loads cardano-node 11.2.4 Conway wrapped SnapShots and 11-field StakePoolSnapShot/StakePoolState" do
    pid = :binary.copy(<<0x55>>, 28)
    vrf = :binary.copy(<<0x66>>, 32)
    cred_hash = :binary.copy(<<0x77>>, 28)
    reward_cred = {:array, [{:uint, 0}, {:bytes, cred_hash}]}
    owners = {:tag, 258, {:array, [{:bytes, cred_hash}]}}
    delegators = {:tag, 258, {:array, [reward_cred]}}

    pool_cbor =
      {:array,
       [
         {:bytes, vrf},
         {:array, []},
         {:uint, 250_000_000},
         {:uint, 170_000_000},
         encode_rat({1, 20}),
         reward_cred,
         owners,
         {:array, []},
         {:simple, 22},
         {:uint, 500_000_000},
         delegators
       ]}

    snap_pool_cbor =
      {:array,
       [
         {:uint, 1_000_000_000},
         encode_rat({1, 1}),
         {:tag, 258, {:array, [{:bytes, cred_hash}]}},
         {:uint, 250_000_000},
         {:bytes, vrf},
         {:array, []},
         {:uint, 250_000_000},
         {:uint, 170_000_000},
         encode_rat({1, 20}),
         {:uint, 1},
         reward_cred
       ]}

    inner_snap =
      {:array,
       [
         {:map, [{reward_cred, {:array, [{:uint, 1_000_000_000}, {:bytes, pid}]}}]},
         {:map, [{{:bytes, pid}, snap_pool_cbor}]}
       ]}

    snaps =
      {:array,
       [
         {:array, [inner_snap, {:uint, 674}, {:uint, 0}, {:uint, 0}]},
         {:array, [inner_snap, {:array, []}]},
         {:array, [inner_snap]},
         {:uint, 0}
       ]}

    pp = encode_pparams_cbor()
    vstate = {:array, [{:map, []}, {:map, []}, {:uint, 0}]}
    pstate = {:array, [{:map, []}, {:map, [{{:bytes, pid}, pool_cbor}]}, {:map, []}, {:map, []}]}
    dstate = {:array, [{:map, []}, {:map, []}, {:map, []}, {:map, []}]}
    cert = {:array, [vstate, pstate, dstate]}

    gov =
      {:array,
       [
         {:array,
          [{:array, [{:array, []}, {:array, []}, {:array, []}, {:array, []}]}, {:array, []}]},
         {:array, []},
         {:array, [{:array, [{:text, ""}, {:bytes, :binary.copy(<<0>>, 32)}]}, {:simple, 22}]},
         pp,
         pp
       ]}

    utxo_st = {:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}, gov, {:map, []}, {:uint, 0}]}
    es = {:array, [{:array, [{:uint, 0}, {:uint, 0}]}, {:array, [cert, utxo_st]}, snaps]}
    nes = {:array, [{:uint, 674}, {:map, []}, {:map, []}, es, {:array, []}]}

    tip =
      {:array,
       [{:array, [{:uint, 205_977_556}, {:uint, 14_342_400}, {:bytes, :binary.copy(<<3>>, 32)}]}]}

    era_wrap = {:array, [{:uint, 0}, {:array, [tip, nes]}]}

    past =
      {:array,
       [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, {:array, [{:uint, 0}, {:array, []}]}]}

    telescope =
      List.duplicate(past, 6) ++
        [{:array, [{:array, [{:uint, 0}, {:uint, 0}, {:uint, 0}]}, era_wrap]}]

    ls = {:array, [{:array, telescope}]}
    state_bin = Cbor.encode({:array, [{:uint, 2}, ls]})

    dir = write_snapshot_dir(state_bin)
    on_exit(fn -> File.rm_rf(dir) end)

    assert {:ok, %{state: st}} = SnapshotLoader.load(dir, network_id: 1)
    assert st.era == :conway
    assert st.epoch == 674
    pool = Map.fetch!(st.pools, pid)
    assert pool.vrf == vrf
    assert pool.pledge == 250_000_000
    assert pool.cost == 170_000_000
    assert pool.margin == {1, 20}
    assert pool.deposit == 500_000_000

    snap_pool = Map.fetch!(st.snapshots.mark.pools, pid)
    assert snap_pool.vrf == vrf
    assert snap_pool.pledge == 250_000_000
    assert snap_pool.cost == 170_000_000
    assert snap_pool.margin == {1, 20}
    assert snap_pool.num_delegators == 1
    assert Map.fetch!(st.snapshots.set.stake, {0, cred_hash}) == 1_000_000_000
    assert Map.fetch!(st.snapshots.go.delegations, {0, cred_hash}) == pid
  end

  test "MED-11: returns structured errors for malformed NES CBOR and invalid UTxO entries" do
    {:ok, bad_nes} = Cbor.decode(Cbor.encode({:array, [{:uint, 1}, {:uint, 2}, {:uint, 3}, {:uint, 4}, {:uint, 5}]}))
    assert {:error, {:malformed_snapshot_state, _}} = SnapshotLoader.parse_new_epoch_state(bad_nes)

    pp = encode_pparams_cbor()
    empty_snap = {:array, [{:map, []}, {:map, []}]}
    snaps = {:array, [empty_snap, empty_snap, empty_snap, {:uint, 0}]}
    vstate = {:array, [{:map, []}, {:map, []}, {:uint, 0}]}
    pstate = {:array, [{:map, []}, {:map, []}, {:map, []}, {:map, []}]}
    dstate = {:array, [{:map, []}, {:map, []}, {:map, []}, {:map, []}]}
    cert = {:array, [vstate, pstate, dstate]}

    gov =
      {:array,
       [
         {:array,
          [{:array, [{:array, []}, {:array, []}, {:array, []}, {:array, []}]}, {:array, []}]},
         {:array, []},
         {:array, [{:array, [{:text, ""}, {:bytes, :binary.copy(<<0>>, 32)}]}, {:simple, 22}]},
         pp,
         pp
       ]}

    bad_utxo_map = {:map, [{{:bytes, <<1, 2, 3>>}, {:bytes, <<4, 5, 6>>}}]}
    utxo_st = {:array, [bad_utxo_map, {:uint, 0}, {:uint, 0}, gov, {:map, []}, {:uint, 0}]}
    es = {:array, [{:array, [{:uint, 0}, {:uint, 0}]}, {:array, [cert, utxo_st]}, snaps]}
    nes_bytes = Cbor.encode({:array, [{:uint, 674}, {:map, []}, {:map, []}, es, {:array, []}]})
    {:ok, nes_a} = Cbor.decode(nes_bytes)

    assert {:error, {:invalid_snapshot_utxo_entry, _}} =
             SnapshotLoader.parse_new_epoch_state(nes_a, decode_utxo: true)
  end
end
