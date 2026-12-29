defmodule Ledger.SnapshotLoader do
  alias Cbor.Annotated
  alias Codec.Conway.{Certificates, Governance}
  alias Ledger.{PParams, State, TxDecoder}
  alias Storage.Snapshot

  @spec load(String.t(), keyword()) ::
          {:ok, %{state: State.t(), stake_distr: map(), tip: map(), tables_path: String.t()}}
          | {:error, term()}
  def load(snapshot_dir, opts \\ []) when is_binary(snapshot_dir) do
    state_path = Path.join(snapshot_dir, "state")

    with {:ok, snap, root} <- Snapshot.parse_state_file(state_path, return_root: true) do
      load_from_root(root, snapshot_dir, snap.tip, opts)
    end
  end

  @spec load_from_root(Annotated.t(), String.t(), map(), keyword()) ::
          {:ok, %{state: State.t(), stake_distr: map(), tip: map(), tables_path: String.t()}}
          | {:error, term()}
  def load_from_root(%Annotated{} = root, snapshot_dir, tip, opts \\ [])
      when is_binary(snapshot_dir) and is_list(opts) do
    network_id = Keyword.get(opts, :network_id, 0)
    slots_per_epoch = Keyword.get(opts, :slots_per_epoch, 432_000)
    active_slot_coeff = Keyword.get(opts, :active_slot_coeff, {1, 20})
    max_lovelace_supply = Keyword.get(opts, :max_lovelace_supply, 45_000_000_000_000_000)
    tables_path = Snapshot.resolve_tables_path(snapshot_dir)

    with {:ok, era, nes_a} <- extract_nes(root),
         {:ok, state, stake_distr} <-
           parse_nes(
             nes_a,
             era,
             network_id,
             slots_per_epoch,
             active_slot_coeff,
             max_lovelace_supply
           ) do
      {:ok, %{state: state, stake_distr: stake_distr, tip: tip, tables_path: tables_path}}
    end
  end

  defp extract_nes(%Annotated{term: {:array, [_ver, ext_a]}}) do
    with {:array, [ls_a | _]} <- unwrap(ext_a),
         {:array, telescope} when telescope != [] <- unwrap(ls_a),
         {:array, [_bound, era_wrap]} <- unwrap(List.last(telescope)),
         era = if(length(telescope) >= 8, do: :dijkstra, else: :conway),
         {:ok, nes_a} <- extract_era_nes(era_wrap) do
      {:ok, era, nes_a}
    else
      _ -> {:error, :invalid_snapshot_envelope}
    end
  end

  defp extract_nes(_), do: {:error, :invalid_snapshot_envelope}

  defp extract_era_nes(era_wrap) do
    case unwrap(era_wrap) do
      {:array, [ver_a, era_st]} ->
        case unwrap(ver_a) do
          {:uint, _} -> extract_shelley_nes(era_st)
          _ -> extract_shelley_nes(era_wrap)
        end

      {:array, [_tip_a, _nes_a | _]} ->
        extract_shelley_nes(era_wrap)

      _ ->
        {:error, :invalid_snapshot_envelope}
    end
  end

  defp extract_shelley_nes(era_st) do
    case unwrap(era_st) do
      {:array, [_tip_a, nes_a | _]} -> {:ok, nes_a}
      _ -> {:error, :invalid_snapshot_envelope}
    end
  end

  @spec parse_new_epoch_state(Annotated.t(), keyword()) ::
          {:ok, State.t(), map()} | {:error, term()}
  def parse_new_epoch_state(%Annotated{} = nes_a, opts \\ []) do
    era = Keyword.get(opts, :era, :conway)
    network_id = Keyword.get(opts, :network_id, 0)
    slots_per_epoch = Keyword.get(opts, :slots_per_epoch, 432_000)
    active_slot_coeff = Keyword.get(opts, :active_slot_coeff, {1, 20})
    max_lovelace_supply = Keyword.get(opts, :max_lovelace_supply, 45_000_000_000_000_000)
    decode_utxo? = Keyword.get(opts, :decode_utxo, true)
    pparams_dir = Keyword.get(opts, :pparams_dir)

    parse_nes(
      nes_a,
      era,
      network_id,
      slots_per_epoch,
      active_slot_coeff,
      max_lovelace_supply,
      decode_utxo?,
      pparams_dir
    )
  end

  defp parse_nes(
         nes_a,
         era,
         network_id,
         slots_per_epoch,
         active_slot_coeff,
         max_lovelace_supply,
         decode_utxo? \\ false,
         pparams_dir \\ nil
       ) do
    try do
      do_parse_nes(
        nes_a,
        era,
        network_id,
        slots_per_epoch,
        active_slot_coeff,
        max_lovelace_supply,
        decode_utxo?,
        pparams_dir
      )
    rescue
      e in [MatchError, FunctionClauseError, CaseClauseError, ArgumentError] ->
        {:error, {:malformed_snapshot_state, e.__struct__}}
    end
  end

  defp do_parse_nes(
         nes_a,
         era,
         network_id,
         slots_per_epoch,
         active_slot_coeff,
         max_lovelace_supply,
         decode_utxo?,
         pparams_dir
       ) do
    {epoch_idx, bp_idx, bc_idx, es_idx, ru_idx, min_len} =
      if era == :dijkstra, do: {1, 2, 3, 4, 5, 6}, else: {0, 1, 2, 3, 4, 5}

    with {:array, nes_fields} when length(nes_fields) >= min_len <- unwrap(nes_a),
         {:uint, epoch} <- unwrap(Enum.at(nes_fields, epoch_idx)),
         blocks_prev = parse_blocks_made(Enum.at(nes_fields, bp_idx)),
         blocks_cur = parse_blocks_made(Enum.at(nes_fields, bc_idx)),
         {:array, es_fields} when length(es_fields) >= 3 <- unwrap(Enum.at(nes_fields, es_idx)),
         {:array, [t_a, r_a]} <- unwrap(Enum.at(es_fields, 0)),
         {:uint, treasury} <- unwrap(t_a),
         {:uint, reserves} <- unwrap(r_a),
         {:array, [cert_a, utxo_st_a | _]} <- unwrap(Enum.at(es_fields, 1)),
         {:array, [vstate_a, pstate_a, dstate_a]} <- unwrap(cert_a),
         {:array, utxo_fields} when length(utxo_fields) >= 6 <- unwrap(utxo_st_a),
         {:uint, deposited} <- unwrap(Enum.at(utxo_fields, 1)),
         {:uint, fees} <- unwrap(Enum.at(utxo_fields, 2)),
         {:ok, gov} <- parse_gov_state(Enum.at(utxo_fields, 3), era, pparams_dir),
         stake_distr = parse_stake_distr(Enum.at(utxo_fields, 4)),
         {:uint, donation} <- unwrap(Enum.at(utxo_fields, 5)),
         {:ok, snaps, set_seats} <- parse_snapshots(Enum.at(es_fields, 2), era),
         {:ok, utxo} <-
           maybe_parse_utxo_map(decode_utxo?, Enum.at(utxo_fields, 0), network_id) do
      classic_nes? = pparams_dir != nil
      {dreps, committee_state, dormant} = parse_vstate(vstate_a)

      {vrf_key_hashes, pools, future_pools, retiring, pool_bls_keys} =
        parse_pstate(pstate_a, era, classic_nes?)

      accounts = parse_dstate_accounts(dstate_a, classic_nes?)
      ru = parse_reward_update(Enum.at(nes_fields, ru_idx))

      state = %State{
        era: era,
        epoch: epoch,
        network_id: network_id,
        utxo: utxo,
        stake_distr: stake_distr,
        accounts: accounts,
        pools: pools,
        future_pools: future_pools,
        retiring: retiring,
        vrf_key_hashes: vrf_key_hashes,
        pool_bls_keys: pool_bls_keys,
        leios_set_seats: set_seats,
        dreps: dreps,
        committee_present: gov.committee_present,
        committee_members: gov.committee_members,
        committee_quorum: gov.committee_quorum,
        committee_state: committee_state,
        proposals: gov.proposals,
        proposals_roots: gov.proposals_roots,
        drep_dormant_epochs: dormant,
        constitution: gov.constitution,
        treasury: treasury,
        reserves: reserves,
        fees: fees,
        deposited: deposited,
        donation: donation,
        snapshots: snaps,
        blocks_prev: blocks_prev,
        blocks_cur: blocks_cur,
        pparams: gov.cur_pparams,
        prev_pparams: gov.prev_pparams,
        max_lovelace_supply: max_lovelace_supply,
        active_slot_coeff: active_slot_coeff,
        slots_per_epoch: slots_per_epoch,
        reward_update: ru,
        drep_pulser_ratify: gov.drep_pulser_ratify
      }

      {:ok, state, stake_distr}
    else
      {:error, reason} -> {:error, reason}
      _ -> {:error, :invalid_nes_cbor}
    end
  end

  defp maybe_parse_utxo_map(false, _utxo_a, _network_id), do: {:ok, %{}}
  defp maybe_parse_utxo_map(true, utxo_a, network_id), do: parse_utxo_map(utxo_a, network_id)

  defp parse_utxo_map(utxo_a, network_id) do
    map_entries(utxo_a)
    |> Enum.reduce_while({:ok, %{}}, fn {in_a, out_a}, {:ok, acc} ->
      with {:ok, tx_in} <- TxDecoder.decode_utxo_input(in_a.raw),
           {:ok, tx_out} <- TxDecoder.decode_utxo_output(out_a.raw, network_id: network_id) do
        {:cont, {:ok, Map.put(acc, tx_in, tx_out)}}
      else
        {:error, reason} -> {:halt, {:error, {:invalid_snapshot_utxo_entry, reason}}}
        other -> {:halt, {:error, {:invalid_snapshot_utxo_entry, other}}}
      end
    end)
  end

  defp parse_blocks_made(map_a) do
    map_entries(map_a)
    |> Map.new(fn {k_a, v_a} ->
      {:bytes, pid} = unwrap(k_a)
      {:uint, count} = unwrap(v_a)
      {pid, count}
    end)
  end

  defp parse_vstate(vstate_a) do
    {:array, [dreps_a, cs_a, dormant_a]} = unwrap(vstate_a)

    dreps =
      map_entries(dreps_a)
      |> Map.new(fn {cred_a, val_a} ->
        cred = parse_cred(cred_a)
        {cred, parse_drep_state(val_a)}
      end)

    committee_state =
      map_entries(cs_a)
      |> Map.new(fn {cold_a, st_a} ->
        cold = parse_cred(cold_a)

        status =
          case unwrap(st_a) do
            {:array, [%{term: {:uint, 0}}, hot_a]} ->
              {:authorized, parse_cred(hot_a)}

            {:array, [%{term: {:uint, 1}}, anc_a]} ->
              {:resigned, parse_strict_maybe_anchor(anc_a)}

            _ ->
              :unknown
          end

        {cold, status}
      end)

    {:uint, dormant} = unwrap(dormant_a)
    {dreps, committee_state, dormant}
  end

  defp parse_pstate(pstate_a, _era, true) do
    {:array, [pools_a, future_a, retiring_a, deposits_a | _]} = unwrap(pstate_a)

    deposits =
      map_entries(deposits_a)
      |> Map.new(fn {pid_a, coin_a} ->
        {:bytes, pid} = unwrap(pid_a)
        {:uint, dep} = unwrap(coin_a)
        {pid, dep}
      end)

    pools =
      map_entries(pools_a)
      |> Map.new(fn {pid_a, pp_a} ->
        {:bytes, pid} = unwrap(pid_a)
        pool = parse_future_pool(pid, pp_a)
        {pid, Map.put(pool, :deposit, Map.get(deposits, pid, 0))}
      end)

    vrf_key_hashes =
      Enum.reduce(pools, %{}, fn {_pid, pool}, acc ->
        Map.update(acc, pool.vrf, 1, &(&1 + 1))
      end)

    future_pools =
      map_entries(future_a)
      |> Map.new(fn {pid_a, fp_a} ->
        {:bytes, pid} = unwrap(pid_a)
        {pid, parse_future_pool(pid, fp_a)}
      end)

    retiring =
      map_entries(retiring_a)
      |> Map.new(fn {pid_a, ep_a} ->
        {:bytes, pid} = unwrap(pid_a)
        {:uint, ep} = unwrap(ep_a)
        {pid, ep}
      end)

    {vrf_key_hashes, pools, future_pools, retiring, %{}}
  end

  defp parse_pstate(pstate_a, era, false) do
    {:array, [vrfs_a, pools_a, future_a, retiring_a | _]} = unwrap(pstate_a)

    vrf_key_hashes =
      map_entries(vrfs_a)
      |> Map.new(fn {vrf_a, count_a} ->
        {:bytes, vrf} = unwrap(vrf_a)
        {:uint, count} = unwrap(count_a)
        {vrf, count}
      end)

    {pools, bls_keys} =
      map_entries(pools_a)
      |> Enum.reduce({%{}, %{}}, fn {pid_a, ps_a}, {p_acc, b_acc} ->
        {:bytes, pid} = unwrap(pid_a)
        {pool, bls} = parse_pool_state(pid, ps_a, era)
        b_acc = if bls != nil, do: Map.put(b_acc, pid, bls), else: b_acc
        {Map.put(p_acc, pid, pool), b_acc}
      end)

    future_pools =
      map_entries(future_a)
      |> Map.new(fn {pid_a, fp_a} ->
        {:bytes, pid} = unwrap(pid_a)
        {pid, parse_future_pool(pid, fp_a)}
      end)

    retiring =
      map_entries(retiring_a)
      |> Map.new(fn {pid_a, ep_a} ->
        {:bytes, pid} = unwrap(pid_a)
        {:uint, ep} = unwrap(ep_a)
        {pid, ep}
      end)

    {vrf_key_hashes, pools, future_pools, retiring, bls_keys}
  end

  defp parse_pool_state(pid, ps_a, _era) do
    {:array, fields} = unwrap(ps_a)
    {:bytes, vrf} = unwrap(Enum.at(fields, 0))

    has_bls? =
      length(fields) >= 10 and
        not match?({:uint, _}, unwrap(Enum.at(fields, 1)))

    if has_bls? do
      bls = parse_pool_bls_opt(Enum.at(fields, 1))
      {:uint, pledge} = unwrap(Enum.at(fields, 2))
      {:uint, cost} = unwrap(Enum.at(fields, 3))
      margin = parse_rat(Enum.at(fields, 4))
      reward_cred = parse_cred(Enum.at(fields, 5))
      owners = parse_bytes_set(Enum.at(fields, 6))
      relays = parse_pool_relays(Enum.at(fields, 7))
      metadata = parse_pool_metadata(Enum.at(fields, 8))
      {:uint, deposit} = unwrap(Enum.at(fields, 9))

      {%{
         id: pid,
         vrf: vrf,
         pledge: pledge,
         cost: cost,
         margin: margin,
         reward_cred: reward_cred,
         owners: owners,
         relays: relays,
         metadata: metadata,
         deposit: deposit
       }, bls}
    else
      {:uint, pledge} = unwrap(Enum.at(fields, 1))
      {:uint, cost} = unwrap(Enum.at(fields, 2))
      margin = parse_rat(Enum.at(fields, 3))
      reward_cred = parse_cred(Enum.at(fields, 4))
      owners = parse_bytes_set(Enum.at(fields, 5))
      relays = parse_pool_relays(Enum.at(fields, 6))
      metadata = parse_pool_metadata(Enum.at(fields, 7))
      {:uint, deposit} = unwrap(Enum.at(fields, 8))

      {%{
         id: pid,
         vrf: vrf,
         pledge: pledge,
         cost: cost,
         margin: margin,
         reward_cred: reward_cred,
         owners: owners,
         relays: relays,
         metadata: metadata,
         deposit: deposit
       }, nil}
    end
  end

  defp parse_pool_bls_opt(opt_a) do
    case unwrap(opt_a) do
      {:array, [inner_a]} ->
        case unwrap(inner_a) do
          {:array, [pk_a, ep_a]} ->
            {:bytes, pk} = unwrap(pk_a)
            {:uint, ep} = unwrap(ep_a)
            %{vkey: pk, registered_epoch: ep}

          _ ->
            nil
        end

      _ ->
        nil
    end
  end

  defp parse_future_pool(pid, fp_a) do
    {:array, fields} = unwrap(fp_a)
    {:bytes, vrf} = unwrap(Enum.at(fields, 1))

    has_bls? =
      length(fields) >= 10 and
        not match?({:uint, _}, unwrap(Enum.at(fields, 2)))

    off = if has_bls?, do: 1, else: 0
    {:uint, pledge} = unwrap(Enum.at(fields, 2 + off))
    {:uint, cost} = unwrap(Enum.at(fields, 3 + off))
    margin = parse_rat(Enum.at(fields, 4 + off))
    {:bytes, reward_acct} = unwrap(Enum.at(fields, 5 + off))
    {_net, reward_cred} = Ledger.TxDecoder.parse_reward_account(reward_acct)
    owners = parse_bytes_set(Enum.at(fields, 6 + off))
    relays = parse_pool_relays(Enum.at(fields, 7 + off))
    metadata = parse_pool_metadata(Enum.at(fields, 8 + off))

    %{
      id: pid,
      vrf: vrf,
      pledge: pledge,
      cost: cost,
      margin: margin,
      reward_cred: reward_cred,
      owners: owners,
      relays: relays,
      metadata: metadata
    }
  end

  defp parse_dstate_accounts(dstate_a, true) do
    {:array, [um_a | _]} = unwrap(dstate_a)
    {:array, [elems_a, _ptrs_a]} = unwrap(um_a)

    map_entries(elems_a)
    |> Enum.reduce(%{}, fn {cred_a, val_a}, acc ->
      cred = parse_cred(cred_a)
      {:array, [rd_opt_a, _ptrs_set_a, pool_opt_a, drep_opt_a]} = unwrap(val_a)

      case unwrap_strict_maybe(rd_opt_a) do
        nil ->
          acc

        rd_pair_a ->
          {:array, [rew_a, dep_a]} = unwrap(rd_pair_a)
          {:uint, rewards} = unwrap(rew_a)
          {:uint, deposit} = unwrap(dep_a)

          pool =
            case unwrap_strict_maybe(pool_opt_a) do
              nil -> nil
              pid_a -> elem(unwrap(pid_a), 1)
            end

          drep =
            case unwrap_strict_maybe(drep_opt_a) do
              nil ->
                nil

              d_a ->
                {:ok, d} = Governance.decode_drep(d_a)
                d
            end

          Map.put(acc, cred, %{rewards: rewards, deposit: deposit, pool: pool, drep: drep})
      end
    end)
  end

  defp parse_dstate_accounts(dstate_a, false) do
    {:array, [accts_a | _]} = unwrap(dstate_a)

    map_entries(accts_a)
    |> Map.new(fn {cred_a, val_a} ->
      cred = parse_cred(cred_a)
      {:array, [rew_a, dep_a, pool_a, drep_a]} = unwrap(val_a)
      {:uint, rewards} = unwrap(rew_a)
      {:uint, deposit} = unwrap(dep_a)

      pool =
        case unwrap(pool_a) do
          {:simple, 22} -> nil
          {:bytes, pid} -> pid
        end

      drep =
        case unwrap(drep_a) do
          {:simple, 22} ->
            nil

          _ ->
            {:ok, d} = Governance.decode_drep(drep_a)
            d
        end

      {cred, %{rewards: rewards, deposit: deposit, pool: pool, drep: drep}}
    end)
  end

  defp unwrap_strict_maybe(a) do
    case unwrap(a) do
      {:array, []} -> nil
      {:array, [inner]} -> inner
      {:array_indef, []} -> nil
      {:array_indef, [inner]} -> inner
      _ -> nil
    end
  end

  defp parse_stake_distr(sd_a) do
    entries =
      case unwrap(sd_a) do
        {:array, [cred_map_a | _]} -> map_entries(cred_map_a)
        {:array_indef, [cred_map_a | _]} -> map_entries(cred_map_a)
        _ -> map_entries(sd_a)
      end

    Map.new(entries, fn {cred_a, val_a} ->
      cred = parse_cred(cred_a)
      {:uint, coin} = unwrap(val_a)
      {cred, coin}
    end)
  end

  defp parse_snapshots(snaps_a, :conway) do
    {:array, [mark_a, set_a, go_a, fee_a]} = unwrap(snaps_a)
    {:uint, fee} = unwrap(fee_a)

    {:ok,
     %{
       mark: mark_a |> unwrap_snapshot_entry() |> parse_one_snapshot(:conway),
       set: set_a |> unwrap_snapshot_entry() |> parse_one_snapshot(:conway),
       go: go_a |> unwrap_snapshot_entry() |> parse_one_snapshot(:conway),
       fee: fee
     }, []}
  end

  defp parse_snapshots(snaps_a, :dijkstra) do
    {:array, [mark_wrap, set_wrap, go_wrap, fee_a]} = unwrap(snaps_a)
    {:array, [mark_a | _]} = unwrap(mark_wrap)
    {:array, [set_a, set_seats_a | _]} = unwrap(set_wrap)
    {:array, [go_a | _]} = unwrap(go_wrap)
    {:uint, fee} = unwrap(fee_a)

    set_seats =
      unwrap_array_any(set_seats_a)
      |> Enum.map(fn seat_a ->
        {:array, [w_a, vk_opt_a]} = unwrap(seat_a)
        weight = parse_rat(w_a)

        bls_vkey =
          case unwrap(vk_opt_a) do
            {:array, [k_a]} -> elem(unwrap(k_a), 1)
            _ -> nil
          end

        %{weight: weight, bls_vkey: bls_vkey}
      end)

    {:ok,
     %{
       mark: parse_one_snapshot(mark_a, :dijkstra),
       set: parse_one_snapshot(set_a, :dijkstra),
       go: parse_one_snapshot(go_a, :dijkstra),
       fee: fee
     }, set_seats}
  end

  defp unwrap_snapshot_entry(snap_a) do
    case unwrap(snap_a) do
      {:array, [first_a | _]} ->
        case unwrap(first_a) do
          {:array, [_stake_a, _pools_a]} -> first_a
          _ -> snap_a
        end

      _ ->
        snap_a
    end
  end

  defp parse_one_snapshot(snap_a, _era) do
    {stake, delegations, pools_a} =
      case unwrap(snap_a) do
        {:array, [stake_a, delegs_a, pools_a]} ->
          s =
            Map.new(map_entries(stake_a), fn {cred_a, coin_a} ->
              {:uint, coin} = unwrap(coin_a)
              {parse_cred(cred_a), coin}
            end)

          d =
            Map.new(map_entries(delegs_a), fn {cred_a, pid_a} ->
              {:bytes, pid} = unwrap(pid_a)
              {parse_cred(cred_a), pid}
            end)

          {s, d, pools_a}

        {:array, [stake_a, pools_a]} ->
          {s, d} =
            Enum.reduce(map_entries(stake_a), {%{}, %{}}, fn {cred_a, val_a}, {s, d} ->
              cred = parse_cred(cred_a)
              {:array, [coin_a, pid_a]} = unwrap(val_a)
              {:uint, coin} = unwrap(coin_a)
              {:bytes, pid} = unwrap(pid_a)
              {Map.put(s, cred, coin), Map.put(d, cred, pid)}
            end)

          {s, d, pools_a}
      end

    pools =
      map_entries(pools_a)
      |> Map.new(fn {pid_a, ps_a} ->
        {:bytes, pid} = unwrap(pid_a)
        {:array, pf} = unwrap(ps_a)
        owners = parse_bytes_set(Enum.at(pf, 2))
        {:bytes, vrf} = unwrap(Enum.at(pf, 4))

        has_bls? =
          length(pf) >= 11 and
            not match?({:uint, _}, unwrap(Enum.at(pf, 5)))

        if has_bls? do
          bls = parse_pool_bls_opt(Enum.at(pf, 5))
          {:uint, pledge} = unwrap(Enum.at(pf, 6))
          {:uint, cost} = unwrap(Enum.at(pf, 7))
          margin = parse_rat(Enum.at(pf, 8))
          {:uint, num_delegators} = unwrap(Enum.at(pf, 9))
          reward_cred = parse_cred(Enum.at(pf, 10))

          {pid,
           %{
             id: pid,
             vrf: vrf,
             bls: bls,
             owners: owners,
             pledge: pledge,
             cost: cost,
             margin: margin,
             num_delegators: num_delegators,
             reward_cred: reward_cred
           }}
        else
          {:uint, pledge} = unwrap(Enum.at(pf, 5))
          {:uint, cost} = unwrap(Enum.at(pf, 6))
          margin = parse_rat(Enum.at(pf, 7))
          {:uint, num_delegators} = unwrap(Enum.at(pf, 8))
          reward_cred = parse_cred(Enum.at(pf, 9))

          {pid,
           %{
             id: pid,
             vrf: vrf,
             owners: owners,
             pledge: pledge,
             cost: cost,
             margin: margin,
             num_delegators: num_delegators,
             reward_cred: reward_cred
           }}
        end
      end)

    %{stake: stake, delegations: delegations, pools: pools}
  end

  defp unwrap_array_any(%Annotated{term: {:array, xs}}), do: xs
  defp unwrap_array_any(%Annotated{term: {:array_indef, xs}}), do: xs

  defp parse_gov_state(gov_a, era, pparams_dir) do
    {:array, gov_fields} = unwrap(gov_a)
    [props_a, comm_a, const_a, cur_pp_a, prev_pp_a | rest] = gov_fields

    with {:ok, cur_pp} <- parse_pparams_entry(cur_pp_a, pparams_dir),
         {:ok, prev_pp} <- parse_pparams_entry(prev_pp_a, pparams_dir) do
      {roots, proposals} = parse_proposals(props_a, era)
      {comm_present, comm_members, comm_quorum} = parse_committee(comm_a)
      constitution = parse_constitution(const_a)

      pulser =
        case rest do
          [_future_pp_a, pulser_a | _] ->
            parse_drep_pulsing_state(pulser_a, era, pparams_dir, cur_pp, prev_pp)

          _ ->
            nil
        end

      {:ok,
       %{
         proposals_roots: roots,
         proposals: proposals,
         committee_present: comm_present,
         committee_members: comm_members,
         committee_quorum: comm_quorum,
         constitution: constitution,
         cur_pparams: cur_pp,
         prev_pparams: prev_pp,
         drep_pulser_ratify: pulser
       }}
    end
  end

  defp parse_pparams_entry(%Annotated{term: {:bytes, hash}}, pparams_dir)
       when is_binary(pparams_dir) do
    path = Path.join(pparams_dir, Base.encode16(hash, case: :lower))

    with {:ok, raw} <- File.read(path),
         {:ok, ann} <- Cbor.decode(raw) do
      PParams.from_cbor_list(array_items(ann))
    end
  end

  defp parse_pparams_entry(pp_a, _pparams_dir) do
    PParams.from_cbor_list(array_items(pp_a))
  end

  defp parse_drep_state(val_a) do
    case unwrap(val_a) do
      {:array, [exp_a, anc_a, dep_a, delegs_a | _]} ->
        {:uint, exp} = unwrap(exp_a)
        {:uint, dep} = unwrap(dep_a)
        anchor = parse_strict_maybe_anchor(anc_a)

        delegs =
          delegs_a
          |> unwrap_tag258_list()
          |> MapSet.new(&parse_cred/1)

        %{expiry: exp, deposit: dep, anchor: anchor, delegs: delegs}

      {:array, [exp_a, anc_a, dep_a]} ->
        {:uint, exp} = unwrap(exp_a)
        {:uint, dep} = unwrap(dep_a)
        anchor = parse_strict_maybe_anchor(anc_a)
        %{expiry: exp, deposit: dep, anchor: anchor, delegs: MapSet.new()}
    end
  end

  defp parse_drep_pulsing_state(pulser_a, era, pparams_dir, fallback_cur_pp, fallback_prev_pp) do
    {:array, [psnap_a, rstate_a]} = unwrap(pulser_a)
    {:array, [ps_props_a, ps_drep_distr_a, ps_drep_state_a, ps_pool_distr_a]} = unwrap(psnap_a)
    {:array, [enact_a, enacted_a, expired_a, delayed_a]} = unwrap(rstate_a)

    ps_proposals = array_items(ps_props_a) |> Enum.map(&parse_proposal_state(&1, era))

    ps_drep_distr =
      map_entries(ps_drep_distr_a)
      |> Map.new(fn {k_a, v_a} ->
        {:ok, drep} = Governance.decode_drep(k_a)
        {:uint, coin} = unwrap(v_a)
        {drep, coin}
      end)

    ps_drep_state =
      map_entries(ps_drep_state_a)
      |> Map.new(fn {cred_a, val_a} -> {parse_cred(cred_a), parse_drep_state(val_a)} end)

    ps_pool_distr =
      map_entries(ps_pool_distr_a)
      |> Map.new(fn {pid_a, coin_a} ->
        {:bytes, pid} = unwrap(pid_a)
        {:uint, coin} = unwrap(coin_a)
        {pid, coin}
      end)

    enact_state =
      parse_enact_state(enact_a, pparams_dir, fallback_cur_pp, fallback_prev_pp)

    enacted = array_items(enacted_a) |> Enum.map(&parse_proposal_state(&1, era))

    expired =
      expired_a
      |> unwrap_tag258_list()
      |> MapSet.new(fn gaid_a ->
        {:ok, gaid} = Governance.decode_gov_action_id(gaid_a)
        gaid
      end)

    delayed =
      case unwrap(delayed_a) do
        {:simple, 21} -> true
        {:simple, 20} -> false
      end

    %{
      snapshot: %{
        proposals: ps_proposals,
        drep_distr: ps_drep_distr,
        drep_state: ps_drep_state,
        pool_distr: ps_pool_distr
      },
      ratify_state: %{
        enact_state: enact_state,
        enacted: enacted,
        expired: expired,
        delayed: delayed
      }
    }
  end

  defp parse_enact_state(enact_a, pparams_dir, fallback_cur_pp, fallback_prev_pp) do
    {:array, [comm_a, const_a, cur_pp_a, prev_pp_a, treas_a, wdrls_a, roots_a]} = unwrap(enact_a)
    {comm_present, comm_members, comm_quorum} = parse_committee(comm_a)
    constitution = parse_constitution(const_a)

    cur_pp =
      case parse_pparams_entry(cur_pp_a, pparams_dir) do
        {:ok, pp} ->
          if pparams_dir != nil and
               PParams.major_version(fallback_cur_pp) > PParams.major_version(pp) do
            fallback_cur_pp
          else
            pp
          end

        {:error, :enoent} ->
          fallback_cur_pp
      end

    prev_pp =
      case parse_pparams_entry(prev_pp_a, pparams_dir) do
        {:ok, pp} -> pp
        {:error, :enoent} -> fallback_prev_pp
      end

    {:uint, treasury} = unwrap(treas_a)

    withdrawals =
      map_entries(wdrls_a)
      |> Map.new(fn {cred_a, coin_a} ->
        {:uint, coin} = unwrap(coin_a)
        {parse_cred(cred_a), coin}
      end)

    [r_pp, r_hf, r_cc, r_co] = array_items(roots_a)

    roots = %{
      protocol_parameters: parse_strict_maybe_gaid(r_pp),
      hard_fork: parse_strict_maybe_gaid(r_hf),
      constitutional_committee: parse_strict_maybe_gaid(r_cc),
      constitution: parse_strict_maybe_gaid(r_co)
    }

    %{
      committee_present: comm_present,
      committee_members: comm_members,
      committee_quorum: comm_quorum,
      constitution: constitution,
      cur_pparams: cur_pp,
      prev_pparams: prev_pp,
      treasury: treasury,
      withdrawals: withdrawals,
      roots: roots
    }
  end

  defp parse_proposals(props_a, era) do
    {:array, [roots_a, list_a]} = unwrap(props_a)
    [r_pp, r_hf, r_cc, r_co] = array_items(roots_a)

    roots = %{
      protocol_parameters: parse_strict_maybe_gaid(r_pp),
      hard_fork: parse_strict_maybe_gaid(r_hf),
      constitutional_committee: parse_strict_maybe_gaid(r_cc),
      constitution: parse_strict_maybe_gaid(r_co)
    }

    proposals =
      array_items(list_a)
      |> Enum.map(&parse_proposal_state(&1, era))

    {roots, proposals}
  end

  defp parse_proposal_state(p_a, era) do
    {:array, [id_a, cc_v_a, drep_v_a, spo_v_a, proc_a, prop_in_a, exp_a]} = unwrap(p_a)
    {:ok, gaid} = Governance.decode_gov_action_id(id_a)

    {:ok, {deposit, return_acct, action, anchor}} =
      Governance.decode_proposal_procedure(proc_a, era)

    {:uint, proposed_in} = unwrap(prop_in_a)
    {:uint, expires_after} = unwrap(exp_a)

    cc_votes =
      map_entries(cc_v_a)
      |> Map.new(fn {k_a, v_a} -> {parse_cred(k_a), elem(unwrap(v_a), 1)} end)

    drep_votes =
      map_entries(drep_v_a)
      |> Map.new(fn {k_a, v_a} -> {parse_cred(k_a), elem(unwrap(v_a), 1)} end)

    spo_votes =
      map_entries(spo_v_a)
      |> Map.new(fn {k_a, v_a} -> {elem(unwrap(k_a), 1), elem(unwrap(v_a), 1)} end)

    %{
      id: gaid,
      deposit: deposit,
      return_account: return_acct,
      action: action,
      anchor: anchor,
      proposed_in: proposed_in,
      expires_after: expires_after,
      committee_votes: cc_votes,
      drep_votes: drep_votes,
      spo_votes: spo_votes
    }
  end

  defp parse_committee(comm_a) do
    case unwrap(comm_a) do
      {:array, []} ->
        {false, %{}, {0, 1}}

      {:array, [inner_a]} ->
        {:array, [members_a, quorum_a]} = unwrap(inner_a)

        members =
          map_entries(members_a)
          |> Map.new(fn {k_a, v_a} ->
            {parse_cred(k_a), elem(unwrap(v_a), 1)}
          end)

        {true, members, parse_rat(quorum_a)}
    end
  end

  defp parse_constitution(const_a) do
    {:array, [anc_a, sh_a]} = unwrap(const_a)
    {:ok, anchor} = Governance.decode_anchor(anc_a)

    guardrails =
      case unwrap(sh_a) do
        {:simple, 22} -> nil
        {:bytes, b} -> b
        {:array, []} -> nil
        {:array, [%{term: {:bytes, b}}]} -> b
      end

    %{anchor: anchor, guardrails_script: guardrails}
  end

  defp parse_reward_update(ru_a) do
    case unwrap(ru_a) do
      {:array, []} ->
        nil

      {:array, [inner_a]} ->
        case unwrap(inner_a) do
          {:array, [%{term: {:uint, 1}}, ru_fields_a]} ->
            {:array, [dt_a, dr_a, rs_a, df_a | _]} = unwrap(ru_fields_a)
            dt = decode_delta_coin(dt_a)
            dr = -decode_delta_coin(dr_a)
            df = -decode_delta_coin(df_a)

            rs =
              map_entries(rs_a)
              |> Map.new(fn {cred_a, set_a} ->
                cred = parse_cred(cred_a)
                items = unwrap_tag258_list(set_a)

                entries =
                  Enum.map(items, fn e_a ->
                    {:array, [t_a, pid_a, amt_a]} = unwrap(e_a)
                    kind = if elem(unwrap(t_a), 1) == 0, do: :member, else: :leader
                    {:bytes, pid} = unwrap(pid_a)
                    {:uint, amt} = unwrap(amt_a)
                    {kind, pid, amt}
                  end)

                {cred, entries}
              end)

            %{delta_t: dt, delta_r: dr, rs: rs, delta_f: df}

          _ ->
            nil
        end
    end
  end

  defp decode_delta_coin(%Annotated{term: {:uint, n}}), do: n
  defp decode_delta_coin(%Annotated{term: {:nint, n}}), do: n

  defp parse_strict_maybe_gaid(a) do
    case unwrap(a) do
      {:array, []} ->
        nil

      {:array, [gaid_a]} ->
        {:ok, gaid} = Governance.decode_gov_action_id(gaid_a)
        gaid
    end
  end

  defp parse_strict_maybe_anchor(a) do
    case unwrap(a) do
      {:array, []} ->
        nil

      {:simple, 22} ->
        nil

      {:array, [anc_a]} ->
        {:ok, anc} = Governance.decode_anchor(anc_a)
        anc
    end
  end

  defp parse_cred(a) do
    {:ok, cred} = Certificates.decode_credential(a)
    cred
  end

  defp parse_rat(%Annotated{term: {:tag, 30, inner}}) do
    {:array, [n_a, d_a]} = unwrap(inner)
    {:uint, n} = unwrap(n_a)
    {:uint, d} = unwrap(d_a)
    {n, d}
  end

  defp parse_pool_relays(nil), do: []

  defp parse_pool_relays(a) do
    unwrap_tag258_list(a)
    |> Enum.map(fn r_a ->
      {:ok, r} = Certificates.decode_relay(r_a)
      r
    end)
  end

  defp parse_pool_metadata(nil), do: nil

  defp parse_pool_metadata(a) do
    case unwrap(a) do
      {:simple, 22} ->
        nil

      {:array, []} ->
        nil

      {:array, [m_a]} ->
        {:ok, m} = Certificates.decode_pool_metadata(m_a)
        m

      {:array, [_, _]} ->
        {:ok, m} = Certificates.decode_pool_metadata(a)
        m
    end
  end

  defp parse_bytes_set(a) do
    unwrap_tag258_list(a)
    |> Enum.map(fn item ->
      {:bytes, b} = unwrap(item)
      b
    end)
  end

  defp unwrap_tag258_list(%Annotated{term: {:tag, 258, inner}}), do: array_items(inner)
  defp unwrap_tag258_list(a), do: array_items(a)

  defp array_items(%Annotated{term: {:array, xs}}), do: xs
  defp array_items(%Annotated{term: {:array_indef, xs}}), do: xs

  defp map_entries(%Annotated{term: {:map, xs}}), do: xs
  defp map_entries(%Annotated{term: {:map_indef, xs}}), do: xs

  defp unwrap(%Annotated{term: term}), do: term
  defp unwrap(term), do: term
end
