defmodule Network.Protocol.LocalStateQuery do
  alias Cbor.Annotated
  alias Codec.Conway.{Certificates, Governance}
  alias Network.Point

  @conway_era_idx 6
  @era_names %{
    0 => "Byron",
    1 => "Shelley",
    2 => "Allegra",
    3 => "Mary",
    4 => "Alonzo",
    5 => "Babbage",
    6 => "Conway",
    7 => "Dijkstra"
  }

  def encode_acquired, do: Cbor.encode({:array, [{:uint, 1}]})
  def encode_failure(:point_too_old), do: Cbor.encode({:array, [{:uint, 2}, {:uint, 0}]})
  def encode_failure(:point_not_on_chain), do: Cbor.encode({:array, [{:uint, 2}, {:uint, 1}]})
  def encode_result(term), do: Cbor.encode({:array, [{:uint, 4}, term]})

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 0}}, point_ann]}}) do
    with {:ok, pt} <- Point.decode_point(point_ann) do
      {:ok, {:acquire, {:point, pt}}}
    end
  end

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 8}}]}}) do
    {:ok, {:acquire, :volatile_tip}}
  end

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 10}}]}}) do
    {:ok, {:acquire, :immutable_tip}}
  end

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 3}}, query_ann]}}) do
    with {:ok, query} <- decode_query(query_ann) do
      {:ok, {:query, query}}
    end
  end

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 5}}]}}) do
    {:ok, :release}
  end

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 6}}, point_ann]}}) do
    with {:ok, pt} <- Point.decode_point(point_ann) do
      {:ok, {:re_acquire, {:point, pt}}}
    end
  end

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 9}}]}}) do
    {:ok, {:re_acquire, :volatile_tip}}
  end

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 11}}]}}) do
    {:ok, {:re_acquire, :immutable_tip}}
  end

  def decode_envelope(%Annotated{term: {:array, [%Annotated{term: {:uint, 7}}]}}) do
    {:ok, :done}
  end

  def decode_envelope(_), do: {:error, :invalid_local_state_query_envelope}

  def decode_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}) do
    {:ok, :get_system_start}
  end

  def decode_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 2}}]}}) do
    {:ok, :get_chain_block_no}
  end

  def decode_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 3}}]}}) do
    {:ok, :get_chain_point}
  end

  def decode_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 4}}]}}) do
    {:ok, :debug_ledger_config}
  end

  def decode_query(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 0}},
             %Annotated{
               term:
                 {:array,
                  [
                    %Annotated{term: {:uint, 2}},
                    %Annotated{term: {:array, [%Annotated{term: {:uint, 0}}]}}
                  ]}
             }
           ]}
      }) do
    {:ok, :get_interpreter}
  end

  def decode_query(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 0}},
             %Annotated{
               term:
                 {:array,
                  [
                    %Annotated{term: {:uint, 2}},
                    %Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}
                  ]}
             }
           ]}
      }) do
    {:ok, :get_current_era}
  end

  def decode_query(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 0}},
             %Annotated{
               term:
                 {:array,
                  [
                    %Annotated{term: {:uint, 1}},
                    %Annotated{term: {:array, [%Annotated{term: {:uint, 0}}]}},
                    %Annotated{term: {:uint, era_idx}}
                  ]}
             }
           ]}
      }) do
    {:ok, {:get_era_start, era_idx}}
  end

  def decode_query(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 0}},
             %Annotated{
               term:
                 {:array,
                  [
                    %Annotated{term: {:uint, 0}},
                    %Annotated{term: {:array, [%Annotated{term: {:uint, era_idx}}, inner_ann]}}
                  ]}
             }
           ]}
      }) do
    with {:ok, inner} <- decode_shelley_query(inner_ann) do
      {:ok, {:if_current, era_idx, inner}}
    end
  end

  def decode_query(_), do: {:error, :unsupported_local_state_query}

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 0}}]}}) do
    {:ok, :get_ledger_tip}
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}) do
    {:ok, :get_epoch_no}
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 3}}]}}) do
    {:ok, :get_current_pparams}
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 5}}]}}) do
    {:ok, :get_stake_distribution}
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 6}}, set_ann]}
      }) do
    with {:ok, items} <- decode_set_items(set_ann, &decode_bytes/1) do
      {:ok, {:get_utxo_by_address, items}}
    end
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 7}}]}}) do
    {:ok, :get_utxo_whole}
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 9}}, inner_ann]}
      }) do
    with {:ok, inner} <- decode_shelley_query(inner_ann) do
      {:ok, {:get_cbor, inner}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 10}}, set_ann]}
      }) do
    with {:ok, creds} <- decode_set_items(set_ann, &decode_credential/1) do
      {:ok, {:get_filtered_delegations_and_rewards, creds}}
    end
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 11}}]}}) do
    {:ok, :get_genesis_config}
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 15}}, set_ann]}
      }) do
    with {:ok, tx_ins} <- decode_set_items(set_ann, &decode_tx_in/1) do
      {:ok, {:get_utxo_by_tx_in, tx_ins}}
    end
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 16}}]}}) do
    {:ok, :get_stake_pools}
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 19}}, maybe_set_ann]}
      }) do
    with {:ok, pool_ids} <- decode_maybe_set_items(maybe_set_ann, &decode_hash28/1) do
      {:ok, {:get_pool_state, pool_ids}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 20}}, maybe_set_ann]}
      }) do
    with {:ok, pool_ids} <- decode_maybe_set_items(maybe_set_ann, &decode_hash28/1) do
      {:ok, {:get_stake_snapshots, pool_ids}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 21}}, maybe_set_ann]}
      }) do
    with {:ok, pool_ids} <- decode_maybe_set_items(maybe_set_ann, &decode_hash28/1) do
      {:ok, {:get_pool_distr, pool_ids}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 22}}, set_ann]}
      }) do
    with {:ok, creds} <- decode_set_items(set_ann, &decode_credential/1) do
      {:ok, {:get_stake_deleg_deposits, creds}}
    end
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 23}}]}}) do
    {:ok, :get_constitution}
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 24}}]}}) do
    {:ok, :get_gov_state}
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 25}}, set_ann]}
      }) do
    with {:ok, creds} <- decode_set_items(set_ann, &decode_credential/1) do
      {:ok, {:get_drep_state, creds}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 26}}, set_ann]}
      }) do
    with {:ok, dreps} <- decode_set_items(set_ann, &decode_drep/1) do
      {:ok, {:get_drep_stake_distr, dreps}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 27}}, cold_ann, hot_ann, status_ann]}
      }) do
    with {:ok, cold_creds} <- decode_set_items(cold_ann, &decode_credential/1),
         {:ok, hot_creds} <- decode_set_items(hot_ann, &decode_credential/1),
         {:ok, statuses} <- decode_set_items(status_ann, &decode_member_status/1) do
      {:ok, {:get_committee_members_state, cold_creds, hot_creds, statuses}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 28}}, set_ann]}
      }) do
    with {:ok, creds} <- decode_set_items(set_ann, &decode_credential/1) do
      {:ok, {:get_filtered_vote_delegatees, creds}}
    end
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 29}}]}}) do
    {:ok, :get_account_state}
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 30}}, set_ann]}
      }) do
    with {:ok, pool_ids} <- decode_set_items(set_ann, &decode_bytes/1) do
      {:ok, {:get_spo_stake_distr, pool_ids}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 31}}, set_ann]}
      }) do
    with {:ok, ids} <- decode_gov_action_id_set(set_ann) do
      {:ok, {:get_proposals, ids}}
    end
  end

  def decode_shelley_query(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 36}}, maybe_set_ann]}
      }) do
    with {:ok, pool_ids} <- decode_maybe_set_items(maybe_set_ann, &decode_hash28/1) do
      {:ok, {:get_pool_distr2, pool_ids}}
    end
  end

  def decode_shelley_query(%Annotated{term: {:array, [%Annotated{term: {:uint, 37}}]}}) do
    {:ok, :get_stake_distribution2}
  end

  def decode_shelley_query(%Annotated{term: {k, [%Annotated{term: {:uint, tag}} | _]}})
      when k in [:array, :array_indef] do
    {:error, {:unsupported_shelley_query, tag}}
  end

  def decode_shelley_query(_), do: {:error, :unsupported_shelley_query}

  defp decode_gov_action_id_set(set_ann) do
    with {:ok, raw_items} <- extract_set_raw(set_ann) do
      raw_items
      |> Enum.reduce_while({:ok, []}, fn item_ann, {:ok, acc} ->
        case Governance.decode_gov_action_id(item_ann) do
          {:ok, id} -> {:cont, {:ok, [id | acc]}}
          {:error, _} -> {:halt, {:error, :invalid_gov_action_id}}
        end
      end)
      |> case do
        {:ok, rev} -> {:ok, Enum.reverse(rev)}
        {:error, _} = err -> err
      end
    end
  end

  def encode_era_mismatch(query_era_idx, ledger_era_idx \\ @conway_era_idx) do
    q_name = Map.get(@era_names, query_era_idx, "Unknown")
    l_name = Map.get(@era_names, ledger_era_idx, "Conway")

    {:array,
     [
       {:array, [{:uint, query_era_idx}, {:text, q_name}]},
       {:array, [{:uint, ledger_era_idx}, {:text, l_name}]}
     ]}
  end

  def encode_if_current_ok(result_term) do
    {:array, [result_term]}
  end

  def encode_system_start(system_start_ms) when is_integer(system_start_ms) do
    dt = DateTime.from_unix!(system_start_ms, :millisecond)
    date = DateTime.to_date(dt)
    year = date.year
    day_of_year = Date.day_of_year(date)
    {micros, _} = dt.microsecond
    secs_since_midnight = dt.hour * 3600 + dt.minute * 60 + dt.second
    ps = (secs_since_midnight * 1_000_000 + micros) * 1_000_000
    {:array, [{:int, year}, {:int, day_of_year}, {:int, ps}]}
  end

  def encode_chain_block_no(:origin), do: {:array, [{:uint, 0}]}
  def encode_chain_block_no(bno) when is_integer(bno), do: {:array, [{:uint, 1}, {:uint, bno}]}

  def encode_interpreter(eras, stability_window) when is_list(eras) do
    {:array,
     Enum.map(eras, fn era ->
       start_bound = encode_bound(era.start_time_ms, era.start_slot, era.start_epoch)

       end_bound =
         if era.end_slot == nil do
           nil
         else
           encode_bound(era.end_time_ms, era.end_slot, era.end_epoch)
         end

       safe_zone =
         if era.end_slot == nil do
           {:array, [{:uint, 0}, {:uint, stability_window}, {:array, [{:uint, 0}]}]}
         else
           {:array,
            [
              {:uint, 0},
              {:uint, Map.get(era, :randomness_stabilisation_window, stability_window)},
              {:array, [{:uint, 0}]}
            ]}
         end

       genesis_window = Map.get(era, :randomness_stabilisation_window, stability_window)

       era_params =
         {:array,
          [
            {:uint, era.epoch_size},
            {:uint, era.slot_length_ms},
            safe_zone,
            {:uint, genesis_window}
          ]}

       {:array, [start_bound, end_bound, era_params]}
     end)}
  end

  def encode_bound(time_ms, slot, epoch) do
    {:array, [{:int, time_ms * 1_000_000_000}, {:uint, slot}, {:uint, epoch}]}
  end

  def encode_genesis_config(cfg) when is_map(cfg) do
    {asc_num, asc_den} = cfg.active_slot_coeff
    pp = cfg.protocol_params

    pp_list = [
      {:uint, Map.get(pp, :min_fee_a, 44)},
      {:uint, Map.get(pp, :min_fee_b, 155_381)},
      {:uint, Map.get(pp, :max_block_body_size, 65_536)},
      {:uint, Map.get(pp, :max_tx_size, 16_384)},
      {:uint, Map.get(pp, :max_block_header_size, 1_100)},
      {:uint, Map.get(pp, :key_deposit, 2_000_000)},
      {:uint, Map.get(pp, :pool_deposit, 500_000_000)},
      {:uint, Map.get(pp, :pool_retire_max_epoch, 18)},
      {:uint, Map.get(pp, :n_opt, 150)},
      encode_rational(Map.get(pp, :a0, {3, 10})),
      encode_rational(Map.get(pp, :rho, {3, 1_000})),
      encode_rational(Map.get(pp, :tau, {2, 10})),
      encode_rational(Map.get(pp, :d, {1, 1})),
      {:array, [{:uint, 0}]},
      {:array,
       [
         {:uint, elem(Map.get(pp, :protocol_version, {2, 0}), 0)},
         {:uint, elem(Map.get(pp, :protocol_version, {2, 0}), 1)}
       ]},
      {:uint, Map.get(pp, :min_utxo_value, 1_000_000)},
      {:uint, Map.get(pp, :min_pool_cost, 340_000_000)}
    ]

    {:array,
     [
       encode_system_start(cfg.system_start_ms),
       {:uint, cfg.network_magic},
       {:uint, cfg.network_id},
       {:array, [{:uint, asc_num}, {:uint, asc_den}]},
       {:uint, cfg.security_param},
       {:uint, cfg.epoch_length},
       {:uint, cfg.slots_per_kes_period},
       {:uint, cfg.max_kes_evolutions},
       {:uint, cfg.slot_length_ms * 1_000},
       {:uint, Map.get(cfg, :update_quorum, 5)},
       {:uint, cfg.max_lovelace_supply},
       {:array, pp_list},
       {:map, []},
       {:map, []},
       {:array, [{:map, []}, {:map, []}]}
     ]}
  end

  def encode_pparams(pp) when is_map(pp) do
    {pv_maj, pv_min} = pp.protocol_version
    pool_vt = pp.pool_voting_thresholds
    drep_vt = pp.drep_voting_thresholds

    {:array,
     [
       {:uint, pp.min_fee_a},
       {:uint, pp.min_fee_b},
       {:uint, pp.max_block_body_size},
       {:uint, pp.max_tx_size},
       {:uint, pp.max_block_header_size},
       {:uint, pp.key_deposit},
       {:uint, pp.pool_deposit},
       {:uint, pp.pool_retire_max_epoch},
       {:uint, pp.n_opt},
       encode_rational(pp.a0),
       encode_rational(pp.rho),
       encode_rational(pp.tau),
       {:array, [{:uint, pv_maj}, {:uint, pv_min}]},
       {:uint, pp.min_pool_cost},
       {:uint, pp.coins_per_utxo_byte},
       encode_cost_models(pp.cost_models),
       {:array, [encode_rational(pp.price_mem), encode_rational(pp.price_step)]},
       {:array, [{:uint, pp.max_tx_ex_units.mem}, {:uint, pp.max_tx_ex_units.steps}]},
       {:array, [{:uint, pp.max_block_ex_units.mem}, {:uint, pp.max_block_ex_units.steps}]},
       {:uint, pp.max_val_size},
       {:uint, pp.collateral_percentage},
       {:uint, pp.max_collateral_inputs},
       {:array,
        [
          encode_rational(pool_vt.motion_no_confidence),
          encode_rational(pool_vt.committee_normal),
          encode_rational(pool_vt.committee_no_confidence),
          encode_rational(pool_vt.hard_fork_initiation),
          encode_rational(pool_vt.security_voting_threshold)
        ]},
       {:array,
        [
          encode_rational(drep_vt.motion_no_confidence),
          encode_rational(drep_vt.committee_normal),
          encode_rational(drep_vt.committee_no_confidence),
          encode_rational(drep_vt.update_constitution),
          encode_rational(drep_vt.hard_fork_initiation),
          encode_rational(drep_vt.pp_network_group),
          encode_rational(drep_vt.pp_economic_group),
          encode_rational(drep_vt.pp_technical_group),
          encode_rational(drep_vt.pp_governance_group),
          encode_rational(drep_vt.treasury_withdrawal)
        ]},
       {:uint, pp.committee_min_size},
       {:uint, pp.committee_max_term_length},
       {:uint, pp.gov_action_lifetime},
       {:uint, pp.gov_action_deposit},
       {:uint, pp.drep_deposit},
       {:uint, pp.drep_activity},
       encode_rational(pp.ref_script_base)
     ]}
  end

  def encode_rational({0, d}) when is_integer(d) and d > 0 do
    {:tag, 30, {:array, [{:int, 0}, {:uint, 1}]}}
  end

  def encode_rational({n, d}) when is_integer(n) and is_integer(d) and d > 0 do
    g = Integer.gcd(abs(n), d)
    {:tag, 30, {:array, [{:int, div(n, g)}, {:uint, div(d, g)}]}}
  end

  def encode_cost_models(cms) when is_map(cms) do
    entries =
      cms
      |> Enum.map(fn
        {:v1, vals} -> {0, vals}
        {:v2, vals} -> {1, vals}
        {:v3, vals} -> {2, vals}
        {:v4, vals} -> {3, vals}
        {k, vals} when is_integer(k) -> {k, vals}
      end)
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {lang_idx, vals} ->
        {{:uint, lang_idx}, {:array, Enum.map(vals, &{:int, &1})}}
      end)

    {:map, entries}
  end

  def encode_utxo_map(utxos) when is_map(utxos) do
    entries =
      utxos
      |> Enum.sort_by(fn {{tx_id, idx}, _} -> {tx_id, idx} end)
      |> Enum.map(fn {{tx_id, idx}, raw_txout} ->
        out_term =
          case raw_txout do
            bin when is_binary(bin) -> {:raw, bin}
            term -> term
          end

        {{:array, [{:bytes, tx_id}, {:uint, idx}]}, out_term}
      end)

    {:map, entries}
  end

  def encode_credential({tag, hash}) when tag in [0, 1] and byte_size(hash) == 28 do
    {:array, [{:uint, tag}, {:bytes, hash}]}
  end

  def encode_drep({0, kh}), do: {:array, [{:uint, 0}, {:bytes, kh}]}
  def encode_drep({1, sh}), do: {:array, [{:uint, 1}, {:bytes, sh}]}
  def encode_drep(:always_abstain), do: {:array, [{:uint, 2}]}
  def encode_drep(:always_no_confidence), do: {:array, [{:uint, 3}]}
  def encode_drep({:key_hash, kh}), do: {:array, [{:uint, 0}, {:bytes, kh}]}
  def encode_drep({:script_hash, sh}), do: {:array, [{:uint, 1}, {:bytes, sh}]}

  def encode_stake_pools(pool_ids) when is_list(pool_ids) do
    sorted = Enum.sort(pool_ids)
    {:tag, 258, {:array, Enum.map(sorted, &{:bytes, &1})}}
  end

  def encode_stake_distribution(entries) when is_map(entries) do
    sorted =
      entries
      |> Enum.sort_by(fn {pid, _} -> pid end)
      |> Enum.map(fn {pid, %{stake: stake, total_stake: total, vrf_hash: vrf}} ->
        {{:bytes, pid}, {:array, [encode_rational({stake, max(total, 1)}), {:bytes, vrf}]}}
      end)

    {:map, sorted}
  end

  def encode_stake_distribution2(%{pools: entries, total_stake: total_active}) do
    sorted =
      entries
      |> Enum.sort_by(fn {pid, _} -> pid end)
      |> Enum.map(fn {pid, %{stake: stake, total_stake: total, vrf_hash: vrf} = entry} ->
        base = [encode_rational({stake, max(total, 1)}), {:uint, stake}, {:bytes, vrf}]

        elems =
          case Map.get(entry, :bls_key) do
            {pk, pop} when is_binary(pk) and is_binary(pop) ->
              base ++ [{:array, [{:bytes, pk}, {:bytes, pop}]}]

            _ ->
              base
          end

        {{:bytes, pid}, {:array, elems}}
      end)

    {:array, [{:map, sorted}, {:uint, total_active}]}
  end

  def encode_gov_state(gs) when is_map(gs) do
    roots_term = encode_gov_roots(gs.proposals_roots)
    props_term = {:array, Enum.map(gs.proposals, &encode_gov_action_state/1)}

    committee_term =
      encode_strict_maybe_committee(
        gs.committee_present,
        gs.committee_members,
        gs.committee_quorum
      )

    const_term = encode_gov_constitution(gs.constitution)
    cur_pp_term = encode_pparams(gs.cur_pparams)
    prev_pp_term = encode_pparams(gs.prev_pparams)
    future_pp_term = encode_future_pparams(gs)
    pulser_term = encode_drep_pulsing_state(gs.drep_pulser_ratify, gs)

    {:array,
     [
       {:array, [roots_term, props_term]},
       committee_term,
       const_term,
       cur_pp_term,
       prev_pp_term,
       future_pp_term,
       pulser_term
     ]}
  end

  defp encode_gov_roots(roots) do
    [
      Map.get(roots, :protocol_parameters),
      Map.get(roots, :hard_fork),
      Map.get(roots, :constitutional_committee),
      Map.get(roots, :constitution)
    ]
    |> Enum.map(&encode_strict_maybe_gaid/1)
    |> then(&{:array, &1})
  end

  defp encode_strict_maybe_gaid(nil), do: {:array, []}
  defp encode_strict_maybe_gaid(gaid), do: {:array, [Governance.encode_gov_action_id(gaid)]}

  defp encode_strict_maybe_committee(false, _members, _quorum), do: {:array, []}

  defp encode_strict_maybe_committee(true, members, quorum) do
    member_entries =
      members
      |> Enum.sort_by(fn {cred, _exp} -> cred_sort_key(cred) end)
      |> Enum.map(fn {cred, expiry} -> {encode_credential(cred), {:uint, expiry}} end)

    {:array, [{:array, [{:map, member_entries}, encode_rational(quorum)]}]}
  end

  def encode_gov_constitution(%{anchor: anc, guardrails_script: sh}) do
    anc_term =
      case anc do
        {url, hash} when is_binary(url) and is_binary(hash) ->
          {:array, [{:text, url}, {:bytes, hash}]}

        _ ->
          {:array, [{:text, ""}, {:bytes, <<0::256>>}]}
      end

    sh_term = if is_binary(sh), do: {:bytes, sh}, else: nil
    {:array, [anc_term, sh_term]}
  end

  def encode_gov_constitution(_),
    do: encode_gov_constitution(%{anchor: nil, guardrails_script: nil})

  def encode_stake_snapshots(%{pools: pools, mark_total: mt, set_total: st, go_total: gt}) do
    entries =
      pools
      |> Enum.sort_by(fn {pid, _} -> pid end)
      |> Enum.map(fn {pid, snap} ->
        {{:bytes, pid}, {:array, [{:uint, snap.mark}, {:uint, snap.set}, {:uint, snap.go}]}}
      end)

    {:array, [{:map, entries}, {:uint, mt}, {:uint, st}, {:uint, gt}]}
  end

  def encode_committee_members_state(%{committee: cms, threshold: thresh, epoch: ep}) do
    entries =
      cms
      |> Enum.sort_by(fn {cred, _} -> cred_sort_key(cred) end)
      |> Enum.map(fn {cred, m} ->
        val =
          {:array,
           [
             encode_hot_cred_auth_status(m.hot_status),
             {:uint, encode_member_status(m.status)},
             encode_maybe_uint(m.expiration),
             encode_next_epoch_change(m.next_epoch_change)
           ]}

        {encode_credential(cred), val}
      end)

    thresh_term =
      case thresh do
        nil -> {:array, []}
        q -> {:array, [encode_rational(q)]}
      end

    {:array, [{:map, entries}, thresh_term, {:uint, ep}]}
  end

  defp encode_hot_cred_auth_status({:authorized, cred}),
    do: {:array, [{:uint, 0}, encode_credential(cred)]}

  defp encode_hot_cred_auth_status(:not_authorized), do: {:array, [{:uint, 1}]}

  defp encode_hot_cred_auth_status({:resigned, nil}),
    do: {:array, [{:uint, 2}, {:array, []}]}

  defp encode_hot_cred_auth_status({:resigned, {url, hash}}),
    do: {:array, [{:uint, 2}, {:array, [{:array, [{:text, url}, {:bytes, hash}]}]}]}

  defp encode_member_status(:active), do: 0
  defp encode_member_status(:expired), do: 1
  defp encode_member_status(:unrecognized), do: 2

  defp encode_maybe_uint(nil), do: {:array, []}
  defp encode_maybe_uint(n) when is_integer(n) and n >= 0, do: {:array, [{:uint, n}]}

  defp encode_next_epoch_change(:to_be_enacted), do: {:array, [{:uint, 0}]}
  defp encode_next_epoch_change(:to_be_removed), do: {:array, [{:uint, 1}]}
  defp encode_next_epoch_change(:no_change_expected), do: {:array, [{:uint, 2}]}
  defp encode_next_epoch_change(:to_be_expired), do: {:array, [{:uint, 3}]}

  defp encode_next_epoch_change({:term_adjusted, ep}) when is_integer(ep) and ep >= 0,
    do: {:array, [{:uint, 4}, {:uint, ep}]}

  def encode_gov_action_state(prop) do
    cc_map = encode_cred_votes_map(Map.get(prop, :committee_votes, %{}))
    drep_map = encode_cred_votes_map(Map.get(prop, :drep_votes, %{}))

    spo_entries =
      prop
      |> Map.get(:spo_votes, %{})
      |> Enum.sort_by(fn {pid, _} -> pid end)
      |> Enum.map(fn {pid, vote} -> {{:bytes, pid}, encode_vote_value(vote)} end)

    proc_term =
      Governance.encode_proposal_procedure(
        {prop.deposit, prop.return_account, prop.action, prop.anchor || {"", <<0::256>>}}
      )

    {:array,
     [
       Governance.encode_gov_action_id(prop.id),
       cc_map,
       drep_map,
       {:map, spo_entries},
       proc_term,
       {:uint, prop.proposed_in},
       {:uint, prop.expires_after}
     ]}
  end

  defp encode_cred_votes_map(votes) do
    entries =
      votes
      |> Enum.sort_by(fn {cred, _} -> cred_sort_key(cred) end)
      |> Enum.map(fn {cred, vote} -> {encode_credential(cred), encode_vote_value(vote)} end)

    {:map, entries}
  end

  defp encode_vote_value(:no), do: {:uint, 0}
  defp encode_vote_value(:yes), do: {:uint, 1}
  defp encode_vote_value(:abstain), do: {:uint, 2}
  defp encode_vote_value(v) when v in [0, 1, 2], do: {:uint, v}
  defp encode_vote_value(_other), do: {:uint, 2}

  defp encode_drep_pulsing_state(%{snapshot: snap, ratify_state: rs}, _gs) do
    snap_term = encode_pulsing_snapshot(snap)
    rs_term = encode_ratify_state(rs)
    {:array, [snap_term, rs_term]}
  end

  defp encode_drep_pulsing_state(_nil_or_incomplete, gs) do
    snap = %{
      proposals: gs.proposals,
      drep_distr: Map.get(gs, :drep_distr, %{}),
      drep_state: Map.get(gs, :dreps, %{}),
      pool_distr: Map.get(gs, :pool_distr, %{})
    }

    rs = %{
      enact_state: %{
        committee_present: gs.committee_present,
        committee_members: gs.committee_members,
        committee_quorum: gs.committee_quorum,
        constitution: gs.constitution,
        cur_pparams: gs.cur_pparams,
        prev_pparams: gs.prev_pparams,
        treasury: Map.get(gs, :treasury, 0),
        withdrawals: %{},
        roots: gs.proposals_roots
      },
      enacted: [],
      expired: MapSet.new(),
      delayed: false
    }

    {:array, [encode_pulsing_snapshot(snap), encode_ratify_state(rs)]}
  end

  defp encode_pulsing_snapshot(snap) do
    props_term = {:array, Enum.map(snap.proposals, &encode_gov_action_state/1)}

    drep_distr_entries =
      snap.drep_distr
      |> Enum.sort_by(fn {drep, _} -> drep_sort_key(drep) end)
      |> Enum.map(fn {drep, coin} -> {encode_drep(drep), {:uint, coin}} end)

    drep_state_entries =
      snap.drep_state
      |> Enum.sort_by(fn {cred, _} -> cred_sort_key(cred) end)
      |> Enum.map(fn {cred, info} -> {encode_credential(cred), encode_drep_entry(info)} end)

    pool_distr_entries =
      snap.pool_distr
      |> Enum.sort_by(fn {pid, _} -> pid end)
      |> Enum.map(fn {pid, coin} -> {{:bytes, pid}, {:uint, coin}} end)

    {:array,
     [
       props_term,
       {:map, drep_distr_entries},
       {:map, drep_state_entries},
       {:map, pool_distr_entries}
     ]}
  end

  defp encode_ratify_state(rs) do
    es = rs.enact_state

    withdrawals_entries =
      es.withdrawals
      |> Enum.sort_by(fn {cred, _} -> cred_sort_key(cred) end)
      |> Enum.map(fn {cred, coin} -> {encode_credential(cred), {:uint, coin}} end)

    es_term =
      {:array,
       [
         encode_strict_maybe_committee(
           es.committee_present,
           es.committee_members,
           es.committee_quorum
         ),
         encode_gov_constitution(es.constitution),
         encode_pparams(es.cur_pparams),
         encode_pparams(es.prev_pparams),
         {:uint, es.treasury},
         {:map, withdrawals_entries},
         encode_gov_roots(es.roots)
       ]}

    enacted_term = {:array, Enum.map(rs.enacted, &encode_gov_action_state/1)}

    expired_term =
      {:tag, 258,
       {:array,
        rs.expired
        |> Enum.sort()
        |> Enum.map(&Governance.encode_gov_action_id/1)}}

    {:array, [es_term, enacted_term, expired_term, rs.delayed]}
  end

  def encode_drep_entry(info) do
    anchor =
      case Map.get(info, :anchor) do
        nil -> {:array, []}
        {url, hash} -> {:array, [{:array, [{:text, url}, {:bytes, hash}]}]}
      end

    delegators =
      info
      |> Map.get(:delegators, Map.get(info, :delegs, []))
      |> Enum.sort_by(&cred_sort_key/1)
      |> Enum.map(&encode_credential/1)

    {:array,
     [
       {:uint, Map.get(info, :expiry, 0)},
       anchor,
       {:uint, Map.get(info, :deposit, 0)},
       {:tag, 258, {:array, delegators}}
     ]}
  end

  def encode_pool_state(%{pools: pools, future_pools: future_pools, retiring: retiring}) do
    encode_pools_map = fn m ->
      entries =
        m
        |> Enum.sort_by(fn {pid, _} -> pid end)
        |> Enum.map(fn {pid, params} -> {{:bytes, pid}, encode_pool_params(pid, params)} end)

      {:map, entries}
    end

    retiring_entries =
      retiring
      |> Enum.sort_by(fn {pid, _} -> pid end)
      |> Enum.map(fn {pid, epoch} -> {{:bytes, pid}, {:uint, epoch}} end)

    {:array,
     [
       encode_pools_map.(pools),
       encode_pools_map.(future_pools),
       {:map, retiring_entries}
     ]}
  end

  def encode_pool_params(pid, pool) when is_map(pool) do
    vrf = Map.get(pool, :vrf) || Map.get(pool, :vrf_key_hash, <<0::256>>)
    pledge = Map.get(pool, :pledge, 0)
    cost = Map.get(pool, :cost, 0)
    margin = Map.get(pool, :margin, {0, 1})

    reward_acct_term = encode_pool_reward_account(Map.get(pool, :reward_account))

    owners =
      pool
      |> Map.get(:owners, [])
      |> Enum.to_list()
      |> Enum.sort()
      |> Enum.map(&{:bytes, &1})

    relays =
      pool
      |> Map.get(:relays, [])
      |> Enum.map(&Certificates.encode_relay/1)

    meta_term =
      case Map.get(pool, :metadata) do
        {url, hash} when is_binary(url) and is_binary(hash) ->
          Certificates.encode_pool_metadata({url, hash})

        _ ->
          nil
      end

    {:array,
     [
       {:bytes, pid},
       {:bytes, vrf},
       {:uint, pledge},
       {:uint, cost},
       encode_rational(margin),
       reward_acct_term,
       {:tag, 258, {:array, owners}},
       {:array, relays},
       meta_term
     ]}
  end

  def encode_drep_stake_distr(distr) when is_map(distr) do
    entries =
      distr
      |> Enum.sort_by(fn {drep, _} -> drep_sort_key(drep) end)
      |> Enum.map(fn {drep, coin} -> {encode_drep(drep), {:uint, coin}} end)

    {:map, entries}
  end

  def encode_spo_stake_distr(distr) when is_map(distr) do
    entries =
      distr
      |> Enum.sort_by(fn {pid, _} -> pid end)
      |> Enum.map(fn {pid, coin} -> {{:bytes, pid}, {:uint, coin}} end)

    {:map, entries}
  end

  defp encode_pool_reward_account(bin) when is_binary(bin), do: {:bytes, bin}

  defp encode_pool_reward_account({net, {0, kh}}) when is_integer(net) and is_binary(kh) do
    {:bytes, <<0xE::4, net::4, kh::binary>>}
  end

  defp encode_pool_reward_account({net, {1, sh}}) when is_integer(net) and is_binary(sh) do
    {:bytes, <<0xF::4, net::4, sh::binary>>}
  end

  defp encode_pool_reward_account(_), do: {:bytes, <<0xE0, 0::224>>}

  defp encode_future_pparams(gs) do
    solidified? = Map.get(gs, :future_pparams_solidified, true)
    predicted? = Map.get(gs, :future_pparams_predicted, true)
    force_none? = Map.get(gs, :future_pparams_none, false)

    next_pp =
      case Map.get(gs, :drep_pulser_ratify) do
        %{ratify_state: %{enact_state: %{cur_pparams: pp}}} when not is_nil(pp) -> pp
        _ -> nil
      end

    cond do
      force_none? ->
        {:array, [{:uint, 0}]}

      solidified? and next_pp != nil and next_pp != gs.cur_pparams ->
        {:array, [{:uint, 1}, encode_pparams(next_pp)]}

      solidified? ->
        {:array, [{:uint, 0}]}

      predicted? and next_pp != nil and next_pp != gs.cur_pparams ->
        {:array, [{:uint, 2}, {:array, [encode_pparams(next_pp)]}]}

      true ->
        {:array, [{:uint, 2}, {:array, []}]}
    end
  end

  defp cred_sort_key({1, hash}), do: {0, hash}
  defp cred_sort_key({0, hash}), do: {1, hash}

  defp drep_sort_key({0, kh}), do: {0, 1, kh}
  defp drep_sort_key({:key_hash, kh}), do: {0, 1, kh}
  defp drep_sort_key({1, sh}), do: {0, 0, sh}
  defp drep_sort_key({:script_hash, sh}), do: {0, 0, sh}
  defp drep_sort_key(:always_abstain), do: {2, 0, <<>>}
  defp drep_sort_key(:always_no_confidence), do: {3, 0, <<>>}

  defp decode_maybe_set_items(%Annotated{term: nil}, _item_fn), do: {:ok, nil}

  defp decode_maybe_set_items(%Annotated{term: {k, []}}, _item_fn)
       when k in [:array, :array_indef] do
    {:ok, nil}
  end

  defp decode_maybe_set_items(%Annotated{term: {k, [inner_ann]}} = ann, item_fn)
       when k in [:array, :array_indef] do
    case decode_set_items(inner_ann, item_fn) do
      {:ok, items} -> {:ok, items}
      {:error, _} -> decode_set_items(ann, item_fn)
    end
  end

  defp decode_maybe_set_items(ann, item_fn), do: decode_set_items(ann, item_fn)

  defp decode_member_status(%Annotated{term: {:uint, 0}}), do: {:ok, :active}
  defp decode_member_status(%Annotated{term: {:uint, 1}}), do: {:ok, :expired}
  defp decode_member_status(%Annotated{term: {:uint, 2}}), do: {:ok, :unrecognized}
  defp decode_member_status(_), do: {:error, :invalid_member_status}

  defp decode_set_items(%Annotated{term: {:tag, 258, %Annotated{term: {k, items}}}}, item_fn)
       when k in [:array, :array_indef] do
    decode_list_items(items, item_fn)
  end

  defp decode_set_items(%Annotated{term: {k, items}}, item_fn)
       when k in [:array, :array_indef] do
    decode_list_items(items, item_fn)
  end

  defp decode_set_items(_, _), do: {:error, :invalid_set}

  defp decode_list_items(items, item_fn) do
    Enum.reduce_while(items, {:ok, []}, fn item, {:ok, acc} ->
      case item_fn.(item) do
        {:ok, parsed} -> {:cont, {:ok, [parsed | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, list} -> {:ok, Enum.reverse(list)}
      err -> err
    end
  end

  defp extract_set_raw(%Annotated{term: {:tag, 258, %Annotated{term: {k, items}}}})
       when k in [:array, :array_indef] do
    {:ok, items}
  end

  defp extract_set_raw(%Annotated{term: {k, items}}) when k in [:array, :array_indef],
    do: {:ok, items}

  defp extract_set_raw(_), do: {:error, :invalid_set}

  defp decode_hash28(%Annotated{term: {:bytes, b}}) when byte_size(b) == 28, do: {:ok, b}
  defp decode_hash28(_), do: {:error, :invalid_hash28}

  defp decode_bytes(%Annotated{term: {:bytes, b}}), do: {:ok, b}
  defp decode_bytes(_), do: {:error, :invalid_bytes}

  defp decode_credential(%Annotated{
         term: {:array, [%Annotated{term: {:uint, tag}}, %Annotated{term: {:bytes, hash}}]}
       })
       when tag in [0, 1] and byte_size(hash) == 28 do
    {:ok, {tag, hash}}
  end

  defp decode_credential(_), do: {:error, :invalid_credential}

  defp decode_drep(%Annotated{
         term: {:array, [%Annotated{term: {:uint, 0}}, %Annotated{term: {:bytes, hash}}]}
       })
       when byte_size(hash) == 28 do
    {:ok, {0, hash}}
  end

  defp decode_drep(%Annotated{
         term: {:array, [%Annotated{term: {:uint, 1}}, %Annotated{term: {:bytes, hash}}]}
       })
       when byte_size(hash) == 28 do
    {:ok, {1, hash}}
  end

  defp decode_drep(%Annotated{term: {:array, [%Annotated{term: {:uint, 2}}]}}) do
    {:ok, :always_abstain}
  end

  defp decode_drep(%Annotated{term: {:array, [%Annotated{term: {:uint, 3}}]}}) do
    {:ok, :always_no_confidence}
  end

  defp decode_drep(_), do: {:error, :invalid_drep}

  defp decode_tx_in(%Annotated{
         term: {:array, [%Annotated{term: {:bytes, tx_id}}, %Annotated{term: {:uint, idx}}]}
       })
       when byte_size(tx_id) == 32 do
    {:ok, {tx_id, idx}}
  end

  defp decode_tx_in(_), do: {:error, :invalid_tx_in}
end
