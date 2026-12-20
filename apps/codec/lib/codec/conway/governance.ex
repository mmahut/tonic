defmodule Codec.Conway.Governance do
  alias Cbor.Annotated
  alias Codec.Conway.{Address, Certificates, Helpers, Plutus}

  @pparam_keys MapSet.new([
                 0,
                 1,
                 2,
                 3,
                 4,
                 5,
                 6,
                 7,
                 8,
                 9,
                 10,
                 11,
                 16,
                 17,
                 18,
                 19,
                 20,
                 21,
                 22,
                 23,
                 24,
                 25,
                 26,
                 27,
                 28,
                 29,
                 30,
                 31,
                 32,
                 33
               ])

  @dijkstra_pparam_keys MapSet.union(@pparam_keys, MapSet.new(34..56))

  def decode_anchor(%Annotated{} = ann, opts \\ []) do
    with {:ok, [url_ann, hash_ann]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, url} <- Helpers.decode_bounded_text(url_ann, 128, opts),
         {:ok, hash} <- Helpers.decode_fixed_bytes(hash_ann, 32, opts) do
      {:ok, {url, hash}}
    else
      _ -> {:error, :invalid_anchor}
    end
  end

  def encode_anchor({url, hash}), do: {:array, [{:text, url}, {:bytes, hash}]}

  def decode_drep(%Annotated{} = ann, opts \\ []) do
    with {:ok, [tag_ann | rest]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_ann) do
      case {tag, rest} do
        {0, [h_ann]} ->
          with {:ok, h} <- Helpers.decode_fixed_bytes(h_ann, 28, opts),
               do: {:ok, {:key_hash, h}}

        {1, [h_ann]} ->
          with {:ok, h} <- Helpers.decode_fixed_bytes(h_ann, 28, opts),
               do: {:ok, {:script_hash, h}}

        {2, []} ->
          {:ok, :always_abstain}

        {3, []} ->
          {:ok, :always_no_confidence}

        _ ->
          {:error, :invalid_drep}
      end
    else
      _ -> {:error, :invalid_drep}
    end
  end

  def encode_drep({:key_hash, h}), do: {:array, [{:uint, 0}, {:bytes, h}]}
  def encode_drep({:script_hash, h}), do: {:array, [{:uint, 1}, {:bytes, h}]}
  def encode_drep(:always_abstain), do: {:array, [{:uint, 2}]}
  def encode_drep(:always_no_confidence), do: {:array, [{:uint, 3}]}

  def decode_gov_action_id(%Annotated{} = ann, opts \\ []) do
    with {:ok, [tx_ann, idx_ann]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, tx} <- Helpers.decode_fixed_bytes(tx_ann, 32, opts),
         {:ok, idx} <- Helpers.decode_uint_range(idx_ann, 0, Helpers.max_uint16()) do
      {:ok, {tx, idx}}
    else
      _ -> {:error, :invalid_gov_action_id}
    end
  end

  def encode_gov_action_id({tx, idx}), do: {:array, [{:bytes, tx}, {:uint, idx}]}

  def decode_constitution(%Annotated{} = ann, opts \\ []) do
    with {:ok, [anchor_ann, script_ann]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, anchor} <- decode_anchor(anchor_ann, opts),
         {:ok, script} <-
           Helpers.decode_nullable(script_ann, &Helpers.decode_fixed_bytes(&1, 28, opts)) do
      {:ok, {anchor, script}}
    else
      _ -> {:error, :invalid_constitution}
    end
  end

  def encode_constitution({anchor, script}) do
    {:array, [encode_anchor(anchor), Helpers.encode_nullable(script, &{:bytes, &1})]}
  end

  def decode_vote(%Annotated{} = ann), do: Helpers.decode_uint_range(ann, 0, 2)
  def encode_vote(v), do: {:uint, v}

  def decode_voter(%Annotated{} = ann, opts \\ []) do
    with {:ok, [tag_ann, hash_ann]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint_range(tag_ann, 0, 4),
         {:ok, hash} <- Helpers.decode_fixed_bytes(hash_ann, 28, opts) do
      {:ok, {tag, hash}}
    else
      _ -> {:error, :invalid_voter}
    end
  end

  def encode_voter({tag, hash}), do: {:array, [{:uint, tag}, {:bytes, hash}]}

  def decode_voting_procedure(%Annotated{} = ann, opts \\ []) do
    with {:ok, [vote_ann, anchor_ann]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, vote} <- decode_vote(vote_ann),
         {:ok, anchor} <- Helpers.decode_nullable(anchor_ann, &decode_anchor(&1, opts)) do
      {:ok, {vote, anchor}}
    else
      _ -> {:error, :invalid_voting_procedure}
    end
  end

  def encode_voting_procedure({vote, anchor}) do
    {:array, [encode_vote(vote), Helpers.encode_nullable(anchor, &encode_anchor/1)]}
  end

  def decode_voting_procedures(%Annotated{} = ann, opts \\ []) do
    Helpers.decode_map_unique(
      ann,
      &decode_voter(&1, opts),
      fn inner ->
        Helpers.decode_map_unique(
          inner,
          &decode_gov_action_id(&1, opts),
          &decode_voting_procedure(&1, opts),
          nonempty: true
        )
      end,
      nonempty: true
    )
  end

  def encode_voting_procedures(entries) do
    sorted_entries = Enum.sort_by(entries, fn {voter, _} -> voter_sort_key(voter) end)

    {:map,
     Enum.map(sorted_entries, fn {voter, votes} ->
       sorted_votes = Enum.sort_by(votes, fn {gaid, _} -> gaid end)

       {encode_voter(voter),
        {:map,
         Enum.map(sorted_votes, fn {gaid, proc} ->
           {encode_gov_action_id(gaid), encode_voting_procedure(proc)}
         end)}}
     end)}
  end

  defp voter_sort_key({0, h}), do: {0, 1, h}
  defp voter_sort_key({1, h}), do: {0, 0, h}
  defp voter_sort_key({2, h}), do: {1, 1, h}
  defp voter_sort_key({3, h}), do: {1, 0, h}
  defp voter_sort_key({4, h}), do: {2, 0, h}

  def decode_pool_voting_thresholds(%Annotated{} = ann, opts \\ []) do
    with {:ok, items} when length(items) == 5 <- Helpers.decode_array(ann) do
      Helpers.map_ok(items, &Helpers.decode_unit_interval(&1, opts))
    else
      _ -> {:error, :invalid_pool_voting_thresholds}
    end
  end

  def encode_pool_voting_thresholds(list) do
    {:array, Enum.map(list, &Helpers.encode_rational/1)}
  end

  def decode_drep_voting_thresholds(%Annotated{} = ann, opts \\ []) do
    with {:ok, items} when length(items) == 10 <- Helpers.decode_array(ann) do
      Helpers.map_ok(items, &Helpers.decode_unit_interval(&1, opts))
    else
      _ -> {:error, :invalid_drep_voting_thresholds}
    end
  end

  def encode_drep_voting_thresholds(list) do
    {:array, Enum.map(list, &Helpers.encode_rational/1)}
  end

  def decode_ex_unit_prices(%Annotated{} = ann, opts \\ []) do
    with {:ok, [mem_ann, step_ann]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, mem} <- Helpers.decode_nonnegative_interval(mem_ann, opts),
         {:ok, step} <- Helpers.decode_nonnegative_interval(step_ann, opts) do
      {:ok, {mem, step}}
    else
      _ -> {:error, :invalid_ex_unit_prices}
    end
  end

  def encode_ex_unit_prices({mem, step}) do
    {:array, [Helpers.encode_rational(mem), Helpers.encode_rational(step)]}
  end

  def decode_cost_models(%Annotated{} = ann) do
    Helpers.decode_map_unique(
      ann,
      &Helpers.decode_uint_range(&1, 0, 255),
      fn a -> Helpers.decode_list(a, &Helpers.decode_int64/1) end
    )
  end

  def encode_cost_models(entries) do
    sorted = Enum.sort_by(entries, &elem(&1, 0))

    {:map,
     Enum.map(sorted, fn {lang, vals} ->
       {{:uint, lang}, {:array, Enum.map(vals, &{:int, &1})}}
     end)}
  end

  def decode_protocol_version(%Annotated{} = ann, opts_or_era \\ :conway) do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)
    max_maj = if era in [:dijkstra, :dijkstra_sub], do: 13, else: 12

    with {:ok, [maj_ann, min_ann]} <- Helpers.decode_array(ann),
         {:ok, maj} <- Helpers.decode_uint_range(maj_ann, 0, max_maj),
         {:ok, min} <- Helpers.decode_uint_range(min_ann, 0, Helpers.max_uint32()) do
      {:ok, {maj, min}}
    else
      _ -> {:error, :invalid_protocol_version}
    end
  end

  def encode_protocol_version({maj, min}), do: {:array, [{:uint, maj}, {:uint, min}]}

  @legacy_pparam_keys MapSet.new(0..24)

  def decode_legacy_protocol_param_update(%Annotated{} = ann, opts \\ []) do
    with {:ok, fields} <- Helpers.decode_uint_map(ann, @legacy_pparam_keys) do
      decode_legacy_pparam_fields(Map.to_list(fields), %{}, opts)
    end
  end

  defp decode_legacy_pparam_fields([], acc, _opts), do: {:ok, acc}

  defp decode_legacy_pparam_fields([{k, v_ann} | rest], acc, opts) do
    case decode_legacy_pparam_value(k, v_ann, opts) do
      {:ok, val} -> decode_legacy_pparam_fields(rest, Map.put(acc, k, val), opts)
      {:error, _} = err -> err
    end
  end

  defp decode_legacy_pparam_value(12, ann, opts), do: Helpers.decode_unit_interval(ann, opts)

  defp decode_legacy_pparam_value(13, ann, opts) do
    with {:ok, [tag_a | rest]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_a) do
      case {tag, rest} do
        {0, []} ->
          {:ok, :neutral}

        {1, [b_a]} ->
          with {:ok, b} <- Helpers.decode_fixed_bytes(b_a, 32, opts), do: {:ok, {:nonce, b}}

        _ ->
          {:error, :invalid_extra_entropy}
      end
    end
  end

  defp decode_legacy_pparam_value(14, ann, opts), do: decode_protocol_version(ann, opts)
  defp decode_legacy_pparam_value(15, ann, _opts), do: Helpers.decode_uint(ann)
  defp decode_legacy_pparam_value(k, ann, opts), do: decode_pparam_value(k, ann, opts)

  def decode_protocol_param_update(%Annotated{} = ann, opts_or_era \\ :conway) do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)
    allowed = if era == :dijkstra, do: @dijkstra_pparam_keys, else: @pparam_keys

    with {:ok, fields} <- Helpers.decode_uint_map(ann, allowed) do
      decode_pparam_fields(Map.to_list(fields), [], opts)
    end
  end

  defp decode_pparam_fields([], acc, _opts), do: {:ok, Enum.sort_by(acc, &elem(&1, 0))}

  defp decode_pparam_fields([{k, v_ann} | rest], acc, opts) do
    case decode_pparam_value(k, v_ann, opts) do
      {:ok, v} -> decode_pparam_fields(rest, [{k, v} | acc], opts)
      {:error, _} = err -> err
    end
  end

  defp decode_pparam_value(k, ann, _opts) when k in [0, 1, 5, 6, 16, 17, 30, 31, 55, 56],
    do: Helpers.decode_uint(ann)

  defp decode_pparam_value(k, ann, _opts)
       when k in [2, 3, 7, 22, 28, 29, 32, 34, 35, 40, 41, 42, 45, 46, 48, 49],
       do: Helpers.decode_uint_range(ann, 0, Helpers.max_uint32())

  defp decode_pparam_value(36, ann, _opts),
    do: Helpers.decode_uint_range(ann, 1, Helpers.max_uint32())

  defp decode_pparam_value(k, ann, _opts) when k in [4, 8, 23, 24, 27, 43, 51, 52],
    do: Helpers.decode_uint_range(ann, 0, Helpers.max_uint16())

  defp decode_pparam_value(k, ann, opts) when k in [9, 33],
    do: Helpers.decode_nonnegative_interval(ann, opts)

  defp decode_pparam_value(k, ann, opts) when k in [37, 50] do
    case Helpers.decode_nonnegative_interval(ann, opts) do
      {:ok, {num, den}} when num * 10_000_000_000_000_000_000 >= den -> {:ok, {num, den}}
      _ -> {:error, :invalid_positive_interval}
    end
  end

  defp decode_pparam_value(38, ann, opts),
    do: Helpers.decode_nullable(ann, &Helpers.decode_nonnegative_interval(&1, opts))

  defp decode_pparam_value(k, ann, opts) when k in [10, 11, 39, 44, 54],
    do: Helpers.decode_unit_interval(ann, opts)

  defp decode_pparam_value(18, ann, _opts), do: decode_cost_models(ann)
  defp decode_pparam_value(19, ann, opts), do: decode_ex_unit_prices(ann, opts)

  defp decode_pparam_value(k, ann, opts) when k in [20, 21, 47],
    do: Plutus.decode_ex_units(ann, opts)

  defp decode_pparam_value(25, ann, opts), do: decode_pool_voting_thresholds(ann, opts)
  defp decode_pparam_value(26, ann, opts), do: decode_drep_voting_thresholds(ann, opts)

  defp decode_pparam_value(53, ann, _opts),
    do: Helpers.decode_nullable(ann, &Helpers.decode_uint_range(&1, 0, Helpers.max_uint32()))

  def encode_protocol_param_update(entries) do
    {:map, Enum.map(entries, fn {k, v} -> {{:uint, k}, encode_pparam_value(k, v)} end)}
  end

  defp encode_pparam_value(k, v)
       when k in [
              0,
              1,
              2,
              3,
              4,
              5,
              6,
              7,
              8,
              16,
              17,
              22,
              23,
              24,
              27,
              28,
              29,
              30,
              31,
              32,
              34,
              35,
              36,
              40,
              41,
              42,
              43,
              45,
              46,
              48,
              49,
              51,
              52,
              55,
              56
            ],
       do: {:uint, v}

  defp encode_pparam_value(k, v) when k in [9, 10, 11, 33, 37, 39, 44, 50, 54],
    do: Helpers.encode_rational(v)

  defp encode_pparam_value(38, v),
    do: Helpers.encode_nullable(v, &Helpers.encode_rational/1)

  defp encode_pparam_value(53, v),
    do: Helpers.encode_nullable(v, &{:uint, &1})

  defp encode_pparam_value(18, v), do: encode_cost_models(v)
  defp encode_pparam_value(19, v), do: encode_ex_unit_prices(v)
  defp encode_pparam_value(k, v) when k in [20, 21, 47], do: Plutus.encode_ex_units(v)
  defp encode_pparam_value(25, v), do: encode_pool_voting_thresholds(v)
  defp encode_pparam_value(26, v), do: encode_drep_voting_thresholds(v)

  def decode_gov_action(%Annotated{} = ann, opts_or_era \\ :conway) do
    opts = Helpers.normalize_opts(opts_or_era)

    with {:ok, [tag_ann | rest]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_ann) do
      case {tag, rest} do
        {0, [gaid_a, ppu_a, guard_a]} ->
          with {:ok, gaid} <- Helpers.decode_nullable(gaid_a, &decode_gov_action_id(&1, opts)),
               {:ok, ppu} <- decode_protocol_param_update(ppu_a, opts),
               {:ok, guard} <-
                 Helpers.decode_nullable(guard_a, &Helpers.decode_fixed_bytes(&1, 28, opts)) do
            {:ok, {:parameter_change, gaid, ppu, guard}}
          end

        {1, [gaid_a, pv_a]} ->
          with {:ok, gaid} <- Helpers.decode_nullable(gaid_a, &decode_gov_action_id(&1, opts)),
               {:ok, pv} <- decode_protocol_version(pv_a, opts) do
            {:ok, {:hard_fork, gaid, pv}}
          end

        {2, [wdrls_a, guard_a]} ->
          with {:ok, wdrls} <-
                 Helpers.decode_map_unique(
                   wdrls_a,
                   &Address.decode_reward_account(&1, opts),
                   &Helpers.decode_uint/1
                 ),
               {:ok, guard} <-
                 Helpers.decode_nullable(guard_a, &Helpers.decode_fixed_bytes(&1, 28, opts)) do
            {:ok, {:treasury_withdrawals, wdrls, guard}}
          end

        {3, [gaid_a]} ->
          with {:ok, gaid} <- Helpers.decode_nullable(gaid_a, &decode_gov_action_id(&1, opts)) do
            {:ok, {:no_confidence, gaid}}
          end

        {4, [gaid_a, remove_a, add_a, quorum_a]} ->
          with {:ok, gaid} <- Helpers.decode_nullable(gaid_a, &decode_gov_action_id(&1, opts)),
               {:ok, remove} <-
                 Helpers.decode_set(remove_a, &Certificates.decode_credential(&1, opts),
                   nonempty: false
                 ),
               {:ok, add} <-
                 Helpers.decode_map_unique(
                   add_a,
                   &Certificates.decode_credential(&1, opts),
                   &Helpers.decode_uint/1
                 ),
               {:ok, quorum} <- Helpers.decode_unit_interval(quorum_a, opts) do
            {:ok, {:update_committee, gaid, remove, add, quorum}}
          end

        {5, [gaid_a, const_a]} ->
          with {:ok, gaid} <- Helpers.decode_nullable(gaid_a, &decode_gov_action_id(&1, opts)),
               {:ok, const} <- decode_constitution(const_a, opts) do
            {:ok, {:new_constitution, gaid, const}}
          end

        {6, []} ->
          {:ok, :info_action}

        _ ->
          {:error, :invalid_gov_action}
      end
    else
      _ -> {:error, :invalid_gov_action}
    end
  end

  def encode_gov_action({:parameter_change, gaid, ppu, guard}) do
    {:array,
     [
       {:uint, 0},
       Helpers.encode_nullable(gaid, &encode_gov_action_id/1),
       encode_protocol_param_update(ppu),
       Helpers.encode_nullable(guard, &{:bytes, &1})
     ]}
  end

  def encode_gov_action({:hard_fork, gaid, pv}) do
    {:array,
     [
       {:uint, 1},
       Helpers.encode_nullable(gaid, &encode_gov_action_id/1),
       encode_protocol_version(pv)
     ]}
  end

  def encode_gov_action({:treasury_withdrawals, wdrls, guard}) do
    sorted = Enum.sort_by(wdrls, fn {a, _} -> Helpers.reward_account_sort_key(a) end)

    {:array,
     [
       {:uint, 2},
       {:map, Enum.map(sorted, fn {a, c} -> {Address.encode_reward_account(a), {:uint, c}} end)},
       Helpers.encode_nullable(guard, &{:bytes, &1})
     ]}
  end

  def encode_gov_action({:no_confidence, gaid}) do
    {:array, [{:uint, 3}, Helpers.encode_nullable(gaid, &encode_gov_action_id/1)]}
  end

  def encode_gov_action({:update_committee, gaid, remove, add, quorum}) do
    sorted_remove = Enum.sort_by(elem(remove, 1), &Helpers.credential_sort_key/1)
    sorted_add = Enum.sort_by(add, fn {c, _} -> Helpers.credential_sort_key(c) end)

    {:array,
     [
       {:uint, 4},
       Helpers.encode_nullable(gaid, &encode_gov_action_id/1),
       Helpers.encode_set({true, sorted_remove}, &Certificates.encode_credential/1),
       {:map,
        Enum.map(sorted_add, fn {c, e} -> {Certificates.encode_credential(c), {:uint, e}} end)},
       Helpers.encode_rational(quorum)
     ]}
  end

  def encode_gov_action({:new_constitution, gaid, const}) do
    {:array,
     [
       {:uint, 5},
       Helpers.encode_nullable(gaid, &encode_gov_action_id/1),
       encode_constitution(const)
     ]}
  end

  def encode_gov_action(:info_action), do: {:array, [{:uint, 6}]}

  def decode_proposal_procedure(%Annotated{} = ann, opts_or_era \\ :conway) do
    opts = Helpers.normalize_opts(opts_or_era)

    with {:ok, [dep_a, acct_a, act_a, anc_a]} <- Helpers.decode_definite_array(ann, opts),
         {:ok, dep} <- Helpers.decode_uint(dep_a),
         {:ok, acct} <- Address.decode_reward_account(acct_a, opts),
         {:ok, act} <- decode_gov_action(act_a, opts),
         {:ok, anc} <- decode_anchor(anc_a, opts) do
      {:ok, {dep, acct, act, anc}}
    else
      _ -> {:error, :invalid_proposal_procedure}
    end
  end

  def encode_proposal_procedure({dep, acct, act, anc}) do
    {:array,
     [
       {:uint, dep},
       Address.encode_reward_account(acct),
       encode_gov_action(act),
       encode_anchor(anc)
     ]}
  end

  def decode_proposal_procedures(%Annotated{} = ann, era \\ :conway) do
    Helpers.decode_set(ann, &decode_proposal_procedure(&1, era),
      nonempty: true,
      key_fn: &proposal_unique_key/1
    )
  end

  defp proposal_unique_key({dep, acct, act, anc}) do
    {dep, acct, gov_action_unique_key(act), anc}
  end

  defp gov_action_unique_key({:treasury_withdrawals, wdrls, guard}) do
    {:treasury_withdrawals, Map.new(wdrls), guard}
  end

  defp gov_action_unique_key({:update_committee, gaid, {_tagged, remove}, add, quorum}) do
    {:update_committee, gaid, MapSet.new(remove), Map.new(add), quorum}
  end

  defp gov_action_unique_key({:parameter_change, gaid, ppu, guard}) do
    norm_ppu =
      Enum.map(ppu, fn
        {18, cms} when is_list(cms) -> {18, Map.new(cms)}
        entry -> entry
      end)

    {:parameter_change, gaid, norm_ppu, guard}
  end

  defp gov_action_unique_key(action), do: action

  def encode_proposal_procedures(set) do
    Helpers.encode_set(set, &encode_proposal_procedure/1)
  end
end
