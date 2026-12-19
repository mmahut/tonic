defmodule Ledger.PlutusEval do
  alias Ledger.{PParams, State, TxDecoder}
  alias Ledger.Rules.Utxow
  alias Plutus.{CostModel, Flat, Syntax}

  @program_cache :ledger_plutus_program_cache
  @program_cache_max_entries 2_048
  @program_cache_max_bytes 64 * 1024 * 1024

  @spec check_well_formed(:v1 | :v2 | :v3 | :v4, binary(), non_neg_integer(), boolean()) ::
          :ok | {:error, term()}
  def check_well_formed(lang, cbor_wrapped_bytes, pv_major, check_version \\ true)
      when lang in [:v1, :v2, :v3, :v4] and is_binary(cbor_wrapped_bytes) do
    case decode_cached_program(lang, cbor_wrapped_bytes, pv_major, check_version) do
      {:ok, _program} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  defp decode_cached_program(lang, cbor_wrapped_bytes, pv_major, check_version) do
    key = {lang, pv_major, check_version, Crypto.blake2b_224(cbor_wrapped_bytes)}

    case cache_lookup(key) do
      {:hit, result} ->
        result

      :miss ->
        result = decode_program_uncached(lang, cbor_wrapped_bytes, pv_major, check_version)

        if match?({:ok, _}, result) do
          cache_insert(key, result)
        end

        result
    end
  end

  defp decode_program_uncached(lang, cbor_wrapped_bytes, pv_major, check_version) do
    with {:ok, flat_bytes} <- Flat.unwrap_cbor(cbor_wrapped_bytes, plutus_version: lang),
         {:ok, {:program, version, _term} = prog} <-
           Flat.decode(flat_bytes,
             plutus_version: lang,
             protocol_version: pv_major,
             check_trailing: true,
             check_builtins: true,
             check_scope: check_version
           ),
         :ok <-
           if(check_version,
             do: Syntax.check_supported_version(version, lang, pv_major),
             else: :ok
           ) do
      {:ok, prog}
    else
      {:error, reason} -> {:error, reason}
    end
  end

  defp cache_lookup(key) do
    case :ets.whereis(@program_cache) do
      :undefined ->
        :miss

      table ->
        try do
          case :ets.lookup(table, key) do
            [{^key, {:ok, _prog} = hit}] -> {:hit, hit}
            _ -> :miss
          end
        rescue
          ArgumentError -> :miss
        end
    end
  end

  defp cache_insert(key, result) do
    case :ets.whereis(@program_cache) do
      :undefined ->
        :ok

      table ->
        try do
          mem_bytes = :ets.info(table, :memory) * :erlang.system_info(:wordsize)

          if :ets.info(table, :size) >= @program_cache_max_entries or
               mem_bytes >= @program_cache_max_bytes do
            :ets.delete_all_objects(table)
          end

          :ets.insert(table, {key, result})
          :ok
        rescue
          ArgumentError -> :ok
        end
    end
  end

  defp compiled_cost_model(plutus_v, pv_major, cm_list) do
    key = {:ledger_compiled_cm, plutus_v, pv_major}

    case :persistent_term.get(key, nil) do
      {^cm_list, %CostModel{} = cm} ->
        cm

      _ ->
        cm = CostModel.new(plutus_v, pv_major, cm_list)
        :persistent_term.put(key, {cm_list, cm})
        cm
    end
  end

  @spec evaluate_scripts(map(), State.t(), map(), list(), map(), map(), map()) ::
          {:ok, boolean()} | {:error, String.t()}
  def evaluate_scripts(
        tx,
        %State{} = state,
        ctx,
        script_purposes,
        scripts_by_hash,
        datums_by_hash,
        redeemers_map
      ) do
    pv_major = PParams.major_version(state.pparams)
    invocations = collect_plutus_invocations(script_purposes, scripts_by_hash, redeemers_map)

    case invocations do
      [] ->
        {:ok, true}

      _ ->
        with {:ok, prepared} <-
               prepare_all_invocations(
                 invocations,
                 tx,
                 state,
                 script_purposes,
                 datums_by_hash,
                 redeemers_map,
                 pv_major,
                 ctx
               ) do
          eval_items =
            Enum.map(prepared, fn
              {:failed, _rk, _pv, _ctx_data} -> :failed
              {:ok, pv, prog, cm, ex_units, _rk, _ctx_data} -> {pv, prog, cm, ex_units}
            end)

          all_passed = run_prepared(eval_items, pv_major)
          {:ok, all_passed}
        end
    end
  end

  @spec inspect_scripts(map(), State.t(), map(), list(), map(), map(), map()) ::
          {:ok, [map()]} | {:error, String.t()}
  def inspect_scripts(
        tx,
        %State{} = state,
        ctx,
        script_purposes,
        scripts_by_hash,
        datums_by_hash,
        redeemers_map
      ) do
    pv_major = PParams.major_version(state.pparams)
    invocations = collect_plutus_invocations(script_purposes, scripts_by_hash, redeemers_map)

    case invocations do
      [] ->
        {:ok, []}

      _ ->
        with {:ok, prepared} <-
               prepare_all_invocations(
                 invocations,
                 tx,
                 state,
                 script_purposes,
                 datums_by_hash,
                 redeemers_map,
                 pv_major,
                 ctx
               ) do
          results =
            Enum.map(prepared, fn
              {:failed, rk, pv, ctx_data} ->
                %{
                  redeemer_key: rk,
                  plutus_v: pv,
                  context_data: ctx_data,
                  passed?: false,
                  spent_mem: 0,
                  spent_steps: 0,
                  error: :decode_failed
                }

              {:ok, pv, program, cost_model, _ex_units, rk, ctx_data} ->
                inspect_one(pv, program, cost_model, rk, ctx_data, pv_major)
            end)

          {:ok, results}
        end
    end
  end

  defp collect_plutus_invocations(script_purposes, scripts_by_hash, redeemers_map) do
    Enum.flat_map(script_purposes, fn {redeemer_key, script_hash, purpose_info} ->
      case Map.get(scripts_by_hash, script_hash) do
        {lang, script_bytes} when lang in [:plutus_v1, :plutus_v2, :plutus_v3, :plutus_v4] ->
          plutus_v = lang_to_version(lang)
          {redeemer_data, ex_units} = Map.fetch!(redeemers_map, redeemer_key)

          [
            {plutus_v, script_hash, script_bytes, purpose_info, redeemer_data, ex_units,
             redeemer_key}
          ]

        _ ->
          []
      end
    end)
  end

  defp prepare_all_invocations(
         invocations,
         tx,
         state,
         script_purposes,
         datums_by_hash,
         redeemers_map,
         pv_major,
         ctx
       ) do
    with :ok <- check_cost_models_present(invocations, state.pparams),
         {:ok, valid_range} <- translate_validity_interval(tx.body, ctx, pv_major),
         {:ok, base_tx_info} <-
           build_base_tx_info(
             tx,
             state,
             valid_range,
             script_purposes,
             datums_by_hash,
             redeemers_map,
             pv_major,
             ctx
           ) do
      prepare_invocations(
        invocations,
        base_tx_info,
        tx,
        state,
        state.pparams,
        pv_major,
        ctx
      )
    end
  end

  defp inspect_one(plutus_v, program, cost_model, rk, ctx_data, pv_major) do
    try do
      case Plutus.evaluate_program_value(program, plutus_v, pv_major,
             cost_model: cost_model,
             budget: {10_000_000_000, 14_000_000}
           ) do
        {:ok, value, spent, _logs} ->
          passed? = if plutus_v in [:v3, :v4], do: value == {:con, :unit, :unit}, else: true

          %{
            redeemer_key: rk,
            plutus_v: plutus_v,
            context_data: ctx_data,
            passed?: passed?,
            spent_mem: spent.mem,
            spent_steps: spent.cpu,
            error: nil
          }

        {:error, reason} ->
          %{
            redeemer_key: rk,
            plutus_v: plutus_v,
            context_data: ctx_data,
            passed?: false,
            spent_mem: 0,
            spent_steps: 0,
            error: reason
          }
      end
    rescue
      e ->
        %{
          redeemer_key: rk,
          plutus_v: plutus_v,
          context_data: ctx_data,
          passed?: false,
          spent_mem: 0,
          spent_steps: 0,
          error: e
        }
    end
  end

  defp run_prepared(prepared, pv_major) when length(prepared) >= 4 do
    prepared
    |> Task.async_stream(
      fn item -> eval_one(item, pv_major) end,
      ordered: false,
      timeout: :infinity
    )
    |> Enum.all?(fn
      {:ok, true} -> true
      _ -> false
    end)
  end

  defp run_prepared(prepared, pv_major) do
    Enum.all?(prepared, &eval_one(&1, pv_major))
  end

  defp eval_one(:failed, _pv_major), do: false

  defp eval_one({plutus_v, program, cost_model, {mem, steps}}, pv_major) do
    try do
      case Plutus.evaluate_program_value(program, plutus_v, pv_major,
             cost_model: cost_model,
             budget: {steps, mem}
           ) do
        {:ok, value, _spent, _logs} ->
          if plutus_v in [:v3, :v4] do
            value == {:con, :unit, :unit}
          else
            true
          end

        {:error, _} ->
          false
      end
    rescue
      _ -> false
    end
  end

  defp check_cost_models_present(invocations, %PParams{cost_models: cms}) do
    missing =
      invocations
      |> Enum.map(&elem(&1, 0))
      |> Enum.uniq()
      |> Enum.reject(&Map.has_key?(cms, &1))

    case missing do
      [] -> :ok
      _ -> {:error, "MissingCostModel"}
    end
  end

  defp translate_validity_interval(body, ctx, pv_major) do
    era_history = Map.get(ctx, :era_history)
    forecast_slot = Map.get(ctx, :forecast_slot, Map.get(ctx, :slot, 0))
    upper_inclusive = pv_major < 9 and is_nil(body.validity_start)

    with {:ok, lower} <- translate_bound(body.validity_start, true, forecast_slot, era_history),
         {:ok, upper} <-
           translate_bound(body.ttl, upper_inclusive, forecast_slot, era_history) do
      {:ok, %{lower: lower, upper: upper}}
    end
  end

  defp translate_bound(nil, _inclusive, _cur_slot, _era_history), do: {:ok, nil}

  defp translate_bound(bound_slot, inclusive, _cur_slot, nil) do
    {:ok, {bound_slot * 1_000, inclusive}}
  end

  defp translate_bound(bound_slot, inclusive, forecast_slot, era_history)
       when is_map(era_history) do
    eras = Map.get(era_history, :eras, [])
    stability_window = Map.get(era_history, :stability_window, 129_600)
    system_start_ms = Map.get(era_history, :system_start_ms, 0)

    case find_era_for_slot(eras, bound_slot, forecast_slot, stability_window) do
      {:ok, era} ->
        ms =
          system_start_ms + era.start_time_ms + (bound_slot - era.start_slot) * era.slot_length_ms

        {:ok, {ms, inclusive}}

      {:error, :outside_forecast} ->
        {:error, "OutsideForecast"}
    end
  end

  defp find_era_for_slot([], _bound_slot, _forecast_slot, _sw), do: {:error, :outside_forecast}

  defp find_era_for_slot([era | rest], bound_slot, forecast_slot, sw) do
    cond do
      era.end_slot != nil and bound_slot < era.end_slot ->
        {:ok, era}

      era.end_slot == nil ->
        safe_slot = forecast_slot + 1 + sw
        rel_safe = max(safe_slot - era.start_slot, 0)

        horizon_epochs =
          if rel_safe == 0 do
            1
          else
            div(rel_safe + era.epoch_size - 1, era.epoch_size)
          end

        horizon_slot = era.start_slot + horizon_epochs * era.epoch_size

        if bound_slot < horizon_slot do
          {:ok, era}
        else
          {:error, :outside_forecast}
        end

      true ->
        find_era_for_slot(rest, bound_slot, forecast_slot, sw)
    end
  end

  defp build_base_tx_info(
         tx,
         state,
         valid_range,
         script_purposes,
         datums_by_hash,
         redeemers_map,
         pv_major,
         ctx
       ) do
    inputs =
      tx.body.inputs
      |> TxDecoder.unwrap_set()
      |> Enum.map(fn ref ->
        out = Map.fetch!(state.utxo, ref)
        %{ref: ref, output: to_sc_output(out)}
      end)

    ref_inputs =
      tx.body.reference_inputs
      |> TxDecoder.unwrap_set()
      |> Enum.map(fn ref ->
        out = Map.fetch!(state.utxo, ref)
        %{ref: ref, output: to_sc_output(out)}
      end)

    outputs = Enum.map(tx.body.outputs_norm, &to_sc_output/1)

    certs =
      tx.body.certs
      |> TxDecoder.unwrap_set()
      |> Enum.map(&to_sc_cert/1)

    withdrawals =
      (tx.body.withdrawals || [])
      |> Enum.map(fn {raw_acct, coin} ->
        {_net, cred} = TxDecoder.parse_reward_account(raw_acct)
        {to_sc_cred(cred), coin}
      end)

    direct_deposits =
      (Map.get(tx.body, :direct_deposits) || [])
      |> Enum.map(fn {raw_acct, coin} ->
        {_net, cred} = TxDecoder.parse_reward_account(raw_acct)
        {to_sc_cred(cred), coin}
      end)

    acct_intervals =
      (Map.get(tx.body, :account_balance_intervals) || [])
      |> Enum.map(fn {raw_acct, interval} ->
        {_net, cred} = TxDecoder.parse_reward_account(raw_acct)
        {to_sc_cred(cred), interval}
      end)

    start_acct_intervals =
      (Map.get(tx.body, :starting_account_balance_intervals) || [])
      |> Enum.map(fn {raw_acct, interval} ->
        {_net, cred} = TxDecoder.parse_reward_account(raw_acct)
        {to_sc_cred(cred), interval}
      end)

    guards =
      tx.body
      |> Map.get(:guards)
      |> TxDecoder.unwrap_set()
      |> Enum.map(&to_sc_cred/1)

    req_top_guards =
      (Map.get(tx.body, :required_top_level_guards) || [])
      |> Enum.map(fn {cred, datum} ->
        sc_datum = if datum == nil, do: nil, else: codec_data_to_plutus(datum)
        {to_sc_cred(cred), sc_datum}
      end)

    signatories =
      tx.body.required_signers
      |> TxDecoder.unwrap_set()

    datums =
      Enum.map(datums_by_hash, fn {hash, codec_pd} ->
        {hash, codec_data_to_plutus(codec_pd)}
      end)

    purpose_by_key =
      Map.new(script_purposes, fn {rk, _sh, info} -> {rk, info} end)

    hash_by_key =
      Map.new(script_purposes, fn {rk, sh, _info} -> {rk, sh} end)

    sorted_redeemers = Enum.sort_by(redeemers_map, fn {{tag, idx}, _} -> {tag, idx} end)

    sc_redeemers =
      Enum.flat_map(sorted_redeemers, fn {rk, {r_data, _eu}} ->
        case Map.get(purpose_by_key, rk) do
          nil -> []
          pinfo -> [{to_sc_purpose(pinfo), codec_data_to_plutus(r_data)}]
        end
      end)

    sc_redeemers_v4 =
      Enum.flat_map(sorted_redeemers, fn {rk, {r_data, _eu}} ->
        case {Map.get(purpose_by_key, rk), Map.get(hash_by_key, rk)} do
          {nil, _} -> []
          {pinfo, sh} -> [{sh, to_sc_purpose(pinfo), codec_data_to_plutus(r_data)}]
        end
      end)

    votes =
      (tx.body.voting_procedures || [])
      |> Enum.map(fn {voter, entries} ->
        sc_voter = to_sc_voter(voter)

        sc_entries =
          entries
          |> Enum.sort_by(fn {{tx_id, idx}, _} -> {tx_id, idx} end)
          |> Enum.map(fn {{tx_id, idx}, {v, _anchor}} ->
            {{tx_id, idx}, vote_int_to_atom(v)}
          end)

        {sc_voter, sc_entries}
      end)
      |> Enum.sort_by(fn {v, _} -> voter_sort_key(v) end)

    proposals =
      tx.body.proposal_procedures
      |> TxDecoder.unwrap_set()
      |> Enum.map(&to_sc_proposal/1)

    mint = mint_to_map(tx.body.mint)

    {:ok,
     %{
       id: tx.tx_id,
       sub_tx_ix: Map.get(ctx, :sub_tx_ix),
       protocol_version: pv_major,
       valid_range: valid_range,
       inputs: inputs,
       reference_inputs: ref_inputs,
       outputs: outputs,
       fee: tx.body.fee,
       mint: mint,
       certificates: certs,
       withdrawals: withdrawals,
       direct_deposits: direct_deposits,
       account_balance_intervals: acct_intervals,
       starting_account_balance_intervals: start_acct_intervals,
       guards: guards,
       required_top_level_guards: req_top_guards,
       signatories: signatories,
       datums: datums,
       redeemers: sc_redeemers,
       redeemers_v4: sc_redeemers_v4,
       votes: votes,
       proposal_procedures: proposals,
       current_treasury_amount: tx.body.current_treasury,
       treasury_donation: tx.body.donation
     }}
  end

  defp mint_to_map(nil), do: %{}

  defp mint_to_map(list) when is_list(list) do
    Map.new(list, fn {pid, assets} -> {pid, Map.new(assets)} end)
  end

  defp prepare_invocations(
         invocations,
         base_tx_info,
         tx,
         state,
         %PParams{cost_models: cms},
         pv_major,
         ctx
       ) do
    used_versions = invocations |> Enum.map(&elem(&1, 0)) |> Enum.uniq()

    tx_infos_res =
      Enum.reduce_while(used_versions, {:ok, %{}}, fn pv, {:ok, acc} ->
        case map_sc_error(Plutus.build_tx_info(pv, base_tx_info)) do
          {:ok, ti} -> {:cont, {:ok, Map.put(acc, pv, ti)}}
          {:error, pred} -> {:halt, {:error, pred}}
        end
      end)

    with {:ok, tx_infos} <- tx_infos_res do
      compiled_cms =
        Map.new(used_versions, fn pv ->
          {pv, compiled_cost_model(pv, pv_major, Map.fetch!(cms, pv))}
        end)

      Enum.reduce_while(
        invocations,
        {:ok, []},
        fn {plutus_v, script_hash, script_bytes, purpose_info, r_data, ex_units, rk},
           {:ok, acc} ->
          redeemer_plutus = codec_data_to_plutus(r_data)
          sc_purpose = to_sc_purpose(purpose_info)
          ti = Map.fetch!(tx_infos, plutus_v)

          attach_arg =
            build_attach_arg(
              plutus_v,
              script_hash,
              sc_purpose,
              base_tx_info,
              tx,
              state,
              ctx,
              pv_major
            )

          case attach_arg do
            {:error, pred} ->
              {:halt, {:error, pred}}

            {:ok, purpose_arg} ->
              case map_sc_error(
                     Plutus.attach_purpose(plutus_v, ti, purpose_arg, redeemer_plutus, pv_major)
                   ) do
                {:ok, context_data} ->
                  case decode_cached_program(plutus_v, script_bytes, pv_major, true) do
                    {:ok, {:program, ver, term}} ->
                      applied_term =
                        apply_script_args(
                          plutus_v,
                          term,
                          purpose_info,
                          redeemer_plutus,
                          context_data
                        )

                      cost_model = Map.fetch!(compiled_cms, plutus_v)

                      {:cont,
                       {:ok,
                        [
                          {:ok, plutus_v, {:program, ver, applied_term}, cost_model, ex_units, rk,
                           context_data}
                          | acc
                        ]}}

                    {:error, _} ->
                      {:cont, {:ok, [{:failed, rk, plutus_v, context_data} | acc]}}
                  end

                {:error, predicate} ->
                  {:halt, {:error, predicate}}
              end
          end
        end
      )
      |> case do
        {:ok, list} -> {:ok, Enum.reverse(list)}
        err -> err
      end
    end
  end

  defp build_attach_arg(
         :v4,
         script_hash,
         {:guarding, _ix, guard_sh} = sc_purpose,
         base_tx_info,
         tx,
         state,
         ctx,
         pv_major
       ) do
    if Map.get(base_tx_info, :sub_tx_ix) == nil do
      guard_datum =
        case List.keyfind(
               Map.get(base_tx_info, :required_top_level_guards, []),
               {:script_hash, guard_sh},
               0
             ) do
          {_, datum} -> datum
          nil -> nil
        end

      sub_txs = Map.get(tx.body, :sub_transactions_norm, [])

      sub_maps_res =
        sub_txs
        |> Enum.with_index()
        |> Enum.reduce_while({:ok, []}, fn {sub, ix}, {:ok, acc} ->
          sub_guard_datum =
            case Enum.find(Map.get(sub.body, :required_top_level_guards) || [], fn {c, _} ->
                   c == {1, guard_sh}
                 end) do
              {_, nil} -> nil
              {_, pd} -> codec_data_to_plutus(pd)
              nil -> nil
            end

          sub_ctx = Map.put(ctx, :sub_tx_ix, ix)

          with {:ok, sub_valid_range} <- translate_validity_interval(sub.body, sub_ctx, pv_major),
               {sub_purposes, sub_datums, sub_redeemers} =
                 Utxow.collect_plutus_witness_data(sub, state),
               {:ok, sub_info} <-
                 build_base_tx_info(
                   sub,
                   state,
                   sub_valid_range,
                   sub_purposes,
                   sub_datums,
                   sub_redeemers,
                   pv_major,
                   sub_ctx
                 ) do
            full_sub =
              sub_info
              |> Map.put(:fee, 0)
              |> Map.put(:guard_datum, sub_guard_datum)

            {:cont, {:ok, [full_sub | acc]}}
          else
            {:error, _} = err -> {:halt, err}
          end
        end)

      with {:ok, sub_maps_rev} <- sub_maps_res,
           sub_maps = Enum.reverse(sub_maps_rev),
           {:ok, top_tx_info} <-
             map_sc_error(
               Plutus.build_top_tx_info_v4(
                 Map.put(base_tx_info, :guard_datum, guard_datum),
                 sub_maps
               )
             ) do
        {:ok, {:v4_purpose, script_hash, sc_purpose, top_tx_info}}
      end
    else
      {:ok, {:v4_purpose, script_hash, sc_purpose, nil}}
    end
  end

  defp build_attach_arg(:v4, script_hash, sc_purpose, _base_tx_info, _tx, _state, _ctx, _pv_major) do
    {:ok, {:v4_purpose, script_hash, sc_purpose, nil}}
  end

  defp build_attach_arg(
         _plutus_v,
         _script_hash,
         sc_purpose,
         _base_tx_info,
         _tx,
         _state,
         _ctx,
         _pv_major
       ) do
    {:ok, sc_purpose}
  end

  defp map_sc_error({:ok, data}), do: {:ok, data}

  defp map_sc_error({:error, :voting_procedures_not_supported}),
    do: {:error, "VotingProceduresFieldNotSupported"}

  defp map_sc_error({:error, :proposal_procedures_not_supported}),
    do: {:error, "ProposalProceduresFieldNotSupported"}

  defp map_sc_error({:error, :treasury_donation_not_supported}),
    do: {:error, "TreasuryDonationFieldNotSupported"}

  defp map_sc_error({:error, :current_treasury_not_supported}),
    do: {:error, "CurrentTreasuryFieldNotSupported"}

  defp map_sc_error({:error, :inline_datums_not_supported}),
    do: {:error, "InlineDatumsNotSupported"}

  defp map_sc_error({:error, :byron_address_in_context}), do: {:error, "ByronTxOutInContext"}
  defp map_sc_error({:error, :pointer_present_in_output}), do: {:error, "PointerPresentInOutput"}

  defp map_sc_error({:error, :reference_inputs_not_disjoint_from_inputs}),
    do: {:error, "ReferenceInputsNotDisjointFromInputs"}

  defp map_sc_error({:error, :reference_inputs_not_supported}),
    do: {:error, "ReferenceInputsNotSupported"}

  defp map_sc_error({:error, :reference_scripts_not_supported}),
    do: {:error, "ReferenceScriptsNotSupported"}

  defp map_sc_error({:error, :certificate_not_supported}), do: {:error, "CertificateNotSupported"}

  defp map_sc_error({:error, :voting_purpose_not_supported}),
    do: {:error, "VotingPurposeNotSupported"}

  defp map_sc_error({:error, :proposing_purpose_not_supported}),
    do: {:error, "ProposingPurposeNotSupported"}

  defp map_sc_error({:error, other}), do: {:error, inspect(other)}

  defp apply_script_args(pv, term, _purpose_info, _redeemer, context_data)
       when pv in [:v3, :v4] do
    {:apply, term, {:con, :data, context_data}}
  end

  defp apply_script_args(_v1_or_v2, term, {:spending, _ref, datum}, redeemer, context_data) do
    datum_term = {:con, :data, datum}
    redeemer_term = {:con, :data, redeemer}
    ctx_term = {:con, :data, context_data}
    {:apply, {:apply, {:apply, term, datum_term}, redeemer_term}, ctx_term}
  end

  defp apply_script_args(_v1_or_v2, term, _other_purpose, redeemer, context_data) do
    redeemer_term = {:con, :data, redeemer}
    ctx_term = {:con, :data, context_data}
    {:apply, {:apply, term, redeemer_term}, ctx_term}
  end

  defp to_sc_output(out) do
    datum =
      case out.datum do
        nil -> :none
        {:hash, h} -> {:hash, h}
        {:inline, pd} -> {:inline, codec_data_to_plutus(pd)}
      end

    ref_script =
      case out.script_ref do
        nil -> nil
        {script, _bytes} -> TxDecoder.script_hash(script)
        script -> TxDecoder.script_hash(script)
      end

    %{
      address: to_sc_address(out.address_info),
      value: %{lovelace: out.value.coin, multi_asset: out.value.multiasset},
      datum: datum,
      reference_script: ref_script
    }
  end

  defp to_sc_address(%{type: :byron, raw: raw}), do: {:byron, raw}

  defp to_sc_address(%{type: :base, payment_cred: p, stake_cred: s}) do
    {:shelley, to_sc_cred(p), {:credential, to_sc_cred(s)}}
  end

  defp to_sc_address(%{type: :pointer, payment_cred: p} = info) do
    {slot, tx_ix, cert_ix} = Map.get(info, :pointer, {0, 0, 0})
    {:shelley, to_sc_cred(p), {:pointer, slot, tx_ix, cert_ix}}
  end

  defp to_sc_address(%{type: :enterprise, payment_cred: p}) do
    {:shelley, to_sc_cred(p), nil}
  end

  defp to_sc_cred({0, h}), do: {:key_hash, h}
  defp to_sc_cred({1, h}), do: {:script_hash, h}

  defp to_sc_drep({:key_hash, h}), do: {:credential, {:key_hash, h}}
  defp to_sc_drep({:script_hash, h}), do: {:credential, {:script_hash, h}}
  defp to_sc_drep(:always_abstain), do: :always_abstain
  defp to_sc_drep(:always_no_confidence), do: :always_no_confidence

  defp to_sc_cert({:reg_cert, cred}), do: {:stake_registration, to_sc_cred(cred)}
  defp to_sc_cert({:unreg_cert, cred}), do: {:stake_deregistration, to_sc_cred(cred)}
  defp to_sc_cert({:deleg_pool, cred, pool}), do: {:stake_delegation, to_sc_cred(cred), pool}

  defp to_sc_cert({:pool_reg, op, vrf, _p, _c, _m, _r, _o, _rel, _meta}) do
    {:pool_registration, op, vrf}
  end

  defp to_sc_cert({:pool_reg_dijkstra, op, vrf, _leios, _p, _c, _m, _r, _o, _rel, _meta}) do
    {:pool_registration, op, vrf}
  end

  defp to_sc_cert({:pool_retire, pool, epoch}), do: {:pool_retirement, pool, epoch}
  defp to_sc_cert({:gen_deleg, _gen, _del, _vrf}), do: :genesis_deleg
  defp to_sc_cert({:mir, _pot, _target}), do: :mir
  defp to_sc_cert({:reg_deposit, cred, dep}), do: {:reg_deposit, to_sc_cred(cred), dep}
  defp to_sc_cert({:unreg_deposit, cred, ref}), do: {:unreg_deposit, to_sc_cred(cred), ref}

  defp to_sc_cert({:deleg_drep, cred, drep}),
    do: {:vote_deleg, to_sc_cred(cred), to_sc_drep(drep)}

  defp to_sc_cert({:deleg_pool_drep, cred, pool, drep}) do
    {:stake_vote_deleg, to_sc_cred(cred), pool, to_sc_drep(drep)}
  end

  defp to_sc_cert({:reg_deleg_pool, cred, pool, dep}) do
    {:stake_reg_deleg, to_sc_cred(cred), pool, dep}
  end

  defp to_sc_cert({:reg_deleg_drep, cred, drep, dep}) do
    {:vote_reg_deleg, to_sc_cred(cred), to_sc_drep(drep), dep}
  end

  defp to_sc_cert({:reg_deleg_pool_drep, cred, pool, drep, dep}) do
    {:stake_vote_reg_deleg, to_sc_cred(cred), pool, to_sc_drep(drep), dep}
  end

  defp to_sc_cert({:auth_committee_hot, cold, hot}) do
    {:auth_committee_hot, to_sc_cred(cold), to_sc_cred(hot)}
  end

  defp to_sc_cert({:resign_committee_cold, cold, _anchor}) do
    {:resign_committee_cold, to_sc_cred(cold)}
  end

  defp to_sc_cert({:reg_drep, cred, dep, _anchor}) do
    {:reg_drep, to_sc_cred(cred), dep}
  end

  defp to_sc_cert({:unreg_drep, cred, ref}) do
    {:unreg_drep, to_sc_cred(cred), ref}
  end

  defp to_sc_cert({:update_drep, cred, _anchor}) do
    {:update_drep, to_sc_cred(cred)}
  end

  defp to_sc_purpose({:spending, ref, nil}), do: {:spending, ref}
  defp to_sc_purpose({:spending, ref, datum}), do: {:spending, ref, datum}
  defp to_sc_purpose({:minting, pid}), do: {:minting, pid}
  defp to_sc_purpose({:rewarding, cred}), do: {:rewarding, to_sc_cred(cred)}
  defp to_sc_purpose({:certifying, ix, cert}), do: {:certifying, ix, to_sc_cert(cert)}
  defp to_sc_purpose({:voting, voter}), do: {:voting, to_sc_voter(voter)}
  defp to_sc_purpose({:proposing, ix, prop}), do: {:proposing, ix, to_sc_proposal(prop)}
  defp to_sc_purpose({:guarding, ix, sh}), do: {:guarding, ix, sh}
  defp to_sc_purpose({:guarding, sh}), do: {:guarding, 0, sh}

  defp to_sc_voter({0, h}), do: {:committee, {:key_hash, h}}
  defp to_sc_voter({1, h}), do: {:committee, {:script_hash, h}}
  defp to_sc_voter({2, h}), do: {:drep, {:key_hash, h}}
  defp to_sc_voter({3, h}), do: {:drep, {:script_hash, h}}
  defp to_sc_voter({4, h}), do: {:stake_pool, h}

  defp voter_sort_key({:committee, {:script_hash, h}}), do: {0, 0, h}
  defp voter_sort_key({:committee, {:key_hash, h}}), do: {0, 1, h}
  defp voter_sort_key({:drep, {:script_hash, h}}), do: {1, 0, h}
  defp voter_sort_key({:drep, {:key_hash, h}}), do: {1, 1, h}
  defp voter_sort_key({:stake_pool, h}), do: {2, 0, h}

  defp vote_int_to_atom(0), do: :no
  defp vote_int_to_atom(1), do: :yes
  defp vote_int_to_atom(2), do: :abstain

  defp to_sc_proposal({deposit, reward_account, gov_action, _anchor}) do
    {_net, return_cred} = TxDecoder.parse_reward_account(reward_account)

    %{
      deposit: deposit,
      return_addr: to_sc_cred(return_cred),
      gov_action: to_sc_gov_action(gov_action)
    }
  end

  defp to_sc_gov_action({:parameter_change, prev, update, policy_hash}) do
    {:parameter_change, prev, encode_pp_update_plutus(update), policy_hash}
  end

  defp to_sc_gov_action({:hard_fork, prev, pv}) do
    {:hard_fork_initiation, prev, pv}
  end

  defp to_sc_gov_action({:treasury_withdrawals, withdrawals, policy_hash}) do
    w =
      Enum.map(withdrawals, fn {raw_acct, coin} ->
        {_net, cred} = TxDecoder.parse_reward_account(raw_acct)
        {to_sc_cred(cred), coin}
      end)

    {:treasury_withdrawals, w, policy_hash}
  end

  defp to_sc_gov_action({:no_confidence, prev}), do: {:no_confidence, prev}

  defp to_sc_gov_action({:update_committee, prev, removed, added, quorum}) do
    rem_list =
      removed
      |> TxDecoder.unwrap_set()
      |> Enum.sort_by(fn {t, h} -> {if(t == 1, do: 0, else: 1), h} end)
      |> Enum.map(&to_sc_cred/1)

    add_list =
      added
      |> Enum.sort_by(fn {{t, h}, _} -> {if(t == 1, do: 0, else: 1), h} end)
      |> Enum.map(fn {cred, epoch} -> {to_sc_cred(cred), epoch} end)

    {:update_committee, prev, rem_list, add_list, reduce_rational(quorum)}
  end

  defp to_sc_gov_action({:new_constitution, prev, {_anchor, sh}}) do
    {:new_constitution, prev, sh}
  end

  defp to_sc_gov_action(:info_action), do: :info_action

  defp encode_pp_update_plutus(update) when is_list(update) do
    encode_pp_update_plutus(Map.new(update))
  end

  defp encode_pp_update_plutus(update) when is_map(update) do
    pairs =
      update
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {k, v} -> {{:i, k}, encode_pp_val_plutus(k, v)} end)

    {:map, pairs}
  end

  defp encode_pp_val_plutus(k, v)
       when k in [0, 1, 2, 3, 4, 5, 6, 7, 8, 16, 17, 22, 23, 24, 27, 28, 29, 30, 31, 32] do
    {:i, v}
  end

  defp encode_pp_val_plutus(k, {n, d}) when k in [9, 10, 11, 33] do
    {rn, rd} = reduce_rational({n, d})
    {:list, [{:i, rn}, {:i, rd}]}
  end

  defp encode_pp_val_plutus(18, cm_list) when is_list(cm_list) do
    encode_pp_val_plutus(18, Map.new(cm_list))
  end

  defp encode_pp_val_plutus(18, cm_map) when is_map(cm_map) do
    pairs =
      cm_map
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {lang, vals} -> {{:i, lang}, {:list, Enum.map(vals, &{:i, &1})}} end)

    {:map, pairs}
  end

  defp encode_pp_val_plutus(19, {{mn, md}, {sn, sd}}) do
    {rmn, rmd} = reduce_rational({mn, md})
    {rsn, rsd} = reduce_rational({sn, sd})
    {:list, [{:list, [{:i, rmn}, {:i, rmd}]}, {:list, [{:i, rsn}, {:i, rsd}]}]}
  end

  defp encode_pp_val_plutus(k, {mem, steps}) when k in [20, 21] do
    {:list, [{:i, mem}, {:i, steps}]}
  end

  defp encode_pp_val_plutus(25, list) when is_list(list) do
    {:list,
     Enum.map(list, fn {n, den} ->
       {rn, rd} = reduce_rational({n, den})
       {:list, [{:i, rn}, {:i, rd}]}
     end)}
  end

  defp encode_pp_val_plutus(26, list) when is_list(list) do
    {:list,
     Enum.map(list, fn {n, den} ->
       {rn, rd} = reduce_rational({n, den})
       {:list, [{:i, rn}, {:i, rd}]}
     end)}
  end

  defp encode_pp_val_plutus(_k, v) when is_integer(v), do: {:i, v}
  defp encode_pp_val_plutus(_k, _v), do: {:constr, 0, []}

  defp reduce_rational({n, d}) when is_integer(n) and is_integer(d) and d != 0 do
    {n, d} = if d < 0, do: {-n, -d}, else: {n, d}
    g = Integer.gcd(abs(n), d)
    {div(n, g), div(d, g)}
  end

  defp reduce_rational(other), do: other

  @spec codec_data_to_plutus(map()) :: term()
  def codec_data_to_plutus(%{value: val}), do: codec_data_to_plutus(val)

  def codec_data_to_plutus(%{constr: {alt, fields}}),
    do: {:constr, alt, Enum.map(fields, &codec_data_to_plutus/1)}

  def codec_data_to_plutus({:int, n}), do: {:i, n}
  def codec_data_to_plutus({:bytes, b}), do: {:b, b}
  def codec_data_to_plutus({:list, items}), do: {:list, Enum.map(items, &codec_data_to_plutus/1)}

  def codec_data_to_plutus({:map, pairs}) do
    {:map, Enum.map(pairs, fn {k, v} -> {codec_data_to_plutus(k), codec_data_to_plutus(v)} end)}
  end

  defp lang_to_version(:plutus_v1), do: :v1
  defp lang_to_version(:plutus_v2), do: :v2
  defp lang_to_version(:plutus_v3), do: :v3
  defp lang_to_version(:plutus_v4), do: :v4
end
