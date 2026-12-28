defmodule Ledger.Rules.Utxow do
  alias Ledger.{NativeScript, PParams, PlutusEval, ScriptIntegrity, State, TxDecoder}
  alias Ledger.Rules.Utxo

  @spec validate_and_apply(map(), State.t(), map(), map()) ::
          {:ok, State.t()} | {:error, String.t()}
  def validate_and_apply(tx, %State{} = state, ctx, utxo_opts) do
    pv_major = PParams.major_version(state.pparams)
    inputs_list = TxDecoder.unwrap_set(tx.body.inputs)
    ref_inputs_list = TxDecoder.unwrap_set(tx.body.reference_inputs)
    lookup_utxo = Map.get(utxo_opts, :original_utxo, state.utxo)

    with :ok <- Utxo.validate(tx, state, ctx.slot, utxo_opts),
         {:ok, all_passed} <-
           validate_witnesses_and_scripts(
             tx,
             state,
             lookup_utxo,
             ctx,
             pv_major,
             inputs_list,
             ref_inputs_list,
             utxo_opts,
             true
           ),
         :ok <- check_required_top_level_guards(tx) do
      has_plutus = used_plutus?(tx, lookup_utxo, state, utxo_opts)

      case {tx.is_valid, has_plutus, all_passed} do
        {true, _, true} ->
          {:ok, apply_valid_utxo(tx, state)}

        {true, _, false} ->
          {:error, "ValidationTagMismatch"}

        {false, true, false} ->
          {:ok, apply_invalid_utxo(tx, state)}

        {false, _, _} ->
          {:error, "ValidationTagMismatch"}
      end
    end
  end

  @spec inspect_plutus_scripts(map(), State.t(), map()) :: {:ok, [map()]} | {:error, String.t()}
  def inspect_plutus_scripts(tx, %State{} = state, ctx \\ %{}) do
    pv_major = PParams.major_version(state.pparams)
    inputs_list = TxDecoder.unwrap_set(tx.body.inputs)
    ref_inputs_list = TxDecoder.unwrap_set(tx.body.reference_inputs)

    with {:ok, witness_scripts} <- collect_witness_scripts(tx, pv_major),
         {:ok, ref_scripts} <-
           collect_input_reference_scripts(inputs_list, ref_inputs_list, state.utxo),
         scripts_by_hash = Map.merge(ref_scripts, witness_scripts),
         {script_purposes, _needed_vkeys, _needed_byron} <-
           collect_needed_witnesses(tx, state.utxo, inputs_list, state),
         {:ok, datums_by_hash, script_purposes} <-
           check_datums(
             tx,
             state.utxo,
             script_purposes,
             scripts_by_hash,
             inputs_list,
             ref_inputs_list
           ),
         {:ok, redeemers_map, _used_plutus_langs} <-
           check_redeemers(tx, script_purposes, scripts_by_hash) do
      PlutusEval.inspect_scripts(
        tx,
        state,
        ctx,
        script_purposes,
        scripts_by_hash,
        datums_by_hash,
        redeemers_map
      )
    end
  end

  @spec collect_plutus_witness_data(map(), State.t()) :: {list(), map(), map()}
  def collect_plutus_witness_data(tx, %State{} = state) do
    inputs_list = TxDecoder.unwrap_set(tx.body.inputs)
    {script_purposes, _vk, _by} = collect_needed_witnesses(tx, state.utxo, inputs_list, state)

    datums_by_hash =
      tx.witness_set.plutus_data
      |> TxDecoder.unwrap_set()
      |> Map.new(fn pd -> {Crypto.blake2b_256(pd.raw), pd} end)

    redeemers_map =
      tx.witness_set.redeemers
      |> TxDecoder.normalize_redeemers()
      |> Map.new()

    {script_purposes, datums_by_hash, redeemers_map}
  end

  def plutus_legacy_mode?(_tx, _sub_txs, _state, pv_major) when pv_major < 12, do: false

  def plutus_legacy_mode?(tx, sub_txs, %State{} = state, pv_major) do
    inputs_list = TxDecoder.unwrap_set(tx.body.inputs)
    lookup_utxo = state.utxo

    with {:ok, all_scripts} <- collect_batch_scripts_by_hash(tx, sub_txs, lookup_utxo, pv_major),
         {:ok, {script_purposes, _vk, _by}} <-
           collect_needed_witnesses_safe(
             tx,
             lookup_utxo,
             inputs_list,
             state,
             pv_major,
             tx.is_valid
           ) do
      Enum.any?(script_purposes, fn {_rk, sh, _info} ->
        match?(
          {lang, _} when lang in [:plutus_v1, :plutus_v2, :plutus_v3],
          Map.get(all_scripts, sh)
        )
      end)
    else
      _ -> false
    end
  end

  defp collect_batch_scripts_by_hash(tx, sub_txs, lookup_utxo, pv_major) do
    Enum.reduce_while([tx | sub_txs], {:ok, %{}}, fn t, {:ok, acc} ->
      t_inputs = TxDecoder.unwrap_set(t.body.inputs)
      t_ref_inputs = TxDecoder.unwrap_set(t.body.reference_inputs)

      with {:ok, w_sc} <- collect_witness_scripts(t, pv_major),
           {:ok, r_sc} <- collect_input_reference_scripts(t_inputs, t_ref_inputs, lookup_utxo),
           created_sc = collect_created_reference_scripts(t) do
        {:cont, {:ok, acc |> Map.merge(r_sc) |> Map.merge(w_sc) |> Map.merge(created_sc)}}
      else
        err -> {:halt, err}
      end
    end)
  end

  defp collect_created_reference_scripts(tx) do
    outputs =
      case Map.get(tx.body, :collateral_return_norm) do
        nil -> Map.get(tx.body, :outputs_norm, [])
        cr -> Map.get(tx.body, :outputs_norm, []) ++ [cr]
      end

    Enum.reduce(outputs, %{}, fn out, acc ->
      case unwrap_script_ref(Map.get(out, :script_ref)) do
        nil -> acc
        sc -> Map.put(acc, TxDecoder.script_hash(sc), sc)
      end
    end)
  end

  @spec validate_and_apply_sub(map(), State.t(), map(), map()) ::
          {:ok, State.t()} | {:error, String.t()}
  def validate_and_apply_sub(sub_tx, %State{} = state, ctx, utxo_opts) do
    pv_major = PParams.major_version(state.pparams)
    inputs_list = TxDecoder.unwrap_set(sub_tx.body.inputs)
    ref_inputs_list = TxDecoder.unwrap_set(sub_tx.body.reference_inputs)
    lookup_utxo = Map.get(utxo_opts, :original_utxo, state.utxo)
    top_is_valid = Map.get(utxo_opts, :top_is_valid, true)

    with :ok <- Utxo.validate_sub(sub_tx, state, ctx.slot, lookup_utxo),
         {:ok, all_passed} <-
           validate_witnesses_and_scripts(
             sub_tx,
             state,
             lookup_utxo,
             ctx,
             pv_major,
             inputs_list,
             ref_inputs_list,
             utxo_opts,
             top_is_valid
           ) do
      cond do
        not top_is_valid ->
          {:ok, state}

        all_passed ->
          {:ok, apply_valid_utxo(sub_tx, state)}

        true ->
          {:error, "ValidationTagMismatch"}
      end
    end
  end

  defp validate_witnesses_and_scripts(
         tx,
         state,
         lookup_utxo,
         ctx,
         pv_major,
         inputs_list,
         ref_inputs_list,
         utxo_opts,
         top_is_valid
       ) do
    lookup_state = %{state | utxo: lookup_utxo}

    cert_state = Map.get(utxo_opts, :cert_state, Map.get(utxo_opts, :initial_state, state))
    sub_txs = Map.get(utxo_opts, :sub_txs, Map.get(tx.body, :sub_transactions_norm, []))

    with :ok <- check_aux_data_hash(tx),
         :ok <- check_aux_data_scripts(tx, pv_major),
         :ok <- check_witness_signatures(tx),
         {:ok, witness_scripts} <- collect_witness_scripts(tx, pv_major),
         :ok <- check_output_reference_scripts(tx, pv_major),
         {:ok, ref_scripts} <-
           collect_input_reference_scripts(inputs_list, ref_inputs_list, lookup_utxo),
         scripts_by_hash = Map.merge(ref_scripts, witness_scripts),
         {:ok, {script_purposes, needed_vkeys, needed_byron}} <-
           collect_needed_witnesses_safe(
             tx,
             lookup_utxo,
             inputs_list,
             cert_state,
             pv_major,
             tx.is_valid and top_is_valid
           ),
         :ok <- check_missing_vkeys(tx, state, needed_vkeys, needed_byron, pv_major),
         :ok <- check_script_sets(script_purposes, witness_scripts, ref_scripts, scripts_by_hash),
         :ok <- check_native_scripts(tx, script_purposes, scripts_by_hash),
         {:ok, batch_scripts_by_hash} <-
           maybe_collect_guard_scripts(
             tx,
             sub_txs,
             lookup_utxo,
             scripts_by_hash,
             pv_major
           ),
         :ok <- check_guard_datums(tx, batch_scripts_by_hash, pv_major),
         {:ok, datums_by_hash, script_purposes} <-
           check_datums(
             tx,
             lookup_utxo,
             script_purposes,
             scripts_by_hash,
             inputs_list,
             ref_inputs_list,
             utxo_opts,
             pv_major
           ),
         {:ok, redeemers_map, used_plutus_langs} <-
           check_redeemers(tx, script_purposes, scripts_by_hash),
         :ok <- check_script_integrity_hash(tx, state.pparams, used_plutus_langs, pv_major) do
      if Map.get(ctx, :skip_phase2, false) == true do
        {:ok, tx.is_valid == true and top_is_valid}
      else
        PlutusEval.evaluate_scripts(
          tx,
          lookup_state,
          ctx,
          script_purposes,
          scripts_by_hash,
          datums_by_hash,
          redeemers_map
        )
      end
    end
  end

  defp used_plutus?(tx, lookup_utxo, state, utxo_opts) do
    has_self =
      not Enum.empty?(TxDecoder.normalize_redeemers(tx.witness_set.redeemers)) or
        has_plutus_witness_or_script_spend?(tx, lookup_utxo, state, utxo_opts)

    sub_txs = Map.get(utxo_opts, :sub_txs, Map.get(tx.body, :sub_transactions_norm, []))

    has_self or
      Enum.any?(sub_txs, fn sub ->
        not Enum.empty?(TxDecoder.normalize_redeemers(sub.witness_set.redeemers)) or
          has_plutus_witness_or_script_spend?(sub, lookup_utxo, state, utxo_opts)
      end)
  end

  defp has_plutus_witness_or_script_spend?(tx, lookup_utxo, state, utxo_opts) do
    pv_major = PParams.major_version(state.pparams)
    inputs_list = TxDecoder.unwrap_set(tx.body.inputs)
    ref_inputs_list = TxDecoder.unwrap_set(tx.body.reference_inputs)

    with {:ok, witness_scripts} <- collect_witness_scripts(tx, pv_major),
         {:ok, ref_scripts} <-
           collect_input_reference_scripts(inputs_list, ref_inputs_list, lookup_utxo),
         scripts_by_hash = Map.merge(ref_scripts, witness_scripts),
         {script_purposes, _vk, _by} <-
           collect_needed_witnesses(
             tx,
             lookup_utxo,
             inputs_list,
             Map.get(utxo_opts, :initial_state, state)
           ),
         {:ok, _rm, used_langs} <- check_redeemers(tx, script_purposes, scripts_by_hash) do
      used_langs != []
    else
      _ -> false
    end
  end

  defp check_required_top_level_guards(tx) do
    sub_txs = Map.get(tx.body, :sub_transactions_norm, [])

    needed =
      [tx | sub_txs]
      |> Enum.flat_map(fn t -> Map.get(t.body, :required_top_level_guards) || [] end)
      |> MapSet.new(fn {cred, _datum} -> cred end)

    if MapSet.size(needed) == 0 do
      :ok
    else
      top_guards = tx.body |> Map.get(:guards) |> TxDecoder.unwrap_set() |> MapSet.new()

      if MapSet.subset?(needed, top_guards) do
        :ok
      else
        {:error, "MissingRequiredGuards"}
      end
    end
  end

  defp maybe_collect_guard_scripts(_tx, _sub_txs, _lookup_utxo, scripts_by_hash, pv_major)
       when pv_major < 12 do
    {:ok, scripts_by_hash}
  end

  defp maybe_collect_guard_scripts(tx, sub_txs, lookup_utxo, scripts_by_hash, pv_major) do
    if Map.get(tx.body, :required_top_level_guards, []) == [] do
      {:ok, scripts_by_hash}
    else
      with {:ok, all_sc} <- collect_batch_scripts_by_hash(tx, sub_txs, lookup_utxo, pv_major) do
        {:ok, Map.merge(all_sc, scripts_by_hash)}
      end
    end
  end

  defp check_guard_datums(_tx, _scripts_by_hash, pv_major) when pv_major < 12, do: :ok

  defp check_guard_datums(tx, scripts_by_hash, _pv_major) do
    req_guards = Map.get(tx.body, :required_top_level_guards) || []

    malformed? =
      Enum.any?(req_guards, fn {cred, datum} ->
        case cred do
          {0, _kh} ->
            datum != nil

          {1, sh} ->
            case Map.get(scripts_by_hash, sh) do
              nil -> false
              {:native, _} -> datum != nil
              _plutus -> datum == nil
            end
        end
      end)

    if malformed?, do: {:error, "MalformedGuardDatums"}, else: :ok
  end

  defp check_aux_data_hash(tx) do
    case {tx.body.aux_data_hash, tx.aux_raw} do
      {nil, nil} ->
        :ok

      {nil, raw} when is_binary(raw) ->
        {:error, "MissingTxBodyMetadataHash"}

      {hash, nil} when is_binary(hash) ->
        {:error, "MissingTxMetadata"}

      {hash, raw} ->
        if Crypto.blake2b_256(raw) == hash do
          :ok
        else
          {:error, "ConflictingMetadataHash"}
        end
    end
  end

  defp check_aux_data_scripts(%{auxiliary_data: %{format: :map, value: val}}, pv_major) do
    plutus_list =
      Enum.map(val.plutus_v1 || [], &{:v1, &1}) ++
        Enum.map(val.plutus_v2 || [], &{:v2, &1}) ++
        Enum.map(val.plutus_v3 || [], &{:v3, &1}) ++
        Enum.map(Map.get(val, :plutus_v4) || [], &{:v4, &1})

    malformed? =
      Enum.any?(plutus_list, fn {lang, bytes} ->
        PlutusEval.check_well_formed(lang, bytes, pv_major, false) != :ok
      end)

    if malformed?, do: {:error, "InvalidMetadata"}, else: :ok
  end

  defp check_aux_data_scripts(_tx, _pv_major), do: :ok

  defp check_witness_signatures(tx) do
    vkeys = TxDecoder.unwrap_set(tx.witness_set.vkeys)
    bootstraps = TxDecoder.unwrap_set(tx.witness_set.bootstrap_witnesses)

    vkeys_ok =
      Enum.all?(vkeys, fn {vk, sig} ->
        Crypto.ed25519_verify(vk, tx.tx_id, sig)
      end)

    bootstraps_ok =
      Enum.all?(bootstraps, fn {vk, sig, _cc, _attrs} ->
        Crypto.ed25519_verify(vk, tx.tx_id, sig)
      end)

    if vkeys_ok and bootstraps_ok do
      :ok
    else
      {:error, "InvalidWitnessesUTXOW"}
    end
  end

  defp collect_witness_scripts(tx, pv_major) do
    natives =
      tx.witness_set.native_scripts
      |> TxDecoder.unwrap_set()
      |> Enum.map(fn s ->
        sc = {:native, s}
        {TxDecoder.script_hash(sc), sc}
      end)

    plutus_list =
      Enum.map(TxDecoder.unwrap_set(tx.witness_set.plutus_v1), &{:plutus_v1, &1}) ++
        Enum.map(TxDecoder.unwrap_set(tx.witness_set.plutus_v2), &{:plutus_v2, &1}) ++
        Enum.map(TxDecoder.unwrap_set(tx.witness_set.plutus_v3), &{:plutus_v3, &1}) ++
        Enum.map(TxDecoder.unwrap_set(Map.get(tx.witness_set, :plutus_v4)), &{:plutus_v4, &1})

    malformed? =
      Enum.any?(plutus_list, fn {lang, bytes} ->
        PlutusEval.check_well_formed(lang_atom(lang), bytes, pv_major, false) != :ok
      end)

    if malformed? do
      {:error, "MalformedScriptWitnesses"}
    else
      plutus_entries = Enum.map(plutus_list, fn sc -> {TxDecoder.script_hash(sc), sc} end)
      {:ok, Map.new(natives ++ plutus_entries)}
    end
  end

  defp check_output_reference_scripts(_tx, pv_major) when pv_major < 7, do: :ok

  defp check_output_reference_scripts(tx, pv_major) do
    outputs =
      case tx.body.collateral_return_norm do
        nil -> tx.body.outputs_norm
        cr -> tx.body.outputs_norm ++ [cr]
      end

    malformed? =
      Enum.any?(outputs, fn out ->
        case unwrap_script_ref(out.script_ref) do
          {lang, bytes} when lang in [:plutus_v1, :plutus_v2, :plutus_v3, :plutus_v4] ->
            PlutusEval.check_well_formed(lang_atom(lang), bytes, pv_major, false) != :ok

          _ ->
            false
        end
      end)

    if malformed?, do: {:error, "MalformedReferenceScripts"}, else: :ok
  end

  defp collect_input_reference_scripts(inputs_list, ref_inputs_list, lookup_utxo) do
    all_refs = Enum.uniq(inputs_list ++ ref_inputs_list)

    scripts =
      Enum.reduce(all_refs, %{}, fn ref, acc ->
        case Map.get(lookup_utxo, ref) do
          %{script_ref: sref} when not is_nil(sref) ->
            sc = unwrap_script_ref(sref)
            Map.put(acc, TxDecoder.script_hash(sc), sc)

          _ ->
            acc
        end
      end)

    {:ok, scripts}
  end

  defp unwrap_script_ref(nil), do: nil
  defp unwrap_script_ref({script, _bytes}), do: script
  defp unwrap_script_ref(script), do: script

  defp collect_needed_witnesses(tx, lookup_utxo, inputs_list, initial_state) do
    case collect_needed_witnesses_safe(
           tx,
           lookup_utxo,
           inputs_list,
           initial_state,
           PParams.major_version(initial_state.pparams),
           true
         ) do
      {:ok, result} -> result
      {:error, _} -> {[], MapSet.new(), MapSet.new()}
    end
  end

  defp collect_needed_witnesses_safe(
         tx,
         lookup_utxo,
         inputs_list,
         initial_state,
         pv_major,
         is_phase2_valid
       ) do
    sorted_inputs = Enum.sort(inputs_list)

    spend_res =
      sorted_inputs
      |> Enum.with_index()
      |> Enum.reduce_while({:ok, {[], MapSet.new(), MapSet.new()}}, fn {ref, ix},
                                                                       {:ok, {sp, vk, by}} ->
        case Map.fetch(lookup_utxo, ref) do
          {:ok, out} ->
            next =
              case out.address_info.payment_cred do
                {0, kh} -> {sp, MapSet.put(vk, kh), by}
                {1, sh} -> {[{{0, ix}, sh, {:spending, ref, nil}} | sp], vk, by}
                {:byron, root} -> {sp, vk, MapSet.put(by, root)}
                _ -> {sp, vk, by}
              end

            {:cont, {:ok, next}}

          :error ->
            {:halt, {:error, "BadInputsUTxO"}}
        end
      end)

    with {:ok, {spend_purposes, spend_vkeys, spend_byron}} <- spend_res do
      mint_purposes =
        (tx.body.mint || [])
        |> Enum.map(&elem(&1, 0))
        |> Enum.sort()
        |> Enum.with_index()
        |> Enum.map(fn {pid, ix} -> {{1, ix}, pid, {:minting, pid}} end)

      {cert_purposes, cert_vkeys, _seen_certs} =
        tx.body.certs
        |> TxDecoder.unwrap_set()
        |> Enum.with_index()
        |> Enum.reduce({[], MapSet.new(), MapSet.new()}, fn {cert, ix}, {sp, vk, seen} ->
          case cert_witness_requirement(cert, initial_state, pv_major, is_phase2_valid) do
            :none ->
              {sp, vk, seen}

            {:vkeys, list} ->
              {sp, Enum.reduce(list, vk, &MapSet.put(&2, &1)), seen}

            {:cred, {0, kh}} ->
              {sp, MapSet.put(vk, kh), seen}

            {:cred, {1, sh}} ->
              if pv_major < 9 and MapSet.member?(seen, cert) do
                {sp, vk, seen}
              else
                {[{{2, ix}, sh, {:certifying, ix, cert}} | sp], vk, MapSet.put(seen, cert)}
              end
          end
        end)

      {wdrl_purposes, wdrl_vkeys} =
        (tx.body.withdrawals || [])
        |> Enum.map(fn {raw_acct, coin} ->
          {net, cred} = TxDecoder.parse_reward_account(raw_acct)
          {net, cred, coin}
        end)
        |> Enum.sort_by(fn {net, {tag, hash}, _} -> {net, if(tag == 1, do: 0, else: 1), hash} end)
        |> Enum.with_index()
        |> Enum.reduce({[], MapSet.new()}, fn {{_net, cred, _coin}, ix}, {sp, vk} ->
          case cred do
            {0, kh} -> {sp, MapSet.put(vk, kh)}
            {1, sh} -> {[{{3, ix}, sh, {:rewarding, cred}} | sp], vk}
          end
        end)

      {vote_purposes, vote_vkeys} =
        (tx.body.voting_procedures || [])
        |> Enum.sort_by(fn {voter, _} -> voter_order_key(voter) end)
        |> Enum.with_index()
        |> Enum.reduce({[], MapSet.new()}, fn {{voter, _entries}, ix}, {sp, vk} ->
          case voter do
            {0, kh} -> {sp, MapSet.put(vk, kh)}
            {1, sh} -> {[{{4, ix}, sh, {:voting, voter}} | sp], vk}
            {2, kh} -> {sp, MapSet.put(vk, kh)}
            {3, sh} -> {[{{4, ix}, sh, {:voting, voter}} | sp], vk}
            {4, kh} -> {sp, MapSet.put(vk, kh)}
          end
        end)

      prop_purposes =
        tx.body.proposal_procedures
        |> TxDecoder.unwrap_set()
        |> Enum.with_index()
        |> Enum.flat_map(fn {{_dep, _ret, action, _anc} = prop, ix} ->
          case proposal_policy_hash(action) do
            nil -> []
            sh -> [{{5, ix}, sh, {:proposing, ix, prop}}]
          end
        end)

      req_signers =
        tx.body.required_signers
        |> TxDecoder.unwrap_set()
        |> MapSet.new()

      {coll_vkeys, coll_byron} =
        tx.body.collateral
        |> TxDecoder.unwrap_set()
        |> Enum.reduce({MapSet.new(), MapSet.new()}, fn ref, {vk, by} ->
          case Map.get(lookup_utxo, ref) do
            %{address_info: %{payment_cred: {0, kh}}} -> {MapSet.put(vk, kh), by}
            %{address_info: %{payment_cred: {:byron, root}}} -> {vk, MapSet.put(by, root)}
            _ -> {vk, by}
          end
        end)

      ppup_vkeys =
        case Map.get(tx.body, :update) do
          {proposals_map, _target_epoch} when is_map(proposals_map) ->
            Enum.reduce(Map.keys(proposals_map), MapSet.new(), fn gkey, acc ->
              case Map.get(initial_state.gen_delegs, gkey) do
                %{delegate: del} -> MapSet.put(acc, del)
                _ -> acc
              end
            end)

          _ ->
            MapSet.new()
        end

      guard_purposes =
        tx.body
        |> Map.get(:guards)
        |> TxDecoder.unwrap_set()
        |> Enum.uniq()
        |> Enum.with_index()
        |> Enum.flat_map(fn
          {{1, sh}, ix} -> [{{6, ix}, sh, {:guarding, ix, sh}}]
          _ -> []
        end)

      all_purposes =
        Enum.reverse(spend_purposes) ++
          mint_purposes ++
          Enum.reverse(cert_purposes) ++
          Enum.reverse(wdrl_purposes) ++
          Enum.reverse(vote_purposes) ++
          prop_purposes ++
          guard_purposes

      all_vkeys =
        spend_vkeys
        |> MapSet.union(cert_vkeys)
        |> MapSet.union(wdrl_vkeys)
        |> MapSet.union(vote_vkeys)
        |> MapSet.union(req_signers)
        |> MapSet.union(coll_vkeys)
        |> MapSet.union(ppup_vkeys)

      all_byron = MapSet.union(spend_byron, coll_byron)
      {:ok, {all_purposes, all_vkeys, all_byron}}
    end
  end

  defp check_missing_vkeys(tx, state, needed_vkeys, needed_byron, pv_major) do
    provided_vkeys =
      tx.witness_set.vkeys
      |> TxDecoder.unwrap_set()
      |> MapSet.new(fn {vk, _sig} -> Crypto.blake2b_224(vk) end)

    provided_byron =
      tx.witness_set.bootstrap_witnesses
      |> TxDecoder.unwrap_set()
      |> MapSet.new(fn {vk, _sig, cc, attrs} ->
        TxDecoder.bootstrap_address_root(vk, cc, attrs)
      end)

    provided_keys = MapSet.union(provided_vkeys, provided_byron)
    needed_keys = MapSet.union(needed_vkeys, needed_byron)

    mir_ok? =
      if pv_major >= 9 do
        true
      else
        has_mir? =
          tx.body.certs
          |> TxDecoder.unwrap_set()
          |> Enum.any?(&match?({:mir, _, _}, &1))

        if has_mir? do
          del_hashes =
            state.gen_delegs
            |> Map.values()
            |> MapSet.new(& &1.delegate)

          MapSet.size(MapSet.intersection(provided_keys, del_hashes)) >= state.update_quorum
        else
          true
        end
      end

    cond do
      not mir_ok? ->
        {:error, "MIRInsufficientGenesisSigsUTXOW"}

      MapSet.subset?(needed_keys, provided_keys) ->
        :ok

      true ->
        {:error, "MissingVerificationKeyWitnessesUTXOW"}
    end
  end

  defp check_script_sets(script_purposes, witness_scripts, ref_scripts, scripts_by_hash) do
    needed_hashes = MapSet.new(script_purposes, &elem(&1, 1))
    available_hashes = MapSet.new(Map.keys(scripts_by_hash))
    witness_hashes = MapSet.new(Map.keys(witness_scripts))
    ref_hashes = MapSet.new(Map.keys(ref_scripts))
    witness_needed_hashes = MapSet.difference(needed_hashes, ref_hashes)

    cond do
      not MapSet.subset?(needed_hashes, available_hashes) ->
        {:error, "MissingScriptWitnessesUTXOW"}

      not MapSet.subset?(witness_hashes, witness_needed_hashes) ->
        {:error, "ExtraneousScriptWitnessesUTXOW"}

      true ->
        :ok
    end
  end

  defp check_native_scripts(tx, script_purposes, scripts_by_hash) do
    provided_vkeys =
      tx.witness_set.vkeys
      |> TxDecoder.unwrap_set()
      |> MapSet.new(fn {vk, _sig} -> Crypto.blake2b_224(vk) end)

    guards_set =
      case Map.get(tx.body, :guards) do
        nil -> MapSet.new(TxDecoder.unwrap_set(tx.body.required_signers), &{0, &1})
        guards -> MapSet.new(TxDecoder.unwrap_set(guards))
      end

    validity = {tx.body.validity_start, tx.body.ttl}

    all_valid =
      Enum.all?(script_purposes, fn {_rk, sh, _info} ->
        case Map.get(scripts_by_hash, sh) do
          {:native, native_script} ->
            NativeScript.evaluate(native_script, provided_vkeys, validity, guards_set)

          _ ->
            true
        end
      end)

    if all_valid, do: :ok, else: {:error, "ScriptWitnessNotValidatingUTXOW"}
  end

  defp check_datums(
         tx,
         lookup_utxo,
         script_purposes,
         scripts_by_hash,
         inputs_list,
         ref_inputs_list,
         utxo_opts \\ %{},
         pv_major \\ 10
       ) do
    witness_datums =
      tx.witness_set.plutus_data
      |> TxDecoder.unwrap_set()
      |> Map.new(fn pd -> {Crypto.blake2b_256(pd.raw), pd} end)

    {res, updated_purposes, required_hashes} =
      Enum.reduce_while(script_purposes, {:ok, [], MapSet.new()}, fn
        {rk, sh, {:spending, ref, _}}, {:ok, acc, req} ->
          case Map.get(scripts_by_hash, sh) do
            {lang, _} when lang in [:plutus_v1, :plutus_v2, :plutus_v3, :plutus_v4] ->
              case Map.fetch(lookup_utxo, ref) do
                {:ok, out} ->
                  case out.datum do
                    {:hash, h} ->
                      case Map.get(witness_datums, h) do
                        nil ->
                          {:halt, {{:error, "MissingRequiredDatums"}, [], req}}

                        pd ->
                          plutus_d = PlutusEval.codec_data_to_plutus(pd)

                          {:cont,
                           {:ok, [{rk, sh, {:spending, ref, plutus_d}} | acc], MapSet.put(req, h)}}
                      end

                    {:inline, pd} ->
                      plutus_d = PlutusEval.codec_data_to_plutus(pd)
                      {:cont, {:ok, [{rk, sh, {:spending, ref, plutus_d}} | acc], req}}

                    nil ->
                      if lang in [:plutus_v3, :plutus_v4] do
                        {:cont, {:ok, [{rk, sh, {:spending, ref, nil}} | acc], req}}
                      else
                        {:halt, {{:error, "UnspendableUTxONoDatumHash"}, [], req}}
                      end
                  end

                :error ->
                  {:halt, {{:error, "BadInputsUTxO"}, [], req}}
              end

            _ ->
              {:cont, {:ok, [{rk, sh, {:spending, ref, nil}} | acc], req}}
          end

        other, {:ok, acc, req} ->
          {:cont, {:ok, [other | acc], req}}
      end)

    case res do
      {:error, predicate} ->
        {:error, predicate}

      :ok ->
        allowed_hashes =
          collect_allowed_datum_hashes(
            tx,
            lookup_utxo,
            inputs_list,
            ref_inputs_list,
            required_hashes,
            utxo_opts,
            pv_major
          )

        unmatched =
          witness_datums
          |> Map.keys()
          |> Enum.reject(&MapSet.member?(allowed_hashes, &1))

        if unmatched == [] do
          {:ok, witness_datums, Enum.reverse(updated_purposes)}
        else
          {:error, "NotAllowedSupplementalDatums"}
        end
    end
  end

  defp collect_allowed_datum_hashes(
         tx,
         lookup_utxo,
         _inputs_list,
         ref_inputs_list,
         required_hashes,
         utxo_opts,
         pv_major
       ) do
    scoped_txs =
      if pv_major >= 12 and not Map.get(utxo_opts, :plutus_legacy_mode, false) do
        [tx | Map.get(utxo_opts, :sub_txs, Map.get(tx.body, :sub_transactions_norm, []))]
      else
        [tx]
      end

    outputs =
      Enum.flat_map(scoped_txs, fn t ->
        case t.body.collateral_return_norm do
          nil -> t.body.outputs_norm
          cr -> t.body.outputs_norm ++ [cr]
        end
      end)

    out_hashes =
      Enum.reduce(outputs, required_hashes, fn out, acc ->
        case out.datum do
          {:hash, h} -> MapSet.put(acc, h)
          _ -> acc
        end
      end)

    all_ref_inputs =
      Enum.uniq(
        ref_inputs_list ++
          Enum.flat_map(Enum.drop(scoped_txs, 1), &TxDecoder.unwrap_set(&1.body.reference_inputs))
      )

    Enum.reduce(all_ref_inputs, out_hashes, fn ref, acc ->
      case Map.get(lookup_utxo, ref) do
        %{datum: {:hash, h}} -> MapSet.put(acc, h)
        _ -> acc
      end
    end)
  end

  defp check_redeemers(tx, script_purposes, scripts_by_hash) do
    redeemers_list = TxDecoder.normalize_redeemers(tx.witness_set.redeemers)
    redeemers_map = Map.new(redeemers_list)

    plutus_purposes =
      Enum.filter(script_purposes, fn {_rk, sh, _info} ->
        match?(
          {lang, _} when lang in [:plutus_v1, :plutus_v2, :plutus_v3, :plutus_v4],
          Map.get(scripts_by_hash, sh)
        )
      end)

    needed_keys = MapSet.new(plutus_purposes, &elem(&1, 0))
    provided_keys = MapSet.new(Map.keys(redeemers_map))

    cond do
      not MapSet.subset?(needed_keys, provided_keys) ->
        {:error, "MissingRedeemers"}

      not MapSet.subset?(provided_keys, needed_keys) ->
        {:error, "ExtraRedeemers"}

      true ->
        used_langs =
          plutus_purposes
          |> Enum.map(fn {_rk, sh, _} ->
            {lang, _} = Map.fetch!(scripts_by_hash, sh)
            lang_atom(lang)
          end)
          |> Enum.uniq()

        {:ok, redeemers_map, used_langs}
    end
  end

  defp check_script_integrity_hash(_tx, _pp, _used_langs, pv_major) when pv_major < 5, do: :ok

  defp check_script_integrity_hash(tx, %PParams{} = pp, used_langs, _pv_major) do
    case ScriptIntegrity.compute(
           tx.witness_set.redeemers_raw,
           tx.witness_set.datums_raw,
           used_langs,
           pp
         ) do
      {:error, {:missing_cost_model, _}} ->
        {:error, "MissingCostModel"}

      {:ok, expected} ->
        if expected == tx.body.script_data_hash do
          :ok
        else
          {:error, "PPViewHashesDontMatch"}
        end
    end
  end

  defp apply_valid_utxo(tx, %State{} = state) do
    inputs = TxDecoder.unwrap_set(tx.body.inputs)
    track_ptr? = elem(state.pparams.protocol_version, 0) < 9

    {sd_after_del, psd_after_del} =
      Enum.reduce(inputs, {state.stake_distr, Map.get(state, :ptr_stake_distr, %{})}, fn ref,
                                                                                         {sd, psd} ->
        out = Map.fetch!(state.utxo, ref)

        next_psd =
          if track_ptr?, do: adjust_ptr_stake_distr(psd, out, -1), else: psd

        {adjust_stake_distr(sd, out, -1), next_psd}
      end)

    utxo_after_del = Map.drop(state.utxo, inputs)

    {utxo_after_ins, sd_after_ins, psd_after_ins} =
      tx.body.outputs_norm
      |> Enum.with_index()
      |> Enum.reduce({utxo_after_del, sd_after_del, psd_after_del}, fn {out, ix},
                                                                       {u_acc, sd_acc, psd_acc} ->
        next_psd =
          if track_ptr?, do: adjust_ptr_stake_distr(psd_acc, out, 1), else: psd_acc

        {Map.put(u_acc, {tx.tx_id, ix}, out), adjust_stake_distr(sd_acc, out, 1), next_psd}
      end)

    donation = tx.body.donation || 0

    stashed = Map.get(state, :stashed_avvm_utxos, %{})

    next_state = %{
      state
      | utxo: utxo_after_ins,
        stake_distr: sd_after_ins,
        fees: state.fees + tx.body.fee,
        donation: state.donation + donation
    }

    next_state =
      if map_size(stashed) > 0 do
        Map.put(next_state, :stashed_avvm_utxos, Map.drop(stashed, inputs))
      else
        next_state
      end

    if track_ptr?, do: Map.put(next_state, :ptr_stake_distr, psd_after_ins), else: next_state
  end

  defp apply_invalid_utxo(tx, %State{} = state) do
    coll_inputs = TxDecoder.unwrap_set(tx.body.collateral)
    track_ptr? = elem(state.pparams.protocol_version, 0) < 9

    {coll_in_coin, sd_after_del, psd_after_del} =
      Enum.reduce(
        coll_inputs,
        {0, state.stake_distr, Map.get(state, :ptr_stake_distr, %{})},
        fn ref, {coin_acc, sd_acc, psd_acc} ->
          out = Map.fetch!(state.utxo, ref)

          next_psd =
            if track_ptr?, do: adjust_ptr_stake_distr(psd_acc, out, -1), else: psd_acc

          {coin_acc + out.value.coin, adjust_stake_distr(sd_acc, out, -1), next_psd}
        end
      )

    utxo_after_del = Map.drop(state.utxo, coll_inputs)

    {utxo_final, sd_final, psd_final, coll_out_coin} =
      case tx.body.collateral_return_norm do
        nil ->
          {utxo_after_del, sd_after_del, psd_after_del, 0}

        cr ->
          ix = length(tx.body.outputs_norm)

          next_psd =
            if track_ptr?, do: adjust_ptr_stake_distr(psd_after_del, cr, 1), else: psd_after_del

          {Map.put(utxo_after_del, {tx.tx_id, ix}, cr), adjust_stake_distr(sd_after_del, cr, 1),
           next_psd, cr.value.coin}
      end

    collected = coll_in_coin - coll_out_coin

    next_state = %{
      state
      | utxo: utxo_final,
        stake_distr: sd_final,
        fees: state.fees + collected
    }

    if track_ptr?, do: Map.put(next_state, :ptr_stake_distr, psd_final), else: next_state
  end

  defp adjust_stake_distr(sd, %{address_info: %{stake_cred: nil}}, _sign), do: sd

  defp adjust_stake_distr(sd, %{address_info: %{stake_cred: cred}, value: %{coin: coin}}, sign) do
    next = Map.get(sd, cred, 0) + sign * coin

    if next <= 0 do
      Map.delete(sd, cred)
    else
      Map.put(sd, cred, next)
    end
  end

  defp adjust_ptr_stake_distr(
         psd,
         %{address_info: %{type: :pointer, pointer: ptr}, value: %{coin: coin}},
         sign
       ) do
    next = Map.get(psd, ptr, 0) + sign * coin

    if next <= 0 do
      Map.delete(psd, ptr)
    else
      Map.put(psd, ptr, next)
    end
  end

  defp adjust_ptr_stake_distr(psd, _out, _sign), do: psd

  defp cert_witness_requirement(cert, _initial_state, pv_major, false) when pv_major >= 12 do
    case cert do
      {:pool_reg_dijkstra, op, _vrf, _leios_key, _pledge, _cost, _margin, _reward_acct, _owners,
       _relays, _meta} ->
        {:vkeys, [op]}

      {:pool_reg, op, _vrf, _pledge, _cost, _margin, _reward_acct, _owners, _relays, _meta} ->
        {:vkeys, [op]}

      other ->
        cert_witness_requirement(other)
    end
  end

  defp cert_witness_requirement(cert, initial_state, _pv_major, _is_phase2_valid) do
    case cert do
      {:pool_reg_dijkstra, op, vrf, _leios_key, pledge, cost, margin, reward_acct, owners, relays,
       meta} ->
        owners_list = TxDecoder.unwrap_set(owners)
        {_reward_net, reward_cred} = TxDecoder.parse_reward_account(reward_acct)

        existing =
          Map.get(initial_state.future_pools, op) || Map.get(initial_state.pools, op)

        bls_only_update? =
          case existing do
            %{
              vrf: ^vrf,
              pledge: ^pledge,
              cost: ^cost,
              margin: ^margin,
              owners: ex_owners
            } ->
              relays_match? =
                not Map.has_key?(existing, :relays) or Map.get(existing, :relays) == relays

              meta_match? =
                not Map.has_key?(existing, :metadata) or Map.get(existing, :metadata) == meta

              existing_reward_cred(existing) == reward_cred and
                MapSet.new(ex_owners) == MapSet.new(owners_list) and
                relays_match? and
                meta_match?

            _ ->
              false
          end

        if bls_only_update? do
          {:vkeys, [op]}
        else
          {:vkeys, [op | owners_list]}
        end

      other ->
        cert_witness_requirement(other)
    end
  end

  defp existing_reward_cred(%{reward_cred: cred}) when not is_nil(cred), do: cred

  defp existing_reward_cred(%{reward_account: raw_acct}) when is_binary(raw_acct) do
    elem(TxDecoder.parse_reward_account(raw_acct), 1)
  end

  defp existing_reward_cred(_), do: nil

  defp cert_witness_requirement({:reg_cert, _cred}), do: :none
  defp cert_witness_requirement({:reg_deposit, cred, _dep}), do: {:cred, cred}
  defp cert_witness_requirement({:unreg_cert, cred}), do: {:cred, cred}
  defp cert_witness_requirement({:unreg_deposit, cred, _ref}), do: {:cred, cred}
  defp cert_witness_requirement({:deleg_pool, cred, _pool}), do: {:cred, cred}
  defp cert_witness_requirement({:deleg_drep, cred, _drep}), do: {:cred, cred}
  defp cert_witness_requirement({:deleg_pool_drep, cred, _pool, _drep}), do: {:cred, cred}
  defp cert_witness_requirement({:reg_deleg_pool, cred, _pool, _dep}), do: {:cred, cred}
  defp cert_witness_requirement({:reg_deleg_drep, cred, _drep, _dep}), do: {:cred, cred}

  defp cert_witness_requirement({:reg_deleg_pool_drep, cred, _pool, _drep, _dep}),
    do: {:cred, cred}

  defp cert_witness_requirement({:pool_reg, op, _vrf, _p, _c, _m, _r, owners, _rel, _meta}) do
    {:vkeys, [op | TxDecoder.unwrap_set(owners)]}
  end

  defp cert_witness_requirement({:pool_retire, pool_id, _epoch}), do: {:vkeys, [pool_id]}
  defp cert_witness_requirement({:auth_committee_hot, cold, _hot}), do: {:cred, cold}
  defp cert_witness_requirement({:resign_committee_cold, cold, _anchor}), do: {:cred, cold}
  defp cert_witness_requirement({:reg_drep, cred, _dep, _anchor}), do: {:cred, cred}
  defp cert_witness_requirement({:unreg_drep, cred, _ref}), do: {:cred, cred}
  defp cert_witness_requirement({:update_drep, cred, _anchor}), do: {:cred, cred}
  defp cert_witness_requirement({:gen_deleg, gen_hash, _del, _vrf}), do: {:vkeys, [gen_hash]}
  defp cert_witness_requirement({:mir, _pot, _target}), do: :none

  defp voter_order_key({1, h}), do: {0, 0, h}
  defp voter_order_key({0, h}), do: {0, 1, h}
  defp voter_order_key({3, h}), do: {1, 0, h}
  defp voter_order_key({2, h}), do: {1, 1, h}
  defp voter_order_key({4, h}), do: {2, 0, h}

  defp proposal_policy_hash({:parameter_change, _prev, _upd, policy_hash}), do: policy_hash
  defp proposal_policy_hash({:treasury_withdrawals, _w, policy_hash}), do: policy_hash
  defp proposal_policy_hash(_), do: nil

  defp lang_atom(:plutus_v1), do: :v1
  defp lang_atom(:plutus_v2), do: :v2
  defp lang_atom(:plutus_v3), do: :v3
  defp lang_atom(:plutus_v4), do: :v4
end
