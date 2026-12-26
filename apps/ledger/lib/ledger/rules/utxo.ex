defmodule Ledger.Rules.Utxo do
  alias Ledger.{Fee, PParams, State, TxDecoder, Value}
  alias Ledger.Rules.Certs

  @spec validate(map(), State.t(), non_neg_integer(), map()) :: :ok | {:error, String.t()}
  def validate(tx, %State{} = state, slot, opts \\ %{}) do
    body = tx.body
    pp = state.pparams
    pv_major = PParams.major_version(pp)
    original_utxo = Map.get(opts, :original_utxo, state.utxo)
    sub_txs = Map.get(opts, :sub_txs, Map.get(body, :sub_transactions_norm, []))
    inputs = TxDecoder.unwrap_set(body.inputs)
    ref_inputs = TxDecoder.unwrap_set(body.reference_inputs)
    coll_inputs = TxDecoder.unwrap_set(body.collateral)

    all_redeemers =
      [tx | sub_txs]
      |> Enum.flat_map(&TxDecoder.normalize_redeemers(&1.witness_set.redeemers))

    has_redeemers = all_redeemers != []

    all_inputs =
      inputs ++ Enum.flat_map(sub_txs, &TxDecoder.unwrap_set(&1.body.inputs))

    all_ref_inputs =
      ref_inputs ++ Enum.flat_map(sub_txs, &TxDecoder.unwrap_set(&1.body.reference_inputs))

    with :ok <- check_non_empty_inputs(inputs),
         :ok <- check_disjoint_ref_inputs(inputs, ref_inputs, pv_major),
         :ok <- check_validity_interval(body.validity_start, body.ttl, slot, pv_major),
         :ok <- check_all_inputs_exist(inputs, state.utxo),
         :ok <- check_all_inputs_exist(all_inputs, all_ref_inputs, coll_inputs, original_utxo),
         :ok <- check_max_tx_size(tx, pp),
         ref_scripts_size = compute_batch_ref_scripts_size(tx, sub_txs, original_utxo),
         :ok <- check_min_fee(tx, all_redeemers, ref_scripts_size, pp),
         :ok <- check_max_ex_units(all_redeemers, pp, pv_major),
         :ok <- check_no_ptr_in_collateral_return(body.collateral_return_norm, pv_major),
         :ok <-
           check_outputs(body.outputs_norm, body.collateral_return_norm, state.network_id, pp),
         :ok <- check_network_ids(body, state.network_id),
         :ok <- check_collateral(body, coll_inputs, has_redeemers, original_utxo, pp, pv_major),
         :ok <- maybe_check_value_conservation(tx, sub_txs, state, original_utxo, opts, pv_major) do
      :ok
    end
  end

  @spec validate_sub(map(), State.t(), non_neg_integer(), map()) :: :ok | {:error, String.t()}
  def validate_sub(sub_tx, %State{} = state, slot, original_utxo) do
    body = sub_tx.body
    pp = state.pparams
    pv_major = PParams.major_version(pp)
    inputs = TxDecoder.unwrap_set(body.inputs)
    ref_inputs = TxDecoder.unwrap_set(body.reference_inputs)

    with :ok <- check_non_empty_inputs(inputs),
         :ok <- check_disjoint_ref_inputs(inputs, ref_inputs, pv_major),
         :ok <- check_validity_interval(body.validity_start, body.ttl, slot, pv_major),
         :ok <- check_all_inputs_exist(inputs, state.utxo),
         :ok <- check_all_inputs_exist(inputs, ref_inputs, [], original_utxo),
         :ok <- check_outputs(body.outputs_norm, nil, state.network_id, pp),
         :ok <- check_network_ids(body, state.network_id) do
      :ok
    end
  end

  @spec compute_batch_ref_scripts_size(map(), [map()], map()) :: non_neg_integer()
  def compute_batch_ref_scripts_size(tx, sub_txs, utxo) do
    Enum.reduce([tx | sub_txs], 0, fn t, acc ->
      acc +
        compute_ref_scripts_size(
          TxDecoder.unwrap_set(t.body.inputs),
          TxDecoder.unwrap_set(t.body.reference_inputs),
          utxo
        )
    end)
  end

  @spec compute_ref_scripts_size(list(), list(), map()) :: non_neg_integer()
  def compute_ref_scripts_size(inputs, ref_inputs, utxo) do
    inputs
    |> Kernel.++(ref_inputs)
    |> Enum.uniq()
    |> Enum.reduce(0, fn tx_in, acc ->
      case Map.get(utxo, tx_in) do
        %{script_ref: {script, _script_bytes}} -> acc + script_original_bytes_size(script)
        _ -> acc
      end
    end)
  end

  defp script_original_bytes_size({:native, %{raw: raw}}), do: byte_size(raw)
  defp script_original_bytes_size({:plutus_v1, bytes}), do: byte_size(bytes)
  defp script_original_bytes_size({:plutus_v2, bytes}), do: byte_size(bytes)
  defp script_original_bytes_size({:plutus_v3, bytes}), do: byte_size(bytes)
  defp script_original_bytes_size({:plutus_v4, bytes}), do: byte_size(bytes)

  @spec total_ex_units(list()) :: %{mem: non_neg_integer(), steps: non_neg_integer()}
  def total_ex_units(redeemers) do
    Enum.reduce(redeemers, %{mem: 0, steps: 0}, fn {_k, {_data, {mem, steps}}}, acc ->
      %{mem: acc.mem + mem, steps: acc.steps + steps}
    end)
  end

  defp check_non_empty_inputs([]), do: {:error, "InputSetEmptyUTxO"}
  defp check_non_empty_inputs(_), do: :ok

  defp check_disjoint_ref_inputs(inputs, ref_inputs, pv_major)
       when pv_major >= 9 and pv_major < 11 do
    if MapSet.disjoint?(MapSet.new(inputs), MapSet.new(ref_inputs)) do
      :ok
    else
      {:error, "BabbageNonDisjointRefInputs"}
    end
  end

  defp check_disjoint_ref_inputs(_inputs, _ref_inputs, _pv_major), do: :ok

  defp check_validity_interval(_start_slot, ttl, slot, pv_major) when pv_major <= 2 do
    if ttl != nil and slot <= ttl do
      :ok
    else
      {:error, "OutsideValidityIntervalUTxO"}
    end
  end

  defp check_validity_interval(start_slot, ttl, slot, _pv_major) do
    start_ok = start_slot == nil or start_slot <= slot
    ttl_ok = ttl == nil or slot < ttl

    if start_ok and ttl_ok do
      :ok
    else
      {:error, "OutsideValidityIntervalUTxO"}
    end
  end

  defp check_all_inputs_exist(inputs, utxo) do
    if Enum.all?(inputs, &Map.has_key?(utxo, &1)) do
      :ok
    else
      {:error, "BadInputsUTxO"}
    end
  end

  defp check_all_inputs_exist(inputs, ref_inputs, coll_inputs, utxo) do
    check_all_inputs_exist(inputs ++ ref_inputs ++ coll_inputs, utxo)
  end

  defp check_max_tx_size(tx, pp) do
    size = Fee.size_tx_for_fee(tx.body.raw, tx.witness_set.raw, tx.aux_raw)

    if size <= pp.max_tx_size do
      :ok
    else
      {:error, "MaxTxSizeUTxO"}
    end
  end

  defp check_max_ex_units(_redeemers, _pp, pv_major) when pv_major < 5, do: :ok

  defp check_max_ex_units(redeemers, pp, _pv_major) do
    eu = total_ex_units(redeemers)

    if eu.mem <= pp.max_tx_ex_units.mem and eu.steps <= pp.max_tx_ex_units.steps do
      :ok
    else
      {:error, "ExUnitsTooBigUTxO"}
    end
  end

  defp check_min_fee(tx, redeemers, ref_scripts_size, pp) do
    pv_major = PParams.major_version(pp)
    size = Fee.size_tx_for_fee(tx.body.raw, tx.witness_set.raw, tx.aux_raw, pv_major)

    min_fee =
      cond do
        pv_major < 5 ->
          Fee.linear_fee(size, pp)

        pv_major < 9 ->
          eu = total_ex_units(redeemers)
          Fee.linear_fee(size, pp) + Fee.tx_script_fee(eu, pp)

        true ->
          eu = total_ex_units(redeemers)
          Fee.min_fee(size, eu, ref_scripts_size, pp)
      end

    if tx.body.fee >= min_fee do
      :ok
    else
      {:error, "FeeTooSmallUTxO"}
    end
  end

  defp check_no_ptr_in_collateral_return(%{address_info: %{type: :pointer}}, pv_major)
       when pv_major >= 12 do
    {:error, "PtrPresentInCollateralReturn"}
  end

  defp check_no_ptr_in_collateral_return(_coll_return, _pv_major), do: :ok

  defp check_outputs(outputs, coll_return, expected_net, pp) do
    pv_major = PParams.major_version(pp)
    all_outs = if coll_return, do: outputs ++ [coll_return], else: outputs

    Enum.reduce_while(all_outs, :ok, fn out, :ok ->
      min_coin = Fee.min_utxo(out, pp, pv_major)

      cond do
        out.address_info.network_id != expected_net ->
          {:halt, {:error, "WrongNetworkInTxOutput"}}

        out.address_info.byron_attrs_size > 64 ->
          {:halt, {:error, "OutputBootAddrAttrsTooBig"}}

        pv_major >= 5 and pp.max_val_size > 0 and
            canonical_value_size(out.value) > pp.max_val_size ->
          {:halt, {:error, "OutputTooBigUTxO"}}

        not Value.non_negative?(out.value) or out.value.coin < min_coin ->
          {:halt, {:error, "BabbageOutputTooSmallUTxO"}}

        true ->
          {:cont, :ok}
      end
    end)
  end

  defp check_network_ids(body, expected_net) do
    wdrl_bad =
      (body.withdrawals || [])
      |> Enum.any?(fn {acct, _c} ->
        elem(TxDecoder.parse_reward_account(acct), 0) != expected_net
      end)

    direct_dep_bad =
      (Map.get(body, :direct_deposits) || [])
      |> Enum.any?(fn {acct, _c} ->
        elem(TxDecoder.parse_reward_account(acct), 0) != expected_net
      end)

    cond do
      wdrl_bad ->
        {:error, "WrongNetworkWithdrawal"}

      direct_dep_bad ->
        {:error, "DirectDepositAddressesWithWrongNetwork"}

      body.network_id != nil and body.network_id != expected_net ->
        {:error, "WrongNetworkInTxBody"}

      true ->
        :ok
    end
  end

  defp check_collateral(_body, _coll_inputs, _has_redeemers, _utxo, _pp, pv_major)
       when pv_major < 5 do
    :ok
  end

  defp check_collateral(_body, coll_inputs, false, _utxo, pp, _pv_major) do
    if length(coll_inputs) > pp.max_collateral_inputs do
      {:error, "TooManyCollateralInputs"}
    else
      :ok
    end
  end

  defp check_collateral(body, coll_inputs, true, utxo, pp, _pv_major) do
    cond do
      coll_inputs == [] ->
        {:error, "NoCollateralInputs"}

      length(coll_inputs) > pp.max_collateral_inputs ->
        {:error, "TooManyCollateralInputs"}

      true ->
        coll_outs = Enum.map(coll_inputs, &Map.fetch!(utxo, &1))

        all_vkey =
          Enum.all?(coll_outs, fn out ->
            case out.address_info.payment_cred do
              {0, _} -> true
              {:byron, _} -> true
              _ -> false
            end
          end)

        coll_in_val = Value.sum(Enum.map(coll_outs, & &1.value))

        net_val =
          case body.collateral_return_norm do
            nil -> coll_in_val
            ret -> Value.sub(coll_in_val, ret.value)
          end

        cond do
          not all_vkey ->
            {:error, "ScriptsNotPaidUTxO"}

          not Value.ada_only?(net_val) ->
            {:error, "CollateralContainsNonADA"}

          net_val.coin < 0 ->
            {:error, "ValueNotConservedUTxO"}

          not Fee.collateral_sufficient?(net_val.coin, body.fee, pp) ->
            {:error, "InsufficientCollateral"}

          body.total_collateral != nil and net_val.coin != body.total_collateral ->
            {:error, "IncorrectTotalCollateralField"}

          true ->
            :ok
        end
    end
  end

  defp maybe_check_value_conservation(tx, _sub_txs, _state, _original_utxo, _opts, pv_major)
       when pv_major >= 12 and not tx.is_valid do
    :ok
  end

  defp maybe_check_value_conservation(tx, sub_txs, state, original_utxo, opts, pv_major) do
    with :ok <- check_value_conservation(tx, sub_txs, state, original_utxo, opts) do
      if pv_major >= 12 and Map.get(opts, :plutus_legacy_mode, false) and sub_txs != [] do
        post_subs_state = Map.get(opts, :post_subs_state, state)

        case check_value_conservation(tx, [], state, original_utxo, %{initial_state: post_subs_state}) do
          :ok -> :ok
          {:error, _} -> {:error, "ValueNotConservedInLegacyMode"}
        end
      else
        :ok
      end
    end
  end

  defp check_value_conservation(tx, sub_txs, state, original_utxo, opts) do
    all_txs = [tx | sub_txs]
    init_state = Map.get(opts, :initial_state, state)

    in_val =
      all_txs
      |> Enum.flat_map(&TxDecoder.unwrap_set(&1.body.inputs))
      |> Enum.map(&Map.fetch!(original_utxo, &1).value)
      |> Value.sum()

    out_val =
      all_txs
      |> Enum.flat_map(& &1.body.outputs_norm)
      |> Enum.map(& &1.value)
      |> Value.sum()

    wdrl_coin =
      all_txs
      |> Enum.flat_map(&(&1.body.withdrawals || []))
      |> Enum.reduce(0, fn {_acct, c}, acc -> acc + c end)

    direct_dep_coin =
      all_txs
      |> Enum.flat_map(&(Map.get(&1.body, :direct_deposits) || []))
      |> Enum.reduce(0, fn {_acct, c}, acc -> acc + c end)

    {cert_deps, cert_refs} =
      case Map.get(opts, :batch_cert_deps_refs) do
        {deps, refs} ->
          {deps, refs}

        nil ->
          certs = TxDecoder.unwrap_set(tx.body.certs)
          Certs.cert_deposits_and_refunds(init_state, certs)
      end

    prop_count =
      all_txs
      |> Enum.flat_map(&TxDecoder.unwrap_set(&1.body.proposal_procedures))
      |> length()

    prop_deps = prop_count * (state.pparams.gov_action_deposit || 0)

    donation = Enum.reduce(all_txs, 0, fn t, acc -> acc + (t.body.donation || 0) end)

    {pos_mint, neg_mint} =
      Enum.reduce(all_txs, {Value.zero(), Value.zero()}, fn t, {pos_acc, neg_acc} ->
        case t.body.mint do
          nil ->
            {pos_acc, neg_acc}

          mint_list ->
            mint_map = Map.new(mint_list, fn {pol, assets} -> {pol, Map.new(assets)} end)
            {p, n} = Value.split_mint(mint_map)
            {Value.add(pos_acc, p), Value.add(neg_acc, n)}
        end
      end)

    consumed =
      in_val
      |> Value.add(Value.from_coin(wdrl_coin + cert_refs))
      |> Value.add(pos_mint)

    produced =
      out_val
      |> Value.add(
        Value.from_coin(tx.body.fee + cert_deps + prop_deps + donation + direct_dep_coin)
      )
      |> Value.add(neg_mint)

    if Value.equal?(consumed, produced) do
      :ok
    else
      {:error, "ValueNotConservedUTxO"}
    end
  end

  defp canonical_value_size(%{coin: c, multiasset: ma}) when map_size(ma) == 0 do
    cbor_uint_size(c)
  end

  defp canonical_value_size(%{coin: c, multiasset: ma}) do
    ma_bytes =
      Enum.reduce(ma, cbor_map_len_size(map_size(ma)), fn {pid, assets}, acc ->
        assets_bytes =
          Enum.reduce(assets, cbor_map_len_size(map_size(assets)), fn {name, qty}, a_acc ->
            a_acc + cbor_bytes_size(byte_size(name)) + cbor_int_size(qty)
          end)

        acc + cbor_bytes_size(byte_size(pid)) + assets_bytes
      end)

    1 + cbor_uint_size(c) + ma_bytes
  end

  defp cbor_map_len_size(len) when len <= 23, do: 1
  defp cbor_map_len_size(_len), do: 2

  defp cbor_bytes_size(len), do: cbor_uint_size(len) + len

  defp cbor_int_size(n) when n >= 0, do: cbor_uint_size(n)
  defp cbor_int_size(n), do: cbor_uint_size(-n - 1)

  defp cbor_uint_size(n) when n >= 0 and n <= 23, do: 1
  defp cbor_uint_size(n) when n <= 0xFF, do: 2
  defp cbor_uint_size(n) when n <= 0xFFFF, do: 3
  defp cbor_uint_size(n) when n <= 0xFFFF_FFFF, do: 5
  defp cbor_uint_size(n) when n <= 0xFFFF_FFFF_FFFF_FFFF, do: 9
  defp cbor_uint_size(n), do: byte_size(Cbor.encode({:uint, n}))
end
