defmodule Plutus.ScriptContext do
  def build(version, tx, purpose) when is_map(tx) do
    with {:ok, pv} <- parse_plutus_version(version),
         {:ok, proto} <- parse_protocol_version(tx),
         {:ok, tx_info} <- build_tx_info(pv, tx) do
      attach_purpose(pv, tx_info, purpose, Map.get(tx, :redeemer, {:constr, 0, []}), proto)
    end
  end

  def build(_version, _tx, _purpose), do: {:error, :invalid_transaction}

  def build_tx_info(version, tx) when is_map(tx) do
    with {:ok, pv} <- parse_plutus_version(version),
         {:ok, proto} <- parse_protocol_version(tx),
         {:ok, tx_id} <- fetch_tx_id(tx),
         {:ok, valid_range} <-
           if(pv == :v4,
             do: encode_valid_range_v4(Map.get(tx, :valid_range, %{})),
             else: encode_valid_range(Map.get(tx, :valid_range, %{}))
           ) do
      case pv do
        :v1 -> build_tx_info_v1(tx, tx_id, valid_range, proto)
        :v2 -> build_tx_info_v2(tx, tx_id, valid_range)
        :v3 -> build_tx_info_v3(tx, tx_id, valid_range, proto)
        :v4 -> build_tx_info_v4(tx, tx_id, valid_range, proto)
      end
    end
  end

  def build_tx_info(_version, _tx), do: {:error, :invalid_transaction}

  def attach_purpose(version, tx_info, purpose, redeemer \\ {:constr, 0, []}, proto \\ 10) do
    with {:ok, pv} <- parse_plutus_version(version) do
      case pv do
        :v1 ->
          with {:ok, encoded_purpose} <- encode_purpose_v1_v2(purpose) do
            {:ok, {:constr, 0, [tx_info, encoded_purpose]}}
          end

        :v2 ->
          with {:ok, encoded_purpose} <- encode_purpose_v1_v2(purpose) do
            {:ok, {:constr, 0, [tx_info, encoded_purpose]}}
          end

        :v3 ->
          with {:ok, script_info} <- encode_script_info_v3(purpose, proto) do
            {:ok, {:constr, 0, [tx_info, redeemer, script_info]}}
          end

        :v4 ->
          {script_hash, raw_purpose, top_tx_info} = unwrap_v4_purpose(purpose)

          with {:ok, script_info} <- encode_script_info_v4(raw_purpose, top_tx_info) do
            {:ok, {:list, [tx_info, redeemer, script_info, {:b, script_hash}]}}
          end
      end
    end
  end

  defp parse_plutus_version(:v1), do: {:ok, :v1}
  defp parse_plutus_version(:v2), do: {:ok, :v2}
  defp parse_plutus_version(:v3), do: {:ok, :v3}
  defp parse_plutus_version(:v4), do: {:ok, :v4}
  defp parse_plutus_version(1), do: {:ok, :v1}
  defp parse_plutus_version(2), do: {:ok, :v2}
  defp parse_plutus_version(3), do: {:ok, :v3}
  defp parse_plutus_version(4), do: {:ok, :v4}
  defp parse_plutus_version("V1"), do: {:ok, :v1}
  defp parse_plutus_version("V2"), do: {:ok, :v2}
  defp parse_plutus_version("V3"), do: {:ok, :v3}
  defp parse_plutus_version("V4"), do: {:ok, :v4}
  defp parse_plutus_version("v1"), do: {:ok, :v1}
  defp parse_plutus_version("v2"), do: {:ok, :v2}
  defp parse_plutus_version("v3"), do: {:ok, :v3}
  defp parse_plutus_version("v4"), do: {:ok, :v4}
  defp parse_plutus_version(other), do: {:error, {:unsupported_plutus_version, other}}

  defp parse_protocol_version(tx) do
    case Map.get(tx, :protocol_version, 10) do
      p when is_integer(p) and p >= 5 -> {:ok, p}
      other -> {:error, {:invalid_protocol_version, other}}
    end
  end

  defp fetch_tx_id(tx) do
    case Map.fetch(tx, :id) do
      {:ok, id} when is_binary(id) -> {:ok, id}
      :error -> {:error, :missing_tx_id}
      {:ok, other} -> {:error, {:invalid_tx_id, other}}
    end
  end

  defp build_tx_info_v1(tx, tx_id, valid_range, proto) do
    with :ok <- guard_conway_pre_v3(tx),
         {:ok, inputs} <- encode_tx_in_infos_v1(sort_inputs(Map.get(tx, :inputs, [])), proto),
         :ok <- validate_ref_inputs_v1(Map.get(tx, :reference_inputs, []), proto),
         {:ok, outputs} <- encode_tx_outs_v1(Map.get(tx, :outputs, []), proto),
         {:ok, certs} <- encode_certs_v1_v2(Map.get(tx, :certificates, [])) do
      {:ok,
       {:constr, 0,
        [
          {:list, inputs},
          {:list, outputs},
          encode_coin_as_value(Map.get(tx, :fee, 0)),
          encode_mint_v1_v2(Map.get(tx, :mint, %{})),
          {:list, certs},
          {:list, encode_withdrawals_v1(Map.get(tx, :withdrawals, []))},
          valid_range,
          {:list, tx |> Map.get(:signatories, []) |> Enum.sort() |> Enum.map(&{:b, &1})},
          {:list, encode_datums_v1(Map.get(tx, :datums, []))},
          {:constr, 0, [{:b, tx_id}]}
        ]}}
    end
  end

  defp build_tx_info_v2(tx, tx_id, valid_range) do
    with :ok <- guard_conway_pre_v3(tx),
         {:ok, inputs} <- encode_tx_in_infos_v2(sort_inputs(Map.get(tx, :inputs, []))),
         {:ok, ref_inputs} <-
           encode_tx_in_infos_v2(sort_inputs(Map.get(tx, :reference_inputs, []))),
         {:ok, outputs} <- encode_tx_outs_v2(Map.get(tx, :outputs, [])),
         {:ok, certs} <- encode_certs_v1_v2(Map.get(tx, :certificates, [])),
         {:ok, redeemers} <- encode_redeemers_v2(Map.get(tx, :redeemers, [])) do
      {:ok,
       {:constr, 0,
        [
          {:list, inputs},
          {:list, ref_inputs},
          {:list, outputs},
          encode_coin_as_value(Map.get(tx, :fee, 0)),
          encode_mint_v1_v2(Map.get(tx, :mint, %{})),
          {:list, certs},
          {:map, encode_withdrawals_v2(Map.get(tx, :withdrawals, []))},
          valid_range,
          {:list, tx |> Map.get(:signatories, []) |> Enum.sort() |> Enum.map(&{:b, &1})},
          {:map, redeemers},
          {:map, encode_datums_v2(Map.get(tx, :datums, []))},
          {:constr, 0, [{:b, tx_id}]}
        ]}}
    end
  end

  defp build_tx_info_v3(tx, tx_id, valid_range, proto) do
    with :ok <- guard_disjoint_refs(tx, proto),
         {:ok, inputs} <- encode_tx_in_infos_v3(sort_inputs(Map.get(tx, :inputs, []))),
         {:ok, ref_inputs} <-
           encode_tx_in_infos_v3(sort_inputs(Map.get(tx, :reference_inputs, []))),
         {:ok, outputs} <- encode_tx_outs_v3(Map.get(tx, :outputs, [])),
         {:ok, certs} <- encode_certs_v3(Map.get(tx, :certificates, []), proto),
         {:ok, redeemers} <- encode_redeemers_v3(Map.get(tx, :redeemers, []), proto) do
      donation =
        case Map.get(tx, :treasury_donation, 0) do
          nil -> encode_maybe(nil)
          0 -> encode_maybe(nil)
          n -> encode_maybe({:i, n})
        end

      current_treasury =
        case Map.get(tx, :current_treasury_amount) do
          nil -> encode_maybe(nil)
          n -> encode_maybe({:i, n})
        end

      {:ok,
       {:constr, 0,
        [
          {:list, inputs},
          {:list, ref_inputs},
          {:list, outputs},
          {:i, Map.get(tx, :fee, 0)},
          encode_mint_v3(Map.get(tx, :mint, %{})),
          {:list, certs},
          {:map, encode_withdrawals_v3(Map.get(tx, :withdrawals, []))},
          valid_range,
          {:list, tx |> Map.get(:signatories, []) |> Enum.sort() |> Enum.map(&{:b, &1})},
          {:map, redeemers},
          {:map, encode_datums_v2(Map.get(tx, :datums, []))},
          {:b, tx_id},
          {:map, encode_votes_v3(Map.get(tx, :votes, []))},
          {:list, Enum.map(Map.get(tx, :proposal_procedures, []), &encode_proposal_v3/1)},
          current_treasury,
          donation
        ]}}
    end
  end

  defp guard_conway_pre_v3(tx) do
    votes = Map.get(tx, :votes, [])
    proposals = Map.get(tx, :proposal_procedures, [])
    treasury = Map.get(tx, :current_treasury_amount)
    donation = Map.get(tx, :treasury_donation, 0)

    cond do
      Enum.any?(votes) ->
        {:error, :voting_procedures_not_supported}

      Enum.any?(proposals) ->
        {:error, :proposal_procedures_not_supported}

      not is_nil(donation) and donation != 0 ->
        {:error, :treasury_donation_not_supported}

      not is_nil(treasury) ->
        {:error, :current_treasury_not_supported}

      true ->
        :ok
    end
  end

  defp guard_disjoint_refs(tx, proto) when proto >= 11 do
    in_refs = tx |> Map.get(:inputs, []) |> MapSet.new(& &1.ref)
    ref_refs = tx |> Map.get(:reference_inputs, []) |> MapSet.new(& &1.ref)

    if MapSet.disjoint?(in_refs, ref_refs) do
      :ok
    else
      {:error, :reference_inputs_not_disjoint_from_inputs}
    end
  end

  defp guard_disjoint_refs(_tx, _proto), do: :ok

  defp encode_tx_in_infos_v1(inputs, proto) do
    encode_v1_filtered(inputs, fn %{ref: ref, output: out} ->
      case encode_tx_out_v1(out, proto) do
        {:ok, :skip} -> {:ok, :skip}
        {:ok, encoded_out} -> {:ok, {:constr, 0, [encode_tx_out_ref_v1_v2(ref), encoded_out]}}
        {:error, _} = err -> err
      end
    end)
  end

  defp validate_ref_inputs_v1(ref_inputs, proto) when proto in 7..8 and ref_inputs != [] do
    {:error, :reference_inputs_not_supported}
  end

  defp validate_ref_inputs_v1(ref_inputs, proto) do
    case encode_v1_filtered(ref_inputs, fn %{output: out} -> encode_tx_out_v1(out, proto) end) do
      {:ok, _} -> :ok
      {:error, _} = err -> err
    end
  end

  defp encode_tx_outs_v1(outputs, proto) do
    encode_v1_filtered(outputs, &encode_tx_out_v1(&1, proto))
  end

  defp encode_tx_out_v1(%{address: addr, value: val} = out, proto) do
    datum = Map.get(out, :datum, :none)
    ref_script = Map.get(out, :reference_script)

    cond do
      proto in 7..8 and not is_nil(ref_script) ->
        {:error, :reference_scripts_not_supported}

      match?({:inline, _}, datum) ->
        {:error, :inline_datums_not_supported}

      proto < 7 and match?({:byron, _}, addr) ->
        {:ok, :skip}

      true ->
        with {:ok, encoded_addr} <- encode_address(addr) do
          encoded_datum =
            case datum do
              {:hash, hash} -> encode_maybe({:b, hash})
              _ -> encode_maybe(nil)
            end

          {:ok, {:constr, 0, [encoded_addr, encode_value(val, true), encoded_datum]}}
        end
    end
  end

  defp encode_v1_filtered(list, fun), do: encode_v1_filtered_acc(list, fun, [])

  defp encode_v1_filtered_acc([], _fun, acc), do: {:ok, Enum.reverse(acc)}

  defp encode_v1_filtered_acc([h | t], fun, acc) do
    case fun.(h) do
      {:ok, :skip} -> encode_v1_filtered_acc(t, fun, acc)
      {:ok, val} -> encode_v1_filtered_acc(t, fun, [val | acc])
      {:error, _} = err -> err
    end
  end

  defp encode_tx_in_infos_v2(inputs) do
    map_ok(inputs, fn %{ref: ref, output: out} ->
      with {:ok, encoded_out} <- encode_tx_out_v2(out) do
        {:ok, {:constr, 0, [encode_tx_out_ref_v1_v2(ref), encoded_out]}}
      end
    end)
  end

  defp encode_tx_outs_v2(outputs), do: map_ok(outputs, &encode_tx_out_v2/1)

  defp encode_tx_out_v2(%{address: addr, value: val} = out) do
    with {:ok, encoded_addr} <- encode_address(addr),
         {:ok, encoded_datum} <- encode_output_datum(Map.get(out, :datum, :none)) do
      encoded_script =
        case Map.get(out, :reference_script) do
          nil -> encode_maybe(nil)
          hash -> encode_maybe({:b, hash})
        end

      {:ok, {:constr, 0, [encoded_addr, encode_value(val, true), encoded_datum, encoded_script]}}
    end
  end

  defp encode_tx_in_infos_v3(inputs) do
    map_ok(inputs, fn %{ref: ref, output: out} ->
      with {:ok, encoded_out} <- encode_tx_out_v3(out) do
        {:ok, {:constr, 0, [encode_tx_out_ref_v3(ref), encoded_out]}}
      end
    end)
  end

  defp encode_tx_outs_v3(outputs), do: map_ok(outputs, &encode_tx_out_v3/1)

  defp encode_tx_out_v3(%{address: addr, value: val} = out) do
    with {:ok, encoded_addr} <- encode_address(addr),
         {:ok, encoded_datum} <- encode_output_datum(Map.get(out, :datum, :none)) do
      encoded_script =
        case Map.get(out, :reference_script) do
          nil -> encode_maybe(nil)
          hash -> encode_maybe({:b, hash})
        end

      {:ok, {:constr, 0, [encoded_addr, encode_value(val, true), encoded_datum, encoded_script]}}
    end
  end

  defp encode_tx_out_ref_v1_v2({tx_id, idx}) do
    {:constr, 0, [{:constr, 0, [{:b, tx_id}]}, {:i, idx}]}
  end

  defp encode_tx_out_ref_v3({tx_id, idx}) do
    {:constr, 0, [{:b, tx_id}, {:i, idx}]}
  end

  defp encode_output_datum(nil), do: {:ok, {:constr, 0, []}}
  defp encode_output_datum(:none), do: {:ok, {:constr, 0, []}}
  defp encode_output_datum({:hash, hash}), do: {:ok, {:constr, 1, [{:b, hash}]}}
  defp encode_output_datum({:inline, data}), do: {:ok, {:constr, 2, [data]}}
  defp encode_output_datum(other), do: {:error, {:invalid_output_datum, other}}

  defp encode_address({:byron, _}), do: {:error, :byron_address_in_context}

  defp encode_address({:shelley, payment, stake}) do
    encoded_stake =
      case stake do
        nil ->
          encode_maybe(nil)

        {:credential, cred} ->
          encode_maybe({:constr, 0, [encode_credential(cred)]})

        {:pointer, slot, tx_ix, cert_ix} ->
          encode_maybe({:constr, 1, [{:i, slot}, {:i, tx_ix}, {:i, cert_ix}]})
      end

    {:ok, {:constr, 0, [encode_credential(payment), encoded_stake]}}
  end

  defp encode_credential({:key_hash, hash}), do: {:constr, 0, [{:b, hash}]}
  defp encode_credential({:script_hash, hash}), do: {:constr, 1, [{:b, hash}]}

  defp encode_coin_as_value(coin) do
    {:map, [{{:b, <<>>}, {:map, [{{:b, <<>>}, {:i, coin}}]}}]}
  end

  defp encode_value(coin, include_zero_ada) when is_integer(coin) do
    encode_value(%{lovelace: coin, multi_asset: %{}}, include_zero_ada)
  end

  defp encode_value(value, include_zero_ada) when is_map(value) do
    lovelace = Map.get(value, :lovelace, 0)
    multi_asset = Map.get(value, :multi_asset, %{})

    ada_entry =
      if include_zero_ada or lovelace > 0 do
        [{{:b, <<>>}, {:map, [{{:b, <<>>}, {:i, lovelace}}]}}]
      else
        []
      end

    asset_entries =
      multi_asset
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {policy, assets} ->
        sorted_assets =
          assets
          |> Enum.sort_by(&elem(&1, 0))
          |> Enum.map(fn {name, qty} -> {{:b, name}, {:i, qty}} end)

        {{:b, policy}, {:map, sorted_assets}}
      end)

    {:map, ada_entry ++ asset_entries}
  end

  defp encode_mint_v1_v2(mint) do
    encode_value(%{lovelace: 0, multi_asset: mint}, true)
  end

  defp encode_mint_v3(mint) do
    encode_value(%{lovelace: 0, multi_asset: mint}, false)
  end

  defp encode_withdrawals_v1(withdrawals) do
    withdrawals
    |> Enum.sort_by(fn {cred, _} -> plutus_credential_sort_key(cred) end)
    |> Enum.map(fn {cred, amount} ->
      {:constr, 0, [{:constr, 0, [encode_credential(cred)]}, {:i, amount}]}
    end)
  end

  defp encode_withdrawals_v2(withdrawals) do
    withdrawals
    |> Enum.sort_by(fn {cred, _} -> plutus_credential_sort_key(cred) end)
    |> Enum.map(fn {cred, amount} ->
      {{:constr, 0, [encode_credential(cred)]}, {:i, amount}}
    end)
  end

  defp encode_withdrawals_v3(withdrawals) do
    withdrawals
    |> Enum.sort_by(fn {cred, _} -> ledger_credential_sort_key(cred) end)
    |> Enum.map(fn {cred, amount} ->
      {encode_credential(cred), {:i, amount}}
    end)
  end

  defp encode_datums_v1(datums) do
    datums
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map(fn {hash, data} ->
      {:constr, 0, [{:b, hash}, data]}
    end)
  end

  defp encode_datums_v2(datums) do
    datums
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map(fn {hash, data} ->
      {{:b, hash}, data}
    end)
  end

  defp sort_inputs(inputs) do
    Enum.sort_by(inputs, & &1.ref)
  end

  defp plutus_credential_sort_key({:key_hash, hash}), do: {0, hash}
  defp plutus_credential_sort_key({:script_hash, hash}), do: {1, hash}

  defp ledger_credential_sort_key({:script_hash, hash}), do: {0, hash}
  defp ledger_credential_sort_key({:key_hash, hash}), do: {1, hash}

  defp encode_valid_range(range) when is_map(range) do
    with {:ok, lower} <- encode_lower_bound(Map.get(range, :lower)),
         {:ok, upper} <- encode_upper_bound(Map.get(range, :upper)) do
      {:ok, {:constr, 0, [lower, upper]}}
    end
  end

  defp encode_valid_range(other), do: {:error, {:invalid_valid_range, other}}

  defp encode_lower_bound(nil), do: {:ok, {:constr, 0, [{:constr, 0, []}, encode_bool(true)]}}

  defp encode_lower_bound({ms, inc}) when is_integer(ms) and is_boolean(inc),
    do: {:ok, {:constr, 0, [{:constr, 1, [{:i, ms}]}, encode_bool(inc)]}}

  defp encode_lower_bound(ms) when is_integer(ms),
    do: {:ok, {:constr, 0, [{:constr, 1, [{:i, ms}]}, encode_bool(true)]}}

  defp encode_lower_bound(other), do: {:error, {:invalid_lower_bound, other}}

  defp encode_upper_bound(nil), do: {:ok, {:constr, 0, [{:constr, 2, []}, encode_bool(true)]}}

  defp encode_upper_bound({ms, inc}) when is_integer(ms) and is_boolean(inc),
    do: {:ok, {:constr, 0, [{:constr, 1, [{:i, ms}]}, encode_bool(inc)]}}

  defp encode_upper_bound(ms) when is_integer(ms),
    do: {:ok, {:constr, 0, [{:constr, 1, [{:i, ms}]}, encode_bool(false)]}}

  defp encode_upper_bound(other), do: {:error, {:invalid_upper_bound, other}}

  defp encode_certs_v1_v2(certs), do: map_ok(certs, &encode_cert_v1_v2/1)

  defp encode_cert_v1_v2({:stake_registration, cred}) do
    {:ok, {:constr, 0, [{:constr, 0, [encode_credential(cred)]}]}}
  end

  defp encode_cert_v1_v2({:reg_deposit, cred, _deposit}) do
    {:ok, {:constr, 0, [{:constr, 0, [encode_credential(cred)]}]}}
  end

  defp encode_cert_v1_v2({:stake_deregistration, cred}) do
    {:ok, {:constr, 1, [{:constr, 0, [encode_credential(cred)]}]}}
  end

  defp encode_cert_v1_v2({:unreg_deposit, cred, _refund}) do
    {:ok, {:constr, 1, [{:constr, 0, [encode_credential(cred)]}]}}
  end

  defp encode_cert_v1_v2({:stake_delegation, cred, pool_id}) do
    {:ok, {:constr, 2, [{:constr, 0, [encode_credential(cred)]}, {:b, pool_id}]}}
  end

  defp encode_cert_v1_v2({:pool_registration, pool_id, vrf_hash}) do
    {:ok, {:constr, 3, [{:b, pool_id}, {:b, vrf_hash}]}}
  end

  defp encode_cert_v1_v2({:pool_retirement, pool_id, epoch}) do
    {:ok, {:constr, 4, [{:b, pool_id}, {:i, epoch}]}}
  end

  defp encode_cert_v1_v2(:genesis_deleg), do: {:ok, {:constr, 5, []}}
  defp encode_cert_v1_v2(:mir), do: {:ok, {:constr, 6, []}}

  defp encode_cert_v1_v2(_), do: {:error, :certificate_not_supported}

  defp encode_certs_v3(certs, proto), do: map_ok(certs, &encode_cert_v3(&1, proto))

  defp encode_cert_v3({:stake_registration, cred}, _proto) do
    {:ok, {:constr, 0, [encode_credential(cred), encode_maybe(nil)]}}
  end

  defp encode_cert_v3({:reg_deposit, cred, deposit}, proto) do
    dep = if proto <= 9, do: encode_maybe(nil), else: encode_maybe({:i, deposit})
    {:ok, {:constr, 0, [encode_credential(cred), dep]}}
  end

  defp encode_cert_v3({:stake_deregistration, cred}, _proto) do
    {:ok, {:constr, 1, [encode_credential(cred), encode_maybe(nil)]}}
  end

  defp encode_cert_v3({:unreg_deposit, cred, refund}, proto) do
    ref = if proto <= 9, do: encode_maybe(nil), else: encode_maybe({:i, refund})
    {:ok, {:constr, 1, [encode_credential(cred), ref]}}
  end

  defp encode_cert_v3({:stake_delegation, cred, pool_id}, _proto) do
    {:ok, {:constr, 2, [encode_credential(cred), {:constr, 0, [{:b, pool_id}]}]}}
  end

  defp encode_cert_v3({:vote_deleg, cred, drep}, _proto) do
    {:ok, {:constr, 2, [encode_credential(cred), {:constr, 1, [encode_drep(drep)]}]}}
  end

  defp encode_cert_v3({:stake_vote_deleg, cred, pool_id, drep}, _proto) do
    {:ok,
     {:constr, 2, [encode_credential(cred), {:constr, 2, [{:b, pool_id}, encode_drep(drep)]}]}}
  end

  defp encode_cert_v3({:stake_reg_deleg, cred, pool_id, deposit}, _proto) do
    {:ok, {:constr, 3, [encode_credential(cred), {:constr, 0, [{:b, pool_id}]}, {:i, deposit}]}}
  end

  defp encode_cert_v3({:vote_reg_deleg, cred, drep, deposit}, _proto) do
    {:ok,
     {:constr, 3, [encode_credential(cred), {:constr, 1, [encode_drep(drep)]}, {:i, deposit}]}}
  end

  defp encode_cert_v3({:stake_vote_reg_deleg, cred, pool_id, drep, deposit}, _proto) do
    {:ok,
     {:constr, 3,
      [encode_credential(cred), {:constr, 2, [{:b, pool_id}, encode_drep(drep)]}, {:i, deposit}]}}
  end

  defp encode_cert_v3({:reg_drep, cred, deposit}, _proto) do
    {:ok, {:constr, 4, [encode_credential(cred), {:i, deposit}]}}
  end

  defp encode_cert_v3({:update_drep, cred}, _proto) do
    {:ok, {:constr, 5, [encode_credential(cred)]}}
  end

  defp encode_cert_v3({:unreg_drep, cred, refund}, _proto) do
    {:ok, {:constr, 6, [encode_credential(cred), {:i, refund}]}}
  end

  defp encode_cert_v3({:pool_registration, pool_id, vrf_hash}, _proto) do
    {:ok, {:constr, 7, [{:b, pool_id}, {:b, vrf_hash}]}}
  end

  defp encode_cert_v3({:pool_retirement, pool_id, epoch}, _proto) do
    {:ok, {:constr, 8, [{:b, pool_id}, {:i, epoch}]}}
  end

  defp encode_cert_v3({:auth_committee_hot, cold_cred, hot_cred}, _proto) do
    {:ok, {:constr, 9, [encode_credential(cold_cred), encode_credential(hot_cred)]}}
  end

  defp encode_cert_v3({:resign_committee_cold, cold_cred}, _proto) do
    {:ok, {:constr, 10, [encode_credential(cold_cred)]}}
  end

  defp encode_cert_v3(_, _proto), do: {:error, :certificate_not_supported}

  defp encode_drep({:credential, cred}), do: {:constr, 0, [encode_credential(cred)]}
  defp encode_drep(:always_abstain), do: {:constr, 1, []}
  defp encode_drep(:always_no_confidence), do: {:constr, 2, []}

  defp encode_purpose_v1_v2({:minting, policy_id}), do: {:ok, {:constr, 0, [{:b, policy_id}]}}

  defp encode_purpose_v1_v2({:spending, ref}),
    do: {:ok, {:constr, 1, [encode_tx_out_ref_v1_v2(ref)]}}

  defp encode_purpose_v1_v2({:spending, ref, _datum}),
    do: {:ok, {:constr, 1, [encode_tx_out_ref_v1_v2(ref)]}}

  defp encode_purpose_v1_v2({:rewarding, cred}) do
    {:ok, {:constr, 2, [{:constr, 0, [encode_credential(cred)]}]}}
  end

  defp encode_purpose_v1_v2({:certifying, _ix, cert}) do
    with {:ok, encoded_cert} <- encode_cert_v1_v2(cert) do
      {:ok, {:constr, 3, [encoded_cert]}}
    end
  end

  defp encode_purpose_v1_v2({:certifying, cert}) do
    encode_purpose_v1_v2({:certifying, 0, cert})
  end

  defp encode_purpose_v1_v2({:voting, _}), do: {:error, :voting_purpose_not_supported}
  defp encode_purpose_v1_v2({:proposing, _, _}), do: {:error, :proposing_purpose_not_supported}
  defp encode_purpose_v1_v2(other), do: {:error, {:invalid_purpose, other}}

  defp encode_purpose_v3({:minting, policy_id}, _proto),
    do: {:ok, {:constr, 0, [{:b, policy_id}]}}

  defp encode_purpose_v3({:spending, ref}, _proto),
    do: {:ok, {:constr, 1, [encode_tx_out_ref_v3(ref)]}}

  defp encode_purpose_v3({:spending, ref, _datum}, _proto),
    do: {:ok, {:constr, 1, [encode_tx_out_ref_v3(ref)]}}

  defp encode_purpose_v3({:rewarding, cred}, _proto),
    do: {:ok, {:constr, 2, [encode_credential(cred)]}}

  defp encode_purpose_v3({:certifying, ix, cert}, proto) when is_integer(ix) do
    with {:ok, encoded_cert} <- encode_cert_v3(cert, proto) do
      {:ok, {:constr, 3, [{:i, ix}, encoded_cert]}}
    end
  end

  defp encode_purpose_v3({:voting, voter}, _proto), do: {:ok, {:constr, 4, [encode_voter(voter)]}}

  defp encode_purpose_v3({:proposing, ix, proposal}, _proto) when is_integer(ix) do
    {:ok, {:constr, 5, [{:i, ix}, encode_proposal_v3(proposal)]}}
  end

  defp encode_purpose_v3(other, _proto), do: {:error, {:invalid_purpose, other}}

  defp encode_script_info_v3({:minting, policy_id}, _proto) do
    {:ok, {:constr, 0, [{:b, policy_id}]}}
  end

  defp encode_script_info_v3({:spending, ref}, _proto) do
    {:ok, {:constr, 1, [encode_tx_out_ref_v3(ref), encode_maybe(nil)]}}
  end

  defp encode_script_info_v3({:spending, ref, datum}, _proto) do
    {:ok, {:constr, 1, [encode_tx_out_ref_v3(ref), encode_maybe(datum)]}}
  end

  defp encode_script_info_v3({:rewarding, cred}, _proto) do
    {:ok, {:constr, 2, [encode_credential(cred)]}}
  end

  defp encode_script_info_v3({:certifying, ix, cert}, proto) when is_integer(ix) do
    with {:ok, encoded_cert} <- encode_cert_v3(cert, proto) do
      {:ok, {:constr, 3, [{:i, ix}, encoded_cert]}}
    end
  end

  defp encode_script_info_v3({:voting, voter}, _proto) do
    {:ok, {:constr, 4, [encode_voter(voter)]}}
  end

  defp encode_script_info_v3({:proposing, ix, proposal}, _proto) when is_integer(ix) do
    {:ok, {:constr, 5, [{:i, ix}, encode_proposal_v3(proposal)]}}
  end

  defp encode_script_info_v3(other, _proto), do: {:error, {:invalid_purpose, other}}

  defp encode_redeemers_v2(redeemers) do
    map_ok(redeemers, fn {purpose, data} ->
      with {:ok, key} <- encode_purpose_v1_v2(purpose) do
        {:ok, {key, data}}
      end
    end)
  end

  defp encode_redeemers_v3(redeemers, proto) do
    map_ok(redeemers, fn {purpose, data} ->
      with {:ok, key} <- encode_purpose_v3(purpose, proto) do
        {:ok, {key, data}}
      end
    end)
  end

  defp encode_voter({:committee, cred}), do: {:constr, 0, [encode_credential(cred)]}
  defp encode_voter({:drep, cred}), do: {:constr, 1, [encode_credential(cred)]}
  defp encode_voter({:stake_pool, key_hash}), do: {:constr, 2, [{:b, key_hash}]}

  defp encode_votes_v3(votes) do
    votes
    |> Enum.sort_by(fn {voter, _} -> voter_sort_key_sc(voter) end)
    |> Enum.map(fn {voter, action_votes} ->
      inner =
        action_votes
        |> Enum.sort_by(fn {{tx_id, ix}, _vote} -> {tx_id, ix} end)
        |> Enum.map(fn {{tx_id, ix}, vote} ->
          {{:constr, 0, [{:b, tx_id}, {:i, ix}]}, encode_vote(vote)}
        end)

      {encode_voter(voter), {:map, inner}}
    end)
  end

  defp encode_vote(:no), do: {:constr, 0, []}
  defp encode_vote(:yes), do: {:constr, 1, []}
  defp encode_vote(:abstain), do: {:constr, 2, []}

  defp encode_proposal_v3(%{deposit: deposit, return_addr: cred, gov_action: action}) do
    {:constr, 0, [{:i, deposit}, encode_credential(cred), encode_gov_action(action)]}
  end

  defp encode_gov_action({:parameter_change, prev, changed_params, guardrail}) do
    {:constr, 0,
     [
       encode_prev_gov_action_id(prev),
       changed_params,
       encode_maybe_bytes(guardrail)
     ]}
  end

  defp encode_gov_action({:hard_fork_initiation, prev, {major, minor}}) do
    {:constr, 1, [encode_prev_gov_action_id(prev), {:constr, 0, [{:i, major}, {:i, minor}]}]}
  end

  defp encode_gov_action({:treasury_withdrawals, withdrawals, guardrail}) do
    wdrl =
      withdrawals
      |> Enum.map(fn
        {net, cred, amount} -> {{net, ledger_credential_sort_key(cred)}, cred, amount}
        {cred, amount} -> {ledger_credential_sort_key(cred), cred, amount}
      end)
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {_key, cred, amount} ->
        {encode_credential(cred), {:i, amount}}
      end)

    {:constr, 2, [{:map, wdrl}, encode_maybe_bytes(guardrail)]}
  end

  defp encode_gov_action({:no_confidence, prev}) do
    {:constr, 3, [encode_prev_gov_action_id(prev)]}
  end

  defp encode_gov_action({:update_committee, prev, removed, added, {num, den}}) do
    rem_list = Enum.map(removed, &encode_credential/1)
    add_map = Enum.map(added, fn {cred, epoch} -> {encode_credential(cred), {:i, epoch}} end)
    {r_num, r_den} = reduce_rational({num, den})

    {:constr, 4,
     [
       encode_prev_gov_action_id(prev),
       {:list, rem_list},
       {:map, add_map},
       {:constr, 0, [{:i, r_num}, {:i, r_den}]}
     ]}
  end

  defp encode_gov_action({:new_constitution, prev, guardrail}) do
    {:constr, 5, [encode_prev_gov_action_id(prev), {:constr, 0, [encode_maybe_bytes(guardrail)]}]}
  end

  defp encode_gov_action(:info_action), do: {:constr, 6, []}

  defp reduce_rational({n, d}) when is_integer(n) and is_integer(d) and d != 0 do
    {n, d} = if d < 0, do: {-n, -d}, else: {n, d}
    g = Integer.gcd(abs(n), d)
    {div(n, g), div(d, g)}
  end

  defp reduce_rational(other), do: other

  defp encode_prev_gov_action_id(nil), do: encode_maybe(nil)

  defp encode_prev_gov_action_id({tx_id, ix}) do
    encode_maybe({:constr, 0, [{:b, tx_id}, {:i, ix}]})
  end

  defp encode_maybe(nil), do: {:constr, 1, []}
  defp encode_maybe(val), do: {:constr, 0, [val]}

  defp encode_maybe_bytes(nil), do: {:constr, 1, []}
  defp encode_maybe_bytes(bin), do: {:constr, 0, [{:b, bin}]}

  defp encode_bool(false), do: {:constr, 0, []}
  defp encode_bool(true), do: {:constr, 1, []}

  defp map_ok(list, fun), do: map_ok_acc(list, fun, [])

  defp map_ok_acc([], _fun, acc), do: {:ok, Enum.reverse(acc)}

  defp map_ok_acc([h | t], fun, acc) do
    case fun.(h) do
      {:ok, val} -> map_ok_acc(t, fun, [val | acc])
      {:error, _} = err -> err
    end
  end

  def build_top_tx_info_v4(top_tx, sub_txs \\ []) when is_map(top_tx) do
    with {:ok, _top_tx_info} <- build_tx_info(:v4, top_tx),
         {:ok, sub_tx_infos} <- map_ok(sub_txs, &build_tx_info(:v4, &1)),
         {:ok, simplified} <- build_top_tx_info_simplified_v4(top_tx, sub_txs) do
      batch_datums =
        sub_txs
        |> Enum.concat([top_tx])
        |> Enum.flat_map(fn t ->
          case Map.get(t, :guard_datum) do
            nil -> []
            datum -> [{Map.fetch!(t, :id), datum}]
          end
        end)
        |> Enum.sort_by(&elem(&1, 0))
        |> Enum.map(fn {tx_id, datum} -> {{:b, tx_id}, datum} end)

      start_abi =
        encode_account_balance_intervals_v4(
          Map.get(top_tx, :starting_account_balance_intervals, [])
        )

      {:ok,
       {:list,
        [
          {:list, sub_tx_infos},
          {:map, batch_datums},
          {:map, start_abi},
          simplified
        ]}}
    else
      err -> err
    end
  end

  defp build_top_tx_info_simplified_v4(top_tx, sub_txs) do
    all_txs = sub_txs ++ [top_tx]

    with {:ok, inputs} <-
           all_txs
           |> Enum.flat_map(fn t -> t |> Map.get(:inputs, []) |> sort_inputs() end)
           |> encode_tx_in_infos_v4(),
         {:ok, ref_inputs} <-
           all_txs
           |> Enum.flat_map(fn t -> t |> Map.get(:reference_inputs, []) |> sort_inputs() end)
           |> encode_tx_in_infos_v4(),
         {:ok, outputs} <-
           all_txs
           |> Enum.flat_map(&Map.get(&1, :outputs, []))
           |> encode_tx_outs_v4(),
         {:ok, certs} <-
           all_txs
           |> Enum.flat_map(&Map.get(&1, :certificates, []))
           |> encode_certs_v4(),
         {:ok, valid_range} <- merge_valid_ranges_v4(all_txs) do
      ids = Enum.map(all_txs, fn t -> {:b, Map.fetch!(t, :id)} end)

      mints =
        Enum.reduce(all_txs, %{}, fn t, acc ->
          pos = filter_mint_map(Map.get(t, :mint, %{}), &(&1 > 0))
          merge_mint_maps(acc, pos)
        end)

      burns =
        Enum.reduce(all_txs, %{}, fn t, acc ->
          neg = filter_mint_map(Map.get(t, :mint, %{}), &(&1 < 0))
          merge_mint_maps(acc, neg)
        end)

      withdrawals =
        all_txs
        |> Enum.flat_map(&Map.get(&1, :withdrawals, []))
        |> sum_coin_by_cred()
        |> encode_withdrawals_v3()

      direct_deposits =
        all_txs
        |> Enum.flat_map(&Map.get(&1, :direct_deposits, []))
        |> sum_coin_by_cred()
        |> encode_withdrawals_v3()

      guards =
        all_txs
        |> Enum.flat_map(fn t ->
          t
          |> Map.get(:guards, [])
          |> Enum.uniq()
          |> Enum.sort_by(&ledger_credential_sort_key/1)
        end)
        |> Enum.map(&encode_credential/1)

      req_top_guards =
        all_txs
        |> Enum.flat_map(&Map.get(&1, :required_top_level_guards, []))
        |> Enum.map(&elem(&1, 0))
        |> Enum.uniq()
        |> Enum.sort_by(&ledger_credential_sort_key/1)
        |> Enum.map(&encode_credential/1)

      redeemer_hashes =
        all_txs
        |> Enum.flat_map(&Map.get(&1, :redeemers_v4, []))
        |> Enum.map(&elem(&1, 0))
        |> Enum.uniq()
        |> Enum.sort()
        |> Enum.map(&{:b, &1})

      datums =
        all_txs
        |> Enum.flat_map(&Map.get(&1, :datums, []))
        |> Map.new()
        |> Enum.to_list()
        |> encode_datums_v2()

      votes =
        all_txs
        |> Enum.flat_map(&Map.get(&1, :votes, []))
        |> Enum.reduce(%{}, fn {voter, entries}, acc ->
          merged =
            Enum.reduce(entries, Map.get(acc, voter, %{}), fn {gaid, vote}, inner ->
              Map.put(inner, gaid, vote)
            end)

          Map.put(acc, voter, merged)
        end)
        |> Enum.map(fn {voter, inner_map} ->
          {voter, Enum.sort_by(inner_map, fn {{tx_id, ix}, _} -> {tx_id, ix} end)}
        end)
        |> Enum.sort_by(fn {v, _} -> voter_sort_key_sc(v) end)
        |> encode_votes_v4()

      proposals =
        all_txs
        |> Enum.flat_map(&Map.get(&1, :proposal_procedures, []))
        |> Enum.map(&encode_proposal_v4/1)

      current_treasury =
        case Enum.find_value(all_txs, &Map.get(&1, :current_treasury_amount)) do
          nil -> encode_maybe(nil)
          n -> encode_maybe({:i, n})
        end

      donations =
        Enum.reduce(all_txs, 0, fn t, acc -> acc + (Map.get(t, :treasury_donation, 0) || 0) end)

      {:ok,
       {:list,
        [
          {:list, ids},
          {:list, inputs},
          {:list, ref_inputs},
          {:list, outputs},
          encode_mint_v3(mints),
          encode_mint_v3(burns),
          {:list, certs},
          {:map, withdrawals},
          {:map, direct_deposits},
          valid_range,
          {:list, guards},
          {:list, req_top_guards},
          {:list, redeemer_hashes},
          {:map, datums},
          {:map, votes},
          {:list, proposals},
          current_treasury,
          {:i, donations}
        ]}}
    end
  end

  defp merge_valid_ranges_v4(txs) do
    lower =
      txs
      |> Enum.map(&get_in(&1, [:valid_range, :lower]))
      |> Enum.reject(&is_nil/1)
      |> case do
        [] -> nil
        list -> Enum.max_by(list, &elem(&1, 0))
      end

    upper =
      txs
      |> Enum.map(&get_in(&1, [:valid_range, :upper]))
      |> Enum.reject(&is_nil/1)
      |> case do
        [] -> nil
        list -> Enum.min_by(list, &elem(&1, 0))
      end

    encode_valid_range_v4(%{lower: lower, upper: upper})
  end

  defp merge_mint_maps(acc, mint) do
    Enum.reduce(mint, acc, fn {pid, assets}, pacc ->
      existing = Map.get(pacc, pid, %{})
      merged = Map.merge(existing, assets, fn _k, a, b -> a + b end)
      Map.put(pacc, pid, merged)
    end)
  end

  defp filter_mint_map(mint_map, pred) do
    Enum.reduce(mint_map, %{}, fn {pid, assets}, acc ->
      filtered = Enum.filter(assets, fn {_k, v} -> pred.(v) end) |> Map.new()
      if map_size(filtered) > 0, do: Map.put(acc, pid, filtered), else: acc
    end)
  end

  defp sum_coin_by_cred(entries) do
    Enum.reduce(entries, %{}, fn {cred, coin}, acc ->
      Map.update(acc, cred, coin, &(&1 + coin))
    end)
    |> Enum.to_list()
  end

  defp voter_sort_key_sc({:committee, {:script_hash, h}}), do: {0, 0, h}
  defp voter_sort_key_sc({:committee, {:key_hash, h}}), do: {0, 1, h}
  defp voter_sort_key_sc({:drep, {:script_hash, h}}), do: {1, 0, h}
  defp voter_sort_key_sc({:drep, {:key_hash, h}}), do: {1, 1, h}
  defp voter_sort_key_sc({:stake_pool, h}), do: {2, 0, h}

  defp build_tx_info_v4(tx, tx_id, valid_range, proto) do
    with :ok <- guard_disjoint_refs(tx, proto),
         {:ok, inputs} <- encode_tx_in_infos_v4(sort_inputs(Map.get(tx, :inputs, []))),
         {:ok, ref_inputs} <-
           encode_tx_in_infos_v4(sort_inputs(Map.get(tx, :reference_inputs, []))),
         {:ok, outputs} <- encode_tx_outs_v4(Map.get(tx, :outputs, [])),
         {:ok, certs} <- encode_certs_v4(Map.get(tx, :certificates, [])),
         {:ok, redeemers} <- encode_redeemers_v4(Map.get(tx, :redeemers_v4, [])) do
      sub_tx_ix =
        case Map.get(tx, :sub_tx_ix) do
          nil -> encode_maybe(nil)
          ix -> encode_maybe({:i, ix})
        end

      donation = Map.get(tx, :treasury_donation, 0) || 0

      current_treasury =
        case Map.get(tx, :current_treasury_amount) do
          nil -> encode_maybe(nil)
          n -> encode_maybe({:i, n})
        end

      guards =
        tx
        |> Map.get(:guards, [])
        |> Enum.uniq()
        |> Enum.sort_by(&ledger_credential_sort_key/1)
        |> Enum.map(&encode_credential/1)

      req_top_guards =
        encode_required_top_level_guards_v4(Map.get(tx, :required_top_level_guards, []))

      acct_intervals =
        encode_account_balance_intervals_v4(Map.get(tx, :account_balance_intervals, []))

      {:ok,
       {:list,
        [
          {:b, tx_id},
          sub_tx_ix,
          {:list, inputs},
          {:list, ref_inputs},
          {:list, outputs},
          encode_mint_v3(Map.get(tx, :mint, %{})),
          {:list, certs},
          {:map, encode_withdrawals_v3(Map.get(tx, :withdrawals, []))},
          {:map, encode_withdrawals_v3(Map.get(tx, :direct_deposits, []))},
          {:map, acct_intervals},
          valid_range,
          {:list, guards},
          {:map, req_top_guards},
          {:map, redeemers},
          {:map, encode_datums_v2(Map.get(tx, :datums, []))},
          {:map, encode_votes_v4(Map.get(tx, :votes, []))},
          {:list, Enum.map(Map.get(tx, :proposal_procedures, []), &encode_proposal_v4/1)},
          current_treasury,
          {:i, donation}
        ]}}
    end
  end

  defp encode_valid_range_v4(range) when is_map(range) do
    with {:ok, lower} <- encode_time_bound_v4(Map.get(range, :lower)),
         {:ok, upper} <- encode_time_bound_v4(Map.get(range, :upper)) do
      {:ok, {:list, [lower, upper]}}
    end
  end

  defp encode_valid_range_v4(other), do: {:error, {:invalid_valid_range, other}}

  defp encode_time_bound_v4(nil), do: {:ok, encode_maybe(nil)}
  defp encode_time_bound_v4({ms, _inc}) when is_integer(ms), do: {:ok, encode_maybe({:i, ms})}
  defp encode_time_bound_v4(ms) when is_integer(ms), do: {:ok, encode_maybe({:i, ms})}
  defp encode_time_bound_v4(other), do: {:error, {:invalid_time_bound, other}}

  defp encode_tx_in_infos_v4(inputs) do
    map_ok(inputs, fn %{ref: ref, output: out} ->
      with {:ok, encoded_out} <- encode_tx_out_v4(out) do
        {:ok, {:list, [encode_tx_out_ref_v4(ref), encoded_out]}}
      end
    end)
  end

  defp encode_tx_outs_v4(outputs), do: map_ok(outputs, &encode_tx_out_v4/1)

  defp encode_tx_out_v4(%{address: addr, value: val} = out) do
    with {:ok, encoded_addr} <- encode_address_v4(addr),
         {:ok, encoded_datum} <- encode_output_datum(Map.get(out, :datum, :none)) do
      encoded_script =
        case Map.get(out, :reference_script) do
          nil -> encode_maybe(nil)
          hash -> encode_maybe({:b, hash})
        end

      {:ok, {:list, [encoded_addr, encode_value(val, true), encoded_datum, encoded_script]}}
    end
  end

  defp encode_tx_out_ref_v4({tx_id, idx}) do
    {:list, [{:b, tx_id}, {:i, idx}]}
  end

  defp encode_address_v4({:byron, _}), do: {:error, :byron_address_in_context}

  defp encode_address_v4({:shelley, payment, stake}) do
    with {:ok, encoded_stake} <- encode_stake_v4(stake) do
      {:ok, {:list, [encode_credential(payment), encoded_stake]}}
    end
  end

  defp encode_stake_v4(nil), do: {:ok, encode_maybe(nil)}
  defp encode_stake_v4({:credential, cred}), do: {:ok, encode_maybe(encode_credential(cred))}
  defp encode_stake_v4({:pointer, _, _, _}), do: {:error, :pointer_present_in_output}

  defp encode_certs_v4(certs), do: map_ok(certs, &encode_cert_v4/1)

  defp encode_cert_v4({:stake_registration, cred}) do
    {:ok, {:constr, 0, [encode_credential(cred), {:i, 0}]}}
  end

  defp encode_cert_v4({:reg_deposit, cred, deposit}) do
    {:ok, {:constr, 0, [encode_credential(cred), {:i, deposit}]}}
  end

  defp encode_cert_v4({:stake_deregistration, cred}) do
    {:ok, {:constr, 1, [encode_credential(cred), {:i, 0}]}}
  end

  defp encode_cert_v4({:unreg_deposit, cred, refund}) do
    {:ok, {:constr, 1, [encode_credential(cred), {:i, refund}]}}
  end

  defp encode_cert_v4({:stake_delegation, cred, pool_id}) do
    {:ok, {:constr, 2, [encode_credential(cred), {:constr, 0, [{:b, pool_id}]}]}}
  end

  defp encode_cert_v4({:vote_deleg, cred, drep}) do
    {:ok, {:constr, 2, [encode_credential(cred), {:constr, 1, [encode_drep(drep)]}]}}
  end

  defp encode_cert_v4({:stake_vote_deleg, cred, pool_id, drep}) do
    {:ok,
     {:constr, 2, [encode_credential(cred), {:constr, 2, [{:b, pool_id}, encode_drep(drep)]}]}}
  end

  defp encode_cert_v4({:stake_reg_deleg, cred, pool_id, deposit}) do
    {:ok, {:constr, 3, [encode_credential(cred), {:constr, 0, [{:b, pool_id}]}, {:i, deposit}]}}
  end

  defp encode_cert_v4({:vote_reg_deleg, cred, drep, deposit}) do
    {:ok,
     {:constr, 3, [encode_credential(cred), {:constr, 1, [encode_drep(drep)]}, {:i, deposit}]}}
  end

  defp encode_cert_v4({:stake_vote_reg_deleg, cred, pool_id, drep, deposit}) do
    {:ok,
     {:constr, 3,
      [encode_credential(cred), {:constr, 2, [{:b, pool_id}, encode_drep(drep)]}, {:i, deposit}]}}
  end

  defp encode_cert_v4({:reg_drep, cred, deposit}) do
    {:ok, {:constr, 4, [encode_credential(cred), {:i, deposit}]}}
  end

  defp encode_cert_v4({:update_drep, cred}) do
    {:ok, {:constr, 5, [encode_credential(cred)]}}
  end

  defp encode_cert_v4({:unreg_drep, cred, refund}) do
    {:ok, {:constr, 6, [encode_credential(cred), {:i, refund}]}}
  end

  defp encode_cert_v4({:pool_registration, pool_id, vrf_hash}) do
    {:ok, {:constr, 7, [{:b, pool_id}, {:b, vrf_hash}]}}
  end

  defp encode_cert_v4({:pool_retirement, pool_id, epoch}) do
    {:ok, {:constr, 8, [{:b, pool_id}, {:i, epoch}]}}
  end

  defp encode_cert_v4({:auth_committee_hot, cold_cred, hot_cred}) do
    {:ok, {:constr, 9, [encode_credential(cold_cred), encode_credential(hot_cred)]}}
  end

  defp encode_cert_v4({:resign_committee_cold, cold_cred}) do
    {:ok, {:constr, 10, [encode_credential(cold_cred)]}}
  end

  defp encode_cert_v4(_), do: {:error, :certificate_not_supported}

  defp encode_account_balance_intervals_v4(intervals) do
    intervals
    |> Enum.sort_by(fn {cred, _interval} -> ledger_credential_sort_key(cred) end)
    |> Enum.map(fn {cred, interval} ->
      {encode_credential(cred), encode_abi_v4(interval)}
    end)
  end

  defp encode_abi_v4({:lower_bound, lo}), do: {:constr, 0, [{:i, lo}]}
  defp encode_abi_v4({:upper_bound, hi}), do: {:constr, 1, [{:i, hi}]}
  defp encode_abi_v4({:both_bounds, lo, hi}), do: {:constr, 2, [{:i, lo}, {:i, hi}]}
  defp encode_abi_v4({:exact, n}), do: {:constr, 3, [{:i, n}]}

  defp encode_required_top_level_guards_v4(guards) do
    guards
    |> Enum.sort_by(fn {cred, _datum} -> ledger_credential_sort_key(cred) end)
    |> Enum.map(fn {cred, datum} ->
      {encode_credential(cred), encode_maybe(datum)}
    end)
  end

  defp encode_votes_v4(votes) do
    Enum.map(votes, fn {voter, action_votes} ->
      inner =
        Enum.map(action_votes, fn {{tx_id, ix}, vote} ->
          {{:list, [{:b, tx_id}, {:i, ix}]}, encode_vote(vote)}
        end)

      {encode_voter(voter), {:map, inner}}
    end)
  end

  defp encode_proposal_v4(%{deposit: deposit, return_addr: cred, gov_action: action}) do
    {:list, [{:i, deposit}, encode_credential(cred), encode_gov_action_v4(action)]}
  end

  defp encode_gov_action_v4({:parameter_change, prev, changed_params, guardrail}) do
    {:constr, 0,
     [
       encode_prev_gov_action_id_v4(prev),
       changed_params,
       encode_maybe_bytes(guardrail)
     ]}
  end

  defp encode_gov_action_v4({:hard_fork_initiation, prev, {major, minor}}) do
    {:constr, 1, [encode_prev_gov_action_id_v4(prev), {:list, [{:i, major}, {:i, minor}]}]}
  end

  defp encode_gov_action_v4({:treasury_withdrawals, withdrawals, guardrail}) do
    wdrl =
      withdrawals
      |> Enum.map(fn
        {net, cred, amount} -> {{net, ledger_credential_sort_key(cred)}, cred, amount}
        {cred, amount} -> {ledger_credential_sort_key(cred), cred, amount}
      end)
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {_key, cred, amount} ->
        {encode_credential(cred), {:i, amount}}
      end)

    {:constr, 2, [{:map, wdrl}, encode_maybe_bytes(guardrail)]}
  end

  defp encode_gov_action_v4({:no_confidence, prev}) do
    {:constr, 3, [encode_prev_gov_action_id_v4(prev)]}
  end

  defp encode_gov_action_v4({:update_committee, prev, removed, added, {num, den}}) do
    rem_list = Enum.map(removed, &encode_credential/1)
    add_map = Enum.map(added, fn {cred, epoch} -> {encode_credential(cred), {:i, epoch}} end)
    {r_num, r_den} = reduce_rational({num, den})

    {:constr, 4,
     [
       encode_prev_gov_action_id_v4(prev),
       {:list, rem_list},
       {:map, add_map},
       {:list, [{:i, r_num}, {:i, r_den}]}
     ]}
  end

  defp encode_gov_action_v4({:new_constitution, prev, guardrail}) do
    {:constr, 5, [encode_prev_gov_action_id_v4(prev), {:list, [encode_maybe_bytes(guardrail)]}]}
  end

  defp encode_gov_action_v4(:info_action), do: {:constr, 6, []}

  defp encode_prev_gov_action_id_v4(nil), do: encode_maybe(nil)

  defp encode_prev_gov_action_id_v4({tx_id, ix}) do
    encode_maybe({:list, [{:b, tx_id}, {:i, ix}]})
  end

  defp encode_redeemers_v4(redeemers) do
    map_ok(redeemers, fn {sh, purpose, data} ->
      with {:ok, key} <- encode_purpose_v4(sh, purpose) do
        {:ok, {key, data}}
      end
    end)
  end

  defp encode_purpose_v4(sh, {:minting, policy_id}) do
    {:ok, {:constr, 0, [{:b, sh}, {:b, policy_id}]}}
  end

  defp encode_purpose_v4(sh, {:spending, ref}) do
    {:ok, {:constr, 1, [{:b, sh}, encode_tx_out_ref_v4(ref)]}}
  end

  defp encode_purpose_v4(sh, {:spending, ref, _datum}) do
    {:ok, {:constr, 1, [{:b, sh}, encode_tx_out_ref_v4(ref)]}}
  end

  defp encode_purpose_v4(sh, {:rewarding, cred}) do
    {:ok, {:constr, 2, [{:b, sh}, encode_credential(cred)]}}
  end

  defp encode_purpose_v4(sh, {:certifying, ix, cert}) when is_integer(ix) do
    with {:ok, encoded_cert} <- encode_cert_v4(cert) do
      {:ok, {:constr, 3, [{:b, sh}, {:i, ix}, encoded_cert]}}
    end
  end

  defp encode_purpose_v4(sh, {:voting, voter}) do
    {:ok, {:constr, 4, [{:b, sh}, encode_voter(voter)]}}
  end

  defp encode_purpose_v4(sh, {:proposing, ix, proposal}) when is_integer(ix) do
    {:ok, {:constr, 5, [{:b, sh}, {:i, ix}, encode_proposal_v4(proposal)]}}
  end

  defp encode_purpose_v4(sh, {:guarding, ix, _guard_sh}) when is_integer(ix) do
    {:ok, {:constr, 6, [{:b, sh}, {:i, ix}]}}
  end

  defp encode_purpose_v4(_sh, other), do: {:error, {:invalid_purpose, other}}

  defp unwrap_v4_purpose({:v4_purpose, sh, purpose, top_tx_info}),
    do: {sh, purpose, top_tx_info}

  defp unwrap_v4_purpose({:v4_purpose, sh, purpose}),
    do: {sh, purpose, nil}

  defp unwrap_v4_purpose(other),
    do: {<<>>, other, nil}

  defp encode_script_info_v4({:minting, policy_id}, _top_tx_info) do
    {:ok, {:constr, 0, [{:b, policy_id}]}}
  end

  defp encode_script_info_v4({:spending, ref}, _top_tx_info) do
    {:ok, {:constr, 1, [encode_tx_out_ref_v4(ref), encode_maybe(nil)]}}
  end

  defp encode_script_info_v4({:spending, ref, datum}, _top_tx_info) do
    {:ok, {:constr, 1, [encode_tx_out_ref_v4(ref), encode_maybe(datum)]}}
  end

  defp encode_script_info_v4({:rewarding, cred}, _top_tx_info) do
    {:ok, {:constr, 2, [encode_credential(cred)]}}
  end

  defp encode_script_info_v4({:certifying, ix, cert}, _top_tx_info) when is_integer(ix) do
    with {:ok, encoded_cert} <- encode_cert_v4(cert) do
      {:ok, {:constr, 3, [{:i, ix}, encoded_cert]}}
    end
  end

  defp encode_script_info_v4({:voting, voter}, _top_tx_info) do
    {:ok, {:constr, 4, [encode_voter(voter)]}}
  end

  defp encode_script_info_v4({:proposing, ix, proposal}, _top_tx_info) when is_integer(ix) do
    {:ok, {:constr, 5, [{:i, ix}, encode_proposal_v4(proposal)]}}
  end

  defp encode_script_info_v4({:guarding, ix, _guard_sh}, top_tx_info) when is_integer(ix) do
    {:ok, {:constr, 6, [{:i, ix}, encode_maybe(top_tx_info)]}}
  end

  defp encode_script_info_v4(other, _top_tx_info), do: {:error, {:invalid_purpose, other}}
end
