defmodule Codec.Conway.Transaction do
  alias Cbor.Annotated
  alias Codec.Conway.{Address, Certificates, Governance, Helpers, Metadata, Plutus}

  @babbage_out_keys MapSet.new(0..3)
  @shelley_mary_tx_wits_keys MapSet.new(0..2)
  @alonzo_tx_wits_keys MapSet.new(0..5)
  @babbage_tx_wits_keys MapSet.new(0..6)
  @tx_wits_keys MapSet.new(0..7)
  @shelley_tx_body_keys MapSet.new([0, 1, 2, 3, 4, 5, 6, 7])
  @allegra_tx_body_keys MapSet.new([0, 1, 2, 3, 4, 5, 6, 7, 8])
  @mary_tx_body_keys MapSet.new([0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
  @alonzo_tx_body_keys MapSet.new([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 13, 14, 15])
  @babbage_tx_body_keys MapSet.new([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 11, 13, 14, 15, 16, 17, 18])
  @dijkstra_tx_wits_keys MapSet.new(0..8)
  @tx_body_keys MapSet.new([
                  0,
                  1,
                  2,
                  3,
                  4,
                  5,
                  7,
                  8,
                  9,
                  11,
                  13,
                  14,
                  15,
                  16,
                  17,
                  18,
                  19,
                  20,
                  21,
                  22
                ])
  @dijkstra_top_body_keys MapSet.new([
                            0,
                            1,
                            2,
                            3,
                            4,
                            5,
                            7,
                            8,
                            9,
                            11,
                            13,
                            14,
                            15,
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
                            27
                          ])
  @dijkstra_sub_body_keys MapSet.new([
                            0,
                            1,
                            3,
                            4,
                            5,
                            7,
                            8,
                            9,
                            11,
                            14,
                            15,
                            18,
                            19,
                            20,
                            21,
                            22,
                            24,
                            25,
                            26
                          ])

  def decode_multiasset_positive_coin(%Annotated{} = ann, opts_or_era \\ []) do
    opts = normalize_tx_opts(opts_or_era)
    conway? = Keyword.get(opts, :era, :conway) in [:conway, :dijkstra, :dijkstra_sub]

    dijkstra? =
      Helpers.allow_indefinite?(opts) or
        (conway? and Keyword.get(opts, :era) in [:dijkstra, :dijkstra_sub])

    amt_dec =
      if conway? do
        &Helpers.decode_uint_range(&1, 1, Helpers.max_uint64())
      else
        &Helpers.decode_uint_range(&1, 0, Helpers.max_uint64())
      end

    with {:ok, raw_ma} <-
           Helpers.decode_map_unique(
             ann,
             &Helpers.decode_fixed_bytes(&1, 28, opts),
             fn inner ->
               Helpers.decode_map_unique(
                 inner,
                 &Helpers.decode_bounded_bytes_len(&1, 32, opts),
                 amt_dec,
                 nonempty: conway?,
                 unique: conway?
               )
             end,
             unique: conway?,
             nonempty: dijkstra?
           ),
         ma = if(conway?, do: raw_ma, else: prune_zero_multiasset(raw_ma)),
         true <- multiasset_small_enough?(ma) do
      {:ok, ma}
    else
      false -> {:error, :multiasset_too_large}
      {:error, _} = err -> err
    end
  end

  def encode_multiasset_positive_coin(policies) do
    sorted_policies = Enum.sort_by(policies, &elem(&1, 0))

    {:map,
     Enum.map(sorted_policies, fn {pid, assets} ->
       sorted_assets = Enum.sort_by(assets, &elem(&1, 0))

       {{:bytes, pid},
        {:map, Enum.map(sorted_assets, fn {name, amt} -> {{:bytes, name}, {:uint, amt}} end)}}
     end)}
  end

  def decode_mint(%Annotated{} = ann, opts_or_era \\ []) do
    opts = normalize_tx_opts(opts_or_era)
    conway? = Keyword.get(opts, :era, :conway) in [:conway, :dijkstra, :dijkstra_sub]
    amt_dec = if conway?, do: &Helpers.decode_nonzero_int64/1, else: &Helpers.decode_int64/1

    with {:ok, raw_ma} <-
           Helpers.decode_map_unique(
             ann,
             &Helpers.decode_fixed_bytes(&1, 28, opts),
             fn inner ->
               Helpers.decode_map_unique(
                 inner,
                 &Helpers.decode_bounded_bytes_len(&1, 32, opts),
                 amt_dec,
                 nonempty: conway?,
                 unique: conway?
               )
             end,
             nonempty: conway?,
             unique: conway?
           ),
         ma = if(conway?, do: raw_ma, else: prune_zero_multiasset(raw_ma)),
         true <- multiasset_small_enough?(ma) do
      {:ok, ma}
    else
      false -> {:error, :mint_too_large}
      {:error, _} = err -> err
    end
  end

  defp prune_zero_multiasset(ma) do
    ma
    |> Enum.map(fn {pid, assets} ->
      {pid, Enum.reject(assets, fn {_name, amt} -> amt == 0 end)}
    end)
    |> Enum.reject(fn {_pid, assets} -> assets == [] end)
  end

  def encode_mint(policies) do
    sorted_policies = Enum.sort_by(policies, &elem(&1, 0))

    {:map,
     Enum.map(sorted_policies, fn {pid, assets} ->
       sorted_assets = Enum.sort_by(assets, &elem(&1, 0))

       {{:bytes, pid},
        {:map, Enum.map(sorted_assets, fn {name, amt} -> {{:bytes, name}, {:int, amt}} end)}}
     end)}
  end

  def decode_value(ann, opts \\ [])

  def decode_value(%Annotated{term: {:uint, coin}}, _opts), do: {:ok, {:coin, coin}}

  def decode_value(%Annotated{} = ann, opts_or_era) do
    opts = normalize_tx_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    if era in [:shelley, :allegra] do
      {:error, :invalid_value}
    else
      modern? = era in [:conway, :dijkstra, :dijkstra_sub]

      arr_res =
        if modern?,
          do: Helpers.decode_definite_array(ann, opts),
          else: Helpers.decode_array(ann)

      with {:ok, [coin_a, ma_a]} <- arr_res,
           {:ok, coin} <- Helpers.decode_uint(coin_a),
           {:ok, ma} <- decode_multiasset_positive_coin(ma_a, opts) do
        {:ok, {:value, coin, ma}}
      else
        _ -> {:error, :invalid_value}
      end
    end
  end

  defp multiasset_small_enough?(ma) do
    num_policies = length(ma)
    total_assets = Enum.reduce(ma, 0, fn {_pid, assets}, acc -> acc + length(assets) end)
    44 * total_assets + 28 * num_policies <= 65_535
  end

  def encode_value({:coin, coin}), do: {:uint, coin}
  def encode_value({:value, coin, []}), do: {:uint, coin}

  def encode_value({:value, coin, ma}),
    do: {:array, [{:uint, coin}, encode_multiasset_positive_coin(ma)]}

  def decode_transaction_input(%Annotated{} = ann, opts \\ []) do
    with {:ok, [tx_a, idx_a]} <- Helpers.decode_array(ann),
         {:ok, tx} <- Helpers.decode_fixed_bytes(tx_a, 32, opts),
         {:ok, idx} <- Helpers.decode_uint_range(idx_a, 0, Helpers.max_uint16()) do
      {:ok, {tx, idx}}
    else
      _ -> {:error, :invalid_transaction_input}
    end
  end

  def encode_transaction_input({tx, idx}), do: {:array, [{:bytes, tx}, {:uint, idx}]}

  def decode_datum_option(%Annotated{} = ann, opts \\ []) do
    with {:ok, [tag_a, val_a]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_a) do
      case tag do
        0 -> with {:ok, h} <- Helpers.decode_fixed_bytes(val_a, 32, opts), do: {:ok, {:hash, h}}
        1 -> with {:ok, d} <- Plutus.decode_data(val_a, opts), do: {:ok, {:inline, d}}
        _ -> {:error, :unknown_datum_option}
      end
    else
      _ -> {:error, :invalid_datum_option}
    end
  end

  def encode_datum_option({:hash, h}), do: {:array, [{:uint, 0}, {:bytes, h}]}
  def encode_datum_option({:inline, d}), do: {:array, [{:uint, 1}, Plutus.encode_data(d)]}

  def decode_script_ref(ann, opts_or_era \\ [])

  def decode_script_ref(%Annotated{term: {:tag, 24, inner}}, opts_or_era) do
    opts = normalize_tx_opts(opts_or_era)

    with {:ok, bytes} <- Helpers.decode_bytes(inner, opts),
         {:ok, inner_ann} <- Cbor.decode(bytes, max_depth: Cbor.block_max_depth()),
         {:ok, script} <- Plutus.decode_script(inner_ann, opts) do
      {:ok, {script, bytes}}
    else
      _ -> {:error, :invalid_script_ref}
    end
  end

  def decode_script_ref(_, _opts), do: {:error, :expected_tag_24_script_ref}

  def encode_script_ref({script, _bytes}),
    do: {:tag, 24, {:bytes, Cbor.encode(Plutus.encode_script(script))}}

  def decode_alonzo_transaction_output(%Annotated{} = ann, opts_or_era \\ []) do
    opts = normalize_tx_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    with {:ok, items} <- Helpers.decode_array(ann) do
      case items do
        [addr_a, val_a] ->
          with {:ok, addr} <- Address.decode_address(addr_a, opts),
               {:ok, val} <- decode_value(val_a, opts) do
            {:ok, %{address: addr, value: val, datum_hash: nil}}
          end

        [addr_a, val_a, dh_a] when era not in [:shelley, :allegra, :mary] ->
          with {:ok, addr} <- Address.decode_address(addr_a, opts),
               {:ok, val} <- decode_value(val_a, opts),
               {:ok, dh} <- Helpers.decode_fixed_bytes(dh_a, 32, opts) do
            {:ok, %{address: addr, value: val, datum_hash: dh}}
          end

        _ ->
          {:error, :invalid_alonzo_output}
      end
    end
  end

  def encode_alonzo_transaction_output(%{address: addr, value: val, datum_hash: nil}) do
    {:array, [Address.encode_compact_address(addr), encode_value(val)]}
  end

  def encode_alonzo_transaction_output(%{address: addr, value: val, datum_hash: dh}) do
    {:array, [Address.encode_compact_address(addr), encode_value(val), {:bytes, dh}]}
  end

  def decode_babbage_transaction_output(ann, opts_or_era \\ [])

  def decode_babbage_transaction_output(%Annotated{raw: <<0xBB, _::binary>>}, _opts_or_era),
    do: {:error, :widest_map_head}

  def decode_babbage_transaction_output(%Annotated{} = ann, opts_or_era) do
    opts = normalize_tx_opts(opts_or_era)

    with {:ok, fields} <- Helpers.decode_uint_map(ann, @babbage_out_keys),
         {:ok, addr_a} <- fetch_req(fields, 0),
         {:ok, val_a} <- fetch_req(fields, 1),
         {:ok, addr} <- Address.decode_address(addr_a, opts),
         {:ok, val} <- decode_value(val_a, opts),
         {:ok, datum} <- decode_opt(fields, 2, &decode_datum_option(&1, opts)),
         {:ok, sref} <- decode_opt(fields, 3, &decode_script_ref(&1, opts)) do
      {:ok, %{address: addr, value: val, datum: datum, script_ref: sref}}
    end
  end

  def encode_babbage_transaction_output(%{address: addr, value: val, datum: nil, script_ref: nil}) do
    {:array, [Address.encode_compact_address(addr), encode_value(val)]}
  end

  def encode_babbage_transaction_output(%{
        address: addr,
        value: val,
        datum: {:hash, h},
        script_ref: nil
      }) do
    {:array, [Address.encode_compact_address(addr), encode_value(val), {:bytes, h}]}
  end

  def encode_babbage_transaction_output(out) do
    entries =
      [
        {{:uint, 0}, Address.encode_compact_address(out.address)},
        {{:uint, 1}, encode_value(out.value)}
      ]
      |> maybe_append(2, out.datum, &decode_or_encode_datum/1)
      |> maybe_append(3, out.script_ref, &encode_script_ref/1)

    {:map, entries}
  end

  defp decode_or_encode_datum(d), do: encode_datum_option(d)

  def decode_transaction_output(ann, opts_or_era \\ [])

  def decode_transaction_output(%Annotated{term: {k, _}} = ann, opts_or_era)
      when k in [:array, :array_indef] do
    opts = normalize_tx_opts(opts_or_era)
    with {:ok, out} <- decode_alonzo_transaction_output(ann, opts), do: {:ok, {:alonzo, out}}
  end

  def decode_transaction_output(%Annotated{term: {k, _}} = ann, opts_or_era)
      when k in [:map, :map_indef] do
    opts = normalize_tx_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    if era in [:shelley, :allegra, :mary, :alonzo] do
      {:error, :invalid_transaction_output}
    else
      with {:ok, out} <- decode_babbage_transaction_output(ann, opts), do: {:ok, {:babbage, out}}
    end
  end

  def decode_transaction_output(_, _opts_or_era), do: {:error, :invalid_transaction_output}

  def encode_transaction_output({:alonzo, out}), do: encode_alonzo_transaction_output(out)
  def encode_transaction_output({:babbage, out}), do: encode_babbage_transaction_output(out)

  def decode_vkeywitness(%Annotated{} = ann, opts \\ []) do
    with {:ok, [vk_a, sig_a]} <- Helpers.decode_array(ann),
         {:ok, vk} <- Helpers.decode_fixed_bytes(vk_a, 32, opts),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64, opts) do
      {:ok, {vk, sig}}
    else
      _ -> {:error, :invalid_vkeywitness}
    end
  end

  def encode_vkeywitness({vk, sig}), do: {:array, [{:bytes, vk}, {:bytes, sig}]}

  def decode_bootstrap_witness(%Annotated{} = ann, opts_or_era \\ []) do
    opts = normalize_tx_opts(opts_or_era)

    with {:ok, [vk_a, sig_a, cc_a, attr_a]} <- Helpers.decode_array(ann),
         {:ok, vk} <- Helpers.decode_fixed_bytes(vk_a, 32, opts),
         {:ok, sig} <- Helpers.decode_fixed_bytes(sig_a, 64, opts),
         {:ok, cc} <- decode_bootstrap_chain_code(cc_a, opts),
         {:ok, attr} <- Helpers.decode_bytes(attr_a, opts) do
      {:ok, {vk, sig, cc, attr}}
    else
      _ -> {:error, :invalid_bootstrap_witness}
    end
  end

  defp decode_bootstrap_chain_code(cc_a, opts) do
    if Helpers.allow_indefinite?(opts) do
      Helpers.decode_fixed_bytes(cc_a, 32, opts)
    else
      Helpers.decode_bytes(cc_a, opts)
    end
  end

  defp bootstrap_wit_key_hash({vk, _sig, cc, attr}) do
    <<0x83, 0x00, 0x82, 0x00, 0x58, 0x40>>
    |> Kernel.<>(vk)
    |> Kernel.<>(cc)
    |> Kernel.<>(attr)
    |> Crypto.sha3_256()
    |> Crypto.blake2b_224()
  end

  def encode_bootstrap_witness({vk, sig, cc, attr}) do
    {:array, [{:bytes, vk}, {:bytes, sig}, {:bytes, cc}, {:bytes, attr}]}
  end

  def decode_transaction_witness_set(%Annotated{raw: raw} = ann, opts_or_era \\ []) do
    opts = normalize_tx_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)
    modern? = era in [:conway, :dijkstra, :dijkstra_sub]

    allowed_keys =
      case era do
        s when s in [:shelley, :allegra, :mary] -> @shelley_mary_tx_wits_keys
        :alonzo -> @alonzo_tx_wits_keys
        :babbage -> @babbage_tx_wits_keys
        d when d in [:dijkstra, :dijkstra_sub] -> @dijkstra_tx_wits_keys
        _ -> @tx_wits_keys
      end

    dijkstra? = era in [:dijkstra, :dijkstra_sub]

    list_or_set =
      cond do
        dijkstra? ->
          fn a, f, key_fn ->
            Helpers.decode_set(a, f, era: era, nonempty: true, unique: true, key_fn: key_fn)
          end

        modern? ->
          fn a, f, _key_fn -> Helpers.decode_nonempty_list_or_set(a, f) end

        true ->
          fn a, f, _key_fn ->
            Helpers.decode_set(a, f, era: era, nonempty: false, unique: false)
          end
      end

    set_dec = fn a, f ->
      Helpers.decode_set(a, f, era: era, nonempty: modern?, unique: modern?)
    end

    with {:ok, fields} <- Helpers.decode_uint_map(ann, allowed_keys),
         {:ok, vkeys} <-
           decode_opt(fields, 0, fn a ->
             list_or_set.(a, &decode_vkeywitness(&1, opts), & &1)
           end),
         {:ok, native} <-
           decode_opt(fields, 1, fn a ->
             list_or_set.(a, &Plutus.decode_native_script(&1, opts), & &1.raw)
           end),
         {:ok, boots} <-
           decode_opt(fields, 2, fn a ->
             list_or_set.(a, &decode_bootstrap_witness(&1, opts), &bootstrap_wit_key_hash/1)
           end),
         {:ok, pv1} <-
           decode_opt(fields, 3, fn a ->
             set_dec.(a, &Plutus.decode_plutus_script(&1, opts))
           end),
         {:ok, datums} <-
           decode_opt(fields, 4, fn a ->
             list_or_set.(a, &Plutus.decode_plutus_data/1, & &1.raw)
           end),
         {:ok, redeemers} <-
           decode_opt(
             fields,
             5,
             &Plutus.decode_redeemers(&1, Keyword.put_new(opts, :nonempty, modern?))
           ),
         {:ok, pv2} <-
           decode_opt(fields, 6, fn a ->
             set_dec.(a, &Plutus.decode_plutus_script(&1, opts))
           end),
         {:ok, pv3} <-
           decode_opt(fields, 7, fn a ->
             set_dec.(a, &Plutus.decode_plutus_script(&1, opts))
           end),
         {:ok, pv4} <-
           decode_opt(fields, 8, fn a ->
             Helpers.decode_set(a, &Plutus.decode_plutus_script(&1, opts), nonempty: true)
           end) do
      {:ok,
       %{
         vkeys: vkeys,
         native_scripts: native,
         bootstrap_witnesses: boots,
         plutus_v1: pv1,
         plutus_data: datums,
         redeemers: redeemers,
         plutus_v2: pv2,
         plutus_v3: pv3,
         plutus_v4: pv4,
         raw: raw
       }}
    end
  end

  def encode_transaction_witness_set(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  def decode_transaction_body(%Annotated{raw: raw} = ann, opts_or_era \\ []) do
    opts = normalize_tx_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    allowed_keys =
      case era do
        :shelley -> @shelley_tx_body_keys
        :allegra -> @allegra_tx_body_keys
        :mary -> @mary_tx_body_keys
        :alonzo -> @alonzo_tx_body_keys
        :babbage -> @babbage_tx_body_keys
        :conway -> @tx_body_keys
        :dijkstra -> @dijkstra_top_body_keys
        :dijkstra_sub -> @dijkstra_sub_body_keys
        _ -> @babbage_tx_body_keys
      end

    modern? = era in [:conway, :dijkstra, :dijkstra_sub]

    in_dec =
      if modern?,
        do: &decode_transaction_input(&1, opts),
        else: &decode_legacy_transaction_input(&1, opts)

    req_nonempty = modern?
    output_era = if era in [:dijkstra, :dijkstra_sub], do: :dijkstra, else: :conway
    child_era = if era in [:dijkstra, :dijkstra_sub], do: :dijkstra, else: era
    child_opts = Keyword.put(opts, :era, child_era)
    output_opts = Keyword.put(opts, :era, output_era)

    with {:ok, fields} <- Helpers.decode_uint_map(ann, allowed_keys),
         {:ok, inputs_a} <- fetch_req(fields, 0),
         {:ok, outputs_a} <- fetch_req(fields, 1),
         {:ok, inputs} <-
           Helpers.decode_set(inputs_a, in_dec,
             era: child_era,
             nonempty: false,
             unique: req_nonempty
           ),
         {:ok, outputs} <-
           Helpers.decode_list(outputs_a, &decode_transaction_output(&1, child_opts)),
         {:ok, fee} <- decode_body_fee(fields, era),
         {:ok, ttl} <- decode_body_ttl(fields, era),
         {:ok, certs} <-
           decode_opt(fields, 4, &Certificates.decode_certificates(&1, child_opts)),
         {:ok, wdrls} <-
           decode_opt(fields, 5, &Certificates.decode_withdrawals(&1, child_opts)),
         {:ok, update} <- decode_opt(fields, 6, &decode_legacy_update(&1, opts)),
         {:ok, aux_hash} <- decode_opt(fields, 7, &Helpers.decode_fixed_bytes(&1, 32, opts)),
         {:ok, validity_start} <- decode_opt(fields, 8, &Helpers.decode_uint/1),
         {:ok, mint} <- decode_opt(fields, 9, &decode_mint(&1, child_opts)),
         {:ok, script_data_hash} <-
           decode_opt(fields, 11, &Helpers.decode_fixed_bytes(&1, 32, opts)),
         {:ok, collateral} <-
           decode_opt(fields, 13, fn a ->
             Helpers.decode_set(a, in_dec,
               era: child_era,
               nonempty: req_nonempty,
               unique: req_nonempty
             )
           end),
         {:ok, {guards, req_signers}} <-
           decode_opt_guards_or_signers(fields, output_era, req_nonempty, child_opts),
         {:ok, network_id} <- decode_opt(fields, 15, &Helpers.decode_uint_range(&1, 0, 1)),
         {:ok, coll_return} <-
           decode_opt(fields, 16, &decode_transaction_output(&1, child_opts)),
         {:ok, total_coll} <- decode_opt(fields, 17, &Helpers.decode_uint/1),
         {:ok, ref_inputs} <-
           decode_opt(fields, 18, fn a ->
             Helpers.decode_set(a, in_dec,
               era: child_era,
               nonempty: req_nonempty,
               unique: req_nonempty
             )
           end),
         {:ok, voting} <- decode_opt(fields, 19, &Governance.decode_voting_procedures(&1, opts)),
         {:ok, proposals} <-
           decode_opt(fields, 20, &Governance.decode_proposal_procedures(&1, output_opts)),
         {:ok, treasury} <- decode_opt(fields, 21, &Helpers.decode_uint/1),
         {:ok, donation} <-
           decode_opt(fields, 22, &Helpers.decode_uint_range(&1, 1, Helpers.max_uint64())),
         {:ok, sub_txs} <-
           decode_opt(fields, 23, &decode_dijkstra_sub_transactions(&1, opts)),
         {:ok, req_top_guards} <-
           decode_opt(fields, 24, &decode_required_top_level_guards(&1, opts)),
         {:ok, direct_deposits} <-
           decode_opt(fields, 25, &Certificates.decode_withdrawals(&1, output_opts)),
         {:ok, acct_balance_intervals} <-
           decode_opt(fields, 26, &decode_account_balance_intervals(&1, opts)),
         {:ok, start_acct_balance_intervals} <-
           decode_opt(fields, 27, &decode_account_balance_intervals(&1, opts)) do
      {:ok,
       %{
         inputs: inputs,
         outputs: outputs,
         fee: fee,
         ttl: ttl,
         certs: certs,
         withdrawals: wdrls,
         update: update,
         aux_data_hash: aux_hash,
         validity_start: validity_start,
         mint: mint,
         script_data_hash: script_data_hash,
         collateral: collateral,
         guards: guards,
         required_signers: req_signers,
         network_id: network_id,
         collateral_return: coll_return,
         total_collateral: total_coll,
         reference_inputs: ref_inputs,
         voting_procedures: voting,
         proposal_procedures: proposals,
         current_treasury: treasury,
         donation: donation,
         sub_transactions: sub_txs,
         required_top_level_guards: req_top_guards,
         direct_deposits: direct_deposits,
         account_balance_intervals: acct_balance_intervals,
         starting_account_balance_intervals: start_acct_balance_intervals,
         raw: raw
       }}
    end
  end

  defp normalize_tx_opts(opts), do: Helpers.normalize_opts(opts)

  defp decode_legacy_transaction_input(%Annotated{} = ann, opts) do
    with {:ok, [tx_a, idx_a]} <- Helpers.decode_array(ann),
         {:ok, tx} <- Helpers.decode_fixed_bytes(tx_a, 32, opts),
         {:ok, idx} <- Helpers.decode_uint_range(idx_a, 0, Helpers.max_uint16()) do
      {:ok, {tx, idx}}
    else
      _ -> {:error, :invalid_transaction_input}
    end
  end

  defp decode_legacy_update(%Annotated{} = ann, opts) do
    with {:ok, [proposals_a, epoch_a]} <- Helpers.decode_array(ann),
         {:ok, proposals} <-
           Helpers.decode_map_unique(
             proposals_a,
             &Helpers.decode_fixed_bytes(&1, 28, opts),
             &Governance.decode_legacy_protocol_param_update(&1, opts)
           ),
         {:ok, epoch} <- Helpers.decode_uint(epoch_a) do
      {:ok, {Map.new(proposals), epoch}}
    else
      _ -> {:error, :invalid_legacy_update}
    end
  end

  defp decode_body_fee(_fields, :dijkstra_sub), do: {:ok, 0}

  defp decode_body_fee(fields, _era) do
    with {:ok, fee_a} <- fetch_req(fields, 2) do
      Helpers.decode_uint(fee_a)
    end
  end

  defp decode_body_ttl(fields, :shelley) do
    with {:ok, ttl_a} <- fetch_req(fields, 3) do
      Helpers.decode_uint(ttl_a)
    end
  end

  defp decode_body_ttl(fields, _era), do: decode_opt(fields, 3, &Helpers.decode_uint/1)

  defp decode_dijkstra_sub_transactions(%Annotated{} = ann, opts) do
    Helpers.decode_set(ann, &decode_dijkstra_sub_tx(&1, opts),
      nonempty: true,
      key_fn: & &1.body.raw
    )
  end

  defp decode_dijkstra_sub_tx(%Annotated{raw: raw} = ann, opts) do
    sub_body_opts = Keyword.put(opts, :era, :dijkstra_sub)
    sub_wits_opts = Keyword.put(opts, :era, :dijkstra)

    with {:ok, [body_a, wits_a, aux_a]} <- Helpers.decode_array(ann),
         {:ok, body} <- decode_transaction_body(body_a, sub_body_opts),
         {:ok, wits} <- decode_transaction_witness_set(wits_a, sub_wits_opts),
         {:ok, aux} <-
           Helpers.decode_nullable(aux_a, &Metadata.decode_auxiliary_data(&1, sub_wits_opts)) do
      aux_raw = if aux == nil, do: nil, else: aux_a.raw

      {:ok,
       %{
         body: body,
         body_ann: body_a,
         witness_set: wits,
         wits_ann: wits_a,
         auxiliary_data: aux,
         aux_raw: aux_raw,
         is_valid: true,
         raw: raw
       }}
    else
      {:error, _} = err -> err
      _ -> {:error, :invalid_dijkstra_sub_tx}
    end
  end

  defp decode_required_top_level_guards(%Annotated{} = ann, opts) do
    Helpers.decode_map_unique(
      ann,
      &Certificates.decode_credential(&1, opts),
      &Helpers.decode_nullable(&1, fn d -> Plutus.decode_plutus_data(d) end),
      nonempty: true
    )
  end

  def decode_account_balance_intervals(%Annotated{} = ann, opts \\ []) do
    key_dec =
      case Keyword.get(opts, :account_balance_key, :reward_account) do
        :credential -> &Certificates.decode_credential(&1, opts)
        _ -> &Address.decode_reward_account(&1, opts)
      end

    Helpers.decode_map_unique(
      ann,
      key_dec,
      &decode_account_balance_interval/1,
      nonempty: true
    )
  end

  def decode_account_balance_interval(%Annotated{term: {:uint, coin}}) do
    {:ok, {:exact, coin}}
  end

  def decode_account_balance_interval(%Annotated{} = ann) do
    with {:ok, [low_a, high_a]} <- Helpers.decode_array(ann),
         {:ok, low} <- Helpers.decode_nullable(low_a, &Helpers.decode_uint/1),
         {:ok, high} <- Helpers.decode_nullable(high_a, &Helpers.decode_uint/1) do
      case {low, high} do
        {nil, nil} -> {:error, :invalid_account_balance_interval}
        {l, nil} -> {:ok, {:lower_bound, l}}
        {nil, h} -> {:ok, {:upper_bound, h}}
        {l, h} -> {:ok, {:both_bounds, l, h}}
      end
    else
      _ -> {:error, :invalid_account_balance_interval}
    end
  end

  defp decode_opt_guards_or_signers(fields, :dijkstra, _req_nonempty, opts) do
    case Map.fetch(fields, 14) do
      :error ->
        {:ok, {nil, nil}}

      {:ok, ann} ->
        with {:ok, {tagged, creds}} <- decode_dijkstra_guards(ann, opts) do
          key_hashes = for {0, kh} <- creds, do: kh
          {:ok, {{tagged, creds}, {tagged, key_hashes}}}
        end
    end
  end

  defp decode_opt_guards_or_signers(fields, _era, req_nonempty, opts) do
    era = Keyword.get(opts, :era, :conway)

    with {:ok, req_signers} <-
           decode_opt(fields, 14, fn a ->
             Helpers.decode_set(a, &Helpers.decode_fixed_bytes(&1, 28, opts),
               era: era,
               nonempty: req_nonempty,
               unique: req_nonempty
             )
           end) do
      {:ok, {nil, req_signers}}
    end
  end

  defp decode_dijkstra_guards(%Annotated{term: {:tag, 258, inner}}, opts) do
    decode_dijkstra_guards_items(inner, true, opts)
  end

  defp decode_dijkstra_guards(%Annotated{} = ann, opts) do
    decode_dijkstra_guards_items(ann, false, opts)
  end

  defp decode_dijkstra_guards_items(ann, tagged, opts) do
    with {:ok, items} <- Helpers.decode_array(ann),
         :ok <- Helpers.check_nonempty(items, true) do
      [first | _] = items

      elem_decoder =
        case first.term do
          {k, _} when k in [:array, :array_indef] ->
            &Certificates.decode_credential(&1, opts)

          _ ->
            fn a ->
              with {:ok, kh} <- Helpers.decode_fixed_bytes(a, 28, opts), do: {:ok, {0, kh}}
            end
        end

      with {:ok, creds} <- Helpers.map_ok(items, elem_decoder),
           :ok <- Helpers.check_unique(creds, & &1) do
        {:ok, {tagged, creds}}
      end
    end
  end

  def encode_transaction_body(%{raw: raw}) when is_binary(raw), do: {:raw, raw}

  def decode_transaction(%Annotated{} = ann, opts \\ []) do
    aux_era = if Keyword.get(opts, :strict_aux?, true), do: :conway_strict, else: :conway

    with {:ok, [body_a, wits_a, valid_a, aux_a]} <- Helpers.decode_array(ann),
         {:ok, body} <- decode_transaction_body(body_a),
         {:ok, wits} <- decode_transaction_witness_set(wits_a),
         {:ok, is_valid} <- Helpers.decode_bool(valid_a),
         {:ok, aux} <-
           Helpers.decode_nullable(aux_a, &Metadata.decode_auxiliary_data(&1, aux_era)) do
      {:ok, %{body: body, witness_set: wits, is_valid: is_valid, auxiliary_data: aux}}
    else
      _ -> {:error, :invalid_transaction}
    end
  end

  def encode_transaction(%{
        body: body,
        witness_set: wits,
        is_valid: is_valid,
        auxiliary_data: aux
      }) do
    {:array,
     [
       encode_transaction_body(body),
       encode_transaction_witness_set(wits),
       is_valid,
       Helpers.encode_nullable(aux, &Metadata.encode_auxiliary_data/1)
     ]}
  end

  defp fetch_req(fields, key) do
    case Map.fetch(fields, key) do
      {:ok, v} -> {:ok, v}
      :error -> {:error, {:missing_required_key, key}}
    end
  end

  defp decode_opt(fields, key, decoder) do
    case Map.fetch(fields, key) do
      :error -> {:ok, nil}
      {:ok, ann} -> decoder.(ann)
    end
  end

  defp maybe_append(acc, _key, nil, _enc), do: acc
  defp maybe_append(acc, key, val, enc), do: acc ++ [{{:uint, key}, enc.(val)}]
end
