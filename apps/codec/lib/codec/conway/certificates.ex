defmodule Codec.Conway.Certificates do
  alias Cbor.Annotated
  alias Codec.Conway.{Address, Governance, Helpers}

  def decode_credential(%Annotated{} = ann, opts \\ []) do
    with {:ok, [tag_ann, hash_ann]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint_range(tag_ann, 0, 1),
         {:ok, hash} <- Helpers.decode_fixed_bytes(hash_ann, 28, opts) do
      {:ok, {tag, hash}}
    else
      _ -> {:error, :invalid_credential}
    end
  end

  def encode_credential({tag, hash}) do
    {:array, [{:uint, tag}, {:bytes, hash}]}
  end

  def decode_relay(%Annotated{} = ann, opts \\ []) do
    era = Keyword.get(Helpers.normalize_opts(opts), :era, :conway)
    max_dns_len = if era in [:conway, :dijkstra, :dijkstra_sub], do: 128, else: 64

    with {:ok, [tag_ann | rest]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_ann) do
      case {tag, rest} do
        {0, [port_ann, ipv4_ann, ipv6_ann]} ->
          with {:ok, port} <-
                 Helpers.decode_nullable(
                   port_ann,
                   &Helpers.decode_uint_range(&1, 0, Helpers.max_uint16())
                 ),
               {:ok, ipv4} <-
                 Helpers.decode_nullable(ipv4_ann, &Helpers.decode_fixed_bytes(&1, 4, opts)),
               {:ok, ipv6} <-
                 Helpers.decode_nullable(ipv6_ann, &Helpers.decode_fixed_bytes(&1, 16, opts)) do
            {:ok, {:single_host_addr, port, ipv4, ipv6}}
          end

        {1, [port_ann, dns_ann]} ->
          with {:ok, port} <-
                 Helpers.decode_nullable(
                   port_ann,
                   &Helpers.decode_uint_range(&1, 0, Helpers.max_uint16())
                 ),
               {:ok, dns} <- Helpers.decode_bounded_text(dns_ann, max_dns_len, opts) do
            {:ok, {:single_host_name, port, dns}}
          end

        {2, [dns_ann]} ->
          with {:ok, dns} <- Helpers.decode_bounded_text(dns_ann, max_dns_len, opts) do
            {:ok, {:multi_host_name, dns}}
          end

        _ ->
          {:error, :invalid_relay}
      end
    else
      _ -> {:error, :invalid_relay}
    end
  end

  def encode_relay({:single_host_addr, port, ipv4, ipv6}) do
    {:array,
     [
       {:uint, 0},
       Helpers.encode_nullable(port, &{:uint, &1}),
       Helpers.encode_nullable(ipv4, &{:bytes, &1}),
       Helpers.encode_nullable(ipv6, &{:bytes, &1})
     ]}
  end

  def encode_relay({:single_host_name, port, dns}) do
    {:array, [{:uint, 1}, Helpers.encode_nullable(port, &{:uint, &1}), {:text, dns}]}
  end

  def encode_relay({:multi_host_name, dns}) do
    {:array, [{:uint, 2}, {:text, dns}]}
  end

  def decode_pool_metadata(%Annotated{} = ann, opts \\ []) do
    era = Keyword.get(Helpers.normalize_opts(opts), :era, :conway)
    max_url_len = if era in [:conway, :dijkstra, :dijkstra_sub], do: 128, else: 64

    with {:ok, [url_ann, hash_ann]} <- Helpers.decode_array(ann),
         {:ok, url} <- Helpers.decode_bounded_text(url_ann, max_url_len, opts),
         {:ok, hash} <- Helpers.decode_bytes(hash_ann, opts) do
      {:ok, {url, hash}}
    else
      _ -> {:error, :invalid_pool_metadata}
    end
  end

  def encode_pool_metadata({url, hash}) do
    {:array, [{:text, url}, {:bytes, hash}]}
  end

  def decode_certificate(%Annotated{} = ann, opts_or_era \\ []) do
    opts = Helpers.normalize_opts(opts_or_era)

    with {:ok, [tag_ann | rest]} <- Helpers.decode_array(ann),
         {:ok, tag} <- Helpers.decode_uint(tag_ann) do
      decode_cert_variant(tag, rest, opts)
    else
      _ -> {:error, :invalid_certificate}
    end
  end

  defp decode_cert_variant(tag, rest, opts) when is_list(opts) do
    era = Keyword.get(opts, :era, :conway)

    cond do
      tag in 7..18 and era not in [:conway, :dijkstra, :dijkstra_sub] ->
        {:error, :invalid_certificate_variant}

      tag in [5, 6] and era in [:conway, :dijkstra, :dijkstra_sub] ->
        {:error, :invalid_certificate_variant}

      tag in [0, 1] and era in [:dijkstra, :dijkstra_sub] ->
        {:error, :invalid_certificate_variant}

      true ->
        decode_cert_by_tag(tag, rest, era, opts)
    end
  end

  defp decode_cert_by_tag(
         3,
         [
           op_a,
           vrf_a,
           pledge_a,
           cost_a,
           margin_a,
           reward_a,
           owners_a,
           relays_a,
           meta_a
         ],
         era,
         opts
       ) do
    with {:ok, op} <- Helpers.decode_fixed_bytes(op_a, 28, opts),
         {:ok, vrf} <- Helpers.decode_fixed_bytes(vrf_a, 32, opts),
         {:ok, pledge} <- Helpers.decode_uint(pledge_a),
         {:ok, cost} <- Helpers.decode_uint(cost_a),
         {:ok, margin} <- Helpers.decode_unit_interval(margin_a, opts),
         {:ok, reward} <- Address.decode_reward_account(reward_a, opts),
         {:ok, owners} <-
           Helpers.decode_set(owners_a, &Helpers.decode_fixed_bytes(&1, 28, opts),
             era: era,
             nonempty: false,
             unique: era in [:conway, :dijkstra, :dijkstra_sub]
           ),
         {:ok, relays} <- Helpers.decode_list(relays_a, &decode_relay(&1, opts)),
         {:ok, meta} <- Helpers.decode_nullable(meta_a, &decode_pool_metadata(&1, opts)) do
      {:ok, {:pool_reg, op, vrf, pledge, cost, margin, reward, owners, relays, meta}}
    end
  end

  defp decode_cert_by_tag(5, [gen_a, del_a, vrf_a], _era, opts) do
    with {:ok, gen_hash} <- Helpers.decode_fixed_bytes(gen_a, 28, opts),
         {:ok, del_hash} <- Helpers.decode_fixed_bytes(del_a, 28, opts),
         {:ok, vrf_hash} <- Helpers.decode_fixed_bytes(vrf_a, 32, opts) do
      {:ok, {:gen_deleg, gen_hash, del_hash, vrf_hash}}
    end
  end

  defp decode_cert_by_tag(6, [mir_a], _era, opts) do
    with {:ok, [pot_a, target_a]} <- Helpers.decode_array(mir_a),
         {:ok, pot_tag} <- Helpers.decode_uint_range(pot_a, 0, 1),
         pot = if(pot_tag == 0, do: :reserves, else: :treasury),
         {:ok, target} <- decode_mir_target(target_a, opts) do
      {:ok, {:mir, pot, target}}
    end
  end

  defp decode_cert_by_tag(
         3,
         [
           op_a,
           vrf_a,
           leios_key_a,
           pledge_a,
           cost_a,
           margin_a,
           reward_a,
           owners_a,
           relays_a,
           meta_a
         ],
         :dijkstra,
         opts
       ) do
    with {:ok, op} <- Helpers.decode_fixed_bytes(op_a, 28, opts),
         {:ok, vrf} <- Helpers.decode_fixed_bytes(vrf_a, 32, opts),
         {:ok, leios_key} <- Helpers.decode_nullable(leios_key_a, &decode_leios_key(&1, opts)),
         {:ok, pledge} <- Helpers.decode_uint(pledge_a),
         {:ok, cost} <- Helpers.decode_uint(cost_a),
         {:ok, margin} <- Helpers.decode_unit_interval(margin_a, opts),
         {:ok, reward} <- Address.decode_reward_account(reward_a, opts),
         {:ok, owners} <-
           Helpers.decode_set(owners_a, &Helpers.decode_fixed_bytes(&1, 28, opts),
             nonempty: false
           ),
         {:ok, relays} <- Helpers.decode_list(relays_a, &decode_relay(&1, opts)),
         {:ok, meta} <- Helpers.decode_nullable(meta_a, &decode_pool_metadata(&1, opts)) do
      {:ok,
       {:pool_reg_dijkstra, op, vrf, leios_key, pledge, cost, margin, reward, owners, relays,
        meta}}
    end
  end

  defp decode_cert_by_tag(tag, rest, _era, opts), do: decode_cert_variant_inner(tag, rest, opts)

  defp decode_mir_target(%Annotated{term: {:uint, coin}}, _opts), do: {:ok, {:other_pot, coin}}

  defp decode_mir_target(%Annotated{} = ann, opts) do
    Helpers.decode_map_unique(ann, &decode_credential(&1, opts), &Helpers.decode_int64/1)
    |> case do
      {:ok, pairs} -> {:ok, {:stake_creds, pairs}}
      err -> err
    end
  end

  defp decode_cert_variant_inner(0, [cred_ann], opts) do
    with {:ok, cred} <- decode_credential(cred_ann, opts), do: {:ok, {:reg_cert, cred}}
  end

  defp decode_cert_variant_inner(1, [cred_ann], opts) do
    with {:ok, cred} <- decode_credential(cred_ann, opts), do: {:ok, {:unreg_cert, cred}}
  end

  defp decode_cert_variant_inner(2, [cred_ann, pool_ann], opts) do
    with {:ok, cred} <- decode_credential(cred_ann, opts),
         {:ok, pool} <- Helpers.decode_fixed_bytes(pool_ann, 28, opts) do
      {:ok, {:deleg_pool, cred, pool}}
    end
  end

  defp decode_cert_variant_inner(
         3,
         [
           op_a,
           vrf_a,
           pledge_a,
           cost_a,
           margin_a,
           reward_a,
           owners_a,
           relays_a,
           meta_a
         ],
         opts
       ) do
    with {:ok, op} <- Helpers.decode_fixed_bytes(op_a, 28, opts),
         {:ok, vrf} <- Helpers.decode_fixed_bytes(vrf_a, 32, opts),
         {:ok, pledge} <- Helpers.decode_uint(pledge_a),
         {:ok, cost} <- Helpers.decode_uint(cost_a),
         {:ok, margin} <- Helpers.decode_unit_interval(margin_a, opts),
         {:ok, reward} <- Address.decode_reward_account(reward_a, opts),
         {:ok, owners} <-
           Helpers.decode_set(owners_a, &Helpers.decode_fixed_bytes(&1, 28, opts),
             nonempty: false
           ),
         {:ok, relays} <- Helpers.decode_list(relays_a, &decode_relay(&1, opts)),
         {:ok, meta} <- Helpers.decode_nullable(meta_a, &decode_pool_metadata(&1, opts)) do
      {:ok, {:pool_reg, op, vrf, pledge, cost, margin, reward, owners, relays, meta}}
    end
  end

  defp decode_cert_variant_inner(4, [pool_a, epoch_a], opts) do
    with {:ok, pool} <- Helpers.decode_fixed_bytes(pool_a, 28, opts),
         {:ok, epoch} <- Helpers.decode_uint(epoch_a) do
      {:ok, {:pool_retire, pool, epoch}}
    end
  end

  defp decode_cert_variant_inner(7, [cred_a, coin_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, coin} <- Helpers.decode_uint(coin_a) do
      {:ok, {:reg_deposit, cred, coin}}
    end
  end

  defp decode_cert_variant_inner(8, [cred_a, coin_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, coin} <- Helpers.decode_uint(coin_a) do
      {:ok, {:unreg_deposit, cred, coin}}
    end
  end

  defp decode_cert_variant_inner(9, [cred_a, drep_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, drep} <- Governance.decode_drep(drep_a, opts) do
      {:ok, {:deleg_drep, cred, drep}}
    end
  end

  defp decode_cert_variant_inner(10, [cred_a, pool_a, drep_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, pool} <- Helpers.decode_fixed_bytes(pool_a, 28, opts),
         {:ok, drep} <- Governance.decode_drep(drep_a, opts) do
      {:ok, {:deleg_pool_drep, cred, pool, drep}}
    end
  end

  defp decode_cert_variant_inner(11, [cred_a, pool_a, coin_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, pool} <- Helpers.decode_fixed_bytes(pool_a, 28, opts),
         {:ok, coin} <- Helpers.decode_uint(coin_a) do
      {:ok, {:reg_deleg_pool, cred, pool, coin}}
    end
  end

  defp decode_cert_variant_inner(12, [cred_a, drep_a, coin_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, drep} <- Governance.decode_drep(drep_a, opts),
         {:ok, coin} <- Helpers.decode_uint(coin_a) do
      {:ok, {:reg_deleg_drep, cred, drep, coin}}
    end
  end

  defp decode_cert_variant_inner(13, [cred_a, pool_a, drep_a, coin_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, pool} <- Helpers.decode_fixed_bytes(pool_a, 28, opts),
         {:ok, drep} <- Governance.decode_drep(drep_a, opts),
         {:ok, coin} <- Helpers.decode_uint(coin_a) do
      {:ok, {:reg_deleg_pool_drep, cred, pool, drep, coin}}
    end
  end

  defp decode_cert_variant_inner(14, [cold_a, hot_a], opts) do
    with {:ok, cold} <- decode_credential(cold_a, opts),
         {:ok, hot} <- decode_credential(hot_a, opts) do
      {:ok, {:auth_committee_hot, cold, hot}}
    end
  end

  defp decode_cert_variant_inner(15, [cold_a, anchor_a], opts) do
    with {:ok, cold} <- decode_credential(cold_a, opts),
         {:ok, anchor} <- Helpers.decode_nullable(anchor_a, &Governance.decode_anchor(&1, opts)) do
      {:ok, {:resign_committee_cold, cold, anchor}}
    end
  end

  defp decode_cert_variant_inner(16, [cred_a, coin_a, anchor_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, coin} <- Helpers.decode_uint(coin_a),
         {:ok, anchor} <- Helpers.decode_nullable(anchor_a, &Governance.decode_anchor(&1, opts)) do
      {:ok, {:reg_drep, cred, coin, anchor}}
    end
  end

  defp decode_cert_variant_inner(17, [cred_a, coin_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, coin} <- Helpers.decode_uint(coin_a) do
      {:ok, {:unreg_drep, cred, coin}}
    end
  end

  defp decode_cert_variant_inner(18, [cred_a, anchor_a], opts) do
    with {:ok, cred} <- decode_credential(cred_a, opts),
         {:ok, anchor} <- Helpers.decode_nullable(anchor_a, &Governance.decode_anchor(&1, opts)) do
      {:ok, {:update_drep, cred, anchor}}
    end
  end

  defp decode_cert_variant_inner(_, _, _), do: {:error, :invalid_certificate_variant}

  def encode_certificate({:reg_cert, cred}), do: {:array, [{:uint, 0}, encode_credential(cred)]}
  def encode_certificate({:unreg_cert, cred}), do: {:array, [{:uint, 1}, encode_credential(cred)]}

  def encode_certificate({:deleg_pool, cred, pool}) do
    {:array, [{:uint, 2}, encode_credential(cred), {:bytes, pool}]}
  end

  def encode_certificate({:pool_reg, op, vrf, pledge, cost, margin, reward, owners, relays, meta}) do
    {:array,
     [
       {:uint, 3},
       {:bytes, op},
       {:bytes, vrf},
       {:uint, pledge},
       {:uint, cost},
       Helpers.encode_rational(margin),
       Address.encode_reward_account(reward),
       Helpers.encode_set({true, Enum.sort(elem(owners, 1))}, &{:bytes, &1}),
       {:array, Enum.map(relays, &encode_relay/1)},
       Helpers.encode_nullable(meta, &encode_pool_metadata/1)
     ]}
  end

  def encode_certificate(
        {:pool_reg_dijkstra, op, vrf, leios_key, pledge, cost, margin, reward, owners, relays,
         meta}
      ) do
    {:array,
     [
       {:uint, 3},
       {:bytes, op},
       {:bytes, vrf},
       Helpers.encode_nullable(leios_key, fn {pk, pop} ->
         {:array, [{:bytes, pk}, {:bytes, pop}]}
       end),
       {:uint, pledge},
       {:uint, cost},
       Helpers.encode_rational(margin),
       Address.encode_reward_account(reward),
       Helpers.encode_set({true, Enum.sort(elem(owners, 1))}, &{:bytes, &1}),
       {:array, Enum.map(relays, &encode_relay/1)},
       Helpers.encode_nullable(meta, &encode_pool_metadata/1)
     ]}
  end

  def encode_certificate({:pool_retire, pool, epoch}) do
    {:array, [{:uint, 4}, {:bytes, pool}, {:uint, epoch}]}
  end

  def encode_certificate({:reg_deposit, cred, coin}) do
    {:array, [{:uint, 7}, encode_credential(cred), {:uint, coin}]}
  end

  def encode_certificate({:unreg_deposit, cred, coin}) do
    {:array, [{:uint, 8}, encode_credential(cred), {:uint, coin}]}
  end

  def encode_certificate({:deleg_drep, cred, drep}) do
    {:array, [{:uint, 9}, encode_credential(cred), Governance.encode_drep(drep)]}
  end

  def encode_certificate({:deleg_pool_drep, cred, pool, drep}) do
    {:array, [{:uint, 10}, encode_credential(cred), {:bytes, pool}, Governance.encode_drep(drep)]}
  end

  def encode_certificate({:reg_deleg_pool, cred, pool, coin}) do
    {:array, [{:uint, 11}, encode_credential(cred), {:bytes, pool}, {:uint, coin}]}
  end

  def encode_certificate({:reg_deleg_drep, cred, drep, coin}) do
    {:array, [{:uint, 12}, encode_credential(cred), Governance.encode_drep(drep), {:uint, coin}]}
  end

  def encode_certificate({:reg_deleg_pool_drep, cred, pool, drep, coin}) do
    {:array,
     [
       {:uint, 13},
       encode_credential(cred),
       {:bytes, pool},
       Governance.encode_drep(drep),
       {:uint, coin}
     ]}
  end

  def encode_certificate({:auth_committee_hot, cold, hot}) do
    {:array, [{:uint, 14}, encode_credential(cold), encode_credential(hot)]}
  end

  def encode_certificate({:resign_committee_cold, cold, anchor}) do
    {:array,
     [
       {:uint, 15},
       encode_credential(cold),
       Helpers.encode_nullable(anchor, &Governance.encode_anchor/1)
     ]}
  end

  def encode_certificate({:reg_drep, cred, coin, anchor}) do
    {:array,
     [
       {:uint, 16},
       encode_credential(cred),
       {:uint, coin},
       Helpers.encode_nullable(anchor, &Governance.encode_anchor/1)
     ]}
  end

  def encode_certificate({:unreg_drep, cred, coin}) do
    {:array, [{:uint, 17}, encode_credential(cred), {:uint, coin}]}
  end

  def encode_certificate({:update_drep, cred, anchor}) do
    {:array,
     [
       {:uint, 18},
       encode_credential(cred),
       Helpers.encode_nullable(anchor, &Governance.encode_anchor/1)
     ]}
  end

  def decode_certificates(%Annotated{} = ann, opts_or_era \\ []) do
    opts = Helpers.normalize_opts(opts_or_era)
    era = Keyword.get(opts, :era, :conway)

    if era in [:conway, :dijkstra, :dijkstra_sub] do
      Helpers.decode_set(ann, &decode_certificate(&1, opts),
        nonempty: true,
        key_fn: &certificate_unique_key/1
      )
    else
      with {:ok, list} <- Helpers.decode_list(ann, &decode_certificate(&1, opts)) do
        {:ok, {false, list}}
      end
    end
  end

  defp certificate_unique_key(
         {:pool_reg, op, vrf, pledge, cost, margin, reward, {_tagged, owners}, relays, meta}
       ) do
    {:pool_reg, op, vrf, pledge, cost, margin, reward, MapSet.new(owners), relays, meta}
  end

  defp certificate_unique_key(cert), do: cert

  def encode_certificates(set) do
    Helpers.encode_set(set, &encode_certificate/1)
  end

  def decode_withdrawals(%Annotated{} = ann, opts_or_era \\ []) do
    opts = Helpers.normalize_opts(opts_or_era)
    conway? = Keyword.get(opts, :era, :conway) in [:conway, :dijkstra, :dijkstra_sub]

    Helpers.decode_map_unique(
      ann,
      &Address.decode_reward_account(&1, opts),
      &Helpers.decode_uint/1,
      nonempty: conway?,
      unique: conway?
    )
  end

  def encode_withdrawals(pairs) do
    sorted = Enum.sort_by(pairs, fn {acct, _} -> Helpers.reward_account_sort_key(acct) end)

    {:map,
     Enum.map(sorted, fn {acct, coin} -> {Address.encode_reward_account(acct), {:uint, coin}} end)}
  end

  defp decode_leios_key(%Annotated{} = ann, opts) do
    with {:ok, [pk_a, pop_a]} <- Helpers.decode_array(ann),
         {:ok, pk} <- Helpers.decode_bytes(pk_a, opts),
         true <- byte_size(pk) in [96, 192],
         {:ok, pop} <- Helpers.decode_bytes(pop_a, opts),
         true <- byte_size(pop) in [48, 96] do
      {:ok, {pk, pop}}
    else
      _ -> {:error, :invalid_leios_key}
    end
  end
end
