defmodule Ledger.Rules.Certs do
  alias Consensus.Leios.BlsCert
  alias Ledger.{State, TxDecoder}

  @spec apply_certs(State.t(), [tuple()], map()) ::
          {:ok, State.t(), [tuple()]} | {:error, String.t()}
  def apply_certs(%State{} = state, certs, ctx \\ %{}) when is_list(certs) and is_map(ctx) do
    certs
    |> Enum.with_index()
    |> Enum.reduce_while({:ok, state, []}, fn {cert, cert_idx}, {:ok, st, unreg_dreps} ->
      case apply_cert(st, cert, Map.put(ctx, :cert_idx, cert_idx)) do
        {:ok, next_st, unreg} ->
          next_unreg = if unreg, do: [unreg | unreg_dreps], else: unreg_dreps
          {:cont, {:ok, next_st, next_unreg}}

        {:error, pred} ->
          {:halt, {:error, pred}}
      end
    end)
  end

  @spec cert_deposits_and_refunds(State.t(), [tuple()]) :: {non_neg_integer(), non_neg_integer()}
  def cert_deposits_and_refunds(%State{}, []), do: {0, 0}

  def cert_deposits_and_refunds(%State{} = initial_state, certs) do
    key_dep = initial_state.pparams.key_deposit
    pool_dep = initial_state.pparams.pool_deposit
    drep_dep = initial_state.pparams.drep_deposit

    init = %{
      deposits: 0,
      refunds: 0,
      new_pools: MapSet.new(),
      reg_creds: MapSet.new()
    }

    final =
      Enum.reduce(certs, init, fn cert, acc ->
        case cert do
          {:reg_cert, cred} ->
            %{
              acc
              | deposits: acc.deposits + key_dep,
                reg_creds: MapSet.put(acc.reg_creds, cred)
            }

          {:reg_deposit, cred, _coin} ->
            %{
              acc
              | deposits: acc.deposits + key_dep,
                reg_creds: MapSet.put(acc.reg_creds, cred)
            }

          {:reg_deleg_pool, cred, _pool, _coin} ->
            %{
              acc
              | deposits: acc.deposits + key_dep,
                reg_creds: MapSet.put(acc.reg_creds, cred)
            }

          {:reg_deleg_drep, cred, _drep, _coin} ->
            %{
              acc
              | deposits: acc.deposits + key_dep,
                reg_creds: MapSet.put(acc.reg_creds, cred)
            }

          {:reg_deleg_pool_drep, cred, _pool, _drep, _coin} ->
            %{
              acc
              | deposits: acc.deposits + key_dep,
                reg_creds: MapSet.put(acc.reg_creds, cred)
            }

          {:unreg_cert, cred} ->
            apply_unreg_refund(acc, initial_state.accounts, cred, key_dep)

          {:unreg_deposit, cred, _coin} ->
            apply_unreg_refund(acc, initial_state.accounts, cred, key_dep)

          {:pool_reg, pool_id, _, _, _, _, _, _, _, _} ->
            if Map.has_key?(initial_state.pools, pool_id) or
                 MapSet.member?(acc.new_pools, pool_id) do
              acc
            else
              %{
                acc
                | deposits: acc.deposits + pool_dep,
                  new_pools: MapSet.put(acc.new_pools, pool_id)
              }
            end

          {:pool_reg_dijkstra, pool_id, _, _, _, _, _, _, _, _, _} ->
            if Map.has_key?(initial_state.pools, pool_id) or
                 MapSet.member?(acc.new_pools, pool_id) do
              acc
            else
              %{
                acc
                | deposits: acc.deposits + pool_dep,
                  new_pools: MapSet.put(acc.new_pools, pool_id)
              }
            end

          {:reg_drep, _cred, _coin, _anchor} ->
            %{acc | deposits: acc.deposits + drep_dep}

          {:unreg_drep, _cred, coin} ->
            %{acc | refunds: acc.refunds + coin}

          _ ->
            acc
        end
      end)

    {final.deposits, final.refunds}
  end

  defp apply_unreg_refund(acc, accounts, cred, key_dep) do
    if MapSet.member?(acc.reg_creds, cred) do
      %{acc | refunds: acc.refunds + key_dep, reg_creds: MapSet.delete(acc.reg_creds, cred)}
    else
      ref =
        case Map.get(accounts, cred) do
          nil -> 0
          acct -> Map.get(acct, :deposit, key_dep)
        end

      %{acc | refunds: acc.refunds + ref}
    end
  end

  defp apply_cert(st, {:gen_deleg, gen_hash, del_hash, vrf_hash}, ctx) do
    other_delegs = Map.delete(st.gen_delegs, gen_hash)

    other_future =
      Enum.reject(st.future_gen_delegs, fn {{_slot, gh}, _pair} -> gh == gen_hash end)

    cond do
      not Map.has_key?(st.gen_delegs, gen_hash) ->
        {:error, "GenesisKeyNotInMappingDELEG"}

      Enum.any?(other_delegs, fn {_gk, %{delegate: d}} -> d == del_hash end) or
          Enum.any?(other_future, fn {_k, %{delegate: d}} -> d == del_hash end) ->
        {:error, "DuplicateGenesisDelegateDELEG"}

      Enum.any?(other_delegs, fn {_gk, %{vrf: v}} -> v == vrf_hash end) or
          Enum.any?(other_future, fn {_k, %{vrf: v}} -> v == vrf_hash end) ->
        {:error, "DuplicateGenesisVRFDELEG"}

      true ->
        slot = Map.get(ctx, :slot, 0) + Map.get(ctx, :stability_window, 0)
        entry = %{delegate: del_hash, vrf: vrf_hash}
        next_future = Map.put(st.future_gen_delegs, {slot, gen_hash}, entry)
        {:ok, %{st | future_gen_delegs: next_future}, nil}
    end
  end

  defp apply_cert(st, {:mir, pot, {:other_pot, coin}}, ctx) do
    pv_major = elem(st.pparams.protocol_version, 0)

    cond do
      pv_major >= 9 ->
        {:error, "MIRCertificateNotSupportedInConway"}

      pv_major < 5 ->
        {:error, "MIRTransferNotCurrentlyAllowed"}

      true ->
        with :ok <- check_mir_deadline(st, ctx) do
          apply_mir_other_pot(st, pot, coin)
        end
    end
  end

  defp apply_cert(st, {:mir, pot, {:stake_creds, pairs}}, ctx) do
    pv_major = elem(st.pparams.protocol_version, 0)

    cond do
      pv_major >= 9 ->
        {:error, "MIRCertificateNotSupportedInConway"}

      pv_major < 5 and Enum.any?(pairs, fn {_k, v} -> v < 0 end) ->
        {:error, "MIRNegativesNotCurrentlyAllowed"}

      true ->
        with :ok <- check_mir_deadline(st, ctx) do
          apply_mir_stake_creds(st, pot, pairs, pv_major)
        end
    end
  end

  defp apply_cert(st, {:reg_cert, cred}, ctx) do
    if Map.has_key?(st.accounts, cred) do
      {:error, "StakeKeyRegistered"}
    else
      acct = %{deposit: st.pparams.key_deposit, rewards: 0, pool: nil, drep: nil}
      st1 = %{st | accounts: Map.put(st.accounts, cred, acct)}
      {:ok, maybe_put_cred_ptr(st1, cred, ctx), nil}
    end
  end

  defp apply_cert(st, cert, _ctx), do: apply_cert(st, cert)

  defp apply_mir_other_pot(st, :reserves, coin) do
    avail = st.reserves - st.inst_rewards.delta_reserves - sum_map(st.inst_rewards.reserves)

    if coin > avail do
      {:error, "InsufficientForInstantaneousRewardsMIR"}
    else
      next_ir = %{
        st.inst_rewards
        | delta_reserves: st.inst_rewards.delta_reserves + coin,
          delta_treasury: st.inst_rewards.delta_treasury - coin
      }

      {:ok, %{st | inst_rewards: next_ir}, nil}
    end
  end

  defp apply_mir_other_pot(st, :treasury, coin) do
    avail = st.treasury - st.inst_rewards.delta_treasury - sum_map(st.inst_rewards.treasury)

    if coin > avail do
      {:error, "InsufficientForInstantaneousRewardsMIR"}
    else
      next_ir = %{
        st.inst_rewards
        | delta_treasury: st.inst_rewards.delta_treasury + coin,
          delta_reserves: st.inst_rewards.delta_reserves - coin
      }

      {:ok, %{st | inst_rewards: next_ir}, nil}
    end
  end

  defp apply_mir_stake_creds(st, pot, pairs, pv_major) do
    {existing, delta_pot, pot_total} =
      case pot do
        :reserves -> {st.inst_rewards.reserves, st.inst_rewards.delta_reserves, st.reserves}
        :treasury -> {st.inst_rewards.treasury, st.inst_rewards.delta_treasury, st.treasury}
      end

    merged =
      if pv_major >= 5 do
        Enum.reduce(pairs, existing, fn {k, v}, acc -> Map.update(acc, k, v, &(&1 + v)) end)
      else
        Map.merge(existing, Map.new(pairs))
      end

    cond do
      pv_major >= 5 and Enum.any?(merged, fn {_k, v} -> v < 0 end) ->
        {:error, "MIRProducesNegativeUpdate"}

      sum_map(merged) + delta_pot > pot_total ->
        {:error, "InsufficientForInstantaneousRewardsMIR"}

      pot == :reserves ->
        {:ok, %{st | inst_rewards: %{st.inst_rewards | reserves: merged}}, nil}

      pot == :treasury ->
        {:ok, %{st | inst_rewards: %{st.inst_rewards | treasury: merged}}, nil}
    end
  end

  defp check_mir_deadline(st, ctx) do
    slot = Map.get(ctx, :slot)
    stability_window = Map.get(ctx, :stability_window)

    next_ep_first =
      Map.get(ctx, :next_epoch_first_slot) ||
        if is_integer(st.slots_per_epoch) and st.slots_per_epoch > 0 do
          (st.epoch + 1) * st.slots_per_epoch
        end

    if is_integer(slot) and is_integer(stability_window) and stability_window > 0 and
         is_integer(next_ep_first) and slot >= next_ep_first - stability_window do
      {:error, "MIRCertificateTooLateinEpochDELEG"}
    else
      :ok
    end
  end

  defp maybe_put_cred_ptr(st, cred, ctx) do
    pv_major = elem(st.pparams.protocol_version, 0)

    with true <- pv_major < 9,
         %{slot: slot, tx_idx: tx_idx, cert_idx: cert_idx}
         when is_integer(slot) and is_integer(tx_idx) and is_integer(cert_idx) <- ctx do
      ptr = {slot, tx_idx, cert_idx}
      ptrs = Map.get(st, :ptrs, %{}) |> Map.put(ptr, cred)
      cred_ptrs = Map.get(st, :cred_ptrs, %{}) |> Map.put(cred, ptr)

      st
      |> Map.put(:ptrs, ptrs)
      |> Map.put(:cred_ptrs, cred_ptrs)
    else
      _ -> st
    end
  end

  defp delete_cred_ptr(st, cred) do
    cred_ptrs = Map.get(st, :cred_ptrs, %{})

    case Map.get(cred_ptrs, cred) do
      nil ->
        st

      ptr ->
        ptrs = Map.get(st, :ptrs, %{}) |> Map.delete(ptr)

        st
        |> Map.put(:ptrs, ptrs)
        |> Map.put(:cred_ptrs, Map.delete(cred_ptrs, cred))
    end
  end

  defp sum_map(map) do
    Enum.reduce(map, 0, fn {_k, v}, acc -> acc + v end)
  end

  defp apply_cert(st, {:reg_deposit, cred, coin}) do
    cond do
      coin != st.pparams.key_deposit ->
        {:error, "IncorrectDepositDELEG"}

      Map.has_key?(st.accounts, cred) ->
        {:error, "StakeKeyRegistered"}

      true ->
        acct = %{deposit: coin, rewards: 0, pool: nil, drep: nil}
        {:ok, %{st | accounts: Map.put(st.accounts, cred, acct)}, nil}
    end
  end

  defp apply_cert(st, {:unreg_cert, cred}) do
    case Map.get(st.accounts, cred) do
      nil ->
        {:error, "StakeKeyNotRegistered"}

      %{rewards: r} when r > 0 ->
        {:error, "StakeKeyHasNonZeroAccountBalance"}

      acct ->
        next_dreps = remove_drep_deleg(st.dreps, cred, acct.drep)

        next_st =
          delete_cred_ptr(
            %{st | accounts: Map.delete(st.accounts, cred), dreps: next_dreps},
            cred
          )

        {:ok, next_st, nil}
    end
  end

  defp apply_cert(st, {:unreg_deposit, cred, refund}) do
    case Map.get(st.accounts, cred) do
      nil ->
        {:error, "StakeKeyNotRegistered"}

      %{deposit: dep} when dep != refund ->
        {:error, "IncorrectDepositDELEG"}

      %{rewards: r} when r > 0 ->
        {:error, "StakeKeyHasNonZeroAccountBalance"}

      acct ->
        next_dreps = remove_drep_deleg(st.dreps, cred, acct.drep)

        next_st =
          delete_cred_ptr(
            %{st | accounts: Map.delete(st.accounts, cred), dreps: next_dreps},
            cred
          )

        {:ok, next_st, nil}
    end
  end

  defp apply_cert(st, {:deleg_pool, cred, pool_id}) do
    with {:ok, acct} <- fetch_registered_acct(st, cred, "StakeCredentialInvalidPoolDelegation"),
         :ok <- check_pool_registered(st, pool_id) do
      {:ok, %{st | accounts: Map.put(st.accounts, cred, %{acct | pool: pool_id})}, nil}
    end
  end

  defp apply_cert(st, {:deleg_drep, cred, drep}) do
    with {:ok, acct} <- fetch_registered_acct(st, cred, "StakeCredentialInvalidVoteDelegation"),
         :ok <- check_drep_delegatee(st, drep) do
      next_dreps = update_drep_delegs_on_deleg(st, cred, acct, drep)

      {:ok, %{st | accounts: Map.put(st.accounts, cred, %{acct | drep: drep}), dreps: next_dreps},
       nil}
    end
  end

  defp apply_cert(st, {:deleg_pool_drep, cred, pool_id, drep}) do
    with {:ok, acct} <- fetch_registered_acct(st, cred, "StakeCredentialInvalidVoteDelegation"),
         :ok <- check_pool_registered(st, pool_id),
         :ok <- check_drep_delegatee(st, drep) do
      next_dreps = update_drep_delegs_on_deleg(st, cred, acct, drep)

      {:ok,
       %{
         st
         | accounts: Map.put(st.accounts, cred, %{acct | pool: pool_id, drep: drep}),
           dreps: next_dreps
       }, nil}
    end
  end

  defp apply_cert(st, {:reg_deleg_pool, cred, pool_id, coin}) do
    cond do
      coin != st.pparams.key_deposit ->
        {:error, "IncorrectDepositDELEG"}

      Map.has_key?(st.accounts, cred) ->
        {:error, "StakeKeyRegistered"}

      not Map.has_key?(st.pools, pool_id) ->
        {:error, "DelegateeStakePoolNotRegistered"}

      true ->
        acct = %{deposit: coin, rewards: 0, pool: pool_id, drep: nil}
        {:ok, %{st | accounts: Map.put(st.accounts, cred, acct)}, nil}
    end
  end

  defp apply_cert(st, {:reg_deleg_drep, cred, drep, coin}) do
    cond do
      coin != st.pparams.key_deposit ->
        {:error, "IncorrectDepositDELEG"}

      Map.has_key?(st.accounts, cred) ->
        {:error, "StakeKeyRegistered"}

      true ->
        with :ok <- check_drep_delegatee(st, drep) do
          acct = %{deposit: coin, rewards: 0, pool: nil, drep: drep}
          next_dreps = update_drep_delegs_on_deleg(st, cred, nil, drep)
          {:ok, %{st | accounts: Map.put(st.accounts, cred, acct), dreps: next_dreps}, nil}
        end
    end
  end

  defp apply_cert(st, {:reg_deleg_pool_drep, cred, pool_id, drep, coin}) do
    cond do
      coin != st.pparams.key_deposit ->
        {:error, "IncorrectDepositDELEG"}

      Map.has_key?(st.accounts, cred) ->
        {:error, "StakeKeyRegistered"}

      not Map.has_key?(st.pools, pool_id) ->
        {:error, "DelegateeStakePoolNotRegistered"}

      true ->
        with :ok <- check_drep_delegatee(st, drep) do
          acct = %{deposit: coin, rewards: 0, pool: pool_id, drep: drep}
          next_dreps = update_drep_delegs_on_deleg(st, cred, nil, drep)
          {:ok, %{st | accounts: Map.put(st.accounts, cred, acct), dreps: next_dreps}, nil}
        end
    end
  end

  defp apply_cert(
         st,
         {:pool_reg_dijkstra, pool_id, vrf, leios_key, pledge, cost, margin, reward_acct, owners,
          relays, meta}
       ) do
    if elem(st.pparams.protocol_version, 0) < 12 do
      {:error, "InvalidCertificate"}
    else
      with {:ok, next_bls} <-
             validate_and_update_pool_bls(st.pool_bls_keys || %{}, pool_id, leios_key, st.epoch),
           next_pops = update_pool_bls_pops(st.pool_bls_pops || %{}, pool_id, leios_key),
           {:ok, next_st, refund} <-
             apply_cert(
               %{st | pool_bls_keys: next_bls, pool_bls_pops: next_pops},
               {:pool_reg, pool_id, vrf, pledge, cost, margin, reward_acct, owners, relays, meta}
             ) do
        {:ok, next_st, refund}
      end
    end
  end

  defp apply_cert(
         st,
         {:pool_reg, pool_id, vrf, pledge, cost, margin, reward_acct, owners, relays, meta}
       ) do
    {reward_net, reward_cred} = TxDecoder.parse_reward_account(reward_acct)
    {pv_major, pv_minor} = st.pparams.protocol_version
    restrict_meta_hash? = pv_major > 4 or (pv_major == 4 and pv_minor > 0)

    cond do
      pv_major >= 5 and reward_net != st.network_id ->
        {:error, "WrongNetworkPOOL"}

      restrict_meta_hash? and pool_metadata_hash_too_big?(meta) ->
        {:error, "PoolMetadataHashTooBig"}

      cost < st.pparams.min_pool_cost ->
        {:error, "StakePoolCostTooLowPOOL"}

      true ->
        params = %{
          id: pool_id,
          vrf: vrf,
          pledge: pledge,
          cost: cost,
          margin: margin,
          reward_account: reward_acct,
          reward_cred: reward_cred,
          owners: TxDecoder.unwrap_set(owners),
          relays: relays,
          metadata: meta,
          deposit: st.pparams.pool_deposit
        }

        case Map.fetch(st.pools, pool_id) do
          :error ->
            if pv_major >= 11 and Map.has_key?(st.vrf_key_hashes, vrf) do
              {:error, "VRFKeyHashAlreadyRegistered"}
            else
              next_vrfs =
                if pv_major >= 11 do
                  Map.put(st.vrf_key_hashes, vrf, 1)
                else
                  st.vrf_key_hashes
                end

              {:ok,
               %{
                 st
                 | pools: Map.put(st.pools, pool_id, params),
                   retiring: Map.delete(st.retiring, pool_id),
                   vrf_key_hashes: next_vrfs
               }, nil}
            end

          {:ok, existing} ->
            if pv_major >= 11 and vrf != existing.vrf and Map.has_key?(st.vrf_key_hashes, vrf) do
              {:error, "VRFKeyHashAlreadyRegistered"}
            else
              next_vrfs =
                if pv_major >= 11 do
                  case Map.get(st.future_pools, pool_id) do
                    nil ->
                      Map.put(st.vrf_key_hashes, vrf, 1)

                    %{vrf: prev_future_vrf} when prev_future_vrf != vrf ->
                      st.vrf_key_hashes
                      |> Map.delete(prev_future_vrf)
                      |> Map.put(vrf, 1)

                    _ ->
                      st.vrf_key_hashes
                  end
                else
                  st.vrf_key_hashes
                end

              {:ok,
               %{
                 st
                 | future_pools: Map.put(st.future_pools, pool_id, params),
                   retiring: Map.delete(st.retiring, pool_id),
                   vrf_key_hashes: next_vrfs
               }, nil}
            end
        end
    end
  end

  defp apply_cert(st, {:pool_retire, pool_id, retire_epoch}) do
    cond do
      not Map.has_key?(st.pools, pool_id) ->
        {:error, "StakePoolNotRegisteredOnKeyPOOL"}

      retire_epoch <= st.epoch or retire_epoch > st.epoch + st.pparams.pool_retire_max_epoch ->
        {:error, "StakePoolRetirementWrongEpochPOOL"}

      true ->
        {:ok, %{st | retiring: Map.put(st.retiring, pool_id, retire_epoch)}, nil}
    end
  end

  defp apply_cert(st, {:reg_drep, cred, coin, anchor}) do
    cond do
      coin != st.pparams.drep_deposit ->
        {:error, "IncorrectDepositDRep"}

      Map.has_key?(st.dreps, cred) ->
        {:error, "DRepAlreadyRegistered"}

      true ->
        pv_major = elem(st.pparams.protocol_version, 0)

        expiry =
          if pv_major >= 10 do
            st.epoch + st.pparams.drep_activity - st.drep_dormant_epochs
          else
            st.epoch + st.pparams.drep_activity
          end

        entry = %{deposit: coin, expiry: expiry, anchor: anchor, delegs: MapSet.new()}
        {:ok, %{st | dreps: Map.put(st.dreps, cred, entry)}, nil}
    end
  end

  defp apply_cert(st, {:unreg_drep, cred, refund}) do
    case Map.get(st.dreps, cred) do
      nil ->
        {:error, "DRepNotRegistered"}

      %{deposit: dep} when dep != refund ->
        {:error, "IncorrectDepositDRep"}

      entry ->
        next_accounts =
          case Map.fetch(entry, :delegs) do
            {:ok, delegs} ->
              Enum.reduce(delegs, st.accounts, fn stake_cred, acc ->
                case Map.get(acc, stake_cred) do
                  nil -> acc
                  acct -> Map.put(acc, stake_cred, %{acct | drep: nil})
                end
              end)

            :error ->
              drep_id = cred_to_drep(cred)

              Map.new(st.accounts, fn {k, acct} ->
                if acct.drep == drep_id, do: {k, %{acct | drep: nil}}, else: {k, acct}
              end)
          end

        {:ok, %{st | dreps: Map.delete(st.dreps, cred), accounts: next_accounts}, cred}
    end
  end

  defp apply_cert(st, {:update_drep, cred, anchor}) do
    case Map.get(st.dreps, cred) do
      nil ->
        {:error, "DRepNotRegistered"}

      entry ->
        expiry = st.epoch + st.pparams.drep_activity - st.drep_dormant_epochs
        updated = %{entry | expiry: expiry, anchor: anchor}
        {:ok, %{st | dreps: Map.put(st.dreps, cred, updated)}, nil}
    end
  end

  defp apply_cert(st, {:auth_committee_hot, cold, hot}) do
    with :ok <- check_committee_member_eligible(st, cold) do
      next_cs = Map.put(st.committee_state, cold, {:authorized, hot})
      {:ok, %{st | committee_state: next_cs}, nil}
    end
  end

  defp apply_cert(st, {:resign_committee_cold, cold, anchor}) do
    with :ok <- check_committee_member_eligible(st, cold) do
      next_cs = Map.put(st.committee_state, cold, {:resigned, anchor})
      {:ok, %{st | committee_state: next_cs}, nil}
    end
  end

  defp validate_and_update_pool_bls(pool_bls_keys, pool_id, nil, _epoch) do
    {:ok, Map.delete(pool_bls_keys, pool_id)}
  end

  defp validate_and_update_pool_bls(pool_bls_keys, pool_id, {pk, pop}, epoch)
       when is_binary(pk) and is_binary(pop) do
    with :ok <- verify_pool_bls_pop(pk, pop),
         {:ok, key_hash} <- compute_pool_bls_key_hash(pk),
         :ok <- ensure_bls_key_unique(pool_bls_keys, pool_id, key_hash) do
      {:ok, Map.put(pool_bls_keys, pool_id, %{vkey: pk, registered_epoch: epoch})}
    end
  end

  defp validate_and_update_pool_bls(_pool_bls_keys, _pool_id, _other, _epoch) do
    {:error, "BlsKeyInvalidProofOfPossession"}
  end

  defp update_pool_bls_pops(pops, pool_id, nil), do: Map.delete(pops, pool_id)

  defp update_pool_bls_pops(pops, pool_id, {pk, pop})
       when is_binary(pk) and is_binary(pop),
       do: Map.put(pops, pool_id, {pk, pop})

  defp update_pool_bls_pops(pops, _pool_id, _other), do: pops

  defp verify_pool_bls_pop(pk, pop) do
    case BlsCert.verify_pop(pk, pop) do
      :ok -> :ok
      {:error, _} -> {:error, "BlsKeyInvalidProofOfPossession"}
    end
  end

  defp compute_pool_bls_key_hash(pk) do
    case BlsCert.key_hash(pk) do
      {:ok, _kh} = ok -> ok
      {:error, _} -> {:error, "BlsKeyInvalidProofOfPossession"}
    end
  end

  defp ensure_bls_key_unique(pool_bls_keys, pool_id, target_kh) do
    clash? =
      Enum.any?(pool_bls_keys, fn
        {^pool_id, _entry} ->
          false

        {_other_pool, %{vkey: other_pk}} when is_binary(other_pk) ->
          case BlsCert.key_hash(other_pk) do
            {:ok, ^target_kh} -> true
            _ -> false
          end

        {_other_pool, other_pk} when is_binary(other_pk) ->
          case BlsCert.key_hash(other_pk) do
            {:ok, ^target_kh} -> true
            _ -> false
          end

        _ ->
          false
      end)

    if clash?, do: {:error, "BlsKeyAlreadyRegistered"}, else: :ok
  end

  defp check_committee_member_eligible(st, cold) do
    known =
      Map.has_key?(st.committee_members, cold) or
        proposed_committee_member?(st.proposals, cold)

    cond do
      match?({:resigned, _}, Map.get(st.committee_state, cold)) ->
        {:error, "CommitteeHasPreviouslyResigned"}

      not known ->
        {:error, "CommitteeIsUnknown"}

      true ->
        :ok
    end
  end

  defp proposed_committee_member?(proposals, cold) do
    Enum.any?(proposals, fn
      %{action: {:update_committee, _prev, _rem, add, _q}} ->
        Enum.any?(add, fn {c, _exp} -> c == cold end)

      _ ->
        false
    end)
  end

  defp fetch_registered_acct(st, cred, err) do
    case Map.get(st.accounts, cred) do
      nil -> {:error, err}
      acct -> {:ok, acct}
    end
  end

  defp check_pool_registered(st, pool_id) do
    if Map.has_key?(st.pools, pool_id) do
      :ok
    else
      {:error, "DelegateeStakePoolNotRegistered"}
    end
  end

  defp check_drep_delegatee(_st, :always_abstain), do: :ok
  defp check_drep_delegatee(_st, :always_no_confidence), do: :ok

  defp check_drep_delegatee(st, drep) do
    pv_major = elem(st.pparams.protocol_version, 0)

    if pv_major < 10 do
      :ok
    else
      cred = drep_to_cred(drep)

      if Map.has_key?(st.dreps, cred) do
        :ok
      else
        {:error, "DelegateeDRepNotRegistered"}
      end
    end
  end

  defp pool_metadata_hash_too_big?({_url, hash}) when is_binary(hash), do: byte_size(hash) > 32
  defp pool_metadata_hash_too_big?(_), do: false

  defp update_drep_delegs_on_deleg(st, stake_cred, prev_acct, new_drep) do
    pv_major = elem(st.pparams.protocol_version, 0)
    preserve_incorrect = pv_major < 10

    case drep_to_cred_opt(new_drep) do
      {:ok, new_cred} when prev_acct == nil or preserve_incorrect ->
        add_drep_deleg(st.dreps, stake_cred, new_cred)

      {:ok, new_cred} ->
        st.dreps
        |> remove_drep_deleg(stake_cred, prev_acct.drep)
        |> add_drep_deleg(stake_cred, new_cred)

      :none when prev_acct != nil ->
        remove_drep_deleg(st.dreps, stake_cred, prev_acct.drep)

      :none ->
        st.dreps
    end
  end

  defp add_drep_deleg(dreps, stake_cred, drep_cred) do
    case Map.get(dreps, drep_cred) do
      nil ->
        dreps

      entry ->
        delegs = Map.get(entry, :delegs, MapSet.new())
        Map.put(dreps, drep_cred, Map.put(entry, :delegs, MapSet.put(delegs, stake_cred)))
    end
  end

  defp remove_drep_deleg(dreps, _stake_cred, nil), do: dreps

  defp remove_drep_deleg(dreps, stake_cred, old_drep) do
    case drep_to_cred_opt(old_drep) do
      {:ok, old_cred} ->
        case Map.get(dreps, old_cred) do
          nil ->
            dreps

          entry ->
            delegs = Map.get(entry, :delegs, MapSet.new())
            Map.put(dreps, old_cred, Map.put(entry, :delegs, MapSet.delete(delegs, stake_cred)))
        end

      :none ->
        dreps
    end
  end

  defp drep_to_cred_opt({:key_hash, h}), do: {:ok, {0, h}}
  defp drep_to_cred_opt({:script_hash, h}), do: {:ok, {1, h}}
  defp drep_to_cred_opt(_), do: :none

  defp drep_to_cred({:key_hash, h}), do: {0, h}
  defp drep_to_cred({:script_hash, h}), do: {1, h}

  defp cred_to_drep({0, h}), do: {:key_hash, h}
  defp cred_to_drep({1, h}), do: {:script_hash, h}
end
