defmodule Network.Protocol.LocalStateQueryServer do
  @behaviour :gen_statem

  alias Network.{Mux, Point}
  alias Network.Protocol.{HandshakeN2C, LocalStateQuery}

  @protocol_id 7
  @max_msg_size 16_777_216
  @conway_era_idx 6
  @acquire_timeout_ms 300_000

  def protocol_id, do: @protocol_id

  def transition(:st_idle, {:recv, {:acquire, _}}), do: {:ok, :st_acquiring}
  def transition(:st_idle, {:recv, :done}), do: {:ok, :st_done}
  def transition(:st_acquiring, {:send, :acquired}), do: {:ok, :st_acquired}
  def transition(:st_acquiring, {:send, :failure}), do: {:ok, :st_idle}
  def transition(:st_acquired, {:recv, {:query, _}}), do: {:ok, :st_querying}
  def transition(:st_acquired, {:recv, :release}), do: {:ok, :st_idle}
  def transition(:st_acquired, {:recv, {:re_acquire, _}}), do: {:ok, :st_acquiring}
  def transition(:st_querying, {:send, :result}), do: {:ok, :st_acquired}
  def transition(state, event), do: {:error, {:illegal_transition, state, event}}

  def child_spec(opts) do
    %{
      id: Keyword.get(opts, :id, __MODULE__),
      start: {__MODULE__, :start_link, [opts]},
      restart: :permanent,
      type: :worker
    }
  end

  def start_link(opts) do
    case Keyword.get(opts, :name) do
      nil -> :gen_statem.start_link(__MODULE__, opts, [])
      name -> :gen_statem.start_link(name, __MODULE__, opts, [])
    end
  end

  @impl :gen_statem
  def callback_mode, do: :state_functions

  @impl :gen_statem
  def init(opts) do
    Process.flag(:trap_exit, true)
    mux = Keyword.fetch!(opts, :mux)
    {provider_mod, provider_arg} = Keyword.fetch!(opts, :provider)

    case Mux.register(mux, @protocol_id, self(),
           role: :responder,
           max_msg_size: @max_msg_size,
           max_depth: 32,
           max_nodes: 200_000,
           one_by_one: true
         ) do
      :ok ->
        data = %{
          mux: mux,
          provider_mod: provider_mod,
          provider_arg: provider_arg,
          acquired: nil,
          n2c_version: resolve_n2c_version(opts, mux),
          acquire_timeout_ms: Keyword.get(opts, :acquire_timeout_ms, @acquire_timeout_ms)
        }

        {:ok, :st_idle, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl :gen_statem
  def terminate(_reason, _state, data) do
    release_held(data)
    :ok
  end

  def st_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    msg_bytes = byte_size(ann.raw)

    res =
      with {:ok, msg} <- LocalStateQuery.decode_envelope(ann),
           {:ok, next_state} <- transition(:st_idle, {:recv, msg}) do
        case {msg, next_state} do
          {{:acquire, target}, :st_acquiring} ->
            handle_acquire(target, data)

          {:done, :st_done} ->
            {:done}
        end
      end

    Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)

    case res do
      {:acquired, next_data} ->
        {:next_state, :st_acquired, next_data,
         acquire_timeout_actions(next_data.acquire_timeout_ms)}

      {:idle, next_data} ->
        {:keep_state, next_data}

      {:done} ->
        {:next_state, :st_done, data}

      {:error, reason} ->
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_acquired(:info, {:mux_msg, @protocol_id, ann}, data) do
    msg_bytes = byte_size(ann.raw)

    res =
      with {:ok, msg} <- LocalStateQuery.decode_envelope(ann),
           {:ok, next_state} <- transition(:st_acquired, {:recv, msg}) do
        case {msg, next_state} do
          {{:query, query}, :st_querying} ->
            handle_query(query, data)

          {:release, :st_idle} ->
            next_data = release_held(data)
            {:released, next_data}

          {{:re_acquire, target}, :st_acquiring} ->
            next_data = release_held(data)
            handle_acquire(target, next_data)
        end
      end

    Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)

    case res do
      {:ok, next_data} ->
        {:keep_state, next_data, acquire_timeout_actions(next_data.acquire_timeout_ms)}

      {:acquired, next_data} ->
        {:keep_state, next_data, acquire_timeout_actions(next_data.acquire_timeout_ms)}

      {:released, next_data} ->
        {:next_state, :st_idle, next_data}

      {:idle, next_data} ->
        {:next_state, :st_idle, next_data}

      {:error, reason} ->
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_acquired(:state_timeout, :acquire_timeout, data) do
    next_data = release_held(data)
    {:stop, {:shutdown, :acquire_timeout}, next_data}
  end

  def st_acquired(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def st_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
    {:stop, {:shutdown, {:agency_violation, :st_done, ann.raw}}, data}
  end

  defp handle_acquire(target, data) do
    case data.provider_mod.acquire_state(data.provider_arg, target) do
      {:ok, handle} ->
        with {:ok, :st_acquired} <- transition(:st_acquiring, {:send, :acquired}),
             :ok <- safe_send(data.mux, LocalStateQuery.encode_acquired()) do
          {:acquired, %{data | acquired: handle}}
        end

      {:error, reason} when reason in [:point_too_old, :point_not_on_chain] ->
        with {:ok, :st_idle} <- transition(:st_acquiring, {:send, :failure}),
             :ok <- safe_send(data.mux, LocalStateQuery.encode_failure(reason)) do
          {:idle, %{data | acquired: nil}}
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp handle_query(query, data) do
    with {:ok, result_term} <- evaluate_query(query, data),
         {:ok, :st_acquired} <- transition(:st_querying, {:send, :result}),
         :ok <- safe_send(data.mux, LocalStateQuery.encode_result(result_term)) do
      {:ok, data}
    end
  end

  defp evaluate_query({:if_current, era_idx, inner}, data) do
    ledger_era_idx = current_era_idx(data)

    cond do
      era_idx != ledger_era_idx ->
        {:ok, LocalStateQuery.encode_era_mismatch(era_idx, ledger_era_idx)}

      match?({:unsupported_shelley_query, _}, inner) ->
        {:unsupported_shelley_query, tag} = inner
        {:error, {:unsupported_shelley_query, tag}}

      match?({:get_cbor, {:unsupported_shelley_query, _}}, inner) ->
        {:get_cbor, {:unsupported_shelley_query, tag}} = inner
        {:error, {:unsupported_shelley_query, tag}}

      match?({:get_cbor, _}, inner) ->
        {:get_cbor, real_inner} = inner

        case evaluate_shelley_inner(real_inner, data) do
          {:ok, inner_term} ->
            {:ok,
             LocalStateQuery.encode_if_current_ok({:tag, 24, {:bytes, Cbor.encode(inner_term)}})}

          {:error, _} = err ->
            err
        end

      true ->
        case evaluate_shelley_inner(inner, data) do
          {:ok, inner_term} ->
            {:ok, LocalStateQuery.encode_if_current_ok(inner_term)}

          {:error, _} = err ->
            err
        end
    end
  end

  defp evaluate_query(query, data) do
    case data.provider_mod.query_state(data.provider_arg, data.acquired, query) do
      {:ok, term} -> {:ok, encode_top_level_result(query, term)}
      {:error, _} = err -> err
    end
  end

  defp evaluate_shelley_inner({:get_cbor, inner}, data) do
    with {:ok, inner_term} <- evaluate_shelley_inner(inner, data) do
      {:ok, {:tag, 24, {:bytes, Cbor.encode(inner_term)}}}
    end
  end

  defp evaluate_shelley_inner(inner, data) do
    if v21_query?(inner) and is_integer(data.n2c_version) and data.n2c_version < 21 do
      {:error, {:unsupported_in_version, inner, data.n2c_version}}
    else
      case data.provider_mod.query_state(data.provider_arg, data.acquired, {:shelley, inner}) do
        {:ok, value} -> {:ok, encode_shelley_result(inner, value)}
        {:error, _} = err -> err
      end
    end
  end

  defp v21_query?({:get_pool_distr2, _}), do: true
  defp v21_query?(:get_stake_distribution2), do: true
  defp v21_query?(_), do: false

  defp encode_top_level_result(:get_system_start, system_start_ms)
       when is_integer(system_start_ms) do
    LocalStateQuery.encode_system_start(system_start_ms)
  end

  defp encode_top_level_result(:get_chain_block_no, block_no) do
    LocalStateQuery.encode_chain_block_no(block_no)
  end

  defp encode_top_level_result(:get_chain_point, point) do
    Point.encode_point(point)
  end

  defp encode_top_level_result(:get_interpreter, %{eras: eras, stability_window: sw}) do
    LocalStateQuery.encode_interpreter(eras, sw)
  end

  defp encode_top_level_result(:get_current_era, era_idx) when is_integer(era_idx) do
    {:uint, era_idx}
  end

  defp encode_top_level_result({:get_era_start, _era_idx}, nil), do: {:array, []}

  defp encode_top_level_result({:get_era_start, _era_idx}, %{time_ms: t, slot: s, epoch: e}) do
    {:array, [LocalStateQuery.encode_bound(t, s, e)]}
  end

  defp encode_top_level_result(_other, term), do: term

  defp encode_shelley_result(:get_ledger_tip, point), do: Point.encode_point(point)
  defp encode_shelley_result(:get_epoch_no, epoch), do: {:uint, epoch}
  defp encode_shelley_result(:get_current_pparams, pp), do: LocalStateQuery.encode_pparams(pp)

  defp encode_shelley_result(:get_stake_distribution, distr),
    do: LocalStateQuery.encode_stake_distribution(distr)

  defp encode_shelley_result(:get_stake_distribution2, distr),
    do: LocalStateQuery.encode_stake_distribution2(distr)

  defp encode_shelley_result({:get_pool_distr, _}, distr),
    do: LocalStateQuery.encode_stake_distribution(distr)

  defp encode_shelley_result({:get_pool_distr2, _}, distr),
    do: LocalStateQuery.encode_stake_distribution2(distr)

  defp encode_shelley_result(:get_stake_pools, pool_ids),
    do: LocalStateQuery.encode_stake_pools(pool_ids)

  defp encode_shelley_result({:get_stake_snapshots, _}, snaps),
    do: LocalStateQuery.encode_stake_snapshots(snaps)

  defp encode_shelley_result(:get_constitution, constitution),
    do: LocalStateQuery.encode_gov_constitution(constitution)

  defp encode_shelley_result(:get_gov_state, gov_state),
    do: LocalStateQuery.encode_gov_state(gov_state)

  defp encode_shelley_result({:get_committee_members_state, _, _, _}, cms),
    do: LocalStateQuery.encode_committee_members_state(cms)

  defp encode_shelley_result(:get_genesis_config, cfg),
    do: LocalStateQuery.encode_genesis_config(cfg)

  defp encode_shelley_result({:get_utxo_by_address, _}, utxos),
    do: LocalStateQuery.encode_utxo_map(utxos)

  defp encode_shelley_result({:get_utxo_by_tx_in, _}, utxos),
    do: LocalStateQuery.encode_utxo_map(utxos)

  defp encode_shelley_result(:get_utxo_whole, utxos), do: LocalStateQuery.encode_utxo_map(utxos)

  defp encode_shelley_result({:get_filtered_delegations_and_rewards, _}, {delegs, rewards}) do
    deleg_entries =
      Enum.map(delegs, fn {cred, pool_kh} ->
        {LocalStateQuery.encode_credential(cred), {:bytes, pool_kh}}
      end)

    reward_entries =
      Enum.map(rewards, fn {cred, coin} ->
        {LocalStateQuery.encode_credential(cred), {:uint, coin}}
      end)

    {:array, [{:map, deleg_entries}, {:map, reward_entries}]}
  end

  defp encode_shelley_result({:get_stake_deleg_deposits, _}, deposits) do
    entries =
      Enum.map(deposits, fn {cred, coin} ->
        {LocalStateQuery.encode_credential(cred), {:uint, coin}}
      end)

    {:map, entries}
  end

  defp encode_shelley_result({:get_filtered_vote_delegatees, _}, vote_delegs) do
    entries =
      Enum.map(vote_delegs, fn {cred, drep} ->
        {LocalStateQuery.encode_credential(cred), LocalStateQuery.encode_drep(drep)}
      end)

    {:map, entries}
  end

  defp encode_shelley_result(:get_account_state, %{treasury: treasury, reserves: reserves}) do
    {:array, [{:uint, treasury}, {:uint, reserves}]}
  end

  defp encode_shelley_result({:get_drep_state, _}, dreps) do
    entries =
      Enum.map(dreps, fn {cred, info} ->
        anchor =
          case Map.get(info, :anchor) do
            nil -> {:array, []}
            {url, hash} -> {:array, [{:array, [{:text, url}, {:bytes, hash}]}]}
          end

        delegators =
          info
          |> Map.get(:delegators, [])
          |> Enum.map(&LocalStateQuery.encode_credential/1)

        val =
          {:array,
           [
             {:uint, Map.get(info, :expiry, 0)},
             anchor,
             {:uint, Map.get(info, :deposit, 0)},
             {:tag, 258, {:array, delegators}}
           ]}

        {LocalStateQuery.encode_credential(cred), val}
      end)

    {:map, entries}
  end

  defp encode_shelley_result({:get_proposals, _}, props) when is_list(props) do
    {:array, Enum.map(props, &LocalStateQuery.encode_gov_action_state/1)}
  end

  defp encode_shelley_result({:get_pool_state, _}, pool_state) do
    LocalStateQuery.encode_pool_state(pool_state)
  end

  defp encode_shelley_result({:get_drep_stake_distr, _}, distr) do
    LocalStateQuery.encode_drep_stake_distr(distr)
  end

  defp encode_shelley_result({:get_spo_stake_distr, _}, distr) do
    LocalStateQuery.encode_spo_stake_distr(distr)
  end

  defp encode_shelley_result(_query, raw_term), do: raw_term

  defp current_era_idx(data) do
    case data.provider_mod.query_state(data.provider_arg, data.acquired, :get_current_era) do
      {:ok, idx} when is_integer(idx) and idx >= 0 -> idx
      _ -> @conway_era_idx
    end
  rescue
    FunctionClauseError -> @conway_era_idx
  catch
    :exit, _ -> @conway_era_idx
  end

  defp release_held(%{acquired: nil} = data), do: data

  defp release_held(%{acquired: handle} = data) do
    data.provider_mod.release_state(data.provider_arg, handle)
    %{data | acquired: nil}
  catch
    _, _ -> %{data | acquired: nil}
  end

  defp acquire_timeout_actions(:infinity), do: []
  defp acquire_timeout_actions(nil), do: []

  defp acquire_timeout_actions(ms) when is_integer(ms),
    do: [{:state_timeout, ms, :acquire_timeout}]

  defp resolve_n2c_version(opts, mux) do
    case Keyword.get(opts, :n2c_version) do
      v when is_integer(v) ->
        HandshakeN2C.decode_version(v)

      _ ->
        try do
          case Mux.negotiated(mux) do
            {:ok, %{version: v}} when is_integer(v) -> HandshakeN2C.decode_version(v)
            _ -> nil
          end
        catch
          :exit, _ -> nil
        end
    end
  end

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload, 300_000)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
