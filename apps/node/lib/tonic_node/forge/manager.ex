defmodule TonicNode.Forge.Manager do
  use GenServer

  alias TonicNode.Forge.{Cip0203, DoubleSignGuard, PoolDiscovery, Scheduler}
  alias TonicNode.Leios.VotePool
  alias TonicNode.Log

  @max_concurrent_schedules 2

  def start_link(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  @spec reload(GenServer.server()) :: {:ok, map()} | {:error, term()}
  def reload(server) do
    GenServer.call(server, :reload, 30_000)
  end

  @spec schedulers(GenServer.server()) :: %{optional(<<_::224>>) => pid()}
  def schedulers(server) do
    GenServer.call(server, :schedulers, 10_000)
  catch
    :exit, _ -> %{}
  end

  @spec status(GenServer.server()) :: map()
  def status(server) do
    GenServer.call(server, :status, 10_000)
  end

  @spec acquire_schedule_slot(GenServer.server(), pid()) :: :ok | :busy
  def acquire_schedule_slot(server, owner \\ self()) when is_pid(owner) do
    GenServer.call(server, {:acquire_schedule_slot, owner}, 5_000)
  catch
    :exit, _ -> :ok
  end

  @spec release_schedule_slot(GenServer.server(), pid()) :: :ok
  def release_schedule_slot(server, owner \\ self()) when is_pid(owner) do
    GenServer.cast(server, {:release_schedule_slot, owner})
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    node_id = Keyword.fetch!(opts, :node_id)
    pool_supervisor = Keyword.fetch!(opts, :pool_supervisor)
    pools_dir = Keyword.get(opts, :pools_dir)
    explicit_pools = Keyword.get(opts, :pools)
    scheduler_base_opts = Keyword.fetch!(opts, :scheduler_base_opts)
    clock = Keyword.fetch!(scheduler_base_opts, :clock)
    guard = Keyword.fetch!(scheduler_base_opts, :guard)
    vote_pool = Keyword.get(scheduler_base_opts, :vote_pool)
    default_producer_id = Keyword.get(scheduler_base_opts, :producer_id, Cip0203.tonic_id())
    default_cip0203 = Keyword.get(scheduler_base_opts, :cip0203_payload, false)

    state = %{
      node_id: node_id,
      pool_supervisor: pool_supervisor,
      pools_dir: pools_dir,
      scheduler_base_opts: scheduler_base_opts,
      clock: clock,
      guard: guard,
      vote_pool: vote_pool,
      default_producer_id: default_producer_id,
      default_cip0203: default_cip0203,
      pools: %{},
      schedule_slots: %{}
    }

    with {:ok, entries} <- resolve_initial_entries(state, explicit_pools),
         {:ok, next_state} <- start_initial_pools(entries, state) do
      {:ok, next_state}
    else
      {:error, reason} ->
        stop_all_pools(state)
        {:stop, reason}
    end
  end

  @impl true
  def handle_call(:reload, _from, %{pools_dir: nil} = state) do
    {reloaded, errors} = reload_existing_schedulers(state.pools)
    {:reply, {:ok, %{reloaded: reloaded, added: [], removed: [], errors: errors}}, state}
  end

  def handle_call(:reload, _from, state) do
    case PoolDiscovery.load_all(state.pools_dir, state.clock,
           producer_id: state.default_producer_id,
           cip0203_payload: state.default_cip0203
         ) do
      {:ok, entries} ->
        discovered = Map.new(entries, &{&1.credentials.pool_id, &1})
        existing_ids = state.pools |> Map.keys() |> MapSet.new()
        discovered_ids = discovered |> Map.keys() |> MapSet.new()

        to_remove = MapSet.difference(existing_ids, discovered_ids) |> MapSet.to_list()
        to_add = MapSet.difference(discovered_ids, existing_ids) |> MapSet.to_list()
        to_keep = MapSet.intersection(existing_ids, discovered_ids) |> MapSet.to_list()

        {reloaded, reload_errors} =
          state.pools
          |> Map.take(to_keep)
          |> reload_existing_schedulers()

        removed_names =
          to_remove
          |> Enum.map(fn id -> state.pools[id].pool_name end)
          |> Enum.sort()

        state =
          Enum.reduce(to_remove, state, fn pool_id, acc ->
            stop_and_remove_pool(pool_id, acc)
          end)

        {added, add_errors, state} =
          Enum.reduce(to_add, {[], %{}, state}, fn pool_id, {added_acc, err_acc, acc_state} ->
            entry = Map.fetch!(discovered, pool_id)

            case start_pool_child(entry, acc_state) do
              {:ok, next_state} ->
                {[entry.pool_name | added_acc], err_acc, next_state}

              {:error, reason} ->
                {added_acc, Map.put(err_acc, entry.pool_name, inspect(reason)), acc_state}
            end
          end)

        summary = %{
          reloaded: Enum.sort(reloaded),
          added: Enum.sort(added),
          removed: removed_names,
          errors: Map.merge(reload_errors, add_errors)
        }

        Log.info("forge", "multi_pool_reloaded", summary)
        {:reply, {:ok, summary}, state}

      {:error, reason} ->
        Log.error("forge", "multi_pool_reload_failed", %{reason: inspect(reason)})
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call(:schedulers, _from, state) do
    map =
      Map.new(state.pools, fn {pool_id, info} ->
        {pool_id, current_pool_pid(state, pool_id, info.pid)}
      end)
      |> Enum.reject(fn {_id, pid} -> pid == nil end)
      |> Map.new()

    {:reply, map, state}
  end

  def handle_call(:status, _from, state) do
    pools =
      state.pools
      |> Enum.map(fn {pool_id, info} ->
        pid = current_pool_pid(state, pool_id, info.pid)

        sched_status =
          if is_pid(pid) and Process.alive?(pid) do
            try do
              Scheduler.status(pid)
            catch
              _, _ -> %{alive: false}
            end
          else
            %{alive: false}
          end

        %{
          pool_name: info.pool_name,
          pool_id_hex: Base.encode16(pool_id, case: :lower),
          pid: inspect(pid),
          alive: is_pid(pid) and Process.alive?(pid),
          status: sched_status
        }
      end)
      |> Enum.sort_by(& &1.pool_name)

    {:reply, %{pool_count: length(pools), pools: pools}, state}
  end

  def handle_call({:acquire_schedule_slot, owner}, _from, state) do
    cond do
      Map.has_key?(state.schedule_slots, owner) ->
        {:reply, :ok, state}

      map_size(state.schedule_slots) < @max_concurrent_schedules ->
        ref = Process.monitor(owner)
        {:reply, :ok, %{state | schedule_slots: Map.put(state.schedule_slots, owner, ref)}}

      true ->
        {:reply, :busy, state}
    end
  end

  @impl true
  def handle_cast({:release_schedule_slot, owner}, state) do
    {:noreply, release_slot(state, owner)}
  end

  @impl true
  def handle_info({:scheduler_registered, pool_id, new_pid}, state) do
    next_state =
      case Map.get(state.pools, pool_id) do
        nil ->
          state

        info ->
          if info.ref != nil, do: Process.demonitor(info.ref, [:flush])
          ref = Process.monitor(new_pid)
          put_in(state, [:pools, pool_id], %{info | pid: new_pid, ref: ref})
      end

    {:noreply, next_state}
  end

  def handle_info({:DOWN, ref, :process, pid, _reason}, state) do
    state =
      case Enum.find(state.schedule_slots, fn {owner, r} -> owner == pid and r == ref end) do
        {owner, _} -> %{state | schedule_slots: Map.delete(state.schedule_slots, owner)}
        nil -> state
      end

    state =
      case Enum.find(state.pools, fn {_pool_id, info} -> info.ref == ref end) do
        {pool_id, info} ->
          put_in(state, [:pools, pool_id], %{info | pid: nil, ref: nil})

        nil ->
          state
      end

    {:noreply, state}
  end

  @impl true
  def terminate(_reason, state) do
    stop_all_pools(state)
    :ok
  end

  defp resolve_initial_entries(%{pools_dir: dir} = state, nil) when is_binary(dir) do
    PoolDiscovery.load_all(dir, state.clock,
      producer_id: state.default_producer_id,
      cip0203_payload: state.default_cip0203
    )
  end

  defp resolve_initial_entries(state, explicit_pools) when is_list(explicit_pools) do
    Enum.reduce_while(explicit_pools, {:ok, [], MapSet.new()}, fn item, {:ok, acc, seen} ->
      normalized = normalize_explicit_entry(item, state)

      case normalized do
        {:ok, entry} ->
          if MapSet.member?(seen, entry.credentials.pool_id) do
            {:halt,
             {:error,
              {:duplicate_pool_id, entry.pool_name, entry.pool_name,
               Base.encode16(entry.credentials.pool_id, case: :lower)}}}
          else
            {:cont, {:ok, [entry | acc], MapSet.put(seen, entry.credentials.pool_id)}}
          end

        {:error, _} = err ->
          {:halt, err}
      end
    end)
    |> case do
      {:ok, rev, _seen} ->
        entries = Enum.reverse(rev)
        if entries == [], do: {:error, :no_pools_configured}, else: {:ok, entries}

      {:error, _} = err ->
        err
    end
  end

  defp normalize_explicit_entry(item, state) when is_list(item) do
    normalize_explicit_entry(Map.new(item), state)
  end

  defp normalize_explicit_entry(%{credentials: creds} = item, state) do
    pool_name =
      Map.get(item, :pool_name) || Base.encode16(binary_part(creds.pool_id, 0, 8), case: :lower)

    {:ok,
     %{
       pool_name: to_string(pool_name),
       credentials: creds,
       producer_id: Map.get(item, :producer_id, state.default_producer_id),
       cip0203_payload: Map.get(item, :cip0203_payload, state.default_cip0203)
     }}
  end

  defp normalize_explicit_entry(%{kes_path: kp, vrf_path: vp, ocert_path: op} = item, state) do
    alias TonicNode.Forge.Credentials

    with {:ok, creds} <-
           Credentials.load(
             kes_path: kp,
             vrf_path: vp,
             ocert_path: op,
             bls_path: Map.get(item, :bls_path),
             max_kes_evolutions: state.clock.max_kes_evolutions
           ) do
      normalize_explicit_entry(Map.put(item, :credentials, creds), state)
    end
  end

  defp normalize_explicit_entry(_other, _state), do: {:error, :invalid_pool_spec}

  defp start_initial_pools(entries, state) do
    Enum.reduce_while(entries, {:ok, state}, fn entry, {:ok, acc} ->
      case start_pool_child(entry, acc) do
        {:ok, next} -> {:cont, {:ok, next}}
        {:error, _} = err -> {:halt, err}
      end
    end)
  end

  defp start_pool_child(entry, state) do
    creds = entry.credentials
    pool_id = creds.pool_id
    name = {:via, Registry, {TonicNode.Registry, {state.node_id, :forge_scheduler, pool_id}}}

    sched_opts =
      state.scheduler_base_opts
      |> Keyword.merge(
        name: name,
        credentials: creds,
        pool_name: entry.pool_name,
        producer_id: entry.producer_id,
        cip0203_payload: entry.cip0203_payload,
        multi_pool: true,
        schedule_limiter: self(),
        manager: self()
      )

    spec = %{
      id: {Scheduler, pool_id},
      start: {Scheduler, :start_link, [sched_opts]},
      restart: :permanent
    }

    case DynamicSupervisor.start_child(state.pool_supervisor, spec) do
      {:ok, pid} ->
        ref = Process.monitor(pid)

        info = %{
          pool_name: entry.pool_name,
          pid: pid,
          ref: ref
        }

        {:ok, put_in(state, [:pools, pool_id], info)}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp stop_and_remove_pool(pool_id, state) do
    case Map.pop(state.pools, pool_id) do
      {nil, _} ->
        state

      {info, rest} ->
        if info.ref != nil, do: Process.demonitor(info.ref, [:flush])
        pid = current_pool_pid(state, pool_id, info.pid)

        if is_pid(pid) and Process.alive?(pid) do
          _ = DynamicSupervisor.terminate_child(state.pool_supervisor, pid)
        end

        DoubleSignGuard.release_pool_lock(state.guard, pool_id)
        VotePool.delete_pool_bls_keys(state.vote_pool, pool_id)
        %{state | pools: rest}
    end
  end

  defp stop_all_pools(state) do
    Enum.each(state.pools, fn {pool_id, info} ->
      if info.ref != nil, do: Process.demonitor(info.ref, [:flush])
      pid = current_pool_pid(state, pool_id, info.pid)

      if is_pid(pid) and Process.alive?(pid) do
        try do
          DynamicSupervisor.terminate_child(state.pool_supervisor, pid)
        catch
          :exit, _ -> :ok
        end
      end

      DoubleSignGuard.release_pool_lock(state.guard, pool_id)
      VotePool.delete_pool_bls_keys(state.vote_pool, pool_id)
    end)

    :ok
  end

  defp reload_existing_schedulers(pools) do
    Enum.reduce(pools, {[], %{}}, fn {_pool_id, info}, {ok_acc, err_acc} ->
      if is_pid(info.pid) and Process.alive?(info.pid) do
        try do
          case Scheduler.reload_credentials(info.pid) do
            :ok -> {[info.pool_name | ok_acc], err_acc}
            {:error, reason} -> {ok_acc, Map.put(err_acc, info.pool_name, inspect(reason))}
          end
        catch
          :exit, reason -> {ok_acc, Map.put(err_acc, info.pool_name, inspect(reason))}
        end
      else
        {ok_acc, Map.put(err_acc, info.pool_name, "scheduler_not_running")}
      end
    end)
  end

  defp current_pool_pid(state, pool_id, fallback_pid) do
    if Process.whereis(TonicNode.Registry) != nil do
      case Registry.lookup(TonicNode.Registry, {state.node_id, :forge_scheduler, pool_id}) do
        [{pid, _}] -> pid
        [] -> fallback_pid
      end
    else
      fallback_pid
    end
  end

  defp release_slot(state, owner) do
    case Map.pop(state.schedule_slots, owner) do
      {nil, _} ->
        state

      {ref, rest} ->
        Process.demonitor(ref, [:flush])
        %{state | schedule_slots: rest}
    end
  end
end
