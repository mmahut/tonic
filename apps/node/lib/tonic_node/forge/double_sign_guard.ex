defmodule TonicNode.Forge.DoubleSignGuard do
  use GenServer

  import Bitwise

  alias Storage.FileLock
  alias TonicNode.Config

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  @spec acquire_pool_lock(GenServer.server(), <<_::224>>) :: :ok | {:error, term()}
  def acquire_pool_lock(server, <<pool_id::binary-size(28)>>) do
    GenServer.call(server, {:acquire_pool_lock, pool_id}, 10_000)
  end

  @spec release_pool_lock(GenServer.server(), <<_::224>>) :: :ok
  def release_pool_lock(server, <<pool_id::binary-size(28)>>) do
    GenServer.call(server, {:release_pool_lock, pool_id}, 10_000)
  catch
    :exit, _ -> :ok
  end

  @spec reserve_slot(
          GenServer.server(),
          <<_::224>>,
          non_neg_integer(),
          non_neg_integer(),
          non_neg_integer()
        ) :: :ok | {:error, term()}
  def reserve_slot(server, <<pool_id::binary-size(28)>>, slot, block_no, ocert_seq_no)
      when is_integer(slot) and slot >= 0 and is_integer(block_no) and block_no >= 0 and
             is_integer(ocert_seq_no) and ocert_seq_no >= 0 do
    GenServer.call(server, {:reserve_slot, pool_id, slot, block_no, ocert_seq_no}, 10_000)
  end

  @spec last_forged(GenServer.server(), <<_::224>>) :: {:ok, map()} | :none
  def last_forged(server, <<pool_id::binary-size(28)>>) do
    GenServer.call(server, {:last_forged, pool_id}, 10_000)
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    network = Keyword.get(opts, :network, :devnet)
    network_magic = Keyword.get(opts, :network_magic, 42)
    network_id = Keyword.get(opts, :network_id, 0)
    allow_preprod? = Keyword.get(opts, :allow_preprod_forging, false) == true
    allow_preview? = Keyword.get(opts, :allow_preview_forging, false) == true
    allow_musashi? = Keyword.get(opts, :allow_musashi_forging, false) == true
    allow_mainnet? = Keyword.get(opts, :allow_mainnet_forging, false) == true
    shadow_forge? = Keyword.get(opts, :shadow_forge, false) == true
    data_dir = opts |> Keyword.fetch!(:data_dir) |> Path.expand()

    pool_lock_dir =
      opts
      |> Keyword.get(
        :pool_lock_dir,
        System.get_env("TONIC_POOL_LOCK_DIR") || Path.join(data_dir, "pool_locks")
      )
      |> Path.expand()

    expected_uid = current_uid()

    {explicit_sync?, sync_bin} =
      if Keyword.has_key?(opts, :sync_bin) do
        {true, Keyword.get(opts, :sync_bin)}
      else
        {false, System.find_executable("sync")}
      end

    with :ok <-
           Config.validate_forge_allowed(network, network_magic, network_id, true,
             allow_preprod_forging: allow_preprod?,
             allow_preview_forging: allow_preview?,
             allow_musashi_forging: allow_musashi?,
             allow_mainnet_forging: allow_mainnet?,
             shadow_forge: shadow_forge?
           ),
         :ok <- ensure_secure_dir(data_dir, expected_uid),
         :ok <- acquire_vm_lock(data_dir),
         :ok <- probe_sync(explicit_sync?, data_dir, sync_bin),
         {:ok, lock_port} <- acquire_flock(Path.join(data_dir, "forged_slots.lock"), data_dir) do
      path = Path.join(data_dir, "forged_slots.dat")

      case load_records(path) do
        {:ok, records} ->
          {:ok,
           %{
             path: path,
             lock_port: lock_port,
             network_magic: network_magic,
             pool_lock_dir: pool_lock_dir,
             expected_uid: expected_uid,
             pool_locks: %{},
             halted_pools: MapSet.new(),
             sync_bin: sync_bin,
             records: records,
             halted_reason: nil
           }}

        {:error, reason} ->
          FileLock.release(lock_port)
          {:stop, reason}
      end
    else
      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl true
  def handle_call({:acquire_pool_lock, _pool_id}, _from, %{halted_reason: reason} = state)
      when not is_nil(reason) do
    {:reply, {:error, {:double_sign_guard_halted, reason}}, state}
  end

  def handle_call({:acquire_pool_lock, pool_id}, _from, state) do
    if MapSet.member?(state.halted_pools, pool_id) do
      pool_hex = Base.encode16(pool_id, case: :lower)
      {:reply, {:error, {:double_sign_guard_halted, {:pool_lock_lost, pool_hex}}}, state}
    else
      case ensure_pool_lock(pool_id, state) do
        {:ok, next_state} -> {:reply, :ok, next_state}
        {:error, _} = err -> {:reply, err, state}
      end
    end
  end

  def handle_call({:release_pool_lock, pool_id}, _from, state) do
    next_state = release_single_pool_lock(pool_id, state)
    {:reply, :ok, %{next_state | halted_pools: MapSet.delete(next_state.halted_pools, pool_id)}}
  end

  def handle_call(
        {:reserve_slot, _pool_id, _slot, _block_no, _ocert_seq_no},
        _from,
        %{halted_reason: reason} = state
      )
      when not is_nil(reason) do
    {:reply, {:error, {:double_sign_guard_halted, reason}}, state}
  end

  def handle_call({:reserve_slot, pool_id, slot, block_no, ocert_seq_no}, _from, state) do
    if MapSet.member?(state.halted_pools, pool_id) do
      pool_hex = Base.encode16(pool_id, case: :lower)
      {:reply, {:error, {:double_sign_guard_halted, {:pool_lock_lost, pool_hex}}}, state}
    else
      case ensure_pool_lock(pool_id, state) do
        {:ok, state} ->
          case check_reservation(Map.get(state.records, pool_id), slot, ocert_seq_no) do
            :ok ->
              next_rec = %{
                last_slot: slot,
                last_block_no: block_no,
                last_ocert_seq_no: ocert_seq_no
              }

              next_records = Map.put(state.records, pool_id, next_rec)
              pool_path = pool_record_path(state, pool_id)

              case write_atomic_term(pool_path, {:forged_slot_pool_v1, next_rec}, state.sync_bin) do
                :ok ->
                  case write_atomic_term(state.path, {:forged_slots_v1, next_records}, state.sync_bin) do
                    :ok ->
                      {:reply, :ok, %{state | records: next_records}}

                    {:error, :pre_rename, reason} ->
                      {:reply, {:error, {:forged_slots_write_error, reason}},
                       %{state | records: next_records}}

                    {:error, :ambiguous_post_rename, reason} ->
                      halted = {:ambiguous_write, reason}

                      {:reply, {:error, {:forged_slots_write_error, reason}},
                       %{state | records: next_records, halted_reason: halted}}
                  end

                {:error, :pre_rename, reason} ->
                  {:reply, {:error, {:forged_slots_write_error, reason}}, state}

                {:error, :ambiguous_post_rename, reason} ->
                  halted = {:ambiguous_write, reason}

                  {:reply, {:error, {:forged_slots_write_error, reason}},
                   %{state | records: next_records, halted_reason: halted}}
              end

            {:error, _} = err ->
              {:reply, err, state}
          end

        {:error, _} = err ->
          {:reply, err, state}
      end
    end
  end

  def handle_call({:last_forged, pool_id}, _from, state) do
    local_rec = Map.get(state.records, pool_id)

    shared_rec =
      case load_pool_record(pool_record_path(state, pool_id)) do
        {:ok, rec} -> rec
        {:error, _} -> nil
      end

    case merge_records(local_rec, shared_rec) do
      nil -> {:reply, :none, state}
      rec -> {:reply, {:ok, rec}, state}
    end
  end

  @impl true
  def handle_info({port, {:exit_status, status}}, state) when is_port(port) do
    cond do
      port == state.lock_port ->
        reason = {:exit_status, status}
        {:stop, {:lock_lost, reason}, %{state | lock_port: nil, halted_reason: {:lock_lost, reason}}}

      true ->
        case find_pool_by_port(state.pool_locks, port) do
          {:ok, pool_id} ->
            {:noreply, halt_pool_lock(pool_id, state)}

          :none ->
            {:noreply, state}
        end
    end
  end

  def handle_info({:EXIT, port, reason}, state) when is_port(port) do
    cond do
      port == state.lock_port ->
        {:stop, {:lock_lost, reason}, %{state | lock_port: nil, halted_reason: {:lock_lost, reason}}}

      true ->
        case find_pool_by_port(state.pool_locks, port) do
          {:ok, pool_id} ->
            {:noreply, halt_pool_lock(pool_id, state)}

          :none ->
            {:noreply, state}
        end
    end
  end

  def handle_info({:EXIT, _pid, :normal}, state) do
    {:noreply, state}
  end

  def handle_info({:EXIT, _pid, reason}, state) do
    {:stop, reason, state}
  end

  @impl true
  def terminate(_reason, state) do
    FileLock.release(state.lock_port)
    Enum.each(Map.values(state.pool_locks), &FileLock.release/1)
    :ok
  end

  @impl true
  def format_status(%{state: state} = status) when is_map(state) do
    summary = %{
      path: state.path,
      pools_tracked: map_size(state.records)
    }

    %{status | state: summary}
  end

  def format_status(status), do: status

  defp check_reservation(nil, _slot, _ocert_seq_no), do: :ok

  defp check_reservation(%{last_slot: last_slot}, slot, _seq) when slot <= last_slot do
    {:error, {:double_sign_prevented, :slot_not_strictly_increasing, slot, last_slot}}
  end

  defp check_reservation(%{last_ocert_seq_no: last_seq}, _slot, seq) when seq < last_seq do
    {:error, {:double_sign_prevented, :ocert_seq_regressed, seq, last_seq}}
  end

  defp check_reservation(_rec, _slot, _seq), do: :ok

  defp load_records(path) do
    with :ok <- reject_if_symlink(path) do
      case File.read(path) do
        {:ok, raw} ->
          decode_records(raw)

        {:error, :enoent} ->
          {:ok, %{}}

        {:error, reason} ->
          {:error, {:forged_slots_read_error, reason}}
      end
    end
  end

  defp decode_records(raw) do
    case :erlang.binary_to_term(raw, [:safe]) do
      {:forged_slots_v1, records} when is_map(records) ->
        {:ok, records}

      other ->
        {:error, {:invalid_forged_slots_format, other}}
    end
  rescue
    e -> {:error, {:corrupt_forged_slots, Exception.message(e)}}
  end

  defp pool_record_path(state, pool_id) do
    pool_hex = Base.encode16(pool_id, case: :lower)
    Path.join(state.pool_lock_dir, "pool-#{state.network_magic}-#{pool_hex}.dat")
  end

  defp load_pool_record(path) do
    with :ok <- reject_if_symlink(path) do
      case File.read(path) do
        {:ok, raw} ->
          decode_pool_record(raw)

        {:error, :enoent} ->
          {:ok, nil}

        {:error, reason} ->
          {:error, {:forged_slots_read_error, reason}}
      end
    end
  end

  defp decode_pool_record(raw) do
    case :erlang.binary_to_term(raw, [:safe]) do
      {:forged_slot_pool_v1,
       %{last_slot: slot, last_block_no: bno, last_ocert_seq_no: seq} = rec}
      when is_integer(slot) and is_integer(bno) and is_integer(seq) ->
        {:ok, rec}

      other ->
        {:error, {:invalid_forged_slots_format, other}}
    end
  rescue
    e -> {:error, {:corrupt_forged_slots, Exception.message(e)}}
  end

  defp merge_records(nil, other), do: other
  defp merge_records(other, nil), do: other

  defp merge_records(a, b) do
    %{
      last_slot: max(a.last_slot, b.last_slot),
      last_block_no: max(a.last_block_no, b.last_block_no),
      last_ocert_seq_no: max(a.last_ocert_seq_no, b.last_ocert_seq_no)
    }
  end

  defp write_atomic_term(path, term, sync_bin) do
    tmp = "#{path}.tmp.#{System.unique_integer([:positive])}"
    payload = :erlang.term_to_binary(term)

    pre_rename_res =
      with :ok <- reject_if_symlink(path),
           {:ok, fd} <- :file.open(tmp, [:write, :exclusive, :binary, :raw]),
           :ok <- File.chmod(tmp, 0o600),
           :ok <- write_and_sync(fd, payload),
           :ok <- :file.close(fd),
           :ok <- File.rename(tmp, path) do
        :ok
      else
        {:error, reason} ->
          _ = File.rm(tmp)
          {:error, :pre_rename, reason}
      end

    case pre_rename_res do
      :ok ->
        case fsync_dir(Path.dirname(path), sync_bin) do
          :ok -> :ok
          {:error, reason} -> {:error, :ambiguous_post_rename, reason}
        end

      {:error, :pre_rename, _} = err ->
        err
    end
  end

  defp fsync_dir(_dir, nil), do: {:error, :sync_binary_not_found}

  defp fsync_dir(dir, sync_bin) do
    case System.cmd(sync_bin, [dir], stderr_to_stdout: true) do
      {_, 0} -> :ok
      {out, status} -> {:error, {:dir_sync_failed, status, String.trim(out)}}
    end
  rescue
    e in ErlangError -> {:error, {:dir_sync_failed, Exception.message(e)}}
  end

  defp write_and_sync(fd, payload) do
    with :ok <- :file.write(fd, payload) do
      :file.sync(fd)
    end
  end

  defp acquire_vm_lock(data_dir) do
    if Process.whereis(TonicNode.Registry) == nil do
      _ = Application.ensure_all_started(:node)
    end

    case Registry.register(TonicNode.Registry, {:double_sign_guard_lock, data_dir}, self()) do
      {:ok, _} -> :ok
      {:error, {:already_registered, _}} -> {:error, {:double_sign_guard_locked, data_dir}}
    end
  end

  defp probe_sync(true, _data_dir, _sync_bin), do: :ok
  defp probe_sync(false, data_dir, sync_bin), do: fsync_dir(data_dir, sync_bin)

  defp acquire_flock(lock_path, data_dir) do
    case FileLock.acquire(lock_path) do
      {:ok, port} -> {:ok, port}
      {:error, {:locked, _}} -> {:error, {:double_sign_guard_locked, data_dir}}
      {:error, reason} -> {:error, {:double_sign_guard_lock_error, reason}}
    end
  end

  defp ensure_pool_lock(pool_id, state) do
    if Map.has_key?(state.pool_locks, pool_id) do
      {:ok, state}
    else
      if Process.whereis(TonicNode.Registry) == nil do
        _ = Application.ensure_all_started(:node)
      end

      pool_hex = Base.encode16(pool_id, case: :lower)
      lock_path = Path.join(state.pool_lock_dir, "pool-#{state.network_magic}-#{pool_hex}.lock")
      reg_key = {:double_sign_guard_pool_lock, state.pool_lock_dir, state.network_magic, pool_id}

      case Registry.register(TonicNode.Registry, reg_key, self()) do
        {:ok, _} ->
          with :ok <- ensure_secure_dir(state.pool_lock_dir, Map.get(state, :expected_uid)),
               :ok <- reject_if_symlink(lock_path),
               {:ok, port} <- FileLock.acquire(lock_path) do
            case load_pool_record(pool_record_path(state, pool_id)) do
              {:ok, shared_rec} ->
                merged = merge_records(Map.get(state.records, pool_id), shared_rec)

                next_records =
                  if merged == nil do
                    state.records
                  else
                    Map.put(state.records, pool_id, merged)
                  end

                {:ok,
                 %{
                   state
                   | pool_locks: Map.put(state.pool_locks, pool_id, port),
                     records: next_records
                 }}

              {:error, reason} ->
                FileLock.release(port)
                Registry.unregister(TonicNode.Registry, reg_key)
                {:error, reason}
            end
          else
            {:error, {:locked, _}} ->
              Registry.unregister(TonicNode.Registry, reg_key)
              {:error, {:double_sign_pool_locked, pool_hex, lock_path}}

            {:error, reason} ->
              Registry.unregister(TonicNode.Registry, reg_key)
              {:error, {:double_sign_pool_lock_error, reason}}
          end

        {:error, {:already_registered, pid}} when pid == self() ->
          {:ok, state}

        {:error, {:already_registered, _other}} ->
          {:error, {:double_sign_pool_locked, pool_hex, lock_path}}
      end
    end
  end

  defp find_pool_by_port(pool_locks, port) do
    case Enum.find(pool_locks, fn {_pid, p} -> p == port end) do
      {pool_id, _p} -> {:ok, pool_id}
      nil -> :none
    end
  end

  defp halt_pool_lock(pool_id, state) do
    unregister_pool_lock(pool_id, state)

    %{
      state
      | pool_locks: Map.delete(state.pool_locks, pool_id),
        halted_pools: MapSet.put(state.halted_pools, pool_id)
    }
  end

  defp release_single_pool_lock(pool_id, state) do
    case Map.pop(state.pool_locks, pool_id) do
      {nil, _} ->
        state

      {port, rest} ->
        FileLock.release(port)
        unregister_pool_lock(pool_id, state)
        %{state | pool_locks: rest}
    end
  end

  defp unregister_pool_lock(pool_id, state) do
    if Process.whereis(TonicNode.Registry) != nil do
      reg_key = {:double_sign_guard_pool_lock, state.pool_lock_dir, state.network_magic, pool_id}
      Registry.unregister(TonicNode.Registry, reg_key)
    end
  end

  defp ensure_secure_dir(dir, expected_uid) do
    parent = Path.dirname(dir)

    with :ok <- if(parent != dir, do: reject_if_symlink(parent), else: :ok),
         :ok <- reject_if_symlink(dir),
         :ok <- File.mkdir_p(dir),
         {:ok, stat} <- File.lstat(dir),
         :ok <- verify_dir_stat(stat, expected_uid, dir),
         :ok <- File.chmod(dir, 0o700),
         {:ok, stat2} <- File.lstat(dir),
         :ok <- verify_private_mode(stat2, dir) do
      :ok
    else
      {:error, _} = err -> err
    end
  end

  defp verify_dir_stat(%File.Stat{type: :directory, uid: uid}, expected_uid, _dir)
       when expected_uid == nil or uid == expected_uid do
    :ok
  end

  defp verify_dir_stat(%File.Stat{type: type, uid: uid}, _expected_uid, dir) do
    {:error, {:insecure_directory, dir, type, uid}}
  end

  defp verify_private_mode(%File.Stat{type: :directory, mode: mode}, dir) do
    if band(mode, 0o077) == 0 do
      :ok
    else
      {:error, {:insecure_directory_mode, dir, mode}}
    end
  end

  defp verify_private_mode(%File.Stat{type: type}, dir) do
    {:error, {:insecure_directory, dir, type}}
  end

  defp reject_if_symlink(path) do
    case File.lstat(path) do
      {:ok, %File.Stat{type: :symlink}} -> {:error, {:insecure_symlink, path}}
      {:ok, _} -> :ok
      {:error, :enoent} -> :ok
      {:error, reason} -> {:error, {:lstat_error, path, reason}}
    end
  end

  defp current_uid do
    case System.find_executable("id") do
      nil ->
        nil

      id_bin ->
        case System.cmd(id_bin, ["-u"], stderr_to_stdout: true) do
          {out, 0} ->
            case Integer.parse(String.trim(out)) do
              {uid, ""} -> uid
              _ -> nil
            end

          _ ->
            nil
        end
    end
  end
end
