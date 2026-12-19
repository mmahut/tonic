defmodule TonicNode.Forge.DoubleSignGuard do
  use GenServer

  alias Storage.FileLock
  alias TonicNode.Config

  @spec start_link(keyword()) :: GenServer.on_start()
  def start_link(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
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
         :ok <- File.mkdir_p(data_dir),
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
  def handle_call(
        {:reserve_slot, _pool_id, _slot, _block_no, _ocert_seq_no},
        _from,
        %{halted_reason: reason} = state
      )
      when not is_nil(reason) do
    {:reply, {:error, {:double_sign_guard_halted, reason}}, state}
  end

  def handle_call({:reserve_slot, pool_id, slot, block_no, ocert_seq_no}, _from, state) do
    case check_reservation(Map.get(state.records, pool_id), slot, ocert_seq_no) do
      :ok ->
        next_rec = %{
          last_slot: slot,
          last_block_no: block_no,
          last_ocert_seq_no: ocert_seq_no
        }

        next_records = Map.put(state.records, pool_id, next_rec)

        case write_atomic(state.path, next_records, state.sync_bin) do
          :ok ->
            {:reply, :ok, %{state | records: next_records}}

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
  end

  def handle_call({:last_forged, pool_id}, _from, state) do
    case Map.get(state.records, pool_id) do
      nil -> {:reply, :none, state}
      rec -> {:reply, {:ok, rec}, state}
    end
  end

  @impl true
  def handle_info({port, {:exit_status, status}}, %{lock_port: port} = state)
      when is_port(port) do
    reason = {:exit_status, status}
    {:stop, {:lock_lost, reason}, %{state | lock_port: nil, halted_reason: {:lock_lost, reason}}}
  end

  def handle_info({:EXIT, port, reason}, %{lock_port: port} = state) when is_port(port) do
    {:stop, {:lock_lost, reason}, %{state | lock_port: nil, halted_reason: {:lock_lost, reason}}}
  end

  def handle_info({:EXIT, port, _reason}, state) when is_port(port) do
    {:noreply, state}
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
    case File.read(path) do
      {:ok, raw} ->
        decode_records(raw)

      {:error, :enoent} ->
        {:ok, %{}}

      {:error, reason} ->
        {:error, {:forged_slots_read_error, reason}}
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

  defp write_atomic(path, records, sync_bin) do
    tmp = path <> ".tmp"
    payload = :erlang.term_to_binary({:forged_slots_v1, records})

    pre_rename_res =
      with {:ok, fd} <- :file.open(tmp, [:write, :binary, :raw]),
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
end
