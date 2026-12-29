defmodule Storage.FileLock do
  @spec acquire(String.t()) :: {:ok, port()} | {:error, term()}
  def acquire(lock_path) when is_binary(lock_path) do
    flock_bin = System.find_executable("flock")
    sh_bin = System.find_executable("sh")

    cond do
      is_nil(flock_bin) ->
        {:error, :flock_executable_not_found}

      is_nil(sh_bin) ->
        {:error, :sh_executable_not_found}

      true ->
        parent = Path.dirname(lock_path)

        with :ok <- reject_if_symlink(parent),
             :ok <- File.mkdir_p(parent),
             :ok <- reject_if_symlink(lock_path) do
          port =
            Port.open({:spawn_executable, flock_bin}, [
              :binary,
              :exit_status,
              args: ["-n", lock_path, sh_bin, "-c", "echo locked; read _"]
            ])

          case wait_locked(port, <<>>, lock_path) do
            {:ok, locked_port} ->
              _ = File.chmod(lock_path, 0o600)
              {:ok, locked_port}

            err ->
              err
          end
        end
    end
  end

  defp reject_if_symlink(path) do
    case File.lstat(path) do
      {:ok, %File.Stat{type: :symlink}} -> {:error, {:insecure_symlink, path}}
      {:ok, _} -> :ok
      {:error, :enoent} -> :ok
      {:error, reason} -> {:error, reason}
    end
  end

  @spec release(port() | nil) :: :ok
  def release(nil), do: :ok

  def release(port) when is_port(port) do
    if Port.info(port) != nil do
      Port.close(port)
    end

    :ok
  catch
    _, _ -> :ok
  end

  defp wait_locked(port, buf, lock_path) do
    receive do
      {^port, {:data, chunk}} ->
        combined = buf <> chunk

        if String.contains?(combined, "locked") do
          {:ok, port}
        else
          wait_locked(port, combined, lock_path)
        end

      {^port, {:exit_status, _status}} ->
        {:error, {:locked, lock_path}}
    after
      5_000 ->
        release(port)
        {:error, {:lock_timeout, lock_path}}
    end
  end
end
