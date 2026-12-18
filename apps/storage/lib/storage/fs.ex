defmodule Storage.Fs do
  @spec sync_dir(String.t()) :: :ok | {:error, term()}
  def sync_dir(dir) when is_binary(dir) do
    case System.find_executable("sync") do
      nil ->
        :ok

      sync_bin ->
        case System.cmd(sync_bin, [dir], stderr_to_stdout: true) do
          {_, 0} -> :ok
          {out, status} -> {:error, {:dir_sync_failed, status, String.trim(out)}}
        end
    end
  rescue
    e in ErlangError -> {:error, {:dir_sync_failed, Exception.message(e)}}
  end
end
