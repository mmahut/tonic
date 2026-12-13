defmodule Conformance do
  def root_dir do
    case Application.get_env(:conformance, :root_dir) do
      nil -> find_root(File.cwd!())
      dir -> Path.expand(dir)
    end
  end

  def reports_dir do
    Path.expand(Application.get_env(:conformance, :reports_dir, "reports"), root_dir())
  end

  def sources_lock_path do
    Path.expand(Application.get_env(:conformance, :sources_lock, "sources.lock"), root_dir())
  end

  def protocol_version do
    Application.get_env(:conformance, :protocol_version, "10.0")
  end

  defp find_root(dir) do
    cond do
      File.regular?(Path.join(dir, "sources.lock")) ->
        dir

      dir == Path.dirname(dir) ->
        Path.expand("../../../..", __DIR__)

      true ->
        find_root(Path.dirname(dir))
    end
  end
end
