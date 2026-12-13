defmodule TonicNode.Log do
  require Logger

  def info(subsystem, event, fields \\ %{}) do
    emit(:info, subsystem, event, fields)
  end

  def warning(subsystem, event, fields \\ %{}) do
    emit(:warning, subsystem, event, fields)
  end

  def error(subsystem, event, fields \\ %{}) do
    emit(:error, subsystem, event, fields)
  end

  defp emit(level, subsystem, event, fields) do
    payload =
      fields
      |> Map.new()
      |> Map.put(:ts, DateTime.utc_now() |> DateTime.to_iso8601())
      |> Map.put(:level, Atom.to_string(level))
      |> Map.put(:subsystem, subsystem)
      |> Map.put(:event, event)

    Logger.log(level, JSON.encode!(payload))
  end
end
