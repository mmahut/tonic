defmodule TonicNode.Log do
  require Logger

  @throttle_table :tonic_log_throttle
  @max_throttle_keys 512

  def info(subsystem, event, fields \\ %{}) do
    emit(:info, subsystem, event, fields)
  end

  def warning(subsystem, event, fields \\ %{}) do
    emit(:warning, subsystem, event, fields)
  end

  def warning_throttled(subsystem, event, throttle_key, interval_ms \\ 5_000, fields \\ %{})
      when is_integer(interval_ms) and interval_ms >= 0 do
    case :ets.whereis(:tonic_log_throttle) do
      :undefined ->
        emit(:warning, subsystem, event, fields)

      _ ->
        now_ms = System.monotonic_time(:millisecond)

        key =
          if :ets.member(@throttle_table, throttle_key) or
               :ets.info(@throttle_table, :size) < @max_throttle_keys do
            throttle_key
          else
            {:overflow, subsystem, event}
          end

        case :ets.lookup(@throttle_table, key) do
          [{^key, last_ms, suppressed}] when now_ms - last_ms < interval_ms ->
            :ets.insert(@throttle_table, {key, last_ms, suppressed + 1})
            :ok

          [{^key, _last_ms, suppressed}] ->
            :ets.insert(@throttle_table, {key, now_ms, 0})

            logged_fields =
              if suppressed > 0 do
                Map.put(Map.new(fields), :suppressed, suppressed)
              else
                fields
              end

            emit(:warning, subsystem, event, logged_fields)

          [] ->
            :ets.insert(@throttle_table, {key, now_ms, 0})
            emit(:warning, subsystem, event, fields)
        end
    end
  catch
    _, _ -> emit(:warning, subsystem, event, fields)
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
