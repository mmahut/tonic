defmodule Network.Protocol.KeepAliveServer do
  @behaviour :gen_statem

  alias Network.Mux
  alias Network.Protocol.KeepAlive

  @protocol_id 8
  @max_msg_size 65_535
  @client_timeout_ms 97_000

  def protocol_id, do: @protocol_id
  def max_msg_size, do: @max_msg_size
  def client_timeout_ms, do: @client_timeout_ms

  def transition(:st_client, {:recv, {:keep_alive, cookie}})
      when is_integer(cookie) and cookie >= 0 and cookie <= 65_535 do
    {:ok, :st_server}
  end

  def transition(:st_client, {:recv, :done}), do: {:ok, :st_done}
  def transition(:st_server, {:send, {:keep_alive_response, _cookie}}), do: {:ok, :st_client}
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
    mux = Keyword.fetch!(opts, :mux)
    client_timeout_ms = Keyword.get(opts, :client_timeout_ms, @client_timeout_ms)

    case Mux.register(mux, @protocol_id, self(), role: :responder, max_msg_size: @max_msg_size) do
      :ok ->
        data = %{mux: mux, client_timeout_ms: client_timeout_ms}
        {:ok, :st_client, data, timeout_actions(client_timeout_ms)}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def st_client(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)

    with {:ok, msg} <- KeepAlive.decode_message(ann),
         {:ok, next_state} <- transition(:st_client, {:recv, msg}) do
      case {msg, next_state} do
        {{:keep_alive, cookie}, :st_server} ->
          with {:ok, :st_client} <-
                 transition(:st_server, {:send, {:keep_alive_response, cookie}}),
               :ok <- safe_send(data.mux, KeepAlive.encode_response(cookie)) do
            {:keep_state, data, timeout_actions(data.client_timeout_ms)}
          else
            {:error, reason} -> {:stop, {:shutdown, reason}, data}
          end

        {:done, :st_done} ->
          {:next_state, :st_done, data, timeout_actions(data.client_timeout_ms)}
      end
    else
      {:error, reason} ->
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_client(:state_timeout, :client_timeout, data) do
    {:stop, {:shutdown, :keep_alive_client_timeout}, data}
  end

  def st_client(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_done(:state_timeout, :client_timeout, data) do
    {:stop, {:shutdown, :keep_alive_done_timeout}, data}
  end

  def st_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def st_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    case KeepAlive.decode_message(ann) do
      {:ok, {:keep_alive, _cookie}} ->
        {:next_state, :st_client, data, [{:next_event, :info, {:mux_msg, @protocol_id, ann}}]}

      _ ->
        Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
        {:stop, {:shutdown, {:agency_violation, :st_done, ann.raw}}, data}
    end
  end

  defp timeout_actions(:infinity), do: []
  defp timeout_actions(nil), do: []
  defp timeout_actions(ms) when is_integer(ms), do: [{:state_timeout, ms, :client_timeout}]

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
