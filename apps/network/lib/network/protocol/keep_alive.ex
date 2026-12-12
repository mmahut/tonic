defmodule Network.Protocol.KeepAlive do
  @behaviour :gen_statem

  alias Cbor.Annotated
  alias Network.Mux

  @protocol_id 8
  @max_msg_size 65_535
  @default_interval_ms 10_000
  @client_timeout_ms 97_000
  @server_timeout_ms 60_000

  def protocol_id, do: @protocol_id
  def max_msg_size, do: @max_msg_size
  def default_interval_ms, do: @default_interval_ms
  def client_timeout_ms, do: @client_timeout_ms
  def server_timeout_ms, do: @server_timeout_ms

  def encode_keep_alive(cookie) when is_integer(cookie) and cookie >= 0 and cookie <= 65_535 do
    Cbor.encode({:array, [{:uint, 0}, {:uint, cookie}]})
  end

  def encode_response(cookie) when is_integer(cookie) and cookie >= 0 and cookie <= 65_535 do
    Cbor.encode({:array, [{:uint, 1}, {:uint, cookie}]})
  end

  def encode_done do
    Cbor.encode({:array, [{:uint, 2}]})
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 0}}, %Annotated{term: {:uint, cookie}}]}
      })
      when cookie <= 65_535 do
    {:ok, {:keep_alive, cookie}}
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 1}}, %Annotated{term: {:uint, cookie}}]}
      })
      when cookie <= 65_535 do
    {:ok, {:keep_alive_response, cookie}}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 2}}]}}) do
    {:ok, :done}
  end

  def decode_message(_), do: {:error, :invalid_keep_alive_message}

  def transition(:st_client, {:send, {:keep_alive, cookie}}, _expected)
      when is_integer(cookie) and cookie >= 0 and cookie <= 65_535 do
    {:ok, :st_server, cookie}
  end

  def transition(:st_client, {:send, :done}, _expected) do
    {:ok, :st_done, nil}
  end

  def transition(:st_server, {:recv, {:keep_alive_response, cookie}}, expected)
      when cookie == expected do
    {:ok, :st_client, nil}
  end

  def transition(:st_server, {:recv, {:keep_alive_response, cookie}}, expected) do
    {:error, {:cookie_mismatch, expected, cookie}}
  end

  def transition(state, event, _expected) do
    {:error, {:illegal_transition, state, event}}
  end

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

  def ping(pid, timeout \\ 10_000), do: :gen_statem.call(pid, :ping, timeout)
  def stop(pid, timeout \\ 5_000), do: :gen_statem.call(pid, :done, timeout)
  def stats(pid), do: :gen_statem.call(pid, :stats)

  @impl :gen_statem
  def callback_mode, do: :state_functions

  @impl :gen_statem
  def init(opts) do
    mux = Keyword.fetch!(opts, :mux)
    interval_ms = Keyword.get(opts, :interval_ms, @default_interval_ms)
    server_timeout_ms = Keyword.get(opts, :server_timeout_ms, @server_timeout_ms)
    client_timeout_ms = Keyword.get(opts, :client_timeout_ms, @client_timeout_ms)
    auto_ping = Keyword.get(opts, :auto_ping, true)
    cookie_fn = Keyword.get(opts, :cookie_fn, fn -> :rand.uniform(65_536) - 1 end)

    case Mux.register(mux, @protocol_id, self(), max_msg_size: @max_msg_size) do
      :ok ->
        data = %{
          mux: mux,
          interval_ms: interval_ms,
          server_timeout_ms: server_timeout_ms,
          client_timeout_ms: client_timeout_ms,
          auto_ping: auto_ping,
          cookie_fn: cookie_fn,
          pending_cookie: nil,
          pending_from: nil,
          rtt_count: 0,
          last_rtt_us: nil,
          sent_at: nil
        }

        {:ok, :st_client, data, client_actions(data)}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def st_client({:timeout, :ping_interval}, :send_ping, data) do
    send_ping(data, nil)
  end

  def st_client({:call, from}, :ping, data) do
    send_ping(data, from)
  end

  def st_client({:call, from}, :done, data) do
    with {:ok, :st_done, nil} <- transition(:st_client, {:send, :done}, nil),
         :ok <- safe_send(data.mux, @protocol_id, encode_done()) do
      {:next_state, :st_done, data, [{:reply, from, :ok}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def st_client({:call, from}, :stats, data) do
    {:keep_state_and_data,
     [
       {:reply, from,
        %{state: :st_client, rtt_count: data.rtt_count, last_rtt_us: data.last_rtt_us}}
     ]}
  end

  def st_client(:state_timeout, :client_timeout, data) do
    {:stop, {:shutdown, :keep_alive_client_timeout}, data}
  end

  def st_client(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw))
    {:stop, {:shutdown, {:agency_violation, :st_client, ann.raw}}, data}
  end

  def st_client(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_server(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw))

    with {:ok, msg} <- decode_message(ann),
         {:ok, :st_client, nil} <- transition(:st_server, {:recv, msg}, data.pending_cookie) do
      rtt = System.monotonic_time(:microsecond) - data.sent_at

      next_data = %{
        data
        | pending_cookie: nil,
          pending_from: nil,
          sent_at: nil,
          rtt_count: data.rtt_count + 1,
          last_rtt_us: rtt
      }

      reply_actions =
        case data.pending_from do
          nil -> []
          from -> [{:reply, from, {:ok, rtt}}]
        end

      {:next_state, :st_client, next_data, reply_actions ++ client_actions(next_data)}
    else
      {:error, reason} ->
        maybe_reply_error(data.pending_from, reason)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_server(:state_timeout, :server_timeout, data) do
    maybe_reply_error(data.pending_from, :keep_alive_timeout)
    {:stop, {:shutdown, :keep_alive_timeout}, data}
  end

  def st_server({:call, from}, :ping, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def st_server({:call, from}, :done, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :invalid_state}}]}
  end

  def st_server({:call, from}, :stats, data) do
    {:keep_state_and_data,
     [
       {:reply, from,
        %{state: :st_server, rtt_count: data.rtt_count, last_rtt_us: data.last_rtt_us}}
     ]}
  end

  def st_server(:info, {:mux_closed, @protocol_id, reason}, data) do
    maybe_reply_error(data.pending_from, {:mux_closed, reason})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_done({:call, from}, :stats, data) do
    {:keep_state_and_data,
     [
       {:reply, from,
        %{state: :st_done, rtt_count: data.rtt_count, last_rtt_us: data.last_rtt_us}}
     ]}
  end

  def st_done({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :done}}]}
  end

  def st_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def st_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw))
    {:stop, {:shutdown, {:agency_violation, :st_done, ann.raw}}, data}
  end

  defp send_ping(data, from) do
    cookie = data.cookie_fn.()

    with {:ok, :st_server, ^cookie} <-
           transition(:st_client, {:send, {:keep_alive, cookie}}, nil),
         :ok <- safe_send(data.mux, @protocol_id, encode_keep_alive(cookie)) do
      next_data = %{
        data
        | pending_cookie: cookie,
          pending_from: from,
          sent_at: System.monotonic_time(:microsecond)
      }

      {:next_state, :st_server, next_data,
       [
         {{:timeout, :ping_interval}, :cancel},
         {:state_timeout, data.server_timeout_ms, :server_timeout}
       ]}
    else
      {:error, reason} ->
        maybe_reply_error(from, reason)
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp client_actions(data) do
    if data.auto_ping do
      [{{:timeout, :ping_interval}, data.interval_ms, :send_ping}]
    else
      []
    end
  end

  defp safe_send(mux, proto_id, payload) do
    Mux.send_payload(mux, proto_id, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end

  defp maybe_reply_error(nil, _reason), do: :ok
  defp maybe_reply_error(from, reason), do: :gen_statem.reply(from, {:error, reason})
end
