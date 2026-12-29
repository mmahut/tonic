defmodule Network.Protocol.ChainSyncServer do
  @behaviour :gen_statem

  alias Network.Mux
  alias Network.Protocol.ChainSync

  @n2n_protocol_id 2
  @n2c_protocol_id 5
  @max_msg_size 65_535
  @default_n2n_idle_timeout_ms 3_373_000
  @max_intersect_points 128

  def n2n_protocol_id, do: @n2n_protocol_id
  def n2c_protocol_id, do: @n2c_protocol_id
  def max_msg_size, do: @max_msg_size

  def transition(:st_idle, {:recv, {:find_intersect, _}}), do: {:ok, :st_intersect}
  def transition(:st_idle, {:recv, :request_next}), do: {:ok, :st_next_can_await}
  def transition(:st_idle, {:recv, :done}), do: {:ok, :st_done}
  def transition(:st_intersect, {:send, :intersect_found}), do: {:ok, :st_idle}
  def transition(:st_intersect, {:send, :intersect_not_found}), do: {:ok, :st_idle}
  def transition(:st_next_can_await, {:send, :roll_forward}), do: {:ok, :st_idle}
  def transition(:st_next_can_await, {:send, :roll_backward}), do: {:ok, :st_idle}
  def transition(:st_next_can_await, {:send, :await_reply}), do: {:ok, :st_next_must_reply}
  def transition(:st_next_must_reply, {:send, :roll_forward}), do: {:ok, :st_idle}
  def transition(:st_next_must_reply, {:send, :roll_backward}), do: {:ok, :st_idle}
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
    {provider_mod, provider_arg} = Keyword.fetch!(opts, :provider)
    mode = Keyword.get(opts, :mode, :headers)

    protocol_id =
      Keyword.get_lazy(opts, :protocol_id, fn ->
        case mode do
          :blocks -> @n2c_protocol_id
          _ -> @n2n_protocol_id
        end
      end)

    default_idle =
      case mode do
        :blocks -> :infinity
        _ -> @default_n2n_idle_timeout_ms
      end

    idle_timeout_ms = Keyword.get(opts, :idle_timeout_ms, default_idle)
    on_served = Keyword.get(opts, :on_served)

    default_max_requests =
      case mode do
        :blocks -> :infinity
        _ -> 20_000
      end

    max_requests_per_window = Keyword.get(opts, :max_requests_per_window, default_max_requests)
    budget_window_ms = Keyword.get(opts, :budget_window_ms, 60_000)

    case Mux.register(mux, protocol_id, self(),
           role: :responder,
           max_msg_size: @max_msg_size,
           max_depth: 16,
           max_nodes: 1_024,
           one_by_one: true
         ) do
      :ok ->
        :ok = provider_mod.subscribe(provider_arg, self())
        provider_ref = monitor_provider(provider_arg)

        init_cursor = provider_initial_cursor(provider_mod, provider_arg)

        data = %{
          mux: mux,
          protocol_id: protocol_id,
          provider_mod: provider_mod,
          provider_arg: provider_arg,
          provider_ref: provider_ref,
          subscribed?: true,
          mode: mode,
          idle_timeout_ms: idle_timeout_ms,
          on_served: on_served,
          max_requests_per_window: max_requests_per_window,
          budget_window_ms: budget_window_ms,
          budget_window_start_ms: System.monotonic_time(:millisecond),
          budget_requests: 0,
          cursor: init_cursor,
          pending_rollback: init_cursor,
          awaiting_ack_bytes: nil
        }

        {:ok, :st_idle, data, idle_actions(idle_timeout_ms)}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl :gen_statem
  def terminate(_reason, _state, data) do
    ensure_unsubscribed(data)
    :ok
  catch
    _, _ -> :ok
  end

  def st_idle(:info, {:mux_msg, proto_id, ann}, %{protocol_id: proto_id} = data) do
    msg_bytes = byte_size(ann.raw)

    with {:ok, decoded} <- decode_client_msg(ann),
         {:ok, next_state} <- transition(:st_idle, {:recv, decoded}) do
      case {decoded, next_state} do
        {{:find_intersect, points}, :st_intersect} ->
          Mux.ack(data.mux, proto_id, msg_bytes, role: :responder)

          case consume_request_budget(data) do
            {:ok, next_data} -> handle_find_intersect(points, next_data)
            {:error, reason} -> {:stop, {:shutdown, reason}, data}
          end

        {:request_next, :st_next_can_await} ->
          case consume_request_budget(data) do
            {:ok, next_data} ->
              handle_request_next(msg_bytes, next_data)

            {:error, reason} ->
              Mux.ack(data.mux, proto_id, msg_bytes, role: :responder)
              {:stop, {:shutdown, reason}, data}
          end

        {:done, :st_done} ->
          Mux.ack(data.mux, proto_id, msg_bytes, role: :responder)
          {:next_state, :st_done, ensure_unsubscribed(data)}
      end
    else
      {:error, reason} ->
        Mux.ack(data.mux, proto_id, msg_bytes, role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_idle(:info, {:chain_update, _tip}, data) do
    {:keep_state, data}
  end

  def st_idle(:state_timeout, :idle_timeout, data) do
    {:stop, {:shutdown, :chain_sync_idle_timeout}, data}
  end

  def st_idle(:info, {:DOWN, ref, :process, _pid, _reason}, %{provider_ref: ref} = data)
      when not is_nil(ref) do
    {:stop, {:shutdown, :provider_down}, data}
  end

  def st_idle(:info, {:mux_closed, proto_id, reason}, %{protocol_id: proto_id} = data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  defp consume_request_budget(%{max_requests_per_window: :infinity} = data), do: {:ok, data}

  defp consume_request_budget(data) do
    now_ms = System.monotonic_time(:millisecond)

    {win_start, reqs} =
      if now_ms - data.budget_window_start_ms >= data.budget_window_ms do
        {now_ms, 0}
      else
        {data.budget_window_start_ms, data.budget_requests}
      end

    next_reqs = reqs + 1

    if is_integer(data.max_requests_per_window) and next_reqs > data.max_requests_per_window do
      {:error, :request_budget_exceeded}
    else
      {:ok, %{data | budget_window_start_ms: win_start, budget_requests: next_reqs}}
    end
  end

  def st_next_must_reply(:info, {:chain_update, _tip}, data) do
    case data.provider_mod.next_after(data.provider_arg, data.cursor, data.mode) do
      {:roll_forward, item, next_cursor, tip} ->
        payload = encode_roll_forward(data.mode, item, tip)

        with {:ok, :st_idle} <- transition(:st_next_must_reply, {:send, :roll_forward}),
             :ok <- safe_send(data.mux, data.protocol_id, payload) do
          notify_served(data, 1)
          ack_if_pending(data)

          next = %{
            data
            | cursor: next_cursor,
              awaiting_ack_bytes: nil
          }

          {:next_state, :st_idle, next, idle_actions(next.idle_timeout_ms)}
        else
          {:error, reason} -> {:stop, {:shutdown, reason}, data}
        end

      {:roll_backward, rollback_pt, tip} ->
        payload = ChainSync.encode_roll_backward(rollback_pt, tip)

        with {:ok, :st_idle} <- transition(:st_next_must_reply, {:send, :roll_backward}),
             :ok <- safe_send(data.mux, data.protocol_id, payload) do
          ack_if_pending(data)

          next = %{
            data
            | cursor: rollback_pt,
              awaiting_ack_bytes: nil
          }

          {:next_state, :st_idle, next, idle_actions(next.idle_timeout_ms)}
        else
          {:error, reason} -> {:stop, {:shutdown, reason}, data}
        end

      :at_tip ->
        {:keep_state, data}

      {:error, reason} ->
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_next_must_reply(
        :info,
        {:DOWN, ref, :process, _pid, _reason},
        %{provider_ref: ref} = data
      )
      when not is_nil(ref) do
    {:stop, {:shutdown, :provider_down}, data}
  end

  def st_next_must_reply(:info, {:mux_closed, proto_id, reason}, %{protocol_id: proto_id} = data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_next_must_reply(:info, {:mux_msg, proto_id, ann}, %{protocol_id: proto_id} = data) do
    Mux.ack(data.mux, proto_id, byte_size(ann.raw), role: :responder)
    {:stop, {:shutdown, {:agency_violation, :st_next_must_reply, ann.raw}}, data}
  end

  def st_done(:info, {:DOWN, ref, :process, _pid, _reason}, %{provider_ref: ref} = data)
      when not is_nil(ref) do
    {:stop, {:shutdown, :provider_down}, data}
  end

  def st_done(:info, {:mux_closed, proto_id, _reason}, %{protocol_id: proto_id} = data) do
    {:stop, :normal, data}
  end

  def st_done(:info, {:chain_update, _tip}, data) do
    {:keep_state, data}
  end

  def st_done(:info, {:mux_msg, proto_id, ann}, %{protocol_id: proto_id} = data) do
    case decode_client_msg(ann) do
      {:ok, msg} when msg != :done ->
        init_cursor = provider_initial_cursor(data.provider_mod, data.provider_arg)

        restarted =
          %{
            data
            | cursor: init_cursor,
              pending_rollback: init_cursor,
              awaiting_ack_bytes: nil
          }
          |> ensure_subscribed()

        {:next_state, :st_idle, restarted, [{:next_event, :info, {:mux_msg, proto_id, ann}}]}

      _ ->
        Mux.ack(data.mux, proto_id, byte_size(ann.raw), role: :responder)
        {:stop, {:shutdown, {:agency_violation, :st_done, ann.raw}}, data}
    end
  end

  defp handle_find_intersect(points, data) when length(points) > @max_intersect_points do
    {:stop, {:shutdown, {:too_many_intersect_points, length(points), @max_intersect_points}},
     data}
  end

  defp handle_find_intersect(points, data) do
    case data.provider_mod.find_intersect(data.provider_arg, points) do
      {:found, pt, tip} ->
        with {:ok, :st_idle} <- transition(:st_intersect, {:send, :intersect_found}),
             :ok <-
               safe_send(data.mux, data.protocol_id, ChainSync.encode_intersect_found(pt, tip)) do
          next = %{data | cursor: pt, pending_rollback: pt}
          {:keep_state, next, idle_actions(next.idle_timeout_ms)}
        else
          {:error, reason} -> {:stop, {:shutdown, reason}, data}
        end

      {:not_found, tip} ->
        with {:ok, :st_idle} <- transition(:st_intersect, {:send, :intersect_not_found}),
             :ok <-
               safe_send(data.mux, data.protocol_id, ChainSync.encode_intersect_not_found(tip)) do
          {:keep_state, data, idle_actions(data.idle_timeout_ms)}
        else
          {:error, reason} -> {:stop, {:shutdown, reason}, data}
        end

      {:error, reason} ->
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp handle_request_next(msg_bytes, %{pending_rollback: rollback_pt} = data)
       when rollback_pt != nil do
    with {:ok, tip} <- data.provider_mod.tip(data.provider_arg),
         {:ok, :st_idle} <- transition(:st_next_can_await, {:send, :roll_backward}),
         :ok <-
           safe_send(data.mux, data.protocol_id, ChainSync.encode_roll_backward(rollback_pt, tip)) do
      Mux.ack(data.mux, data.protocol_id, msg_bytes, role: :responder)
      next = %{data | pending_rollback: nil}
      {:keep_state, next, idle_actions(next.idle_timeout_ms)}
    else
      {:error, reason} ->
        Mux.ack(data.mux, data.protocol_id, msg_bytes, role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp handle_request_next(msg_bytes, data) do
    case data.provider_mod.next_after(data.provider_arg, data.cursor, data.mode) do
      {:roll_forward, item, next_cursor, tip} ->
        payload = encode_roll_forward(data.mode, item, tip)

        with {:ok, :st_idle} <- transition(:st_next_can_await, {:send, :roll_forward}),
             :ok <- safe_send(data.mux, data.protocol_id, payload) do
          notify_served(data, 1)
          Mux.ack(data.mux, data.protocol_id, msg_bytes, role: :responder)
          next = %{data | cursor: next_cursor}
          {:keep_state, next, idle_actions(next.idle_timeout_ms)}
        else
          {:error, reason} ->
            Mux.ack(data.mux, data.protocol_id, msg_bytes, role: :responder)
            {:stop, {:shutdown, reason}, data}
        end

      {:roll_backward, rollback_pt, tip} ->
        with {:ok, :st_idle} <- transition(:st_next_can_await, {:send, :roll_backward}),
             :ok <-
               safe_send(
                 data.mux,
                 data.protocol_id,
                 ChainSync.encode_roll_backward(rollback_pt, tip)
               ) do
          Mux.ack(data.mux, data.protocol_id, msg_bytes, role: :responder)
          next = %{data | cursor: rollback_pt}
          {:keep_state, next, idle_actions(next.idle_timeout_ms)}
        else
          {:error, reason} ->
            Mux.ack(data.mux, data.protocol_id, msg_bytes, role: :responder)
            {:stop, {:shutdown, reason}, data}
        end

      :at_tip ->
        with {:ok, :st_next_must_reply} <- transition(:st_next_can_await, {:send, :await_reply}),
             :ok <- safe_send(data.mux, data.protocol_id, ChainSync.encode_await_reply()) do
          next = %{data | awaiting_ack_bytes: msg_bytes}
          {:next_state, :st_next_must_reply, next}
        else
          {:error, reason} ->
            Mux.ack(data.mux, data.protocol_id, msg_bytes, role: :responder)
            {:stop, {:shutdown, reason}, data}
        end

      {:error, reason} ->
        Mux.ack(data.mux, data.protocol_id, msg_bytes, role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp decode_client_msg(ann) do
    case ChainSync.decode_message(ann) do
      {:ok, :request_next} -> {:ok, :request_next}
      {:ok, {:find_intersect, points}} -> {:ok, {:find_intersect, points}}
      {:ok, :done} -> {:ok, :done}
      {:ok, other} -> {:error, {:unexpected_client_message, other}}
      {:error, _} = err -> err
    end
  end

  defp encode_roll_forward(:headers, item, tip) do
    ChainSync.encode_roll_forward_header(item, tip)
  end

  defp encode_roll_forward(:blocks, item, tip) do
    ChainSync.encode_roll_forward_block(item, tip)
  end

  defp ack_if_pending(%{awaiting_ack_bytes: nil}), do: :ok

  defp ack_if_pending(%{awaiting_ack_bytes: bytes} = data) do
    Mux.ack(data.mux, data.protocol_id, bytes, role: :responder)
  end

  defp idle_actions(:infinity), do: []
  defp idle_actions(nil), do: []
  defp idle_actions(ms) when is_integer(ms), do: [{:state_timeout, ms, :idle_timeout}]

  defp notify_served(%{on_served: fun, mode: mode}, count) when is_function(fun, 2) do
    fun.(mode, count)
  end

  defp notify_served(_, _), do: :ok

  defp monitor_provider(pid) when is_pid(pid), do: Process.monitor(pid)

  defp monitor_provider(name) when is_atom(name) or is_tuple(name) do
    case GenServer.whereis(name) do
      pid when is_pid(pid) -> Process.monitor(pid)
      nil -> nil
    end
  end

  defp monitor_provider(_), do: nil

  defp provider_initial_cursor(provider_mod, provider_arg) do
    if Code.ensure_loaded?(provider_mod) and
         function_exported?(provider_mod, :initial_cursor, 1) do
      provider_mod.initial_cursor(provider_arg)
    else
      :origin
    end
  end

  defp ensure_subscribed(%{subscribed?: true} = data), do: data

  defp ensure_subscribed(data) do
    :ok = data.provider_mod.subscribe(data.provider_arg, self())
    %{data | subscribed?: true}
  end

  defp ensure_unsubscribed(%{subscribed?: false} = data), do: data

  defp ensure_unsubscribed(data) do
    data.provider_mod.unsubscribe(data.provider_arg, self())
    %{data | subscribed?: false}
  catch
    _, _ -> %{data | subscribed?: false}
  end

  defp safe_send(mux, proto_id, payload) do
    Mux.send_payload(mux, proto_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
