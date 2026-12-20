defmodule Network.Protocol.ChainSync do
  @behaviour :gen_statem

  alias Cbor.Annotated
  alias Network.{Mux, Point}

  @protocol_id 2
  @max_msg_size 65_535
  @default_low_mark 200
  @default_high_mark 300
  @idle_timeout_ms 3_373_000
  @intersect_timeout_ms 10_000
  @can_await_timeout_ms 10_000
  @must_reply_min_ms 601_000
  @must_reply_max_ms 911_000

  def protocol_id, do: @protocol_id
  def max_msg_size, do: @max_msg_size
  def default_low_mark, do: @default_low_mark
  def default_high_mark, do: @default_high_mark
  def idle_timeout_ms, do: @idle_timeout_ms
  def intersect_timeout_ms, do: @intersect_timeout_ms
  def can_await_timeout_ms, do: @can_await_timeout_ms

  def encode_request_next, do: Cbor.encode({:array, [{:uint, 0}]})
  def encode_await_reply, do: Cbor.encode({:array, [{:uint, 1}]})

  def encode_roll_forward_header(header, tip) do
    Cbor.encode(
      {:array, [{:uint, 2}, Point.encode_wrapped_header(header), Point.encode_tip(tip)]}
    )
  end

  def encode_roll_forward_block(block, tip) do
    Cbor.encode({:array, [{:uint, 2}, Point.encode_wrapped_block(block), Point.encode_tip(tip)]})
  end

  def encode_roll_backward(point, tip) do
    Cbor.encode({:array, [{:uint, 3}, Point.encode_point(point), Point.encode_tip(tip)]})
  end

  def encode_find_intersect(points) when is_list(points) do
    encoded_points = Enum.map(points, &Point.encode_point/1)
    Cbor.encode({:array, [{:uint, 4}, {:array, encoded_points}]})
  end

  def encode_intersect_found(point, tip) do
    Cbor.encode({:array, [{:uint, 5}, Point.encode_point(point), Point.encode_tip(tip)]})
  end

  def encode_intersect_not_found(tip) do
    Cbor.encode({:array, [{:uint, 6}, Point.encode_tip(tip)]})
  end

  def encode_done, do: Cbor.encode({:array, [{:uint, 7}]})

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 0}}]}}) do
    {:ok, :request_next}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}) do
    {:ok, :await_reply}
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 2}}, header_ann, tip_ann]}
      }) do
    with {:ok, header} <- Point.decode_wrapped_header(header_ann),
         {:ok, tip} <- Point.decode_tip(tip_ann) do
      {:ok, {:roll_forward, header, tip}}
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 3}}, point_ann, tip_ann]}
      }) do
    with {:ok, point} <- Point.decode_point(point_ann),
         {:ok, tip} <- Point.decode_tip(tip_ann) do
      {:ok, {:roll_backward, point, tip}}
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 4}}, %Annotated{term: {k, point_anns}}]}
      })
      when k in [:array, :array_indef] do
    points =
      Enum.reduce_while(point_anns, {:ok, []}, fn pt_ann, {:ok, acc} ->
        case Point.decode_point(pt_ann) do
          {:ok, pt} -> {:cont, {:ok, [pt | acc]}}
          {:error, _} = err -> {:halt, err}
        end
      end)

    case points do
      {:ok, list} -> {:ok, {:find_intersect, Enum.reverse(list)}}
      err -> err
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 5}}, point_ann, tip_ann]}
      }) do
    with {:ok, point} <- Point.decode_point(point_ann),
         {:ok, tip} <- Point.decode_tip(tip_ann) do
      {:ok, {:intersect_found, point, tip}}
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 6}}, tip_ann]}
      }) do
    with {:ok, tip} <- Point.decode_tip(tip_ann) do
      {:ok, {:intersect_not_found, tip}}
    end
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 7}}]}}) do
    {:ok, :done}
  end

  def decode_message(_), do: {:error, :invalid_chain_sync_message}

  def transition(:st_idle, {:send, :request_next}, 0, max_in_flight) when max_in_flight >= 1 do
    {:ok, :st_next_can_await, 1}
  end

  def transition(:st_idle, {:send, :find_intersect}, 0, _max_in_flight) do
    {:ok, :st_intersect, 0}
  end

  def transition(:st_idle, {:send, :done}, 0, _max_in_flight) do
    {:ok, :st_done, 0}
  end

  def transition(:st_next_can_await, {:send, :request_next}, in_flight, max_in_flight)
      when in_flight >= 1 and in_flight < max_in_flight do
    {:ok, :st_next_can_await, in_flight + 1}
  end

  def transition(:st_next_can_await, {:recv, :await_reply}, in_flight, _max_in_flight)
      when in_flight >= 1 do
    {:ok, :st_next_must_reply, in_flight}
  end

  def transition(:st_next_can_await, {:recv, msg}, 1, _max_in_flight)
      when msg in [:roll_forward, :roll_backward] do
    {:ok, :st_idle, 0}
  end

  def transition(:st_next_can_await, {:recv, msg}, in_flight, _max_in_flight)
      when msg in [:roll_forward, :roll_backward] and in_flight > 1 do
    {:ok, :st_next_can_await, in_flight - 1}
  end

  def transition(:st_next_must_reply, {:recv, msg}, 1, _max_in_flight)
      when msg in [:roll_forward, :roll_backward] do
    {:ok, :st_idle, 0}
  end

  def transition(:st_next_must_reply, {:recv, msg}, in_flight, _max_in_flight)
      when msg in [:roll_forward, :roll_backward] and in_flight > 1 do
    {:ok, :st_next_can_await, in_flight - 1}
  end

  def transition(:st_intersect, {:recv, msg}, 0, _max_in_flight)
      when msg in [:intersect_found, :intersect_not_found] do
    {:ok, :st_idle, 0}
  end

  def transition(state, event, in_flight, _max_in_flight) do
    {:error, {:illegal_transition, state, event, in_flight}}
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

  def find_intersect(pid, points, timeout \\ 15_000) when is_list(points) do
    :gen_statem.call(pid, {:find_intersect, points}, timeout)
  end

  def request_next(pid, timeout \\ 30_000) do
    :gen_statem.call(pid, :request_next, timeout)
  end

  def pipeline_next(pid, count \\ 1) when is_integer(count) and count >= 1 do
    :gen_statem.call(pid, {:pipeline_next, count})
  end

  def set_consumer(pid, consumer_pid) when is_pid(consumer_pid) do
    :gen_statem.call(pid, {:set_consumer, consumer_pid})
  end

  def status(pid), do: :gen_statem.call(pid, :status)
  def stop(pid, timeout \\ 5_000), do: :gen_statem.call(pid, :done, timeout)

  @impl :gen_statem
  def callback_mode, do: :state_functions

  @impl :gen_statem
  def init(opts) do
    mux = Keyword.fetch!(opts, :mux)
    consumer = Keyword.get(opts, :consumer)
    high_mark = Keyword.get(opts, :high_mark, @default_high_mark)
    low_mark = Keyword.get(opts, :low_mark, @default_low_mark)
    trusted = Keyword.get(opts, :trusted, false)

    case Mux.register(mux, @protocol_id, self(),
           max_msg_size: @max_msg_size,
           max_depth: 32,
           max_nodes: 256
         ) do
      :ok ->
        data = %{
          mux: mux,
          consumer: consumer,
          high_mark: high_mark,
          low_mark: low_mark,
          trusted: trusted,
          idle_timeout_ms: Keyword.get(opts, :idle_timeout_ms, @idle_timeout_ms),
          intersect_timeout_ms: Keyword.get(opts, :intersect_timeout_ms, @intersect_timeout_ms),
          can_await_timeout_ms: Keyword.get(opts, :can_await_timeout_ms, @can_await_timeout_ms),
          must_reply_timeout_ms: Keyword.get(opts, :must_reply_timeout_ms),
          in_flight: 0,
          waiters: :queue.new(),
          intersect_from: nil,
          last_tip: nil
        }

        {:ok, :st_idle, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def st_idle({:call, from}, {:find_intersect, points}, data) do
    with {:ok, :st_intersect, 0} <-
           transition(:st_idle, {:send, :find_intersect}, data.in_flight, data.high_mark),
         :ok <- safe_send(data.mux, @protocol_id, encode_find_intersect(points)) do
      next = %{data | intersect_from: from}

      {:next_state, :st_intersect, next,
       [{:state_timeout, data.intersect_timeout_ms, :intersect_timeout}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def st_idle({:call, from}, :request_next, data) do
    with {:ok, :st_next_can_await, next_in_flight} <-
           transition(:st_idle, {:send, :request_next}, data.in_flight, data.high_mark),
         :ok <- safe_send(data.mux, @protocol_id, encode_request_next()) do
      next = %{data | in_flight: next_in_flight, waiters: :queue.in(from, data.waiters)}

      {:next_state, :st_next_can_await, next,
       [{:state_timeout, data.can_await_timeout_ms, :can_await_timeout}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def st_idle({:call, from}, {:pipeline_next, count}, data) do
    send_pipelined(:st_idle, count, data, from)
  end

  def st_idle({:call, from}, :done, data) do
    with {:ok, :st_done, 0} <-
           transition(:st_idle, {:send, :done}, data.in_flight, data.high_mark),
         :ok <- safe_send(data.mux, @protocol_id, encode_done()) do
      {:next_state, :st_done, data, [{:reply, from, :ok}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def st_idle({:call, from}, {:set_consumer, pid}, data) do
    {:keep_state, %{data | consumer: pid}, [{:reply, from, :ok}]}
  end

  def st_idle({:call, from}, :status, data) do
    {:keep_state_and_data, [{:reply, from, build_status(:st_idle, data)}]}
  end

  def st_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw))
    {:stop, {:shutdown, {:agency_violation, :st_idle, ann.raw}}, data}
  end

  def st_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_intersect(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw))

    with {:ok, decoded} <- decode_message(ann),
         {:ok, :st_idle, 0} <-
           transition(:st_intersect, {:recv, msg_tag(decoded)}, data.in_flight, data.high_mark) do
      case decoded do
        {:intersect_found, point, tip} ->
          next = %{data | intersect_from: nil, last_tip: tip}

          {:next_state, :st_idle, next,
           [{:reply, data.intersect_from, {:ok, {:found, point, tip}}}]}

        {:intersect_not_found, tip} ->
          next = %{data | intersect_from: nil, last_tip: tip}
          {:next_state, :st_idle, next, [{:reply, data.intersect_from, {:ok, {:not_found, tip}}}]}
      end
    else
      {:error, reason} ->
        reply_if_present(data.intersect_from, {:error, reason})
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_intersect(:state_timeout, :intersect_timeout, data) do
    reply_if_present(data.intersect_from, {:error, :chain_sync_intersect_timeout})
    {:stop, {:shutdown, :chain_sync_intersect_timeout}, data}
  end

  def st_intersect({:call, from}, {:set_consumer, pid}, data) do
    {:keep_state, %{data | consumer: pid}, [{:reply, from, :ok}]}
  end

  def st_intersect({:call, from}, :status, data) do
    {:keep_state_and_data, [{:reply, from, build_status(:st_intersect, data)}]}
  end

  def st_intersect({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def st_intersect(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_if_present(data.intersect_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_next_can_await({:call, from}, {:pipeline_next, count}, data) do
    send_pipelined(:st_next_can_await, count, data, from)
  end

  def st_next_can_await({:call, from}, :request_next, data) do
    case transition(:st_next_can_await, {:send, :request_next}, data.in_flight, data.high_mark) do
      {:ok, :st_next_can_await, next_in_flight} ->
        case safe_send(data.mux, @protocol_id, encode_request_next()) do
          :ok ->
            next = %{data | in_flight: next_in_flight, waiters: :queue.in(from, data.waiters)}
            {:keep_state, next}

          {:error, reason} ->
            fail_waiters(data.waiters, reason)
            {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
        end

      {:error, _} ->
        {:keep_state_and_data, [{:reply, from, {:error, :pipeline_full}}]}
    end
  end

  def st_next_can_await(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw))

    with {:ok, decoded} <- decode_message(ann),
         {:ok, next_state, next_in_flight} <-
           transition(
             :st_next_can_await,
             {:recv, msg_tag(decoded)},
             data.in_flight,
             data.high_mark
           ) do
      apply_recv_transition(decoded, next_state, next_in_flight, data)
    else
      {:error, reason} ->
        fail_waiters(data.waiters, reason)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_next_can_await(:state_timeout, :can_await_timeout, data) do
    fail_waiters(data.waiters, :chain_sync_can_await_timeout)
    {:stop, {:shutdown, :chain_sync_can_await_timeout}, data}
  end

  def st_next_can_await({:call, from}, {:set_consumer, pid}, data) do
    {:keep_state, %{data | consumer: pid}, [{:reply, from, :ok}]}
  end

  def st_next_can_await({:call, from}, :status, data) do
    {:keep_state_and_data, [{:reply, from, build_status(:st_next_can_await, data)}]}
  end

  def st_next_can_await({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def st_next_can_await(:info, {:mux_closed, @protocol_id, reason}, data) do
    fail_waiters(data.waiters, {:mux_closed, reason})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_next_must_reply(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw))

    with {:ok, decoded} <- decode_message(ann),
         {:ok, next_state, next_in_flight} <-
           transition(
             :st_next_must_reply,
             {:recv, msg_tag(decoded)},
             data.in_flight,
             data.high_mark
           ) do
      apply_recv_transition(decoded, next_state, next_in_flight, data)
    else
      {:error, reason} ->
        fail_waiters(data.waiters, reason)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_next_must_reply(:state_timeout, :must_reply_timeout, data) do
    fail_waiters(data.waiters, :chain_sync_must_reply_timeout)
    {:stop, {:shutdown, :chain_sync_must_reply_timeout}, data}
  end

  def st_next_must_reply({:call, from}, {:set_consumer, pid}, data) do
    {:keep_state, %{data | consumer: pid}, [{:reply, from, :ok}]}
  end

  def st_next_must_reply({:call, from}, :status, data) do
    {:keep_state_and_data, [{:reply, from, build_status(:st_next_must_reply, data)}]}
  end

  def st_next_must_reply({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :awaiting_reply}}]}
  end

  def st_next_must_reply(:info, {:mux_closed, @protocol_id, reason}, data) do
    fail_waiters(data.waiters, {:mux_closed, reason})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_done({:call, from}, :status, data) do
    {:keep_state_and_data, [{:reply, from, build_status(:st_done, data)}]}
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

  defp apply_recv_transition(:await_reply, :st_next_must_reply, in_flight, data) do
    if data.consumer, do: send(data.consumer, {:chain_sync, :await_reply})
    timeout = must_reply_timeout(data)

    actions =
      if timeout == :infinity, do: [], else: [{:state_timeout, timeout, :must_reply_timeout}]

    {:next_state, :st_next_must_reply, %{data | in_flight: in_flight}, actions}
  end

  defp apply_recv_transition({tag, _, tip} = event, next_state, next_in_flight, data)
       when tag in [:roll_forward, :roll_backward] do
    {reply_actions, next_waiters} =
      case :queue.out(data.waiters) do
        {{:value, from}, rest} -> {[{:reply, from, {:ok, event}}], rest}
        {:empty, rest} -> {[], rest}
      end

    if data.consumer, do: send(data.consumer, {:chain_sync, event})

    next = %{data | in_flight: next_in_flight, waiters: next_waiters, last_tip: tip}

    case next_state do
      :st_idle ->
        {:next_state, :st_idle, next, reply_actions}

      :st_next_can_await ->
        {:next_state, :st_next_can_await, next,
         reply_actions ++ [{:state_timeout, data.can_await_timeout_ms, :can_await_timeout}]}
    end
  end

  defp send_pipelined(current_state, count, data, from) do
    {to_send, final_state, final_in_flight} =
      step_pipeline(current_state, data.in_flight, count, data.high_mark, 0)

    if to_send == 0 do
      {:keep_state_and_data, [{:reply, from, {:error, :pipeline_full}}]}
    else
      payload = :binary.copy(encode_request_next(), to_send)

      case safe_send(data.mux, @protocol_id, payload) do
        :ok ->
          next = %{data | in_flight: final_in_flight}

          if current_state == :st_idle do
            {:next_state, final_state, next,
             [
               {:reply, from, {:ok, to_send}},
               {:state_timeout, data.can_await_timeout_ms, :can_await_timeout}
             ]}
          else
            {:keep_state, next, [{:reply, from, {:ok, to_send}}]}
          end

        {:error, reason} ->
          fail_waiters(data.waiters, reason)
          {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
      end
    end
  end

  defp step_pipeline(state, in_flight, 0, _high_mark, sent), do: {sent, state, in_flight}

  defp step_pipeline(state, in_flight, remaining, high_mark, sent) do
    case transition(state, {:send, :request_next}, in_flight, high_mark) do
      {:ok, next_state, next_in_flight} ->
        step_pipeline(next_state, next_in_flight, remaining - 1, high_mark, sent + 1)

      {:error, _} ->
        {sent, state, in_flight}
    end
  end

  defp msg_tag(:await_reply), do: :await_reply
  defp msg_tag(:request_next), do: :request_next
  defp msg_tag(:done), do: :done
  defp msg_tag({tag, _}), do: tag
  defp msg_tag({tag, _, _}), do: tag

  defp must_reply_timeout(%{trusted: true}), do: :infinity
  defp must_reply_timeout(%{must_reply_timeout_ms: ms}) when is_integer(ms), do: ms

  defp must_reply_timeout(_data) do
    @must_reply_min_ms + :rand.uniform(@must_reply_max_ms - @must_reply_min_ms + 1) - 1
  end

  defp safe_send(mux, proto_id, payload) do
    Mux.send_payload(mux, proto_id, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end

  defp build_status(state, data) do
    %{state: state, in_flight: data.in_flight, last_tip: data.last_tip}
  end

  defp reply_if_present(nil, _reply), do: :ok
  defp reply_if_present(from, reply), do: :gen_statem.reply(from, reply)

  defp fail_waiters(queue, reason) do
    queue
    |> :queue.to_list()
    |> Enum.each(fn from -> :gen_statem.reply(from, {:error, reason}) end)
  end
end
