defmodule Network.Mux do
  use GenServer

  alias Network.Mux.{Framer, SDU}
  alias Network.Protocol.Handshake

  @default_connect_timeout_ms 10_000
  @default_handshake_timeout_ms 10_000
  @default_sdu_timeout_ms 30_000
  @default_inactivity_timeout_ms :infinity

  def start_link(opts) do
    {gen_opts, mux_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, mux_opts, gen_opts)
  end

  def negotiated(mux), do: GenServer.call(mux, :negotiated)

  def register(mux, protocol_id, pid \\ self(), opts \\ []) do
    GenServer.call(mux, {:register, protocol_id, pid, opts})
  end

  def set_max_msg_size(mux, protocol_id, max_size, opts \\ []) do
    role = Keyword.get(opts, :role, :initiator)
    GenServer.call(mux, {:set_max_msg_size, {protocol_id, role}, max_size})
  end

  def ack(mux, protocol_id, bytes, opts \\ []) when is_integer(bytes) and bytes >= 0 do
    role = Keyword.get(opts, :role, :initiator)
    GenServer.cast(mux, {:ack, {protocol_id, role}, bytes, opts})
  end

  def activate(mux), do: GenServer.call(mux, :activate)

  def send_payload(mux, protocol_id, payload) when is_binary(payload) do
    GenServer.call(mux, {:send_payload, protocol_id, :initiator, payload})
  end

  def send_payload(mux, protocol_id, local_role, payload, timeout_ms \\ 5_000)
      when local_role in [:initiator, :responder] and is_binary(payload) and
             ((is_integer(timeout_ms) and timeout_ms > 0) or timeout_ms == :infinity) do
    GenServer.call(mux, {:send_payload, protocol_id, local_role, payload}, timeout_ms)
  end

  def close(mux), do: GenServer.call(mux, :close)

  @impl true
  def init(opts) do
    protocol_family = Keyword.get(opts, :protocol_family, :n2n)

    default_sdu_timeout =
      case protocol_family do
        :n2c -> :infinity
        _ -> @default_sdu_timeout_ms
      end

    sdu_timeout = Keyword.get(opts, :sdu_timeout_ms, default_sdu_timeout)

    default_inactivity_timeout =
      case protocol_family do
        :n2c -> :infinity
        _ -> @default_inactivity_timeout_ms
      end

    inactivity_timeout = Keyword.get(opts, :inactivity_timeout_ms, default_inactivity_timeout)
    auto_activate = Keyword.get(opts, :auto_activate, false)

    case Keyword.get(opts, :socket) do
      nil ->
        init_outgoing(opts, protocol_family, sdu_timeout, inactivity_timeout, auto_activate)

      socket ->
        init_accepted(
          socket,
          opts,
          protocol_family,
          sdu_timeout,
          inactivity_timeout,
          auto_activate
        )
    end
  end

  defp init_outgoing(opts, protocol_family, sdu_timeout, inactivity_timeout, auto_activate) do
    host = Keyword.fetch!(opts, :host)
    port = Keyword.fetch!(opts, :port)
    connect_timeout = Keyword.get(opts, :connect_timeout_ms, @default_connect_timeout_ms)
    handshake_timeout = Keyword.get(opts, :handshake_timeout_ms, @default_handshake_timeout_ms)

    tcp_host = if is_binary(host), do: String.to_charlist(host), else: host
    tcp_opts = [:binary, active: false, packet: :raw, nodelay: true]

    with {:ok, socket} <- :gen_tcp.connect(tcp_host, port, tcp_opts, connect_timeout),
         {:ok, hs} <-
           Handshake.execute(socket,
             timeout_ms: handshake_timeout,
             network_magic: Keyword.get(opts, :network_magic, 1),
             versions: Keyword.get(opts, :versions, Handshake.supported_versions()),
             initiator_only: Keyword.get(opts, :initiator_only, true),
             peer_sharing: Keyword.get(opts, :peer_sharing, 0)
           ) do
      build_initial_state(
        socket,
        host,
        port,
        protocol_family,
        hs.version,
        hs.version_data,
        hs.trailing_tcp,
        hs.trailing_sdus,
        sdu_timeout,
        inactivity_timeout,
        auto_activate,
        nil
      )
    else
      {:error, reason} -> {:stop, reason}
    end
  end

  defp init_accepted(
         socket,
         opts,
         protocol_family,
         sdu_timeout,
         inactivity_timeout,
         auto_activate
       ) do
    hs = Keyword.get(opts, :handshake)
    host = Keyword.get(opts, :host, :peer)
    port = Keyword.get(opts, :port, 0)

    case hs do
      %{version: version, version_data: vd} = info ->
        build_initial_state(
          socket,
          host,
          port,
          protocol_family,
          version,
          vd,
          Map.get(info, :trailing_tcp, <<>>),
          Map.get(info, :trailing_sdus, []),
          sdu_timeout,
          inactivity_timeout,
          auto_activate,
          nil
        )

      nil ->
        pending_hs = %{
          role: Keyword.get(opts, :handshake_role, :responder),
          opts: opts
        }

        build_initial_state(
          socket,
          host,
          port,
          protocol_family,
          nil,
          nil,
          <<>>,
          [],
          sdu_timeout,
          inactivity_timeout,
          auto_activate,
          pending_hs
        )
    end
  end

  defp build_initial_state(
         socket,
         host,
         port,
         protocol_family,
         version,
         version_data,
         rx_buffer,
         pending_sdus,
         sdu_timeout,
         inactivity_timeout,
         auto_activate,
         pending_handshake
       ) do
    if protocol_family != :n2c do
      :inet.setopts(socket, send_timeout: 30_000, send_timeout_close: true)
    end

    state = %{
      socket: socket,
      host: host,
      port: port,
      protocol_family: protocol_family,
      version: version,
      version_data: version_data,
      pending_handshake: pending_handshake,
      sdu_timeout_ms: sdu_timeout,
      sdu_timer: nil,
      sdu_timer_id: nil,
      inactivity_timeout_ms: inactivity_timeout,
      inactivity_timer: nil,
      inactivity_timer_id: nil,
      rx_buffer: rx_buffer,
      pending_sdus: pending_sdus,
      active: false,
      eof_reason: nil,
      handlers: %{},
      handler_modes: %{},
      handler_raw: %{},
      awaiting_ack: MapSet.new(),
      monitors: %{},
      framers: %{},
      egress_queues: %{},
      egress_order: :queue.new(),
      egress_flushing: false
    }

    if auto_activate do
      case activate_state(state) do
        {:ok, next} -> {:ok, next}
        {:error, reason} -> {:stop, reason}
      end
    else
      {:ok, state}
    end
  end

  @impl true
  def handle_call(:negotiated, _from, state) do
    {:reply, {:ok, %{version: state.version, version_data: state.version_data}}, state}
  end

  def handle_call({:register, protocol_id, pid, opts}, _from, state) do
    role = Keyword.get(opts, :role, :initiator)

    if role in [:initiator, :responder] do
      case SDU.ingress_limit(protocol_id) do
        {:error, reason} ->
          {:reply, {:error, reason}, state}

        _limit ->
          key = {protocol_id, role}
          ref = Process.monitor(pid)
          framer = Map.get_lazy(state.framers, key, fn -> Framer.new(protocol_id, opts) end)

          framer =
            case Keyword.get(opts, :max_msg_size) do
              nil -> framer
              max_sz -> Framer.set_max_msg_size(framer, max_sz)
            end

          mode = if Keyword.get(opts, :one_by_one, false), do: :one, else: :all
          raw = Keyword.get(opts, :raw, false) == true

          next = %{
            state
            | handlers: Map.put(state.handlers, key, pid),
              handler_modes: Map.put(state.handler_modes, key, mode),
              handler_raw: Map.put(state.handler_raw, key, raw),
              monitors: Map.put(state.monitors, ref, key),
              framers: Map.put(state.framers, key, framer)
          }

          {:reply, :ok, next}
      end
    else
      {:reply, {:error, {:invalid_role, role}}, state}
    end
  end

  def handle_call({:set_max_msg_size, key, max_size}, _from, state) do
    case Map.get(state.framers, key) do
      nil ->
        {:reply, {:error, :not_registered}, state}

      framer ->
        next = %{
          state
          | framers: Map.put(state.framers, key, Framer.set_max_msg_size(framer, max_size))
        }

        {:reply, :ok, next}
    end
  end

  def handle_call(:activate, _from, state) do
    case activate_state(state) do
      {:ok, next} ->
        {:reply, :ok, next}

      {:error, reason} ->
        notify_closed(state, reason)
        {:stop, reason, {:error, reason}, state}
    end
  end

  def handle_call(
        {:send_payload, _protocol_id, _role, _payload},
        _from,
        %{eof_reason: reason} = state
      )
      when not is_nil(reason) do
    {:reply, {:error, reason}, state}
  end

  def handle_call({:send_payload, protocol_id, local_role, payload}, from, state) do
    case SDU.encode_chunks(protocol_id, local_role, payload) do
      {:ok, [single_frame]} ->
        if :queue.is_empty(state.egress_order) do
          case :gen_tcp.send(state.socket, single_frame) do
            :ok ->
              {:reply, :ok, maybe_reset_inactivity_timer_on_send(state)}

            {:error, reason} ->
              notify_closed(state, reason)
              {:stop, {:send_error, reason}, {:error, reason}, fail_pending_egress(state, reason)}
          end
        else
          {:noreply, enqueue_egress(state, {protocol_id, local_role}, [single_frame], from)}
        end

      {:ok, frames} ->
        {:noreply, enqueue_egress(state, {protocol_id, local_role}, frames, from)}

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  def handle_call(:close, _from, state) do
    next = fail_pending_egress(state, :closed)
    :gen_tcp.close(next.socket)
    notify_closed(next, :closed)
    {:stop, :normal, :ok, next}
  end

  @impl true
  def handle_cast({:ack, key, bytes, opts}, state) do
    case Map.get(state.framers, key) do
      nil ->
        {:noreply, state}

      framer ->
        framer = Framer.ack(framer, bytes)

        framer =
          case Keyword.get(opts, :max_msg_size) do
            nil -> framer
            max_sz -> Framer.set_max_msg_size(framer, max_sz)
          end

        next = %{
          state
          | framers: Map.put(state.framers, key, framer),
            awaiting_ack: MapSet.delete(state.awaiting_ack, key)
        }

        case maybe_drain_one_by_one(next, key) do
          {:ok, drained} ->
            if drained.eof_reason != nil and
                 (all_one_by_one_drained?(drained) or MapSet.size(drained.awaiting_ack) == 0) do
              notify_closed(drained, drained.eof_reason)
              {:stop, {:shutdown, drained.eof_reason}, drained}
            else
              {:noreply, drained}
            end

          {:error, reason} ->
            notify_closed(next, reason)
            {:stop, reason, next}
        end
    end
  end

  @impl true
  def handle_info({:tcp, socket, data}, %{socket: socket} = state) do
    combined = state.rx_buffer <> data

    case SDU.decode_stream(combined) do
      {:ok, sdus, rest} ->
        state =
          state
          |> update_sdu_timer(sdus, rest)
          |> maybe_reset_inactivity_timer(sdus)

        case dispatch_sdus(sdus, %{state | rx_buffer: rest}) do
          {:ok, next} ->
            case :inet.setopts(socket, active: :once) do
              :ok ->
                {:noreply, next}

              {:error, reason} ->
                notify_closed(next, reason)
                {:stop, {:tcp_error, reason}, next}
            end

          {:error, reason} ->
            notify_closed(state, reason)
            {:stop, reason, state}
        end

      {:error, reason} ->
        notify_closed(state, reason)
        {:stop, reason, state}
    end
  end

  def handle_info({:tcp_closed, socket}, %{socket: socket} = state) do
    if all_one_by_one_drained?(state) or MapSet.size(state.awaiting_ack) == 0 do
      next = fail_pending_egress(state, :tcp_closed)
      notify_closed(next, :tcp_closed)
      {:stop, {:shutdown, :tcp_closed}, next}
    else
      Process.send_after(self(), :eof_drain_timeout, 5_000)
      {:noreply, %{state | eof_reason: :tcp_closed}}
    end
  end

  def handle_info(:eof_drain_timeout, %{eof_reason: reason} = state) when not is_nil(reason) do
    next = fail_pending_egress(state, reason)
    notify_closed(next, reason)
    {:stop, {:shutdown, reason}, next}
  end

  def handle_info(:eof_drain_timeout, state), do: {:noreply, state}

  def handle_info({:tcp_error, socket, reason}, %{socket: socket} = state) do
    next = fail_pending_egress(state, reason)
    notify_closed(next, reason)
    {:stop, {:shutdown, {:tcp_error, reason}}, next}
  end

  def handle_info({:sdu_timeout, timer_id}, %{sdu_timer_id: timer_id} = state)
      when not is_nil(timer_id) do
    next = fail_pending_egress(state, :sdu_timeout)
    notify_closed(next, :sdu_timeout)
    {:stop, {:shutdown, :sdu_timeout}, next}
  end

  def handle_info({:sdu_timeout, _stale_id}, state), do: {:noreply, state}

  def handle_info(:sdu_timeout, state) do
    next = fail_pending_egress(state, :sdu_timeout)
    notify_closed(next, :sdu_timeout)
    {:stop, {:shutdown, :sdu_timeout}, next}
  end

  def handle_info({:inactivity_timeout, timer_id}, %{inactivity_timer_id: timer_id} = state)
      when not is_nil(timer_id) do
    next = fail_pending_egress(state, :inactivity_timeout)
    notify_closed(next, :inactivity_timeout)
    {:stop, {:shutdown, :inactivity_timeout}, next}
  end

  def handle_info({:inactivity_timeout, _stale_id}, state), do: {:noreply, state}

  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    case Map.pop(state.monitors, ref) do
      {nil, _} ->
        {:noreply, state}

      {key, monitors} ->
        {:noreply,
         %{
           state
           | monitors: monitors,
             handlers: Map.delete(state.handlers, key),
             handler_modes: Map.delete(state.handler_modes, key),
             handler_raw: Map.delete(state.handler_raw, key),
             awaiting_ack: MapSet.delete(state.awaiting_ack, key)
         }}
    end
  end

  def handle_info(:flush_egress, state) do
    case :queue.out(state.egress_order) do
      {:empty, _empty_order} ->
        {:noreply, %{state | egress_flushing: false}}

      {{:value, key}, rest_order} ->
        case Map.get(state.egress_queues, key) do
          nil ->
            next = %{state | egress_order: rest_order}
            maybe_schedule_flush(next)

          proto_q ->
            case :queue.out(proto_q) do
              {:empty, _} ->
                next = %{
                  state
                  | egress_queues: Map.delete(state.egress_queues, key),
                    egress_order: rest_order
                }

                maybe_schedule_flush(next)

              {{:value, {frame, maybe_from}}, rest_proto_q} ->
                case :gen_tcp.send(state.socket, frame) do
                  :ok ->
                    if maybe_from != nil do
                      GenServer.reply(maybe_from, :ok)
                    end

                    {next_queues, next_order} =
                      if :queue.is_empty(rest_proto_q) do
                        {Map.delete(state.egress_queues, key), rest_order}
                      else
                        {Map.put(state.egress_queues, key, rest_proto_q),
                         :queue.in(key, rest_order)}
                      end

                    next =
                      %{state | egress_queues: next_queues, egress_order: next_order}
                      |> maybe_reset_inactivity_timer_on_send()

                    maybe_schedule_flush(next)

                  {:error, reason} ->
                    if maybe_from != nil do
                      GenServer.reply(maybe_from, {:error, reason})
                    end

                    cleared =
                      fail_pending_egress(
                        %{
                          state
                          | egress_queues: Map.put(state.egress_queues, key, rest_proto_q),
                            egress_order: rest_order,
                            egress_flushing: false
                        },
                        reason
                      )

                    notify_closed(cleared, reason)
                    {:stop, {:send_error, reason}, cleared}
                end
            end
        end
    end
  end

  @impl true
  def terminate(_reason, state) do
    cancel_sdu_timer(state)
    cancel_inactivity_timer(state)
    _ = fail_pending_egress(state, :terminated)
    if state.socket, do: :gen_tcp.close(state.socket)
    :ok
  end

  defp activate_state(%{active: true} = state), do: {:ok, state}

  defp activate_state(%{pending_handshake: %{role: :responder, opts: opts}} = state) do
    hs_mod = Keyword.get(opts, :handshake_mod, Handshake)

    hs_opts =
      case Keyword.fetch(opts, :handshake_timeout_ms) do
        {:ok, timeout_ms} ->
          Keyword.put(opts, :timeout_ms, timeout_ms)

        :error ->
          Keyword.put_new(opts, :timeout_ms, hs_mod.default_timeout_ms())
      end

    case hs_mod.accept(state.socket, hs_opts) do
      {:ok, hs} ->
        next = %{
          state
          | pending_handshake: nil,
            version: hs.version,
            version_data: hs.version_data,
            rx_buffer: hs.trailing_tcp,
            pending_sdus: hs.trailing_sdus
        }

        activate_state(next)

      {:query_reply, _info} ->
        {:error, {:shutdown, :query_reply}}

      {:error, reason} ->
        {:error, {:shutdown, reason}}
    end
  end

  defp activate_state(%{pending_handshake: %{role: :none}} = state) do
    activate_state(%{state | pending_handshake: nil})
  end

  defp activate_state(state) do
    with {:ok, next} <- dispatch_sdus(state.pending_sdus, %{state | pending_sdus: []}),
         {:ok, next} <- process_initial_rx_buffer(next),
         :ok <- :inet.setopts(next.socket, active: :once) do
      next =
        next
        |> update_sdu_timer([:reset], next.rx_buffer)
        |> arm_inactivity_timer()

      {:ok, %{next | active: true}}
    end
  end

  defp process_initial_rx_buffer(%{rx_buffer: <<>>} = state), do: {:ok, state}

  defp process_initial_rx_buffer(state) do
    case SDU.decode_stream(state.rx_buffer) do
      {:ok, sdus, rest} -> dispatch_sdus(sdus, %{state | rx_buffer: rest})
      {:error, reason} -> {:error, reason}
    end
  end

  defp dispatch_sdus([], state), do: {:ok, state}

  defp dispatch_sdus(
         [%SDU{mode: remote_mode, protocol_id: proto_id, payload: payload} | rest],
         state
       ) do
    local_role =
      case remote_mode do
        :responder -> :initiator
        :initiator -> :responder
      end

    key = {proto_id, local_role}

    case Map.get(state.handlers, key) do
      nil ->
        {:error, {:unknown_mini_protocol, proto_id}}

      pid ->
        framer = Map.fetch!(state.framers, key)
        mode = Map.get(state.handler_modes, key, :all)

        if mode == :one and MapSet.member?(state.awaiting_ack, key) do
          buffer_only(framer, payload, proto_id, key, rest, state)
        else
          case Framer.push(framer, payload, mode) do
            {:ok, msgs, next_framer} ->
              next = %{state | framers: Map.put(state.framers, key, next_framer)}
              next = deliver_messages(next, key, proto_id, pid, mode, msgs)
              dispatch_sdus(rest, next)

            {:error, reason} ->
              {:error, reason}
          end
        end
    end
  end

  defp buffer_only(framer, payload, proto_id, key, rest, state) do
    combined =
      case framer.buffer do
        <<>> -> payload
        prev -> prev <> payload
      end

    buf_size = byte_size(combined)

    buf_limit =
      if framer.max_msg_size >= 1_048_576 do
        framer.ingress_limit
      else
        min(framer.ingress_limit, max(framer.max_msg_size, 65_536) * 2)
      end

    total = buf_size + framer.unacked_bytes

    cond do
      buf_size > buf_limit ->
        {:error, {:ingress_limit_exceeded, proto_id, buf_size, buf_limit}}

      total > framer.ingress_limit ->
        {:error, {:ingress_limit_exceeded, proto_id, total, framer.ingress_limit}}

      true ->
        next = %{state | framers: Map.put(state.framers, key, %{framer | buffer: combined})}
        dispatch_sdus(rest, next)
    end
  end

  defp maybe_drain_one_by_one(state, {proto_id, _role} = key) do
    mode = Map.get(state.handler_modes, key, :all)
    pid = Map.get(state.handlers, key)

    if mode == :one and is_pid(pid) and not MapSet.member?(state.awaiting_ack, key) do
      framer = Map.fetch!(state.framers, key)

      case Framer.pop_next(framer) do
        {:ok, nil, next_framer} ->
          {:ok, %{state | framers: Map.put(state.framers, key, next_framer)}}

        {:ok, msg, next_framer} ->
          next = %{state | framers: Map.put(state.framers, key, next_framer)}
          {:ok, deliver_messages(next, key, proto_id, pid, :one, [msg])}

        {:error, reason} ->
          {:error, reason}
      end
    else
      {:ok, state}
    end
  end

  defp deliver_messages(state, _key, _proto_id, _pid, _mode, []), do: state

  defp deliver_messages(state, key, proto_id, pid, :one, [msg]) do
    send(pid, outbound_msg(state, key, proto_id, msg))
    %{state | awaiting_ack: MapSet.put(state.awaiting_ack, key)}
  end

  defp deliver_messages(state, key, proto_id, pid, :all, msgs) do
    Enum.each(msgs, fn msg -> send(pid, outbound_msg(state, key, proto_id, msg)) end)
    state
  end

  defp outbound_msg(state, key, proto_id, msg) do
    if Map.get(state.handler_raw, key, false) do
      {:mux_raw, proto_id, msg}
    else
      {:mux_msg, proto_id, msg}
    end
  end

  defp maybe_reset_inactivity_timer(state, []), do: state

  defp maybe_reset_inactivity_timer(state, [_ | _]) do
    state |> cancel_inactivity_timer() |> arm_inactivity_timer()
  end

  defp maybe_reset_inactivity_timer_on_send(%{inactivity_timeout_ms: :infinity} = state),
    do: state

  defp maybe_reset_inactivity_timer_on_send(%{pending_handshake: pending} = state)
       when not is_nil(pending),
       do: state

  defp maybe_reset_inactivity_timer_on_send(state) do
    state |> cancel_inactivity_timer() |> arm_inactivity_timer()
  end

  defp arm_inactivity_timer(%{inactivity_timeout_ms: :infinity} = state), do: state

  defp arm_inactivity_timer(state) do
    id = make_ref()
    ref = Process.send_after(self(), {:inactivity_timeout, id}, state.inactivity_timeout_ms)
    %{state | inactivity_timer: ref, inactivity_timer_id: id}
  end

  defp cancel_inactivity_timer(%{inactivity_timer: nil} = state), do: state

  defp cancel_inactivity_timer(%{inactivity_timer: ref} = state) do
    Process.cancel_timer(ref)
    %{state | inactivity_timer: nil, inactivity_timer_id: nil}
  end

  defp update_sdu_timer(%{sdu_timeout_ms: :infinity} = state, _sdus, _rest), do: state

  defp update_sdu_timer(state, _sdus, <<>>) do
    cancel_sdu_timer(state)
  end

  defp update_sdu_timer(%{sdu_timer: nil} = state, _sdus, _nonempty_rest) do
    arm_sdu_timer(state)
  end

  defp update_sdu_timer(state, [], _nonempty_rest) do
    state
  end

  defp update_sdu_timer(state, [_ | _], _nonempty_rest) do
    state |> cancel_sdu_timer() |> arm_sdu_timer()
  end

  defp arm_sdu_timer(%{sdu_timeout_ms: :infinity} = state), do: state

  defp arm_sdu_timer(state) do
    id = make_ref()
    ref = Process.send_after(self(), {:sdu_timeout, id}, state.sdu_timeout_ms)
    %{state | sdu_timer: ref, sdu_timer_id: id}
  end

  defp cancel_sdu_timer(%{sdu_timer: nil} = state), do: state

  defp cancel_sdu_timer(%{sdu_timer: ref} = state) do
    Process.cancel_timer(ref)
    %{state | sdu_timer: nil, sdu_timer_id: nil}
  end

  defp all_one_by_one_drained?(state) do
    Enum.all?(state.handler_modes, fn
      {key, :one} ->
        case Map.get(state.framers, key) do
          nil -> true
          framer -> Framer.buffered_bytes(framer) == 0
        end

      _ ->
        true
    end)
  end

  defp notify_closed(state, reason) do
    Enum.each(state.handlers, fn {{proto_id, _role}, pid} ->
      send(pid, {:mux_closed, proto_id, reason})
    end)
  end

  defp enqueue_egress(state, key, frames, from) do
    tagged = tag_egress_frames(frames, from)
    existing_q = Map.get(state.egress_queues, key, :queue.new())
    already_queued? = Map.has_key?(state.egress_queues, key)

    next_q = Enum.reduce(tagged, existing_q, fn entry, q -> :queue.in(entry, q) end)
    next_queues = Map.put(state.egress_queues, key, next_q)

    next_order =
      if already_queued?,
        do: state.egress_order,
        else: :queue.in(key, state.egress_order)

    next = %{state | egress_queues: next_queues, egress_order: next_order}

    if next.egress_flushing do
      next
    else
      send(self(), :flush_egress)
      %{next | egress_flushing: true}
    end
  end

  defp tag_egress_frames([last], from), do: [{last, from}]
  defp tag_egress_frames([head | tail], from), do: [{head, nil} | tag_egress_frames(tail, from)]

  defp maybe_schedule_flush(state) do
    if :queue.is_empty(state.egress_order) do
      {:noreply, %{state | egress_flushing: false}}
    else
      send(self(), :flush_egress)
      {:noreply, %{state | egress_flushing: true}}
    end
  end

  defp fail_pending_egress(state, reason) do
    Enum.each(state.egress_queues, fn {_key, proto_q} ->
      proto_q
      |> :queue.to_list()
      |> Enum.each(fn
        {_frame, nil} -> :ok
        {_frame, from} -> GenServer.reply(from, {:error, reason})
      end)
    end)

    %{state | egress_queues: %{}, egress_order: :queue.new(), egress_flushing: false}
  end

  @impl true
  def format_status(%{state: state} = status) when is_map(state) do
    redacted = %{
      state
      | rx_buffer: {:redacted, byte_size(state.rx_buffer)},
        framers: {:redacted, map_size(state.framers)},
        pending_sdus: {:redacted, length(state.pending_sdus)}
    }

    %{status | state: redacted}
  end

  def format_status(status), do: status
end
