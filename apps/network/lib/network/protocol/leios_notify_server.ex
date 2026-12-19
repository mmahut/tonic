defmodule Network.Protocol.LeiosNotifyServer do
  @behaviour :gen_statem

  alias Network.Mux
  alias Network.Protocol.LeiosNotify

  @protocol_id 18
  @max_msg_size 65_535
  @max_queue_size 128

  def protocol_id, do: @protocol_id
  def max_msg_size, do: @max_msg_size

  def transition(:ln_idle, {:recv, :request_next}), do: {:ok, :ln_busy}
  def transition(:ln_idle, {:recv, :quit}), do: {:ok, :ln_done}
  def transition(:ln_busy, {:send, :block_announcement}), do: {:ok, :ln_idle}
  def transition(:ln_busy, {:send, :block_offer}), do: {:ok, :ln_idle}
  def transition(:ln_busy, {:send, :block_txs_offer}), do: {:ok, :ln_idle}
  def transition(:ln_busy, {:send, :votes}), do: {:ok, :ln_idle}
  def transition(:ln_busy, {:send, :canceled}), do: {:ok, :ln_idle}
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
    provider = Keyword.get(opts, :provider)
    max_msg_size = Keyword.get(opts, :max_msg_size, @max_msg_size)

    case Mux.register(mux, @protocol_id, self(),
           role: :responder,
           max_msg_size: max_msg_size,
           max_depth: Cbor.block_max_depth(),
           raw: true,
           one_by_one: true
         ) do
      :ok ->
        provider_ref = subscribe_provider(provider)

        data = %{
          mux: mux,
          provider: provider,
          provider_ref: provider_ref,
          max_msg_size: max_msg_size,
          awaiting_ack_bytes: nil,
          queue: :queue.new(),
          queue_len: 0
        }

        {:ok, :ln_idle, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl :gen_statem
  def terminate(_reason, _state, data) do
    unsubscribe_provider(data.provider)
    :ok
  catch
    _, _ -> :ok
  end

  def ln_idle(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_idle_wire(raw, data)
  end

  def ln_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_idle_wire(ann.raw, data)
  end

  def ln_idle(:info, {:leios_event, event}, data) do
    {:keep_state, enqueue_event(data, event)}
  end

  def ln_idle(:info, {:DOWN, ref, :process, _pid, _reason}, %{provider_ref: ref} = data) do
    {:keep_state, %{data | provider_ref: nil}}
  end

  def ln_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def ln_busy(:info, {:leios_event, event}, data) do
    case send_event(event, data.mux) do
      :ok ->
        ack_if_pending(data)
        {:next_state, :ln_idle, %{data | awaiting_ack_bytes: nil}}

      :ignored ->
        {:keep_state, data}

      {:error, reason} ->
        ack_if_pending(data)
        {:stop, {:shutdown, reason}, %{data | awaiting_ack_bytes: nil}}
    end
  end

  def ln_busy(:info, {:mux_raw, @protocol_id, raw}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(raw),
      role: :responder,
      max_msg_size: data.max_msg_size
    )

    {:stop, {:shutdown, {:agency_violation, :ln_busy, raw}}, data}
  end

  def ln_busy(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw),
      role: :responder,
      max_msg_size: data.max_msg_size
    )

    {:stop, {:shutdown, {:agency_violation, :ln_busy, ann.raw}}, data}
  end

  def ln_busy(:info, {:DOWN, ref, :process, _pid, _reason}, %{provider_ref: ref} = data) do
    {:keep_state, %{data | provider_ref: nil}}
  end

  def ln_busy(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def ln_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def ln_done(:info, {:leios_event, _event}, data) do
    {:keep_state, data}
  end

  defp handle_idle_wire(raw, data) do
    raw_size = byte_size(raw)

    with {:ok, ann} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth()),
         {:ok, msg} <- LeiosNotify.decode_message(ann) do
      case msg do
        :request_next ->
          serve_queued_or_await(raw_size, data)

        :quit ->
          ack_wire(data, raw_size)
          _ = safe_send(data.mux, LeiosNotify.encode_done())
          {:stop, :normal, data}

        other ->
          ack_wire(data, raw_size)
          {:stop, {:shutdown, {:unexpected_leios_notify_client_msg, other}}, data}
      end
    else
      {:error, reason} ->
        ack_wire(data, raw_size)
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp serve_queued_or_await(raw_size, data) do
    case :queue.out(data.queue) do
      {{:value, event}, q2} ->
        next_data = %{data | queue: q2, queue_len: data.queue_len - 1}

        case send_event(event, data.mux) do
          :ok ->
            ack_wire(data, raw_size)
            {:keep_state, next_data}

          :ignored ->
            serve_queued_or_await(raw_size, next_data)

          {:error, reason} ->
            ack_wire(data, raw_size)
            {:stop, {:shutdown, reason}, next_data}
        end

      {:empty, _} ->
        {:next_state, :ln_busy, %{data | awaiting_ack_bytes: raw_size}}
    end
  end

  defp ack_if_pending(%{awaiting_ack_bytes: nil}), do: :ok
  defp ack_if_pending(%{awaiting_ack_bytes: bytes} = data), do: ack_wire(data, bytes)

  defp ack_wire(data, bytes) do
    Mux.ack(data.mux, @protocol_id, bytes,
      role: :responder,
      max_msg_size: data.max_msg_size
    )
  end

  defp enqueue_event(data, event) do
    q = :queue.in(event, data.queue)
    len = data.queue_len + 1

    if len > @max_queue_size do
      {{:value, _dropped}, q2} = :queue.out(q)
      %{data | queue: q2, queue_len: @max_queue_size}
    else
      %{data | queue: q, queue_len: len}
    end
  end

  defp send_event(event, mux) do
    case encode_event(event) do
      {:ok, payload} -> safe_send(mux, payload)
      :ignore -> :ignored
    end
  end

  defp encode_event({:block_announcement, wrapped_header}) do
    {:ok, LeiosNotify.encode_block_announcement(wrapped_header)}
  end

  defp encode_event({:block_offer, point, size}) do
    {:ok, LeiosNotify.encode_block_offer(point, size)}
  end

  defp encode_event({:block_txs_offer, point}) do
    {:ok, LeiosNotify.encode_block_txs_offer(point)}
  end

  defp encode_event({:votes, votes}) when is_list(votes) and votes != [] do
    {:ok, LeiosNotify.encode_votes(votes)}
  end

  defp encode_event(:canceled), do: {:ok, LeiosNotify.encode_canceled()}
  defp encode_event(_), do: :ignore

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end

  defp subscribe_provider({mod, arg}) when is_atom(mod) do
    :ok = mod.subscribe(arg, self())
    monitor_provider(arg)
  catch
    _, _ -> nil
  end

  defp subscribe_provider(_), do: nil

  defp unsubscribe_provider({mod, arg}) when is_atom(mod) do
    mod.unsubscribe(arg, self())
  catch
    _, _ -> :ok
  end

  defp unsubscribe_provider(_), do: :ok

  defp monitor_provider(pid) when is_pid(pid), do: Process.monitor(pid)

  defp monitor_provider(name) when is_atom(name) do
    case Process.whereis(name) do
      nil -> nil
      pid -> Process.monitor(pid)
    end
  end

  defp monitor_provider({:via, Registry, {reg, key}}) do
    case Registry.lookup(reg, key) do
      [{pid, _} | _] -> Process.monitor(pid)
      [] -> nil
    end
  end

  defp monitor_provider(_), do: nil
end
