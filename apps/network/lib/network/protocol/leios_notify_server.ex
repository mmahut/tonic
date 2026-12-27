defmodule Network.Protocol.LeiosNotifyServer do
  @behaviour :gen_statem

  alias Network.{Mux, Point}
  alias Network.Protocol.LeiosNotify

  @protocol_id 18
  @max_msg_size 65_535
  @max_queue_size 128
  @max_tracked_announcements 256
  @max_tracked_votes 4_096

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
           max_nodes: 4_096,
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
          announced_rbs: MapSet.new(),
          announced_rb_order: :queue.new(),
          announced_ebs: MapSet.new(),
          announced_eb_order: :queue.new(),
          sent_votes: MapSet.new(),
          sent_vote_order: :queue.new(),
          sent_block_offers: MapSet.new(),
          sent_block_offer_order: :queue.new(),
          sent_txs_offers: MapSet.new(),
          sent_txs_offer_order: :queue.new(),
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
    case prepare_and_send_event(event, data) do
      {:ok, updated_data} ->
        ack_if_pending(updated_data)
        {:next_state, :ln_idle, %{updated_data | awaiting_ack_bytes: nil}}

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

  def ln_done(:info, {:DOWN, ref, :process, _pid, _reason}, %{provider_ref: ref} = data) do
    {:keep_state, %{data | provider_ref: nil}}
  end

  def ln_done(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_done_wire(raw, data)
  end

  def ln_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_done_wire(ann.raw, data)
  end

  defp handle_done_wire(raw, data) do
    raw_size = byte_size(raw)

    with {:ok, ann} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth(), max_nodes: 4_096),
         {:ok, msg} <- LeiosNotify.decode_message(ann) do
      case msg do
        :request_next ->
          {:next_state, :ln_idle, reset_session(data),
           [{:next_event, :info, {:mux_raw, @protocol_id, raw}}]}

        _ ->
          ack_wire(data, raw_size)
          {:stop, {:shutdown, {:agency_violation, :ln_done, raw}}, data}
      end
    else
      _ ->
        ack_wire(data, raw_size)
        {:stop, {:shutdown, {:agency_violation, :ln_done, raw}}, data}
    end
  end

  defp handle_idle_wire(raw, data) do
    raw_size = byte_size(raw)

    with {:ok, ann} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth(), max_nodes: 4_096),
         {:ok, msg} <- LeiosNotify.decode_message(ann) do
      case msg do
        :request_next ->
          serve_queued_or_await(raw_size, data)

        :quit ->
          ack_wire(data, raw_size)
          _ = safe_send(data.mux, LeiosNotify.encode_done())
          {:next_state, :ln_done, reset_session(data)}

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

        case prepare_and_send_event(event, next_data) do
          {:ok, updated_data} ->
            ack_wire(updated_data, raw_size)
            {:keep_state, updated_data}

          :ignored ->
            serve_queued_or_await(raw_size, next_data)

          {:error, reason} ->
            ack_wire(next_data, raw_size)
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

  defp prepare_and_send_event({:block_announcement, wrapped_header}, data) do
    {rb_hash, eb_hash} = extract_announcement_hashes(wrapped_header)

    if rb_hash == nil or MapSet.member?(data.announced_rbs, rb_hash) do
      :ignored
    else
      payload = LeiosNotify.encode_block_announcement(wrapped_header)

      case safe_send(data.mux, payload) do
        :ok ->
          {rbs, rb_q} =
            put_bounded(
              data.announced_rbs,
              data.announced_rb_order,
              rb_hash,
              @max_tracked_announcements
            )

          {ebs, eb_q} =
            if eb_hash != nil do
              put_bounded(
                data.announced_ebs,
                data.announced_eb_order,
                eb_hash,
                @max_tracked_announcements
              )
            else
              {data.announced_ebs, data.announced_eb_order}
            end

          {:ok,
           %{
             data
             | announced_rbs: rbs,
               announced_rb_order: rb_q,
               announced_ebs: ebs,
               announced_eb_order: eb_q
           }}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp prepare_and_send_event({:votes, votes}, data) when is_list(votes) and votes != [] do
    {filtered_rev, _seen} =
      Enum.reduce(votes, {[], MapSet.new()}, fn vote, {acc, batch_seen} ->
        case vote_key(vote) do
          {rb_hash, _voter_id} = key ->
            if MapSet.member?(data.announced_rbs, rb_hash) and
                 not MapSet.member?(data.sent_votes, key) and
                 not MapSet.member?(batch_seen, key) do
              {[vote | acc], MapSet.put(batch_seen, key)}
            else
              {acc, batch_seen}
            end

          nil ->
            {acc, batch_seen}
        end
      end)

    filtered = Enum.reverse(filtered_rev)

    if filtered == [] do
      :ignored
    else
      case safe_send(data.mux, LeiosNotify.encode_votes(filtered)) do
        :ok ->
          {sent_votes, sent_vote_order} =
            Enum.reduce(filtered, {data.sent_votes, data.sent_vote_order}, fn vote, {set, q} ->
              put_bounded(set, q, vote_key(vote), @max_tracked_votes)
            end)

          {:ok, %{data | sent_votes: sent_votes, sent_vote_order: sent_vote_order}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp prepare_and_send_event({:block_offer, {_slot, eb_hash} = point, size}, data) do
    if not MapSet.member?(data.announced_ebs, eb_hash) or
         MapSet.member?(data.sent_block_offers, eb_hash) do
      :ignored
    else
      case safe_send(data.mux, LeiosNotify.encode_block_offer(point, size)) do
        :ok ->
          {offers, offer_q} =
            put_bounded(
              data.sent_block_offers,
              data.sent_block_offer_order,
              eb_hash,
              @max_tracked_announcements
            )

          {:ok, %{data | sent_block_offers: offers, sent_block_offer_order: offer_q}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp prepare_and_send_event({:block_txs_offer, {_slot, eb_hash} = point}, data) do
    if not MapSet.member?(data.announced_ebs, eb_hash) or
         MapSet.member?(data.sent_txs_offers, eb_hash) do
      :ignored
    else
      case safe_send(data.mux, LeiosNotify.encode_block_txs_offer(point)) do
        :ok ->
          {offers, offer_q} =
            put_bounded(
              data.sent_txs_offers,
              data.sent_txs_offer_order,
              eb_hash,
              @max_tracked_announcements
            )

          {:ok, %{data | sent_txs_offers: offers, sent_txs_offer_order: offer_q}}

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp prepare_and_send_event(:canceled, data) do
    case safe_send(data.mux, LeiosNotify.encode_canceled()) do
      :ok -> {:ok, data}
      {:error, reason} -> {:error, reason}
    end
  end

  defp prepare_and_send_event(_event, _data), do: :ignored

  defp extract_announcement_hashes(wrapped_header) when is_map(wrapped_header) do
    rb_hash =
      case Map.get(wrapped_header, :hash) do
        h when is_binary(h) and byte_size(h) == 32 ->
          h

        _ ->
          encoded = wrapped_header |> Point.encode_wrapped_header() |> Cbor.encode()

          with {:ok, ann} <-
                 Cbor.decode(encoded, max_depth: Cbor.block_max_depth(), max_nodes: 4_096),
               {:ok, %{hash: h}} when is_binary(h) and byte_size(h) == 32 <-
                 Point.decode_wrapped_header(ann) do
            h
          else
            _ -> nil
          end
      end

    eb_hash =
      case Map.get(wrapped_header, :eb_hash) do
        h when is_binary(h) and byte_size(h) == 32 -> h
        _ -> nil
      end

    {rb_hash, eb_hash}
  rescue
    _ -> {nil, nil}
  end

  defp extract_announcement_hashes(_), do: {nil, nil}

  defp vote_key(%{rb_hash: rb_hash, voter_id: voter_id}), do: {rb_hash, voter_id}
  defp vote_key({rb_hash, voter_id, _sig}), do: {rb_hash, voter_id}
  defp vote_key(_), do: nil

  defp put_bounded(set, queue, item, limit) do
    if MapSet.member?(set, item) do
      {set, queue}
    else
      set2 = MapSet.put(set, item)
      queue2 = :queue.in(item, queue)

      if MapSet.size(set2) > limit do
        {{:value, oldest}, queue3} = :queue.out(queue2)
        {MapSet.delete(set2, oldest), queue3}
      else
        {set2, queue2}
      end
    end
  end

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

  defp reset_session(data) do
    %{
      data
      | awaiting_ack_bytes: nil,
        announced_rbs: MapSet.new(),
        announced_rb_order: :queue.new(),
        announced_ebs: MapSet.new(),
        announced_eb_order: :queue.new(),
        sent_votes: MapSet.new(),
        sent_vote_order: :queue.new(),
        sent_block_offers: MapSet.new(),
        sent_block_offer_order: :queue.new(),
        sent_txs_offers: MapSet.new(),
        sent_txs_offer_order: :queue.new(),
        queue: :queue.new(),
        queue_len: 0
    }
  end
end
