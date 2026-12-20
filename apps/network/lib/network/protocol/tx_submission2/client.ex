defmodule Network.Protocol.TxSubmission2.Client do
  @behaviour :gen_statem

  alias Network.Mux
  alias Network.Protocol.TxSubmission2

  @protocol_id TxSubmission2.protocol_id()
  @small_msg_limit TxSubmission2.small_msg_limit()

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

  def stop(pid, timeout \\ 5_000), do: :gen_statem.call(pid, :stop, timeout)

  @impl :gen_statem
  def callback_mode, do: :state_functions

  @impl :gen_statem
  def init(opts) do
    mux = Keyword.fetch!(opts, :mux)
    {provider_mod, provider_arg} = Keyword.fetch!(opts, :provider)
    max_unacked = Keyword.get(opts, :max_unacked, TxSubmission2.max_unacked_v1())

    case Mux.register(mux, @protocol_id, self(),
           role: :initiator,
           max_msg_size: @small_msg_limit,
           max_depth: 32,
           max_nodes: 4_096
         ) do
      :ok ->
        :ok = provider_mod.subscribe(provider_arg, self())

        data = %{
          mux: mux,
          provider_mod: provider_mod,
          provider_arg: provider_arg,
          max_unacked: max_unacked,
          last_ticket: 0,
          unacked: [],
          requested_ids: MapSet.new(),
          blocking_req: nil,
          stop_requested: false,
          stop_from: nil
        }

        {:ok, :st_init, data, [{:next_event, :internal, :send_init}]}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl :gen_statem
  def terminate(_reason, _state, data) do
    data.provider_mod.unsubscribe(data.provider_arg, self())
    :ok
  catch
    _, _ -> :ok
  end

  def st_init(:internal, :send_init, data) do
    with {:ok, :st_idle} <- TxSubmission2.transition(:st_init, :init),
         :ok <- safe_send(data.mux, TxSubmission2.encode_init()) do
      {:next_state, :st_idle, data}
    else
      {:error, reason} -> {:stop, {:shutdown, reason}, data}
    end
  end

  def st_init({:call, from}, :stop, data) do
    {:keep_state, %{data | stop_requested: true, stop_from: from}}
  end

  def st_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :initiator)

    with {:ok, msg} <- TxSubmission2.decode_message(ann),
         {:ok, next_state} <- TxSubmission2.transition(:st_idle, msg) do
      handle_idle_msg(msg, next_state, data)
    else
      {:error, reason} -> {:stop, {:shutdown, reason}, data}
    end
  end

  def st_idle({:call, from}, :stop, data) do
    {:keep_state, %{data | stop_requested: true, stop_from: from}}
  end

  def st_idle(:info, {:mempool_updated, _}, data) do
    {:keep_state, data}
  end

  def st_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_stop(data.stop_from, :ok)
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_tx_ids_blocking({:call, from}, :stop, data) do
    send_done(%{data | stop_from: from})
  end

  def st_tx_ids_blocking(:info, {:mempool_updated, _}, data) do
    try_send_blocking_ids(data)
  end

  def st_tx_ids_blocking(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_stop(data.stop_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_tx_ids_blocking(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :initiator)
    {:stop, {:shutdown, {:agency_violation, :st_tx_ids_blocking, ann.raw}}, data}
  end

  def st_done({:call, from}, :stop, _data) do
    {:keep_state_and_data, [{:reply, from, :ok}]}
  end

  def st_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def st_done(:info, {:mempool_updated, _}, data) do
    {:keep_state, data}
  end

  defp handle_idle_msg(
         {:request_tx_ids, blocking, ack_count, req_count},
         next_state,
         data
       ) do
    effective_req =
      clamp_req_count(data.mux, length(data.unacked), ack_count, req_count, data.max_unacked)

    case TxSubmission2.validate_request_tx_ids(
           length(data.unacked),
           blocking,
           ack_count,
           effective_req,
           data.max_unacked
         ) do
      {:ok, _remaining} ->
        {acked, kept_unacked} = Enum.split(data.unacked, ack_count)
        acked_refs = MapSet.new(acked, fn entry -> {entry.era_idx, entry.tx_id} end)
        requested_ids = MapSet.difference(data.requested_ids, acked_refs)

        next_data = %{
          data
          | unacked: kept_unacked,
            requested_ids: requested_ids,
            blocking_req: if(blocking, do: effective_req, else: nil)
        }

        if blocking do
          if next_data.stop_requested do
            send_done(next_data)
          else
            try_send_blocking_ids(next_data)
          end
        else
          send_nonblocking_ids(next_state, effective_req, next_data)
        end

      {:error, reason} ->
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp handle_idle_msg({:request_txs, tx_refs}, :st_txs, data) do
    unacked_set = MapSet.new(data.unacked, fn entry -> {entry.era_idx, entry.tx_id} end)
    unique_refs = Enum.uniq(tx_refs)

    cond do
      length(unique_refs) != length(tx_refs) ->
        {:stop, {:shutdown, :protocol_error_duplicate_tx_request}, data}

      not Enum.all?(tx_refs, &MapSet.member?(unacked_set, &1)) ->
        {:stop, {:shutdown, :protocol_error_tx_not_unacked}, data}

      true ->
        txs =
          Enum.flat_map(tx_refs, fn {era_idx, tx_id} ->
            case data.provider_mod.lookup_tx_by_id(data.provider_arg, tx_id) do
              {:ok, %{raw_tx: raw_tx}} -> [{era_idx, raw_tx}]
              :not_found -> []
            end
          end)

        requested_ids = Enum.reduce(tx_refs, data.requested_ids, &MapSet.put(&2, &1))

        with {:ok, :st_idle} <- TxSubmission2.transition(:st_txs, {:reply_txs, txs}),
             :ok <- safe_send(data.mux, TxSubmission2.encode_reply_txs(txs)) do
          {:next_state, :st_idle, %{data | requested_ids: requested_ids}}
        else
          {:error, reason} -> {:stop, {:shutdown, reason}, data}
        end
    end
  end

  defp try_send_blocking_ids(data) do
    req_count = data.blocking_req

    {:ok, entries, _tip_ticket} =
      data.provider_mod.txs_after(data.provider_arg, data.last_ticket, req_count)

    case entries do
      [] ->
        {:next_state, :st_tx_ids_blocking, data}

      [_ | _] ->
        send_tx_ids_reply(:st_tx_ids_blocking, entries, data)
    end
  end

  defp send_nonblocking_ids(state, 0, data) do
    with {:ok, :st_idle} <- TxSubmission2.transition(state, {:reply_tx_ids, []}),
         :ok <- safe_send(data.mux, TxSubmission2.encode_reply_tx_ids([])) do
      {:next_state, :st_idle, data}
    else
      {:error, reason} -> {:stop, {:shutdown, reason}, data}
    end
  end

  defp send_nonblocking_ids(_state, req_count, data) do
    {:ok, entries, _tip_ticket} =
      data.provider_mod.txs_after(data.provider_arg, data.last_ticket, req_count)

    send_tx_ids_reply(:st_tx_ids_nonblocking, entries, data)
  end

  defp send_tx_ids_reply(state, entries, data) do
    wire_items = Enum.map(entries, fn e -> {6, e.tx_id, e.wire_size} end)
    normalized_entries = Enum.map(entries, fn e -> Map.put(e, :era_idx, 6) end)

    new_last =
      Enum.reduce(normalized_entries, data.last_ticket, fn e, acc -> max(acc, e.ticket_no) end)

    with {:ok, :st_idle} <- TxSubmission2.transition(state, {:reply_tx_ids, wire_items}),
         :ok <- safe_send(data.mux, TxSubmission2.encode_reply_tx_ids(wire_items)) do
      next = %{
        data
        | last_ticket: new_last,
          unacked: data.unacked ++ normalized_entries,
          blocking_req: nil
      }

      {:next_state, :st_idle, next}
    else
      {:error, reason} -> {:stop, {:shutdown, reason}, data}
    end
  end

  defp clamp_req_count(mux, unacked_len, ack_count, req_count, max_unacked) do
    v16? =
      try do
        case Mux.negotiated(mux) do
          {:ok, %{version: v}} when is_integer(v) and v >= 16 -> true
          _ -> false
        end
      catch
        _, _ -> false
      end

    if v16? and ack_count <= unacked_len do
      remaining = unacked_len - ack_count
      min(req_count, max(max_unacked - remaining, 0))
    else
      req_count
    end
  end

  defp send_done(data) do
    with {:ok, :st_done} <- TxSubmission2.transition(:st_tx_ids_blocking, :done),
         :ok <- safe_send(data.mux, TxSubmission2.encode_done()) do
      reply_stop(data.stop_from, :ok)
      {:next_state, :st_done, %{data | stop_from: nil}}
    else
      {:error, reason} ->
        reply_stop(data.stop_from, {:error, reason})
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp reply_stop(nil, _reply), do: :ok
  defp reply_stop(from, reply), do: :gen_statem.reply(from, reply)

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :initiator, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
