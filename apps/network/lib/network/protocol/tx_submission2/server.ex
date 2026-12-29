defmodule Network.Protocol.TxSubmission2.Server do
  @behaviour :gen_statem

  alias Network.Mux
  alias Network.Mux.CborScanner
  alias Network.Protocol.TxSubmission2

  @protocol_id TxSubmission2.protocol_id()
  @small_msg_limit TxSubmission2.small_msg_limit()
  @large_msg_limit TxSubmission2.large_msg_limit()
  @short_wait_ms TxSubmission2.short_wait_ms()
  @default_max_ids_req 3
  @default_max_txs_req 2
  @default_rate_limit_burst 64
  @default_rate_limit_interval_ms 20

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
    max_unacked = Keyword.get(opts, :max_unacked, TxSubmission2.max_unacked_v1())
    max_ids_req = Keyword.get(opts, :max_ids_req, @default_max_ids_req)
    max_txs_req = Keyword.get(opts, :max_txs_req, @default_max_txs_req)
    short_wait_ms = Keyword.get(opts, :short_wait_ms, @short_wait_ms)

    case Mux.register(mux, @protocol_id, self(),
           role: :responder,
           max_msg_size: @small_msg_limit,
           max_depth: 32,
           max_nodes: 4_096,
           raw: true,
           one_by_one: true
         ) do
      :ok ->
        rate_limit_burst = Keyword.get(opts, :rate_limit_burst, @default_rate_limit_burst)

        rate_limit_interval_ms =
          Keyword.get(opts, :rate_limit_interval_ms, @default_rate_limit_interval_ms)

        data = %{
          mux: mux,
          provider_mod: provider_mod,
          provider_arg: provider_arg,
          max_unacked: max_unacked,
          max_ids_req: max_ids_req,
          max_txs_req: max_txs_req,
          short_wait_ms: short_wait_ms,
          rate_limit_burst: rate_limit_burst,
          rate_limit_interval_ms: rate_limit_interval_ms,
          rate_tokens: rate_limit_burst * 1.0,
          rate_last_refill_ms: System.monotonic_time(:millisecond),
          rejected_streak: 0,
          unacked: [],
          pending_req_count: 0,
          requested_batch: %{},
          pending_worker: nil,
          pending_txs_bytes: 0,
          on_tx_accepted: Keyword.get(opts, :on_tx_accepted),
          on_tx_rejected: Keyword.get(opts, :on_tx_rejected)
        }

        {:ok, :st_init, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def st_init(:info, {:mux_raw, @protocol_id, raw}, data) do
    with {:ok, ann} <- decode_raw(raw) do
      st_init(:info, {:mux_msg, @protocol_id, ann}, data)
    else
      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, byte_size(raw), role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_init(:info, {:mux_msg, @protocol_id, ann}, data) do
    with {:ok, :init} <- TxSubmission2.decode_message(ann),
         {:ok, :st_idle} <- TxSubmission2.transition(:st_init, :init) do
      Mux.ack(data.mux, @protocol_id, byte_size(ann.raw),
        role: :responder,
        max_msg_size: @small_msg_limit
      )

      drive_idle(data)
    else
      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_init(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_tx_ids_blocking(:info, {:mux_raw, @protocol_id, raw}, data) do
    with {:ok, ann} <- decode_raw(raw) do
      handle_reply_tx_ids(ann, :st_tx_ids_blocking, data)
    else
      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, byte_size(raw), role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_tx_ids_blocking(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_reply_tx_ids(ann, :st_tx_ids_blocking, data)
  end

  def st_tx_ids_blocking(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_tx_ids_nonblocking(:info, {:mux_raw, @protocol_id, raw}, data) do
    with {:ok, ann} <- decode_raw(raw) do
      handle_reply_tx_ids(ann, :st_tx_ids_nonblocking, data)
    else
      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, byte_size(raw), role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_tx_ids_nonblocking(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_reply_tx_ids(ann, :st_tx_ids_nonblocking, data)
  end

  def st_tx_ids_nonblocking(:state_timeout, :short_wait, data) do
    {:stop, {:shutdown, :tx_submission_nonblocking_timeout}, data}
  end

  def st_tx_ids_nonblocking(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_txs(:info, {:mux_raw, @protocol_id, raw}, data) do
    with {:ok, ann} <- decode_raw(raw) do
      st_txs(:info, {:mux_msg, @protocol_id, ann}, data)
    else
      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, byte_size(raw), role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_txs(:info, {:mux_msg, @protocol_id, ann}, data) do
    msg_bytes = byte_size(ann.raw)

    with {:ok, {:reply_txs, txs}} <- TxSubmission2.decode_message(ann),
         {:ok, :st_idle} <- TxSubmission2.transition(:st_txs, {:reply_txs, txs}),
         {:ok, validated} <- validate_received_txs(txs, data) do
      if validated == [] do
        Mux.ack(data.mux, @protocol_id, msg_bytes,
          role: :responder,
          max_msg_size: @small_msg_limit
        )

        updated = mark_batch_done(data.unacked, data.requested_batch)
        drive_idle(%{data | unacked: updated, requested_batch: %{}})
      else
        parent = self()
        req_ref = make_ref()

        {worker_pid, mref} =
          spawn_monitor(fn ->
            {accepted, rejected} = add_validated_txs(validated, data, parent)
            send(parent, {:txs_added, req_ref, accepted, rejected})
          end)

        {:next_state, :st_adding_txs,
         %{data | pending_worker: {worker_pid, mref, req_ref}, pending_txs_bytes: msg_bytes}}
      end
    else
      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, msg_bytes,
          role: :responder,
          max_msg_size: @small_msg_limit
        )

        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_txs(:state_timeout, :short_wait, data) do
    {:stop, {:shutdown, :tx_submission_txs_timeout}, data}
  end

  def st_txs(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_adding_txs(
        :info,
        {:txs_added, req_ref, accepted, rejected},
        %{pending_worker: {_pid, mref, req_ref}} = data
      ) do
    Process.demonitor(mref, [:flush])

    Mux.ack(data.mux, @protocol_id, data.pending_txs_bytes,
      role: :responder,
      max_msg_size: @small_msg_limit
    )

    updated = mark_batch_done(data.unacked, data.requested_batch)

    next_streak =
      if accepted == 0 and rejected > 0 do
        data.rejected_streak + rejected
      else
        0
      end

    {next_data, cooldown_ms} =
      consume_tx_budget(
        %{
          data
          | unacked: updated,
            requested_batch: %{},
            pending_worker: nil,
            pending_txs_bytes: 0,
            rejected_streak: next_streak
        },
        accepted + rejected
      )

    if cooldown_ms > 0 do
      {:next_state, :st_cooldown, next_data, [{:state_timeout, cooldown_ms, :cooldown_done}]}
    else
      drive_idle(next_data)
    end
  end

  def st_adding_txs(
        :info,
        {:DOWN, mref, :process, pid, reason},
        %{pending_worker: {pid, mref, _}} = data
      ) do
    Mux.ack(data.mux, @protocol_id, data.pending_txs_bytes,
      role: :responder,
      max_msg_size: @small_msg_limit
    )

    {:stop, {:shutdown, {:tx_add_worker_crashed, reason}},
     %{data | pending_worker: nil, pending_txs_bytes: 0}}
  end

  def st_adding_txs(:info, {:mux_closed, @protocol_id, reason}, data) do
    kill_worker(data.pending_worker)
    {:stop, {:shutdown, {:mux_closed, reason}}, %{data | pending_worker: nil}}
  end

  def st_adding_txs(:info, {:mux_raw, @protocol_id, raw}, data) do
    kill_worker(data.pending_worker)
    Mux.ack(data.mux, @protocol_id, byte_size(raw), role: :responder)

    {:stop, {:shutdown, {:agency_violation, :st_adding_txs, raw}}, %{data | pending_worker: nil}}
  end

  def st_adding_txs(:info, {:mux_msg, @protocol_id, ann}, data) do
    kill_worker(data.pending_worker)
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)

    {:stop, {:shutdown, {:agency_violation, :st_adding_txs, ann.raw}},
     %{data | pending_worker: nil}}
  end

  def st_cooldown(:state_timeout, :cooldown_done, data) do
    drive_idle(data)
  end

  def st_cooldown(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_cooldown(:info, {:mux_raw, @protocol_id, raw}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(raw), role: :responder)
    {:stop, {:shutdown, {:agency_violation, :st_idle, raw}}, data}
  end

  def st_cooldown(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
    {:stop, {:shutdown, {:agency_violation, :st_idle, ann.raw}}, data}
  end

  def st_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def st_done(:info, {:mux_raw, @protocol_id, raw}, data) do
    with {:ok, ann} <- decode_raw(raw),
         {:ok, :init} <- TxSubmission2.decode_message(ann) do
      {:next_state, :st_init, reset_session(data),
       [{:next_event, :info, {:mux_msg, @protocol_id, ann}}]}
    else
      _ ->
        Mux.ack(data.mux, @protocol_id, byte_size(raw), role: :responder)
        {:stop, {:shutdown, {:agency_violation, :st_done, raw}}, data}
    end
  end

  def st_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    case TxSubmission2.decode_message(ann) do
      {:ok, :init} ->
        {:next_state, :st_init, reset_session(data),
         [{:next_event, :info, {:mux_msg, @protocol_id, ann}}]}

      _ ->
        Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
        {:stop, {:shutdown, {:agency_violation, :st_done, ann.raw}}, data}
    end
  end

  defp handle_reply_tx_ids(ann, state, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw),
      role: :responder,
      max_msg_size: @small_msg_limit
    )

    with {:ok, msg} <- TxSubmission2.decode_message(ann),
         {:ok, next_state} <- TxSubmission2.transition(state, msg) do
      case {msg, next_state} do
        {:done, :st_done} ->
          Mux.set_max_msg_size(data.mux, @protocol_id, @small_msg_limit, role: :responder)
          {:next_state, :st_done, reset_session(data)}

        {{:reply_tx_ids, pairs}, :st_idle} ->
          new_total = length(data.unacked) + length(pairs)
          existing_ids = MapSet.new(data.unacked, & &1.tx_id)

          has_duplicate_id? =
            length(Enum.uniq_by(pairs, fn {_era, tx_id, _sz} -> tx_id end)) != length(pairs) or
              Enum.any?(pairs, fn {_era, tx_id, _sz} -> MapSet.member?(existing_ids, tx_id) end)

          cond do
            has_duplicate_id? ->
              {:stop, {:shutdown, :protocol_error_duplicate_tx_id}, data}

            length(pairs) > data.pending_req_count ->
              {:stop,
               {:shutdown,
                {:protocol_error_too_many_tx_ids, length(pairs), data.pending_req_count}}, data}

            new_total > data.max_unacked ->
              {:stop,
               {:shutdown, {:protocol_error_unacked_overflow, new_total, data.max_unacked}}, data}

            Enum.any?(pairs, fn {_era, _txid, sz} -> sz > TxSubmission2.max_tx_size() end) ->
              {:stop, {:shutdown, :protocol_error_tx_size_too_large}, data}

            true ->
              new_items =
                Enum.map(pairs, fn {era_idx, tx_id, wire_size} ->
                  status =
                    if era_idx not in [6, 7] or
                         data.provider_mod.has_tx?(data.provider_arg, tx_id) do
                      :done
                    else
                      :pending
                    end

                  %{era_idx: era_idx, tx_id: tx_id, wire_size: wire_size, status: status}
                end)

              drive_idle(%{data | unacked: data.unacked ++ new_items, pending_req_count: 0})
          end
      end
    else
      {:error, reason} -> {:stop, {:shutdown, reason}, data}
    end
  end

  defp drive_idle(data) do
    pending = Enum.filter(data.unacked, &(&1.status == :pending))

    if pending != [] do
      batch = Enum.take(pending, data.max_txs_req)
      refs = Enum.map(batch, fn item -> {item.era_idx, item.tx_id} end)
      batch_map = Map.new(batch, fn item -> {{item.era_idx, item.tx_id}, item.wire_size} end)

      updated_unacked =
        Enum.map(data.unacked, fn item ->
          if Map.has_key?(batch_map, {item.era_idx, item.tx_id}) do
            %{item | status: :requested}
          else
            item
          end
        end)

      with {:ok, :st_txs} <- TxSubmission2.transition(:st_idle, {:request_txs, refs}),
           :ok <-
             Mux.set_max_msg_size(data.mux, @protocol_id, @large_msg_limit, role: :responder),
           :ok <- safe_send(data.mux, TxSubmission2.encode_request_txs(refs)) do
        next = %{data | unacked: updated_unacked, requested_batch: batch_map}
        {:next_state, :st_txs, next, [{:state_timeout, data.short_wait_ms, :short_wait}]}
      else
        {:error, reason} -> {:stop, {:shutdown, reason}, data}
      end
    else
      {ack_count, remaining_unacked} = drop_leading_done(data.unacked, 0)
      rem_len = length(remaining_unacked)
      room = max(data.max_unacked - rem_len, 0)
      req_count = min(data.max_ids_req, room)

      if rem_len == 0 do
        with {:ok, :st_tx_ids_blocking} <-
               TxSubmission2.transition(:st_idle, {:request_tx_ids, true, ack_count, req_count}),
             :ok <-
               Mux.set_max_msg_size(data.mux, @protocol_id, @small_msg_limit, role: :responder),
             :ok <-
               safe_send(
                 data.mux,
                 TxSubmission2.encode_request_tx_ids(true, ack_count, req_count)
               ) do
          {:next_state, :st_tx_ids_blocking,
           %{data | unacked: remaining_unacked, pending_req_count: req_count}}
        else
          {:error, reason} -> {:stop, {:shutdown, reason}, data}
        end
      else
        if ack_count == 0 and req_count == 0 do
          {:stop, {:shutdown, :protocol_error_stalled_unacked_window}, data}
        else
          with {:ok, :st_tx_ids_nonblocking} <-
                 TxSubmission2.transition(
                   :st_idle,
                   {:request_tx_ids, false, ack_count, req_count}
                 ),
               :ok <-
                 Mux.set_max_msg_size(data.mux, @protocol_id, @small_msg_limit, role: :responder),
               :ok <-
                 safe_send(
                   data.mux,
                   TxSubmission2.encode_request_tx_ids(false, ack_count, req_count)
                 ) do
            {:next_state, :st_tx_ids_nonblocking,
             %{data | unacked: remaining_unacked, pending_req_count: req_count},
             [{:state_timeout, data.short_wait_ms, :short_wait}]}
          else
            {:error, reason} -> {:stop, {:shutdown, reason}, data}
          end
        end
      end
    end
  end

  defp validate_received_txs(txs, data) do
    txs
    |> Enum.reduce_while({:ok, MapSet.new(), []}, fn gen_tx, {:ok, seen, acc} ->
      cond do
        gen_tx.era_idx not in [6, 7] ->
          {:halt, {:error, :protocol_error_unsupported_era}}

        gen_tx.wire_size > TxSubmission2.max_tx_size() ->
          {:halt, {:error, :protocol_error_tx_size_too_large}}

        true ->
          tx_id = derive_tx_id(gen_tx.raw_tx)
          ref = {gen_tx.era_idx, tx_id}

          if MapSet.member?(seen, ref) do
            {:halt, {:error, :protocol_error_duplicate_tx}}
          else
            case Map.get(data.requested_batch, ref) do
              nil ->
                {:halt, {:error, :protocol_error_tx_not_requested}}

              advertised_size ->
                if abs(gen_tx.wire_size - advertised_size) >
                     TxSubmission2.max_size_discrepancy() do
                  {:halt, {:error, :protocol_error_tx_size_discrepancy}}
                else
                  {:cont,
                   {:ok, MapSet.put(seen, ref), [{gen_tx.era_idx, tx_id, gen_tx.raw_tx} | acc]}}
                end
            end
          end
      end
    end)
    |> case do
      {:ok, _seen, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp add_validated_txs(validated, data, peer_pid) do
    Enum.reduce(validated, {0, 0}, fn {era_idx, tx_id, raw_tx}, {acc_ok, acc_rej} ->
      case data.provider_mod.add_tx(
             data.provider_arg,
             raw_tx,
             era_idx: era_idx,
             source: :remote,
             peer_id: peer_pid,
             call_timeout: :infinity
           ) do
        {:ok, entry} ->
          if is_function(data.on_tx_accepted, 1) do
            data.on_tx_accepted.(entry)
          end

          {acc_ok + 1, acc_rej}

        {:error, reason} ->
          if is_function(data.on_tx_rejected, 1) do
            data.on_tx_rejected.(%{tx_id: tx_id, reason: reason})
          end

          {acc_ok, acc_rej + 1}
      end
    end)
  end

  defp consume_tx_budget(%{rate_limit_burst: burst} = data, _count) when burst <= 0 do
    {data, 0}
  end

  defp consume_tx_budget(data, count) do
    now_ms = System.monotonic_time(:millisecond)
    elapsed = max(now_ms - data.rate_last_refill_ms, 0)
    interval = max(data.rate_limit_interval_ms, 1)
    refilled = min(data.rate_limit_burst * 1.0, data.rate_tokens + elapsed / interval)
    remaining = refilled - count

    token_delay =
      if remaining < 0.0 do
        min(trunc((-remaining + 1.0) * interval), 2_000)
      else
        0
      end

    streak_delay =
      if data.rejected_streak >= 3 do
        min(data.rejected_streak * 25, 1_000)
      else
        0
      end

    next_data = %{data | rate_tokens: max(remaining, 0.0), rate_last_refill_ms: now_ms}
    {next_data, max(token_delay, streak_delay)}
  end

  defp mark_batch_done(unacked, requested_batch) do
    Enum.map(unacked, fn item ->
      if Map.has_key?(requested_batch, {item.era_idx, item.tx_id}) do
        %{item | status: :done}
      else
        item
      end
    end)
  end

  defp kill_worker(nil), do: :ok

  defp kill_worker({pid, mref, _req_ref}) do
    Process.demonitor(mref, [:flush])
    if Process.alive?(pid), do: Process.exit(pid, :kill)
    :ok
  end

  defp decode_raw(raw) do
    case Cbor.decode(raw, max_depth: 32, max_nodes: 4_096) do
      {:ok, ann} -> {:ok, ann}
      {:error, reason} -> {:error, {:cbor_decode_error, @protocol_id, reason}}
    end
  end

  defp derive_tx_id(raw_tx) do
    case CborScanner.scan_array_elements(raw_tx,
           max_depth: Cbor.block_max_depth(),
           max_nodes: Cbor.tx_max_nodes()
         ) do
      {:ok, [body_raw | _]} -> Crypto.blake2b_256(body_raw)
      _ -> Crypto.blake2b_256(raw_tx)
    end
  end

  defp drop_leading_done([%{status: :done} | rest], acc) do
    drop_leading_done(rest, acc + 1)
  end

  defp drop_leading_done(rest, acc), do: {acc, rest}

  defp reset_session(data) do
    kill_worker(data.pending_worker)

    %{
      data
      | unacked: [],
        pending_req_count: 0,
        requested_batch: %{},
        pending_worker: nil,
        pending_txs_bytes: 0
    }
  end

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
