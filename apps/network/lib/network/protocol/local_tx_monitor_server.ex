defmodule Network.Protocol.LocalTxMonitorServer do
  @behaviour :gen_statem

  alias Cbor.Annotated
  alias Network.Mux
  alias Network.Protocol.HandshakeN2C

  @protocol_id 9
  @max_msg_size 4_096
  @conway_era_idx 6

  def protocol_id, do: @protocol_id

  def encode_acquired(slot), do: Cbor.encode({:array, [{:uint, 2}, {:uint, slot}]})
  def encode_reply_next_tx(nil), do: Cbor.encode({:array, [{:uint, 6}]})

  def encode_reply_next_tx(%{era_idx: era_idx, raw_tx: raw_tx}) do
    Cbor.encode(
      {:array, [{:uint, 6}, {:array, [{:uint, era_idx}, {:tag, 24, {:bytes, raw_tx}}]}]}
    )
  end

  def encode_reply_has_tx(bool) when is_boolean(bool) do
    Cbor.encode({:array, [{:uint, 8}, bool]})
  end

  def encode_reply_get_sizes(%{capacity_bytes: cap, size_bytes: sz, count: count}) do
    Cbor.encode({:array, [{:uint, 10}, {:array, [{:uint, cap}, {:uint, sz}, {:uint, count}]}]})
  end

  def encode_reply_get_measures(%{tx_count: count, measures: measures}) do
    entries =
      measures
      |> Enum.sort_by(&elem(&1, 0))
      |> Enum.map(fn {name, {used, cap}} ->
        {{:text, name}, {:array, [{:int, used}, {:int, cap}]}}
      end)

    Cbor.encode({:array, [{:uint, 12}, {:uint, count}, {:map, entries}]})
  end

  def decode_message(:st_idle, %Annotated{term: {:array, [%Annotated{term: {:uint, 0}}]}}) do
    {:ok, :done}
  end

  def decode_message(:st_idle, %Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}) do
    {:ok, :acquire}
  end

  def decode_message(:st_acquired, %Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}) do
    {:ok, :await_acquire}
  end

  def decode_message(:st_acquired, %Annotated{term: {:array, [%Annotated{term: {:uint, 3}}]}}) do
    {:ok, :release}
  end

  def decode_message(:st_acquired, %Annotated{term: {:array, [%Annotated{term: {:uint, 5}}]}}) do
    {:ok, :next_tx}
  end

  def decode_message(:st_acquired, %Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 7}},
             %Annotated{
               term:
                 {:array, [%Annotated{term: {:uint, era_idx}}, %Annotated{term: {:bytes, tx_id}}]}
             }
           ]}
      })
      when byte_size(tx_id) == 32 do
    {:ok, {:has_tx, era_idx, tx_id}}
  end

  def decode_message(:st_acquired, %Annotated{term: {:array, [%Annotated{term: {:uint, 9}}]}}) do
    {:ok, :get_sizes}
  end

  def decode_message(:st_acquired, %Annotated{term: {:array, [%Annotated{term: {:uint, 11}}]}}) do
    {:ok, :get_measures}
  end

  def decode_message(_state, _ann), do: {:error, :invalid_local_tx_monitor_message}

  def transition(:st_idle, {:recv, :done}), do: {:ok, :st_done}
  def transition(:st_idle, {:recv, :acquire}), do: {:ok, :st_acquiring}
  def transition(:st_acquiring, {:send, :acquired}), do: {:ok, :st_acquired}
  def transition(:st_acquired, {:recv, :await_acquire}), do: {:ok, :st_acquiring}
  def transition(:st_acquired, {:recv, :release}), do: {:ok, :st_idle}
  def transition(:st_acquired, {:recv, :next_tx}), do: {:ok, {:st_busy, :next_tx}}
  def transition(:st_acquired, {:recv, {:has_tx, _, _}}), do: {:ok, {:st_busy, :has_tx}}
  def transition(:st_acquired, {:recv, :get_sizes}), do: {:ok, {:st_busy, :get_sizes}}
  def transition(:st_acquired, {:recv, :get_measures}), do: {:ok, {:st_busy, :get_measures}}
  def transition({:st_busy, _}, {:send, :reply}), do: {:ok, :st_acquired}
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

    case Mux.register(mux, @protocol_id, self(),
           role: :responder,
           max_msg_size: @max_msg_size,
           max_depth: 16,
           max_nodes: 64,
           one_by_one: true
         ) do
      :ok ->
        :ok = provider_mod.subscribe(provider_arg, self())

        data = %{
          mux: mux,
          provider_mod: provider_mod,
          provider_arg: provider_arg,
          n2c_version: resolve_n2c_version(opts, mux),
          snap: nil,
          cursor: [],
          snap_sig: nil,
          await_msg_bytes: nil
        }

        {:ok, :st_idle, data}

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

  def st_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    msg_bytes = byte_size(ann.raw)

    res =
      with {:ok, msg} <- decode_message(:st_idle, ann),
           {:ok, next_state} <- transition(:st_idle, {:recv, msg}) do
        case {msg, next_state} do
          {:done, :st_done} ->
            {:done}

          {:acquire, :st_acquiring} ->
            acquire_current_snapshot(data)
        end
      end

    Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)

    case res do
      {:acquired, next_data} -> {:next_state, :st_acquired, next_data}
      {:done} -> {:next_state, :st_done, data}
      {:error, reason} -> {:stop, {:shutdown, reason}, data}
    end
  end

  def st_idle(:info, {:mempool_updated, _summary}, data), do: {:keep_state, data}

  def st_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_acquired(:info, {:mux_msg, @protocol_id, ann}, data) do
    msg_bytes = byte_size(ann.raw)

    res =
      with {:ok, msg} <- decode_message(:st_acquired, ann),
           {:ok, next_state} <- transition(:st_acquired, {:recv, msg}) do
        case {msg, next_state} do
          {:release, :st_idle} ->
            {:released, %{data | snap: nil, cursor: [], snap_sig: nil}}

          {:await_acquire, :st_acquiring} ->
            snap = fetch_snapshot(data)
            sig = snapshot_signature(snap)

            if sig != data.snap_sig do
              acquire_given_snapshot(snap, data)
            else
              {:await}
            end

          {:next_tx, {:st_busy, :next_tx}} ->
            {reply, next_cursor} = pop_next_tx_reply(data.cursor, data)

            with {:ok, :st_acquired} <- transition({:st_busy, :next_tx}, {:send, :reply}),
                 :ok <- safe_send(data.mux, reply) do
              {:ok, %{data | cursor: next_cursor}}
            end

          {{:has_tx, era_idx, tx_id}, {:st_busy, :has_tx}} ->
            has? =
              era_idx == @conway_era_idx and MapSet.member?(data.snap.tx_ids, tx_id)

            with {:ok, :st_acquired} <- transition({:st_busy, :has_tx}, {:send, :reply}),
                 :ok <- safe_send(data.mux, encode_reply_has_tx(has?)) do
              {:ok, data}
            end

          {:get_sizes, {:st_busy, :get_sizes}} ->
            sizes = %{
              capacity_bytes: data.snap.capacity.bytes,
              size_bytes: data.snap.used.bytes,
              count: Map.get_lazy(data.snap, :count, fn -> length(data.snap.entries) end)
            }

            with {:ok, :st_acquired} <- transition({:st_busy, :get_sizes}, {:send, :reply}),
                 :ok <- safe_send(data.mux, encode_reply_get_sizes(sizes)) do
              {:ok, data}
            end

          {:get_measures, {:st_busy, :get_measures}} ->
            if is_integer(data.n2c_version) and data.n2c_version < 20 do
              {:error, {:unsupported_in_version, :get_measures, data.n2c_version}}
            else
              measures = %{
                tx_count: Map.get_lazy(data.snap, :count, fn -> length(data.snap.entries) end),
                measures: %{
                  "transaction_bytes" => {data.snap.used.bytes, data.snap.capacity.bytes},
                  "ex_units_memory" =>
                    {data.snap.used.ex_units_mem, data.snap.capacity.ex_units_mem},
                  "ex_units_steps" =>
                    {data.snap.used.ex_units_steps, data.snap.capacity.ex_units_steps},
                  "reference_scripts_bytes" =>
                    {data.snap.used.ref_scripts_bytes, data.snap.capacity.ref_scripts_bytes}
                }
              }

              with {:ok, :st_acquired} <- transition({:st_busy, :get_measures}, {:send, :reply}),
                   :ok <- safe_send(data.mux, encode_reply_get_measures(measures)) do
                {:ok, data}
              end
            end
        end
      end

    case res do
      {:await} ->
        {:next_state, :st_acquiring, %{data | await_msg_bytes: msg_bytes}}

      {:acquired, next_data} ->
        Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)
        {:keep_state, next_data}

      {:released, next_data} ->
        Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)
        {:next_state, :st_idle, next_data}

      {:ok, next_data} ->
        Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)
        {:keep_state, next_data}

      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def st_acquired(:info, {:mempool_updated, _summary}, data), do: {:keep_state, data}

  def st_acquired(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_acquiring(:info, {:mempool_updated, _summary}, data) do
    snap = fetch_snapshot(data)
    sig = snapshot_signature(snap)

    if sig != data.snap_sig do
      case acquire_given_snapshot(snap, data) do
        {:acquired, next_data} ->
          Mux.ack(data.mux, @protocol_id, data.await_msg_bytes, role: :responder)
          {:next_state, :st_acquired, %{next_data | await_msg_bytes: nil}}

        {:error, reason} ->
          {:stop, {:shutdown, reason}, data}
      end
    else
      {:keep_state, data}
    end
  end

  def st_acquiring(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def st_acquiring(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
    {:stop, {:shutdown, {:agency_violation, :st_acquiring, ann.raw}}, data}
  end

  def st_done(:info, {:mempool_updated, _summary}, data), do: {:keep_state, data}

  def st_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def st_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
    {:stop, {:shutdown, {:agency_violation, :st_done, ann.raw}}, data}
  end

  defp fetch_snapshot(data) do
    if function_exported?(data.provider_mod, :snapshot_meta, 1) do
      data.provider_mod.snapshot_meta(data.provider_arg)
    else
      data.provider_mod.snapshot(data.provider_arg)
    end
  end

  defp acquire_current_snapshot(data) do
    snap = fetch_snapshot(data)
    acquire_given_snapshot(snap, data)
  end

  defp acquire_given_snapshot(snap, data) do
    sig = snapshot_signature(snap)

    cursor =
      case Map.fetch(snap, :entries) do
        {:ok, entries} -> entries
        :error -> Map.get(snap, :ticket_nos, [])
      end

    with {:ok, :st_acquired} <- transition(:st_acquiring, {:send, :acquired}),
         :ok <- safe_send(data.mux, encode_acquired(snap.slot)) do
      next_data = %{data | snap: snap, cursor: cursor, snap_sig: sig}
      {:acquired, next_data}
    end
  end

  defp pop_next_tx_reply([], _data), do: {encode_reply_next_tx(nil), []}

  defp pop_next_tx_reply([ticket_no | rest], data) when is_integer(ticket_no) do
    case data.provider_mod.lookup_tx(data.provider_arg, ticket_no) do
      {:ok, entry} -> {encode_reply_next_tx(entry), rest}
      :not_found -> pop_next_tx_reply(rest, data)
    end
  end

  defp pop_next_tx_reply([entry | rest], _data), do: {encode_reply_next_tx(entry), rest}

  defp snapshot_signature(snap) do
    case Map.fetch(snap, :ticket_nos) do
      {:ok, ticket_nos} -> {snap.slot, ticket_nos}
      :error -> {snap.slot, Enum.map(snap.entries, & &1.ticket_no)}
    end
  end

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end

  defp resolve_n2c_version(opts, mux) do
    case Keyword.get(opts, :n2c_version) do
      v when is_integer(v) ->
        HandshakeN2C.decode_version(v)

      _ ->
        try do
          case Mux.negotiated(mux) do
            {:ok, %{version: v}} when is_integer(v) -> HandshakeN2C.decode_version(v)
            _ -> nil
          end
        catch
          :exit, _ -> nil
        end
    end
  end
end
