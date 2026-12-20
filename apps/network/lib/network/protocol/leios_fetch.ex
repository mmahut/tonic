defmodule Network.Protocol.LeiosFetch do
  @behaviour :gen_statem

  alias Cbor.Annotated
  alias Network.{Mux, Point}

  @protocol_id 19
  @small_msg_limit 65_535
  @max_msg_size 23_068_694
  @busy_timeout_ms 60_000

  def protocol_id, do: @protocol_id
  def small_msg_limit, do: @small_msg_limit
  def max_msg_size, do: @max_msg_size
  def busy_timeout_ms, do: @busy_timeout_ms

  def encode_done, do: Cbor.encode({:array, [{:uint, 0}]})

  def encode_block_request({slot, eb_hash} = point)
      when is_integer(slot) and slot >= 0 and is_binary(eb_hash) and byte_size(eb_hash) == 32 do
    Cbor.encode({:array, [{:uint, 1}, Point.encode_point(point)]})
  end

  def encode_block(raw_eb) when is_binary(raw_eb) do
    Cbor.encode({:array, [{:uint, 2}, {:tag, 24, {:bytes, raw_eb}}]})
  end

  def encode_block(refs) when is_list(refs) do
    Cbor.encode({:array, [{:uint, 2}, {:tag, 24, {:bytes, canonical_eb_encode(refs)}}]})
  end

  def encode_block_txs_request({slot, eb_hash} = point, indices, tx_count \\ nil)
      when is_integer(slot) and slot >= 0 and is_binary(eb_hash) and byte_size(eb_hash) == 32 and
             is_list(indices) do
    with {:ok, bitmaps_term} <- encode_tx_bitmaps(indices, tx_count) do
      {:ok, Cbor.encode({:array, [{:uint, 3}, Point.encode_point(point), bitmaps_term]})}
    end
  end

  def encode_block_txs(raw_txs) when is_list(raw_txs) do
    Cbor.encode({:array, [{:uint, 4}, {:array, Enum.map(raw_txs, &{:tag, 24, {:bytes, &1}})}]})
  end

  def canonical_eb_encode(refs) when is_list(refs) do
    entries = Enum.map(refs, fn {tx_hash, size} -> {{:bytes, tx_hash}, {:uint, size}} end)
    Cbor.encode({:map, entries})
  end

  def verify_eb_hash(refs, expected_eb_hash)
      when is_list(refs) and is_binary(expected_eb_hash) and byte_size(expected_eb_hash) == 32 do
    actual_hash = Crypto.blake2b_256(canonical_eb_encode(refs))

    if actual_hash == expected_eb_hash do
      :ok
    else
      {:error, {:eb_hash_mismatch, expected_eb_hash, actual_hash}}
    end
  end

  def encode_tx_bitmaps(indices, tx_count \\ nil)

  def encode_tx_bitmaps([], _tx_count), do: {:error, :empty_tx_bitmap}

  def encode_tx_bitmaps(indices, tx_count) when is_list(indices) do
    sorted = indices |> Enum.uniq() |> Enum.sort()

    cond do
      Enum.any?(sorted, &(not is_integer(&1) or &1 < 0)) ->
        {:error, :invalid_tx_index}

      tx_count != nil and Enum.any?(sorted, &(&1 >= tx_count)) ->
        {:error, :tx_index_out_of_bounds}

      div(List.last(sorted), 64) > 65_535 ->
        {:error, :tx_bitmap_chunk_overflow}

      true ->
        chunks =
          sorted
          |> Enum.group_by(&div(&1, 64))
          |> Enum.sort_by(&elem(&1, 0))
          |> Enum.map(fn {chunk, chunk_indices} ->
            mask =
              Enum.reduce(chunk_indices, 0, fn idx, acc ->
                Bitwise.bor(acc, Bitwise.bsl(1, 63 - rem(idx, 64)))
              end)

            {{:uint, chunk}, {:bytes, <<mask::64-big>>}}
          end)

        {:ok, {:map_indef, chunks}}
    end
  end

  def decode_tx_bitmaps(ann, tx_count \\ nil)

  def decode_tx_bitmaps(%Annotated{term: {map_tag, entries}}, tx_count)
      when map_tag in [:map_indef, :map] and entries != [] do
    entries
    |> Enum.reduce_while({:ok, {-1, []}}, fn
      {%Annotated{term: {:uint, chunk}}, %Annotated{term: {:bytes, <<mask::64-big>>}}},
      {:ok, {prev_chunk, acc}}
      when chunk >= 0 and chunk <= 65_535 and chunk > prev_chunk and mask != 0 ->
        chunk_indices =
          for r <- 0..63, Bitwise.band(mask, Bitwise.bsl(1, 63 - r)) != 0 do
            chunk * 64 + r
          end

        if tx_count != nil and Enum.any?(chunk_indices, &(&1 >= tx_count)) do
          {:halt, {:error, :tx_bitmap_padding_bits_set}}
        else
          {:cont, {:ok, {chunk, Enum.reverse(chunk_indices) ++ acc}}}
        end

      _, _ ->
        {:halt, {:error, :invalid_tx_bitmap}}
    end)
    |> case do
      {:ok, {_, rev_indices}} -> {:ok, Enum.reverse(rev_indices)}
      {:error, _} = err -> err
    end
  end

  def decode_tx_bitmaps(_, _tx_count), do: {:error, :invalid_tx_bitmap}

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 0}}]}}) do
    {:ok, :done}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 1}}, point_ann]}}) do
    with {:ok, {slot, eb_hash} = point} when is_integer(slot) and byte_size(eb_hash) == 32 <-
           Point.decode_point(point_ann) do
      {:ok, {:block_request, point}}
    else
      {:ok, _} -> {:error, :invalid_leios_block_request_point}
      {:error, _} = err -> err
    end
  end

  def decode_message(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 2}},
             %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_eb}}}}
           ]}
      }) do
    with {:ok, map_ann} <-
           Cbor.decode(raw_eb, max_depth: Cbor.block_max_depth(), max_nodes: 262_144),
         {:ok, refs} <- decode_eb_map(map_ann) do
      {:ok, {:block, refs, raw_eb}}
    else
      _ -> {:error, :invalid_leios_eb_ref}
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 2}}, map_ann]}
      }) do
    with {:ok, refs} <- decode_eb_map(map_ann) do
      {:ok, {:block, refs, canonical_eb_encode(refs)}}
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 3}}, point_ann, bitmaps_ann]}
      }) do
    with {:ok, {slot, eb_hash} = point} when is_integer(slot) and byte_size(eb_hash) == 32 <-
           Point.decode_point(point_ann),
         {:ok, indices} <- decode_tx_bitmaps(bitmaps_ann) do
      {:ok, {:block_txs_request, point, indices}}
    else
      {:ok, _} -> {:error, :invalid_leios_txs_request_point}
      {:error, _} = err -> err
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 4}}, %Annotated{term: {k, tx_anns}}]}
      })
      when k in [:array, :array_indef] do
    decode_tx_items(tx_anns)
  end

  def decode_message(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 4}},
             _point_ann,
             _bitmaps_ann,
             %Annotated{term: {k, tx_anns}}
           ]}
      })
      when k in [:array, :array_indef] do
    decode_tx_items(tx_anns)
  end

  def decode_message(_), do: {:error, :invalid_leios_fetch_message}

  def transition(:lf_idle, {:send, :block_request}), do: {:ok, :lf_busy_block}
  def transition(:lf_idle, {:send, :block_txs_request}), do: {:ok, :lf_busy_txs}
  def transition(:lf_idle, {:send, :done}), do: {:ok, :lf_done}
  def transition(:lf_busy_block, {:recv, :block}), do: {:ok, :lf_idle}
  def transition(:lf_busy_txs, {:recv, :block_txs}), do: {:ok, :lf_idle}
  def transition(state, event), do: {:error, {:illegal_transition, state, event}}

  def tx_hash(raw_tx) when is_binary(raw_tx) do
    {:ok, Crypto.blake2b_256(raw_tx)}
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

  def fetch_eb(pid, point, timeout \\ 60_000) do
    :gen_statem.call(pid, {:fetch_eb, point}, timeout)
  end

  def fetch_eb_txs(pid, point, indices, tx_count \\ nil, timeout \\ 60_000) do
    :gen_statem.call(pid, {:fetch_eb_txs, point, indices, tx_count}, timeout)
  end

  def stop(pid, timeout \\ 5_000), do: :gen_statem.call(pid, :done, timeout)

  @impl :gen_statem
  def callback_mode, do: :state_functions

  @impl :gen_statem
  def init(opts) do
    mux = Keyword.fetch!(opts, :mux)
    max_msg_size = Keyword.get(opts, :max_msg_size, @max_msg_size)

    case Mux.register(mux, @protocol_id, self(),
           max_msg_size: max_msg_size,
           max_depth: Cbor.block_max_depth(),
           raw: true,
           one_by_one: true
         ) do
      :ok ->
        data = %{
          mux: mux,
          max_msg_size: max_msg_size,
          busy_timeout_ms: Keyword.get(opts, :busy_timeout_ms, @busy_timeout_ms),
          pending_from: nil,
          requested_point: nil
        }

        {:ok, :lf_idle, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def lf_idle({:call, from}, {:fetch_eb, {_slot, eb_hash} = point}, data) do
    with {:ok, :lf_busy_block} <- transition(:lf_idle, {:send, :block_request}),
         :ok <- safe_send(data.mux, @protocol_id, encode_block_request(point)) do
      next = %{data | pending_from: from, requested_point: {point, eb_hash}}

      {:next_state, :lf_busy_block, next, [{:state_timeout, data.busy_timeout_ms, :busy_timeout}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def lf_idle({:call, from}, {:fetch_eb_txs, point, indices, tx_count}, data) do
    with {:ok, payload} <- encode_block_txs_request(point, indices, tx_count),
         {:ok, :lf_busy_txs} <- transition(:lf_idle, {:send, :block_txs_request}),
         :ok <- safe_send(data.mux, @protocol_id, payload) do
      next = %{data | pending_from: from, requested_point: point}
      {:next_state, :lf_busy_txs, next, [{:state_timeout, data.busy_timeout_ms, :busy_timeout}]}
    else
      {:error, reason}
      when reason in [
             :empty_tx_bitmap,
             :invalid_tx_index,
             :tx_index_out_of_bounds,
             :tx_bitmap_chunk_overflow
           ] ->
        {:keep_state_and_data, [{:reply, from, {:error, reason}}]}

      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def lf_idle({:call, from}, :done, data) do
    with {:ok, :lf_done} <- transition(:lf_idle, {:send, :done}),
         :ok <- safe_send(data.mux, @protocol_id, encode_done()) do
      {:next_state, :lf_done, data, [{:reply, from, :ok}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def lf_idle(:info, {:mux_raw, @protocol_id, raw}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :lf_idle, raw}}, data}
  end

  def lf_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :lf_idle, ann.raw}}, data}
  end

  def lf_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def lf_busy_block(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_busy_block_wire(raw, fn -> decode_raw_message(raw) end, data)
  end

  def lf_busy_block(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_busy_block_wire(ann.raw, fn -> decode_message(ann) end, data)
  end

  def lf_busy_block(:state_timeout, :busy_timeout, data) do
    reply_if_present(data.pending_from, {:error, :leios_fetch_busy_timeout})
    {:stop, {:shutdown, :leios_fetch_busy_timeout}, data}
  end

  def lf_busy_block({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def lf_busy_block(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_if_present(data.pending_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def lf_busy_txs(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_busy_txs_wire(raw, fn -> decode_raw_message(raw) end, data)
  end

  def lf_busy_txs(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_busy_txs_wire(ann.raw, fn -> decode_message(ann) end, data)
  end

  def lf_busy_txs(:state_timeout, :busy_timeout, data) do
    reply_if_present(data.pending_from, {:error, :leios_fetch_busy_timeout})
    {:stop, {:shutdown, :leios_fetch_busy_timeout}, data}
  end

  def lf_busy_txs({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def lf_busy_txs(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_if_present(data.pending_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def lf_done({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :done}}]}
  end

  def lf_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def lf_done(:info, {:mux_raw, @protocol_id, raw}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :lf_done, raw}}, data}
  end

  def lf_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :lf_done, ann.raw}}, data}
  end

  defp handle_busy_block_wire(raw, decode_fn, data) do
    raw_size = byte_size(raw)

    if raw_size > data.max_msg_size do
      Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
      err = {:message_size_exceeded, @protocol_id, raw_size, data.max_msg_size}
      reply_if_present(data.pending_from, {:error, err})
      {:stop, {:shutdown, err}, data}
    else
      {point, eb_hash} = data.requested_point

      with {:ok, {:block, refs, raw_eb}} <- decode_fn.(),
           {:ok, :lf_idle} <- transition(:lf_busy_block, {:recv, :block}),
           :ok <- verify_eb_bytes(raw_eb, eb_hash) do
        Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
        res = %{point: point, refs: refs, raw_eb: raw_eb}
        reply_if_present(data.pending_from, {:ok, res})
        {:next_state, :lf_idle, %{data | pending_from: nil, requested_point: nil}}
      else
        {:error, reason} ->
          Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
          reply_if_present(data.pending_from, {:error, reason})
          {:stop, {:shutdown, reason}, data}
      end
    end
  end

  defp handle_busy_txs_wire(raw, decode_fn, data) do
    raw_size = byte_size(raw)

    if raw_size > data.max_msg_size do
      Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
      err = {:message_size_exceeded, @protocol_id, raw_size, data.max_msg_size}
      reply_if_present(data.pending_from, {:error, err})
      {:stop, {:shutdown, err}, data}
    else
      with {:ok, {:block_txs, raw_txs}} <- decode_fn.(),
           {:ok, :lf_idle} <- transition(:lf_busy_txs, {:recv, :block_txs}) do
        Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
        reply_if_present(data.pending_from, {:ok, raw_txs})
        {:next_state, :lf_idle, %{data | pending_from: nil, requested_point: nil}}
      else
        {:error, reason} ->
          Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
          reply_if_present(data.pending_from, {:error, reason})
          {:stop, {:shutdown, reason}, data}
      end
    end
  end

  defp decode_eb_map(%Annotated{term: {map_tag, entries}}) when map_tag in [:map, :map_indef] do
    entries
    |> Enum.reduce_while({:ok, []}, fn
      {%Annotated{term: {:bytes, tx_hash}}, %Annotated{term: {:uint, size}}}, {:ok, acc}
      when byte_size(tx_hash) == 32 and size >= 0 and size <= 0xFFFF_FFFF ->
        {:cont, {:ok, [{tx_hash, size} | acc]}}

      _, _ ->
        {:halt, {:error, :invalid_leios_eb_ref}}
    end)
    |> case do
      {:ok, rev} -> {:ok, Enum.reverse(rev)}
      {:error, _} = err -> err
    end
  end

  defp decode_eb_map(_), do: {:error, :invalid_leios_eb_ref}

  defp verify_eb_bytes(raw_eb, expected_eb_hash) when is_binary(raw_eb) do
    actual_hash = Crypto.blake2b_256(raw_eb)

    if actual_hash == expected_eb_hash do
      :ok
    else
      {:error, {:eb_hash_mismatch, expected_eb_hash, actual_hash}}
    end
  end

  @max_tx_items 4_096

  defp decode_tx_items(tx_anns) when length(tx_anns) > @max_tx_items do
    {:error, :leios_too_many_tx_items}
  end

  defp decode_tx_items(tx_anns) do
    tx_anns
    |> Enum.reduce_while({:ok, []}, fn
      %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_tx}}}}, {:ok, acc} ->
        {:cont, {:ok, [raw_tx | acc]}}

      %Annotated{term: {:bytes, raw_tx}}, {:ok, acc} ->
        {:cont, {:ok, [raw_tx | acc]}}

      _, _ ->
        {:halt, {:error, :invalid_leios_tx_item}}
    end)
    |> case do
      {:ok, rev} -> {:ok, {:block_txs, Enum.reverse(rev)}}
      {:error, _} = err -> err
    end
  end

  defp decode_raw_message(raw) do
    with {:ok, ann} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth(), max_nodes: 262_144) do
      decode_message(ann)
    end
  end

  defp safe_send(mux, proto_id, payload) do
    Mux.send_payload(mux, proto_id, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end

  defp reply_if_present(nil, _reply), do: :ok
  defp reply_if_present(from, reply), do: :gen_statem.reply(from, reply)
end
