defmodule Network.Protocol.BlockFetch do
  @behaviour :gen_statem

  alias Cbor.Annotated
  alias Network.{Mux, Point}

  @protocol_id 3
  @small_msg_limit 65_535
  @large_msg_limit 2_500_000
  @busy_timeout_ms 60_000
  @streaming_timeout_ms 60_000
  @max_batch_blocks 128
  @max_batch_bytes 16_000_000

  def protocol_id, do: @protocol_id
  def small_msg_limit, do: @small_msg_limit
  def large_msg_limit, do: @large_msg_limit
  def busy_timeout_ms, do: @busy_timeout_ms
  def streaming_timeout_ms, do: @streaming_timeout_ms
  def max_batch_blocks, do: @max_batch_blocks
  def max_batch_bytes, do: @max_batch_bytes

  def encode_request_range(from_point, to_point) do
    Cbor.encode(
      {:array, [{:uint, 0}, Point.encode_point(from_point), Point.encode_point(to_point)]}
    )
  end

  def encode_client_done, do: Cbor.encode({:array, [{:uint, 1}]})
  def encode_start_batch, do: Cbor.encode({:array, [{:uint, 2}]})
  def encode_no_blocks, do: Cbor.encode({:array, [{:uint, 3}]})

  def encode_block(wrapped_block_bytes) when is_binary(wrapped_block_bytes) do
    Cbor.encode({:array, [{:uint, 4}, {:tag, 24, {:bytes, wrapped_block_bytes}}]})
  end

  def encode_batch_done, do: Cbor.encode({:array, [{:uint, 5}]})

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 0}}, from_ann, to_ann]}
      }) do
    with {:ok, from_pt} <- Point.decode_point(from_ann),
         {:ok, to_pt} <- Point.decode_point(to_ann) do
      {:ok, {:request_range, from_pt, to_pt}}
    end
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}) do
    {:ok, :client_done}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 2}}]}}) do
    {:ok, :start_batch}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 3}}]}}) do
    {:ok, :no_blocks}
  end

  def decode_message(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 4}},
             %Annotated{term: {:tag, 24, %Annotated{term: {:bytes, raw_wrapped}}}}
           ]}
      }) do
    with {:ok, block} <- Point.decode_wrapped_block(raw_wrapped, verify_body: true) do
      {:ok, {:block, block}}
    end
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 5}}]}}) do
    {:ok, :batch_done}
  end

  def decode_message(_), do: {:error, :invalid_block_fetch_message}

  def transition(:bf_idle, {:send, :request_range}), do: {:ok, :bf_busy}
  def transition(:bf_idle, {:send, :client_done}), do: {:ok, :bf_done}
  def transition(:bf_busy, {:recv, :start_batch}), do: {:ok, :bf_streaming}
  def transition(:bf_busy, {:recv, :no_blocks}), do: {:ok, :bf_idle}
  def transition(:bf_streaming, {:recv, :block}), do: {:ok, :bf_streaming}
  def transition(:bf_streaming, {:recv, :batch_done}), do: {:ok, :bf_idle}
  def transition(state, event), do: {:error, {:illegal_transition, state, event}}

  def validate_range_blocks([], _from_point, _to_point), do: {:error, :empty_block_batch}

  def validate_range_blocks(blocks, from_point, to_point) do
    first = hd(blocks)
    last = List.last(blocks)

    with :ok <- check_point_hash(first, from_point, :first_block_hash_mismatch),
         :ok <- check_point_hash(last, to_point, :last_block_hash_mismatch),
         :ok <-
           (if from_point == to_point and length(blocks) != 1 do
              {:error, {:unexpected_block_count, length(blocks)}}
            else
              :ok
            end) do
      check_chain_links(blocks)
    end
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

  def fetch_range(pid, from_point, to_point, timeout \\ 120_000) do
    :gen_statem.call(pid, {:fetch_range, from_point, to_point}, timeout)
  end

  def fetch_block(pid, point, timeout \\ 120_000) do
    case fetch_range(pid, point, point, timeout) do
      {:ok, [block]} -> {:ok, block}
      {:ok, :no_blocks} -> {:ok, :no_blocks}
      {:error, _} = err -> err
    end
  end

  def stop(pid, timeout \\ 5_000), do: :gen_statem.call(pid, :client_done, timeout)

  @impl :gen_statem
  def callback_mode, do: :state_functions

  @impl :gen_statem
  def init(opts) do
    mux = Keyword.fetch!(opts, :mux)

    case Mux.register(mux, @protocol_id, self(),
           max_msg_size: @small_msg_limit,
           max_depth: 32,
           max_nodes: 256,
           raw: true,
           one_by_one: true
         ) do
      :ok ->
        data = %{
          mux: mux,
          busy_timeout_ms: Keyword.get(opts, :busy_timeout_ms, @busy_timeout_ms),
          streaming_timeout_ms: Keyword.get(opts, :streaming_timeout_ms, @streaming_timeout_ms),
          max_batch_blocks: Keyword.get(opts, :max_batch_blocks, @max_batch_blocks),
          max_batch_bytes: Keyword.get(opts, :max_batch_bytes, @max_batch_bytes),
          pending_from: nil,
          requested_range: nil,
          blocks: [],
          batch_blocks: 0,
          batch_bytes: 0
        }

        {:ok, :bf_idle, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def bf_idle({:call, from}, {:fetch_range, from_point, to_point}, data) do
    with {:ok, :bf_busy} <- transition(:bf_idle, {:send, :request_range}),
         :ok <- safe_send(data.mux, @protocol_id, encode_request_range(from_point, to_point)) do
      next = %{
        data
        | pending_from: from,
          requested_range: {from_point, to_point},
          blocks: [],
          batch_blocks: 0,
          batch_bytes: 0
      }

      {:next_state, :bf_busy, next, [{:state_timeout, data.busy_timeout_ms, :busy_timeout}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def bf_idle({:call, from}, :client_done, data) do
    with {:ok, :bf_done} <- transition(:bf_idle, {:send, :client_done}),
         :ok <- safe_send(data.mux, @protocol_id, encode_client_done()) do
      {:next_state, :bf_done, data, [{:reply, from, :ok}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def bf_idle(:info, {:mux_raw, @protocol_id, raw}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: @small_msg_limit)
    {:stop, {:shutdown, {:agency_violation, :bf_idle, raw}}, data}
  end

  def bf_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: @small_msg_limit)
    {:stop, {:shutdown, {:agency_violation, :bf_idle, ann.raw}}, data}
  end

  def bf_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def bf_busy(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_busy_wire(raw, fn -> decode_raw_message(raw) end, data)
  end

  def bf_busy(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_busy_wire(ann.raw, fn -> decode_message(ann) end, data)
  end

  def bf_busy(:state_timeout, :busy_timeout, data) do
    reply_if_present(data.pending_from, {:error, :block_fetch_busy_timeout})
    {:stop, {:shutdown, :block_fetch_busy_timeout}, data}
  end

  def bf_busy({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def bf_busy(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_if_present(data.pending_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def bf_streaming(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_streaming_wire(raw, fn -> decode_raw_message(raw) end, data)
  end

  def bf_streaming(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_streaming_wire(ann.raw, fn -> decode_message(ann) end, data)
  end

  def bf_streaming(:state_timeout, :streaming_timeout, data) do
    reply_if_present(data.pending_from, {:error, :block_fetch_streaming_timeout})
    {:stop, {:shutdown, :block_fetch_streaming_timeout}, data}
  end

  def bf_streaming({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def bf_streaming(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_if_present(data.pending_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def bf_done({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :done}}]}
  end

  def bf_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def bf_done(:info, {:mux_raw, @protocol_id, raw}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: @small_msg_limit)
    {:stop, {:shutdown, {:agency_violation, :bf_done, raw}}, data}
  end

  def bf_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: @small_msg_limit)
    {:stop, {:shutdown, {:agency_violation, :bf_done, ann.raw}}, data}
  end

  defp handle_busy_wire(raw, decode_fn, data) do
    if byte_size(raw) > @small_msg_limit do
      err = {:message_size_exceeded, @protocol_id, byte_size(raw), @small_msg_limit}
      reply_if_present(data.pending_from, {:error, err})
      {:stop, {:shutdown, err}, data}
    else
      with {:ok, decoded} <- decode_fn.(),
           {:ok, next_state} <- transition(:bf_busy, {:recv, msg_tag(decoded)}) do
        case {decoded, next_state} do
          {:start_batch, :bf_streaming} ->
            Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: @large_msg_limit)

            {:next_state, :bf_streaming, data,
             [{:state_timeout, data.streaming_timeout_ms, :streaming_timeout}]}

          {:no_blocks, :bf_idle} ->
            Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: @small_msg_limit)

            next = %{
              data
              | pending_from: nil,
                requested_range: nil,
                blocks: [],
                batch_blocks: 0,
                batch_bytes: 0
            }

            {:next_state, :bf_idle, next, [{:reply, data.pending_from, {:ok, :no_blocks}}]}
        end
      else
        {:error, reason} ->
          Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: @small_msg_limit)
          reply_if_present(data.pending_from, {:error, reason})
          {:stop, {:shutdown, reason}, data}
      end
    end
  end

  defp handle_streaming_wire(raw, decode_fn, data) do
    raw_size = byte_size(raw)

    cond do
      raw_size > @large_msg_limit ->
        err = {:message_size_exceeded, @protocol_id, raw_size, @large_msg_limit}
        reply_if_present(data.pending_from, {:error, err})
        {:stop, {:shutdown, err}, data}

      data.batch_blocks + 1 > data.max_batch_blocks or
          data.batch_bytes + raw_size > data.max_batch_bytes ->
        Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: @small_msg_limit)
        err = {:batch_limit_exceeded, data.batch_blocks + 1, data.batch_bytes + raw_size}
        reply_if_present(data.pending_from, {:error, err})
        {:stop, {:shutdown, err}, data}

      true ->
        with {:ok, decoded} <- decode_fn.(),
             {:ok, next_state} <- transition(:bf_streaming, {:recv, msg_tag(decoded)}) do
          case {decoded, next_state} do
            {{:block, block}, :bf_streaming} ->
              Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: @large_msg_limit)

              next = %{
                data
                | blocks: [block | data.blocks],
                  batch_blocks: data.batch_blocks + 1,
                  batch_bytes: data.batch_bytes + raw_size
              }

              {:keep_state, next,
               [{:state_timeout, data.streaming_timeout_ms, :streaming_timeout}]}

            {:batch_done, :bf_idle} ->
              Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: @small_msg_limit)
              blocks = Enum.reverse(data.blocks)
              {from_pt, to_pt} = data.requested_range

              case validate_range_blocks(blocks, from_pt, to_pt) do
                :ok ->
                  next = %{
                    data
                    | pending_from: nil,
                      requested_range: nil,
                      blocks: [],
                      batch_blocks: 0,
                      batch_bytes: 0
                  }

                  {:next_state, :bf_idle, next, [{:reply, data.pending_from, {:ok, blocks}}]}

                {:error, reason} ->
                  reply_if_present(data.pending_from, {:error, reason})
                  {:stop, {:shutdown, reason}, data}
              end
          end
        else
          {:error, reason} ->
            Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: @small_msg_limit)
            reply_error_with_prefix(data, reason)
            {:stop, {:shutdown, reason}, data}
        end
    end
  end

  defp reply_error_with_prefix(%{blocks: []} = data, reason) do
    reply_if_present(data.pending_from, {:error, reason})
  end

  defp reply_error_with_prefix(
         %{blocks: rev_blocks, requested_range: {from_pt, _}} = data,
         reason
       ) do
    prefix = Enum.reverse(rev_blocks)

    with :ok <- check_point_hash(hd(prefix), from_pt, :first_block_hash_mismatch),
         :ok <- check_chain_links(prefix) do
      reply_if_present(data.pending_from, {:error, {:partial_batch, prefix, reason}})
    else
      _ ->
        reply_if_present(data.pending_from, {:error, reason})
    end
  end

  defp reply_error_with_prefix(data, reason) do
    reply_if_present(data.pending_from, {:error, reason})
  end

  defp decode_raw_message(raw) do
    with {:ok, ann} <- Cbor.decode(raw, max_depth: 32, max_nodes: 256) do
      decode_message(ann)
    end
  end

  defp check_point_hash(_block, :origin, _err_tag), do: :ok

  defp check_point_hash(%{hash: actual}, {_slot, expected}, _err_tag) when actual == expected do
    :ok
  end

  defp check_point_hash(%{hash: actual}, {_slot, expected}, err_tag) do
    {:error, {err_tag, expected, actual}}
  end

  defp check_chain_links([]), do: :ok
  defp check_chain_links([_single]), do: :ok

  defp check_chain_links([prev, next | rest]) do
    byron_next? = Map.get(next, :era_tag) in [0, 1]

    cond do
      byron_next? ->
        check_chain_links([next | rest])

      is_binary(next.prev_hash) and next.prev_hash == prev.hash ->
        check_chain_links([next | rest])

      true ->
        {:error, {:broken_prev_hash_link, prev.hash, next.prev_hash}}
    end
  end

  defp msg_tag({tag, _}), do: tag
  defp msg_tag({tag, _, _}), do: tag
  defp msg_tag(tag), do: tag

  defp safe_send(mux, proto_id, payload) do
    Mux.send_payload(mux, proto_id, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end

  defp reply_if_present(nil, _reply), do: :ok
  defp reply_if_present(from, reply), do: :gen_statem.reply(from, reply)
end
