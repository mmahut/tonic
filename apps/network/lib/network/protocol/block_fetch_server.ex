defmodule Network.Protocol.BlockFetchServer do
  @behaviour :gen_statem

  alias Network.Mux
  alias Network.Protocol.BlockFetch

  @protocol_id 3
  @small_msg_limit 65_535

  def protocol_id, do: @protocol_id
  def small_msg_limit, do: @small_msg_limit

  def transition(:bf_idle, {:recv, {:request_range, _, _}}), do: {:ok, :bf_busy}
  def transition(:bf_idle, {:recv, :client_done}), do: {:ok, :bf_done}
  def transition(:bf_busy, {:send, :no_blocks}), do: {:ok, :bf_idle}
  def transition(:bf_busy, {:send, :start_batch}), do: {:ok, :bf_streaming}
  def transition(:bf_streaming, {:send, :block}), do: {:ok, :bf_streaming}
  def transition(:bf_streaming, {:send, :batch_done}), do: {:ok, :bf_idle}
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
    on_blocks_served = Keyword.get(opts, :on_blocks_served)

    case Mux.register(mux, @protocol_id, self(),
           role: :responder,
           max_msg_size: @small_msg_limit,
           max_depth: 16,
           max_nodes: 64,
           one_by_one: true
         ) do
      :ok ->
        data = %{
          mux: mux,
          provider_mod: provider_mod,
          provider_arg: provider_arg,
          on_blocks_served: on_blocks_served
        }

        {:ok, :bf_idle, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def bf_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    msg_bytes = byte_size(ann.raw)

    with {:ok, msg} <- decode_client_msg(ann),
         {:ok, next_state} <- transition(:bf_idle, {:recv, msg}) do
      case {msg, next_state} do
        {{:request_range, from_pt, to_pt}, :bf_busy} ->
          res = handle_request_range(from_pt, to_pt, data)
          Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)

          case res do
            :ok -> {:keep_state, data}
            {:error, reason} -> {:stop, {:shutdown, reason}, data}
          end

        {:client_done, :bf_done} ->
          Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)
          {:next_state, :bf_done, data}
      end
    else
      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, msg_bytes, role: :responder)
        {:stop, {:shutdown, reason}, data}
    end
  end

  def bf_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def bf_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def bf_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    case decode_client_msg(ann) do
      {:ok, {:request_range, _from_pt, _to_pt}} ->
        {:next_state, :bf_idle, data, [{:next_event, :info, {:mux_msg, @protocol_id, ann}}]}

      _ ->
        Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), role: :responder)
        {:stop, {:shutdown, {:agency_violation, :bf_done, ann.raw}}, data}
    end
  end

  defp handle_request_range(:origin, _to_pt, data), do: send_no_blocks(data)
  defp handle_request_range(_from_pt, :origin, data), do: send_no_blocks(data)

  defp handle_request_range(from_pt, to_pt, data) do
    if Code.ensure_loaded?(data.provider_mod) and
         function_exported?(data.provider_mod, :get_block_range_points, 3) and
         function_exported?(data.provider_mod, :get_block_by_point, 2) do
      case data.provider_mod.get_block_range_points(data.provider_arg, from_pt, to_pt) do
        :not_found -> send_no_blocks(data)
        {:ok, []} -> send_no_blocks(data)
        {:ok, pt_refs} -> stream_block_refs(pt_refs, data)
        {:error, _} = err -> err
      end
    else
      case data.provider_mod.get_block_range(data.provider_arg, from_pt, to_pt) do
        :not_found -> send_no_blocks(data)
        {:ok, []} -> send_no_blocks(data)
        {:ok, blocks} -> stream_blocks(blocks, data)
        {:error, _} = err -> err
      end
    end
  end

  defp send_no_blocks(data) do
    with {:ok, :bf_idle} <- transition(:bf_busy, {:send, :no_blocks}) do
      safe_send(data.mux, BlockFetch.encode_no_blocks())
    end
  end

  defp stream_block_refs(pt_refs, data) do
    with {:ok, :bf_streaming} <- transition(:bf_busy, {:send, :start_batch}),
         :ok <- safe_send(data.mux, BlockFetch.encode_start_batch()) do
      result =
        Enum.reduce_while(pt_refs, {:ok, 0}, fn pt_ref, {:ok, count} ->
          with {:ok, raw} <- data.provider_mod.get_block_by_point(data.provider_arg, pt_ref),
               {:ok, :bf_streaming} <- transition(:bf_streaming, {:send, :block}),
               :ok <- safe_send(data.mux, BlockFetch.encode_block(extract_wrapped(raw))) do
            {:cont, {:ok, count + 1}}
          else
            :not_found -> {:halt, {:error, :block_missing}}
            {:error, reason} -> {:halt, {:error, reason}}
          end
        end)

      finish_stream_blocks(result, data)
    end
  end

  defp stream_blocks(blocks, data) do
    with {:ok, :bf_streaming} <- transition(:bf_busy, {:send, :start_batch}),
         :ok <- safe_send(data.mux, BlockFetch.encode_start_batch()) do
      result =
        Enum.reduce_while(blocks, {:ok, 0}, fn block, {:ok, count} ->
          raw_wrapped = extract_wrapped(block)

          with {:ok, :bf_streaming} <- transition(:bf_streaming, {:send, :block}),
               :ok <- safe_send(data.mux, BlockFetch.encode_block(raw_wrapped)) do
            {:cont, {:ok, count + 1}}
          else
            {:error, reason} -> {:halt, {:error, reason}}
          end
        end)

      finish_stream_blocks(result, data)
    end
  end

  defp finish_stream_blocks({:ok, count}, data) do
    with {:ok, :bf_idle} <- transition(:bf_streaming, {:send, :batch_done}),
         :ok <- safe_send(data.mux, BlockFetch.encode_batch_done()) do
      if is_function(data.on_blocks_served, 1) and count > 0 do
        data.on_blocks_served.(count)
      end

      :ok
    end
  end

  defp finish_stream_blocks({:error, _} = err, _data), do: err

  defp extract_wrapped(%{raw_wrapped: raw}) when is_binary(raw), do: raw
  defp extract_wrapped(raw) when is_binary(raw), do: raw

  defp decode_client_msg(ann) do
    case BlockFetch.decode_message(ann) do
      {:ok, {:request_range, from_pt, to_pt}} -> {:ok, {:request_range, from_pt, to_pt}}
      {:ok, :client_done} -> {:ok, :client_done}
      {:ok, other} -> {:error, {:unexpected_client_message, other}}
      {:error, _} = err -> err
    end
  end

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
