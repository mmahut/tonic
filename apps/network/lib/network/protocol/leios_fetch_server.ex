defmodule Network.Protocol.LeiosFetchServer do
  @behaviour :gen_statem

  alias Network.Mux
  alias Network.Protocol.LeiosFetch

  @protocol_id 19
  @small_msg_limit 65_535

  def protocol_id, do: @protocol_id
  def small_msg_limit, do: @small_msg_limit

  def transition(:lf_idle, {:recv, {:block_request, _}}), do: {:ok, :lf_busy_block}
  def transition(:lf_idle, {:recv, {:block_txs_request, _, _}}), do: {:ok, :lf_busy_txs}
  def transition(:lf_idle, {:recv, :done}), do: {:ok, :lf_done}
  def transition(:lf_busy_block, {:send, :block}), do: {:ok, :lf_idle}
  def transition(:lf_busy_txs, {:send, :block_txs}), do: {:ok, :lf_idle}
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
    max_msg_size = Keyword.get(opts, :max_msg_size, @small_msg_limit)

    case Mux.register(mux, @protocol_id, self(),
           role: :responder,
           max_msg_size: max_msg_size,
           max_depth: Cbor.block_max_depth(),
           max_nodes: 4_096,
           raw: true,
           one_by_one: true
         ) do
      :ok ->
        {:ok, :lf_idle,
         %{
           mux: mux,
           provider_mod: provider_mod,
           provider_arg: provider_arg,
           max_msg_size: max_msg_size
         }}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def lf_idle(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_client_wire(raw, data)
  end

  def lf_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_client_wire(ann.raw, data)
  end

  def lf_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def lf_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def lf_done(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_done_wire(raw, data)
  end

  def lf_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_done_wire(ann.raw, data)
  end

  defp handle_done_wire(raw, data) do
    raw_size = byte_size(raw)

    with {:ok, ann} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth(), max_nodes: 4_096),
         {:ok, msg} <- LeiosFetch.decode_message(ann) do
      case msg do
        {:block_request, _} ->
          {:next_state, :lf_idle, data, [{:next_event, :info, {:mux_raw, @protocol_id, raw}}]}

        {:block_txs_request, _, _} ->
          {:next_state, :lf_idle, data, [{:next_event, :info, {:mux_raw, @protocol_id, raw}}]}

        _ ->
          ack_wire(data, raw_size)
          {:stop, {:shutdown, {:agency_violation, :lf_done, raw}}, data}
      end
    else
      _ ->
        ack_wire(data, raw_size)
        {:stop, {:shutdown, {:agency_violation, :lf_done, raw}}, data}
    end
  end

  defp handle_client_wire(raw, data) do
    raw_size = byte_size(raw)

    with {:ok, ann} <- Cbor.decode(raw, max_depth: Cbor.block_max_depth(), max_nodes: 4_096),
         {:ok, msg} <- LeiosFetch.decode_message(ann) do
      case msg do
        :done ->
          ack_wire(data, raw_size)
          {:next_state, :lf_done, data}

        {:block_request, {_slot, eb_hash}} ->
          res = serve_eb(eb_hash, data)
          ack_wire(data, raw_size)

          case res do
            :ok -> {:keep_state, data}
            {:error, reason} -> {:stop, {:shutdown, reason}, data}
          end

        {:block_txs_request, {_slot, eb_hash}, indices} ->
          res = serve_eb_txs(eb_hash, indices, data)
          ack_wire(data, raw_size)

          case res do
            :ok -> {:keep_state, data}
            {:error, reason} -> {:stop, {:shutdown, reason}, data}
          end

        other ->
          ack_wire(data, raw_size)
          {:stop, {:shutdown, {:unexpected_leios_fetch_client_msg, other}}, data}
      end
    else
      {:error, reason} ->
        ack_wire(data, raw_size)
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp ack_wire(data, bytes) do
    Mux.ack(data.mux, @protocol_id, bytes,
      role: :responder,
      max_msg_size: data.max_msg_size
    )
  end

  defp serve_eb(eb_hash, data) do
    case data.provider_mod.get_leios_eb(data.provider_arg, eb_hash) do
      {:ok, %{raw_eb: raw_eb}} when is_binary(raw_eb) ->
        safe_send(data.mux, LeiosFetch.encode_block(raw_eb))

      {:ok, %{refs: refs}} when is_list(refs) ->
        safe_send(data.mux, LeiosFetch.encode_block(refs))

      _ ->
        {:error, {:leios_eb_not_found, eb_hash}}
    end
  end

  @max_tx_request_indices 1_024
  @max_tx_response_bytes 4_194_304

  defp serve_eb_txs(_eb_hash, indices, _data) when length(indices) > @max_tx_request_indices do
    {:error, :leios_too_many_tx_indices_requested}
  end

  defp serve_eb_txs(eb_hash, indices, data) do
    with {:ok, %{refs: refs}} <- data.provider_mod.get_leios_eb(data.provider_arg, eb_hash),
         tx_count = length(refs),
         true <- Enum.all?(indices, &(&1 >= 0 and &1 < tx_count)),
         {:ok, rev_txs} <- fetch_txs_for_indices(refs, indices, data) do
      safe_send(data.mux, LeiosFetch.encode_block_txs(Enum.reverse(rev_txs)))
    else
      false -> {:error, :leios_tx_index_out_of_bounds}
      :not_found -> {:error, {:leios_eb_not_found, eb_hash}}
      {:error, _} = err -> err
    end
  end

  defp fetch_txs_for_indices(refs, indices, data) do
    Enum.reduce_while(indices, {:ok, {0, []}}, fn idx, {:ok, {acc_bytes, acc}} ->
      {tx_hash, _size} = Enum.at(refs, idx)

      case data.provider_mod.get_leios_tx(data.provider_arg, tx_hash) do
        {:ok, raw_tx} when is_binary(raw_tx) ->
          next_bytes = acc_bytes + byte_size(raw_tx)

          if next_bytes > @max_tx_response_bytes do
            {:halt, {:error, :leios_tx_response_too_large}}
          else
            {:cont, {:ok, {next_bytes, [raw_tx | acc]}}}
          end

        _ ->
          {:halt, {:error, :leios_txs_not_found}}
      end
    end)
    |> case do
      {:ok, {_bytes, rev_txs}} -> {:ok, rev_txs}
      {:error, _} = err -> err
    end
  end

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
