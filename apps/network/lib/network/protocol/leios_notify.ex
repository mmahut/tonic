defmodule Network.Protocol.LeiosNotify do
  @behaviour :gen_statem

  import Bitwise

  alias Cbor.Annotated
  alias Network.{Mux, Point}

  @protocol_id 18
  @max_msg_size 2_097_152
  @busy_timeout_ms :infinity
  @quit_timeout_ms 10_000

  def protocol_id, do: @protocol_id
  def max_msg_size, do: @max_msg_size
  def busy_timeout_ms, do: @busy_timeout_ms
  def quit_timeout_ms, do: @quit_timeout_ms

  def encode_done, do: Cbor.encode({:array, [{:uint, 0}]})
  def encode_quit, do: Cbor.encode({:array, [{:uint, 1}]})
  def encode_canceled, do: Cbor.encode({:array, [{:uint, 2}]})
  def encode_request_next, do: Cbor.encode({:array, [{:uint, 3}]})

  def encode_block_announcement(wrapped_header) do
    Cbor.encode({:array, [{:uint, 4}, Point.encode_wrapped_header(wrapped_header)]})
  end

  def encode_block_offer({slot, eb_hash} = point, size)
      when is_integer(slot) and slot >= 0 and is_binary(eb_hash) and byte_size(eb_hash) == 32 and
             is_integer(size) and size >= 0 and size <= 0xFFFF_FFFF do
    Cbor.encode({:array, [{:uint, 5}, Point.encode_point(point), {:uint, size}]})
  end

  def encode_block_txs_offer({slot, eb_hash} = point)
      when is_integer(slot) and slot >= 0 and is_binary(eb_hash) and byte_size(eb_hash) == 32 do
    Cbor.encode({:array, [{:uint, 6}, Point.encode_point(point)]})
  end

  def encode_votes(votes) when is_list(votes) and votes != [] do
    encoded =
      Enum.map(votes, fn
        %{rb_hash: rb_hash, voter_id: voter_id, signature: sig} ->
          {:array, [{:bytes, rb_hash}, {:uint, voter_id}, {:bytes, sig}]}

        {rb_hash, voter_id, sig} ->
          {:array, [{:bytes, rb_hash}, {:uint, voter_id}, {:bytes, sig}]}
      end)

    Cbor.encode({:array, [{:uint, 7}, {:array, encoded}]})
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 0}}]}}) do
    {:ok, :done}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 1}}]}}) do
    {:ok, :quit}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 2}}]}}) do
    {:ok, :canceled}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 3}}]}}) do
    {:ok, :request_next}
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 4}}, header_ann]}}) do
    case decode_announcement_header(header_ann) do
      {:ok, header} -> {:ok, {:block_announcement, header}}
      {:error, _} = err -> err
    end
  end

  def decode_message(%Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:uint, 5}},
             point_ann,
             %Annotated{term: {:uint, size}}
           ]}
      })
      when size >= 0 and size <= 0xFFFF_FFFF do
    with {:ok, {slot, eb_hash} = point} when is_integer(slot) and byte_size(eb_hash) == 32 <-
           Point.decode_point(point_ann) do
      {:ok, {:block_offer, point, size}}
    else
      {:ok, _} -> {:error, :invalid_leios_block_offer_point}
      {:error, _} = err -> err
    end
  end

  def decode_message(%Annotated{term: {:array, [%Annotated{term: {:uint, 6}}, point_ann]}}) do
    with {:ok, {slot, eb_hash} = point} when is_integer(slot) and byte_size(eb_hash) == 32 <-
           Point.decode_point(point_ann) do
      {:ok, {:block_txs_offer, point}}
    else
      {:ok, _} -> {:error, :invalid_leios_txs_offer_point}
      {:error, _} = err -> err
    end
  end

  def decode_message(%Annotated{
        term: {:array, [%Annotated{term: {:uint, 7}}, %Annotated{term: {k, vote_anns}}]}
      })
      when k in [:array, :array_indef] and length(vote_anns) in 1..16 do
    decode_votes(vote_anns)
  end

  def decode_message(_), do: {:error, :invalid_leios_notify_message}

  def transition(:ln_idle, {:send, :request_next}), do: {:ok, :ln_busy}
  def transition(:ln_idle, {:send, :quit}), do: {:ok, :ln_quit}
  def transition(:ln_busy, {:recv, :canceled}), do: {:ok, :ln_idle}
  def transition(:ln_busy, {:recv, :block_announcement}), do: {:ok, :ln_idle}
  def transition(:ln_busy, {:recv, :block_offer}), do: {:ok, :ln_idle}
  def transition(:ln_busy, {:recv, :block_txs_offer}), do: {:ok, :ln_idle}
  def transition(:ln_busy, {:recv, :votes}), do: {:ok, :ln_idle}
  def transition(:ln_quit, {:recv, :done}), do: {:ok, :ln_done}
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

  def request_next(pid, timeout \\ 5_000), do: :gen_statem.call(pid, :request_next, timeout)
  def quit(pid, timeout \\ 5_000), do: :gen_statem.call(pid, :quit, timeout)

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
          subscriber: Keyword.get(opts, :subscriber),
          auto_request: Keyword.get(opts, :auto_request, true),
          max_msg_size: max_msg_size,
          busy_timeout_ms: Keyword.get(opts, :busy_timeout_ms, @busy_timeout_ms),
          quit_timeout_ms: Keyword.get(opts, :quit_timeout_ms, @quit_timeout_ms),
          pending_from: nil
        }

        actions =
          if data.auto_request do
            [{:next_event, :internal, :auto_request}]
          else
            []
          end

        {:ok, :ln_idle, data, actions}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def ln_idle(:internal, :auto_request, data) do
    with {:ok, :ln_busy} <- transition(:ln_idle, {:send, :request_next}),
         :ok <- safe_send(data.mux, @protocol_id, encode_request_next()) do
      {:next_state, :ln_busy, data, state_timeout_action(data.busy_timeout_ms, :busy_timeout)}
    else
      {:error, reason} -> {:stop, {:shutdown, reason}, data}
    end
  end

  def ln_idle({:call, from}, :request_next, data) do
    with {:ok, :ln_busy} <- transition(:ln_idle, {:send, :request_next}),
         :ok <- safe_send(data.mux, @protocol_id, encode_request_next()) do
      {:next_state, :ln_busy, %{data | pending_from: from},
       state_timeout_action(data.busy_timeout_ms, :busy_timeout)}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def ln_idle({:call, from}, :quit, data) do
    with {:ok, :ln_quit} <- transition(:ln_idle, {:send, :quit}),
         :ok <- safe_send(data.mux, @protocol_id, encode_quit()) do
      {:next_state, :ln_quit, %{data | pending_from: from},
       [{:state_timeout, data.quit_timeout_ms, :quit_timeout}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}]}
    end
  end

  def ln_idle(:info, {:mux_raw, @protocol_id, raw}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :ln_idle, raw}}, data}
  end

  def ln_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :ln_idle, ann.raw}}, data}
  end

  def ln_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def ln_busy(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_busy_wire(raw, fn -> decode_raw_message(raw) end, data)
  end

  def ln_busy(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_busy_wire(ann.raw, fn -> decode_message(ann) end, data)
  end

  def ln_busy(:state_timeout, :busy_timeout, data) do
    reply_if_present(data.pending_from, {:error, :leios_notify_busy_timeout})
    {:stop, {:shutdown, :leios_notify_busy_timeout}, data}
  end

  def ln_busy({:call, from}, :quit, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def ln_busy({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def ln_busy(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_if_present(data.pending_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def ln_quit(:info, {:mux_raw, @protocol_id, raw}, data) do
    handle_quit_wire(raw, fn -> decode_raw_message(raw) end, data)
  end

  def ln_quit(:info, {:mux_msg, @protocol_id, ann}, data) do
    handle_quit_wire(ann.raw, fn -> decode_message(ann) end, data)
  end

  def ln_quit(:state_timeout, :quit_timeout, data) do
    reply_if_present(data.pending_from, {:error, :leios_notify_quit_timeout})
    {:stop, {:shutdown, :leios_notify_quit_timeout}, data}
  end

  def ln_quit({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :quitting}}]}
  end

  def ln_quit(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_if_present(data.pending_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def ln_done({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :done}}]}
  end

  def ln_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def ln_done(:info, {:mux_raw, @protocol_id, raw}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :ln_done, raw}}, data}
  end

  def ln_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :ln_done, ann.raw}}, data}
  end

  defp handle_busy_wire(raw, decode_fn, data) do
    raw_size = byte_size(raw)

    if raw_size > data.max_msg_size do
      Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
      err = {:message_size_exceeded, @protocol_id, raw_size, data.max_msg_size}
      reply_if_present(data.pending_from, {:error, err})
      {:stop, {:shutdown, err}, data}
    else
      with {:ok, decoded} <- decode_fn.(),
           {:ok, :ln_idle} <- transition(:ln_busy, {:recv, msg_tag(decoded)}) do
        Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
        notify_subscriber(data.subscriber, decoded)
        reply_if_present(data.pending_from, {:ok, decoded})
        next = %{data | pending_from: nil}

        actions =
          if data.auto_request do
            [{:next_event, :internal, :auto_request}]
          else
            []
          end

        {:next_state, :ln_idle, next, actions}
      else
        {:error, reason} ->
          Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
          reply_if_present(data.pending_from, {:error, reason})
          {:stop, {:shutdown, reason}, data}
      end
    end
  end

  defp handle_quit_wire(raw, decode_fn, data) do
    raw_size = byte_size(raw)

    with {:ok, :done} <- decode_fn.(),
         {:ok, :ln_done} <- transition(:ln_quit, {:recv, :done}) do
      Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
      reply_if_present(data.pending_from, :ok)
      {:stop, :normal, %{data | pending_from: nil}}
    else
      {:error, reason} ->
        Mux.ack(data.mux, @protocol_id, raw_size, max_msg_size: data.max_msg_size)
        reply_if_present(data.pending_from, {:error, reason})
        {:stop, {:shutdown, reason}, data}
    end
  end

  defp decode_announcement_header(%Annotated{
         term: {:tag, 24, %Annotated{term: {:bytes, inner_raw}}}
       })
       when byte_size(inner_raw) <= 65_535 do
    with {:ok, inner_ann} <- Cbor.decode(inner_raw, max_depth: 32, max_nodes: 256) do
      Point.decode_wrapped_header(inner_ann)
    end
  end

  defp decode_announcement_header(%Annotated{
         term: {:tag, 24, %Annotated{term: {:bytes, _inner_raw}}}
       }) do
    {:error, :leios_header_too_large}
  end

  defp decode_announcement_header(header_ann) do
    Point.decode_wrapped_header(header_ann)
  end

  defp decode_votes(vote_anns) do
    vote_anns
    |> Enum.reduce_while({:ok, []}, fn
      %Annotated{
        term:
          {:array,
           [
             %Annotated{term: {:bytes, rb_hash}},
             %Annotated{term: {:uint, voter_id}},
             %Annotated{term: {:bytes, sig}}
           ]}
      },
      {:ok, acc}
      when byte_size(rb_hash) == 32 and voter_id >= 0 and voter_id <= 65_535 and
             byte_size(sig) == 48 ->
        if (:binary.at(sig, 0) &&& 0x80) != 0 do
          {:cont, {:ok, [%{rb_hash: rb_hash, voter_id: voter_id, signature: sig} | acc]}}
        else
          {:halt, {:error, :uncompressed_leios_vote_signature}}
        end

      _, _ ->
        {:halt, {:error, :invalid_leios_vote}}
    end)
    |> case do
      {:ok, rev} -> {:ok, {:votes, Enum.reverse(rev)}}
      {:error, _} = err -> err
    end
  end

  defp decode_raw_message(raw) do
    with {:ok, ann} <- Cbor.decode(raw, max_depth: 64, max_nodes: 4_096) do
      decode_message(ann)
    end
  end

  defp notify_subscriber(nil, _event), do: :ok

  defp notify_subscriber(pid, event) when is_pid(pid),
    do: send(pid, {:leios_notify, self(), event})

  defp msg_tag({tag, _}), do: tag
  defp msg_tag({tag, _, _}), do: tag
  defp msg_tag(tag), do: tag

  defp state_timeout_action(:infinity, _name), do: []

  defp state_timeout_action(ms, name) when is_integer(ms) and ms > 0,
    do: [{:state_timeout, ms, name}]

  defp safe_send(mux, proto_id, payload) do
    Mux.send_payload(mux, proto_id, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end

  defp reply_if_present(nil, _reply), do: :ok
  defp reply_if_present(from, reply), do: :gen_statem.reply(from, reply)
end
