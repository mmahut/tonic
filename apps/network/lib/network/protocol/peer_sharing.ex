defmodule Network.Protocol.PeerSharing do
  @behaviour :gen_statem

  alias Cbor.Annotated
  alias Network.Mux

  @protocol_id 10
  @max_msg_size 5_760
  @max_shared_peers 230
  @busy_timeout_ms 60_000

  def protocol_id, do: @protocol_id
  def max_msg_size, do: @max_msg_size
  def max_shared_peers, do: @max_shared_peers
  def busy_timeout_ms, do: @busy_timeout_ms

  def encode_share_request(amount) when is_integer(amount) and amount >= 0 and amount <= 255 do
    Cbor.encode({:array, [{:uint, 0}, {:uint, amount}]})
  end

  def encode_share_peers(peers) when is_list(peers) do
    Cbor.encode({:array, [{:uint, 1}, {:array, Enum.map(peers, &encode_peer_address_term/1)}]})
  end

  def encode_share_peers_within_limit(peers, max_bytes \\ @max_msg_size)
      when is_list(peers) and is_integer(max_bytes) and max_bytes > 0 do
    capped = Enum.take(peers, @max_shared_peers)

    {included_rev, _count} =
      Enum.reduce_while(capped, {[], 0}, fn peer, {acc, count} ->
        candidate_rev = [peer | acc]
        candidate = Enum.reverse(candidate_rev)
        bin = encode_share_peers(candidate)

        if byte_size(bin) <= max_bytes do
          {:cont, {candidate_rev, count + 1}}
        else
          {:halt, {acc, count}}
        end
      end)

    included = Enum.reverse(included_rev)
    {encode_share_peers(included), included}
  end

  def encode_done do
    Cbor.encode({:array, [{:uint, 2}]})
  end

  def encode_peer_address_term(%{ip: ip, port: port}), do: encode_peer_address_term({ip, port})

  def encode_peer_address_term({{a, b, c, d}, port})
      when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 and port in 0..65_535 do
    <<word::32-little>> = <<a, b, c, d>>
    {:array, [{:uint, 0}, {:uint, word}, {:uint, port}]}
  end

  def encode_peer_address_term({{a, b, c, d, e, f, g, h}, port})
      when a in 0..65_535 and b in 0..65_535 and c in 0..65_535 and d in 0..65_535 and
             e in 0..65_535 and f in 0..65_535 and g in 0..65_535 and h in 0..65_535 and
             port in 0..65_535 do
    <<w1::32-big, w2::32-big, w3::32-big, w4::32-big>> =
      <<a::16-big, b::16-big, c::16-big, d::16-big, e::16-big, f::16-big, g::16-big, h::16-big>>

    {:array, [{:uint, 1}, {:uint, w1}, {:uint, w2}, {:uint, w3}, {:uint, w4}, {:uint, port}]}
  end

  def decode_peer_address(%Annotated{
        term:
          {k,
           [
             %Annotated{term: {:uint, 0}},
             %Annotated{term: {:uint, word}},
             %Annotated{term: {:uint, port}}
           ]}
      })
      when k in [:array, :array_indef] and word >= 0 and word <= 0xFFFF_FFFF and port >= 0 and
             port <= 65_535 do
    <<a, b, c, d>> = <<word::32-little>>
    {:ok, %{ip: {a, b, c, d}, port: port}}
  end

  def decode_peer_address(%Annotated{
        term:
          {k,
           [
             %Annotated{term: {:uint, 1}},
             %Annotated{term: {:uint, w1}},
             %Annotated{term: {:uint, w2}},
             %Annotated{term: {:uint, w3}},
             %Annotated{term: {:uint, w4}},
             %Annotated{term: {:uint, port}}
           ]}
      })
      when k in [:array, :array_indef] and w1 >= 0 and w1 <= 0xFFFF_FFFF and w2 >= 0 and
             w2 <= 0xFFFF_FFFF and w3 >= 0 and w3 <= 0xFFFF_FFFF and w4 >= 0 and
             w4 <= 0xFFFF_FFFF and port >= 0 and port <= 65_535 do
    <<a::16-big, b::16-big, c::16-big, d::16-big, e::16-big, f::16-big, g::16-big, h::16-big>> =
      <<w1::32-big, w2::32-big, w3::32-big, w4::32-big>>

    {:ok, %{ip: {a, b, c, d, e, f, g, h}, port: port}}
  end

  def decode_peer_address(_), do: {:error, :invalid_peer_address}

  def decode_message(%Annotated{
        term: {k, [%Annotated{term: {:uint, 0}}, %Annotated{term: {:uint, amount}}]}
      })
      when k in [:array, :array_indef] and amount >= 0 and amount <= 255 do
    {:ok, {:share_request, amount}}
  end

  def decode_message(%Annotated{
        term: {k1, [%Annotated{term: {:uint, 1}}, %Annotated{term: {k2, addr_anns}}]}
      })
      when k1 in [:array, :array_indef] and k2 in [:array, :array_indef] do
    addr_anns
    |> Enum.reduce_while({:ok, []}, fn addr_ann, {:ok, acc} ->
      case decode_peer_address(addr_ann) do
        {:ok, addr} -> {:cont, {:ok, [addr | acc]}}
        {:error, _} = err -> {:halt, err}
      end
    end)
    |> case do
      {:ok, rev} -> {:ok, {:share_peers, Enum.reverse(rev)}}
      {:error, _} = err -> err
    end
  end

  def decode_message(%Annotated{term: {k, [%Annotated{term: {:uint, 2}}]}})
      when k in [:array, :array_indef] do
    {:ok, :done}
  end

  def decode_message(_), do: {:error, :invalid_peer_sharing_message}

  def transition(:ps_idle, {:send, {:share_request, amount}})
      when is_integer(amount) and amount >= 0 and amount <= 255 do
    {:ok, :ps_busy}
  end

  def transition(:ps_idle, {:send, :done}), do: {:ok, :ps_done}

  def transition(:ps_busy, {:recv, {:share_peers, peers}}) when is_list(peers),
    do: {:ok, :ps_idle}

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

  def share_request(pid, amount, timeout \\ 65_000)
      when is_integer(amount) and amount >= 0 and amount <= 255 do
    :gen_statem.call(pid, {:share_request, amount}, timeout)
  end

  def stop(pid, timeout \\ 5_000), do: :gen_statem.call(pid, :done, timeout)

  @impl :gen_statem
  def callback_mode, do: :state_functions

  @impl :gen_statem
  def init(opts) do
    mux = Keyword.fetch!(opts, :mux)
    enabled = Keyword.get(opts, :enabled, true) == true
    busy_timeout_ms = Keyword.get(opts, :busy_timeout_ms, @busy_timeout_ms)
    max_msg_size = Keyword.get(opts, :max_msg_size, @max_msg_size)

    case Mux.register(mux, @protocol_id, self(),
           max_msg_size: max_msg_size,
           max_depth: 32,
           one_by_one: true
         ) do
      :ok ->
        data = %{
          mux: mux,
          enabled: enabled,
          busy_timeout_ms: busy_timeout_ms,
          max_msg_size: max_msg_size,
          requested_amount: nil,
          pending_from: nil
        }

        {:ok, :ps_idle, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def ps_idle({:call, from}, {:share_request, _amount}, %{enabled: false}) do
    {:keep_state_and_data, [{:reply, from, {:error, :peer_sharing_disabled}}]}
  end

  def ps_idle({:call, from}, {:share_request, amount}, data)
      when is_integer(amount) and amount >= 0 and amount <= 255 do
    with {:ok, :ps_busy} <- transition(:ps_idle, {:send, {:share_request, amount}}),
         :ok <- safe_send(data.mux, encode_share_request(amount)) do
      next_data = %{data | requested_amount: amount, pending_from: from}

      {:next_state, :ps_busy, next_data, [{:state_timeout, data.busy_timeout_ms, :busy_timeout}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}], data}
    end
  end

  def ps_idle({:call, from}, {:share_request, _amount}, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :invalid_peer_sharing_amount}}]}
  end

  def ps_idle({:call, from}, :done, %{enabled: false} = data) do
    {:next_state, :ps_done, data, [{:reply, from, :ok}]}
  end

  def ps_idle({:call, from}, :done, data) do
    with {:ok, :ps_done} <- transition(:ps_idle, {:send, :done}),
         :ok <- safe_send(data.mux, encode_done()) do
      {:next_state, :ps_done, data, [{:reply, from, :ok}]}
    else
      {:error, reason} ->
        {:stop_and_reply, {:shutdown, reason}, [{:reply, from, {:error, reason}}], data}
    end
  end

  def ps_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :ps_idle, ann.raw}}, data}
  end

  def ps_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def ps_busy(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: data.max_msg_size)

    with {:ok, {:share_peers, peers} = msg} <- decode_message(ann),
         {:ok, :ps_idle} <- transition(:ps_busy, {:recv, msg}) do
      if length(peers) > data.requested_amount do
        err = {:too_many_peers_shared, length(peers), data.requested_amount}
        reply_if_present(data.pending_from, {:error, err})
        {:stop, {:shutdown, err}, %{data | pending_from: nil, requested_amount: nil}}
      else
        reply_if_present(data.pending_from, {:ok, peers})
        {:next_state, :ps_idle, %{data | pending_from: nil, requested_amount: nil}}
      end
    else
      {:error, reason} ->
        reply_if_present(data.pending_from, {:error, reason})
        {:stop, {:shutdown, reason}, %{data | pending_from: nil, requested_amount: nil}}
    end
  end

  def ps_busy(:state_timeout, :busy_timeout, data) do
    reply_if_present(data.pending_from, {:error, :peer_sharing_busy_timeout})
    {:stop, {:shutdown, :peer_sharing_busy_timeout}, %{data | pending_from: nil}}
  end

  def ps_busy({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :busy}}]}
  end

  def ps_busy(:info, {:mux_closed, @protocol_id, reason}, data) do
    reply_if_present(data.pending_from, {:error, {:mux_closed, reason}})
    {:stop, {:shutdown, {:mux_closed, reason}}, %{data | pending_from: nil}}
  end

  def ps_done({:call, from}, _req, _data) do
    {:keep_state_and_data, [{:reply, from, {:error, :done}}]}
  end

  def ps_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def ps_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw), max_msg_size: data.max_msg_size)
    {:stop, {:shutdown, {:agency_violation, :ps_done, ann.raw}}, data}
  end

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end

  defp reply_if_present(nil, _reply), do: :ok
  defp reply_if_present(from, reply), do: :gen_statem.reply(from, reply)
end
