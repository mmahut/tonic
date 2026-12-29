defmodule Network.Protocol.PeerSharingServer do
  @behaviour :gen_statem

  alias Network.Mux
  alias Network.Protocol.PeerSharing

  @protocol_id 10
  @max_msg_size 5_760

  def protocol_id, do: @protocol_id
  def max_msg_size, do: @max_msg_size

  def transition(:ps_idle, {:recv, {:share_request, amount}})
      when is_integer(amount) and amount >= 0 and amount <= 255 do
    {:ok, :ps_busy}
  end

  def transition(:ps_idle, {:recv, :done}), do: {:ok, :ps_done}
  def transition(:ps_busy, {:send, :share_peers}), do: {:ok, :ps_idle}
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
    enabled = Keyword.get(opts, :enabled, true) == true
    provider = Keyword.get(opts, :provider)
    remote_ip = Keyword.get(opts, :remote_ip)
    on_peers_shared = Keyword.get(opts, :on_peers_shared)
    max_msg_size = Keyword.get(opts, :max_msg_size, @max_msg_size)
    rate_limit_burst = Keyword.get(opts, :rate_limit_burst, 4)
    rate_limit_interval_ms = Keyword.get(opts, :rate_limit_interval_ms, 1_000)

    case Mux.register(mux, @protocol_id, self(),
           role: :responder,
           max_msg_size: max_msg_size,
           max_depth: 32,
           one_by_one: true
         ) do
      :ok ->
        data = %{
          mux: mux,
          enabled: enabled,
          provider: provider,
          remote_ip: remote_ip,
          on_peers_shared: on_peers_shared,
          max_msg_size: max_msg_size,
          rate_limit_burst: rate_limit_burst,
          rate_limit_interval_ms: rate_limit_interval_ms,
          tokens: rate_limit_burst * 1.0,
          last_refill_ms: System.monotonic_time(:millisecond)
        }

        {:ok, :ps_idle, data}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  def ps_idle(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw),
      role: :responder,
      max_msg_size: data.max_msg_size
    )

    with {:ok, msg} <- PeerSharing.decode_message(ann),
         {:ok, next_state} <- transition(:ps_idle, {:recv, msg}) do
      case {msg, next_state} do
        {{:share_request, amount}, :ps_busy} ->
          case take_rate_token(data) do
            {:ok, next_data} ->
              handle_share_request(amount, next_data)

            {:error, :rate_limit_exceeded} ->
              {:stop, {:shutdown, :rate_limit_exceeded}, data}
          end

        {:done, :ps_done} ->
          {:next_state, :ps_done, data}
      end
    else
      {:error, reason} ->
        {:stop, {:shutdown, reason}, data}
    end
  end

  def ps_idle(:info, {:mux_closed, @protocol_id, reason}, data) do
    {:stop, {:shutdown, {:mux_closed, reason}}, data}
  end

  def ps_done(:info, {:mux_closed, @protocol_id, _reason}, data) do
    {:stop, :normal, data}
  end

  def ps_done(:info, {:mux_msg, @protocol_id, ann}, data) do
    Mux.ack(data.mux, @protocol_id, byte_size(ann.raw),
      role: :responder,
      max_msg_size: data.max_msg_size
    )

    {:stop, {:shutdown, {:agency_violation, :ps_done, ann.raw}}, data}
  end

  defp take_rate_token(%{rate_limit_burst: burst} = data) when burst <= 0, do: {:ok, data}

  defp take_rate_token(data) do
    now_ms = System.monotonic_time(:millisecond)
    elapsed_ms = max(now_ms - data.last_refill_ms, 0)
    interval = max(data.rate_limit_interval_ms, 1)
    refilled = min(data.rate_limit_burst * 1.0, data.tokens + elapsed_ms / interval)

    if refilled >= 1.0 do
      {:ok, %{data | tokens: refilled - 1.0, last_refill_ms: now_ms}}
    else
      {:error, :rate_limit_exceeded}
    end
  end

  defp handle_share_request(amount, data) do
    peers = select_peers(amount, data)
    {payload, sent_peers} = PeerSharing.encode_share_peers_within_limit(peers, data.max_msg_size)

    with {:ok, :ps_idle} <- transition(:ps_busy, {:send, :share_peers}),
         :ok <- safe_send(data.mux, payload) do
      notify_shared(data.on_peers_shared, length(sent_peers))
      {:next_state, :ps_idle, data}
    else
      {:error, reason} -> {:stop, {:shutdown, reason}, data}
    end
  end

  defp select_peers(0, _data), do: []
  defp select_peers(_amount, %{enabled: false}), do: []
  defp select_peers(_amount, %{provider: nil}), do: []

  defp select_peers(amount, %{provider: provider, remote_ip: remote_ip}) do
    capped = min(amount, PeerSharing.max_shared_peers())

    peers =
      case provider do
        {mod, arg} when is_atom(mod) ->
          mod.share_peers(arg, capped, remote_ip: remote_ip)

        fun when is_function(fun, 2) ->
          fun.(capped, remote_ip: remote_ip)

        fun when is_function(fun, 1) ->
          fun.(capped)
      end

    if is_list(peers), do: Enum.take(peers, capped), else: []
  catch
    _, _ -> []
  end

  defp notify_shared(fun, count) when is_function(fun, 1) do
    fun.(count)
  catch
    _, _ -> :ok
  end

  defp notify_shared(_fun, _count), do: :ok

  defp safe_send(mux, payload) do
    Mux.send_payload(mux, @protocol_id, :responder, payload)
  catch
    :exit, reason -> {:error, {:mux_exit, reason}}
  end
end
