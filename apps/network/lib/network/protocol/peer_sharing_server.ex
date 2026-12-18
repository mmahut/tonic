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
          max_msg_size: max_msg_size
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
          handle_share_request(amount, data)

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

    case PeerSharing.decode_message(ann) do
      {:ok, {:share_request, amount}} ->
        handle_share_request(amount, data)

      _ ->
        {:stop, {:shutdown, {:agency_violation, :ps_done, ann.raw}}, data}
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
