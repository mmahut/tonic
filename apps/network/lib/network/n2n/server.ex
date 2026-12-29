defmodule Network.N2N.Server do
  use GenServer

  alias Network.Mux
  alias Network.N2N.InboundConnection
  alias Network.Protocol.Handshake

  def start_link(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  def port(server), do: GenServer.call(server, :port)
  def stats(server), do: GenServer.call(server, :stats)

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    host = Keyword.get(opts, :host, {0, 0, 0, 0})
    port = Keyword.get(opts, :port, 0)
    hard_limit = Keyword.get(opts, :hard_limit, 512)
    soft_limit = Keyword.get(opts, :soft_limit, 384)
    soft_delay_ms = Keyword.get(opts, :soft_delay_ms, 5_000)
    max_per_ip = Keyword.get(opts, :max_per_ip, 8)
    max_per_subnet = Keyword.get(opts, :max_per_subnet, 16)
    max_handshakes = Keyword.get(opts, :max_handshakes, 32)
    handshake_timeout_ms = Keyword.get(opts, :handshake_timeout_ms, 15_000)
    max_conn_lifetime_ms = Keyword.get(opts, :max_conn_lifetime_ms, 86_400_000)
    max_accepts_per_ip_window = Keyword.get(opts, :max_accepts_per_ip_window, 60)
    accept_churn_window_ms = Keyword.get(opts, :accept_churn_window_ms, 60_000)

    handshake_evict_grace_ms =
      Keyword.get(opts, :handshake_evict_grace_ms, min(2_000, div(handshake_timeout_ms, 2)))

    default_max_hs_per_ip = if max_per_ip > 8, do: max_per_ip, else: min(4, max_per_ip)
    max_handshakes_per_ip = Keyword.get(opts, :max_handshakes_per_ip, default_max_hs_per_ip)
    loopback_only = Keyword.get(opts, :loopback_only, false) == true

    with {:ok, listen_ip} <- parse_ip(host),
         base_tcp_opts = [
           :binary,
           {:ip, listen_ip},
           {:active, false},
           {:packet, :raw},
           {:reuseaddr, true},
           {:nodelay, true},
           {:backlog, 128}
         ],
         tcp_opts =
           if(tuple_size(listen_ip) == 8, do: [:inet6 | base_tcp_opts], else: base_tcp_opts),
         {:ok, conn_sup_pool} <-
           DynamicSupervisor.start_link(strategy: :one_for_one, max_children: hard_limit),
         {:ok, listen_socket} <- :gen_tcp.listen(port, tcp_opts) do
      {:ok, actual_port} = :inet.port(listen_socket)
      server_pid = self()

      acceptor =
        spawn_link(fn ->
          accept_loop(listen_socket, server_pid, conn_sup_pool, opts)
        end)

      {:ok,
       %{
         listen_socket: listen_socket,
         port: actual_port,
         acceptor: acceptor,
         conn_sup_pool: conn_sup_pool,
         opts: opts,
         hard_limit: hard_limit,
         soft_limit: soft_limit,
         soft_delay_ms: soft_delay_ms,
         max_per_ip: max_per_ip,
         max_per_subnet: max_per_subnet,
         max_handshakes: max_handshakes,
         max_handshakes_per_ip: max_handshakes_per_ip,
         handshake_timeout_ms: handshake_timeout_ms,
         handshake_evict_grace_ms: handshake_evict_grace_ms,
         max_conn_lifetime_ms: max_conn_lifetime_ms,
         max_accepts_per_ip_window: max_accepts_per_ip_window,
         accept_churn_window_ms: accept_churn_window_ms,
         accept_churn_by_ip: %{},
         connections: %{},
         handshakes: %{},
         child_monitors: %{},
         conn_causes: %{},
         by_ip: %{},
         by_subnet: %{},
         total_accepted: 0,
         loopback_only: loopback_only
       }}
    else
      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl true
  def handle_call(:port, _from, state) do
    {:reply, state.port, state}
  end

  def handle_call(:stats, _from, state) do
    {:reply,
     %{
       port: state.port,
       active_connections: map_size(state.connections),
       active_handshakes: map_size(state.handshakes),
       total_accepted: state.total_accepted
     }, state}
  end

  def handle_call({:admit_socket, ip}, _from, state) do
    do_admit_socket(ip, nil, state)
  end

  def handle_call({:admit_socket, ip, pid}, _from, state) do
    do_admit_socket(ip, pid, state)
  end

  def handle_call({:register_handshake_worker, token, pid}, _from, state) do
    case Map.get(state.handshakes, token) do
      %{ref: nil} = entry ->
        hs_ref = Process.monitor(pid)

        {:reply, :ok,
         %{state | handshakes: Map.put(state.handshakes, token, %{entry | ref: hs_ref, pid: pid})}}

      _ ->
        {:reply, :error, state}
    end
  end

  @impl true
  def handle_cast({:release_handshake, token}, state) do
    case Map.pop(state.handshakes, token) do
      {nil, _} ->
        {:noreply, state}

      {entry, rest} ->
        {:noreply, drop_handshake_entry(entry, %{state | handshakes: rest})}
    end
  end

  defp do_admit_socket(ip, pid, state) do
    now_ms = System.monotonic_time(:millisecond)
    state = maybe_evict_for_admission(state, now_ms)
    active = map_size(state.connections)
    in_hs = map_size(state.handshakes)
    ip_count = Map.get(state.by_ip, ip, 0)
    ip_hs_count = Enum.count(state.handshakes, fn {_t, h} -> h.ip == ip end)
    skey = subnet_key(ip)
    subnet_count = if skey, do: Map.get(state.by_subnet, skey, 0), else: 0
    {churn_exceeded?, next_churn} = check_accept_churn(ip, now_ms, state)

    cond do
      state.loopback_only and not loopback_ip?(ip) ->
        {:reply, {:reject, :loopback_only}, state}

      churn_exceeded? ->
        {:reply, {:reject, :ip_churn_limit}, %{state | accept_churn_by_ip: next_churn}}

      active + in_hs >= state.hard_limit ->
        {:reply, {:reject, :hard_limit}, state}

      in_hs >= state.max_handshakes ->
        {:reply, {:reject, :handshake_limit}, state}

      ip_hs_count >= state.max_handshakes_per_ip ->
        {:reply, {:reject, :per_ip_handshake_limit}, state}

      ip_count >= state.max_per_ip ->
        {:reply, {:reject, :per_ip_limit}, state}

      skey != nil and subnet_count >= state.max_per_subnet ->
        {:reply, {:reject, :subnet_limit}, state}

      true ->
        token = make_ref()
        hs_ref = if is_pid(pid), do: Process.monitor(pid), else: nil
        delay_ms = if active + in_hs >= state.soft_limit, do: state.soft_delay_ms, else: 0

        timer_ref =
          Process.send_after(
            self(),
            {:handshake_deadline, token},
            state.handshake_timeout_ms + delay_ms
          )

        next_subnets =
          if skey do
            Map.put(state.by_subnet, skey, subnet_count + 1)
          else
            state.by_subnet
          end

        entry = %{
          ref: hs_ref,
          pid: pid,
          ip: ip,
          started_ms: now_ms,
          timer_ref: timer_ref
        }

        next = %{
          state
          | handshakes: Map.put(state.handshakes, token, entry),
            by_ip: Map.put(state.by_ip, ip, ip_count + 1),
            by_subnet: next_subnets,
            accept_churn_by_ip: next_churn
        }

        {:reply, {:ok, token, delay_ms}, next}
    end
  end

  defp check_accept_churn(_ip, _now_ms, %{max_accepts_per_ip_window: cap} = state)
       when not is_integer(cap) or cap <= 0 do
    {false, state.accept_churn_by_ip}
  end

  defp check_accept_churn(ip, now_ms, state) do
    cutoff = now_ms - state.accept_churn_window_ms

    recent =
      state.accept_churn_by_ip
      |> Map.get(ip, [])
      |> Enum.filter(&(&1 >= cutoff))

    if length(recent) >= state.max_accepts_per_ip_window do
      {true, Map.put(state.accept_churn_by_ip, ip, recent)}
    else
      {false, Map.put(state.accept_churn_by_ip, ip, [now_ms | recent])}
    end
  end

  defp maybe_evict_for_admission(state, now_ms) do
    in_hs = map_size(state.handshakes)
    active = map_size(state.connections)

    if in_hs > 0 and (in_hs >= state.max_handshakes or active + in_hs >= state.hard_limit) do
      case Enum.min_by(state.handshakes, fn {_t, h} -> h.started_ms end) do
        {token, entry} when now_ms - entry.started_ms >= state.handshake_evict_grace_ms ->
          if is_pid(entry.pid), do: Process.exit(entry.pid, :kill)
          drop_handshake_entry(entry, %{state | handshakes: Map.delete(state.handshakes, token)})

        _ ->
          state
      end
    else
      state
    end
  end

  defp drop_handshake_entry(entry, state) do
    if is_reference(entry.timer_ref), do: Process.cancel_timer(entry.timer_ref)
    if is_reference(entry.ref), do: Process.demonitor(entry.ref, [:flush])

    %{
      state
      | by_ip: dec_ip(state.by_ip, entry.ip),
        by_subnet: dec_subnet(state.by_subnet, entry.ip)
    }
  end

  @impl true
  def handle_info({:handshake_deadline, token}, state) do
    case Map.pop(state.handshakes, token) do
      {nil, _} ->
        {:noreply, state}

      {entry, rest} ->
        if is_pid(entry.pid), do: Process.exit(entry.pid, :kill)
        {:noreply, drop_handshake_entry(entry, %{state | handshakes: rest})}
    end
  end

  def handle_info({:conn_lifetime_expired, conn_ref}, state) do
    case Map.get(state.connections, conn_ref) do
      {_token, conn_sup, _ip, _lt_ref} ->
        DynamicSupervisor.terminate_child(state.conn_sup_pool, conn_sup)
        {:noreply, state}

      _ ->
        {:noreply, state}
    end
  end

  def handle_info({:accepted_connection, token, conn_sup}, state) do
    case Map.pop(state.handshakes, token) do
      {%{ref: hs_ref, ip: ip, timer_ref: timer_ref}, handshakes} ->
        if is_reference(timer_ref), do: Process.cancel_timer(timer_ref)
        if is_reference(hs_ref), do: Process.demonitor(hs_ref, [:flush])
        conn_ref = Process.monitor(conn_sup)

        lt_ref =
          if is_integer(state.max_conn_lifetime_ms) and state.max_conn_lifetime_ms > 0 do
            Process.send_after(
              self(),
              {:conn_lifetime_expired, conn_ref},
              state.max_conn_lifetime_ms
            )
          else
            nil
          end

        child_pids =
          try do
            InboundConnection.pids(conn_sup)
          catch
            :exit, _ -> %{}
          end

        child_monitors =
          Enum.reduce(child_pids, state.child_monitors, fn
            {child_name, pid}, acc when is_pid(pid) ->
              Map.put(acc, Process.monitor(pid), {conn_sup, child_name})

            _, acc ->
              acc
          end)

        next = %{
          state
          | handshakes: handshakes,
            connections: Map.put(state.connections, conn_ref, {token, conn_sup, ip, lt_ref}),
            child_monitors: child_monitors,
            total_accepted: state.total_accepted + 1
        }

        maybe_notify_peer_count(state.opts, map_size(next.connections))
        {:noreply, next}

      {nil, _} ->
        DynamicSupervisor.terminate_child(state.conn_sup_pool, conn_sup)
        {:noreply, state}
    end
  end

  def handle_info({:DOWN, ref, :process, _pid, reason}, state) do
    case Map.pop(state.connections, ref) do
      {{_token, conn_sup, ip, lt_ref}, rest} ->
        if is_reference(lt_ref), do: Process.cancel_timer(lt_ref)
        {cause, next_causes} = Map.pop(state.conn_causes, conn_sup)
        effective_reason = if reason == :shutdown and cause != nil, do: cause, else: reason

        remaining_child_monitors =
          Enum.reduce(state.child_monitors, %{}, fn
            {mon_ref, {^conn_sup, _child_name}}, acc ->
              Process.demonitor(mon_ref, [:flush])
              acc

            {mon_ref, val}, acc ->
              Map.put(acc, mon_ref, val)
          end)

        maybe_notify_peer_count(state.opts, map_size(rest))
        maybe_notify_peer_disconnect(state.opts, ip, effective_reason)

        {:noreply,
         %{
           state
           | connections: rest,
             child_monitors: remaining_child_monitors,
             conn_causes: next_causes,
             by_ip: dec_ip(state.by_ip, ip),
             by_subnet: dec_subnet(state.by_subnet, ip)
         }}

      {nil, _} ->
        case Map.pop(state.child_monitors, ref) do
          {{conn_sup, child_name}, rest_child_mons} ->
            next_causes =
              if reason != :shutdown do
                Map.put_new(state.conn_causes, conn_sup, {child_name, reason})
              else
                state.conn_causes
              end

            {:noreply, %{state | child_monitors: rest_child_mons, conn_causes: next_causes}}

          {nil, _} ->
            case Enum.find(state.handshakes, fn {_t, h} -> h.ref == ref end) do
              {token, entry} ->
                if is_reference(entry.timer_ref), do: Process.cancel_timer(entry.timer_ref)

                {:noreply,
                 %{
                   state
                   | handshakes: Map.delete(state.handshakes, token),
                     by_ip: dec_ip(state.by_ip, entry.ip),
                     by_subnet: dec_subnet(state.by_subnet, entry.ip)
                 }}

              nil ->
                {:noreply, state}
            end
        end
    end
  end

  def handle_info({:EXIT, pid, reason}, %{acceptor: pid} = state) do
    {:stop, reason, state}
  end

  def handle_info({:EXIT, pid, reason}, %{conn_sup_pool: pid} = state) do
    {:stop, reason, state}
  end

  def handle_info({:EXIT, _pid, _reason}, state), do: {:noreply, state}

  @impl true
  def terminate(_reason, state) do
    if state.listen_socket, do: :gen_tcp.close(state.listen_socket)

    if state.conn_sup_pool && Process.alive?(state.conn_sup_pool),
      do: Supervisor.stop(state.conn_sup_pool, :shutdown)

    :ok
  catch
    _, _ -> :ok
  end

  defp accept_loop(listen_socket, server_pid, conn_sup_pool, opts) do
    case :gen_tcp.accept(listen_socket) do
      {:ok, socket} ->
        ip =
          case :inet.peername(socket) do
            {:ok, {addr, _port}} -> addr
            _ -> :unknown
          end

        case admit_socket(server_pid, ip) do
          {:ok, token, delay_ms} ->
            pid =
              spawn(fn ->
                handle_accepted_socket(socket, ip, server_pid, conn_sup_pool, opts)
              end)

            with :ok <- register_handshake_worker(server_pid, token, pid),
                 :ok <- :gen_tcp.controlling_process(socket, pid) do
              send(pid, {:socket_transferred, token, delay_ms})
            else
              _ ->
                Process.exit(pid, :kill)
                :gen_tcp.close(socket)
                GenServer.cast(server_pid, {:release_handshake, token})
            end

          {:reject, reason} ->
            :gen_tcp.close(socket)
            if reason in [:hard_limit, :handshake_limit], do: Process.sleep(10)
        end

        accept_loop(listen_socket, server_pid, conn_sup_pool, opts)

      {:error, :closed} ->
        exit(:listen_socket_closed)

      {:error, _reason} ->
        Process.sleep(50)
        accept_loop(listen_socket, server_pid, conn_sup_pool, opts)
    end
  end

  defp admit_socket(server_pid, ip) do
    GenServer.call(server_pid, {:admit_socket, ip}, 5_000)
  catch
    :exit, _ -> {:reject, :server_down}
  end

  defp register_handshake_worker(server_pid, token, pid) do
    GenServer.call(server_pid, {:register_handshake_worker, token, pid}, 5_000)
  catch
    :exit, _ -> :error
  end

  defp handle_accepted_socket(socket, ip, server_pid, conn_sup_pool, opts) do
    receive do
      {:socket_transferred, token, delay_ms} ->
        if delay_ms > 0, do: Process.sleep(delay_ms)
        do_handshake_and_start(socket, ip, token, server_pid, conn_sup_pool, opts)
    after
      5_000 ->
        :gen_tcp.close(socket)
        exit(:normal)
    end
  end

  defp do_handshake_and_start(socket, ip, token, server_pid, conn_sup_pool, opts) do
    hs_opts = [
      timeout_ms: Keyword.get(opts, :handshake_timeout_ms, 10_000),
      network_magic: Keyword.get(opts, :network_magic, 1),
      versions: Keyword.get(opts, :versions, Handshake.supported_responder_versions()),
      initiator_only: Keyword.get(opts, :initiator_only, false),
      peer_sharing: Keyword.get(opts, :peer_sharing, 0)
    ]

    case Handshake.accept(socket, hs_opts) do
      {:ok, hs} ->
        duplex = not hs.version_data.initiator_only

        conn_opts =
          opts
          |> Keyword.put(:conn_id, make_ref())
          |> Keyword.put(:socket, socket)
          |> Keyword.put(:handshake, hs)
          |> Keyword.put(:duplex, duplex)
          |> Keyword.put(:remote_ip, ip)

        spec = %{
          id: make_ref(),
          start: {InboundConnection, :start_link, [conn_opts]},
          restart: :temporary,
          type: :supervisor
        }

        case DynamicSupervisor.start_child(conn_sup_pool, spec) do
          {:ok, conn_sup} ->
            pids = InboundConnection.pids(conn_sup)

            with :ok <- :gen_tcp.controlling_process(socket, pids.mux),
                 :ok <- safe_activate(pids.mux) do
              send(server_pid, {:accepted_connection, token, conn_sup})
            else
              _ ->
                DynamicSupervisor.terminate_child(conn_sup_pool, conn_sup)
                :gen_tcp.close(socket)
            end

          {:error, _} ->
            :gen_tcp.close(socket)
        end

      _other ->
        :gen_tcp.close(socket)
    end
  end

  defp dec_ip(by_ip, ip) do
    case Map.get(by_ip, ip, 0) do
      n when n <= 1 -> Map.delete(by_ip, ip)
      n -> Map.put(by_ip, ip, n - 1)
    end
  end

  defp dec_subnet(by_subnet, ip) do
    case subnet_key(ip) do
      nil -> by_subnet
      key -> dec_ip(by_subnet, key)
    end
  end

  defp subnet_key({127, _, _, _}), do: nil
  defp subnet_key({0, 0, 0, 0, 0, 0, 0, 1}), do: nil

  defp subnet_key({0, 0, 0, 0, 0, 0xFFFF, hi, lo}) do
    if Bitwise.bsr(hi, 8) == 127 do
      nil
    else
      {:v4, Bitwise.bsr(hi, 8), Bitwise.band(hi, 0xFF), Bitwise.bsr(lo, 8)}
    end
  end

  defp subnet_key({a, b, c, _d}), do: {:v4, a, b, c}
  defp subnet_key({a, b, c, _d, _, _, _, _}), do: {:v6, a, b, c}
  defp subnet_key(_), do: nil

  defp safe_activate(mux) do
    Mux.activate(mux)
  catch
    :exit, reason -> {:error, reason}
  end

  defp maybe_notify_peer_count(opts, count) do
    case Keyword.get(opts, :on_connection_count) do
      fun when is_function(fun, 1) -> fun.(count)
      _ -> :ok
    end
  end

  defp maybe_notify_peer_disconnect(opts, ip, reason) do
    case Keyword.get(opts, :on_peer_disconnect) do
      fun when is_function(fun, 2) -> fun.(ip, reason)
      _ -> :ok
    end
  catch
    _, _ -> :ok
  end

  defp parse_ip(ip) when is_tuple(ip) and tuple_size(ip) in [4, 8], do: {:ok, ip}

  defp parse_ip(host) when is_binary(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, tuple} -> {:ok, tuple}
      {:error, _} -> {:error, {:invalid_listen_host, host}}
    end
  end

  defp parse_ip(other), do: {:error, {:invalid_listen_host, other}}

  defp loopback_ip?({127, _, _, _}), do: true
  defp loopback_ip?({0, 0, 0, 0, 0, 0, 0, 1}), do: true

  defp loopback_ip?({0, 0, 0, 0, 0, 0xFFFF, hi, _lo}) do
    Bitwise.bsr(hi, 8) == 127
  end

  defp loopback_ip?(_), do: false
end
