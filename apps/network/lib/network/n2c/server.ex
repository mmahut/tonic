defmodule Network.N2C.Server do
  use GenServer

  alias Network.Mux
  alias Network.N2C.Connection
  alias Network.Protocol.HandshakeN2C

  def start_link(opts) do
    {gen_opts, server_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, server_opts, gen_opts)
  end

  def socket_path(server), do: GenServer.call(server, :socket_path)
  def stats(server), do: GenServer.call(server, :stats)

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    socket_path = Keyword.fetch!(opts, :socket_path)
    hard_limit = Keyword.get(opts, :hard_limit, 64)
    max_handshakes = Keyword.get(opts, :max_handshakes, 16)
    handshake_timeout_ms = Keyword.get(opts, :handshake_timeout_ms, 15_000)

    handshake_evict_grace_ms =
      Keyword.get(opts, :handshake_evict_grace_ms, min(2_000, div(handshake_timeout_ms, 2)))

    File.mkdir_p!(Path.dirname(socket_path))

    if socket_in_use?(socket_path) do
      {:stop, {:socket_in_use, socket_path}}
    else
      File.rm(socket_path)

      listen_opts = [
        :binary,
        {:ifaddr, {:local, String.to_charlist(socket_path)}},
        {:active, false},
        {:packet, :raw},
        {:backlog, 64}
      ]

      with {:ok, conn_sup_pool} <-
             DynamicSupervisor.start_link(strategy: :one_for_one, max_children: hard_limit),
           {:ok, listen_socket} <- :gen_tcp.listen(0, listen_opts),
           :ok <- File.chmod(socket_path, Keyword.get(opts, :socket_mode, 0o600)) do
        server_pid = self()

        acceptor =
          spawn_link(fn ->
            accept_loop(listen_socket, server_pid, conn_sup_pool, opts)
          end)

        {:ok,
         %{
           socket_path: socket_path,
           listen_socket: listen_socket,
           acceptor: acceptor,
           conn_sup_pool: conn_sup_pool,
           hard_limit: hard_limit,
           max_handshakes: max_handshakes,
           handshake_timeout_ms: handshake_timeout_ms,
           handshake_evict_grace_ms: handshake_evict_grace_ms,
           opts: opts,
           connections: %{},
           handshakes: %{},
           total_accepted: 0
         }}
      else
        {:error, reason} ->
          {:stop, reason}
      end
    end
  end

  @impl true
  def handle_call(:socket_path, _from, state) do
    {:reply, state.socket_path, state}
  end

  def handle_call(:stats, _from, state) do
    {:reply,
     %{
       socket_path: state.socket_path,
       active_connections: map_size(state.connections),
       active_handshakes: map_size(state.handshakes),
       total_accepted: state.total_accepted
     }, state}
  end

  def handle_call({:admit_socket, pid}, _from, state) do
    now_ms = System.monotonic_time(:millisecond)
    state = maybe_evict_for_admission(state, now_ms)
    active = map_size(state.connections)
    in_hs = map_size(state.handshakes)

    cond do
      active + in_hs >= state.hard_limit ->
        {:reply, {:reject, :hard_limit}, state}

      in_hs >= state.max_handshakes ->
        {:reply, {:reject, :handshake_limit}, state}

      true ->
        token = make_ref()
        hs_ref = Process.monitor(pid)

        timer_ref =
          Process.send_after(self(), {:handshake_deadline, token}, state.handshake_timeout_ms)

        entry = %{ref: hs_ref, pid: pid, started_ms: now_ms, timer_ref: timer_ref}
        {:reply, {:ok, token}, %{state | handshakes: Map.put(state.handshakes, token, entry)}}
    end
  end

  defp maybe_evict_for_admission(state, now_ms) do
    in_hs = map_size(state.handshakes)
    active = map_size(state.connections)

    if in_hs > 0 and (in_hs >= state.max_handshakes or active + in_hs >= state.hard_limit) do
      case Enum.min_by(state.handshakes, fn {_t, h} -> h.started_ms end) do
        {token, entry} when now_ms - entry.started_ms >= state.handshake_evict_grace_ms ->
          if is_reference(entry.timer_ref), do: Process.cancel_timer(entry.timer_ref)
          if is_reference(entry.ref), do: Process.demonitor(entry.ref, [:flush])
          if is_pid(entry.pid), do: Process.exit(entry.pid, :kill)
          %{state | handshakes: Map.delete(state.handshakes, token)}

        _ ->
          state
      end
    else
      state
    end
  end

  @impl true
  def handle_info({:handshake_deadline, token}, state) do
    case Map.pop(state.handshakes, token) do
      {nil, _} ->
        {:noreply, state}

      {entry, rest} ->
        if is_reference(entry.timer_ref), do: Process.cancel_timer(entry.timer_ref)
        if is_reference(entry.ref), do: Process.demonitor(entry.ref, [:flush])
        if is_pid(entry.pid), do: Process.exit(entry.pid, :kill)
        {:noreply, %{state | handshakes: rest}}
    end
  end

  def handle_info({:accepted_connection, token, conn_sup}, state) do
    case Map.pop(state.handshakes, token) do
      {%{ref: hs_ref, timer_ref: timer_ref}, handshakes} when is_reference(hs_ref) ->
        if is_reference(timer_ref), do: Process.cancel_timer(timer_ref)
        Process.demonitor(hs_ref, [:flush])
        conn_ref = Process.monitor(conn_sup)

        next = %{
          state
          | handshakes: handshakes,
            connections: Map.put(state.connections, conn_ref, conn_sup),
            total_accepted: state.total_accepted + 1
        }

        maybe_notify_client_count(state.opts, map_size(next.connections))
        {:noreply, next}

      {nil, _} ->
        DynamicSupervisor.terminate_child(state.conn_sup_pool, conn_sup)
        {:noreply, state}
    end
  end

  def handle_info({:DOWN, ref, :process, _pid, _reason}, state) do
    case Map.pop(state.connections, ref) do
      {nil, _} ->
        case Enum.find(state.handshakes, fn {_t, h} -> h.ref == ref end) do
          {token, entry} ->
            if is_reference(entry.timer_ref), do: Process.cancel_timer(entry.timer_ref)
            {:noreply, %{state | handshakes: Map.delete(state.handshakes, token)}}

          nil ->
            {:noreply, state}
        end

      {_conn_sup, rest} ->
        maybe_notify_client_count(state.opts, map_size(rest))
        {:noreply, %{state | connections: rest}}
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

    File.rm(state.socket_path)
    :ok
  catch
    _, _ -> :ok
  end

  defp socket_in_use?(socket_path) do
    if File.exists?(socket_path) do
      case :gen_tcp.connect(
             {:local, String.to_charlist(socket_path)},
             0,
             [:binary, active: false],
             200
           ) do
        {:ok, s} ->
          :gen_tcp.close(s)
          true

        {:error, _} ->
          false
      end
    else
      false
    end
  end

  defp accept_loop(listen_socket, server_pid, conn_sup_pool, opts) do
    case :gen_tcp.accept(listen_socket) do
      {:ok, socket} ->
        pid =
          spawn(fn ->
            handle_accepted_socket(socket, server_pid, conn_sup_pool, opts)
          end)

        case admit_socket(server_pid, pid) do
          {:ok, token} ->
            case :gen_tcp.controlling_process(socket, pid) do
              :ok ->
                send(pid, {:socket_transferred, token})

              {:error, _} ->
                Process.exit(pid, :kill)
                :gen_tcp.close(socket)
            end

          {:reject, _reason} ->
            Process.exit(pid, :kill)
            :gen_tcp.close(socket)
        end

        accept_loop(listen_socket, server_pid, conn_sup_pool, opts)

      {:error, :closed} ->
        exit(:listen_socket_closed)

      {:error, _reason} ->
        Process.sleep(50)
        accept_loop(listen_socket, server_pid, conn_sup_pool, opts)
    end
  end

  defp admit_socket(server_pid, pid) do
    GenServer.call(server_pid, {:admit_socket, pid}, 5_000)
  catch
    :exit, _ -> {:reject, :server_down}
  end

  defp handle_accepted_socket(socket, server_pid, conn_sup_pool, opts) do
    receive do
      {:socket_transferred, token} ->
        do_handshake_and_start(socket, token, server_pid, conn_sup_pool, opts)
    after
      5_000 ->
        :gen_tcp.close(socket)
        exit(:normal)
    end
  end

  defp do_handshake_and_start(socket, token, server_pid, conn_sup_pool, opts) do
    hs_opts = [
      timeout_ms: Keyword.get(opts, :handshake_timeout_ms, 10_000),
      network_magic: Keyword.get(opts, :network_magic, 1),
      versions: Keyword.get(opts, :versions, HandshakeN2C.supported_versions())
    ]

    case HandshakeN2C.accept(socket, hs_opts) do
      {:ok, hs} ->
        conn_opts =
          opts
          |> Keyword.put(:conn_id, make_ref())
          |> Keyword.put(:socket, socket)
          |> Keyword.put(:handshake, hs)

        spec = %{
          id: make_ref(),
          start: {Connection, :start_link, [conn_opts]},
          restart: :temporary,
          type: :supervisor
        }

        case DynamicSupervisor.start_child(conn_sup_pool, spec) do
          {:ok, conn_sup} ->
            pids = Connection.pids(conn_sup)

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

  defp safe_activate(mux) do
    Mux.activate(mux)
  catch
    :exit, reason -> {:error, reason}
  end

  defp maybe_notify_client_count(opts, count) do
    case Keyword.get(opts, :on_client_count) do
      fun when is_function(fun, 1) -> fun.(count)
      _ -> :ok
    end
  end
end
