defmodule TonicNode.SyncManager do
  use GenServer

  alias Consensus.{Genesis, SlotClock}
  alias Ledger.Rules.Bbody
  alias Network.{Peer, Point}
  alias Network.Protocol.{Handshake, LeiosFetch}
  alias TonicNode.{ChainDB, Log, Metrics}
  alias TonicNode.Leios.VotePool

  @default_batch_size 32
  @flush_interval_ms 50
  @default_watchdog_interval_ms 60_000
  @default_genesis_tick_ms 1_000
  @default_stall_threshold_ms 300_000
  @initial_backoff_ms 1_000
  @max_backoff_ms 300_000
  @max_invalid_hashes 1_024
  @default_max_orphan_batches 8
  @pending_high_water 256
  @pending_low_water 128
  @max_pending_per_peer 2_048
  @max_discovered_peers 256
  @default_share_request_amount 10

  @peer_sharing_table :tonic_sync_manager_ps
  @peer_sharing_salt_ttl_ms 823_000

  def start_link(opts) do
    {gen_opts, mgr_opts} = Keyword.split(opts, [:name])
    GenServer.start_link(__MODULE__, mgr_opts, gen_opts)
  end

  def peer_pids(manager), do: GenServer.call(manager, :peer_pids)
  def dynamic_peer_pids(manager), do: GenServer.call(manager, :dynamic_peer_pids)

  def share_peers(manager, amount, opts \\ []) do
    remote_ip = Keyword.get(opts, :remote_ip)
    max_allowed = Network.Protocol.PeerSharing.max_shared_peers()
    limit = max(0, min(amount, max_allowed))

    case resolve_manager_pid(manager) do
      pid when is_pid(pid) ->
        if :ets.whereis(@peer_sharing_table) != :undefined do
          case :ets.lookup(@peer_sharing_table, pid) do
            [{^pid, entry}] ->
              select_share_peers_from_entry(entry, limit, remote_ip)

            [] ->
              GenServer.call(pid, {:share_peers, amount, opts})
          end
        else
          GenServer.call(pid, {:share_peers, amount, opts})
        end

      nil ->
        []
    end
  catch
    :exit, _ -> []
  end

  def discovered_peers(manager), do: GenServer.call(manager, :discovered_peers)

  def request_peers(manager, peer_pid, amount, timeout \\ 65_000) do
    GenServer.call(manager, {:request_peers, peer_pid, amount, timeout}, timeout + 5_000)
  end

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    config = Keyword.fetch!(opts, :config)
    chain_db = Keyword.fetch!(opts, :chain_db)
    mempool = Keyword.get(opts, :mempool)
    metrics = Keyword.get(opts, :metrics)
    batch_size = Keyword.get(opts, :batch_size, @default_batch_size)
    shadow_forge = Keyword.get(opts, :shadow_forge, false) == true
    initiator_only = shadow_forge or Keyword.get(opts, :initiator_only, false)
    watchdog_interval_ms = Keyword.get(opts, :watchdog_interval_ms, @default_watchdog_interval_ms)
    stall_threshold_ms = Keyword.get(opts, :stall_threshold_ms, @default_stall_threshold_ms)

    snap_origin? =
      try do
        ChainDB.initial_cursor(chain_db) == :origin
      catch
        :exit, _ -> true
      end

    points_fn = fn ->
      try do
        case ChainDB.recent_points(chain_db, 32) do
          [] -> if(snap_origin?, do: [:origin], else: [])
          pts -> if(snap_origin?, do: pts ++ [:origin], else: pts)
        end
      catch
        :exit, _ -> if(snap_origin?, do: [:origin], else: [])
      end
    end

    init_tip =
      case safe_chain_tip(chain_db) do
        {:ok, t} -> t
        {:error, _} -> %{point: :origin, block_no: 0}
      end

    now_ms = System.monotonic_time(:millisecond)

    target_dynamic_peers =
      max(
        Keyword.get(opts, :target_dynamic_peers, Map.get(config, :target_dynamic_peers, 0) || 0),
        0
      )

    governor_interval_ms = Keyword.get(opts, :governor_interval_ms, 30_000)
    peer_sharing_refresh_ms = Keyword.get(opts, :peer_sharing_refresh_ms, 300_000)

    cfg_json = Map.get(config, :config_json) || %{}

    genesis_mode? =
      Keyword.get_lazy(opts, :genesis_mode, fn ->
        Map.get(cfg_json, "ConsensusMode") == "GenesisMode" or
          (snap_origin? and config.network in [:mainnet, :preprod, :preview])
      end) == true

    genesis_opts = Keyword.get(opts, :genesis_opts, [])
    genesis_tick_ms = Keyword.get(opts, :genesis_tick_ms, @default_genesis_tick_ms)
    genesis = if genesis_mode?, do: Genesis.new(config.clock, genesis_opts), else: nil

    if genesis != nil do
      Metrics.set_gauge(
        metrics,
        :tonic_genesis_caught_up,
        if(genesis.gsm_state == :caught_up, do: 1, else: 0)
      )
    end

    base_state = %{
      config: config,
      chain_db: chain_db,
      mempool: mempool,
      vote_pool: Keyword.get(opts, :vote_pool),
      metrics: metrics,
      genesis: genesis,
      genesis_tick_ms: genesis_tick_ms,
      rb_by_eb: %{},
      rb_by_eb_queue: :queue.new(),
      rb_by_eb_count: 0,
      batch_size: batch_size,
      initiator_only: initiator_only,
      shadow_forge: shadow_forge,
      on_headers_served: Keyword.get(opts, :on_headers_served),
      on_blocks_served: Keyword.get(opts, :on_blocks_served),
      on_peers_shared: Keyword.get(opts, :on_peers_shared),
      on_peers_discovered: Keyword.get(opts, :on_peers_discovered),
      allow_private_peers: Keyword.get(opts, :allow_private_peers, false) == true,
      target_dynamic_peers: target_dynamic_peers,
      governor_interval_ms: governor_interval_ms,
      peer_sharing_refresh_ms: peer_sharing_refresh_ms,
      points_fn: points_fn,
      peers: %{},
      dynamic_peers: %{},
      dynamic_peer_failures: %{},
      dynamic_peer_cooldown_until: %{},
      peer_sharing_capable: MapSet.new(),
      last_peer_sharing_refresh_ms: now_ms,
      last_ledger_peer_refresh_ms: nil,
      connected_peer_addrs: %{},
      ledger_peer_addrs: MapSet.new(),
      peer_sharing_salt: :crypto.strong_rand_bytes(16),
      peer_sharing_salt_expires_ms: now_ms + @peer_sharing_salt_ttl_ms,
      discovered_peers: MapSet.new(),
      pending_by_peer: %{},
      pending_counts: %{},
      pending_oldest_slot: %{},
      fetch_inflight: MapSet.new(),
      leios_eb_inflight: MapSet.new(),
      leios_txs_inflight: MapSet.new(),
      fetching_hashes: MapSet.new(),
      fetching_hash_counts: %{},
      fetching_by_peer: %{},
      fetching_refs: %{},
      timer_refs: %{},
      peer_backoff_ms: %{},
      peer_paused: MapSet.new(),
      sync_throttled: MapSet.new(),
      peer_strikes: %{},
      max_peer_strikes: Keyword.get(opts, :max_peer_strikes, 5),
      peer_last_progress_ms: %{},
      peer_stall_threshold_ms: Keyword.get(opts, :peer_stall_threshold_ms, stall_threshold_ms),
      non_extending_batches: %{},
      max_orphan_batches: Keyword.get(opts, :max_orphan_batches, @default_max_orphan_batches),
      invalid_hashes: MapSet.new(),
      invalid_queue: :queue.new(),
      initial_backoff_ms: Keyword.get(opts, :initial_backoff_ms, @initial_backoff_ms),
      max_backoff_ms: Keyword.get(opts, :max_backoff_ms, @max_backoff_ms),
      validate_opts: Keyword.take(opts, [:validate_header, :sync]),
      watchdog_interval_ms: watchdog_interval_ms,
      stall_threshold_ms: stall_threshold_ms,
      last_observed_tip: init_tip,
      last_tip_advance_ms: now_ms
    }

    peers =
      config.peers
      |> Enum.reduce(%{}, fn p, acc ->
        case start_linked_peer(p, base_state) do
          {:ok, pid} -> Map.put(acc, pid, p)
          {:error, _} -> acc
        end
      end)

    peer_progress = Map.new(Map.keys(peers), fn pid -> {pid, now_ms} end)
    Metrics.set_gauge(metrics, :tonic_peers_outbound, map_size(peers))
    schedule_watchdog(watchdog_interval_ms)
    if genesis != nil, do: schedule_genesis_tick(genesis_tick_ms)

    if dynamic_peers_enabled?(base_state) do
      schedule_governor(governor_interval_ms)

      if ledger_peers_configured?(base_state) do
        send(self(), :refresh_ledger_peers)
      end
    end

    init_state =
      %{base_state | peers: peers, peer_last_progress_ms: peer_progress}
      |> publish_share_peers()

    {:ok, init_state}
  end

  @impl true
  def terminate(_reason, state) do
    if :ets.whereis(@peer_sharing_table) != :undefined do
      :ets.delete(@peer_sharing_table, self())
    end

    Enum.each(state.peers, fn {pid, _info} ->
      if Process.alive?(pid) do
        try do
          GenServer.stop(pid, :shutdown, 2_000)
        catch
          :exit, _ -> :ok
        end
      end
    end)

    :ok
  catch
    _, _ -> :ok
  end

  @impl true
  def handle_call(:peer_pids, _from, state) do
    {:reply, Map.keys(state.peers), state}
  end

  def handle_call(:dynamic_peer_pids, _from, state) do
    {:reply, Map.keys(state.dynamic_peers), state}
  end

  def handle_call({:share_peers, amount, opts}, _from, state) do
    remote_ip = Keyword.get(opts, :remote_ip)
    max_allowed = Network.Protocol.PeerSharing.max_shared_peers()
    limit = max(0, min(amount, max_allowed))
    state = maybe_rotate_peer_sharing_salt(state)

    entry = %{
      addrs: shareable_connected_addrs(state),
      allow_private_peers: state.allow_private_peers,
      network: Map.get(state.config, :network),
      salt: state.peer_sharing_salt
    }

    candidates = select_share_peers_from_entry(entry, limit, remote_ip)
    {:reply, candidates, state}
  end

  def handle_call(:discovered_peers, _from, state) do
    {:reply, MapSet.to_list(state.discovered_peers), state}
  end

  def handle_call({:request_peers, peer_pid, amount, timeout}, from, state) do
    mgr = self()

    Task.start(fn ->
      result = Peer.share_request(peer_pid, amount, timeout)

      case result do
        {:ok, peers} -> send(mgr, {:peer_sharing_discovered, peer_pid, peers})
        _ -> :ok
      end

      GenServer.reply(from, result)
    end)

    {:noreply, state}
  end

  @impl true
  def handle_info({:network_peer, peer_pid, {:roll_forward, header, server_tip}}, state) do
    cond do
      not Map.has_key?(state.peers, peer_pid) ->
        {:noreply, state}

      MapSet.member?(state.peer_paused, peer_pid) ->
        {:noreply, state}

      is_binary(header.hash) and MapSet.member?(state.invalid_hashes, header.hash) ->
        {:noreply, schedule_delayed_resync(state, peer_pid)}

      is_integer(header.slot) and header_behind_immutable?(state.chain_db, header.slot) ->
        {:noreply, handle_peer_behind_immutable(state, peer_pid, header, server_tip)}

      is_integer(header.slot) and is_binary(header.hash) ->
        count = Map.get(state.pending_counts, peer_pid, 0)
        max_pending = max_pending_for_peer(state)

        if count >= max_pending do
          {:noreply, schedule_delayed_resync(state, peer_pid)}
        else
          pt = {header.slot, header.hash}
          existing_rev = Map.get(state.pending_by_peer, peer_pid, [])
          updated_rev = [{pt, server_tip.block_no, header.block_no} | existing_rev]
          now_ms = System.monotonic_time(:millisecond)
          prev_loe = genesis_loe_slot(state)

          next_pending_oldest =
            if existing_rev == [] do
              Map.put(state.pending_oldest_slot, peer_pid, header.slot)
            else
              state.pending_oldest_slot
            end

          next_genesis =
            if state.genesis != nil do
              Genesis.record_peer_header(state.genesis, peer_pid, header, now_ms)
            else
              nil
            end

          next = %{
            state
            | pending_by_peer: Map.put(state.pending_by_peer, peer_pid, updated_rev),
              pending_counts: Map.put(state.pending_counts, peer_pid, count + 1),
              pending_oldest_slot: next_pending_oldest,
              peer_last_progress_ms: Map.put(state.peer_last_progress_ms, peer_pid, now_ms),
              genesis: next_genesis
          }

          next =
            next
            |> evaluate_gdd_disconnects()
            |> dispatch_after_header(peer_pid, prev_loe)
            |> maybe_throttle_peer(peer_pid)

          {:noreply, next}
        end

      true ->
        {:noreply, state}
    end
  end

  def handle_info({:network_peer, peer_pid, {:roll_backward, point, _tip}}, state) do
    Log.info("sync_manager", "peer_rollback", %{point: inspect(point)})

    updated_rev =
      case point do
        :origin ->
          []

        {rb_slot, rb_hash} when is_integer(rb_slot) ->
          state.pending_by_peer
          |> Map.get(peer_pid, [])
          |> Enum.filter(fn {{s, h}, _, _} -> s < rb_slot or (s == rb_slot and h == rb_hash) end)
      end

    next_genesis =
      if state.genesis != nil do
        Genesis.record_peer_rollback(state.genesis, peer_pid, point)
      else
        nil
      end

    next =
      if updated_rev == [] do
        %{
          state
          | pending_by_peer: Map.delete(state.pending_by_peer, peer_pid),
            pending_counts: Map.delete(state.pending_counts, peer_pid),
            pending_oldest_slot: Map.delete(state.pending_oldest_slot, peer_pid),
            genesis: next_genesis
        }
      else
        {{oldest_slot, _}, _, _} = List.last(updated_rev)

        %{
          state
          | pending_by_peer: Map.put(state.pending_by_peer, peer_pid, updated_rev),
            pending_counts: Map.put(state.pending_counts, peer_pid, length(updated_rev)),
            pending_oldest_slot: Map.put(state.pending_oldest_slot, peer_pid, oldest_slot),
            genesis: next_genesis
        }
      end

    next =
      next
      |> maybe_unthrottle_peer(peer_pid)
      |> then(fn s -> if s.genesis != nil, do: dispatch_all_ready_peers(s), else: s end)

    {:noreply, next}
  end

  def handle_info({:network_peer, peer_pid, {:connected, info}}, state) do
    if not Map.has_key?(state.peers, peer_pid) do
      {:noreply, state}
    else
      Log.info("sync_manager", "peer_connected", %{
        version: info.version,
        tip_block_no: info.tip.block_no
      })

      now_ms = System.monotonic_time(:millisecond)

      next_genesis =
        if state.genesis != nil do
          Genesis.touch_peer(state.genesis, peer_pid, now_ms)
        else
          nil
        end

      state = %{
        state
        | peer_last_progress_ms: Map.put(state.peer_last_progress_ms, peer_pid, now_ms),
          fetch_inflight: MapSet.delete(state.fetch_inflight, peer_pid),
          peer_paused: MapSet.delete(state.peer_paused, peer_pid),
          sync_throttled: MapSet.delete(state.sync_throttled, peer_pid),
          genesis: next_genesis
      }

      next =
        case Map.get(state.peers, peer_pid) do
          %{host: host, port: port} ->
            case resolve_peer_addr(host, port) do
              {:ok, addr} ->
                %{
                  state
                  | connected_peer_addrs: Map.put(state.connected_peer_addrs, peer_pid, addr)
                }
                |> publish_share_peers()

              :error ->
                state
            end

          _ ->
            state
        end

      if peer_sharing_enabled?(next) and Map.get(info, :peer_sharing_enabled, false) do
        request_peer_sharing_sample(self(), peer_pid)
      end

      next =
        if Map.get(info, :peer_sharing_enabled, false) do
          %{next | peer_sharing_capable: MapSet.put(next.peer_sharing_capable, peer_pid)}
        else
          next
        end

      next =
        case Map.get(next.dynamic_peers, peer_pid) do
          %{ip: ip, port: port} ->
            addr_key = {ip, port}

            %{
              next
              | dynamic_peer_failures: Map.delete(next.dynamic_peer_failures, addr_key),
                dynamic_peer_cooldown_until:
                  Map.delete(next.dynamic_peer_cooldown_until, addr_key)
            }

          _ ->
            next
        end

      {:noreply, next}
    end
  end

  def handle_info({:peer_sharing_discovered, _peer_pid, peers}, state) when is_list(peers) do
    {:noreply, merge_discovered_peers(peers, state)}
  end

  def handle_info({:ledger_peers_discovered, peers}, state) when is_list(peers) do
    next_ledger =
      Enum.reduce(peers, state.ledger_peer_addrs, fn
        %{ip: ip, port: port}, acc when is_tuple(ip) and is_integer(port) ->
          MapSet.put(acc, {ip, port})

        _, acc ->
          acc
      end)

    next = %{state | ledger_peer_addrs: next_ledger} |> publish_share_peers()
    {:noreply, merge_discovered_peers(peers, next)}
  end

  def handle_info(:refresh_ledger_peers, state) do
    if dynamic_peers_enabled?(state) and ledger_peers_configured?(state) do
      now_ms = System.monotonic_time(:millisecond)
      request_ledger_peer_sample(self(), state)
      {:noreply, %{state | last_ledger_peer_refresh_ms: now_ms}}
    else
      {:noreply, state}
    end
  end

  def handle_info({:network_peer, peer_pid, {:disconnected, reason}}, state) do
    Metrics.inc_counter(state.metrics, :tonic_peer_disconnects_total, 1)

    Metrics.inc_labeled_counter(state.metrics, :tonic_peer_disconnects_by_reason_total, %{
      direction: "outbound",
      reason: reason |> inspect() |> String.slice(0, 64)
    })

    Log.warning("sync_manager", "peer_disconnected", %{reason: inspect(reason)})
    had_fetch? = Map.has_key?(state.fetching_by_peer, peer_pid)
    state = release_fetching_peer(state, peer_pid)

    next_genesis =
      if state.genesis != nil, do: Genesis.remove_peer(state.genesis, peer_pid), else: nil

    case Map.get(state.dynamic_peers, pid_for_dyn = peer_pid) do
      nil ->
        if ref = Map.get(state.timer_refs, pid_for_dyn), do: Process.cancel_timer(ref)

        next =
          %{
            state
            | connected_peer_addrs: Map.delete(state.connected_peer_addrs, pid_for_dyn),
              pending_by_peer: Map.delete(state.pending_by_peer, pid_for_dyn),
              pending_counts: Map.delete(state.pending_counts, pid_for_dyn),
              pending_oldest_slot: Map.delete(state.pending_oldest_slot, pid_for_dyn),
              fetch_inflight: MapSet.delete(state.fetch_inflight, pid_for_dyn),
              peer_paused: MapSet.delete(state.peer_paused, pid_for_dyn),
              timer_refs: Map.delete(state.timer_refs, pid_for_dyn),
              sync_throttled: MapSet.delete(state.sync_throttled, pid_for_dyn),
              non_extending_batches: Map.delete(state.non_extending_batches, pid_for_dyn),
              genesis: next_genesis
          }
          |> publish_share_peers()

        {:noreply,
         if(next.genesis != nil or had_fetch?, do: dispatch_all_ready_peers(next), else: next)}

      dyn_info ->
        if ref = Map.get(state.timer_refs, peer_pid), do: Process.cancel_timer(ref)

        Task.start(fn ->
          if Process.alive?(peer_pid) do
            try do
              GenServer.stop(peer_pid, :shutdown, 1_000)
            catch
              :exit, _ -> :ok
            end
          end
        end)

        rest_peers = Map.delete(state.peers, peer_pid)
        rest_dynamic = Map.delete(state.dynamic_peers, peer_pid)

        next =
          %{
            state
            | peers: rest_peers,
              dynamic_peers: rest_dynamic,
              genesis: next_genesis,
              peer_sharing_capable: MapSet.delete(state.peer_sharing_capable, peer_pid),
              connected_peer_addrs: Map.delete(state.connected_peer_addrs, peer_pid),
              pending_by_peer: Map.delete(state.pending_by_peer, peer_pid),
              pending_counts: Map.delete(state.pending_counts, peer_pid),
              pending_oldest_slot: Map.delete(state.pending_oldest_slot, peer_pid),
              fetch_inflight: MapSet.delete(state.fetch_inflight, peer_pid),
              timer_refs: Map.delete(state.timer_refs, peer_pid),
              peer_paused: MapSet.delete(state.peer_paused, peer_pid),
              sync_throttled: MapSet.delete(state.sync_throttled, peer_pid),
              peer_strikes: Map.delete(state.peer_strikes, peer_pid),
              peer_last_progress_ms: Map.delete(state.peer_last_progress_ms, peer_pid),
              non_extending_batches: Map.delete(state.non_extending_batches, peer_pid)
          }
          |> publish_share_peers()

        Metrics.set_gauge(state.metrics, :tonic_peers_outbound, map_size(rest_peers))
        next = handle_dynamic_peer_down(dyn_info, next)

        {:noreply,
         if(next.genesis != nil or had_fetch?, do: dispatch_all_ready_peers(next), else: next)}
    end
  end

  def handle_info({:network_peer, peer_pid, {:at_tip, _tip}}, state) do
    now_ms = System.monotonic_time(:millisecond)

    state = %{
      state
      | peer_last_progress_ms: Map.put(state.peer_last_progress_ms, peer_pid, now_ms)
    }

    {:noreply, flush_pending_peer(state, peer_pid)}
  end

  def handle_info({:leios_notify, peer_pid, event}, state) do
    {:noreply, handle_leios_notify(peer_pid, event, state)}
  end

  def handle_info({:leios_eb_fetch_done, :eb, eb_hash}, state) do
    {:noreply, %{state | leios_eb_inflight: MapSet.delete(state.leios_eb_inflight, eb_hash)}}
  end

  def handle_info({:leios_eb_fetch_done, :txs, eb_hash}, state) do
    {:noreply, %{state | leios_txs_inflight: MapSet.delete(state.leios_txs_inflight, eb_hash)}}
  end

  def handle_info({:network_peer, _peer_pid, _other}, state) do
    {:noreply, state}
  end

  def handle_info({:flush_fetch, peer_pid}, state) do
    timers = Map.delete(state.timer_refs, peer_pid)
    {:noreply, flush_pending_peer(%{state | timer_refs: timers}, peer_pid)}
  end

  def handle_info({:batch_fetched_ref, batch_ref, peer_pid, _from_pt, _to_pt, result}, state) do
    if Map.get(state.fetching_refs, peer_pid) == batch_ref do
      next = handle_batch_result(result, peer_pid, state)
      {:noreply, dispatch_all_ready_peers(next)}
    else
      {:noreply, state}
    end
  end

  def handle_info({:batch_fetched, peer_pid, _from_pt, _to_pt, result}, state) do
    next = handle_batch_result(result, peer_pid, state)
    {:noreply, dispatch_all_ready_peers(next)}
  end

  def handle_info({:batch_applied_ref, batch_ref, peer_pid, res}, state) do
    if Map.get(state.fetching_refs, peer_pid) == batch_ref do
      handle_info({:batch_applied, peer_pid, res}, state)
    else
      {:noreply, state}
    end
  end

  def handle_info({:batch_applied, peer_pid, res}, state) do
    if Map.has_key?(state.peers, peer_pid) do
      next = handle_applied_result(res, peer_pid, state)
      {:noreply, dispatch_all_ready_peers(next)}
    else
      next =
        %{state | fetch_inflight: MapSet.delete(state.fetch_inflight, peer_pid)}
        |> release_fetching_peer(peer_pid)
        |> dispatch_all_ready_peers()

      {:noreply, next}
    end
  end

  def handle_info({:retry_near_future, peer_pid, blocks}, state) do
    if Map.has_key?(state.peers, peer_pid) do
      mgr = self()
      chain_db = state.chain_db
      validate_opts = state.validate_opts
      metrics = state.metrics
      batch_ref = Map.get(state.fetching_refs, peer_pid)

      spawn(fn ->
        res = apply_fetched_blocks(blocks, chain_db, validate_opts, metrics)

        if batch_ref != nil do
          send(mgr, {:batch_applied_ref, batch_ref, peer_pid, res})
        else
          send(mgr, {:batch_applied, peer_pid, res})
        end
      end)

      {:noreply, state}
    else
      next =
        %{state | fetch_inflight: MapSet.delete(state.fetch_inflight, peer_pid)}
        |> release_fetching_peer(peer_pid)
        |> dispatch_all_ready_peers()

      {:noreply, next}
    end
  end

  def handle_info({:delayed_resync, peer_pid}, state) do
    next = %{state | peer_paused: MapSet.delete(state.peer_paused, peer_pid)}

    if Map.has_key?(next.peers, peer_pid) do
      {:noreply, resync_peer(next, peer_pid)}
    else
      {:noreply, next}
    end
  end

  def handle_info({:restart_peer, peer_info}, state) do
    if peer_info in state.config.peers and
         not Enum.any?(state.peers, fn {_pid, info} -> info == peer_info end) do
      case start_linked_peer(peer_info, state) do
        {:ok, pid} ->
          now_ms = System.monotonic_time(:millisecond)
          next_peers = Map.put(state.peers, pid, peer_info)
          Metrics.set_gauge(state.metrics, :tonic_peers_outbound, map_size(next_peers))

          {:noreply,
           %{
             state
             | peers: next_peers,
               peer_last_progress_ms: Map.put(state.peer_last_progress_ms, pid, now_ms)
           }}

        {:error, _reason} ->
          {wait_ms, next} = bump_backoff_for_info(state, peer_info)
          Process.send_after(self(), {:restart_peer, peer_info}, wait_ms)
          {:noreply, next}
      end
    else
      {:noreply, state}
    end
  end

  def handle_info(:tip_watchdog, state) do
    schedule_watchdog(state.watchdog_interval_ms)
    now_ms = System.monotonic_time(:millisecond)

    state =
      case safe_chain_tip(state.chain_db) do
        {:ok, tip} when tip != state.last_observed_tip ->
          check_per_peer_stalls(
            %{state | last_observed_tip: tip, last_tip_advance_ms: now_ms},
            now_ms
          )

        {:ok, _tip} ->
          if map_size(state.peers) > 0 and
               now_ms - state.last_tip_advance_ms >= state.stall_threshold_ms do
            Log.warning("sync_manager", "tip_stalled_resetting_peers", %{
              stalled_ms: now_ms - state.last_tip_advance_ms
            })

            Enum.each(state.peers, fn {pid, _info} ->
              if Process.alive?(pid), do: Peer.reset_sync(pid)
            end)

            reset_progress = Map.new(Map.keys(state.peers), fn pid -> {pid, now_ms} end)

            %{
              state
              | pending_by_peer: %{},
                pending_counts: %{},
                pending_oldest_slot: %{},
                fetching_hashes: MapSet.new(),
                fetching_hash_counts: %{},
                fetching_by_peer: %{},
                fetching_refs: %{},
                sync_throttled: MapSet.new(),
                genesis:
                  if(state.genesis != nil, do: Genesis.reset_peers(state.genesis), else: nil),
                last_tip_advance_ms: now_ms,
                peer_last_progress_ms: reset_progress
            }
          else
            check_per_peer_stalls(state, now_ms)
          end

        _ ->
          check_per_peer_stalls(state, now_ms)
      end

    state = evaluate_genesis_watchdog(state, now_ms)
    {:noreply, dispatch_all_ready_peers(state)}
  end

  def handle_info(:genesis_tick, state) do
    if state.genesis != nil do
      schedule_genesis_tick(state.genesis_tick_ms)
      now_ms = System.monotonic_time(:millisecond)

      next =
        state
        |> evaluate_genesis_watchdog(now_ms)
        |> evaluate_gdd_disconnects()
        |> dispatch_all_ready_peers()

      {:noreply, next}
    else
      {:noreply, state}
    end
  end

  def handle_info(:governor_tick, state) do
    schedule_governor(state.governor_interval_ms)
    now_ms = System.monotonic_time(:millisecond)

    next =
      if peer_sharing_enabled?(state) and
           now_ms - state.last_peer_sharing_refresh_ms >= state.peer_sharing_refresh_ms do
        state.peer_sharing_capable
        |> MapSet.to_list()
        |> Enum.filter(&Map.has_key?(state.peers, &1))
        |> Enum.take_random(2)
        |> Enum.each(&request_peer_sharing_sample(self(), &1))

        %{state | last_peer_sharing_refresh_ms: now_ms}
      else
        state
      end

    next =
      if dynamic_peers_enabled?(next) and ledger_peers_configured?(next) and
           ledger_refresh_due?(next, now_ms) do
        request_ledger_peer_sample(self(), next)
        %{next | last_ledger_peer_refresh_ms: now_ms}
      else
        next
      end

    {:noreply, reconcile_dynamic_peers(next)}
  end

  def handle_info({:EXIT, pid, reason}, state) do
    handle_peer_down(pid, reason, state)
  end

  def handle_info({:DOWN, _ref, :process, pid, reason}, state) do
    handle_peer_down(pid, reason, state)
  end

  defp handle_peer_down(pid, reason, state) do
    case Map.pop(state.peers, pid) do
      {nil, _} ->
        {:noreply, state}

      {peer_info, rest_peers} ->
        Log.warning("sync_manager", "peer_down", %{reason: inspect(reason)})
        if ref = Map.get(state.timer_refs, pid), do: Process.cancel_timer(ref)
        {dyn_info, rest_dynamic} = Map.pop(state.dynamic_peers, pid)
        had_fetch? = Map.has_key?(state.fetching_by_peer, pid)

        next =
          %{
            state
            | peers: rest_peers,
              dynamic_peers: rest_dynamic,
              genesis: if(state.genesis != nil, do: Genesis.remove_peer(state.genesis, pid)),
              peer_sharing_capable: MapSet.delete(state.peer_sharing_capable, pid),
              connected_peer_addrs: Map.delete(state.connected_peer_addrs, pid),
              pending_by_peer: Map.delete(state.pending_by_peer, pid),
              pending_counts: Map.delete(state.pending_counts, pid),
              pending_oldest_slot: Map.delete(state.pending_oldest_slot, pid),
              fetch_inflight: MapSet.delete(state.fetch_inflight, pid),
              timer_refs: Map.delete(state.timer_refs, pid),
              peer_paused: MapSet.delete(state.peer_paused, pid),
              sync_throttled: MapSet.delete(state.sync_throttled, pid),
              peer_strikes: Map.delete(state.peer_strikes, pid),
              peer_last_progress_ms: Map.delete(state.peer_last_progress_ms, pid),
              non_extending_batches: Map.delete(state.non_extending_batches, pid)
          }
          |> release_fetching_peer(pid)
          |> publish_share_peers()

        Metrics.set_gauge(state.metrics, :tonic_peers_outbound, map_size(rest_peers))

        if dyn_info != nil do
          next = handle_dynamic_peer_down(dyn_info, next)

          {:noreply,
           if(had_fetch? or next.genesis != nil, do: dispatch_all_ready_peers(next), else: next)}
        else
          wait_ms =
            max(
              Map.get(next.peer_backoff_ms, peer_info, next.initial_backoff_ms),
              next.initial_backoff_ms
            )

          Process.send_after(self(), {:restart_peer, peer_info}, wait_ms)

          {:noreply,
           if(had_fetch? or next.genesis != nil, do: dispatch_all_ready_peers(next), else: next)}
        end
    end
  end

  defp start_linked_peer(p, state) do
    start_points =
      case state.points_fn.() do
        [] -> [:origin]
        pts -> pts
      end

    extra_leios_opts =
      if TonicNode.Config.dijkstra_enabled?(state.config) do
        base = [versions: Handshake.leios_versions(), leios: true, leios_subscriber: self()]

        if state.vote_pool != nil do
          Keyword.put(base, :leios_notify_provider, {VotePool, state.vote_pool})
        else
          base
        end
      else
        []
      end

    peer_opts =
      [
        host: p.host,
        port: p.port,
        network_magic: state.config.network_magic,
        trusted: Map.get(p, :trusted, false),
        start_from: :points,
        start_points: start_points,
        points_fn: state.points_fn,
        fetch_blocks: false,
        initiator_only: state.initiator_only,
        shadow_forge: state.shadow_forge,
        peer_sharing: if(peer_sharing_enabled?(state), do: 1, else: 0),
        peer_sharing_provider: {__MODULE__, self()},
        chain_provider: {ChainDB, state.chain_db},
        on_headers_served: state.on_headers_served,
        on_blocks_served: state.on_blocks_served,
        on_peers_shared: fn count ->
          Metrics.inc_counter(state.metrics, :tonic_peer_sharing_requests_total, 1)
          Metrics.inc_counter(state.metrics, :tonic_peer_sharing_peers_shared_total, count)

          if is_function(state.on_peers_shared, 1) do
            state.on_peers_shared.(count)
          end
        end,
        mempool_provider: if(state.mempool, do: {Mempool, state.mempool}, else: nil),
        subscriber: self()
      ] ++ extra_leios_opts

    case Peer.start_link(peer_opts) do
      {:ok, pid} ->
        Process.monitor(pid)
        {:ok, pid}

      {:error, _} = err ->
        err
    end
  end

  defp resync_peer(state, peer_pid) do
    if Map.has_key?(state.peers, peer_pid) and Process.alive?(peer_pid) do
      Peer.reset_sync(peer_pid)
    end

    if ref = Map.get(state.timer_refs, peer_pid), do: Process.cancel_timer(ref)

    next_genesis =
      if state.genesis != nil, do: Genesis.remove_peer(state.genesis, peer_pid), else: nil

    next =
      %{
        state
        | genesis: next_genesis,
          pending_by_peer: Map.delete(state.pending_by_peer, peer_pid),
          pending_counts: Map.delete(state.pending_counts, peer_pid),
          pending_oldest_slot: Map.delete(state.pending_oldest_slot, peer_pid),
          timer_refs: Map.delete(state.timer_refs, peer_pid),
          sync_throttled: MapSet.delete(state.sync_throttled, peer_pid),
          non_extending_batches: Map.delete(state.non_extending_batches, peer_pid)
      }
      |> release_fetching_peer(peer_pid)

    dispatch_all_ready_peers(next)
  end

  defp schedule_watchdog(interval_ms) when is_integer(interval_ms) and interval_ms > 0 do
    Process.send_after(self(), :tip_watchdog, interval_ms)
  end

  defp schedule_genesis_tick(interval_ms) when is_integer(interval_ms) and interval_ms > 0 do
    Process.send_after(self(), :genesis_tick, interval_ms)
  end

  defp schedule_governor(interval_ms) when is_integer(interval_ms) and interval_ms > 0 do
    Process.send_after(self(), :governor_tick, interval_ms)
  end

  defp request_peer_sharing_sample(mgr, peer_pid) do
    Task.start(fn ->
      case Peer.share_request(peer_pid, @default_share_request_amount, 15_000) do
        {:ok, peers} -> send(mgr, {:peer_sharing_discovered, peer_pid, peers})
        _ -> :ok
      end
    end)
  end

  defp request_ledger_peer_sample(mgr, state) do
    chain_db = state.chain_db
    use_after = Map.get(state.config, :use_ledger_after_slot)
    snapshot_peers = Map.get(state.config, :peer_snapshot_peers, [])
    limit = max(state.target_dynamic_peers * 8, 64)

    Task.start(fn ->
      ledger_relays =
        if is_integer(use_after) and use_after >= 0 do
          case safe_ledger_relays(chain_db) do
            {:ok, tip_slot, relays} when tip_slot >= use_after -> relays
            _ -> []
          end
        else
          []
        end

      resolved =
        (ledger_relays ++ snapshot_peers)
        |> Enum.uniq_by(fn p -> {Map.get(p, :host), Map.get(p, :port)} end)
        |> Enum.shuffle()
        |> Stream.flat_map(fn
          %{host: host, port: port} ->
            case resolve_peer_addr(host, port) do
              {:ok, {ip, resolved_port}} -> [%{ip: ip, port: resolved_port}]
              :error -> []
            end

          %{ip: ip, port: port} when is_tuple(ip) and is_integer(port) ->
            [%{ip: ip, port: port}]

          _ ->
            []
        end)
        |> Enum.take(limit)

      send(mgr, {:ledger_peers_discovered, resolved})
    end)
  end

  defp merge_discovered_peers(peers, state) do
    {discovered, added} =
      Enum.reduce(peers, {state.discovered_peers, 0}, fn
        %{ip: ip, port: port}, {set, count} when is_tuple(ip) and is_integer(port) ->
          entry = {ip, port}

          cond do
            MapSet.member?(set, entry) ->
              {set, count}

            MapSet.size(set) >= @max_discovered_peers ->
              {set, count}

            not shareable_peer?(entry, nil, state) ->
              {set, count}

            true ->
              {MapSet.put(set, entry), count + 1}
          end

        _, acc ->
          acc
      end)

    if added > 0 do
      Metrics.inc_counter(state.metrics, :tonic_peer_sharing_peers_discovered_total, added)

      if is_function(state.on_peers_discovered, 1) do
        state.on_peers_discovered.(added)
      end
    end

    reconcile_dynamic_peers(%{state | discovered_peers: discovered})
  end

  defp reconcile_dynamic_peers(state) do
    if dynamic_peers_enabled?(state) do
      needed = state.target_dynamic_peers - map_size(state.dynamic_peers)

      if needed > 0 do
        now_ms = System.monotonic_time(:millisecond)
        active_addrs = active_peer_addrs(state)
        self_listen = own_listen_addr(state)

        candidates =
          state.discovered_peers
          |> MapSet.to_list()
          |> Enum.reject(fn entry ->
            MapSet.member?(active_addrs, entry) or
              (self_listen != nil and same_listen_target?(entry, self_listen)) or
              in_cooldown?(state, entry, now_ms) or
              not shareable_peer?(entry, nil, state)
          end)
          |> Enum.take_random(needed)

        Enum.reduce(candidates, state, fn {ip, port}, acc ->
          host_str = ip |> :inet.ntoa() |> List.to_string()
          peer_info = %{host: host_str, port: port, source: :dynamic, trusted: false, ip: ip}

          case start_linked_peer(peer_info, acc) do
            {:ok, pid} ->
              next_peers = Map.put(acc.peers, pid, peer_info)
              next_dyn = Map.put(acc.dynamic_peers, pid, peer_info)
              Metrics.set_gauge(acc.metrics, :tonic_peers_outbound, map_size(next_peers))

              %{
                acc
                | peers: next_peers,
                  dynamic_peers: next_dyn,
                  peer_last_progress_ms: Map.put(acc.peer_last_progress_ms, pid, now_ms)
              }

            {:error, _reason} ->
              handle_dynamic_peer_down(peer_info, acc)
          end
        end)
      else
        state
      end
    else
      state
    end
  end

  defp handle_dynamic_peer_down(%{ip: ip, port: port}, state) do
    key = {ip, port}
    failures = Map.get(state.dynamic_peer_failures, key, 0) + 1
    now_ms = System.monotonic_time(:millisecond)

    next =
      if failures >= 3 do
        %{
          state
          | discovered_peers: MapSet.delete(state.discovered_peers, key),
            dynamic_peer_failures: Map.delete(state.dynamic_peer_failures, key),
            dynamic_peer_cooldown_until: Map.delete(state.dynamic_peer_cooldown_until, key)
        }
      else
        wait_ms =
          min(state.initial_backoff_ms * trunc(:math.pow(2, failures - 1)), state.max_backoff_ms)

        %{
          state
          | dynamic_peer_failures: Map.put(state.dynamic_peer_failures, key, failures),
            dynamic_peer_cooldown_until:
              Map.put(state.dynamic_peer_cooldown_until, key, now_ms + wait_ms)
        }
      end

    reconcile_dynamic_peers(next)
  end

  defp handle_dynamic_peer_down(_other, state), do: state

  defp active_peer_addrs(state) do
    from_connected = Map.values(state.connected_peer_addrs)

    from_peers =
      Enum.flat_map(state.peers, fn {pid, p} ->
        if Map.has_key?(state.connected_peer_addrs, pid) do
          []
        else
          case {Map.get(p, :ip), Map.get(p, :host), Map.get(p, :port)} do
            {ip, _h, port} when is_tuple(ip) and is_integer(port) ->
              [{ip, port}]

            {nil, host, port} when is_binary(host) and is_integer(port) ->
              case :inet.parse_address(String.to_charlist(host)) do
                {:ok, ip} -> [{ip, port}]
                {:error, _} -> []
              end

            _ ->
              []
          end
        end
      end)

    MapSet.new(from_connected ++ from_peers)
  end

  defp own_listen_addr(state) do
    case {Map.get(state.config, :listen_host), Map.get(state.config, :listen_port)} do
      {ip, port} when is_tuple(ip) and is_integer(port) -> {ip, port}
      _ -> nil
    end
  end

  defp same_listen_target?({_ip, port}, {{0, 0, 0, 0}, port}), do: true
  defp same_listen_target?({ip, port}, {ip, port}), do: true
  defp same_listen_target?(_, _), do: false

  defp in_cooldown?(state, entry, now_ms) do
    case Map.get(state.dynamic_peer_cooldown_until, entry) do
      nil -> false
      until_ms -> until_ms > now_ms
    end
  end

  defp maybe_dispatch_fetches(state, peer_pid, loe_limit) do
    pending_count = Map.get(state.pending_counts, peer_pid, 0)

    cond do
      MapSet.member?(state.fetch_inflight, peer_pid) or
        MapSet.member?(state.peer_paused, peer_pid) or
          not Map.has_key?(state.peers, peer_pid) ->
        state

      pending_count == 0 ->
        maybe_unthrottle_peer(state, peer_pid)

      is_integer(loe_limit) and
          match?(
            oldest when is_integer(oldest) and oldest > loe_limit,
            Map.get(state.pending_oldest_slot, peer_pid)
          ) ->
        maybe_unthrottle_peer(state, peer_pid)

      true ->
        {state, pending_rev} = drop_active_pending(state, peer_pid)
        eligible = eligible_pending(pending_rev, loe_limit)

        case eligible do
          [] ->
            maybe_unthrottle_peer(state, peer_pid)

          [{{_, first_hash}, _, _} | _] ->
            cond do
              MapSet.member?(state.fetching_hashes, first_hash) ->
                maybe_unthrottle_peer(state, peer_pid)

              length(eligible) >= state.batch_size ->
                dispatch_eligible_batch(state, peer_pid, pending_rev, eligible)

              true ->
                {_, tip_bno, hdr_bno} = List.last(eligible)

                if is_integer(hdr_bno) and is_integer(tip_bno) and hdr_bno >= tip_bno do
                  dispatch_eligible_batch(state, peer_pid, pending_rev, eligible)
                else
                  state
                  |> ensure_flush_timer(peer_pid)
                  |> maybe_unthrottle_peer(peer_pid)
                end
            end
        end
    end
  end

  defp flush_pending_peer(state, peer_pid) do
    if MapSet.member?(state.fetch_inflight, peer_pid) or
         MapSet.member?(state.peer_paused, peer_pid) or
         not Map.has_key?(state.peers, peer_pid) do
      state
    else
      {state, pending_rev} = drop_active_pending(state, peer_pid)
      eligible = eligible_pending(pending_rev, genesis_loe_slot(state))

      case eligible do
        [] ->
          maybe_unthrottle_peer(state, peer_pid)

        [{{_, first_hash}, _, _} | _] ->
          if MapSet.member?(state.fetching_hashes, first_hash) do
            maybe_unthrottle_peer(state, peer_pid)
          else
            dispatch_eligible_batch(state, peer_pid, pending_rev, eligible)
          end
      end
    end
  end

  defp dispatch_eligible_batch(state, peer_pid, pending_rev, eligible) do
    {batch, eligible_rest} = Enum.split(eligible, state.batch_size)
    held_rest = Enum.drop(Enum.reverse(pending_rev), length(eligible))
    rest = eligible_rest ++ held_rest
    {from_pt, _, _} = hd(batch)
    {to_pt, _, _} = List.last(batch)

    if ref = Map.get(state.timer_refs, peer_pid), do: Process.cancel_timer(ref)

    mgr = self()
    leios_enabled? = TonicNode.Config.dijkstra_enabled?(state.config)
    chain_db = state.chain_db
    validate_opts = state.validate_opts
    metrics = state.metrics
    batch_ref = make_ref()

    spawn(fn ->
      res =
        try do
          Peer.fetch_range(peer_pid, from_pt, to_pt, 120_000)
        catch
          :exit, reason -> {:error, {:exit, reason}}
        end

      res = maybe_prefetch_batch_ebs(leios_enabled?, res, peer_pid, chain_db, metrics)

      case res do
        {:ok, blocks} when is_list(blocks) ->
          applied = apply_fetched_blocks(blocks, chain_db, validate_opts, metrics)
          send(mgr, {:batch_applied_ref, batch_ref, peer_pid, applied})

        {:error, {:partial_batch, blocks, reason}} when is_list(blocks) and blocks != [] ->
          applied = apply_fetched_blocks(blocks, chain_db, validate_opts, metrics)

          send(
            mgr,
            {:batch_fetched_ref, batch_ref, peer_pid, from_pt, to_pt,
             {:partial_error, applied, reason}}
          )

        other ->
          send(mgr, {:batch_fetched_ref, batch_ref, peer_pid, from_pt, to_pt, other})
      end
    end)

    next_pending_oldest =
      case rest do
        [] ->
          Map.delete(state.pending_oldest_slot, peer_pid)

        [{{oldest_slot, _}, _, _} | _] ->
          Map.put(state.pending_oldest_slot, peer_pid, oldest_slot)
      end

    %{
      state
      | pending_by_peer: Map.put(state.pending_by_peer, peer_pid, Enum.reverse(rest)),
        pending_counts: Map.put(state.pending_counts, peer_pid, length(rest)),
        pending_oldest_slot: next_pending_oldest,
        fetch_inflight: MapSet.put(state.fetch_inflight, peer_pid),
        timer_refs: Map.delete(state.timer_refs, peer_pid)
    }
    |> record_fetching_peer(peer_pid, batch, batch_ref)
    |> maybe_unthrottle_peer(peer_pid)
  end

  defp drop_active_pending(state, peer_pid) do
    case Map.get(state.pending_by_peer, peer_pid, []) do
      [] ->
        {state, []}

      pending_rev ->
        pending_fwd = Enum.reverse(pending_rev)

        remaining_fwd =
          Enum.drop_while(pending_fwd, fn {{_, hash}, _, _} ->
            ChainDB.on_active_chain_fast?(state.chain_db, hash)
          end)

        if length(remaining_fwd) == length(pending_fwd) do
          {state, pending_rev}
        else
          now_ms = System.monotonic_time(:millisecond)

          next_state =
            case remaining_fwd do
              [] ->
                %{
                  state
                  | pending_by_peer: Map.delete(state.pending_by_peer, peer_pid),
                    pending_counts: Map.delete(state.pending_counts, peer_pid),
                    pending_oldest_slot: Map.delete(state.pending_oldest_slot, peer_pid),
                    peer_last_progress_ms: Map.put(state.peer_last_progress_ms, peer_pid, now_ms)
                }

              [{{oldest_slot, _}, _, _} | _] ->
                rem_rev = Enum.reverse(remaining_fwd)

                %{
                  state
                  | pending_by_peer: Map.put(state.pending_by_peer, peer_pid, rem_rev),
                    pending_counts:
                      Map.put(state.pending_counts, peer_pid, length(remaining_fwd)),
                    pending_oldest_slot:
                      Map.put(state.pending_oldest_slot, peer_pid, oldest_slot),
                    peer_last_progress_ms: Map.put(state.peer_last_progress_ms, peer_pid, now_ms)
                }
            end
            |> maybe_unthrottle_peer(peer_pid)

          {next_state, Map.get(next_state.pending_by_peer, peer_pid, [])}
        end
    end
  end

  defp record_fetching_peer(state, peer_pid, batch, batch_ref) do
    state = release_fetching_peer(state, peer_pid)
    hashes = batch |> Enum.map(fn {{_, h}, _, _} -> h end) |> Enum.uniq()

    {next_counts, next_hashes} =
      Enum.reduce(hashes, {state.fetching_hash_counts, state.fetching_hashes}, fn h,
                                                                                  {c_acc, s_acc} ->
        next_c = Map.get(c_acc, h, 0) + 1
        {Map.put(c_acc, h, next_c), MapSet.put(s_acc, h)}
      end)

    %{
      state
      | fetching_by_peer: Map.put(state.fetching_by_peer, peer_pid, hashes),
        fetching_hash_counts: next_counts,
        fetching_hashes: next_hashes,
        fetching_refs: Map.put(state.fetching_refs, peer_pid, batch_ref)
    }
  end

  defp release_fetching_peer(state, peer_pid) do
    state = %{state | fetching_refs: Map.delete(state.fetching_refs, peer_pid)}

    case Map.pop(state.fetching_by_peer, peer_pid) do
      {nil, _} ->
        state

      {hashes, rest_by_peer} ->
        {next_counts, next_hashes} =
          Enum.reduce(hashes, {state.fetching_hash_counts, state.fetching_hashes}, fn h,
                                                                                      {c_acc,
                                                                                       s_acc} ->
            case Map.get(c_acc, h, 1) do
              c when c <= 1 -> {Map.delete(c_acc, h), MapSet.delete(s_acc, h)}
              c -> {Map.put(c_acc, h, c - 1), s_acc}
            end
          end)

        %{
          state
          | fetching_by_peer: rest_by_peer,
            fetching_hash_counts: next_counts,
            fetching_hashes: next_hashes
        }
    end
  end

  defp maybe_prefetch_batch_ebs(true, {:ok, blocks}, peer_pid, chain_db, metrics)
       when is_list(blocks) do
    case prefetch_batch_ebs(blocks, peer_pid, chain_db, metrics) do
      :ok -> {:ok, blocks}
      {:error, _} = err -> err
    end
  end

  defp maybe_prefetch_batch_ebs(
         true,
         {:error, {:partial_batch, blocks, reason}},
         peer_pid,
         chain_db,
         metrics
       )
       when is_list(blocks) and blocks != [] do
    case prefetch_batch_ebs(blocks, peer_pid, chain_db, metrics) do
      :ok -> {:error, {:partial_batch, blocks, reason}}
      {:error, _} = err -> err
    end
  end

  defp maybe_prefetch_batch_ebs(_musashi?, res, _peer_pid, _chain_db, _metrics), do: res

  defp eligible_pending([], _loe_limit), do: []
  defp eligible_pending(pending_rev, nil), do: Enum.reverse(pending_rev)

  defp eligible_pending(pending_rev, loe_limit) do
    pending_rev
    |> Enum.reverse()
    |> Enum.take_while(fn {{slot, _}, _, _} -> slot <= loe_limit end)
  end

  defp ensure_flush_timer(state, peer_pid) do
    if Map.has_key?(state.timer_refs, peer_pid) do
      state
    else
      ref = Process.send_after(self(), {:flush_fetch, peer_pid}, @flush_interval_ms)
      %{state | timer_refs: Map.put(state.timer_refs, peer_pid, ref)}
    end
  end

  defp handle_batch_result({:ok, blocks}, peer_pid, state) when is_list(blocks) do
    res = apply_fetched_blocks(blocks, state.chain_db, state.validate_opts, state.metrics)
    handle_applied_result(res, peer_pid, state)
  end

  defp handle_batch_result({:ok, :no_blocks}, peer_pid, state) do
    Log.warning("sync_manager", "no_blocks", %{})

    next =
      %{state | fetch_inflight: MapSet.delete(state.fetch_inflight, peer_pid)}
      |> release_fetching_peer(peer_pid)

    resync_peer(next, peer_pid)
  end

  defp handle_batch_result({:partial_error, applied, reason}, peer_pid, state) do
    state1 =
      if Map.has_key?(state.peers, peer_pid) do
        handle_applied_result(applied, peer_pid, state)
      else
        state
      end

    Log.warning("sync_manager", "fetch_range_failed", %{reason: inspect(reason)})

    next =
      %{state1 | fetch_inflight: MapSet.delete(state1.fetch_inflight, peer_pid)}
      |> release_fetching_peer(peer_pid)

    if Map.has_key?(next.peers, peer_pid), do: resync_peer(next, peer_pid), else: next
  end

  defp handle_batch_result({:error, reason}, peer_pid, state) do
    Log.warning("sync_manager", "fetch_range_failed", %{reason: inspect(reason)})

    next =
      %{state | fetch_inflight: MapSet.delete(state.fetch_inflight, peer_pid)}
      |> release_fetching_peer(peer_pid)

    resync_peer(next, peer_pid)
  end

  defp handle_applied_result(
         {:delay_near_future, advanced?, delay_ms, remaining},
         peer_pid,
         state
       ) do
    state =
      if advanced? do
        %{state | last_tip_advance_ms: System.monotonic_time(:millisecond)}
      else
        state
      end

    wait_ms = min(max(delay_ms, 1) + 25, 2_500)
    Process.send_after(self(), {:retry_near_future, peer_pid, remaining}, wait_ms)
    state
  end

  defp handle_applied_result(res, peer_pid, state) do
    next =
      %{state | fetch_inflight: MapSet.delete(state.fetch_inflight, peer_pid)}
      |> release_fetching_peer(peer_pid)

    case res do
      {:ok, true, _connected?, _switched?} ->
        now_ms = System.monotonic_time(:millisecond)

        next
        |> reset_peer_backoff(peer_pid)
        |> clear_non_extending(peer_pid)
        |> Map.put(:peer_strikes, Map.delete(next.peer_strikes, peer_pid))
        |> Map.put(:peer_last_progress_ms, Map.put(next.peer_last_progress_ms, peer_pid, now_ms))
        |> Map.put(:last_tip_advance_ms, now_ms)

      {:ok, false, true, _switched?} ->
        clear_non_extending(next, peer_pid)

      {:ok, false, false, _switched?} ->
        count = Map.get(next.non_extending_batches, peer_pid, 0) + 1

        if count < next.max_orphan_batches do
          %{next | non_extending_batches: Map.put(next.non_extending_batches, peer_pid, count)}
        else
          Log.warning("sync_manager", "needs_resync", %{
            reason: :stored_non_extending,
            consecutive_batches: count
          })

          next
          |> clear_non_extending(peer_pid)
          |> schedule_delayed_resync(peer_pid)
        end

      {:needs_resync, reason} ->
        Log.warning("sync_manager", "needs_resync", %{reason: inspect(reason)})
        resync_peer(next, peer_pid)

      {:far_future, advanced?, early_by} ->
        Log.warning("sync_manager", "slot_from_far_future", %{early_by_ms: early_by})

        next =
          if advanced?,
            do: %{next | last_tip_advance_ms: System.monotonic_time(:millisecond)},
            else: next

        schedule_delayed_resync(next, peer_pid)

      {:error, _bad_hash, reason}
      when reason in [:volatile_capacity_exceeded, :volatile_orphan_limit] ->
        Log.warning("sync_manager", "volatile_capacity_backpressure", %{reason: inspect(reason)})

        next
        |> clear_non_extending(peer_pid)
        |> schedule_delayed_resync(peer_pid)

      {:error, _bad_hash, {:candidate_too_sparse, _tip, slot, max_for}} ->
        Log.warning("sync_manager", "candidate_too_sparse", %{slot: slot, max_for: max_for})

        next
        |> clear_non_extending(peer_pid)
        |> schedule_delayed_resync(peer_pid)

      {:error, bad_hash, reason} ->
        next = clear_non_extending(next, peer_pid)

        {new_invalid?, next} =
          if cacheable_invalid_reason?(reason) do
            record_invalid_hash(next, bad_hash)
          else
            {true, next}
          end

        if new_invalid? do
          Metrics.inc_counter(next.metrics, :tonic_blocks_rejected_total, 1)

          Log.error("sync_manager", "block_rejected", %{
            hash:
              if(is_binary(bad_hash), do: Base.encode16(bad_hash, case: :lower), else: "unknown"),
            reason: inspect(reason)
          })
        end

        strikes = Map.get(next.peer_strikes, peer_pid, 0) + 1

        if strikes >= next.max_peer_strikes do
          Log.warning("sync_manager", "peer_evicted_misbehavior", %{
            strikes: strikes,
            reason: inspect(reason)
          })

          {_wait_ms, next} = bump_peer_backoff(next, peer_pid)

          Task.start(fn ->
            if Process.alive?(peer_pid), do: Process.exit(peer_pid, :shutdown)
          end)

          %{
            next
            | peer_strikes: Map.delete(next.peer_strikes, peer_pid),
              peer_paused: MapSet.put(next.peer_paused, peer_pid),
              pending_by_peer: Map.delete(next.pending_by_peer, peer_pid),
              pending_counts: Map.delete(next.pending_counts, peer_pid),
              pending_oldest_slot: Map.delete(next.pending_oldest_slot, peer_pid)
          }
        else
          next
          |> Map.put(:peer_strikes, Map.put(next.peer_strikes, peer_pid, strikes))
          |> schedule_delayed_resync(peer_pid)
        end
    end
  end

  defp check_per_peer_stalls(state, now_ms) do
    Enum.reduce(Map.keys(state.peers), state, fn pid, acc ->
      busy? =
        MapSet.member?(acc.fetch_inflight, pid) or Map.get(acc.pending_counts, pid, 0) > 0

      paused? = MapSet.member?(acc.peer_paused, pid)
      last_ms = Map.get(acc.peer_last_progress_ms, pid, acc.last_tip_advance_ms)
      stalled_ms = now_ms - last_ms

      if busy? and not paused? and stalled_ms >= acc.peer_stall_threshold_ms do
        Log.warning("sync_manager", "peer_stalled_resetting", %{stalled_ms: stalled_ms})

        next = resync_peer(acc, pid)

        next
        |> Map.put(:fetch_inflight, MapSet.delete(next.fetch_inflight, pid))
        |> Map.put(:peer_last_progress_ms, Map.put(next.peer_last_progress_ms, pid, now_ms))
      else
        acc
      end
    end)
  end

  defp clear_non_extending(state, peer_pid) do
    %{state | non_extending_batches: Map.delete(state.non_extending_batches, peer_pid)}
  end

  defp header_behind_immutable?(chain_db, slot) when is_integer(slot) do
    imm_slot = ChainDB.immutable_slot(chain_db)
    is_integer(imm_slot) and imm_slot > 0 and slot < imm_slot
  end

  defp handle_peer_behind_immutable(state, peer_pid, header, server_tip) do
    imm_slot = ChainDB.immutable_slot(state.chain_db)

    Log.warning("sync_manager", "peer_behind_immutable_tip", %{
      peer_slot: header.slot,
      immutable_slot: imm_slot,
      server_tip_block_no: server_tip.block_no
    })

    if Map.has_key?(state.dynamic_peers, peer_pid) do
      if ref = Map.get(state.timer_refs, peer_pid), do: Process.cancel_timer(ref)
      {_wait_ms, next} = bump_peer_backoff(state, peer_pid)

      next_genesis =
        if next.genesis != nil, do: Genesis.remove_peer(next.genesis, peer_pid), else: nil

      Task.start(fn ->
        if Process.alive?(peer_pid), do: Process.exit(peer_pid, :shutdown)
      end)

      %{
        next
        | peer_paused: MapSet.put(next.peer_paused, peer_pid),
          pending_by_peer: Map.delete(next.pending_by_peer, peer_pid),
          pending_counts: Map.delete(next.pending_counts, peer_pid),
          pending_oldest_slot: Map.delete(next.pending_oldest_slot, peer_pid),
          timer_refs: Map.delete(next.timer_refs, peer_pid),
          genesis: next_genesis
      }
      |> release_fetching_peer(peer_pid)
      |> dispatch_all_ready_peers()
    else
      schedule_delayed_resync(state, peer_pid)
    end
  end

  defp cacheable_invalid_reason?(:fork_invalid_reverted), do: true
  defp cacheable_invalid_reason?(:invalid_wrapped_block), do: true
  defp cacheable_invalid_reason?(:invalid_shelley_header), do: true
  defp cacheable_invalid_reason?(:invalid_header_prev_hash), do: true
  defp cacheable_invalid_reason?(:invalid_conway_block), do: true
  defp cacheable_invalid_reason?(:invalid_header), do: true
  defp cacheable_invalid_reason?(:not_a_conway_block), do: true
  defp cacheable_invalid_reason?(:invalid_kes_signature), do: true
  defp cacheable_invalid_reason?({:invalid_kes_signature, _}), do: true
  defp cacheable_invalid_reason?(:invalid_ocert_signature), do: true
  defp cacheable_invalid_reason?({:ocert_counter_too_small, _, _}), do: true
  defp cacheable_invalid_reason?({:invalid_ocert_counter, _, _}), do: true
  defp cacheable_invalid_reason?({:counter_too_small, _, _}), do: true
  defp cacheable_invalid_reason?({:counter_over_incremented, _, _}), do: true
  defp cacheable_invalid_reason?({:kes_period_out_of_range, _, _}), do: true
  defp cacheable_invalid_reason?({:kes_period_expired, _, _}), do: true
  defp cacheable_invalid_reason?({:kes_period_before_start, _, _}), do: true
  defp cacheable_invalid_reason?({:kes_before_start, _, _}), do: true
  defp cacheable_invalid_reason?({:kes_after_end, _, _, _}), do: true
  defp cacheable_invalid_reason?({:body_too_large, _, _}), do: true
  defp cacheable_invalid_reason?({:block_body_too_large, _, _}), do: true
  defp cacheable_invalid_reason?({:block_ex_units_too_big, _, _}), do: true
  defp cacheable_invalid_reason?({:block_ref_scripts_too_big, _, _}), do: true
  defp cacheable_invalid_reason?({:header_too_large, _, _}), do: true
  defp cacheable_invalid_reason?({:slot_too_far_in_future, _, _}), do: true
  defp cacheable_invalid_reason?({:slot_not_increasing, _, _}), do: true
  defp cacheable_invalid_reason?({:invalid_block_number, _, _}), do: true
  defp cacheable_invalid_reason?({:unexpected_prev_hash, _}), do: true
  defp cacheable_invalid_reason?({:unsupported_protocol_version, _, _}), do: true
  defp cacheable_invalid_reason?({:tx_failed, _, _}), do: true
  defp cacheable_invalid_reason?(:unknown_pool), do: true
  defp cacheable_invalid_reason?({:unknown_pool, _}), do: true
  defp cacheable_invalid_reason?({:unknown_issuer, _}), do: true
  defp cacheable_invalid_reason?(:non_canonical_header_body), do: true
  defp cacheable_invalid_reason?({:header_mismatch, _}), do: true
  defp cacheable_invalid_reason?({:invalid_header, _}), do: true
  defp cacheable_invalid_reason?({:invalid_block, _}), do: true
  defp cacheable_invalid_reason?({:prev_hash_mismatch, _, _}), do: true
  defp cacheable_invalid_reason?({:block_number_mismatch, _, _}), do: true
  defp cacheable_invalid_reason?({:slot_not_strictly_increasing, _, _}), do: true
  defp cacheable_invalid_reason?(:invalid_bls_signature), do: true
  defp cacheable_invalid_reason?(:insufficient_quorum), do: true
  defp cacheable_invalid_reason?(:trailing_bitmap_bits_set), do: true
  defp cacheable_invalid_reason?(reason) when is_binary(reason), do: true
  defp cacheable_invalid_reason?(_reason), do: false

  defp schedule_delayed_resync(state, peer_pid) do
    if ref = Map.get(state.timer_refs, peer_pid), do: Process.cancel_timer(ref)
    {wait_ms, next} = bump_peer_backoff(state, peer_pid)
    Process.send_after(self(), {:delayed_resync, peer_pid}, wait_ms)

    next_genesis =
      if next.genesis != nil, do: Genesis.remove_peer(next.genesis, peer_pid), else: nil

    updated =
      %{
        next
        | genesis: next_genesis,
          pending_by_peer: Map.delete(next.pending_by_peer, peer_pid),
          pending_counts: Map.delete(next.pending_counts, peer_pid),
          pending_oldest_slot: Map.delete(next.pending_oldest_slot, peer_pid),
          timer_refs: Map.delete(next.timer_refs, peer_pid),
          sync_throttled: MapSet.delete(next.sync_throttled, peer_pid),
          peer_paused: MapSet.put(next.peer_paused, peer_pid)
      }
      |> release_fetching_peer(peer_pid)

    dispatch_all_ready_peers(updated)
  end

  defp maybe_throttle_peer(state, peer_pid) do
    count = Map.get(state.pending_counts, peer_pid, 0)
    high_water = pending_high_water(state)

    if count >= high_water and
         not MapSet.member?(state.sync_throttled, peer_pid) and
         Map.has_key?(state.peers, peer_pid) and
         Process.alive?(peer_pid) do
      Peer.pause_sync(peer_pid)
      %{state | sync_throttled: MapSet.put(state.sync_throttled, peer_pid)}
    else
      state
    end
  end

  defp maybe_unthrottle_peer(state, peer_pid) do
    if MapSet.member?(state.sync_throttled, peer_pid) do
      count = Map.get(state.pending_counts, peer_pid, 0)
      high_water = pending_high_water(state)

      low_water =
        if high_water > @pending_high_water,
          do: div(high_water, 2),
          else: @pending_low_water

      if count <= low_water do
        if Map.has_key?(state.peers, peer_pid) and Process.alive?(peer_pid) do
          Peer.resume_sync(peer_pid)
        end

        %{state | sync_throttled: MapSet.delete(state.sync_throttled, peer_pid)}
      else
        state
      end
    else
      state
    end
  end

  defp bump_peer_backoff(state, peer_pid) do
    case Map.get(state.peers, peer_pid) do
      nil -> {state.initial_backoff_ms, state}
      peer_info -> bump_backoff_for_info(state, peer_info)
    end
  end

  defp bump_backoff_for_info(state, peer_info) do
    cur = Map.get(state.peer_backoff_ms, peer_info, 0)

    next_ms =
      if cur <= 0 do
        state.initial_backoff_ms
      else
        min(cur * 2, state.max_backoff_ms)
      end

    {next_ms, %{state | peer_backoff_ms: Map.put(state.peer_backoff_ms, peer_info, next_ms)}}
  end

  defp reset_peer_backoff(state, peer_pid) do
    next = %{state | peer_paused: MapSet.delete(state.peer_paused, peer_pid)}

    case Map.get(next.peers, peer_pid) do
      nil -> next
      peer_info -> %{next | peer_backoff_ms: Map.delete(next.peer_backoff_ms, peer_info)}
    end
  end

  defp record_invalid_hash(state, nil), do: {true, state}

  defp record_invalid_hash(state, hash) when is_binary(hash) do
    if MapSet.member?(state.invalid_hashes, hash) do
      {false, state}
    else
      {hashes1, q1} =
        if MapSet.size(state.invalid_hashes) >= @max_invalid_hashes do
          case :queue.out(state.invalid_queue) do
            {{:value, oldest}, rest_q} -> {MapSet.delete(state.invalid_hashes, oldest), rest_q}
            {:empty, rest_q} -> {state.invalid_hashes, rest_q}
          end
        else
          {state.invalid_hashes, state.invalid_queue}
        end

      hashes2 = MapSet.put(hashes1, hash)
      q2 = :queue.in(hash, q1)
      {true, %{state | invalid_hashes: hashes2, invalid_queue: q2}}
    end
  end

  defp apply_fetched_blocks(blocks, chain_db, validate_opts, _metrics) do
    base_opts =
      validate_opts
      |> Keyword.put(:sync_mempool, false)
      |> Keyword.put_new(:enforce_forecast_horizon, true)

    last_idx = length(blocks) - 1

    result =
      blocks
      |> Enum.with_index()
      |> Enum.reduce_while({:ok, false, false, false}, fn {blk, idx},
                                                          {:ok, advanced?, connected?, switched?} ->
        blk_opts = Keyword.put(base_opts, :sync, idx == last_idx)

        case safe_add_block(chain_db, blk, blk_opts) do
          {:ok, :switched_fork, _tip} ->
            {:cont, {:ok, true, true, true}}

          {:ok, :adopted, _tip} ->
            {:cont, {:ok, true, true, switched?}}

          {:ok, :kept_fork, _tip} ->
            {:cont, {:ok, advanced?, true, switched?}}

          {:ok, :duplicate, _tip} ->
            active? = ChainDB.on_active_chain?(chain_db, extract_block_hash(blk))

            if active? do
              {:cont, {:ok, advanced?, true, switched?}}
            else
              {:cont, {:ok, advanced?, connected?, switched?}}
            end

          {:ok, :stored_non_extending, _tip} ->
            {:cont, {:ok, advanced?, connected?, switched?}}

          {:ok, :fork_invalid_reverted, _tip} ->
            bad_hash = extract_block_hash(blk)
            {:halt, {:error, bad_hash, :fork_invalid_reverted, advanced?}}

          {:ok, :fork_rollback_unavailable, _tip} ->
            bad_hash = extract_block_hash(blk)
            {:halt, {:error, bad_hash, :fork_rollback_unavailable, advanced?}}

          {:ok, _status, _tip} ->
            {:cont, {:ok, advanced?, connected?, switched?}}

          {:error, {:slot_from_near_future, delay_ms}} ->
            {:halt, {:delay_near_future, advanced?, delay_ms, Enum.drop(blocks, idx)}}

          {:error, {:slot_from_far_future, early_by}} ->
            {:halt, {:far_future, advanced?, early_by}}

          {:error, reason} ->
            bad_hash = extract_block_hash(blk)
            {:halt, {:error, bad_hash, reason, advanced?}}
        end
      end)

    case result do
      {:ok, true, _, _} = ok ->
        safe_sync_mempool(chain_db)
        ok

      {:delay_near_future, true, _, _} = res ->
        safe_sync_mempool(chain_db)
        res

      {:far_future, true, _} = res ->
        safe_sync_mempool(chain_db)
        res

      {:error, bad_hash, reason, true} ->
        safe_sync_mempool(chain_db)
        {:error, bad_hash, reason}

      {:error, bad_hash, reason, false} ->
        {:error, bad_hash, reason}

      other ->
        other
    end
  end

  defp safe_chain_tip(chain_db) do
    ChainDB.tip(chain_db)
  catch
    :exit, reason -> {:error, {:chain_db_unavailable, reason}}
  end

  defp safe_add_block(chain_db, blk, blk_opts) do
    ChainDB.add_block(chain_db, blk, blk_opts)
  catch
    :exit, reason -> {:error, {:chain_db_unavailable, reason}}
  end

  defp safe_sync_mempool(chain_db) do
    ChainDB.sync_mempool(chain_db)
  catch
    :exit, _ -> :ok
  end

  defp safe_ledger_relays(chain_db) do
    ChainDB.ledger_relays(chain_db)
  catch
    :exit, reason -> {:error, {:chain_db_unavailable, reason}}
  end

  defp evaluate_genesis_watchdog(%{genesis: nil} = state, _now_ms), do: state

  defp evaluate_genesis_watchdog(%{genesis: genesis} = state, now_ms) do
    tip_slot =
      case state.last_observed_tip do
        %{point: {slot, _hash}} -> slot
        _ -> 0
      end

    now_slot =
      case SlotClock.unix_ms_to_slot(state.config.clock, System.system_time(:millisecond)) do
        {:ok, s} -> s
        _ -> tip_slot
      end

    {g1, gsm_event} = Genesis.update_gsm(genesis, tip_slot, now_slot)

    case gsm_event do
      {:transition, new_gsm} ->
        Log.info("sync_manager", "gsm_transition", %{state: new_gsm, tip_slot: tip_slot})

        Metrics.set_gauge(
          state.metrics,
          :tonic_genesis_caught_up,
          if(new_gsm == :caught_up, do: 1, else: 0)
        )

      :unchanged ->
        :ok
    end

    paused_pids = MapSet.union(state.sync_throttled, state.peer_paused)

    g1 =
      Enum.reduce(paused_pids, g1, fn pid, acc ->
        Genesis.pause_peer_lop(acc, pid, now_ms)
      end)

    {g2, raw_stalled_pids} = Genesis.evaluate_lop(g1, now_ms)
    stalled_pids = Enum.reject(raw_stalled_pids, &MapSet.member?(paused_pids, &1))

    next = %{state | genesis: g2}

    if stalled_pids != [] and map_size(next.peers) >= 2 do
      evict_genesis_peers(next, stalled_pids, "lop_disconnect")
    else
      next
    end
  end

  defp evaluate_gdd_disconnects(%{genesis: nil} = state), do: state

  defp evaluate_gdd_disconnects(%{genesis: genesis} = state) do
    case Genesis.evaluate_gdd_cached(genesis) do
      {next_genesis, :ok} ->
        %{state | genesis: next_genesis}

      {next_genesis, {:disconnect, losers}} when losers != [] and map_size(state.peers) >= 2 ->
        evict_genesis_peers(%{state | genesis: next_genesis}, losers, "gdd_disconnect")

      {next_genesis, _} ->
        %{state | genesis: next_genesis}
    end
  end

  defp evict_genesis_peers(state, pids, event_name) do
    max_evict = max(map_size(state.peers) - 1, 0)
    to_evict = pids |> Enum.uniq() |> Enum.take(max_evict)

    Enum.reduce(to_evict, state, fn pid, acc ->
      Log.warning("sync_manager", event_name, %{peer: inspect(pid)})
      {_wait_ms, acc2} = bump_peer_backoff(acc, pid)

      if Process.alive?(pid), do: Process.exit(pid, :shutdown)

      %{
        acc2
        | genesis: Genesis.remove_peer(acc2.genesis, pid),
          pending_by_peer: Map.delete(acc2.pending_by_peer, pid),
          pending_counts: Map.delete(acc2.pending_counts, pid),
          pending_oldest_slot: Map.delete(acc2.pending_oldest_slot, pid),
          peer_paused: MapSet.put(acc2.peer_paused, pid),
          sync_throttled: MapSet.delete(acc2.sync_throttled, pid)
      }
      |> release_fetching_peer(pid)
    end)
  end

  defp genesis_loe_slot(%{genesis: nil}), do: nil

  defp genesis_loe_slot(%{genesis: genesis, peers: peers}) when map_size(peers) < 2 do
    _ = genesis
    nil
  end

  defp genesis_loe_slot(%{genesis: genesis, chain_db: chain_db}) do
    if map_size(genesis.peer_tips) >= 2 do
      case Genesis.loe_anchor_slot(genesis) do
        nil -> nil
        slot -> max(slot, ChainDB.immutable_slot(chain_db))
      end
    else
      nil
    end
  end

  defp max_pending_for_peer(%{genesis: %{gsm_state: :catching_up} = genesis, peers: peers})
       when map_size(peers) >= 2 do
    if Genesis.diverged?(genesis) do
      capped = min(div(genesis.sgen_window_slots, 5) + 2_048, 16_384)
      max(@max_pending_per_peer, capped)
    else
      @max_pending_per_peer
    end
  end

  defp max_pending_for_peer(_state), do: @max_pending_per_peer

  defp pending_high_water(%{genesis: %{gsm_state: :catching_up} = genesis, peers: peers})
       when map_size(peers) >= 2 do
    if Genesis.diverged?(genesis) do
      capped = min(div(genesis.sgen_window_slots, 10) + 512, 8_192)
      max(@pending_high_water, capped)
    else
      @pending_high_water
    end
  end

  defp pending_high_water(_state), do: @pending_high_water

  defp dispatch_after_header(%{genesis: nil} = state, peer_pid, _prev_loe) do
    maybe_dispatch_fetches(state, peer_pid, nil)
  end

  defp dispatch_after_header(state, peer_pid, prev_loe) do
    next_loe = genesis_loe_slot(state)

    if next_loe == prev_loe do
      maybe_dispatch_fetches(state, peer_pid, next_loe)
    else
      dispatch_all_ready_peers(state, next_loe)
    end
  end

  defp dispatch_all_ready_peers(state) do
    dispatch_all_ready_peers(state, genesis_loe_slot(state))
  end

  defp dispatch_all_ready_peers(state, loe_limit) do
    Enum.reduce(Map.keys(state.peers), state, fn pid, acc ->
      maybe_dispatch_fetches(acc, pid, loe_limit)
    end)
  end

  defp resolve_manager_pid(pid) when is_pid(pid), do: pid
  defp resolve_manager_pid(name), do: GenServer.whereis(name)

  defp maybe_rotate_peer_sharing_salt(state) do
    now_ms = System.monotonic_time(:millisecond)

    if now_ms >= state.peer_sharing_salt_expires_ms do
      %{
        state
        | peer_sharing_salt: :crypto.strong_rand_bytes(16),
          peer_sharing_salt_expires_ms: now_ms + @peer_sharing_salt_ttl_ms
      }
      |> publish_share_peers()
    else
      state
    end
  end

  defp shareable_connected_addrs(state) do
    state.connected_peer_addrs
    |> Map.values()
    |> Enum.uniq()
    |> Enum.reject(&MapSet.member?(state.ledger_peer_addrs, &1))
  end

  defp publish_share_peers(state) do
    if :ets.whereis(@peer_sharing_table) != :undefined do
      entry = %{
        addrs: shareable_connected_addrs(state),
        allow_private_peers: state.allow_private_peers,
        network: Map.get(state.config, :network),
        salt: state.peer_sharing_salt
      }

      :ets.insert(@peer_sharing_table, {self(), entry})
    end

    state
  end

  defp select_share_peers_from_entry(_entry, limit, _remote_ip) when limit <= 0, do: []

  defp select_share_peers_from_entry(entry, limit, remote_ip) do
    state_ctx = %{
      allow_private_peers: entry.allow_private_peers,
      config: %{network: entry.network}
    }

    entry.addrs
    |> Enum.filter(&shareable_peer?(&1, remote_ip, state_ctx))
    |> Enum.sort_by(fn {ip, port} ->
      Crypto.blake2b_256(entry.salt <> :erlang.term_to_binary({ip, port}))
    end)
    |> Enum.take(limit)
    |> Enum.map(fn {ip, port} -> %{ip: ip, port: port} end)
  end

  defp peer_sharing_enabled?(state) do
    Map.get(state.config, :peer_sharing, false) == true and not state.shadow_forge
  end

  defp dynamic_peers_enabled?(state) do
    not state.shadow_forge and state.target_dynamic_peers > 0
  end

  defp ledger_peers_configured?(state) do
    use_after = Map.get(state.config, :use_ledger_after_slot)
    snapshot_peers = Map.get(state.config, :peer_snapshot_peers, [])
    (is_integer(use_after) and use_after >= 0) or snapshot_peers != []
  end

  defp ledger_refresh_due?(%{last_ledger_peer_refresh_ms: nil}, _now_ms), do: true

  defp ledger_refresh_due?(state, now_ms) do
    now_ms - state.last_ledger_peer_refresh_ms >= state.peer_sharing_refresh_ms
  end

  defp resolve_peer_addr(host, port) when is_integer(port) and port > 0 and port <= 65535 do
    cond do
      is_tuple(host) and tuple_size(host) in [4, 8] ->
        {:ok, {host, port}}

      is_binary(host) ->
        charlist = String.to_charlist(host)

        case :inet.parse_address(charlist) do
          {:ok, ip} ->
            {:ok, {ip, port}}

          {:error, _} ->
            case :inet.getaddr(charlist, :inet) do
              {:ok, ip} ->
                {:ok, {ip, port}}

              {:error, _} ->
                case :inet.getaddr(charlist, :inet6) do
                  {:ok, ip} -> {:ok, {ip, port}}
                  {:error, _} -> :error
                end
            end
        end

      true ->
        :error
    end
  end

  defp resolve_peer_addr(_host, _port), do: :error

  defp shareable_peer?({ip, port}, remote_ip, state)
       when is_integer(port) and port > 0 and port <= 65535 do
    valid_remote? = remote_ip == nil or ip != remote_ip
    not_unspecified? = ip != {0, 0, 0, 0} and ip != {0, 0, 0, 0, 0, 0, 0, 0}

    allowed_addr? =
      state.allow_private_peers or Map.get(state.config, :network) == :devnet or public_ip?(ip)

    valid_remote? and not_unspecified? and allowed_addr?
  end

  defp shareable_peer?(_, _remote_ip, _state), do: false

  defp public_ip?({a, b, _c, _d}) do
    cond do
      a == 0 -> false
      a == 10 -> false
      a == 100 and b in 64..127 -> false
      a == 127 -> false
      a == 169 and b == 254 -> false
      a == 172 and b in 16..31 -> false
      a == 192 and b == 168 -> false
      a >= 224 -> false
      true -> true
    end
  end

  defp public_ip?({0, 0, 0, 0, 0, 0, 0, 0}), do: false
  defp public_ip?({0, 0, 0, 0, 0, 0, 0, 1}), do: false

  defp public_ip?({0, 0, 0, 0, 0, 0xFFFF, hi, lo}) do
    a = Bitwise.bsr(hi, 8)
    b = Bitwise.band(hi, 0xFF)
    c = Bitwise.bsr(lo, 8)
    d = Bitwise.band(lo, 0xFF)
    public_ip?({a, b, c, d})
  end

  defp public_ip?({w1, _w2, _w3, _w4, _w5, _w6, _w7, _w8}) do
    cond do
      Bitwise.band(w1, 0xFE00) == 0xFC00 -> false
      Bitwise.band(w1, 0xFFC0) == 0xFE80 -> false
      Bitwise.band(w1, 0xFF00) == 0xFF00 -> false
      true -> true
    end
  end

  defp extract_block_hash(blk) when is_binary(blk) do
    case Point.decode_wrapped_block(blk) do
      {:ok, %{hash: hash}} -> hash
      _ -> nil
    end
  end

  defp extract_block_hash(%{hash: h}) when is_binary(h), do: h
  defp extract_block_hash(%{header_hash: h}) when is_binary(h), do: h
  defp extract_block_hash(_), do: nil

  defp handle_leios_notify(_peer_pid, {:block_announcement, hdr}, state) do
    Metrics.inc_counter(state.metrics, :tonic_leios_announcements_total, 1)

    with %{hash: rb_hash, slot: slot} when is_binary(rb_hash) and is_integer(slot) <- hdr,
         {eb_hash, _eb_size} <- Map.get(hdr, :eb_announcement) do
      track_rb_by_eb(state, eb_hash, rb_hash)
    else
      _ -> state
    end
  end

  defp handle_leios_notify(peer_pid, {:block_offer, {_slot, eb_hash} = pt, _size}, state) do
    if Map.has_key?(state.peers, peer_pid) and
         not MapSet.member?(state.leios_eb_inflight, eb_hash) and
         not MapSet.member?(state.leios_txs_inflight, eb_hash) and
         not ChainDB.has_leios_eb?(state.chain_db, eb_hash) do
      mgr = self()
      chain_db = state.chain_db
      metrics = state.metrics

      spawn(fn ->
        try do
          ensure_eb_stored(peer_pid, pt, eb_hash, chain_db, metrics, false)
        after
          send(mgr, {:leios_eb_fetch_done, :eb, eb_hash})
        end
      end)

      %{state | leios_eb_inflight: MapSet.put(state.leios_eb_inflight, eb_hash)}
    else
      state
    end
  end

  defp handle_leios_notify(peer_pid, {:block_txs_offer, {_slot, eb_hash} = pt}, state) do
    if Map.has_key?(state.peers, peer_pid) and
         not MapSet.member?(state.leios_txs_inflight, eb_hash) do
      mgr = self()
      chain_db = state.chain_db
      metrics = state.metrics
      vote_pool = state.vote_pool
      rb_hash = Map.get(state.rb_by_eb, eb_hash)

      spawn(fn ->
        try do
          if ensure_eb_stored(peer_pid, pt, eb_hash, chain_db, metrics, true) == :ok and
               vote_pool != nil and is_binary(rb_hash) do
            VotePool.maybe_vote(vote_pool, rb_hash)
          end
        after
          send(mgr, {:leios_eb_fetch_done, :txs, eb_hash})
        end
      end)

      %{state | leios_txs_inflight: MapSet.put(state.leios_txs_inflight, eb_hash)}
    else
      state
    end
  end

  defp handle_leios_notify(peer_pid, {:votes, votes}, state) when is_list(votes) do
    if Map.has_key?(state.peers, peer_pid) do
      Metrics.inc_counter(state.metrics, :tonic_leios_votes_received_total, length(votes))

      if state.vote_pool != nil do
        VotePool.enqueue_votes(state.vote_pool, votes)
      end
    end

    state
  end

  defp handle_leios_notify(_peer_pid, _event, state), do: state

  defp track_rb_by_eb(state, eb_hash, rb_hash) do
    if Map.has_key?(state.rb_by_eb, eb_hash) do
      %{state | rb_by_eb: Map.put(state.rb_by_eb, eb_hash, rb_hash)}
    else
      q = :queue.in(eb_hash, state.rb_by_eb_queue)
      count = state.rb_by_eb_count + 1

      if count > 128 do
        {{:value, oldest}, q2} = :queue.out(q)

        %{
          state
          | rb_by_eb: state.rb_by_eb |> Map.delete(oldest) |> Map.put(eb_hash, rb_hash),
            rb_by_eb_queue: q2,
            rb_by_eb_count: 128
        }
      else
        %{
          state
          | rb_by_eb: Map.put(state.rb_by_eb, eb_hash, rb_hash),
            rb_by_eb_queue: q,
            rb_by_eb_count: count
        }
      end
    end
  end

  @doc false
  def prefetch_batch_ebs(blocks, peer_pid, chain_db, metrics) do
    Enum.reduce_while(blocks, {:ok, %{}}, fn raw_wrapped, {:ok, local_anns} ->
      case decode_dijkstra_batch_item(raw_wrapped) do
        {:ok, dw, bbody} ->
          next_anns =
            case Map.get(bbody.header.body, :eb_announcement) do
              {eb_hash, eb_size} when is_binary(eb_hash) ->
                ann = %{slot: dw.slot, eb_hash: eb_hash, size: eb_size}
                Map.put(local_anns, dw.hash, ann)

              _ ->
                local_anns
            end

          if bbody.leios_cert != nil do
            case resolve_announcement(dw.prev_hash, next_anns, chain_db, peer_pid) do
              {:ok, %{slot: eb_slot, eb_hash: eb_hash}} ->
                case ensure_eb_stored(
                       peer_pid,
                       {eb_slot, eb_hash},
                       eb_hash,
                       chain_db,
                       metrics,
                       true
                     ) do
                  :ok -> {:cont, {:ok, next_anns}}
                  {:error, _} = err -> {:halt, err}
                end

              :not_found ->
                {:cont, {:ok, next_anns}}

              {:error, _} = err ->
                {:halt, err}
            end
          else
            {:cont, {:ok, next_anns}}
          end

        :skip ->
          {:cont, {:ok, local_anns}}
      end
    end)
    |> case do
      {:ok, _} -> :ok
      {:error, _} = err -> err
    end
  end

  defp decode_dijkstra_batch_item(%{era: :dijkstra, raw_wrapped: raw_wrapped})
       when is_binary(raw_wrapped) do
    decode_dijkstra_batch_item(raw_wrapped)
  end

  defp decode_dijkstra_batch_item(raw_wrapped) when is_binary(raw_wrapped) do
    with {:ok, %{era: :dijkstra} = dw} <- Point.decode_wrapped_block(raw_wrapped),
         {:ok, bbody} <- Bbody.decode_block_raw(raw_wrapped) do
      {:ok, dw, bbody}
    else
      _ -> :skip
    end
  end

  defp decode_dijkstra_batch_item(_), do: :skip

  defp resolve_announcement(rb_hash, local_anns, chain_db, peer_pid) do
    case Map.get(local_anns, rb_hash) do
      %{} = ann ->
        {:ok, ann}

      nil ->
        case ChainDB.get_leios_announcement(chain_db, rb_hash) do
          {:ok, _} = ok -> ok
          :not_found -> backfill_snapshot_announcement(rb_hash, chain_db, peer_pid)
        end
    end
  end

  defp backfill_snapshot_announcement(rb_hash, chain_db, peer_pid) do
    case ChainDB.initial_cursor(chain_db) do
      {snap_slot, ^rb_hash} when is_integer(snap_slot) and snap_slot >= 0 ->
        pt = {snap_slot, rb_hash}

        case retry_if_busy(fn -> Peer.fetch_range(peer_pid, pt, pt, 30_000) end) do
          {:ok, [raw_prev]} ->
            with {:ok, prev_dw, prev_bbody} <- decode_dijkstra_batch_item(raw_prev),
                 true <- prev_dw.hash == rb_hash,
                 {eb_hash, eb_size} when is_binary(eb_hash) and is_integer(eb_size) <-
                   Map.get(prev_bbody.header.body, :eb_announcement) do
              ann = %{slot: snap_slot, eb_hash: eb_hash, size: eb_size}
              :ok = ChainDB.put_leios_announcement(chain_db, rb_hash, ann)
              {:ok, ann}
            else
              _ -> :not_found
            end

          {:ok, []} ->
            {:error, :snapshot_anchor_block_missing}

          {:error, _} = err ->
            err
        end

      _ ->
        :not_found
    end
  end

  defp ensure_eb_stored(peer_pid, pt, eb_hash, chain_db, metrics, fetch_txs?) do
    eb_meta_res =
      case ChainDB.get_leios_eb(chain_db, eb_hash) do
        {:ok, meta} ->
          {:ok, meta}

        :not_found ->
          case safe_fetch_eb(peer_pid, pt) do
            {:ok, %{refs: refs, raw_eb: raw_eb}} ->
              meta = %{slot: elem(pt, 0), eb_hash: eb_hash, refs: refs, raw_eb: raw_eb}
              :ok = ChainDB.put_leios_eb(chain_db, eb_hash, meta)
              Metrics.inc_counter(metrics, :tonic_leios_ebs_fetched_total, 1)
              {:ok, meta}

            {:error, _} = err ->
              err
          end
      end

    with {:ok, %{refs: refs}} <- eb_meta_res do
      if fetch_txs? and refs != [] do
        missing =
          refs
          |> Enum.with_index()
          |> Enum.reject(fn {{tx_hash, _sz}, _idx} ->
            ChainDB.has_leios_tx?(chain_db, tx_hash)
          end)

        if missing == [] do
          :ok
        else
          fetch_missing_eb_txs(peer_pid, pt, missing, length(refs), chain_db, metrics)
        end
      else
        :ok
      end
    end
  end

  defp fetch_missing_eb_txs(peer_pid, pt, missing, tx_count, chain_db, metrics) do
    missing
    |> Enum.chunk_every(512)
    |> Enum.reduce_while(:ok, fn chunk, :ok ->
      indices = Enum.map(chunk, &elem(&1, 1))
      expected = Enum.map(chunk, fn {{h, _sz}, _idx} -> h end)

      case safe_fetch_eb_txs(peer_pid, pt, indices, tx_count) do
        {:ok, raw_txs} when length(raw_txs) == length(expected) ->
          pairs_res =
            Enum.zip(expected, raw_txs)
            |> Enum.reduce_while({:ok, []}, fn {exp_hash, raw_tx}, {:ok, acc} ->
              case LeiosFetch.tx_hash(raw_tx) do
                {:ok, ^exp_hash} -> {:cont, {:ok, [{exp_hash, raw_tx} | acc]}}
                {:ok, actual} -> {:halt, {:error, {:eb_tx_hash_mismatch, exp_hash, actual}}}
              end
            end)

          case pairs_res do
            {:ok, rev_pairs} ->
              pairs = Enum.reverse(rev_pairs)
              :ok = ChainDB.put_leios_txs(chain_db, pairs)
              Metrics.inc_counter(metrics, :tonic_leios_eb_txs_fetched_total, length(pairs))
              {:cont, :ok}

            {:error, _} = err ->
              {:halt, err}
          end

        {:ok, raw_txs} ->
          {:halt, {:error, {:eb_tx_count_mismatch, length(expected), length(raw_txs)}}}

        {:error, _} = err ->
          {:halt, err}
      end
    end)
  end

  defp safe_fetch_eb(peer_pid, pt) do
    retry_if_busy(fn -> Peer.fetch_eb(peer_pid, pt, 30_000) end)
  end

  defp safe_fetch_eb_txs(peer_pid, pt, indices, tx_count) do
    retry_if_busy(fn -> Peer.fetch_eb_txs(peer_pid, pt, indices, tx_count, 30_000) end)
  end

  defp retry_if_busy(fun, attempts_left \\ 50)

  defp retry_if_busy(fun, attempts_left) do
    res =
      try do
        fun.()
      catch
        :exit, reason -> {:error, {:exit, reason}}
      end

    case res do
      {:error, :busy} when attempts_left > 0 ->
        Process.sleep(100)
        retry_if_busy(fun, attempts_left - 1)

      other ->
        other
    end
  end
end
