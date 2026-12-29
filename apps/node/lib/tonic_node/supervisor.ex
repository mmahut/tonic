defmodule TonicNode.Supervisor do
  use Supervisor

  alias TonicNode.{ChainDB, Config, Log, Metrics, SoakRecorder, SyncManager}
  alias TonicNode.Forge.{DoubleSignGuard, Manager, Scheduler}
  alias TonicNode.Leios.VotePool

  def start_link(opts) do
    {sup_opts, node_opts} = Keyword.split(opts, [:name])

    with {:ok, config} <- resolve_and_validate_config(node_opts) do
      validated_opts = Keyword.put(node_opts, :config, config)
      Supervisor.start_link(__MODULE__, validated_opts, sup_opts)
    end
  end

  defp resolve_and_validate_config(opts) do
    case Keyword.get(opts, :config) do
      %Config{} = cfg ->
        with :ok <- Config.validate_config_forging(cfg, opts), do: {:ok, cfg}

      nil ->
        with {:ok, cfg} <- Config.load(opts),
             :ok <- Config.validate_config_forging(cfg, opts) do
          {:ok, cfg}
        end
    end
  end

  def pids(sup) do
    children = Supervisor.which_children(sup)
    periph_sup = find_child(children, __MODULE__.Peripherals)
    periph_children = if is_pid(periph_sup), do: Supervisor.which_children(periph_sup), else: []
    forge_sup = find_child(periph_children, __MODULE__.Forge)
    forge_children = if is_pid(forge_sup), do: Supervisor.which_children(forge_sup), else: []
    forge_manager = find_child(forge_children, Manager)

    forge_schedulers =
      if is_pid(forge_manager) and Process.alive?(forge_manager) do
        Manager.schedulers(forge_manager)
      else
        %{}
      end

    %{
      metrics: find_child(children, Metrics),
      chain_db: find_child(children, ChainDB),
      soak_recorder: find_child(periph_children, SoakRecorder),
      mempool: find_child(children, Mempool.Server),
      vote_pool: find_child(periph_children, VotePool),
      sync_manager: find_child(periph_children, SyncManager),
      n2n_server: find_child(periph_children, Network.N2N.Server),
      n2c_server: find_child(periph_children, Network.N2C.Server),
      double_sign_guard: find_child(forge_children, DoubleSignGuard),
      forge_scheduler: find_child(forge_children, Scheduler),
      forge_manager: forge_manager,
      forge_schedulers: forge_schedulers
    }
  end

  @impl true
  def init(opts) do
    node_id = make_ref()

    config = Keyword.fetch!(opts, :config)

    metrics_name = {:via, Registry, {TonicNode.Registry, {node_id, :metrics}}}
    chain_db_name = {:via, Registry, {TonicNode.Registry, {node_id, :chain_db}}}
    soak_recorder_name = {:via, Registry, {TonicNode.Registry, {node_id, :soak_recorder}}}
    mempool_name = {:via, Registry, {TonicNode.Registry, {node_id, :mempool}}}
    sync_manager_name = {:via, Registry, {TonicNode.Registry, {node_id, :sync_manager}}}

    metrics_child =
      {Metrics,
       [name: metrics_name, metrics_host: config.metrics_host, metrics_port: config.metrics_port]}

    chain_db_opts =
      opts
      |> Keyword.take([
        :initial_tip,
        :initial_ledger_state,
        :initial_praos_state,
        :initial_pool_distrs,
        :initial_utxos,
        :verify_meta,
        :checkpoint_interval
      ])
      |> Keyword.merge(name: chain_db_name, config: config, metrics: metrics_name)

    chain_db_child =
      Supervisor.child_spec({ChainDB, chain_db_opts}, restart: :transient, significant: true)

    soak_report = Keyword.get(opts, :report_path, config.soak_report_path)

    soak_recorder_children =
      if soak_report != nil do
        soak_recorder_opts =
          opts
          |> Keyword.take([:repo_dir, :sample_interval_ms, :flush_interval_ms, :soak_report_path])
          |> Keyword.merge(
            name: soak_recorder_name,
            config: config,
            chain_db: chain_db_name,
            metrics: metrics_name
          )

        [{SoakRecorder, soak_recorder_opts}]
      else
        []
      end

    mempool_child =
      {Mempool.Server,
       [
         name: mempool_name,
         clock: config.clock,
         network_id: config.network_id,
         era_history: config.era_history,
         use_wall_clock: Keyword.get(opts, :mempool_use_wall_clock, false),
         capacity_override: Keyword.get(opts, :capacity_override),
         utxo_lookup: fn tx_in -> ChainDB.get_utxo(chain_db_name, tx_in) end,
         on_reject: fn source, reason, tx_id ->
           Metrics.inc_counter(metrics_name, :tonic_mempool_rejected_total, 1)
           short = short_reason(reason)

           Metrics.inc_labeled_counter(metrics_name, :tonic_mempool_rejected_by_reason_total, %{
             source: Atom.to_string(source),
             reason: short
           })

           fields = %{
             source: source,
             reason: short,
             tx_id: if(is_binary(tx_id), do: Base.encode16(tx_id, case: :lower), else: nil)
           }

           if source == :remote do
             Log.warning_throttled(
               "mempool",
               "tx_rejected",
               {:mempool_reject, :remote, short},
               5_000,
               fields
             )
           else
             Log.warning("mempool", "tx_rejected", fields)
           end
         end,
         on_change: fn summary ->
           Metrics.set_gauge(metrics_name, :tonic_mempool_txs, summary.count)
           Metrics.set_gauge(metrics_name, :tonic_mempool_bytes, Map.get(summary, :size_bytes, 0))
         end
       ]}

    wire_mempool_hook = %{
      id: :wire_mempool,
      start:
        {Agent, :start_link,
         [
           fn ->
             ChainDB.set_mempool(chain_db_name, GenServer.whereis(mempool_name))
             ls = ChainDB.ledger_state(chain_db_name)

             light_ls = %{
               ls
               | utxo: %{},
                 stake_distr: %{},
                 snapshots: %{mark: %{}, set: %{}, go: %{}},
                 reward_update: nil,
                 drep_pulser_ratify: nil,
                 blocks_prev: %{},
                 blocks_cur: %{}
             }

             {:ok, net_tip} = ChainDB.tip(chain_db_name)

             tip_arg =
               if net_tip.point == :origin,
                 do: :origin,
                 else: %{
                   slot: elem(net_tip.point, 0),
                   block_no: net_tip.block_no,
                   hash: elem(net_tip.point, 1)
                 }

             Mempool.sync_with_tip(
               mempool_name,
               tip_arg,
               light_ls,
               fn tx_in -> ChainDB.get_utxo(chain_db_name, tx_in) end
             )

             :ok
           end
         ]},
      restart: :permanent
    }

    {vote_pool_children, vote_pool_name} =
      if Config.dijkstra_enabled?(config) do
        vp_name = {:via, Registry, {TonicNode.Registry, {node_id, :vote_pool}}}

        vp_child =
          {VotePool,
           [
             name: vp_name,
             chain_db: chain_db_name,
             metrics: metrics_name,
             leios_params: config.leios_params
           ]}

        {[vp_child], vp_name}
      else
        {[], nil}
      end

    has_outbound_peers? =
      config.peers != [] or
        (config.peer_snapshot_peers || []) != [] or
        (is_integer(config.use_ledger_after_slot) and config.use_ledger_after_slot >= 0) or
        (config.target_dynamic_peers || 0) > 0

    sync_children =
      if has_outbound_peers? do
        devnet_sync_opts =
          if config.network == :devnet do
            [max_peer_strikes: 100, max_backoff_ms: 4_000]
          else
            []
          end

        sync_opts =
          opts
          |> Keyword.take([
            :validate_header,
            :sync,
            :batch_size,
            :initiator_only,
            :watchdog_interval_ms,
            :stall_threshold_ms,
            :allow_private_peers,
            :on_peers_shared,
            :on_peers_discovered,
            :target_dynamic_peers,
            :governor_interval_ms,
            :peer_sharing_refresh_ms
          ])
          |> Keyword.merge(devnet_sync_opts)
          |> Keyword.merge(
            name: sync_manager_name,
            config: config,
            chain_db: chain_db_name,
            mempool: mempool_name,
            vote_pool: vote_pool_name,
            metrics: metrics_name,
            shadow_forge: config.shadow_forge == true,
            on_headers_served: fn _mode, n ->
              Metrics.inc_counter(metrics_name, :tonic_headers_served_total, n)
            end,
            on_blocks_served: fn n ->
              Metrics.inc_counter(metrics_name, :tonic_blocks_served_total, n)
            end
          )

        [{SyncManager, sync_opts}]
      else
        []
      end

    extra_n2n_opts =
      if Config.dijkstra_enabled?(config) do
        [
          versions: Network.Protocol.Handshake.leios_versions(),
          leios: true,
          leios_notify_provider: {VotePool, vote_pool_name}
        ]
      else
        []
      end

    n2n_children =
      if config.listen_port != nil do
        [
          {Network.N2N.Server,
           [
             host: config.listen_host,
             port: config.listen_port,
             network_magic: config.network_magic,
             initiator_only: false,
             loopback_only: config.shadow_forge == true,
             peer_sharing: if(config.peer_sharing and not config.shadow_forge, do: 1, else: 0),
             peer_sharing_provider:
               if(sync_children != [], do: {SyncManager, sync_manager_name}, else: nil),
             on_peers_shared: fn count ->
               Metrics.inc_counter(metrics_name, :tonic_peer_sharing_requests_total, 1)
               Metrics.inc_counter(metrics_name, :tonic_peer_sharing_peers_shared_total, count)
             end,
             chain_provider: {ChainDB, chain_db_name},
             mempool_provider: {Mempool, mempool_name},
             on_headers_served: fn _mode, n ->
               Metrics.inc_counter(metrics_name, :tonic_headers_served_total, n)
             end,
             on_blocks_served: fn n ->
               Metrics.inc_counter(metrics_name, :tonic_blocks_served_total, n)
             end,
             on_connection_count: fn c ->
               Metrics.set_gauge(metrics_name, :tonic_peers_inbound, c)
             end,
             on_tx_rejected: fn %{tx_id: tx_id, reason: reason} ->
               Metrics.inc_counter(metrics_name, :tonic_txsub_dropped_total, 1)
               short = short_reason(reason)

               Metrics.inc_labeled_counter(metrics_name, :tonic_txsub_dropped_by_reason_total, %{
                 reason: short
               })

               Log.warning_throttled(
                 "txsub",
                 "tx_dropped",
                 {:txsub_drop, short},
                 5_000,
                 %{
                   reason: short,
                   tx_id: Base.encode16(tx_id, case: :lower)
                 }
               )
             end,
             on_peer_disconnect: fn ip, reason ->
               Metrics.inc_counter(metrics_name, :tonic_peer_disconnects_total, 1)
               short = short_reason(reason)

               Metrics.inc_labeled_counter(
                 metrics_name,
                 :tonic_peer_disconnects_by_reason_total,
                 %{
                   direction: "inbound",
                   reason: short
                 }
               )

               Log.warning_throttled(
                 "n2n_server",
                 "inbound_peer_disconnected",
                 {:inbound_dc, short},
                 5_000,
                 %{
                   peer: inspect(ip),
                   reason: inspect(reason)
                 }
               )
             end
           ] ++ extra_n2n_opts}
        ]
      else
        []
      end

    n2c_children =
      if config.socket_path do
        extra_n2c_opts =
          if Config.dijkstra_enabled?(config) do
            [versions: Network.Protocol.HandshakeN2C.dijkstra_versions()]
          else
            []
          end

        [
          {Network.N2C.Server,
           [
             socket_path: config.socket_path,
             network_magic: config.network_magic,
             chain_provider: {ChainDB, chain_db_name},
             state_provider: {ChainDB, chain_db_name},
             mempool_provider: {Mempool, mempool_name},
             on_client_count: fn c ->
               Metrics.set_gauge(metrics_name, :tonic_n2c_clients, c)
             end
           ] ++ extra_n2c_opts}
        ]
      else
        []
      end

    multi_pool? = config.pools_dir != nil or Keyword.has_key?(opts, :pools)

    forge_children =
      if config.forge != nil or Keyword.has_key?(opts, :credentials) or multi_pool? do
        guard_name = {:via, Registry, {TonicNode.Registry, {node_id, :double_sign_guard}}}

        scheduler_opts =
          opts
          |> Keyword.take([
            :credentials,
            :auto_tick,
            :print_leader_schedule,
            :max_consecutive_orphaned
          ])
          |> Keyword.put_new(
            :max_consecutive_orphaned,
            if(config.network == :devnet, do: 50, else: 5)
          )
          |> Keyword.merge(
            forge: config.forge,
            guard: guard_name,
            chain_db: chain_db_name,
            mempool: mempool_name,
            vote_pool: vote_pool_name,
            metrics: metrics_name,
            clock: config.clock,
            network: config.network,
            network_id: config.network_id,
            producer_id: config.producer_id,
            cip0203_payload: config.cip0203_payload || false,
            allow_preprod_forging: config.allow_preprod_forging == true,
            allow_preview_forging: config.allow_preview_forging == true,
            allow_musashi_forging: config.allow_musashi_forging == true,
            allow_mainnet_forging: config.allow_mainnet_forging == true,
            shadow_forge: config.shadow_forge == true,
            data_dir: config.data_dir,
            leios_params: config.leios_params
          )

        double_sign_opts =
          [
            name: guard_name,
            data_dir: config.data_dir,
            network: config.network,
            network_magic: config.network_magic,
            network_id: config.network_id,
            allow_preprod_forging: config.allow_preprod_forging == true,
            allow_preview_forging: config.allow_preview_forging == true,
            allow_musashi_forging: config.allow_musashi_forging == true,
            allow_mainnet_forging: config.allow_mainnet_forging == true,
            shadow_forge: config.shadow_forge == true
          ] ++
            if(Keyword.has_key?(opts, :pool_lock_dir),
              do: [pool_lock_dir: Keyword.fetch!(opts, :pool_lock_dir)],
              else: []
            )

        forge_workers =
          if multi_pool? do
            pool_sup_name = {:via, Registry, {TonicNode.Registry, {node_id, :forge_pool_sup}}}
            manager_name = {:via, Registry, {TonicNode.Registry, {node_id, :forge_manager}}}

            manager_opts = [
              name: manager_name,
              node_id: node_id,
              pool_supervisor: pool_sup_name,
              pools_dir: config.pools_dir,
              pools: Keyword.get(opts, :pools),
              scheduler_base_opts: scheduler_opts
            ]

            [
              {DoubleSignGuard, double_sign_opts},
              {DynamicSupervisor, strategy: :one_for_one, name: pool_sup_name},
              {Manager, manager_opts}
            ]
          else
            [
              {DoubleSignGuard, double_sign_opts},
              {Scheduler, scheduler_opts}
            ]
          end

        [
          %{
            id: __MODULE__.Forge,
            start: {__MODULE__.Forge, :start_link, [forge_workers]},
            type: :supervisor
          }
        ]
      else
        []
      end

    ensure_registry()

    peripheral_children =
      vote_pool_children ++
        soak_recorder_children ++ sync_children ++ n2n_children ++ n2c_children ++ forge_children

    peripherals_spec = %{
      id: __MODULE__.Peripherals,
      start: {__MODULE__.Peripherals, :start_link, [peripheral_children]},
      type: :supervisor
    }

    children = [metrics_child, chain_db_child, mempool_child, wire_mempool_hook, peripherals_spec]

    Supervisor.init(children, strategy: :rest_for_one, auto_shutdown: :any_significant)
  end

  defmodule Peripherals do
    use Supervisor

    def start_link(children) do
      Supervisor.start_link(__MODULE__, children)
    end

    @impl true
    def init(children) do
      Supervisor.init(children, strategy: :one_for_one)
    end
  end

  defmodule Forge do
    use Supervisor

    def start_link(children) do
      Supervisor.start_link(__MODULE__, children)
    end

    @impl true
    def init(children) do
      Supervisor.init(children, strategy: :rest_for_one)
    end
  end

  defp short_reason(reason) when is_binary(reason), do: String.slice(reason, 0, 64)
  defp short_reason(reason) when is_atom(reason), do: Atom.to_string(reason)
  defp short_reason(reason), do: reason |> inspect() |> String.slice(0, 64)

  defp ensure_registry do
    case Process.whereis(TonicNode.Registry) do
      nil -> Application.ensure_all_started(:node)
      _pid -> :ok
    end
  end

  defp find_child(children, id) do
    case List.keyfind(children, id, 0) do
      {^id, pid, _type, _mods} when is_pid(pid) -> pid
      _ -> nil
    end
  end
end
