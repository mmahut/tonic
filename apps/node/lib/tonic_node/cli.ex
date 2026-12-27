defmodule TonicNode.CLI do
  alias Consensus.SlotClock
  alias TonicNode.{ChainDB, Config, Log}
  alias TonicNode.Forge.{Cip0203, Credentials, Manager, PoolDiscovery, SchedulePrinter}

  def main(["run" | rest]), do: run_node(rest, on_error: &halt_error/1)
  def main(["leader-schedule" | rest]), do: leader_schedule(rest, on_error: &halt_error/1)
  def main([cmd]) when cmd in ["version", "--version", "-v"], do: print_version()
  def main([cmd]) when cmd in ["help", "--help", "-h"], do: print_help()
  def main([]), do: print_help()

  def main([other | _]) do
    halt_error("Unknown command #{inspect(other)}. Run 'tonic help' for usage.")
  end

  def version do
    case System.get_env("TONIC_RELEASE_VERSION") do
      vsn when is_binary(vsn) and vsn != "" ->
        String.trim(vsn)

      _ ->
        case Application.spec(:node, :vsn) do
          vsn when is_list(vsn) -> List.to_string(vsn)
          _ -> "0.1.0"
        end
    end
  end

  def run_node(args, cli_opts \\ []) when is_list(args) and is_list(cli_opts) do
    on_error = Keyword.get(cli_opts, :on_error, &halt_error/1)

    if "--help" in args or "-h" in args do
      print_run_help()
      :ok
    else
      ensure_apps_started()

      case parse_run_opts(args, on_error) do
        {:ok, node_opts, raw_opts} ->
          case TonicNode.start_link(node_opts) do
            {:ok, sup} ->
              Process.flag(:trap_exit, true)
              install_signal_handler()
              sup_ref = Process.monitor(sup)
              pids = TonicNode.pids(sup)
              {:ok, tip} = ChainDB.tip(pids.chain_db)

              Log.info("node", "started", %{
                tip_block_no: tip.block_no,
                socket_path: raw_opts[:socket_path],
                port: raw_opts[:port],
                metrics_port: raw_opts[:metrics_port]
              })

              await_shutdown(sup, sup_ref, on_error)

            {:error, reason} ->
              on_error.("Failed to start node: #{format_error_reason(reason)}")
          end

        :error ->
          :error
      end
    end
  end

  def parse_run_opts(args, on_error \\ &halt_error/1) when is_list(args) do
    {opts, _, invalid} =
      OptionParser.parse(args,
        strict: [
          config: :string,
          topology: :string,
          database_path: :string,
          socket_path: :string,
          port: :integer,
          host: :string,
          host_addr: :string,
          host_ipv6_addr: :string,
          snapshot_dir: :string,
          metrics_port: :integer,
          network: :string,
          no_validate_headers: :boolean,
          validate_db: :boolean,
          soak_report: :string,
          byron_delegation_certificate: :string,
          byron_signing_key: :string,
          shelley_kes_key: :string,
          shelley_vrf_key: :string,
          shelley_operational_certificate: :string,
          shelley_bls_key: :string,
          pools_dir: :string,
          producer_id: :integer,
          cip0203_payload: :boolean,
          allow_preprod_forging: :boolean,
          allow_preview_forging: :boolean,
          allow_musashi_forging: :boolean,
          allow_mainnet_forging: :boolean,
          start_as_non_producing_node: :boolean,
          non_producing_node: :boolean,
          shadow_forge: :boolean,
          print_leader_schedule: :boolean,
          genesis_dir: :string,
          peer_sharing: :boolean,
          target_dynamic_peers: :integer,
          mempool_capacity_override: :integer,
          no_mempool_capacity_override: :boolean,
          allow_whole_utxo: :boolean,
          allow_unverified_snapshot: :boolean
        ]
      )

    with :ok <- validate_no_invalid_opts(invalid),
         {:ok, network} <- parse_network_result(opts[:network]),
         {:ok, capacity_override} <- parse_capacity_override(opts),
         :ok <-
           if(Keyword.get(opts, :no_validate_headers, false) and network != :devnet,
             do: {:error, "--no-validate-headers is only allowed on devnet"},
             else: :ok
           ) do
      listen_host = opts[:host_addr] || opts[:host] || opts[:host_ipv6_addr]

      non_producing? =
        Keyword.get(opts, :start_as_non_producing_node, false) or
          Keyword.get(opts, :non_producing_node, false)

      node_opts =
        []
        |> maybe_put(:config_path, opts[:config])
        |> maybe_put(:topology_path, opts[:topology])
        |> maybe_put(:data_dir, opts[:database_path])
        |> maybe_put(:socket_path, opts[:socket_path])
        |> maybe_put(:listen_port, opts[:port])
        |> maybe_put(:listen_host, listen_host)
        |> maybe_put(:snapshot_dir, opts[:snapshot_dir])
        |> maybe_put(:metrics_port, opts[:metrics_port])
        |> maybe_put(:network, network)
        |> maybe_put(:soak_report_path, opts[:soak_report])
        |> maybe_put(:kes_path, unless(non_producing?, do: opts[:shelley_kes_key]))
        |> maybe_put(:vrf_path, unless(non_producing?, do: opts[:shelley_vrf_key]))
        |> maybe_put(
          :ocert_path,
          unless(non_producing?, do: opts[:shelley_operational_certificate])
        )
        |> maybe_put(:bls_path, unless(non_producing?, do: opts[:shelley_bls_key]))
        |> maybe_put(:pools_dir, unless(non_producing?, do: opts[:pools_dir]))
        |> maybe_put(:producer_id, opts[:producer_id])
        |> maybe_put(:cip0203_payload, opts[:cip0203_payload])
        |> maybe_put(:allow_preprod_forging, opts[:allow_preprod_forging])
        |> maybe_put(:allow_preview_forging, opts[:allow_preview_forging])
        |> maybe_put(:allow_musashi_forging, opts[:allow_musashi_forging])
        |> maybe_put(:allow_mainnet_forging, opts[:allow_mainnet_forging])
        |> maybe_put(:shadow_forge, opts[:shadow_forge])
        |> maybe_put(:print_leader_schedule, opts[:print_leader_schedule])
        |> maybe_put(:genesis_dir, opts[:genesis_dir])
        |> maybe_put(:peer_sharing, opts[:peer_sharing])
        |> maybe_put(:target_dynamic_peers, opts[:target_dynamic_peers])
        |> maybe_put(:capacity_override, capacity_override)
        |> maybe_put(:allow_whole_utxo, opts[:allow_whole_utxo])
        |> maybe_put(:allow_unverified_snapshot, opts[:allow_unverified_snapshot])
        |> Keyword.put(:validate_headers, not Keyword.get(opts, :no_validate_headers, false))

      {:ok, node_opts, opts}
    else
      {:error, msg} ->
        on_error.(msg)
        :error
    end
  end

  defp validate_no_invalid_opts([]), do: :ok

  defp validate_no_invalid_opts(invalid),
    do: {:error, "Invalid options: #{format_invalid_opts(invalid)}"}

  defp parse_capacity_override(opts) do
    if Keyword.get(opts, :no_mempool_capacity_override, false) do
      {:ok, nil}
    else
      case opts[:mempool_capacity_override] do
        nil -> {:ok, nil}
        bytes when is_integer(bytes) and bytes > 0 -> {:ok, bytes}
        _other -> {:error, "--mempool-capacity-override must be a positive integer"}
      end
    end
  end

  def leader_schedule(args, cli_opts \\ []) when is_list(args) and is_list(cli_opts) do
    on_error = Keyword.get(cli_opts, :on_error, &halt_error/1)

    if "--help" in args or "-h" in args do
      print_schedule_help()
      :ok
    else
      ensure_apps_started()

      {opts, _, invalid} =
        OptionParser.parse(args,
          strict: [
            config: :string,
            topology: :string,
            database_path: :string,
            snapshot_dir: :string,
            network: :string,
            shelley_kes_key: :string,
            shelley_vrf_key: :string,
            shelley_operational_certificate: :string,
            shelley_bls_key: :string,
            pools_dir: :string,
            producer_id: :integer,
            cip0203_payload: :boolean,
            allow_preprod_forging: :boolean,
            allow_preview_forging: :boolean,
            allow_musashi_forging: :boolean,
            allow_mainnet_forging: :boolean,
            shadow_forge: :boolean,
            genesis_dir: :string,
            epoch: :integer,
            json: :boolean
          ]
        )

      if invalid != [] do
        on_error.("Invalid options: #{format_invalid_opts(invalid)}")
      else
        network = parse_network(opts[:network], on_error)

        node_opts =
          []
          |> maybe_put(:config_path, opts[:config])
          |> maybe_put(:topology_path, opts[:topology])
          |> maybe_put(:data_dir, opts[:database_path])
          |> maybe_put(:snapshot_dir, opts[:snapshot_dir])
          |> maybe_put(:network, network)
          |> maybe_put(:kes_path, opts[:shelley_kes_key])
          |> maybe_put(:vrf_path, opts[:shelley_vrf_key])
          |> maybe_put(:ocert_path, opts[:shelley_operational_certificate])
          |> maybe_put(:bls_path, opts[:shelley_bls_key])
          |> maybe_put(:pools_dir, opts[:pools_dir])
          |> maybe_put(:producer_id, opts[:producer_id])
          |> maybe_put(:cip0203_payload, opts[:cip0203_payload])
          |> maybe_put(:allow_preprod_forging, opts[:allow_preprod_forging])
          |> maybe_put(:allow_preview_forging, opts[:allow_preview_forging])
          |> maybe_put(:allow_musashi_forging, opts[:allow_musashi_forging])
          |> maybe_put(:allow_mainnet_forging, opts[:allow_mainnet_forging])
          |> maybe_put(:shadow_forge, opts[:shadow_forge])
          |> maybe_put(:genesis_dir, opts[:genesis_dir])

        with {:ok, config} <- Config.load(node_opts),
             {:ok, pool_entries} <- resolve_schedule_entries(config),
             {:ok, db} <- ChainDB.start_link(config: config) do
          try do
            {:ok, net_tip} = ChainDB.tip(db)
            now_ms = System.system_time(:millisecond)
            tip_slot = if net_tip.point == :origin, do: -1, else: elem(net_tip.point, 0)

            tip_epoch =
              if tip_slot < 0, do: 0, else: SlotClock.slot_to_epoch(config.clock, tip_slot)

            {epoch, query_slot} =
              case opts[:epoch] do
                ep when is_integer(ep) and ep >= 0 ->
                  validate_requested_epoch!(ep, tip_epoch, tip_slot, config.clock, on_error)
                  ep_first = SlotClock.epoch_first_slot(config.clock, ep)
                  {ep, max(ep_first, tip_slot + 1)}

                nil ->
                  slot =
                    case SlotClock.unix_ms_to_slot(config.clock, now_ms) do
                      {:ok, wall_slot} -> max(wall_slot, tip_slot + 1)
                      {:error, :before_system_start} -> tip_slot + 1
                    end

                  ep = SlotClock.slot_to_epoch(config.clock, slot)

                  if ep > tip_epoch,
                    do: validate_requested_epoch!(ep, tip_epoch, tip_slot, config.clock, on_error)

                  {ep, slot}
              end

            {:ok, ctx} = ChainDB.forging_context(db, query_slot)
            render_schedule_entries(pool_entries, config, ctx, epoch, opts[:json] == true)
          after
            if Process.alive?(db), do: GenServer.stop(db, :normal, 30_000)
          end
        else
          {:error, msg} when is_binary(msg) ->
            on_error.(msg)

          {:error, reason} ->
            on_error.("Failed to compute leader schedule: #{format_error_reason(reason)}")
        end
      end
    end
  end

  def halt_error(message) do
    IO.puts(:stderr, "Error: #{message}")
    System.halt(1)
  end

  defp ensure_apps_started do
    Application.ensure_all_started(:tonic_crypto)
    Application.ensure_all_started(:network)
    Application.ensure_all_started(:node)
  end

  defp print_version do
    IO.puts("tonic #{version()}")
  end

  defp print_help do
    IO.puts("""
    tonic #{version()}

    Usage:
      tonic run [options]              Run relay or block producer node
      tonic leader-schedule [options]  Print pool VRF leader schedule and exit
      tonic version                    Print version information
      tonic help                       Show this help message
    """)
  end

  defp print_run_help do
    IO.puts("""
    Usage: tonic run [options]

    Common options:
      --network <mainnet|preview|preprod|sanchonet|dijkstra|musashi|devnet>
      --config <path>
      --topology <path>
      --database-path <dir>
      --snapshot-dir <dir>
      --socket-path <path>
      --host <ip>
      --host-addr <ipv4>
      --host-ipv6-addr <ipv6>
      --port <port>
      --metrics-port <port>
      --validate-db
      --mempool-capacity-override <bytes>
      --no-mempool-capacity-override
      --shelley-kes-key <path>
      --shelley-vrf-key <path>
      --shelley-operational-certificate <path>
      --shelley-bls-key <path>
      --pools-dir <dir>
      --start-as-non-producing-node
      --non-producing-node
      --producer-id <int> (default: 66, 0 to disable)
      --cip0203-payload / --no-cip0203-payload
      --peer-sharing / --no-peer-sharing
      --target-dynamic-peers <int>
      --allow-mainnet-forging
      --allow-preprod-forging
      --allow-preview-forging
      --allow-musashi-forging
      --print-leader-schedule
      --soak-report <path>
    """)
  end

  defp print_schedule_help do
    IO.puts("""
    Usage: tonic leader-schedule [options]

    Common options:
      --network <mainnet|preview|preprod|sanchonet|dijkstra|musashi|devnet>
      --config <path>
      --topology <path>
      --database-path <dir>
      --snapshot-dir <dir>
      --shelley-kes-key <path>
      --shelley-vrf-key <path>
      --shelley-operational-certificate <path>
      --shelley-bls-key <path>
      --pools-dir <dir>
      --producer-id <int> (default: 66, 0 to disable)
      --allow-mainnet-forging
      --allow-preview-forging
      --allow-musashi-forging
      --epoch <int>
      --json
    """)
  end

  defp resolve_schedule_entries(%Config{pools_dir: dir} = config) when is_binary(dir) do
    with {:ok, loaded} <-
           PoolDiscovery.load_all(dir, config.clock,
             producer_id: config.producer_id || Cip0203.tonic_id(),
             cip0203_payload: config.cip0203_payload == true
           ) do
      {:ok, {:multi, loaded}}
    end
  end

  defp resolve_schedule_entries(%Config{forge: nil}) do
    {:error,
     "Missing pool credentials (--shelley-kes-key, --shelley-vrf-key, --shelley-operational-certificate, or --pools-dir)"}
  end

  defp resolve_schedule_entries(%Config{forge: forge} = config) do
    with {:ok, creds} <-
           Credentials.load(
             kes_path: Map.fetch!(forge, :kes_path),
             vrf_path: Map.fetch!(forge, :vrf_path),
             ocert_path: Map.fetch!(forge, :ocert_path),
             bls_path: Map.get(forge, :bls_path),
             max_kes_evolutions: config.clock.max_kes_evolutions
           ) do
      {:ok, {:single, creds}}
    end
  end

  defp render_schedule_entries({:single, creds}, _config, ctx, epoch, true) do
    schedule = SchedulePrinter.compute_epoch_schedule(creds, ctx, epoch)

    json_map = %{
      "epoch" => schedule.epoch,
      "epoch_start_slot" => schedule.epoch_start_slot,
      "epoch_end_slot" => schedule.epoch_end_slot,
      "pool_id" => schedule.pool_id_hex,
      "registered" => schedule.registered,
      "status" => inspect(schedule.status),
      "stake" => schedule.stake,
      "total_stake" => schedule.total_stake,
      "leader_slots_count" => schedule.leader_slots_count,
      "slots" =>
        Enum.map(schedule.slots, fn item ->
          %{"slot" => item.slot, "utc" => item.utc}
        end)
    }

    IO.puts(IO.iodata_to_binary(:json.encode(json_map)))
  end

  defp render_schedule_entries({:single, creds}, config, ctx, epoch, false) do
    SchedulePrinter.compute_and_print(creds, ctx, epoch,
      network: config.network,
      producer_id: config.producer_id
    )
  end

  defp render_schedule_entries({:multi, entries}, _config, ctx, epoch, true) do
    pools_json =
      Enum.map(entries, fn entry ->
        schedule = SchedulePrinter.compute_epoch_schedule(entry.credentials, ctx, epoch)

        %{
          "pool_name" => entry.pool_name,
          "pool_id" => schedule.pool_id_hex,
          "producer_id" => entry.producer_id,
          "registered" => schedule.registered,
          "status" => inspect(schedule.status),
          "stake" => schedule.stake,
          "total_stake" => schedule.total_stake,
          "leader_slots_count" => schedule.leader_slots_count,
          "epoch_start_slot" => schedule.epoch_start_slot,
          "epoch_end_slot" => schedule.epoch_end_slot,
          "slots" =>
            Enum.map(schedule.slots, fn item ->
              %{"slot" => item.slot, "utc" => item.utc}
            end)
        }
      end)

    IO.puts(IO.iodata_to_binary(:json.encode(%{"epoch" => epoch, "pools" => pools_json})))
  end

  defp render_schedule_entries({:multi, entries}, config, ctx, epoch, false) do
    Enum.each(entries, fn entry ->
      IO.puts("=== Pool: #{entry.pool_name} ===")

      SchedulePrinter.compute_and_print(entry.credentials, ctx, epoch,
        network: config.network,
        producer_id: entry.producer_id
      )
    end)
  end

  defp validate_requested_epoch!(ep, tip_epoch, _tip_slot, _clock, on_error)
       when ep < tip_epoch do
    on_error.("Requested epoch #{ep} is behind adopted tip epoch #{tip_epoch}")
  end

  defp validate_requested_epoch!(ep, tip_epoch, _tip_slot, _clock, on_error)
       when ep > tip_epoch + 1 do
    on_error.(
      "Requested epoch #{ep} is ahead of next epoch (#{tip_epoch + 1}) for tip epoch #{tip_epoch}"
    )
  end

  defp validate_requested_epoch!(ep, tip_epoch, tip_slot, clock, on_error)
       when ep == tip_epoch + 1 do
    if tip_slot < 0 do
      on_error.("Cannot compute next epoch #{ep} schedule before genesis/snapshot tip")
    end

    window = SlotClock.randomness_stabilisation_window(clock, tip_slot)
    next_first = SlotClock.epoch_first_slot(clock, ep)

    if tip_slot + window < next_first do
      on_error.(
        "Next epoch #{ep} nonce is not yet stable at adopted tip slot #{tip_slot} (needs #{next_first - window})"
      )
    end

    :ok
  end

  defp validate_requested_epoch!(_ep, _tip_epoch, _tip_slot, _clock, _on_error), do: :ok

  defp format_invalid_opts(invalid) do
    Enum.map_join(invalid, ", ", fn
      {flag, nil} -> to_string(flag)
      {flag, val} -> "#{flag}=#{inspect(val)}"
    end)
  end

  defp maybe_put(kw, _key, nil), do: kw
  defp maybe_put(kw, key, val), do: Keyword.put(kw, key, val)

  defp parse_network(nil, _on_error), do: nil

  defp parse_network(val, on_error) do
    case parse_network_result(val) do
      {:ok, net} -> net
      {:error, msg} -> on_error.(msg)
    end
  end

  defp parse_network_result(nil), do: {:ok, nil}
  defp parse_network_result("preprod"), do: {:ok, :preprod}
  defp parse_network_result("preview"), do: {:ok, :preview}
  defp parse_network_result("sanchonet"), do: {:ok, :sanchonet}
  defp parse_network_result("dijkstra"), do: {:ok, :dijkstra}
  defp parse_network_result("musashi"), do: {:ok, :musashi}
  defp parse_network_result("mainnet"), do: {:ok, :mainnet}
  defp parse_network_result("devnet"), do: {:ok, :devnet}
  defp parse_network_result(other), do: {:error, "Unknown network #{inspect(other)}"}

  defp format_error_reason({:data_dir_locked, dir}) do
    "database directory #{dir} is already locked by another running Tonic process"
  end

  defp format_error_reason(reason), do: inspect(reason)

  defp install_signal_handler do
    case Process.whereis(:erl_signal_server) do
      nil ->
        :ok

      _pid ->
        :os.set_signal(:sighup, :handle)
        :os.set_signal(:sigterm, :handle)

        case :gen_event.swap_handler(
               :erl_signal_server,
               {:erl_signal_handler, []},
               {__MODULE__.SignalHandler, self()}
             ) do
          :ok ->
            :ok

          {:error, :not_found} ->
            :gen_event.add_handler(:erl_signal_server, __MODULE__.SignalHandler, self())

          _ ->
            :ok
        end
    end
  catch
    _, _ -> :ok
  end

  defp await_shutdown(sup, sup_ref, on_error) do
    receive do
      {:os_signal, :sighup} ->
        Log.info("node", "sighup_received", %{})

        if Process.alive?(sup) do
          try do
            pids = TonicNode.pids(sup)

            cond do
              is_pid(pids[:forge_manager]) and Process.alive?(pids.forge_manager) ->
                _ = Manager.reload(pids.forge_manager)

              is_pid(pids.forge_scheduler) and Process.alive?(pids.forge_scheduler) ->
                _ = TonicNode.Forge.Scheduler.reload_credentials(pids.forge_scheduler)

              true ->
                :ok
            end
          catch
            _, _ -> :ok
          end
        end

        await_shutdown(sup, sup_ref, on_error)

      {:os_signal, sig} ->
        Log.info("node", "stopping_on_signal", %{signal: sig})

        if Process.alive?(sup) do
          try do
            Supervisor.stop(sup, :shutdown, 30_000)
          catch
            _, _ -> :ok
          end
        end

        System.stop(0)

      {:DOWN, ^sup_ref, :process, ^sup, reason} when reason in [:normal, :shutdown] ->
        System.stop(0)

      {:DOWN, ^sup_ref, :process, ^sup, reason} ->
        on_error.("Node terminated unexpectedly: #{format_error_reason(reason)}")

      {:EXIT, ^sup, _reason} ->
        await_shutdown(sup, sup_ref, on_error)
    end
  end

  defmodule SignalHandler do
    @behaviour :gen_event

    @impl true
    def init({target_pid, _old_term}) when is_pid(target_pid), do: {:ok, target_pid}
    def init(target_pid) when is_pid(target_pid), do: {:ok, target_pid}

    @impl true
    def handle_event(sig, target_pid)
        when sig in [:sigterm, :sigint, :sighup] and is_pid(target_pid) do
      send(target_pid, {:os_signal, sig})
      {:ok, target_pid}
    end

    def handle_event(_event, target_pid), do: {:ok, target_pid}

    @impl true
    def handle_call(_req, target_pid), do: {:ok, :ok, target_pid}

    @impl true
    def handle_info(_info, target_pid), do: {:ok, target_pid}

    @impl true
    def terminate(_reason, _target_pid), do: :ok
  end
end
