defmodule TonicNode.Config do
  alias Consensus.SlotClock
  alias Network.Topology
  alias TonicNode.Forge.{Cip0203, PoolDiscovery}

  @preprod_rupd_offset 172_800
  @preview_rupd_offset 34_560
  @musashi_rupd_offset 8_640
  @mainnet_rupd_offset 172_800
  @public_network_magics [1, 2, 4, 6, 164, 764_824_073]

  defstruct [
    :network,
    :allow_unverified_snapshot,
    :network_magic,
    :network_id,
    :clock,
    :era_history,
    :rupd_offset,
    :genesis_config,
    :dijkstra_genesis,
    :leios_params,
    :data_dir,
    :socket_path,
    :listen_host,
    :listen_port,
    :snapshot_dir,
    :peers,
    :metrics_host,
    :metrics_port,
    :soak_report_path,
    :log_level,
    :validate_headers,
    :k,
    :forge,
    :pools_dir,
    :genesis_dir,
    :config_path,
    :config_json,
    :config_dir,
    :producer_id,
    :cip0203_payload,
    :header_minor_version,
    :allow_preprod_forging,
    :allow_preview_forging,
    :allow_musashi_forging,
    :allow_mainnet_forging,
    :shadow_forge,
    :peer_sharing,
    :target_dynamic_peers,
    :use_ledger_after_slot,
    :peer_snapshot_peers,
    :max_utxo_whole
  ]

  @type t :: %__MODULE__{}

  @spec load(keyword()) :: {:ok, t()} | {:error, term()}
  def load(opts \\ []) when is_list(opts) do
    config_path = Keyword.get(opts, :config_path)
    topology_path = Keyword.get(opts, :topology_path)
    genesis_dir = Keyword.get(opts, :genesis_dir)
    pools_dir = Keyword.get(opts, :pools_dir)
    forge = resolve_forge(opts)
    producer_id = Keyword.get(opts, :producer_id, Cip0203.tonic_id())
    cip0203_payload = Keyword.get(opts, :cip0203_payload, false)
    allow_preprod_forging = Keyword.get(opts, :allow_preprod_forging, false) == true
    allow_preview_forging = Keyword.get(opts, :allow_preview_forging, false) == true
    allow_musashi_forging = Keyword.get(opts, :allow_musashi_forging, false) == true
    allow_mainnet_forging = Keyword.get(opts, :allow_mainnet_forging, false) == true
    shadow_forge = Keyword.get(opts, :shadow_forge, false) == true
    forging? = forge != nil or pools_dir != nil or Keyword.has_key?(opts, :credentials) or Keyword.has_key?(opts, :pools)
    validate_headers = Keyword.get(opts, :validate_headers, true)
    allow_whole_utxo = Keyword.get(opts, :allow_whole_utxo, false) == true
    allow_unverified_snapshot = Keyword.get(opts, :allow_unverified_snapshot, false) == true

    listen_host =
      Keyword.get(opts, :listen_host) ||
        if(shadow_forge or forging?, do: {127, 0, 0, 1}, else: {0, 0, 0, 0})

    with :ok <- validate_forge_sources(forge, pools_dir),
         {:ok, cfg_json, shelley_json, dijkstra_json} <-
           maybe_load_config_json(config_path, genesis_dir),
         {:ok, topo} <- load_topology(topology_path, Keyword.get(opts, :peers, [])),
         :ok <- validate_listen_host(listen_host),
         :ok <- validate_shadow_host(listen_host, shadow_forge),
         :ok <- validate_pools_dir_layout(pools_dir) do
      peers = topo.peers
      use_ledger_after_slot = topo.use_ledger_after_slot
      peer_snapshot_peers = topo.peer_snapshot_peers
      network = infer_network(opts, shelley_json)
      base_clock = base_clock_for(network)

      network_magic =
        Keyword.get(opts, :network_magic) ||
          Map.get(shelley_json, "networkMagic") ||
          base_clock.network_magic

      network_id =
        Keyword.get(opts, :network_id) ||
          parse_network_id(Map.get(shelley_json, "networkId"), network)

      with :ok <-
             validate_forge_allowed(
               network,
               network_magic,
               network_id,
               forging?,
               allow_preprod_forging: allow_preprod_forging,
               allow_preview_forging: allow_preview_forging,
               allow_musashi_forging: allow_musashi_forging,
               allow_mainnet_forging: allow_mainnet_forging,
               shadow_forge: shadow_forge
             ),
           :ok <-
             validate_header_validation(
               network,
               network_magic,
               validate_headers,
               forging?
             ),
           {:ok, header_minor_version} <-
             Cip0203.resolve_header_minor(
               producer_id: producer_id,
               cip0203_payload: cip0203_payload
             ) do
        k_opt = Keyword.get(opts, :k)
        clock = apply_shelley_to_clock(base_clock, shelley_json, network, network_magic, k_opt)
        k = k_opt || clock.security_param
        clock = %{clock | security_param: k}

        rupd_offset =
          Keyword.get(opts, :rupd_offset) ||
            default_rupd_offset(network, clock)

        genesis_config = build_genesis_config(clock, network_id, shelley_json)
        era_history = build_era_history(clock)
        leios_params = extract_leios_params(dijkstra_json, network)

        peer_sharing =
          if shadow_forge or forging? do
            false
          else
            if Keyword.has_key?(opts, :peer_sharing) do
              Keyword.get(opts, :peer_sharing) == true
            else
              Map.get(cfg_json, "PeerSharing", false) in [true, 1, "PeerSharingEnabled"]
            end
          end

        ledger_p2p? =
          (is_integer(use_ledger_after_slot) and use_ledger_after_slot >= 0) or
            peer_snapshot_peers != []

        config_target_peers =
          case Map.get(cfg_json, "TargetNumberOfActivePeers") ||
                 Map.get(cfg_json, "SyncTargetNumberOfActivePeers") ||
                 Map.get(cfg_json, "DeadlineTargetNumberOfActivePeers") do
            n when is_integer(n) and n > 0 -> n
            _ -> nil
          end

        target_dynamic_peers =
          cond do
            shadow_forge ->
              0

            Keyword.has_key?(opts, :target_dynamic_peers) ->
              max(Keyword.get(opts, :target_dynamic_peers) || 0, 0)

            ledger_p2p? ->
              config_target_peers || 4

            peer_sharing ->
              config_target_peers || 0

            true ->
              0
          end

        {:ok,
         %__MODULE__{
           network: network,
           network_magic: network_magic,
           network_id: network_id,
           clock: clock,
           era_history: era_history,
           rupd_offset: rupd_offset,
           genesis_config: genesis_config,
           dijkstra_genesis: dijkstra_json,
           leios_params: leios_params,
           data_dir: Keyword.get(opts, :data_dir, "data/#{network}"),
           socket_path: Keyword.get(opts, :socket_path),
           listen_host: listen_host,
           listen_port: Keyword.get(opts, :listen_port),
           snapshot_dir: Keyword.get(opts, :snapshot_dir),
           peers: peers,
           metrics_host: Keyword.get(opts, :metrics_host, {127, 0, 0, 1}),
           metrics_port: Keyword.get(opts, :metrics_port),
           soak_report_path: Keyword.get(opts, :soak_report_path),
           log_level: Keyword.get(opts, :log_level, default_log_level(cfg_json)),
           validate_headers: validate_headers,
           k: k,
           forge: forge,
           pools_dir: pools_dir,
           genesis_dir: genesis_dir,
           config_path: config_path,
           config_json: cfg_json,
           config_dir: if(is_binary(config_path), do: Path.dirname(config_path), else: nil),
           producer_id: producer_id,
           cip0203_payload: cip0203_payload,
           header_minor_version: header_minor_version,
           allow_preprod_forging: allow_preprod_forging,
           allow_preview_forging: allow_preview_forging,
           allow_musashi_forging: allow_musashi_forging,
           allow_mainnet_forging: allow_mainnet_forging,
           shadow_forge: shadow_forge,
           peer_sharing: peer_sharing,
           target_dynamic_peers: target_dynamic_peers,
           use_ledger_after_slot: use_ledger_after_slot,
           peer_snapshot_peers: peer_snapshot_peers,
           allow_unverified_snapshot: allow_unverified_snapshot,
           max_utxo_whole:
             Keyword.get(
               opts,
               :max_utxo_whole,
               if(network == :mainnet and not allow_whole_utxo, do: 250_000, else: :infinity)
             )
         }}
      end
    end
  end

  @spec validate_config_forging(t(), keyword()) :: :ok | {:error, term()}
  def validate_config_forging(%__MODULE__{} = cfg, opts \\ []) when is_list(opts) do
    forging? =
      cfg.forge != nil or cfg.pools_dir != nil or Keyword.has_key?(opts, :credentials) or
        Keyword.has_key?(opts, :pools)

    allow_preprod? = Keyword.get(opts, :allow_preprod_forging, cfg.allow_preprod_forging == true)
    allow_preview? = Keyword.get(opts, :allow_preview_forging, cfg.allow_preview_forging == true)
    allow_musashi? = Keyword.get(opts, :allow_musashi_forging, cfg.allow_musashi_forging == true)
    allow_mainnet? = Keyword.get(opts, :allow_mainnet_forging, cfg.allow_mainnet_forging == true)
    shadow_forge? = Keyword.get(opts, :shadow_forge, cfg.shadow_forge == true)

    with :ok <- validate_forge_sources(cfg.forge, cfg.pools_dir),
         :ok <- validate_shadow_host(cfg.listen_host, shadow_forge?),
         :ok <-
           validate_forge_allowed(
             cfg.network,
             cfg.network_magic,
             cfg.network_id,
             forging?,
             allow_preprod_forging: allow_preprod?,
             allow_preview_forging: allow_preview?,
             allow_musashi_forging: allow_musashi?,
             allow_mainnet_forging: allow_mainnet?,
             shadow_forge: shadow_forge?
           ),
         :ok <-
           validate_header_validation(
             cfg.network,
             cfg.network_magic,
             cfg.validate_headers != false,
             forging?
           ),
         {:ok, _minor} <-
           Cip0203.resolve_header_minor(
             producer_id: cfg.producer_id || Cip0203.tonic_id(),
             cip0203_payload: cfg.cip0203_payload || false
           ),
         :ok <- validate_pools_dir_credentials(cfg, opts) do
      :ok
    end
  end

  defp validate_forge_sources(forge, pools_dir) when forge != nil and is_binary(pools_dir),
    do: {:error, :conflicting_pool_and_single_key_opts}

  defp validate_forge_sources(_forge, _pools_dir), do: :ok

  defp validate_pools_dir_layout(nil), do: :ok

  defp validate_pools_dir_layout(pools_dir) do
    with {:ok, _entries} <- PoolDiscovery.discover(pools_dir), do: :ok
  end

  defp validate_pools_dir_credentials(%__MODULE__{pools_dir: nil}, _opts), do: :ok

  defp validate_pools_dir_credentials(%__MODULE__{pools_dir: pools_dir} = cfg, opts) do
    if Keyword.has_key?(opts, :pools) do
      :ok
    else
      with {:ok, _loaded} <-
             PoolDiscovery.load_all(pools_dir, cfg.clock,
               producer_id: cfg.producer_id || Cip0203.tonic_id(),
               cip0203_payload: cfg.cip0203_payload == true
             ),
           do: :ok
    end
  end

  @spec validate_forge_allowed(atom(), non_neg_integer(), non_neg_integer(), boolean(), keyword()) ::
          :ok | {:error, term()}
  def validate_forge_allowed(network, network_magic, network_id, forging?, opts \\ [])

  def validate_forge_allowed(_network, _network_magic, _network_id, false, _opts), do: :ok

  def validate_forge_allowed(network, network_magic, network_id, true, opts) do
    allow_preprod? = Keyword.get(opts, :allow_preprod_forging, false) == true
    allow_preview? = Keyword.get(opts, :allow_preview_forging, false) == true
    allow_musashi? = Keyword.get(opts, :allow_musashi_forging, false) == true
    allow_mainnet? = Keyword.get(opts, :allow_mainnet_forging, false) == true
    shadow_forge? = Keyword.get(opts, :shadow_forge, false) == true

    cond do
      network == :mainnet and network_magic == 764_824_073 and network_id == 1 and
          allow_mainnet? ->
        :ok

      network == :mainnet or network_id == 1 or network_magic == 764_824_073 ->
        {:error, :mainnet_forging_forbidden}

      network == :preprod and network_magic == 1 and network_id == 0 and
          (allow_preprod? or shadow_forge?) ->
        :ok

      network == :preview and network_magic == 2 and network_id == 0 and
          (allow_preview? or shadow_forge?) ->
        :ok

      network == :musashi and network_magic == 164 and network_id == 0 and
          (allow_musashi? or shadow_forge?) ->
        :ok

      network_magic in @public_network_magics or network != :devnet ->
        {:error, {:public_network_forging_forbidden, network_magic}}

      true ->
        :ok
    end
  end

  defp validate_listen_host({a, b, c, d})
       when is_integer(a) and a in 0..255 and is_integer(b) and b in 0..255 and is_integer(c) and
              c in 0..255 and is_integer(d) and d in 0..255,
       do: :ok

  defp validate_listen_host({a, b, c, d, e, f, g, h})
       when is_integer(a) and a in 0..65535 and is_integer(b) and b in 0..65535 and is_integer(c) and
              c in 0..65535 and is_integer(d) and d in 0..65535 and is_integer(e) and
              e in 0..65535 and is_integer(f) and f in 0..65535 and is_integer(g) and
              g in 0..65535 and is_integer(h) and h in 0..65535,
       do: :ok

  defp validate_listen_host(host) when is_binary(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, _tuple} -> :ok
      {:error, _} -> {:error, {:invalid_listen_host, host}}
    end
  end

  defp validate_listen_host(host), do: {:error, {:invalid_listen_host, host}}

  defp validate_header_validation(_network, _magic, true, _forging?), do: :ok

  defp validate_header_validation(:mainnet, _magic, false, _forging?) do
    {:error, :header_validation_required_on_mainnet}
  end

  defp validate_header_validation(_network, 764_824_073, false, _forging?) do
    {:error, :header_validation_required_on_mainnet}
  end

  defp validate_header_validation(network, magic, false, true)
       when network != :devnet or magic in @public_network_magics do
    {:error, :header_validation_required_for_public_forging}
  end

  defp validate_header_validation(network, magic, false, _forging?)
       when network != :devnet or magic in @public_network_magics do
    {:error, :header_validation_required_on_public_network}
  end

  defp validate_header_validation(_network, _magic, false, _forging?), do: :ok

  defp validate_shadow_host(_host, false), do: :ok

  defp validate_shadow_host(host, true) do
    if loopback_host?(host) do
      :ok
    else
      {:error, :shadow_forge_requires_loopback_host}
    end
  end

  defp loopback_host?({127, _, _, _}), do: true
  defp loopback_host?({0, 0, 0, 0, 0, 0, 0, 1}), do: true

  defp loopback_host?(host) when is_binary(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, tuple} -> loopback_host?(tuple)
      _ -> false
    end
  end

  defp loopback_host?(_), do: false

  defp maybe_load_config_json(nil, nil), do: {:ok, %{}, %{}, %{}}

  defp maybe_load_config_json(nil, genesis_dir) when is_binary(genesis_dir) do
    shelley_path = Path.join(genesis_dir, "shelley-genesis.json")
    dijkstra_path = Path.join(genesis_dir, "dijkstra-genesis.json")

    with {:ok, s_raw} <- File.read(shelley_path),
         {:ok, s_json} <- decode_json(s_raw),
         {:ok, d_json} <- maybe_read_optional_json(dijkstra_path) do
      {:ok, %{}, s_json, d_json}
    end
  end

  defp maybe_load_config_json(path, _genesis_dir) when is_binary(path) do
    with {:ok, raw} <- File.read(path),
         {:ok, raw_cfg} <- decode_json(raw) do
      cfg = unwrap_v2_config(raw_cfg)
      base_dir = Path.dirname(path)
      shelley_rel = Map.get(cfg, "ShelleyGenesisFile")
      dijkstra_rel = Map.get(cfg, "DijkstraGenesisFile")

      with {:ok, s_json} <- load_optional_json_ref(shelley_rel, base_dir),
           {:ok, d_json} <- load_optional_dijkstra_ref(dijkstra_rel, base_dir) do
        {:ok, cfg, s_json, d_json}
      end
    end
  end

  defp unwrap_v2_config(%{"Version" => v, "Configuration" => %{} = inner} = raw_cfg)
       when is_integer(v) and v >= 2 do
    inner
    |> Enum.sort_by(fn {k, _v} -> k end)
    |> Enum.reduce(raw_cfg, fn
      {_section, %{} = values}, acc -> Map.merge(acc, values)
      _, acc -> acc
    end)
  end

  defp unwrap_v2_config(cfg), do: cfg

  defp load_optional_json_ref(rel, base_dir) when is_binary(rel) do
    with {:ok, raw} <- File.read(Path.expand(rel, base_dir)) do
      decode_json(raw)
    end
  end

  defp load_optional_json_ref(_rel, _base_dir), do: {:ok, %{}}

  defp load_optional_dijkstra_ref(rel, base_dir) when is_binary(rel) do
    maybe_read_optional_json(Path.expand(rel, base_dir))
  end

  defp load_optional_dijkstra_ref(_rel, _base_dir), do: {:ok, %{}}

  defp maybe_read_optional_json(path) do
    case File.read(path) do
      {:ok, raw} -> decode_json(raw)
      {:error, :enoent} -> {:ok, %{}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp load_topology(nil, explicit_peers) do
    {:ok, %{peers: explicit_peers, use_ledger_after_slot: nil, peer_snapshot_peers: []}}
  end

  defp load_topology(path, explicit_peers) when is_binary(path) do
    case Topology.load_file_detailed(path) do
      {:ok, detailed} ->
        snapshot_peers = load_snapshot_peers(detailed.peer_snapshot_file, path)

        {:ok,
         %{
           peers: detailed.peers ++ explicit_peers,
           use_ledger_after_slot: detailed.use_ledger_after_slot,
           peer_snapshot_peers: snapshot_peers
         }}

      {:error, _} = err ->
        err
    end
  end

  defp load_snapshot_peers(rel_path, topology_path)
       when is_binary(rel_path) and byte_size(rel_path) > 0 do
    full_path = Path.expand(rel_path, Path.dirname(topology_path))

    case Topology.load_peer_snapshot(full_path) do
      {:ok, peers} -> peers
      {:error, _} -> []
    end
  end

  defp load_snapshot_peers(_, _), do: []

  defp infer_network(opts, shelley_json) do
    case Keyword.get(opts, :network) do
      net when net in [:preprod, :preview, :sanchonet, :dijkstra, :musashi, :mainnet, :devnet] ->
        net

      nil ->
        magic = Map.get(shelley_json, "networkMagic")
        net_id = Map.get(shelley_json, "networkId")

        cond do
          net_id == "Mainnet" or magic == 764_824_073 ->
            :mainnet

          magic == 1 ->
            :preprod

          magic == 2 ->
            :preview

          magic == 4 ->
            :sanchonet

          magic == 6 ->
            :dijkstra

          magic == 164 ->
            :musashi

          Keyword.get(opts, :genesis_dir) != nil ->
            :devnet

          is_integer(magic) and magic > 0 ->
            :devnet

          true ->
            :preprod
        end
    end
  end

  defp resolve_forge(opts) do
    case Keyword.get(opts, :forge) do
      %{} = forge ->
        forge

      nil ->
        kes = Keyword.get(opts, :kes_path)
        vrf = Keyword.get(opts, :vrf_path)
        ocert = Keyword.get(opts, :ocert_path)
        bls = Keyword.get(opts, :bls_path)

        if is_binary(kes) or is_binary(vrf) or is_binary(ocert) or is_binary(bls) do
          %{kes_path: kes, vrf_path: vrf, ocert_path: ocert, bls_path: bls}
        else
          nil
        end
    end
  end

  defp base_clock_for(:preview), do: SlotClock.preview()
  defp base_clock_for(:preprod), do: SlotClock.preprod()
  defp base_clock_for(:sanchonet), do: SlotClock.sanchonet()
  defp base_clock_for(:dijkstra), do: SlotClock.dijkstra()
  defp base_clock_for(:musashi), do: SlotClock.musashi()
  defp base_clock_for(:devnet), do: SlotClock.devnet()
  defp base_clock_for(:mainnet), do: SlotClock.mainnet()

  defp parse_network_id("Mainnet", _net), do: 1
  defp parse_network_id("Testnet", _net), do: 0
  defp parse_network_id(_, :mainnet), do: 1
  defp parse_network_id(_, _), do: 0

  defp apply_shelley_to_clock(%SlotClock{} = clock, %{} = sj, :devnet, magic, k_opt)
       when map_size(sj) == 0 do
    if is_integer(k_opt) do
      SlotClock.devnet(network_magic: magic, security_param: k_opt)
    else
      %{clock | network_magic: magic}
    end
  end

  defp apply_shelley_to_clock(%SlotClock{} = clock, %{} = sj, _net, magic, _k_opt)
       when map_size(sj) == 0 do
    %{clock | network_magic: magic}
  end

  defp apply_shelley_to_clock(%SlotClock{}, sj, :devnet, magic, k_opt) do
    opts =
      if is_integer(k_opt),
        do: [network_magic: magic, k: k_opt],
        else: [network_magic: magic]

    TonicNode.DevnetGenesis.clock_from_shelley(sj, opts)
  end

  defp apply_shelley_to_clock(%SlotClock{} = clock, sj, _net, magic, _k_opt) do
    sys_start_ms =
      case Map.get(sj, "systemStart") do
        iso when is_binary(iso) ->
          case DateTime.from_iso8601(iso) do
            {:ok, dt, _} -> DateTime.to_unix(dt, :millisecond)
            _ -> clock.system_start_ms
          end

        _ ->
          clock.system_start_ms
      end

    spkp = Map.get(sj, "slotsPerKESPeriod", clock.slots_per_kes_period)
    max_kes = Map.get(sj, "maxKESEvolutions", clock.max_kes_evolutions)
    k = Map.get(sj, "securityParam", clock.security_param)

    %{
      clock
      | network_magic: magic,
        system_start_ms: sys_start_ms,
        security_param: k,
        slots_per_kes_period: spkp,
        max_kes_evolutions: max_kes
    }
  end

  defp build_genesis_config(%SlotClock{} = clock, network_id, sj) do
    last_era = List.last(clock.eras)

    %{
      system_start_ms: clock.system_start_ms,
      network_magic: clock.network_magic,
      network_id: network_id,
      active_slot_coeff: clock.active_slot_coeff,
      security_param: clock.security_param,
      epoch_length: Map.get(sj, "epochLength", last_era.epoch_size),
      slots_per_kes_period: clock.slots_per_kes_period,
      max_kes_evolutions: clock.max_kes_evolutions,
      slot_length_ms: last_era.slot_length_ms,
      update_quorum: Map.get(sj, "updateQuorum", 5),
      max_lovelace_supply: Map.get(sj, "maxLovelaceSupply", 45_000_000_000_000_000),
      protocol_params: %{}
    }
  end

  def build_era_history(%SlotClock{} = clock) do
    eras =
      clock.eras
      |> Enum.filter(&(&1.start_slot != nil))
      |> Enum.map(fn e ->
        %{
          start_slot: e.start_slot,
          start_epoch: e.start_epoch,
          start_time_ms: e.start_time_ms,
          end_slot: e.end_slot,
          epoch_size: e.epoch_size,
          slot_length_ms: e.slot_length_ms
        }
      end)

    %{
      stability_window: SlotClock.stability_window(clock),
      system_start_ms: clock.system_start_ms,
      eras: eras
    }
  end

  def default_rupd_offset(:preprod, _clock), do: @preprod_rupd_offset
  def default_rupd_offset(:preview, _clock), do: @preview_rupd_offset
  def default_rupd_offset(:sanchonet, _clock), do: @preview_rupd_offset
  def default_rupd_offset(:dijkstra, _clock), do: @preview_rupd_offset
  def default_rupd_offset(:musashi, _clock), do: @musashi_rupd_offset
  def default_rupd_offset(:mainnet, _clock), do: @mainnet_rupd_offset

  def default_rupd_offset(:devnet, clock) do
    SlotClock.randomness_stabilisation_window(clock, 0)
  end

  @spec dijkstra_enabled?(t()) :: boolean()
  def dijkstra_enabled?(%__MODULE__{network: network, leios_params: leios_params}) do
    network in [:musashi, :dijkstra] or leios_params != nil
  end

  defp extract_leios_params(dj, network) when map_size(dj) == 0 do
    if network == :musashi do
      extract_leios_params(%{"leiosCommitteeSize" => 900}, :musashi)
    else
      nil
    end
  end

  defp extract_leios_params(dj, _network) do
    %{
      announcement_period_ms: Map.get(dj, "leiosAnnouncementPeriodLength", 1_000),
      vote_period_ms: Map.get(dj, "leiosVotePeriodLength", 4_000),
      diffusion_period_ms: Map.get(dj, "leiosDiffusionPeriodLength", 7_000),
      committee_size: Map.get(dj, "leiosCommitteeSize", 900),
      quorum_threshold: Map.get(dj, "leiosQuorumStakeThreshold", 0.75),
      max_eb_txs_size: Map.get(dj, "maxEndorserBlockTxsSize", 260_000),
      max_eb_refs_size: Map.get(dj, "maxEndorserBlockReferencesSize", 40_000),
      max_eb_ex_units:
        Map.get(dj, "maxEndorserBlockExecutionUnits", %{
          "memory" => 720_000_000,
          "steps" => 200_000_000_000
        }),
      max_ref_script_size_per_eb: Map.get(dj, "maxRefScriptSizePerEndorserBlock", 4_000_000),
      max_ref_script_size_per_block: Map.get(dj, "maxRefScriptSizePerBlock", 1_048_576),
      max_ref_script_size_per_tx: Map.get(dj, "maxRefScriptSizePerTx", 204_800),
      plutus_v4_cost_model: Map.get(dj, "plutusV4CostModel")
    }
  end

  defp default_log_level(%{"TraceOptions" => _}), do: :info
  defp default_log_level(_), do: :info

  @spec devnet_cnode_config(map(), String.t(), keyword()) :: map()
  def devnet_cnode_config(base, genesis_dir, opts \\ []) when is_map(base) do
    cli_bin =
      Keyword.get(opts, :cli_bin) || System.find_executable("cardano-cli") || "cardano-cli"

    byron_file = Path.join(genesis_dir, "byron-genesis.json")
    shelley_file = Path.join(genesis_dir, "shelley-genesis.json")
    alonzo_file = Path.join(genesis_dir, "alonzo-genesis.json")
    conway_file = Path.join(genesis_dir, "conway-genesis.json")
    dijkstra_file = Path.join(genesis_dir, "dijkstra-genesis.json")

    byron_hash = byron_genesis_hash!(cli_bin, byron_file)
    shelley_hash = file_blake2b_256!(shelley_file)
    alonzo_hash = file_blake2b_256!(alonzo_file)
    conway_hash = file_blake2b_256!(conway_file)
    include_dijkstra? = File.exists?(dijkstra_file)
    dijkstra_hash = if include_dijkstra?, do: file_blake2b_256!(dijkstra_file), else: nil
    trace_overrides = Keyword.get(opts, :trace_overrides, %{})

    if Map.has_key?(base, "Configuration") do
      inner = Map.get(base, "Configuration", %{})
      storage = Map.get(inner, "Storage", %{})

      base_trace =
        inner
        |> get_in(["HermodTracing", "TraceOptions"])
        |> Kernel.||(%{})
        |> put_nested(["", "backends"], ["Stdout HumanFormatUncoloured"])
        |> merge_trace_overrides(trace_overrides)

      hermod =
        inner
        |> Map.get("HermodTracing", %{})
        |> Map.put("TraceOptions", base_trace)

      testing = %{
        "ExperimentalHardForksEnabled" => false,
        "TestShelleyHardForkAtEpoch" => 0,
        "TestAllegraHardForkAtEpoch" => 0,
        "TestMaryHardForkAtEpoch" => 0,
        "TestAlonzoHardForkAtEpoch" => 0,
        "TestBabbageHardForkAtEpoch" => 0,
        "TestConwayHardForkAtEpoch" => 0
      }

      testing =
        if include_dijkstra? do
          testing
          |> Map.put("DijkstraGenesisFile", dijkstra_file)
          |> Map.put("DijkstraGenesisHash", dijkstra_hash)
        else
          testing
        end

      network_cfg =
        %{
          "PeerSharing" => false,
          "ExperimentalProtocolsEnabled" => false,
          "TxSubmissionInitDelay" => 0
        }
        |> maybe_put_peer_targets(Keyword.get(opts, :include_peer_targets?, true))

      Map.put(base, "Configuration", %{
        "Consensus" => %{"ConsensusMode" => "PraosMode"},
        "HermodTracing" => hermod,
        "Network" => network_cfg,
        "Protocol" => %{
          "ByronGenesisFile" => byron_file,
          "ByronGenesisHash" => byron_hash,
          "ShelleyGenesisFile" => shelley_file,
          "ShelleyGenesisHash" => shelley_hash,
          "AlonzoGenesisFile" => alonzo_file,
          "AlonzoGenesisHash" => alonzo_hash,
          "ConwayGenesisFile" => conway_file,
          "ConwayGenesisHash" => conway_hash,
          "RequiresNetworkMagic" => "RequiresMagic"
        },
        "Storage" => storage,
        "Testing" => testing
      })
    else
      cfg =
        base
        |> Map.drop([
          "ByronGenesisHash",
          "ShelleyGenesisHash",
          "AlonzoGenesisHash",
          "ConwayGenesisHash",
          "DijkstraGenesisHash",
          "CheckpointsFile",
          "CheckpointsFileHash"
        ])
        |> Map.put("ByronGenesisFile", byron_file)
        |> Map.put("ByronGenesisHash", byron_hash)
        |> Map.put("ShelleyGenesisFile", shelley_file)
        |> Map.put("ShelleyGenesisHash", shelley_hash)
        |> Map.put("AlonzoGenesisFile", alonzo_file)
        |> Map.put("AlonzoGenesisHash", alonzo_hash)
        |> Map.put("ConwayGenesisFile", conway_file)
        |> Map.put("ConwayGenesisHash", conway_hash)
        |> then(fn m ->
          if include_dijkstra? do
            m
            |> Map.put("DijkstraGenesisFile", dijkstra_file)
            |> Map.put("DijkstraGenesisHash", dijkstra_hash)
          else
            m
          end
        end)
        |> Map.put("Protocol", "Cardano")
        |> Map.put("RequiresNetworkMagic", "RequiresMagic")
        |> Map.put("ConsensusMode", "PraosMode")
        |> Map.put("EnableP2P", true)
        |> Map.put("PeerSharing", false)
        |> Map.put("ExperimentalHardForksEnabled", false)
        |> Map.put("ExperimentalProtocolsEnabled", false)
        |> Map.put("TestShelleyHardForkAtEpoch", 0)
        |> Map.put("TestAllegraHardForkAtEpoch", 0)
        |> Map.put("TestMaryHardForkAtEpoch", 0)
        |> Map.put("TestAlonzoHardForkAtEpoch", 0)
        |> Map.put("TestBabbageHardForkAtEpoch", 0)
        |> Map.put("TestConwayHardForkAtEpoch", 0)
        |> Map.put("LastKnownBlockVersion-Major", 10)
        |> Map.put("LastKnownBlockVersion-Minor", 0)
        |> Map.put("LastKnownBlockVersion-Alt", 0)
        |> Map.put("TurnOnLogMetrics", false)
        |> put_nested(["TraceOptions", "", "backends"], ["Stdout HumanFormatUncoloured"])

      cfg =
        if Keyword.get(opts, :include_peer_targets?, true) do
          cfg
          |> Map.put("TargetNumberOfRootPeers", 5)
          |> Map.put("TargetNumberOfKnownPeers", 5)
          |> Map.put("TargetNumberOfEstablishedPeers", 5)
          |> Map.put("TargetNumberOfActivePeers", 5)
        else
          cfg
        end

      merged_trace =
        cfg
        |> Map.get("TraceOptions", %{})
        |> merge_trace_overrides(trace_overrides)

      Map.put(cfg, "TraceOptions", merged_trace)
    end
  end

  defp maybe_put_peer_targets(map, false), do: map

  defp maybe_put_peer_targets(map, true) do
    Map.merge(map, %{
      "DeadlineTargetNumberOfRootPeers" => 5,
      "DeadlineTargetNumberOfKnownPeers" => 5,
      "DeadlineTargetNumberOfEstablishedPeers" => 5,
      "DeadlineTargetNumberOfActivePeers" => 5,
      "SyncTargetNumberOfRootPeers" => 5,
      "SyncTargetNumberOfKnownPeers" => 5,
      "SyncTargetNumberOfEstablishedPeers" => 5,
      "SyncTargetNumberOfActivePeers" => 5
    })
  end

  defp merge_trace_overrides(trace_opts, overrides) do
    Enum.reduce(overrides, trace_opts, fn {k, v}, acc -> Map.put(acc, k, v) end)
  end

  defp put_nested(map, [key], value), do: Map.put(map, key, value)

  defp put_nested(map, [key | rest], value) do
    child =
      case Map.get(map, key) do
        %{} = sub -> sub
        _ -> %{}
      end

    Map.put(map, key, put_nested(child, rest, value))
  end

  defp byron_genesis_hash!(cli_bin, byron_file) do
    {out, 0} =
      System.cmd(
        cli_bin,
        ["byron", "genesis", "print-genesis-hash", "--genesis-json", byron_file],
        stderr_to_stdout: true
      )

    String.trim(out)
  end

  defp file_blake2b_256!(path) do
    path |> File.read!() |> Crypto.blake2b_256() |> Base.encode16(case: :lower)
  end

  defp decode_json(raw) do
    {:ok, JSON.decode!(raw)}
  rescue
    e -> {:error, {:invalid_json, Exception.message(e)}}
  end
end
