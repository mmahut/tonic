defmodule Conformance.DiffFuzz.Devnet do
  alias Conformance.DiffFuzz.{CborMutator, PlutusProbes}
  alias Ledger.PParams
  alias Plutus.{Flat, Syntax}
  alias TonicNode.{ChainDB, Config}
  alias TonicNode.Forge.Credentials

  @testnet_magic 42
  @security_param 10
  @epoch_length 200
  @slots_per_kes_period 120

  def testnet_magic, do: @testnet_magic

  def setup!(work_dir, opts \\ []) do
    node_bin = require_executable!("cardano-node")
    cli_bin = require_executable!("cardano-cli")
    mix_bin = require_executable!("mix")
    sh_bin = require_executable!("sh")
    repo_dir = File.cwd!()
    config_dir = preprod_config_dir(node_bin)

    work_dir = Path.expand(work_dir)
    genesis_dir = Path.join(work_dir, "genesis")
    cnode_db = Path.join(work_dir, "cnode_db")
    tonic_db = Path.join(work_dir, "tonic_db")
    tx_work = Path.join(work_dir, "txwork")
    scripts_dir = Path.join(work_dir, "scripts")
    repros_dir = Path.join(work_dir, "repros")
    cnode_sock = Path.join(work_dir, "cnode.sock")
    tonic_sock = Path.join(work_dir, "tonic.sock")
    cnode_log = Path.join(work_dir, "cnode.log")
    tonic_log = Path.join(work_dir, "tonic.log")

    Enum.each(
      [work_dir, genesis_dir, cnode_db, tonic_db, tx_work, scripts_dir, repros_dir],
      &File.mkdir_p!/1
    )

    File.rm(cnode_sock)
    File.rm(tonic_sock)

    start_dt =
      DateTime.utc_now()
      |> DateTime.add(6, :second)
      |> DateTime.truncate(:second)

    start_iso = DateTime.to_iso8601(start_dt)
    spec_path = Path.join(work_dir, "shelley.spec.json")
    write_shelley_spec!(spec_path, opts)
    generate_devnet_genesis!(cli_bin, spec_path, start_iso, genesis_dir)
    maybe_patch_constitution_script!(genesis_dir, Keyword.get(opts, :constitution_script_hash))
    normalize_alonzo_ex_units!(genesis_dir)

    enactment =
      if Keyword.get(opts, :enactment_mode, false) do
        Conformance.DiffFuzz.EnactmentDriver.setup_genesis!(work_dir, cli_bin, genesis_dir)
      else
        nil
      end

    pool1_kes = Path.join([genesis_dir, "pools-keys", "pool1", "kes.skey"])
    pool1_vrf = Path.join([genesis_dir, "pools-keys", "pool1", "vrf.skey"])
    pool1_ocert = Path.join([genesis_dir, "pools-keys", "pool1", "opcert.cert"])
    pool1_cold_skey = Path.join([genesis_dir, "pools-keys", "pool1", "cold.skey"])
    pool1_cold_vkey = Path.join([genesis_dir, "pools-keys", "pool1", "cold.vkey"])

    pool2_kes = Path.join([genesis_dir, "pools-keys", "pool2", "kes.skey"])
    pool2_vrf = Path.join([genesis_dir, "pools-keys", "pool2", "vrf.skey"])
    pool2_ocert = Path.join([genesis_dir, "pools-keys", "pool2", "opcert.cert"])

    utxo1_skey = Path.join([genesis_dir, "utxo-keys", "utxo1", "utxo.skey"])
    utxo1_vkey = Path.join([genesis_dir, "utxo-keys", "utxo1", "utxo.vkey"])
    utxo2_skey = Path.join([genesis_dir, "utxo-keys", "utxo2", "utxo.skey"])
    utxo2_vkey = Path.join([genesis_dir, "utxo-keys", "utxo2", "utxo.vkey"])

    stake2_skey = Path.join([genesis_dir, "stake-delegators", "delegator2", "staking.skey"])
    stake2_vkey = Path.join([genesis_dir, "stake-delegators", "delegator2", "staking.vkey"])

    chmod_keys!([
      pool1_kes,
      pool1_vrf,
      pool1_cold_skey,
      pool2_kes,
      pool2_vrf,
      utxo1_skey,
      utxo2_skey,
      stake2_skey
    ])

    pool1_cold_seed = read_skey_seed!(pool1_cold_skey)
    pool1_id_bytes = Crypto.blake2b_224(CborMutator.pub_key!(pool1_cold_seed))
    pool1_id_hex = Base.encode16(pool1_id_bytes, case: :lower)

    utxo1_seed = read_skey_seed!(utxo1_skey)
    utxo2_seed = read_skey_seed!(utxo2_skey)

    fresh_stake =
      generate_keypair!(cli_bin, "conway stake-address", Path.join(tx_work, "fresh_stake"))

    fresh_drep =
      generate_keypair!(cli_bin, "conway governance drep", Path.join(tx_work, "fresh_drep"))

    active_stake =
      generate_keypair!(cli_bin, "conway stake-address", Path.join(tx_work, "active_stake"))

    active_drep =
      generate_keypair!(cli_bin, "conway governance drep", Path.join(tx_work, "active_drep"))

    extra_skey = generate_keypair!(cli_bin, "conway address", Path.join(tx_work, "extra_key"))

    {:ok, _} =
      Credentials.load(
        kes_path: pool1_kes,
        vrf_path: pool1_vrf,
        ocert_path: pool1_ocert,
        max_kes_evolutions: 62
      )

    {:ok, _} =
      Credentials.load(
        kes_path: pool2_kes,
        vrf_path: pool2_vrf,
        ocert_path: pool2_ocert,
        max_kes_evolutions: 62
      )

    cnode_port = reserve_ephemeral_port!()
    tonic_port = reserve_ephemeral_port!()
    tonic_metrics_port = reserve_ephemeral_port!()
    dead_port = reserve_ephemeral_port!()
    anchor_server = start_anchor_server!()
    lane_count = Keyword.get(opts, :lane_count, 110)

    cnode_cfg_path = Path.join(work_dir, "cnode-config.json")
    cnode_topo_path = Path.join(work_dir, "cnode-topology.json")
    tonic_topo_path = Path.join(work_dir, "tonic-topology.json")
    offline_topo_path = Path.join(work_dir, "offline-topology.json")
    tonic_offline_topo_path = Path.join(work_dir, "tonic-offline-topology.json")

    write_cnode_config!(config_dir, genesis_dir, cnode_cfg_path)
    write_peer_topology!(tonic_port, cnode_topo_path)
    write_peer_topology!(cnode_port, tonic_topo_path)
    write_offline_topology!(offline_topo_path)
    write_peer_topology!(dead_port, tonic_offline_topo_path)

    env_base = %{
      node_bin: node_bin,
      cli_bin: cli_bin,
      mix_bin: mix_bin,
      sh_bin: sh_bin,
      repo_dir: repo_dir,
      work_dir: work_dir,
      genesis_dir: genesis_dir,
      cnode_db: cnode_db,
      tonic_db: tonic_db,
      tx_work: tx_work,
      scripts_dir: scripts_dir,
      repros_dir: repros_dir,
      cnode_sock: cnode_sock,
      tonic_sock: tonic_sock,
      cnode_log: cnode_log,
      tonic_log: tonic_log,
      cnode_cfg_path: cnode_cfg_path,
      cnode_topo_path: cnode_topo_path,
      tonic_topo_path: tonic_topo_path,
      offline_topo_path: offline_topo_path,
      tonic_offline_topo_path: tonic_offline_topo_path,
      cnode_port: cnode_port,
      tonic_port: tonic_port,
      tonic_metrics_port: tonic_metrics_port,
      anchor_server: anchor_server,
      lane_count: lane_count,
      pool1: %{
        kes: pool1_kes,
        vrf: pool1_vrf,
        ocert: pool1_ocert,
        cold_skey: pool1_cold_skey,
        cold_vkey: pool1_cold_vkey,
        cold_seed: pool1_cold_seed,
        id_bytes: pool1_id_bytes,
        id_hex: pool1_id_hex
      },
      pool2: %{kes: pool2_kes, vrf: pool2_vrf, ocert: pool2_ocert},
      keys: %{
        utxo1_skey: utxo1_skey,
        utxo1_vkey: utxo1_vkey,
        utxo1_seed: utxo1_seed,
        utxo1_vkh: Crypto.blake2b_224(CborMutator.pub_key!(utxo1_seed)),
        utxo2_skey: utxo2_skey,
        utxo2_vkey: utxo2_vkey,
        utxo2_seed: utxo2_seed,
        utxo2_vkh: Crypto.blake2b_224(CborMutator.pub_key!(utxo2_seed)),
        stake2_skey: stake2_skey,
        stake2_vkey: stake2_vkey,
        fresh_stake: fresh_stake,
        fresh_drep: fresh_drep,
        active_stake: active_stake,
        active_drep: active_drep,
        extra_skey: extra_skey
      },
      cnode_proc: nil,
      tonic_proc: nil,
      enactment: enactment
    }

    env = start_connected_forging(env_base, append_log?: false, tonic_forge?: false)

    try do
      wait_blocks!(cli_bin, cnode_sock, tonic_sock, 3, 90_000)
      pparams_path = Path.join(tx_work, "pparams.json")
      pparams_json = verify_pparams_match!(cli_bin, cnode_sock, tonic_sock, pparams_path)
      pparams = pparams_from_cli_json(pparams_json)

      scripts = create_scripts!(cli_bin, scripts_dir, env.keys.utxo1_vkh)
      addrs = build_addresses!(cli_bin, env.keys, scripts)

      {lanes, utxos} = deploy_lanes!(env, addrs, scripts, pparams_json)
      seeds = build_golden_seeds!(env, addrs, scripts, lanes, utxos, pparams_json, pparams_path)

      Map.merge(env, %{
        pparams_path: pparams_path,
        pparams_json: pparams_json,
        pparams: pparams,
        scripts: scripts,
        addrs: addrs,
        lanes: lanes,
        utxos: utxos,
        seeds: seeds,
        active_proposal: utxos.active_proposal
      })
    rescue
      e ->
        stop!(env)
        reraise e, __STACKTRACE__
    end
  end

  def freeze!(env) do
    stop_nodes_only!(env)
    File.rm(env.cnode_sock)
    File.rm(env.tonic_sock)

    cnode_proc = start_cnode_process!(env, env.offline_topo_path, nil)
    wait_cnode_ready!(env.cli_bin, env.cnode_sock, 45_000)

    sync_tonic = start_tonic_process!(env, env.tonic_topo_path, nil, append_log?: true)
    next_env = %{env | cnode_proc: cnode_proc, tonic_proc: sync_tonic}

    wait_tonic_ready!(
      next_env.cli_bin,
      next_env.tonic_sock,
      next_env.tonic_metrics_port,
      next_env.tonic_log,
      45_000
    )

    wait_tips_equal!(next_env.cli_bin, next_env.cnode_sock, next_env.tonic_sock, 30_000)

    stop_proc!(sync_tonic)
    File.rm(env.tonic_sock)

    snapshot = snapshot_frozen_ledger(next_env)

    [tonic_port, tonic_metrics_port] = reserve_distinct_ports!(2)
    env = %{env | tonic_port: tonic_port, tonic_metrics_port: tonic_metrics_port}

    isolated_tonic =
      start_tonic_process!(env, env.tonic_offline_topo_path, nil, append_log?: true)

    next_env =
      next_env
      |> Map.put(:tonic_proc, isolated_tonic)
      |> Map.put(:tonic_port, tonic_port)
      |> Map.put(:tonic_metrics_port, tonic_metrics_port)
      |> Map.merge(snapshot)

    wait_tonic_ready!(
      next_env.cli_bin,
      next_env.tonic_sock,
      next_env.tonic_metrics_port,
      next_env.tonic_log,
      45_000
    )

    tip = assert_tips_match!(next_env.cli_bin, next_env.cnode_sock, next_env.tonic_sock)
    {Map.put(next_env, :frozen_tip, tip), tip}
  end

  def reset_frozen_mempools!(env) do
    stop_nodes_only!(env)
    File.rm(env.cnode_sock)
    File.rm(env.tonic_sock)

    [cnode_port, tonic_port, tonic_metrics_port] = reserve_distinct_ports!(3)

    env = %{
      env
      | cnode_port: cnode_port,
        tonic_port: tonic_port,
        tonic_metrics_port: tonic_metrics_port
    }

    cnode_proc = start_cnode_process!(env, env.offline_topo_path, nil)
    wait_cnode_ready!(env.cli_bin, env.cnode_sock, 45_000)

    tonic_proc = start_tonic_process!(env, env.tonic_offline_topo_path, nil, append_log?: true)
    next_env = %{env | cnode_proc: cnode_proc, tonic_proc: tonic_proc}

    wait_tonic_ready!(
      next_env.cli_bin,
      next_env.tonic_sock,
      next_env.tonic_metrics_port,
      next_env.tonic_log,
      45_000
    )

    assert_tips_match!(next_env.cli_bin, next_env.cnode_sock, next_env.tonic_sock)
    next_env
  end

  def enrich_frozen_seeds!(env) do
    tip_slot = Map.get(env.frozen_tip || %{}, "slot", 0)
    ls = env.frozen_ledger_state
    clock = env.frozen_clock
    era_history = env.era_history
    pparams = env.pparams

    updated_by_name =
      Map.new(env.seeds.by_name, fn {k, seed} ->
        enriched =
          cond do
            Map.get(seed, :needs_ctx_parity_finalize) ->
              plutus_v = Map.fetch!(seed, :plutus_v)
              era = List.last(era_history.eras)
              safe_slot = tip_slot + 1 + era_history.stability_window
              rel_safe = max(safe_slot - era.start_slot, 0)

              horizon_epochs =
                if(rel_safe == 0, do: 1, else: div(rel_safe + era.epoch_size - 1, era.epoch_size))

              safe_ttl = era.start_slot + horizon_epochs * era.epoch_size - 1
              draft_ast = CborMutator.update_body_uint(seed.ast, 3, fn _ -> {:uint, safe_ttl} end)

              {draft_raw, _} =
                CborMutator.encode_and_resign(draft_ast, seed.skey_seeds,
                  recompute_sdh: true,
                  used_langs: [plutus_v],
                  pparams: pparams
                )

              {final_raw, final_ast, final_txid, exact} =
                PlutusProbes.finalize_ctx_parity_seed!(
                  draft_raw,
                  seed.skey_seeds,
                  plutus_v,
                  pparams,
                  ls,
                  clock,
                  era_history,
                  tip_slot
                )

              seed
              |> Map.put(:raw_tx, final_raw)
              |> Map.put(:ast, final_ast)
              |> Map.put(:txid_bytes, final_txid)
              |> Map.put(:txid_hex, Base.encode16(final_txid, case: :lower))
              |> Map.put(:exact_ex_units, exact)

            Map.get(seed, :used_langs, []) != [] ->
              exact =
                PlutusProbes.measure_seed_ex_units!(seed.raw_tx, ls, clock, era_history, tip_slot)

              Map.put(seed, :exact_ex_units, exact)

            true ->
              seed
          end

        {k, enriched}
      end)

    put_in(env.seeds.by_name, updated_by_name)
  end

  defp snapshot_frozen_ledger(env) do
    {:ok, snap_cfg} =
      Config.load(
        network: :devnet,
        genesis_dir: env.genesis_dir,
        data_dir: env.tonic_db,
        topology_path: env.tonic_offline_topo_path
      )

    {:ok, snap_db} = ChainDB.start_link(config: snap_cfg)

    try do
      ls = ChainDB.ledger_state(snap_db)
      clock = ChainDB.clock(snap_db)
      era_history = Config.build_era_history(clock)
      tx_ins = collect_env_txins(env)

      hydrated_utxo =
        Enum.reduce(tx_ins, %{}, fn tx_in, acc ->
          case ChainDB.get_utxo(snap_db, tx_in) do
            {:ok, tx_out} -> Map.put(acc, tx_in, tx_out)
            _ -> acc
          end
        end)

      %{
        frozen_ledger_state: %{ls | utxo: hydrated_utxo},
        frozen_clock: clock,
        era_history: era_history
      }
    after
      GenServer.stop(snap_db, :normal, 30_000)
    end
  end

  defp collect_env_txins(env) do
    lane_ins =
      Enum.map(env.lanes, fn {txin_str, _coin} -> CborMutator.parse_txin_tuple(txin_str) end)

    utxo_ins =
      env.utxos
      |> Map.values()
      |> Enum.flat_map(fn
        v when is_binary(v) ->
          if String.contains?(v, "#"), do: [CborMutator.parse_txin_tuple(v)], else: []

        vs when is_list(vs) ->
          Enum.flat_map(vs, fn
            s when is_binary(s) ->
              if String.contains?(s, "#"), do: [CborMutator.parse_txin_tuple(s)], else: []

            _ ->
              []
          end)

        _ ->
          []
      end)

    seed_ins =
      env.seeds.by_name
      |> Map.values()
      |> Enum.flat_map(fn s ->
        [0, 13, 18]
        |> Enum.flat_map(fn k ->
          {_, items} = CborMutator.unwrap_set_items(CborMutator.get_body_uint(s.ast, k))

          Enum.flat_map(items, fn
            {:array, [{:bytes, id}, {:uint, ix}]} -> [{id, ix}]
            _ -> []
          end)
        end)
      end)

    Enum.uniq(lane_ins ++ utxo_ins ++ seed_ins)
  end

  def start_live_forging!(env) do
    stop_nodes_only!(env)
    File.rm(env.cnode_sock)
    File.rm(env.tonic_sock)
    start_connected_forging(env, append_log?: true, tonic_forge?: true)
  end

  def stop!(env) do
    stop_nodes_only!(env)
    stop_anchor_server(Map.get(env, :anchor_server))
    File.rm(env.cnode_sock)
    File.rm(env.tonic_sock)
    :ok
  end

  defp start_anchor_server! do
    body = ~s({"tonic":"fuzz"}\n)
    hash_hex = Base.encode16(Crypto.blake2b_256(body), case: :lower)

    {:ok, listen_sock} =
      :gen_tcp.listen(0, [:binary, {:active, false}, {:reuseaddr, true}, {:ip, {127, 0, 0, 1}}])

    {:ok, {_addr, port}} = :inet.sockname(listen_sock)

    resp =
      "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(body)}\r\nConnection: close\r\n\r\n#{body}"

    pid = spawn(fn -> anchor_accept_loop(listen_sock, resp) end)

    %{
      listen_sock: listen_sock,
      pid: pid,
      port: port,
      url: "http://127.0.0.1:#{port}/info.json",
      hash_hex: hash_hex
    }
  end

  defp anchor_accept_loop(listen_sock, resp) do
    case :gen_tcp.accept(listen_sock) do
      {:ok, client} ->
        spawn(fn ->
          _ = :gen_tcp.recv(client, 0, 1_000)
          _ = :gen_tcp.send(client, resp)
          :gen_tcp.close(client)
        end)

        anchor_accept_loop(listen_sock, resp)

      {:error, _} ->
        :ok
    end
  end

  defp stop_anchor_server(%{listen_sock: sock, pid: pid}) do
    if is_pid(pid) and Process.alive?(pid), do: Process.exit(pid, :normal)
    :gen_tcp.close(sock)
  rescue
    _ -> :ok
  end

  defp stop_anchor_server(_), do: :ok

  def query_tip!(cli_bin, sock_path) do
    case query_cli_tip(cli_bin, sock_path) do
      {:ok, tip} -> tip
      other -> Mix.raise("Failed to query tip at #{sock_path}: #{inspect(other)}")
    end
  end

  def assert_tips_match!(cli_bin, cnode_sock, tonic_sock) do
    ctip = query_tip!(cli_bin, cnode_sock)
    ttip = query_tip!(cli_bin, tonic_sock)

    if ctip["block"] != ttip["block"] or ctip["slot"] != ttip["slot"] or
         ctip["hash"] != ttip["hash"] do
      Mix.raise("Devnet tip mismatch: oracle=#{inspect(ctip)} vs tonic=#{inspect(ttip)}")
    end

    ctip
  end

  def fetch_tonic_metrics(port) do
    with {:ok, sock} <-
           :gen_tcp.connect(
             {127, 0, 0, 1},
             port,
             [:binary, {:active, false}, {:packet, :raw}],
             2_000
           ) do
      try do
        req = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"

        with :ok <- :gen_tcp.send(sock, req),
             {:ok, raw} <- recv_all_tcp(sock, []) do
          body =
            case String.split(raw, "\r\n\r\n", parts: 2) do
              [_hdr, b] -> b
              _ -> raw
            end

          {:ok, parse_prometheus_text(body)}
        end
      after
        :gen_tcp.close(sock)
      end
    end
  end

  def wait_tx_confirmed!(cli_bin, sock_path, txid_hex, timeout_ms \\ 30_000) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_tx_confirmed(cli_bin, sock_path, txid_hex, deadline)
  end

  defp do_wait_tx_confirmed(cli_bin, sock_path, txid_hex, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      Mix.raise("Timed out waiting for tx #{txid_hex} confirmation on #{sock_path}")
    end

    {out, st} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "query",
          "utxo",
          "--tx-in",
          "#{txid_hex}#0",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sock_path
        ],
        stderr_to_stdout: true
      )

    case {st, JSON.decode(out)} do
      {0, {:ok, m}} when is_map(m) and map_size(m) > 0 ->
        :ok

      _ ->
        Process.sleep(300)
        do_wait_tx_confirmed(cli_bin, sock_path, txid_hex, deadline)
    end
  end

  defp start_connected_forging(env, opts) do
    append? = Keyword.get(opts, :append_log?, false)
    tonic_forge? = Keyword.get(opts, :tonic_forge?, true)

    write_peer_topology!(env.tonic_port, env.cnode_topo_path)
    write_peer_topology!(env.cnode_port, env.tonic_topo_path)

    cnode_proc = start_cnode_process!(env, env.cnode_topo_path, env.pool1)
    tonic_keys = if tonic_forge?, do: env.pool2, else: nil
    tonic_proc = start_tonic_process!(env, env.tonic_topo_path, tonic_keys, append_log?: append?)

    next_env = %{env | cnode_proc: cnode_proc, tonic_proc: tonic_proc}
    wait_cnode_ready!(next_env.cli_bin, next_env.cnode_sock, 60_000)

    wait_tonic_ready!(
      next_env.cli_bin,
      next_env.tonic_sock,
      next_env.tonic_metrics_port,
      next_env.tonic_log,
      60_000
    )

    next_env
  end

  def start_cnode_process!(env, topo_path, pool_keys) do
    key_flags =
      case pool_keys do
        nil ->
          ""

        %{kes: kes, vrf: vrf, ocert: ocert} ->
          " --shelley-kes-key \"#{kes}\" --shelley-vrf-key \"#{vrf}\" --shelley-operational-certificate \"#{ocert}\""
      end

    cmd =
      "exec \"#{env.node_bin}\" run" <>
        " --config \"#{env.cnode_cfg_path}\"" <>
        " --topology \"#{topo_path}\"" <>
        " --database-path \"#{env.cnode_db}\"" <>
        " --socket-path \"#{env.cnode_sock}\"" <>
        " --host-addr 127.0.0.1" <>
        " --port #{env.cnode_port}" <>
        key_flags <>
        " >>\"#{env.cnode_log}\" 2>&1"

    port = Port.open({:spawn_executable, env.sh_bin}, [:binary, :exit_status, args: ["-c", cmd]])
    {:os_pid, os_pid} = Port.info(port, :os_pid)
    {port, os_pid}
  end

  def start_tonic_process!(env, topo_path, pool_keys, opts) do
    append? = Keyword.get(opts, :append_log?, false)
    redir = if append?, do: ">>", else: ">"

    key_flags =
      case pool_keys do
        nil ->
          ""

        %{kes: kes, vrf: vrf, ocert: ocert} ->
          " --shelley-kes-key \"#{kes}\" --shelley-vrf-key \"#{vrf}\" --shelley-operational-certificate \"#{ocert}\" --producer-id 0"
      end

    cmd =
      "cd \"#{env.repo_dir}\" && exec \"#{env.mix_bin}\" node.run" <>
        " --network devnet" <>
        " --genesis-dir \"#{env.genesis_dir}\"" <>
        " --topology \"#{topo_path}\"" <>
        " --database-path \"#{env.tonic_db}\"" <>
        " --socket-path \"#{env.tonic_sock}\"" <>
        " --host 127.0.0.1" <>
        " --port #{env.tonic_port}" <>
        " --metrics-port #{env.tonic_metrics_port}" <>
        key_flags <>
        " #{redir}\"#{env.tonic_log}\" 2>&1"

    port = Port.open({:spawn_executable, env.sh_bin}, [:binary, :exit_status, args: ["-c", cmd]])
    {:os_pid, os_pid} = Port.info(port, :os_pid)
    {port, os_pid}
  end

  def stop_nodes_only!(env) do
    procs =
      [env.tonic_proc, env.cnode_proc]
      |> Enum.reject(&is_nil/1)

    os_pids = Enum.map(procs, fn {_p, pid} -> Integer.to_string(pid) end)

    if os_pids != [] do
      System.cmd("kill", ["-TERM" | os_pids], stderr_to_stdout: true)
      Enum.each(procs, fn {_p, pid} -> wait_os_pid_gone!(pid, 8_000) end)
      Enum.each(procs, fn {p, _pid} -> catch_port_close(p) end)
    end

    reap_work_dir_children!(env.work_dir)
  end

  def reap_work_dir_children!(work_dir) when is_binary(work_dir) do
    self_pid = System.pid()
    pattern = Path.expand(work_dir) <> "/"

    case System.cmd("pgrep", ["-f", pattern], stderr_to_stdout: true) do
      {out, 0} ->
        pids =
          out
          |> String.split("\n", trim: true)
          |> Enum.reject(&(&1 == "" or &1 == self_pid))

        if pids != [] do
          System.cmd("kill", ["-TERM" | pids], stderr_to_stdout: true)
          Process.sleep(500)
          System.cmd("kill", ["-KILL" | pids], stderr_to_stdout: true)

          Enum.each(pids, fn p ->
            case Integer.parse(p) do
              {pid_int, ""} -> wait_os_pid_gone!(pid_int, 2_000)
              _ -> :ok
            end
          end)
        end

        :ok

      _ ->
        :ok
    end
  end

  def stop_proc!({p, pid}) do
    System.cmd("kill", ["-TERM", Integer.to_string(pid)], stderr_to_stdout: true)
    wait_os_pid_gone!(pid, 8_000)
    catch_port_close(p)
  end

  defp wait_tips_equal!(cli_bin, cnode_sock, tonic_sock, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_tips_equal(cli_bin, cnode_sock, tonic_sock, deadline)
  end

  defp do_wait_tips_equal(cli_bin, cnode_sock, tonic_sock, deadline) do
    ctip = query_tip!(cli_bin, cnode_sock)
    ttip = query_tip!(cli_bin, tonic_sock)

    if ctip["block"] == ttip["block"] and ctip["slot"] == ttip["slot"] and
         ctip["hash"] == ttip["hash"] do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        Mix.raise(
          "Timed out syncing tips before freeze: oracle=#{inspect(ctip)} tonic=#{inspect(ttip)}"
        )
      else
        Process.sleep(250)
        do_wait_tips_equal(cli_bin, cnode_sock, tonic_sock, deadline)
      end
    end
  end

  defp wait_os_pid_gone!(os_pid, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_os_pid_gone(os_pid, deadline)
  end

  defp do_wait_os_pid_gone(os_pid, deadline) do
    case System.cmd("kill", ["-0", Integer.to_string(os_pid)], stderr_to_stdout: true) do
      {_, 0} ->
        if System.monotonic_time(:millisecond) >= deadline do
          System.cmd("kill", ["-KILL", Integer.to_string(os_pid)], stderr_to_stdout: true)
          Process.sleep(150)
          :ok
        else
          Process.sleep(100)
          do_wait_os_pid_gone(os_pid, deadline)
        end

      _ ->
        :ok
    end
  end

  defp catch_port_close(port) do
    try do
      Port.close(port)
    catch
      _, _ -> :ok
    end
  end

  def wait_cnode_ready!(cli_bin, sock_path, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_cnode_ready(cli_bin, sock_path, deadline)
  end

  defp do_wait_cnode_ready(cli_bin, sock_path, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      Mix.raise("Timed out waiting for cardano-node readiness at #{sock_path}")
    end

    case query_cli_tip(cli_bin, sock_path) do
      {:ok, _} ->
        :ok

      _ ->
        Process.sleep(250)
        do_wait_cnode_ready(cli_bin, sock_path, deadline)
    end
  end

  def wait_tonic_ready!(cli_bin, tonic_sock, metrics_port, tonic_log, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_tonic_ready(cli_bin, tonic_sock, metrics_port, tonic_log, deadline)
  end

  defp do_wait_tonic_ready(cli_bin, tonic_sock, metrics_port, tonic_log, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      tail =
        if File.regular?(tonic_log),
          do: File.read!(tonic_log) |> String.slice(-2000, 2000),
          else: ""

      Mix.raise("Timed out waiting for Tonic readiness.\nLog tail:\n#{tail}")
    end

    with {:ok, _tip} <- query_cli_tip(cli_bin, tonic_sock),
         {:ok, _metrics} <- fetch_tonic_metrics(metrics_port) do
      :ok
    else
      _ ->
        Process.sleep(250)
        do_wait_tonic_ready(cli_bin, tonic_sock, metrics_port, tonic_log, deadline)
    end
  end

  defp wait_blocks!(cli_bin, cnode_sock, tonic_sock, min_block, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_blocks(cli_bin, cnode_sock, tonic_sock, min_block, deadline)
  end

  defp do_wait_blocks(cli_bin, cnode_sock, tonic_sock, min_block, deadline) do
    if System.monotonic_time(:millisecond) > deadline do
      Mix.raise("Timed out waiting for devnet block #{min_block}")
    end

    with {:ok, ct} <- query_cli_tip(cli_bin, cnode_sock),
         true <- is_integer(ct["block"]) and ct["block"] >= min_block,
         {:ok, tt} <- query_cli_tip(cli_bin, tonic_sock),
         true <- is_integer(tt["block"]) and tt["block"] >= ct["block"] do
      :ok
    else
      _ ->
        Process.sleep(300)
        do_wait_blocks(cli_bin, cnode_sock, tonic_sock, min_block, deadline)
    end
  end

  defp create_scripts!(cli_bin, scripts_dir, utxo1_vkh) do
    v3_spend_path = Path.join(scripts_dir, "v3_spend_eq42.plutus")
    v3_mint_path = Path.join(scripts_dir, "v3_mint_eq77.plutus")
    v2_spend_path = Path.join(scripts_dir, "v2_datum_eq_redeemer.plutus")
    v1_spend_path = Path.join(scripts_dir, "v1_datum_eq_redeemer.plutus")
    v1_ctx_path = Path.join(scripts_dir, "v1_ctx_parity.plutus")
    v2_ctx_path = Path.join(scripts_dir, "v2_ctx_parity.plutus")
    v3_ctx_path = Path.join(scripts_dir, "v3_ctx_parity.plutus")
    native_path = Path.join(scripts_dir, "native_utxo1.script")

    write_plutus_v3_eq_file!(v3_spend_path, 42)
    write_plutus_v3_eq_file!(v3_mint_path, 77)
    write_plutus_datum_eq_redeemer_file!(v2_spend_path, :v2, "PlutusScriptV2")
    write_plutus_datum_eq_redeemer_file!(v1_spend_path, :v1, "PlutusScriptV1")
    PlutusProbes.write_v1_ctx_parity_file!(v1_ctx_path)
    PlutusProbes.write_v2_ctx_parity_file!(v2_ctx_path)
    PlutusProbes.write_v3_ctx_parity_file!(v3_ctx_path)

    native_script = %{
      "type" => "all",
      "scripts" => [
        %{"type" => "sig", "keyHash" => Base.encode16(utxo1_vkh, case: :lower)}
      ]
    }

    File.write!(native_path, JSON.encode!(native_script))

    v3_mint_pid = policy_id!(cli_bin, v3_mint_path)
    native_pid = policy_id!(cli_bin, native_path)

    %{
      v3_spend_path: v3_spend_path,
      v3_mint_path: v3_mint_path,
      v3_mint_pid: v3_mint_pid,
      v2_spend_path: v2_spend_path,
      v1_spend_path: v1_spend_path,
      v1_ctx_path: v1_ctx_path,
      v2_ctx_path: v2_ctx_path,
      v3_ctx_path: v3_ctx_path,
      native_path: native_path,
      native_pid: native_pid
    }
  end

  defp write_plutus_v3_eq_file!(path, val) do
    src = """
    (program 1.1.0
      (lam ctx
        (force
          [ [ [ (force (builtin ifThenElse))
                [ [ (builtin equalsData)
                    [ (force (builtin headList))
                      [ (force (builtin tailList))
                        [ (force (force (builtin sndPair)))
                          [ (builtin unConstrData) ctx ]
                        ]
                      ]
                    ]
                  ]
                  (con data (I #{val}))
                ]
              ]
              (delay (con unit ()))
            ]
            (delay (error))
          ]
        )
      )
    )
    """

    {:ok, prog} = Syntax.parse(src, plutus_version: :v3, protocol_version: 10)
    {:ok, flat} = Flat.encode(prog)
    write_envelope!(path, "PlutusScriptV3", Cbor.encode({:bytes, flat}))
  end

  defp write_plutus_datum_eq_redeemer_file!(path, version, type_str) do
    src = """
    (program 1.0.0
      (lam d
        (lam r
          (lam ctx
            (force
              [ [ [ (force (builtin ifThenElse))
                    [ [ (builtin equalsData) d ] r ]
                  ]
                  (delay (con unit ()))
                ]
                (delay (error))
              ]
            )
          )
        )
      )
    )
    """

    {:ok, prog} = Syntax.parse(src, plutus_version: version, protocol_version: 10)
    {:ok, flat} = Flat.encode(prog)
    write_envelope!(path, type_str, Cbor.encode({:bytes, flat}))
  end

  defp write_envelope!(path, type_str, cbor_bytes) do
    env = %{
      "type" => type_str,
      "description" => "",
      "cborHex" => Base.encode16(cbor_bytes, case: :lower)
    }

    File.write!(path, JSON.encode!(env))
  end

  defp policy_id!(cli_bin, script_path) do
    {out, 0} =
      System.cmd(cli_bin, ["conway", "transaction", "policyid", "--script-file", script_path],
        stderr_to_stdout: true
      )

    String.trim(out)
  end

  defp build_addresses!(cli_bin, keys, scripts) do
    addr1 = build_enterprise_addr!(cli_bin, keys.utxo1_vkey)
    addr2 = build_base_addr!(cli_bin, keys.utxo2_vkey, keys.stake2_vkey)
    extra_addr = build_enterprise_addr!(cli_bin, keys.extra_skey.vkey_path)
    v3_addr = build_script_addr!(cli_bin, scripts.v3_spend_path)
    v2_addr = build_script_addr!(cli_bin, scripts.v2_spend_path)
    v1_addr = build_script_addr!(cli_bin, scripts.v1_spend_path)
    v3_ctx_addr = build_script_addr!(cli_bin, scripts.v3_ctx_path)
    v2_ctx_addr = build_script_addr!(cli_bin, scripts.v2_ctx_path)
    v1_ctx_addr = build_script_addr!(cli_bin, scripts.v1_ctx_path)
    native_addr = build_script_addr!(cli_bin, scripts.native_path)
    fresh_stake_addr = build_stake_addr!(cli_bin, keys.fresh_stake.vkey_path)
    active_stake_addr = build_stake_addr!(cli_bin, keys.active_stake.vkey_path)
    stake2_addr = build_stake_addr!(cli_bin, keys.stake2_vkey)
    v3_addr_bytes = address_base16!(cli_bin, v3_addr)

    %{
      addr1: addr1,
      addr2: addr2,
      extra_addr: extra_addr,
      v3_addr: v3_addr,
      v3_addr_bytes: v3_addr_bytes,
      v2_addr: v2_addr,
      v1_addr: v1_addr,
      v3_ctx_addr: v3_ctx_addr,
      v2_ctx_addr: v2_ctx_addr,
      v1_ctx_addr: v1_ctx_addr,
      native_addr: native_addr,
      fresh_stake_addr: fresh_stake_addr,
      active_stake_addr: active_stake_addr,
      stake2_addr: stake2_addr
    }
  end

  defp address_base16!(cli_bin, bech32_addr) do
    {out, 0} =
      System.cmd(cli_bin, ["address", "info", "--address", bech32_addr], stderr_to_stdout: true)

    info = JSON.decode!(out)
    Base.decode16!(info["base16"], case: :mixed)
  end

  def build_stake_addr!(cli_bin, vkey_path) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "stake-address",
          "build",
          "--stake-verification-key-file",
          vkey_path,
          "--testnet-magic",
          Integer.to_string(@testnet_magic)
        ],
        stderr_to_stdout: true
      )

    String.trim(out)
  end

  defp deploy_lanes!(env, addrs, scripts, pparams_json) do
    {init_utxo, init_coin} = pick_utxo!(env.cli_bin, env.cnode_sock, addrs.addr1)

    lane_count = Map.get(env, :lane_count, 110)
    key_dep = pparams_json["stakeAddressDeposit"] || 2_000_000
    drep_dep = pparams_json["dRepDeposit"] || 500_000_000
    gov_dep = pparams_json["govActionDeposit"] || 1_000_000
    rich_amt = max(max(gov_dep, drep_dep), 500_000_000) + 50_000_000
    needed = lane_count * 10_000_000 + 4 * rich_amt + 200_000_000

    if init_coin < needed do
      Mix.raise("Insufficient initial utxo1 lovelace: #{init_coin} < #{needed}")
    end

    lane_outs =
      Enum.flat_map(0..(lane_count - 1), fn _ ->
        ["--tx-out", "#{addrs.addr1}+10000000"]
      end)

    v3_outs =
      Enum.flat_map(0..5, fn _ ->
        ["--tx-out", "#{addrs.v3_addr}+5000000", "--tx-out-inline-datum-value", "42"]
      end)

    v3_ref_out = [
      "--tx-out",
      "#{addrs.addr1}+10000000",
      "--tx-out-reference-script-file",
      scripts.v3_spend_path
    ]

    v2_outs =
      Enum.flat_map(0..3, fn _ ->
        ["--tx-out", "#{addrs.v2_addr}+5000000", "--tx-out-inline-datum-value", "42"]
      end)

    v2_ref_out = [
      "--tx-out",
      "#{addrs.addr1}+10000000",
      "--tx-out-reference-script-file",
      scripts.v2_spend_path
    ]

    v1_outs =
      Enum.flat_map(0..3, fn _ ->
        ["--tx-out", "#{addrs.v1_addr}+5000000", "--tx-out-datum-embed-value", "42"]
      end)

    native_outs =
      Enum.flat_map(0..3, fn _ ->
        ["--tx-out", "#{addrs.native_addr}+5000000"]
      end)

    coll_outs =
      Enum.flat_map(0..5, fn _ ->
        ["--tx-out", "#{addrs.addr1}+5000000"]
      end)

    v3_ctx_out = ["--tx-out", "#{addrs.v3_ctx_addr}+5000000", "--tx-out-inline-datum-value", "42"]
    v2_ctx_out = ["--tx-out", "#{addrs.v2_ctx_addr}+5000000", "--tx-out-inline-datum-value", "42"]
    v1_ctx_out = ["--tx-out", "#{addrs.v1_ctx_addr}+5000000", "--tx-out-datum-embed-value", "42"]

    rich_outs =
      Enum.flat_map(0..3, fn _ ->
        ["--tx-out", "#{addrs.addr1}+#{rich_amt}"]
      end)

    funding_args =
      ["--tx-in", init_utxo] ++
        lane_outs ++
        v3_outs ++
        v3_ref_out ++
        v2_outs ++
        v2_ref_out ++
        v1_outs ++
        native_outs ++
        coll_outs ++
        v3_ctx_out ++
        v2_ctx_out ++
        v1_ctx_out ++
        rich_outs ++
        ["--change-address", addrs.addr1]

    raw1 = Path.join(env.tx_work, "setup_lanes.raw")
    sig1 = Path.join(env.tx_work, "setup_lanes.signed")

    {txid1, _, _} =
      build_and_sign_cli_tx!(
        env.cli_bin,
        env.cnode_sock,
        funding_args,
        [env.keys.utxo1_skey],
        raw1,
        sig1
      )

    submit_tx_via_cli!(env.cli_bin, env.cnode_sock, sig1)
    wait_tx_confirmed!(env.cli_bin, env.cnode_sock, txid1)
    wait_tx_confirmed!(env.cli_bin, env.tonic_sock, txid1)

    ada_lanes = Enum.map(0..(lane_count - 1), fn ix -> {"#{txid1}##{ix}", 10_000_000} end)
    v3_utxos = Enum.map(lane_count..(lane_count + 5), fn ix -> "#{txid1}##{ix}" end)
    v3_ref_utxo = "#{txid1}##{lane_count + 6}"
    v2_utxos = Enum.map((lane_count + 7)..(lane_count + 10), fn ix -> "#{txid1}##{ix}" end)
    v2_ref_utxo = "#{txid1}##{lane_count + 11}"
    v1_utxos = Enum.map((lane_count + 12)..(lane_count + 15), fn ix -> "#{txid1}##{ix}" end)
    native_utxos = Enum.map((lane_count + 16)..(lane_count + 19), fn ix -> "#{txid1}##{ix}" end)
    coll_utxos = Enum.map((lane_count + 20)..(lane_count + 25), fn ix -> "#{txid1}##{ix}" end)
    v3_ctx_utxo = "#{txid1}##{lane_count + 26}"
    v2_ctx_utxo = "#{txid1}##{lane_count + 27}"
    v1_ctx_utxo = "#{txid1}##{lane_count + 28}"
    all_rich_utxos = Enum.map((lane_count + 29)..(lane_count + 32), fn ix -> "#{txid1}##{ix}" end)
    change_utxo = "#{txid1}##{lane_count + 33}"

    token_name_hex = "66757a7a"
    asset_id = "#{scripts.native_pid}.#{token_name_hex}"

    mint_args = [
      "--tx-in",
      change_utxo,
      "--mint",
      "6000 #{asset_id}",
      "--mint-script-file",
      scripts.native_path,
      "--tx-out",
      "#{addrs.addr1}+5000000 + 1000 #{asset_id}",
      "--tx-out",
      "#{addrs.addr1}+5000000 + 1000 #{asset_id}",
      "--tx-out",
      "#{addrs.addr1}+5000000 + 1000 #{asset_id}",
      "--tx-out",
      "#{addrs.addr1}+5000000 + 1000 #{asset_id}",
      "--tx-out",
      "#{addrs.addr1}+5000000 + 1000 #{asset_id}",
      "--tx-out",
      "#{addrs.addr1}+5000000 + 1000 #{asset_id}",
      "--change-address",
      addrs.addr1
    ]

    raw2 = Path.join(env.tx_work, "setup_assets.raw")
    sig2 = Path.join(env.tx_work, "setup_assets.signed")

    {txid2, _, _} =
      build_and_sign_cli_tx!(
        env.cli_bin,
        env.cnode_sock,
        mint_args,
        [env.keys.utxo1_skey],
        raw2,
        sig2
      )

    submit_tx_via_cli!(env.cli_bin, env.cnode_sock, sig2)
    wait_tx_confirmed!(env.cli_bin, env.cnode_sock, txid2)
    wait_tx_confirmed!(env.cli_bin, env.tonic_sock, txid2)

    ma_utxos = Enum.map(0..5, fn ix -> "#{txid2}##{ix}" end)

    active_stake_cert = Path.join(env.tx_work, "active_stake.regcert")
    active_drep_cert = Path.join(env.tx_work, "active_drep.regcert")
    active_info_action = Path.join(env.tx_work, "active_info.action")

    {_, 0} =
      System.cmd(
        env.cli_bin,
        [
          "conway",
          "stake-address",
          "registration-certificate",
          "--stake-verification-key-file",
          env.keys.active_stake.vkey_path,
          "--key-reg-deposit-amt",
          Integer.to_string(key_dep),
          "--out-file",
          active_stake_cert
        ],
        stderr_to_stdout: true
      )

    {_, 0} =
      System.cmd(
        env.cli_bin,
        [
          "conway",
          "governance",
          "drep",
          "registration-certificate",
          "--drep-verification-key-file",
          env.keys.active_drep.vkey_path,
          "--key-reg-deposit-amt",
          Integer.to_string(drep_dep),
          "--out-file",
          active_drep_cert
        ],
        stderr_to_stdout: true
      )

    {_, 0} =
      System.cmd(
        env.cli_bin,
        [
          "conway",
          "governance",
          "action",
          "create-info",
          "--testnet",
          "--governance-action-deposit",
          Integer.to_string(gov_dep),
          "--deposit-return-stake-verification-key-file",
          env.keys.active_stake.vkey_path,
          "--anchor-url",
          env.anchor_server.url,
          "--anchor-data-hash",
          env.anchor_server.hash_hex,
          "--out-file",
          active_info_action
        ],
        stderr_to_stdout: true
      )

    cert_args = [
      "--tx-in",
      Enum.at(all_rich_utxos, 0),
      "--certificate-file",
      active_stake_cert,
      "--certificate-file",
      active_drep_cert,
      "--change-address",
      addrs.addr1
    ]

    raw3 = Path.join(env.tx_work, "setup_gov_certs.raw")
    sig3 = Path.join(env.tx_work, "setup_gov_certs.signed")

    {txid3, _, _} =
      build_and_sign_cli_tx!(
        env.cli_bin,
        env.cnode_sock,
        cert_args,
        [env.keys.utxo1_skey, env.keys.active_stake.skey_path, env.keys.active_drep.skey_path],
        raw3,
        sig3
      )

    submit_tx_via_cli!(env.cli_bin, env.cnode_sock, sig3)
    wait_tx_confirmed!(env.cli_bin, env.cnode_sock, txid3)
    wait_tx_confirmed!(env.cli_bin, env.tonic_sock, txid3)

    prop_args = [
      "--tx-in",
      "#{txid3}#0",
      "--proposal-file",
      active_info_action,
      "--change-address",
      addrs.addr1
    ]

    raw4 = Path.join(env.tx_work, "setup_gov_prop.raw")
    sig4 = Path.join(env.tx_work, "setup_gov_prop.signed")

    {txid4, _, _} =
      build_and_sign_cli_tx!(
        env.cli_bin,
        env.cnode_sock,
        prop_args,
        [env.keys.utxo1_skey],
        raw4,
        sig4
      )

    submit_tx_via_cli!(env.cli_bin, env.cnode_sock, sig4)
    wait_tx_confirmed!(env.cli_bin, env.cnode_sock, txid4)
    wait_tx_confirmed!(env.cli_bin, env.tonic_sock, txid4)

    {ada_lanes,
     %{
       v3_utxos: v3_utxos,
       v3_ref_utxo: v3_ref_utxo,
       v2_utxos: v2_utxos,
       v2_ref_utxo: v2_ref_utxo,
       v1_utxos: v1_utxos,
       v3_ctx_utxo: v3_ctx_utxo,
       v2_ctx_utxo: v2_ctx_utxo,
       v1_ctx_utxo: v1_ctx_utxo,
       native_utxos: native_utxos,
       coll_utxos: coll_utxos,
       ma_utxos: ma_utxos,
       rich_utxos: Enum.drop(all_rich_utxos, 1),
       rich_amt: rich_amt,
       asset_id: asset_id,
       token_name_hex: token_name_hex,
       v3_mint_asset: "#{scripts.v3_mint_pid}.7633",
       utxo1_rich_change: "#{txid2}#6",
       active_proposal: %{txid_hex: txid4, txid_bytes: Base.decode16!(txid4, case: :mixed), ix: 0}
     }}
  end

  defp build_golden_seeds!(env, addrs, scripts, lanes, utxos, pparams_json, pparams_path) do
    {lane_plain, rest} = pop_lane!(lanes)
    {lane_meta, rest} = pop_lane!(rest)
    {lane_v3_fee, rest} = pop_lane!(rest)
    {lane_v3_ref_fee, rest} = pop_lane!(rest)
    {lane_v2_ref_fee, rest} = pop_lane!(rest)
    {lane_v1_fee, rest} = pop_lane!(rest)
    {lane_v3_mint, rest} = pop_lane!(rest)
    {lane_reg_cert, rest} = pop_lane!(rest)
    {lane_drep_cert, rest} = pop_lane!(rest)
    {lane_donation, rest} = pop_lane!(rest)
    {lane_gov_prop, rest} = pop_lane!(rest)
    {lane_gov_drep_vote, rest} = pop_lane!(rest)
    {lane_gov_spo_vote, rest} = pop_lane!(rest)
    {lane_coll_ma, rest} = pop_lane!(rest)
    {lane_v1_ctx, rest} = pop_lane!(rest)
    {lane_v2_ctx, rest} = pop_lane!(rest)
    {lane_v3_ctx, rest} = pop_lane!(rest)

    plain_ada =
      build_seed!(
        env,
        "plain_ada",
        [
          "--tx-in",
          elem(lane_plain, 0),
          "--tx-out",
          "#{addrs.addr2}+2000000",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{primary_lane: lane_plain, used_langs: [], aux_json: nil}
      )

    meta_json_path = Path.join(env.tx_work, "meta.json")
    File.write!(meta_json_path, JSON.encode!(%{"674" => %{"msg" => ["tonic-diff-fuzz"]}}))

    plain_with_metadata =
      build_seed!(
        env,
        "plain_with_metadata",
        [
          "--tx-in",
          elem(lane_meta, 0),
          "--tx-out",
          "#{addrs.addr2}+2000000",
          "--metadata-json-file",
          meta_json_path,
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{primary_lane: lane_meta, used_langs: [], metadata_path: meta_json_path}
      )

    ma_txin = Enum.at(utxos.ma_utxos, 0)

    multi_asset =
      build_seed!(
        env,
        "multi_asset",
        [
          "--tx-in",
          ma_txin,
          "--mint",
          "50 #{utxos.asset_id}",
          "--mint-script-file",
          scripts.native_path,
          "--tx-out",
          "#{addrs.addr2}+1500000 + 250 #{utxos.asset_id}",
          "--tx-out",
          "#{addrs.addr1}+1500000 + 800 #{utxos.asset_id}",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{primary_lane: {ma_txin, 5_000_000}, used_langs: []}
      )

    native_txin = Enum.at(utxos.native_utxos, 0)

    native_script_spend =
      build_seed!(
        env,
        "native_script_spend",
        [
          "--tx-in",
          native_txin,
          "--tx-in-script-file",
          scripts.native_path,
          "--tx-out",
          "#{addrs.addr2}+2000000",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{primary_lane: {native_txin, 5_000_000}, used_langs: []}
      )

    coll_utxo = Enum.at(utxos.coll_utxos, 0)
    v3_txin = Enum.at(utxos.v3_utxos, 0)

    plutus_v3_spend =
      build_seed!(
        env,
        "plutus_v3_spend",
        [
          "--tx-in",
          v3_txin,
          "--tx-in-script-file",
          scripts.v3_spend_path,
          "--tx-in-inline-datum-present",
          "--tx-in-redeemer-value",
          "42",
          "--tx-in",
          elem(lane_v3_fee, 0),
          "--tx-in-collateral",
          coll_utxo,
          "--tx-out",
          "#{addrs.addr2}+5000000",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{
          primary_lane: lane_v3_fee,
          script_txin: v3_txin,
          coll_utxo: coll_utxo,
          used_langs: [:v3]
        }
      )

    v3_ref_txin = Enum.at(utxos.v3_utxos, 1)

    plutus_v3_ref_spend =
      build_seed!(
        env,
        "plutus_v3_ref_spend",
        [
          "--tx-in",
          v3_ref_txin,
          "--spending-tx-in-reference",
          utxos.v3_ref_utxo,
          "--spending-plutus-script-v3",
          "--spending-reference-tx-in-inline-datum-present",
          "--spending-reference-tx-in-redeemer-value",
          "42",
          "--tx-in",
          elem(lane_v3_ref_fee, 0),
          "--tx-in-collateral",
          coll_utxo,
          "--tx-out",
          "#{addrs.addr2}+5000000",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{
          primary_lane: lane_v3_ref_fee,
          script_txin: v3_ref_txin,
          ref_utxo: utxos.v3_ref_utxo,
          coll_utxo: coll_utxo,
          used_langs: [:v3]
        }
      )

    v2_ref_txin = Enum.at(utxos.v2_utxos, 0)

    plutus_v2_ref_spend =
      build_seed!(
        env,
        "plutus_v2_ref_spend",
        [
          "--tx-in",
          v2_ref_txin,
          "--spending-tx-in-reference",
          utxos.v2_ref_utxo,
          "--spending-plutus-script-v2",
          "--spending-reference-tx-in-inline-datum-present",
          "--spending-reference-tx-in-redeemer-value",
          "42",
          "--tx-in",
          elem(lane_v2_ref_fee, 0),
          "--tx-in-collateral",
          coll_utxo,
          "--tx-out",
          "#{addrs.addr2}+5000000",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{
          primary_lane: lane_v2_ref_fee,
          script_txin: v2_ref_txin,
          ref_utxo: utxos.v2_ref_utxo,
          coll_utxo: coll_utxo,
          used_langs: [:v2]
        }
      )

    v1_txin = Enum.at(utxos.v1_utxos, 0)

    plutus_v1_spend =
      build_seed!(
        env,
        "plutus_v1_spend",
        [
          "--tx-in",
          v1_txin,
          "--tx-in-script-file",
          scripts.v1_spend_path,
          "--tx-in-datum-value",
          "42",
          "--tx-in-redeemer-value",
          "42",
          "--tx-in",
          elem(lane_v1_fee, 0),
          "--tx-in-collateral",
          coll_utxo,
          "--tx-out",
          "#{addrs.addr2}+5000000",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{
          primary_lane: lane_v1_fee,
          script_txin: v1_txin,
          coll_utxo: coll_utxo,
          used_langs: [:v1]
        }
      )

    plutus_v3_mint =
      build_seed!(
        env,
        "plutus_v3_mint",
        [
          "--tx-in",
          elem(lane_v3_mint, 0),
          "--mint",
          "100 #{utxos.v3_mint_asset}",
          "--mint-script-file",
          scripts.v3_mint_path,
          "--mint-redeemer-value",
          "77",
          "--tx-in-collateral",
          coll_utxo,
          "--tx-out",
          "#{addrs.addr2}+2000000 + 100 #{utxos.v3_mint_asset}",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{primary_lane: lane_v3_mint, coll_utxo: coll_utxo, used_langs: [:v3]}
      )

    key_dep = pparams_json["stakeAddressDeposit"] || 2_000_000
    drep_dep = pparams_json["dRepDeposit"] || 500_000_000
    gov_dep = pparams_json["govActionDeposit"] || 1_000_000

    reg_cert_path = Path.join(env.tx_work, "fresh_stake.regcert")

    {_, 0} =
      System.cmd(
        env.cli_bin,
        [
          "conway",
          "stake-address",
          "registration-certificate",
          "--stake-verification-key-file",
          env.keys.fresh_stake.vkey_path,
          "--key-reg-deposit-amt",
          Integer.to_string(key_dep),
          "--out-file",
          reg_cert_path
        ],
        stderr_to_stdout: true
      )

    conway_reg_cert =
      build_seed!(
        env,
        "conway_reg_cert",
        [
          "--tx-in",
          elem(lane_reg_cert, 0),
          "--certificate-file",
          reg_cert_path,
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey, env.keys.fresh_stake.skey_path],
        [env.keys.utxo1_seed, env.keys.fresh_stake.seed],
        %{primary_lane: lane_reg_cert, used_langs: []}
      )

    drep_cert_path = Path.join(env.tx_work, "fresh_drep.regcert")

    {_, 0} =
      System.cmd(
        env.cli_bin,
        [
          "conway",
          "governance",
          "drep",
          "registration-certificate",
          "--drep-verification-key-file",
          env.keys.fresh_drep.vkey_path,
          "--key-reg-deposit-amt",
          Integer.to_string(drep_dep),
          "--out-file",
          drep_cert_path
        ],
        stderr_to_stdout: true
      )

    conway_drep_cert =
      build_seed!(
        env,
        "conway_drep_cert",
        [
          "--tx-in",
          elem(lane_drep_cert, 0),
          "--tx-in",
          Enum.at(utxos.rich_utxos, 0),
          "--certificate-file",
          drep_cert_path,
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey, env.keys.fresh_drep.skey_path],
        [env.keys.utxo1_seed, env.keys.fresh_drep.seed],
        %{primary_lane: lane_drep_cert, used_langs: []}
      )

    conway_treasury_donation =
      build_seed!(
        env,
        "conway_treasury_donation",
        [
          "--tx-in",
          elem(lane_donation, 0),
          "--treasury-donation",
          "1000000",
          "--current-treasury-value",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{primary_lane: lane_donation, used_langs: []}
      )

    new_info_action_path = Path.join(env.tx_work, "seed_info.action")

    {_, 0} =
      System.cmd(
        env.cli_bin,
        [
          "conway",
          "governance",
          "action",
          "create-info",
          "--testnet",
          "--governance-action-deposit",
          Integer.to_string(gov_dep),
          "--deposit-return-stake-verification-key-file",
          env.keys.active_stake.vkey_path,
          "--anchor-url",
          env.anchor_server.url,
          "--anchor-data-hash",
          env.anchor_server.hash_hex,
          "--out-file",
          new_info_action_path
        ],
        stderr_to_stdout: true
      )

    gov_proposal_info =
      build_seed!(
        env,
        "gov_proposal_info",
        [
          "--tx-in",
          elem(lane_gov_prop, 0),
          "--tx-in",
          Enum.at(utxos.rich_utxos, 1),
          "--proposal-file",
          new_info_action_path,
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{primary_lane: lane_gov_prop, used_langs: []}
      )

    drep_yes_vote_path = Path.join(env.tx_work, "drep_yes.vote")

    {_, 0} =
      System.cmd(
        env.cli_bin,
        [
          "conway",
          "governance",
          "vote",
          "create",
          "--yes",
          "--governance-action-tx-id",
          utxos.active_proposal.txid_hex,
          "--governance-action-index",
          Integer.to_string(utxos.active_proposal.ix),
          "--drep-verification-key-file",
          env.keys.active_drep.vkey_path,
          "--out-file",
          drep_yes_vote_path
        ],
        stderr_to_stdout: true
      )

    gov_vote_drep_yes =
      build_seed!(
        env,
        "gov_vote_drep_yes",
        [
          "--tx-in",
          elem(lane_gov_drep_vote, 0),
          "--vote-file",
          drep_yes_vote_path,
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey, env.keys.active_drep.skey_path],
        [env.keys.utxo1_seed, env.keys.active_drep.seed],
        %{primary_lane: lane_gov_drep_vote, used_langs: []}
      )

    spo_yes_vote_path = Path.join(env.tx_work, "spo_yes.vote")

    {_, 0} =
      System.cmd(
        env.cli_bin,
        [
          "conway",
          "governance",
          "vote",
          "create",
          "--yes",
          "--governance-action-tx-id",
          utxos.active_proposal.txid_hex,
          "--governance-action-index",
          Integer.to_string(utxos.active_proposal.ix),
          "--cold-verification-key-file",
          env.pool1.cold_vkey,
          "--out-file",
          spo_yes_vote_path
        ],
        stderr_to_stdout: true
      )

    gov_vote_spo_yes =
      build_seed!(
        env,
        "gov_vote_spo_yes",
        [
          "--tx-in",
          elem(lane_gov_spo_vote, 0),
          "--vote-file",
          spo_yes_vote_path,
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey, env.pool1.cold_skey],
        [env.keys.utxo1_seed, env.pool1.cold_seed],
        %{primary_lane: lane_gov_spo_vote, used_langs: []}
      )

    coll_ma_utxo = Enum.at(utxos.ma_utxos, 1)
    v3_coll_ma_spend_utxo = Enum.at(utxos.v3_utxos, 2)

    collateral_return_ma =
      build_seed!(
        env,
        "collateral_return_ma",
        [
          "--tx-in",
          v3_coll_ma_spend_utxo,
          "--tx-in-script-file",
          scripts.v3_spend_path,
          "--tx-in-inline-datum-present",
          "--tx-in-redeemer-value",
          "42",
          "--tx-in",
          elem(lane_coll_ma, 0),
          "--tx-in-collateral",
          coll_ma_utxo,
          "--tx-out",
          "#{addrs.addr2}+5000000",
          "--change-address",
          addrs.addr1
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{
          primary_lane: lane_coll_ma,
          script_txin: v3_coll_ma_spend_utxo,
          coll_utxo: coll_ma_utxo,
          used_langs: [:v3]
        }
      )

    if CborMutator.get_body_uint(collateral_return_ma.ast, 16) == nil or
         CborMutator.get_body_uint(collateral_return_ma.ast, 17) == nil do
      Mix.raise("collateral_return_ma seed missing body keys 16/17")
    end

    utxo1_vkh_hex = Base.encode16(env.keys.utxo1_vkh, case: :lower)

    treasury_args =
      case CborMutator.get_body_uint(conway_treasury_donation.ast, 21) do
        {:uint, val} ->
          ["--treasury-donation", "1000000", "--current-treasury-value", Integer.to_string(val)]

        _ ->
          []
      end

    plutus_v1_ctx_parity =
      build_raw_seed!(
        env,
        "plutus_v1_ctx_parity",
        [
          "--protocol-params-file",
          pparams_path,
          "--tx-in",
          utxos.v1_ctx_utxo,
          "--tx-in-script-file",
          scripts.v1_ctx_path,
          "--tx-in-datum-value",
          "42",
          "--tx-in-redeemer-value",
          "0",
          "--tx-in-execution-units",
          "(3000000000,10000000)",
          "--tx-in",
          elem(lane_v1_ctx, 0),
          "--tx-in-collateral",
          coll_utxo,
          "--required-signer-hash",
          utxo1_vkh_hex,
          "--invalid-before",
          "1",
          "--invalid-hereafter",
          "100",
          "--tx-out",
          "#{addrs.addr2}+13500000",
          "--fee",
          "1500000"
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{
          primary_lane: lane_v1_ctx,
          script_txin: utxos.v1_ctx_utxo,
          coll_utxo: coll_utxo,
          used_langs: [:v1],
          plutus_v: :v1,
          needs_ctx_parity_finalize: true
        }
      )

    plutus_v2_ctx_parity =
      build_raw_seed!(
        env,
        "plutus_v2_ctx_parity",
        [
          "--protocol-params-file",
          pparams_path,
          "--tx-in",
          utxos.v2_ctx_utxo,
          "--tx-in-script-file",
          scripts.v2_ctx_path,
          "--tx-in-inline-datum-present",
          "--tx-in-redeemer-value",
          "0",
          "--tx-in-execution-units",
          "(3000000000,10000000)",
          "--tx-in",
          elem(lane_v2_ctx, 0),
          "--read-only-tx-in-reference",
          utxos.v2_ref_utxo,
          "--tx-in-collateral",
          coll_utxo,
          "--required-signer-hash",
          utxo1_vkh_hex,
          "--invalid-before",
          "1",
          "--invalid-hereafter",
          "100",
          "--tx-out",
          "#{addrs.addr2}+13500000",
          "--tx-out-inline-datum-value",
          "99",
          "--fee",
          "1500000"
        ],
        [env.keys.utxo1_skey],
        [env.keys.utxo1_seed],
        %{
          primary_lane: lane_v2_ctx,
          script_txin: utxos.v2_ctx_utxo,
          ref_utxo: utxos.v2_ref_utxo,
          coll_utxo: coll_utxo,
          used_langs: [:v2],
          plutus_v: :v2,
          needs_ctx_parity_finalize: true
        }
      )

    v3_out_coin = if(treasury_args == [], do: 13_500_000, else: 12_500_000)

    plutus_v3_ctx_parity =
      build_raw_seed!(
        env,
        "plutus_v3_ctx_parity",
        [
          "--protocol-params-file",
          pparams_path,
          "--tx-in",
          utxos.v3_ctx_utxo,
          "--tx-in-script-file",
          scripts.v3_ctx_path,
          "--tx-in-inline-datum-present",
          "--tx-in-redeemer-value",
          "0",
          "--tx-in-execution-units",
          "(3000000000,10000000)",
          "--tx-in",
          elem(lane_v3_ctx, 0),
          "--read-only-tx-in-reference",
          utxos.v3_ref_utxo,
          "--tx-in-collateral",
          coll_utxo,
          "--required-signer-hash",
          utxo1_vkh_hex,
          "--invalid-before",
          "1",
          "--invalid-hereafter",
          "100",
          "--vote-file",
          drep_yes_vote_path,
          "--tx-out",
          "#{addrs.addr2}+#{v3_out_coin}",
          "--tx-out-inline-datum-value",
          "99",
          "--fee",
          "1500000"
        ] ++ treasury_args,
        [env.keys.utxo1_skey, env.keys.active_drep.skey_path],
        [env.keys.utxo1_seed, env.keys.active_drep.seed],
        %{
          primary_lane: lane_v3_ctx,
          script_txin: utxos.v3_ctx_utxo,
          ref_utxo: utxos.v3_ref_utxo,
          coll_utxo: coll_utxo,
          used_langs: [:v3],
          plutus_v: :v3,
          needs_ctx_parity_finalize: true
        }
      )

    {live_lanes, spare_lanes} = Enum.split(rest, 6)

    %{
      spare_lanes: spare_lanes,
      live_lanes: live_lanes,
      by_name: %{
        plain_ada: plain_ada,
        plain_with_metadata: plain_with_metadata,
        multi_asset: multi_asset,
        native_script_spend: native_script_spend,
        plutus_v3_spend: plutus_v3_spend,
        plutus_v3_ref_spend: plutus_v3_ref_spend,
        plutus_v2_ref_spend: plutus_v2_ref_spend,
        plutus_v1_spend: plutus_v1_spend,
        plutus_v3_mint: plutus_v3_mint,
        conway_reg_cert: conway_reg_cert,
        conway_drep_cert: conway_drep_cert,
        conway_treasury_donation: conway_treasury_donation,
        gov_proposal_info: gov_proposal_info,
        gov_vote_drep_yes: gov_vote_drep_yes,
        gov_vote_spo_yes: gov_vote_spo_yes,
        collateral_return_ma: collateral_return_ma,
        plutus_v1_ctx_parity: plutus_v1_ctx_parity,
        plutus_v2_ctx_parity: plutus_v2_ctx_parity,
        plutus_v3_ctx_parity: plutus_v3_ctx_parity
      }
    }
  end

  defp pop_lane!([h | t]), do: {h, t}

  defp build_seed!(env, name, tx_args, skey_paths, skey_seeds, extra_meta) do
    raw_path = Path.join(env.tx_work, "seed_#{name}.raw")
    signed_path = Path.join(env.tx_work, "seed_#{name}.signed")

    {txid_hex, txid_bytes, raw_tx} =
      build_and_sign_cli_tx!(
        env.cli_bin,
        env.cnode_sock,
        tx_args,
        skey_paths,
        raw_path,
        signed_path
      )

    {:ok, ast} = CborMutator.decode_tx_ast(raw_tx)

    Map.merge(
      %{
        name: name,
        txid_hex: txid_hex,
        txid_bytes: txid_bytes,
        raw_tx: raw_tx,
        ast: ast,
        skey_seeds: skey_seeds
      },
      extra_meta
    )
  end

  def build_and_sign_cli_tx!(cli_bin, sock_path, tx_args, skey_paths, raw_path, signed_path) do
    base_args = [
      "conway",
      "transaction",
      "build",
      "--testnet-magic",
      Integer.to_string(@testnet_magic),
      "--socket-path",
      sock_path
    ]

    {out, st} =
      System.cmd(cli_bin, base_args ++ tx_args ++ ["--out-file", raw_path],
        stderr_to_stdout: true
      )

    if st != 0 do
      Mix.raise("cardano-cli transaction build failed (#{st}): #{out}")
    end

    sign_args =
      [
        "conway",
        "transaction",
        "sign",
        "--tx-body-file",
        raw_path,
        "--testnet-magic",
        Integer.to_string(@testnet_magic),
        "--out-file",
        signed_path
      ] ++ Enum.flat_map(skey_paths, fn p -> ["--signing-key-file", p] end)

    {sign_out, sign_st} = System.cmd(cli_bin, sign_args, stderr_to_stdout: true)
    if sign_st != 0, do: Mix.raise("cardano-cli sign failed (#{sign_st}): #{sign_out}")

    {txid_out, 0} =
      System.cmd(
        cli_bin,
        ["conway", "transaction", "txid", "--output-text", "--tx-file", signed_path],
        stderr_to_stdout: true
      )

    txid_hex = String.trim(txid_out)
    txid_bytes = Base.decode16!(txid_hex, case: :mixed)
    signed_env = signed_path |> File.read!() |> JSON.decode!()
    raw_tx = signed_env["cborHex"] |> String.trim() |> Base.decode16!(case: :mixed)
    {txid_hex, txid_bytes, raw_tx}
  end

  defp build_raw_seed!(env, name, tx_args, skey_paths, skey_seeds, extra_meta) do
    raw_path = Path.join(env.tx_work, "seed_#{name}.raw")
    signed_path = Path.join(env.tx_work, "seed_#{name}.signed")

    {out, st} =
      System.cmd(
        env.cli_bin,
        ["conway", "transaction", "build-raw"] ++ tx_args ++ ["--out-file", raw_path],
        stderr_to_stdout: true
      )

    if st != 0, do: Mix.raise("cardano-cli transaction build-raw failed (#{st}): #{out}")

    sign_args =
      [
        "conway",
        "transaction",
        "sign",
        "--tx-body-file",
        raw_path,
        "--testnet-magic",
        Integer.to_string(@testnet_magic),
        "--out-file",
        signed_path
      ] ++ Enum.flat_map(skey_paths, fn p -> ["--signing-key-file", p] end)

    {sign_out, sign_st} = System.cmd(env.cli_bin, sign_args, stderr_to_stdout: true)
    if sign_st != 0, do: Mix.raise("cardano-cli sign failed (#{sign_st}): #{sign_out}")

    {txid_out, 0} =
      System.cmd(
        env.cli_bin,
        ["conway", "transaction", "txid", "--output-text", "--tx-file", signed_path],
        stderr_to_stdout: true
      )

    txid_hex = String.trim(txid_out)
    txid_bytes = Base.decode16!(txid_hex, case: :mixed)
    signed_env = signed_path |> File.read!() |> JSON.decode!()
    raw_tx = signed_env["cborHex"] |> String.trim() |> Base.decode16!(case: :mixed)
    {:ok, ast} = CborMutator.decode_tx_ast(raw_tx)

    Map.merge(
      %{
        name: name,
        txid_hex: txid_hex,
        txid_bytes: txid_bytes,
        raw_tx: raw_tx,
        ast: ast,
        skey_seeds: skey_seeds
      },
      extra_meta
    )
  end

  defp submit_tx_via_cli!(cli_bin, sock_path, signed_path) do
    {sub_out, sub_st} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "transaction",
          "submit",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sock_path,
          "--tx-file",
          signed_path
        ],
        stderr_to_stdout: true
      )

    if sub_st != 0 do
      Mix.raise("cardano-cli submit via #{sock_path} failed (#{sub_st}): #{sub_out}")
    end
  end

  defp generate_keypair!(cli_bin, group, prefix) do
    vkey_path = prefix <> ".vkey"
    skey_path = prefix <> ".skey"

    cmd =
      String.split(group, " ") ++
        ["key-gen", "--verification-key-file", vkey_path, "--signing-key-file", skey_path]

    {out, st} = System.cmd(cli_bin, cmd, stderr_to_stdout: true)
    if st != 0, do: Mix.raise("cardano-cli #{group} key-gen failed: #{out}")
    seed = read_skey_seed!(skey_path)
    vkh = Crypto.blake2b_224(CborMutator.pub_key!(seed))
    %{vkey_path: vkey_path, skey_path: skey_path, seed: seed, vkh: vkh}
  end

  def read_skey_seed!(path) do
    env = path |> File.read!() |> JSON.decode!()
    cbor = env["cborHex"] |> String.trim() |> Base.decode16!(case: :mixed)
    {:ok, %{term: {:bytes, bytes}}} = Cbor.decode(cbor)
    binary_part(bytes, 0, 32)
  end

  defp verify_pparams_match!(cli_bin, cnode_sock, tonic_sock, out_path) do
    c_pp = query_pparams!(cli_bin, cnode_sock, out_path)
    t_pp = query_pparams!(cli_bin, tonic_sock, nil)

    keys = [
      "utxoCostPerByte",
      "txFeePerByte",
      "txFeeFixed",
      "collateralPercentage",
      "maxCollateralInputs",
      "maxTxExecutionUnits",
      "maxBlockExecutionUnits",
      "executionUnitPrices",
      "costModels"
    ]

    Enum.each(keys, fn k ->
      if Map.get(c_pp, k) != Map.get(t_pp, k) do
        Mix.raise(
          "Protocol parameter mismatch on #{k}: oracle=#{inspect(Map.get(c_pp, k))} tonic=#{inspect(Map.get(t_pp, k))}"
        )
      end
    end)

    c_pp
  end

  defp query_pparams!(cli_bin, sock_path, save_path) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "query",
          "protocol-parameters",
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sock_path
        ],
        stderr_to_stdout: true
      )

    if is_binary(save_path), do: File.write!(save_path, out)
    JSON.decode!(out)
  end

  defp pparams_from_cli_json(json) do
    cms = json["costModels"] || %{}
    pv = json["protocolVersion"] || %{}
    tx_ex = json["maxTxExecutionUnits"] || %{}
    blk_ex = json["maxBlockExecutionUnits"] || %{}

    %PParams{
      protocol_version: {Map.get(pv, "major", 10), Map.get(pv, "minor", 0)},
      min_fee_a: Map.get(json, "txFeePerByte", 44),
      min_fee_b: Map.get(json, "txFeeFixed", 155_381),
      coins_per_utxo_byte: Map.get(json, "utxoCostPerByte", 4_310),
      max_tx_size: Map.get(json, "maxTxSize", 16_384),
      max_val_size: Map.get(json, "maxValueSize", 5_000),
      key_deposit: Map.get(json, "stakeAddressDeposit", 2_000_000),
      pool_deposit: Map.get(json, "stakePoolDeposit", 500_000_000),
      drep_deposit: Map.get(json, "dRepDeposit", 500_000_000),
      gov_action_deposit: Map.get(json, "govActionDeposit", 1_000_000),
      collateral_percentage: Map.get(json, "collateralPercentage", 150),
      max_collateral_inputs: Map.get(json, "maxCollateralInputs", 3),
      max_tx_ex_units: %{
        mem: Map.get(tx_ex, "memory", 14_000_000),
        steps: Map.get(tx_ex, "steps", 10_000_000_000)
      },
      max_block_ex_units: %{
        mem: Map.get(blk_ex, "memory", 62_000_000),
        steps: Map.get(blk_ex, "steps", 20_000_000_000)
      },
      cost_models: %{
        v1: Map.get(cms, "PlutusV1", []),
        v2: Map.get(cms, "PlutusV2", []),
        v3: Map.get(cms, "PlutusV3", [])
      }
    }
  end

  defp query_cli_tip(cli_bin, sock_path) do
    if File.exists?(sock_path) do
      case System.cmd(
             cli_bin,
             [
               "conway",
               "query",
               "tip",
               "--testnet-magic",
               Integer.to_string(@testnet_magic),
               "--socket-path",
               sock_path
             ],
             stderr_to_stdout: true
           ) do
        {out, 0} ->
          case JSON.decode(out) do
            {:ok, tip} when is_map(tip) -> {:ok, tip}
            _ -> :not_ready
          end

        _ ->
          :not_ready
      end
    else
      :not_ready
    end
  end

  defp build_enterprise_addr!(cli_bin, vkey_path) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "address",
          "build",
          "--payment-verification-key-file",
          vkey_path,
          "--testnet-magic",
          Integer.to_string(@testnet_magic)
        ],
        stderr_to_stdout: true
      )

    String.trim(out)
  end

  defp build_base_addr!(cli_bin, payment_vkey, stake_vkey) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "address",
          "build",
          "--payment-verification-key-file",
          payment_vkey,
          "--stake-verification-key-file",
          stake_vkey,
          "--testnet-magic",
          Integer.to_string(@testnet_magic)
        ],
        stderr_to_stdout: true
      )

    String.trim(out)
  end

  defp build_script_addr!(cli_bin, script_path) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "address",
          "build",
          "--payment-script-file",
          script_path,
          "--testnet-magic",
          Integer.to_string(@testnet_magic)
        ],
        stderr_to_stdout: true
      )

    String.trim(out)
  end

  defp query_address_utxos!(cli_bin, sock_path, addr) do
    {out, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "query",
          "utxo",
          "--address",
          addr,
          "--testnet-magic",
          Integer.to_string(@testnet_magic),
          "--socket-path",
          sock_path
        ],
        stderr_to_stdout: true
      )

    JSON.decode!(out)
  end

  defp pick_utxo!(cli_bin, sock_path, addr) do
    query_address_utxos!(cli_bin, sock_path, addr)
    |> Enum.max_by(fn {_k, v} -> get_in(v, ["value", "lovelace"]) || 0 end)
    |> then(fn {k, v} -> {k, get_in(v, ["value", "lovelace"])} end)
  end

  def require_executable!(name) do
    case System.find_executable(name) do
      nil -> Mix.raise("#{name} not found in PATH")
      path -> path
    end
  end

  def preprod_config_dir(node_bin) do
    dir = Path.expand("../share/cardano-node/preprod", Path.dirname(node_bin))

    if not File.exists?(Path.join(dir, "config.json")),
      do: Mix.raise("preprod config missing in #{dir}")

    dir
  end

  def reserve_ephemeral_port! do
    {:ok, sock} = :gen_tcp.listen(0, [:binary, {:active, false}, {:ip, {127, 0, 0, 1}}])
    {:ok, {_addr, port}} = :inet.sockname(sock)
    :ok = :gen_tcp.close(sock)
    port
  end

  defp reserve_distinct_ports!(count) when count > 0 do
    Enum.reduce_while(1..(count * 10), MapSet.new(), fn _, acc ->
      next = MapSet.put(acc, reserve_ephemeral_port!())
      if MapSet.size(next) >= count, do: {:halt, MapSet.to_list(next)}, else: {:cont, next}
    end)
  end

  def chmod_keys!(paths) do
    Enum.each(paths, fn p -> File.chmod!(p, 0o600) end)
  end

  def write_shelley_spec!(path, opts \\ []) do
    epoch_length = Keyword.get(opts, :epoch_length, @epoch_length)
    slot_length = Keyword.get(opts, :slot_length, 0.4)
    active_slots = Keyword.get(opts, :active_slots_coeff, 0.5)
    security_param = Keyword.get(opts, :security_param, @security_param)
    slots_per_kes_period = Keyword.get(opts, :slots_per_kes_period, @slots_per_kes_period)
    pv_major = Keyword.get(opts, :protocol_version_major, 10)

    spec = %{
      "activeSlotsCoeff" => active_slots,
      "epochLength" => epoch_length,
      "genDelegs" => %{},
      "initialFunds" => %{},
      "maxKESEvolutions" => 62,
      "maxLovelaceSupply" => 2_000_000_000_000,
      "networkId" => "Testnet",
      "networkMagic" => @testnet_magic,
      "protocolParams" => %{
        "a0" => 0.3,
        "decentralisationParam" => 0,
        "eMax" => 18,
        "extraEntropy" => %{"tag" => "NeutralNonce"},
        "keyDeposit" => 2_000_000,
        "maxBlockBodySize" => 90_112,
        "maxBlockHeaderSize" => 1_100,
        "maxTxSize" => 16_384,
        "minFeeA" => 44,
        "minFeeB" => 155_381,
        "minPoolCost" => 0,
        "minUTxOValue" => 0,
        "nOpt" => 100,
        "poolDeposit" => 500_000_000,
        "protocolVersion" => %{"major" => pv_major, "minor" => 0},
        "rho" => 0.003,
        "tau" => 0.2
      },
      "securityParam" => security_param,
      "slotLength" => slot_length,
      "slotsPerKESPeriod" => slots_per_kes_period,
      "staking" => %{"pools" => %{}, "stake" => %{}},
      "systemStart" => "2026-01-01T00:00:00Z",
      "updateQuorum" => 1
    }

    File.write!(path, JSON.encode!(spec))
  end

  def generate_devnet_genesis!(cli_bin, spec_path, start_iso, genesis_dir, opts \\ []) do
    utxo_keys = opts |> Keyword.get(:utxo_keys, 4) |> Integer.to_string()
    pools = opts |> Keyword.get(:pools, 2) |> Integer.to_string()
    delegators = opts |> Keyword.get(:stake_delegators, 2) |> Integer.to_string()

    args = [
      "conway",
      "genesis",
      "create-testnet-data",
      "--spec-shelley",
      spec_path,
      "--genesis-keys",
      "1",
      "--utxo-keys",
      utxo_keys,
      "--pools",
      pools,
      "--stake-delegators",
      delegators,
      "--total-supply",
      "2000000000000",
      "--delegated-supply",
      "500000000000",
      "--testnet-magic",
      Integer.to_string(@testnet_magic),
      "--start-time",
      start_iso,
      "--out-dir",
      genesis_dir
    ]

    {out, status} = System.cmd(cli_bin, args, stderr_to_stdout: true)
    if status != 0, do: Mix.raise("create-testnet-data failed (#{status}): #{out}")
  end

  defp maybe_patch_constitution_script!(_genesis_dir, nil), do: :ok

  defp maybe_patch_constitution_script!(genesis_dir, hash_hex) when is_binary(hash_hex) do
    path = Path.join(genesis_dir, "conway-genesis.json")
    cj = path |> File.read!() |> JSON.decode!()
    const = cj |> Map.get("constitution", %{}) |> Map.put("script", hash_hex)
    File.write!(path, JSON.encode!(Map.put(cj, "constitution", const)))
  end

  def normalize_alonzo_ex_units!(genesis_dir) do
    path = Path.join(genesis_dir, "alonzo-genesis.json")
    aj = path |> File.read!() |> JSON.decode!()
    tx_mem = get_in(aj, ["maxTxExUnits", "memory"])
    blk_mem = get_in(aj, ["maxBlockExUnits", "memory"])

    if is_integer(tx_mem) and is_integer(blk_mem) and tx_mem > blk_mem do
      updated = put_in(aj, ["maxTxExUnits", "memory"], 14_000_000)
      File.write!(path, JSON.encode!(updated))
    end
  end

  def write_cnode_config!(config_dir, genesis_dir, out_path) do
    base = config_dir |> Path.join("config.json") |> File.read!() |> JSON.decode!()

    cfg =
      Config.devnet_cnode_config(base, genesis_dir,
        cli_bin: require_executable!("cardano-cli"),
        trace_overrides: %{
          "ChainDB.AddBlockEvent.AddBlockValidation" => %{"severity" => "Notice"}
        }
      )

    File.write!(out_path, JSON.encode!(cfg))
  end

  def write_peer_topology!(peer_port, out_path) do
    write_multi_peer_topology!([peer_port], out_path)
  end

  def write_multi_peer_topology!(peer_ports, out_path) when is_list(peer_ports) do
    access_points = Enum.map(peer_ports, &%{"address" => "127.0.0.1", "port" => &1})

    topo = %{
      "localRoots" => [
        %{
          "accessPoints" => access_points,
          "advertise" => false,
          "trustable" => true,
          "valency" => length(peer_ports)
        }
      ],
      "publicRoots" => [],
      "useLedgerAfterSlot" => -1
    }

    File.write!(out_path, JSON.encode!(topo))
  end

  defp write_offline_topology!(out_path) do
    topo = %{
      "localRoots" => [],
      "publicRoots" => [],
      "useLedgerAfterSlot" => -1
    }

    File.write!(out_path, JSON.encode!(topo))
  end

  defp recv_all_tcp(sock, acc) do
    case :gen_tcp.recv(sock, 0, 2_000) do
      {:ok, chunk} -> recv_all_tcp(sock, [chunk | acc])
      {:error, :closed} -> {:ok, acc |> Enum.reverse() |> IO.iodata_to_binary()}
      {:error, reason} -> {:error, reason}
    end
  end

  defp parse_prometheus_text(body) do
    body
    |> String.split("\n", trim: true)
    |> Enum.reduce(%{}, fn line, acc ->
      trimmed = String.trim(line)

      if trimmed == "" or String.starts_with?(trimmed, "#") do
        acc
      else
        case String.split(trimmed, " ", parts: 2) do
          [k, v] ->
            case Integer.parse(String.trim(v)) do
              {int, ""} -> Map.put(acc, k, int)
              _ -> acc
            end

          _ ->
            acc
        end
      end
    end)
  end
end
