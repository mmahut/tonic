defmodule Conformance.DiffFuzz.DugiteCluster do
  alias Codec.Conway.Certificates
  alias Conformance.DiffFuzz.{CborMutator, Devnet, N2CClient}
  alias Ledger.{Fee, ScriptIntegrity}
  alias Network.{Mux, Peer}
  alias Network.Protocol.TxSubmission2
  alias Plutus.{Flat, Syntax}

  defmodule DugiteMempoolProvider do
    use GenServer

    def start_link(initial_txs \\ []) do
      GenServer.start_link(__MODULE__, initial_txs)
    end

    def add_tx(pid, raw_tx, opts \\ []), do: GenServer.call(pid, {:add_tx, raw_tx, opts})
    def has_tx?(pid, tx_id), do: GenServer.call(pid, {:has_tx?, tx_id})

    def txs_after(pid, last_ticket, limit),
      do: GenServer.call(pid, {:txs_after, last_ticket, limit})

    def lookup_tx_by_id(pid, tx_id), do: GenServer.call(pid, {:lookup_tx_by_id, tx_id})
    def subscribe(pid, sub), do: GenServer.call(pid, {:subscribe, sub})
    def unsubscribe(pid, sub), do: GenServer.call(pid, {:unsubscribe, sub})

    @impl true
    def init(initial_txs) do
      {entries, last_tkt} =
        Enum.reduce(initial_txs, {[], 0}, fn raw_tx, {acc, tkt} ->
          next_tkt = tkt + 1
          {acc ++ [make_entry(raw_tx, next_tkt, 6)], next_tkt}
        end)

      {:ok,
       %{
         entries: entries,
         by_id: Map.new(entries, &{&1.tx_id, &1}),
         last_ticket: last_tkt,
         subscribers: MapSet.new()
       }}
    end

    @impl true
    def handle_call({:add_tx, raw_tx, opts}, _from, state) do
      era_idx = Keyword.get(opts, :era_idx, 6)
      entry = make_entry(raw_tx, state.last_ticket + 1, era_idx)

      if Map.has_key?(state.by_id, entry.tx_id) do
        {:reply, {:error, :already_in_mempool}, state}
      else
        next = %{
          state
          | entries: state.entries ++ [entry],
            by_id: Map.put(state.by_id, entry.tx_id, entry),
            last_ticket: entry.ticket_no
        }

        Enum.each(next.subscribers, fn sub ->
          send(sub, {:mempool_updated, %{last_ticket_no: next.last_ticket}})
        end)

        {:reply, {:ok, entry}, next}
      end
    end

    def handle_call({:has_tx?, tx_id}, _from, state) do
      {:reply, Map.has_key?(state.by_id, tx_id), state}
    end

    def handle_call({:txs_after, last_ticket, limit}, _from, state) do
      filtered = Enum.filter(state.entries, &(&1.ticket_no > last_ticket))

      limited =
        case limit do
          :infinity -> filtered
          n -> Enum.take(filtered, n)
        end

      {:reply, {:ok, limited, state.last_ticket}, state}
    end

    def handle_call({:lookup_tx_by_id, tx_id}, _from, state) do
      case Map.get(state.by_id, tx_id) do
        nil -> {:reply, :not_found, state}
        entry -> {:reply, {:ok, entry}, state}
      end
    end

    def handle_call({:subscribe, sub}, _from, state) do
      Process.monitor(sub)
      {:reply, :ok, %{state | subscribers: MapSet.put(state.subscribers, sub)}}
    end

    def handle_call({:unsubscribe, sub}, _from, state) do
      {:reply, :ok, %{state | subscribers: MapSet.delete(state.subscribers, sub)}}
    end

    @impl true
    def handle_info({:DOWN, _ref, :process, pid, _reason}, state) do
      {:noreply, %{state | subscribers: MapSet.delete(state.subscribers, pid)}}
    end

    defp make_entry(raw_tx, ticket_no, era_idx) do
      tx_id = derive_tx_id(raw_tx)

      %{
        tx_id: tx_id,
        ticket_no: ticket_no,
        raw_tx: raw_tx,
        wire_size: TxSubmission2.tx_wire_size(raw_tx, era_idx),
        era_idx: era_idx
      }
    end

    defp derive_tx_id(raw_tx) do
      with {:ok, %Cbor.Annotated{term: {k, [body_ann | _]}}}
           when k in [:array, :array_indef] <- Cbor.decode(raw_tx) do
        Crypto.blake2b_256(body_ann.raw)
      else
        _ -> Crypto.blake2b_256(raw_tx)
      end
    end
  end

  defmodule EmptyChainProvider do
    def tip(_), do: {:ok, %{point: :origin, block_no: 0}}

    def find_intersect(_, points) do
      if :origin in points do
        {:found, :origin, %{point: :origin, block_no: 0}}
      else
        {:not_found, %{point: :origin, block_no: 0}}
      end
    end

    def next_after(_, _, _), do: :at_tip
    def get_block_range(_, _, _), do: :not_found
    def subscribe(_, _), do: :ok
    def unsubscribe(_, _), do: :ok
  end

  def run(opts \\ []) do
    seed = Keyword.get(opts, :seed, 20_261_219)
    slot_length = Keyword.get(opts, :slot_length, 0.25)
    epoch_length = Keyword.get(opts, :epoch_length, 120)
    slots_per_kes_period = Keyword.get(opts, :slots_per_kes_period, 30)
    keep_work_dir_opt = Keyword.get(opts, :keep_work_dir, nil)

    work_dir =
      Keyword.get(opts, :work_dir) ||
        "data/fuzz-dugite/run_#{System.system_time(:second)}"

    work_dir = Path.expand(work_dir)
    genesis_dir = Path.join(work_dir, "genesis")
    cnode1_db = Path.join(work_dir, "cnode1_db")
    cnode2_db = Path.join(work_dir, "cnode2_db")
    tonic_db = Path.join(work_dir, "tonic_db")
    cnode1_sock = Path.join(work_dir, "cnode1.sock")
    cnode2_sock = Path.join(work_dir, "cnode2.sock")
    tonic_sock = Path.join(work_dir, "tonic.sock")
    cnode1_log = Path.join(work_dir, "cnode1.log")
    cnode2_log = Path.join(work_dir, "cnode2.log")
    tonic_log = Path.join(work_dir, "tonic.log")

    Enum.each([work_dir, genesis_dir, cnode1_db, cnode2_db, tonic_db], &File.mkdir_p!/1)
    Enum.each([cnode1_sock, cnode2_sock, tonic_sock], &File.rm/1)

    node_bin = Devnet.require_executable!("cardano-node")
    cli_bin = Devnet.require_executable!("cardano-cli")
    mix_bin = Devnet.require_executable!("mix")
    sh_bin = Devnet.require_executable!("sh")
    config_dir = Devnet.preprod_config_dir(node_bin)

    start_dt =
      DateTime.utc_now()
      |> DateTime.add(6, :second)
      |> DateTime.truncate(:second)

    start_iso = DateTime.to_iso8601(start_dt)
    spec_path = Path.join(work_dir, "shelley.spec.json")

    Devnet.write_shelley_spec!(spec_path,
      epoch_length: epoch_length,
      slot_length: slot_length,
      active_slots_coeff: 0.5,
      security_param: 6,
      slots_per_kes_period: slots_per_kes_period
    )

    Devnet.generate_devnet_genesis!(cli_bin, spec_path, start_iso, genesis_dir,
      utxo_keys: 4,
      pools: 3,
      stake_delegators: 3
    )

    Devnet.normalize_alonzo_ex_units!(genesis_dir)

    p1 = pool_paths(genesis_dir, "pool1")
    p2 = pool_paths(genesis_dir, "pool2")
    p3 = pool_paths(genesis_dir, "pool3")

    Devnet.chmod_keys!(
      Enum.flat_map([p1, p2, p3], fn p -> [p.kes, p.vrf, p.ocert, p.cold_skey, p.counter] end)
    )

    cnode_cfg_path = Path.join(work_dir, "cnode-config.json")
    Devnet.write_cnode_config!(config_dir, genesis_dir, cnode_cfg_path)

    cnode1_port = Devnet.reserve_ephemeral_port!()
    cnode2_port = Devnet.reserve_ephemeral_port!()
    tonic_port = Devnet.reserve_ephemeral_port!()
    tonic_metrics_port = Devnet.reserve_ephemeral_port!()

    topo1_path = Path.join(work_dir, "topo1.json")
    topo2_path = Path.join(work_dir, "topo2.json")
    topo_tonic_path = Path.join(work_dir, "topo_tonic.json")

    Devnet.write_multi_peer_topology!([cnode2_port, tonic_port], topo1_path)
    Devnet.write_multi_peer_topology!([cnode1_port, tonic_port], topo2_path)
    Devnet.write_multi_peer_topology!([cnode1_port, cnode2_port], topo_tonic_path)

    cnode1_env = %{
      node_bin: node_bin,
      sh_bin: sh_bin,
      cnode_cfg_path: cnode_cfg_path,
      cnode_db: cnode1_db,
      cnode_sock: cnode1_sock,
      cnode_port: cnode1_port,
      cnode_log: cnode1_log
    }

    cnode2_env = %{
      node_bin: node_bin,
      sh_bin: sh_bin,
      cnode_cfg_path: cnode_cfg_path,
      cnode_db: cnode2_db,
      cnode_sock: cnode2_sock,
      cnode_port: cnode2_port,
      cnode_log: cnode2_log
    }

    tonic_env = %{
      repo_dir: File.cwd!(),
      mix_bin: mix_bin,
      sh_bin: sh_bin,
      genesis_dir: genesis_dir,
      tonic_db: tonic_db,
      tonic_sock: tonic_sock,
      tonic_port: tonic_port,
      tonic_metrics_port: tonic_metrics_port,
      tonic_log: tonic_log
    }

    IO.puts(
      "Booting 3-BP Dugite cluster in #{work_dir} (seed=#{seed}, cnode1=#{cnode1_port}, cnode2=#{cnode2_port}, tonic=#{tonic_port})..."
    )

    cnode1_proc = Devnet.start_cnode_process!(cnode1_env, topo1_path, p1)
    cnode2_proc = Devnet.start_cnode_process!(cnode2_env, topo2_path, p2)
    tonic_proc = Devnet.start_tonic_process!(tonic_env, topo_tonic_path, p3, append_log?: false)

    try do
      Devnet.wait_cnode_ready!(cli_bin, cnode1_sock, 45_000)
      Devnet.wait_cnode_ready!(cli_bin, cnode2_sock, 45_000)
      Devnet.wait_tonic_ready!(cli_bin, tonic_sock, tonic_metrics_port, tonic_log, 45_000)

      wait_all_min_block!(cli_bin, [cnode1_sock, cnode2_sock, tonic_sock], 2, 60_000)
      wait_tonic_peered!(tonic_metrics_port, 2, 30_000)

      {:ok, %{ledger_state: %{pparams: pparams}}} =
        TonicNode.DevnetGenesis.load(genesis_dir, forging?: false)

      u1 = read_utxo_creds(genesis_dir, cli_bin, "utxo1")
      pool3_id_bytes = read_pool_id_bytes(cli_bin, p3.cold_vkey)

      {lanes, utxo1_main} = bootstrap_lanes!(cli_bin, cnode1_sock, tonic_sock, u1, 28)
      {:ok, mp_pid} = DugiteMempoolProvider.start_link([])
      {:ok, feeder_sup} = start_n2n_feeder!(tonic_port, mp_pid)

      try do
        wait_n2n_feeder_connected!(tonic_metrics_port, feeder_sup, mp_pid, 15_000)

        init_metrics = read_tonic_metrics(tonic_metrics_port)
        start_kes = Map.get(init_metrics, "tonic_forge_kes_period", 0)

        IO.puts("Running Dugite Wave 1 (valid + N2C/N2N Dugite adversarial flood)...")

        wave1 =
          run_wave(
            1,
            lanes,
            0,
            u1,
            utxo1_main,
            pool3_id_bytes,
            pparams,
            tonic_sock,
            cnode1_sock,
            cli_bin,
            mp_pid,
            seed
          )

        forged_before =
          wait_tonic_forged_at_least!(tonic_metrics_port, 1, 45_000)

        cur_kes = wait_kes_period_advance!(tonic_metrics_port, start_kes + 1, 30_000)

        wait_valid_txs_confirmed!(cli_bin, cnode1_sock, wave1.valid_tx_ids, 45_000)

        IO.puts(
          "Rotating Tonic pool3 KES key & bumping ocert_seq_no at kes_period=#{cur_kes} (forged_before=#{forged_before})..."
        )

        rotate_tonic_kes_live!(cli_bin, p3, cur_kes, elem(tonic_proc, 1), tonic_log)

        IO.puts("Running Dugite Wave 2 (post-ocert-bump valid + N2C/N2N Dugite flood)...")

        wave2 =
          run_wave(
            2,
            lanes,
            10,
            u1,
            utxo1_main,
            pool3_id_bytes,
            pparams,
            tonic_sock,
            cnode1_sock,
            cli_bin,
            mp_pid,
            seed + 1
          )

        forged_after_total =
          wait_tonic_forged_at_least!(tonic_metrics_port, forged_before + 1, 45_000)

        wait_valid_txs_confirmed!(cli_bin, cnode1_sock, wave2.valid_tx_ids, 45_000)

        {t1, t2, t3} =
          wait_all_tips_equal!(cli_bin, [cnode1_sock, cnode2_sock, tonic_sock], 45_000)

        final_metrics = read_tonic_metrics(tonic_metrics_port)
        end_kes = Map.get(final_metrics, "tonic_forge_kes_period", cur_kes)
        kes_periods_crossed = max(end_kes - start_kes, 0)

        all_valid_ids = wave1.valid_tx_ids ++ wave2.valid_tx_ids
        all_dugite_n2c = wave1.dugite_n2c ++ wave2.dugite_n2c
        all_dugite_n2n = wave1.dugite_n2n ++ wave2.dugite_n2n

        dugite_n2c_accepted = Enum.count(all_dugite_n2c, &(&1.status == :accept))

        dugite_n2n_in_mempool_or_chain =
          Enum.count(all_dugite_n2n, fn entry ->
            tx_in_mempool?(cli_bin, tonic_sock, entry.tx_id_hex) or
              tx_output_exists?(cli_bin, tonic_sock, entry.tx_id_hex) or
              tx_output_exists?(cli_bin, cnode1_sock, entry.tx_id_hex)
          end)

        valid_txs_confirmed =
          Enum.count(all_valid_ids, fn id_hex ->
            tx_output_exists?(cli_bin, tonic_sock, id_hex) and
              tx_output_exists?(cli_bin, cnode1_sock, id_hex)
          end)

        cnode1_block_errors = scan_cnode_block_errors(cnode1_log)
        cnode2_block_errors = scan_cnode_block_errors(cnode2_log)
        tonic_blocks_rejected_total = Map.get(final_metrics, "tonic_blocks_rejected_total", 0)
        tonic_forged_before_ocert_bump = forged_before
        tonic_forged_after_ocert_bump = max(forged_after_total - forged_before, 0)
        tips_equal? = t1["hash"] == t2["hash"] and t2["hash"] == t3["hash"]

        checks = %{
          dugite_n2c_rejected: dugite_n2c_accepted == 0,
          dugite_n2n_rejected: dugite_n2n_in_mempool_or_chain == 0,
          valid_txs_all_confirmed: valid_txs_confirmed == length(all_valid_ids),
          kes_periods_crossed_min: kes_periods_crossed >= 1,
          tonic_forged_before_bump: tonic_forged_before_ocert_bump > 0,
          tonic_forged_after_bump: tonic_forged_after_ocert_bump > 0,
          tonic_blocks_rejected_zero: tonic_blocks_rejected_total == 0,
          cnode1_block_errors_empty: cnode1_block_errors == [],
          cnode2_block_errors_empty: cnode2_block_errors == [],
          tips_equal: tips_equal?
        }

        divergences =
          checks
          |> Enum.reject(fn {_k, v} -> v end)
          |> Enum.map(fn {k, _v} -> Atom.to_string(k) end)

        total_divergences = length(divergences)

        report = %{
          seed: seed,
          dugite_n2c_submitted: length(all_dugite_n2c),
          dugite_n2c_accepted: dugite_n2c_accepted,
          dugite_n2n_submitted: length(all_dugite_n2n),
          dugite_n2n_in_mempool_or_chain: dugite_n2n_in_mempool_or_chain,
          valid_txs_submitted: length(all_valid_ids),
          valid_txs_confirmed: valid_txs_confirmed,
          kes_periods_crossed: kes_periods_crossed,
          tonic_forged_before_ocert_bump: tonic_forged_before_ocert_bump,
          tonic_forged_after_ocert_bump: tonic_forged_after_ocert_bump,
          tonic_blocks_rejected_total: tonic_blocks_rejected_total,
          cnode1_block_errors: cnode1_block_errors,
          cnode2_block_errors: cnode2_block_errors,
          final_cnode1_tip: t1,
          final_cnode2_tip: t2,
          final_tonic_tip: t3,
          checks: checks,
          divergences: divergences,
          total_divergences: total_divergences,
          dugite_n2c_details: all_dugite_n2c,
          dugite_n2n_details: all_dugite_n2n,
          generated_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
        }

        report_path = Path.join(work_dir, "dugite_report.json")
        File.write!(report_path, JSON.encode!(report))
        print_scoreboard(report, report_path)

        keep? =
          case keep_work_dir_opt do
            nil -> total_divergences > 0
            val -> val
          end

        if not keep? do
          Process.sleep(200)
        end

        report
      after
        stop_n2n_feeder(feeder_sup, mp_pid)
      end
    after
      Enum.each([tonic_proc, cnode1_proc, cnode2_proc], &Devnet.stop_proc!/1)
      Devnet.reap_work_dir_children!(work_dir)
      Enum.each([cnode1_sock, cnode2_sock, tonic_sock], &File.rm/1)

      keep? =
        case keep_work_dir_opt do
          nil -> false
          val -> val
        end

      if not keep? and File.exists?(Path.join(work_dir, "dugite_report.json")) do
        File.rm_rf(work_dir)
      end
    end
  end

  defp pool_paths(genesis_dir, name) do
    dir = Path.join([genesis_dir, "pools-keys", name])

    %{
      kes: Path.join(dir, "kes.skey"),
      kes_vkey: Path.join(dir, "kes.vkey"),
      vrf: Path.join(dir, "vrf.skey"),
      ocert: Path.join(dir, "opcert.cert"),
      cold_skey: Path.join(dir, "cold.skey"),
      cold_vkey: Path.join(dir, "cold.vkey"),
      counter: Path.join(dir, "opcert.counter")
    }
  end

  defp read_utxo_creds(genesis_dir, cli_bin, name) do
    dir = Path.join([genesis_dir, "utxo-keys", name])
    skey_path = Path.join(dir, "utxo.skey")
    vkey_path = Path.join(dir, "utxo.vkey")
    seed = Devnet.read_skey_seed!(skey_path)
    vk = CborMutator.pub_key!(seed)
    vkh = Crypto.blake2b_224(vk)
    addr = <<0x60>> <> vkh

    {bech, 0} =
      System.cmd(cli_bin, [
        "address",
        "build",
        "--payment-verification-key-file",
        vkey_path,
        "--testnet-magic",
        Integer.to_string(Devnet.testnet_magic())
      ])

    %{seed: seed, vk: vk, vkh: vkh, addr: addr, bech: String.trim(bech)}
  end

  defp read_pool_id_bytes(cli_bin, cold_vkey_path) do
    {out, 0} =
      System.cmd(cli_bin, [
        "conway",
        "stake-pool",
        "id",
        "--cold-verification-key-file",
        cold_vkey_path,
        "--output-format",
        "hex"
      ])

    Base.decode16!(String.trim(out), case: :lower)
  end

  defp bootstrap_lanes!(cli_bin, cnode1_sock, tonic_sock, u1, count) do
    utxos = query_utxo_json(cli_bin, cnode1_sock)

    {txin_str, uval} =
      Enum.find(utxos, fn {_k, v} -> v["address"] == u1.bech end) ||
        Mix.raise("Missing genesis UTxO for #{u1.bech}")

    {in_txid, in_ix} = parse_txin(txin_str)
    in_coin = uval["value"]["lovelace"]
    lane_coin = 10_000_000_000
    fee = 400_000
    change_coin = in_coin - lane_coin * count - fee

    lane_outs =
      for _ <- 0..(count - 1) do
        {:map, [{{:uint, 0}, {:bytes, u1.addr}}, {{:uint, 1}, {:uint, lane_coin}}]}
      end

    outputs =
      lane_outs ++
        [{:map, [{{:uint, 0}, {:bytes, u1.addr}}, {{:uint, 1}, {:uint, change_coin}}]}]

    body =
      {:map,
       [
         {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in_txid}, {:uint, in_ix}]}]}}},
         {{:uint, 1}, {:array, outputs}},
         {{:uint, 2}, {:uint, fee}}
       ]}

    body_cbor = Cbor.encode(body)
    tx_id = Crypto.blake2b_256(body_cbor)
    {:ok, sig} = Crypto.ed25519_sign(u1.seed, tx_id)

    wits =
      {:map, [{{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, u1.vk}, {:bytes, sig}]}]}}}]}

    raw_tx = Cbor.encode({:array, [{:raw, body_cbor}, wits, true, nil]})
    client = N2CClient.new("cnode1", cnode1_sock)

    try do
      {:accept, _, _} = N2CClient.submit_tx(client, 6, raw_tx)
    after
      N2CClient.close(client)
    end

    tx_id_hex = Base.encode16(tx_id, case: :lower)
    Devnet.wait_tx_confirmed!(cli_bin, cnode1_sock, tx_id_hex, 30_000)
    Devnet.wait_tx_confirmed!(cli_bin, tonic_sock, tx_id_hex, 30_000)

    lanes =
      for ix <- 0..(count - 1), into: %{} do
        {ix, {{tx_id, ix}, lane_coin}}
      end

    {lanes, {{tx_id, count}, change_coin}}
  end

  defp run_wave(
         wave_idx,
         lanes,
         offset,
         u1,
         _u_main,
         pool3_id_bytes,
         pparams,
         tonic_sock,
         _cnode1_sock,
         cli_bin,
         mp_pid,
         seed
       ) do
    {v_chain_a, chain_b_in} =
      build_plain_tx(Map.fetch!(lanes, offset), u1, 2_000_000_000, wire_elems: 4)

    v_chain_b = elem(build_plain_tx(chain_b_in, u1, 1_500_000_000, wire_elems: 3), 0)

    {v_plain_3, _} =
      build_plain_tx(Map.fetch!(lanes, offset + 1), u1, 2_000_000_000, wire_elems: 3)

    {v_plutus, _} =
      build_plutus_v3_mint_tx(
        Map.fetch!(lanes, offset + 2),
        Map.fetch!(lanes, offset + 3),
        u1,
        pparams,
        fail_script?: false
      )

    v_cert = build_cert_tx(Map.fetch!(lanes, offset + 4), u1, pool3_id_bytes, pparams, seed)

    valid_n2c = [v_chain_a, v_plain_3, v_cert]
    valid_n2n = [v_chain_b, v_plutus]

    dugite_n2c_specs = [
      build_dugite_case(
        :sig_63b,
        "w#{wave_idx}_n2c_63b_sig",
        Map.fetch!(lanes, offset + 5),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 10
      ),
      build_dugite_case(
        :pool_56b,
        "w#{wave_idx}_n2c_56b_pool",
        Map.fetch!(lanes, offset + 6),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 20
      ),
      build_dugite_case(
        :bad_fee,
        "w#{wave_idx}_n2c_bad_fee",
        Map.fetch!(lanes, offset + 7),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 30
      ),
      build_dugite_case(
        :expired_ttl,
        "w#{wave_idx}_n2c_expired_ttl",
        Map.fetch!(lanes, offset + 8),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 40
      ),
      build_dugite_case(
        :bad_sig_bit,
        "w#{wave_idx}_n2c_bad_sig_bit",
        Map.fetch!(lanes, offset + 9),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 50
      ),
      build_dugite_plutus_fail(
        "w#{wave_idx}_n2c_plutus_fail",
        Map.fetch!(lanes, 20 + (wave_idx - 1) * 4),
        Map.fetch!(lanes, 21 + (wave_idx - 1) * 4),
        u1,
        pparams
      )
    ]

    dugite_n2n_specs = [
      build_dugite_case(
        :sig_63b,
        "w#{wave_idx}_n2n_63b_sig",
        Map.fetch!(lanes, offset + 5),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 110
      ),
      build_dugite_case(
        :pool_56b,
        "w#{wave_idx}_n2n_56b_pool",
        Map.fetch!(lanes, offset + 6),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 120
      ),
      build_dugite_case(
        :bad_fee,
        "w#{wave_idx}_n2n_bad_fee",
        Map.fetch!(lanes, offset + 7),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 130
      ),
      build_dugite_case(
        :expired_ttl,
        "w#{wave_idx}_n2n_expired_ttl",
        Map.fetch!(lanes, offset + 8),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 140
      ),
      build_dugite_case(
        :bad_sig_bit,
        "w#{wave_idx}_n2n_bad_sig_bit",
        Map.fetch!(lanes, offset + 9),
        u1,
        pool3_id_bytes,
        pparams,
        seed + 150
      ),
      build_dugite_plutus_fail(
        "w#{wave_idx}_n2n_plutus_fail",
        Map.fetch!(lanes, 22 + (wave_idx - 1) * 4),
        Map.fetch!(lanes, 23 + (wave_idx - 1) * 4),
        u1,
        pparams
      )
    ]

    n2c_client = N2CClient.new("tonic_wave_#{wave_idx}", tonic_sock)

    try do
      Enum.each(valid_n2c, fn vtx ->
        case N2CClient.submit_tx(n2c_client, 6, vtx.raw) do
          {:accept, _, _} -> :ok
          other -> Mix.raise("Tonic N2C rejected valid wave #{wave_idx} tx: #{inspect(other)}")
        end
      end)

      dugite_n2c_results =
        Enum.map(dugite_n2c_specs, fn d ->
          case N2CClient.submit_tx(n2c_client, 6, d.raw) do
            {:accept, _, _} -> %{name: d.name, tx_id_hex: d.tx_id_hex, status: :accept}
            {:reject, _, _} -> %{name: d.name, tx_id_hex: d.tx_id_hex, status: :reject}
            other -> %{name: d.name, tx_id_hex: d.tx_id_hex, status: {:other, inspect(other)}}
          end
        end)

      Enum.each(valid_n2n, fn vtx ->
        {:ok, _} = DugiteMempoolProvider.add_tx(mp_pid, vtx.raw)
      end)

      Enum.each(dugite_n2n_specs, fn d ->
        {:ok, _} = DugiteMempoolProvider.add_tx(mp_pid, d.raw)
      end)

      valid_ids =
        (valid_n2c ++ valid_n2n)
        |> Enum.map(& &1.tx_id_hex)

      wait_valid_txs_confirmed!(cli_bin, tonic_sock, valid_ids, 45_000)

      %{
        valid_tx_ids: valid_ids,
        dugite_n2c: dugite_n2c_results,
        dugite_n2n: Enum.map(dugite_n2n_specs, &Map.take(&1, [:name, :tx_id_hex]))
      }
    after
      N2CClient.close(n2c_client)
    end
  end

  defp build_plain_tx({{in_txid, in_ix}, in_coin}, u1, send_coin, opts \\ []) do
    fee = Keyword.get(opts, :fee, 250_000)
    wire_elems = Keyword.get(opts, :wire_elems, 4)
    ttl = Keyword.get(opts, :ttl, nil)
    change_coin = in_coin - send_coin - fee

    outputs = [
      {:map, [{{:uint, 0}, {:bytes, u1.addr}}, {{:uint, 1}, {:uint, send_coin}}]},
      {:map, [{{:uint, 0}, {:bytes, u1.addr}}, {{:uint, 1}, {:uint, change_coin}}]}
    ]

    ttl_entries = if ttl, do: [{{:uint, 3}, {:uint, ttl}}], else: []

    body_entries =
      [
        {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in_txid}, {:uint, in_ix}]}]}}},
        {{:uint, 1}, {:array, outputs}},
        {{:uint, 2}, {:uint, fee}}
      ] ++ ttl_entries

    body_cbor = Cbor.encode({:map, body_entries})
    tx_id = Crypto.blake2b_256(body_cbor)
    {:ok, sig} = Crypto.ed25519_sign(u1.seed, tx_id)

    wits =
      {:map, [{{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, u1.vk}, {:bytes, sig}]}]}}}]}

    raw =
      case wire_elems do
        3 -> Cbor.encode({:array, [{:raw, body_cbor}, wits, nil]})
        4 -> Cbor.encode({:array, [{:raw, body_cbor}, wits, true, nil]})
      end

    {%{tx_id: tx_id, tx_id_hex: Base.encode16(tx_id, case: :lower), raw: raw},
     {{tx_id, 1}, change_coin}}
  end

  defp build_cert_tx({{in_txid, in_ix}, in_coin}, u1, pool_id_bytes, pparams, seed) do
    stake_seed = Crypto.blake2b_256(<<"stake", seed::64>>)
    stake_vk = CborMutator.pub_key!(stake_seed)
    stake_vkh = Crypto.blake2b_224(stake_vk)

    cert =
      Certificates.encode_certificate(
        {:reg_deleg_pool, {0, stake_vkh}, pool_id_bytes, pparams.key_deposit}
      )

    fee = 300_000
    change_coin = in_coin - pparams.key_deposit - fee

    body_entries = [
      {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in_txid}, {:uint, in_ix}]}]}}},
      {{:uint, 1},
       {:array, [{:map, [{{:uint, 0}, {:bytes, u1.addr}}, {{:uint, 1}, {:uint, change_coin}}]}]}},
      {{:uint, 2}, {:uint, fee}},
      {{:uint, 4}, {:tag, 258, {:array, [cert]}}}
    ]

    body_cbor = Cbor.encode({:map, body_entries})
    tx_id = Crypto.blake2b_256(body_cbor)
    {:ok, sig1} = Crypto.ed25519_sign(u1.seed, tx_id)
    {:ok, sig2} = Crypto.ed25519_sign(stake_seed, tx_id)

    wits =
      {:map,
       [
         {{:uint, 0},
          {:tag, 258,
           {:array,
            [
              {:array, [{:bytes, u1.vk}, {:bytes, sig1}]},
              {:array, [{:bytes, stake_vk}, {:bytes, sig2}]}
            ]}}}
       ]}

    raw = Cbor.encode({:array, [{:raw, body_cbor}, wits, true, nil]})
    %{tx_id: tx_id, tx_id_hex: Base.encode16(tx_id, case: :lower), raw: raw}
  end

  defp build_plutus_v3_mint_tx(
         {{in_txid, in_ix}, in_coin},
         {{col_txid, col_ix}, col_coin},
         u1,
         pparams,
         opts
       ) do
    fail_script? = Keyword.get(opts, :fail_script?, false)

    src =
      if fail_script?,
        do: "(program 1.1.0 (lam ctx (error)))",
        else: "(program 1.1.0 (lam ctx (con unit ())))"

    {:ok, prog} = Syntax.parse(src, plutus_version: :v3, protocol_version: 10)
    {:ok, flat} = Flat.encode(prog)
    script_bytes = Cbor.encode({:bytes, flat})
    pid = Crypto.blake2b_224(<<3>> <> script_bytes)
    {eu_mem, eu_steps} = {100_000, 50_000_000}
    coll_pct = pparams.collateral_percentage || 150
    send_coin = 2_000_000

    redeemers_term =
      {:map,
       [
         {{:array, [{:uint, 1}, {:uint, 0}]},
          {:array, [{:uint, 0}, {:array, [{:uint, eu_mem}, {:uint, eu_steps}]}]}}
       ]}

    {:ok, sdh} = ScriptIntegrity.compute(Cbor.encode(redeemers_term), nil, [:v3], pparams)

    build_with_fee = fn fee ->
      total_coll = div(fee * coll_pct + 99, 100)
      coll_return_coin = col_coin - total_coll
      change_coin = in_coin - send_coin - fee

      outputs = [
        {:map,
         [
           {{:uint, 0}, {:bytes, u1.addr}},
           {{:uint, 1},
            {:array,
             [
               {:uint, send_coin},
               {:map, [{{:bytes, pid}, {:map, [{{:bytes, "dug"}, {:uint, 1}}]}}]}
             ]}}
         ]},
        {:map, [{{:uint, 0}, {:bytes, u1.addr}}, {{:uint, 1}, {:uint, change_coin}}]}
      ]

      body_entries = [
        {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in_txid}, {:uint, in_ix}]}]}}},
        {{:uint, 1}, {:array, outputs}},
        {{:uint, 2}, {:uint, fee}},
        {{:uint, 9}, {:map, [{{:bytes, pid}, {:map, [{{:bytes, "dug"}, {:uint, 1}}]}}]}},
        {{:uint, 11}, {:bytes, sdh}},
        {{:uint, 13}, {:tag, 258, {:array, [{:array, [{:bytes, col_txid}, {:uint, col_ix}]}]}}},
        {{:uint, 16},
         {:map, [{{:uint, 0}, {:bytes, u1.addr}}, {{:uint, 1}, {:uint, coll_return_coin}}]}},
        {{:uint, 17}, {:uint, total_coll}}
      ]

      body_cbor = Cbor.encode({:map, body_entries})
      tx_id = Crypto.blake2b_256(body_cbor)
      {:ok, sig} = Crypto.ed25519_sign(u1.seed, tx_id)

      wits =
        {:map,
         [
           {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, u1.vk}, {:bytes, sig}]}]}}},
           {{:uint, 5}, redeemers_term},
           {{:uint, 7}, {:tag, 258, {:array, [{:bytes, script_bytes}]}}}
         ]}

      {tx_id, body_cbor, Cbor.encode(wits)}
    end

    {_tid0, b0, w0} = build_with_fee.(2_000_000)
    est_size = Fee.size_tx_for_fee(b0, w0, nil) + 4
    chosen_fee = Fee.min_fee(est_size, %{mem: eu_mem, steps: eu_steps}, 0, pparams) + 25_000
    {tx_id, body_cbor, wits_cbor} = build_with_fee.(chosen_fee)
    raw = Cbor.encode({:array, [{:raw, body_cbor}, {:raw, wits_cbor}, true, nil]})

    {%{tx_id: tx_id, tx_id_hex: Base.encode16(tx_id, case: :lower), raw: raw},
     {{tx_id, 0}, send_coin}}
  end

  defp build_dugite_plutus_fail(name, lane_in, lane_coll, u1, pparams) do
    {tx, _} = build_plutus_v3_mint_tx(lane_in, lane_coll, u1, pparams, fail_script?: true)
    %{name: name, tx_id_hex: tx.tx_id_hex, raw: tx.raw}
  end

  defp build_dugite_case(:sig_63b, name, {{in_txid, in_ix}, in_coin}, u1, _pool_id, _pp, seed) do
    send_coin = 2_000_000 + rem(seed, 1_000)
    {base, _} = build_plain_tx({{in_txid, in_ix}, in_coin}, u1, send_coin)
    {:ok, %Cbor.Annotated{term: {:array, [body_a, wits_a | _]}}} = Cbor.decode(base.raw)
    {:ok, sig} = Crypto.ed25519_sign(u1.seed, base.tx_id)
    short_sig = binary_part(sig, 0, 63)

    bad_wits =
      {:map,
       [{{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, u1.vk}, {:bytes, short_sig}]}]}}}]}

    _ = wits_a
    raw = Cbor.encode({:array, [{:raw, body_a.raw}, bad_wits, true, nil]})
    %{name: name, tx_id_hex: base.tx_id_hex, raw: raw}
  end

  defp build_dugite_case(
         :pool_56b,
         name,
         {{in_txid, in_ix}, in_coin},
         u1,
         pool_id_bytes,
         _pp,
         seed
       ) do
    stake_seed = Crypto.blake2b_256(<<"dugite_pool56", seed::64>>)
    stake_vk = CborMutator.pub_key!(stake_seed)
    stake_vkh = Crypto.blake2b_224(stake_vk)
    overlong_pool = pool_id_bytes <> pool_id_bytes

    cert =
      {:array, [{:uint, 2}, {:array, [{:uint, 0}, {:bytes, stake_vkh}]}, {:bytes, overlong_pool}]}

    fee = 300_000
    change_coin = in_coin - fee

    body_entries = [
      {{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, in_txid}, {:uint, in_ix}]}]}}},
      {{:uint, 1},
       {:array, [{:map, [{{:uint, 0}, {:bytes, u1.addr}}, {{:uint, 1}, {:uint, change_coin}}]}]}},
      {{:uint, 2}, {:uint, fee}},
      {{:uint, 4}, {:tag, 258, {:array, [cert]}}}
    ]

    body_cbor = Cbor.encode({:map, body_entries})
    tx_id = Crypto.blake2b_256(body_cbor)
    {:ok, s1} = Crypto.ed25519_sign(u1.seed, tx_id)
    {:ok, s2} = Crypto.ed25519_sign(stake_seed, tx_id)

    wits =
      {:map,
       [
         {{:uint, 0},
          {:tag, 258,
           {:array,
            [
              {:array, [{:bytes, u1.vk}, {:bytes, s1}]},
              {:array, [{:bytes, stake_vk}, {:bytes, s2}]}
            ]}}}
       ]}

    raw = Cbor.encode({:array, [{:raw, body_cbor}, wits, true, nil]})
    %{name: name, tx_id_hex: Base.encode16(tx_id, case: :lower), raw: raw}
  end

  defp build_dugite_case(:bad_fee, name, lane_in, u1, _pool_id, _pp, seed) do
    {tx, _} = build_plain_tx(lane_in, u1, 2_000_000 + rem(seed, 1_000), fee: 100)
    %{name: name, tx_id_hex: tx.tx_id_hex, raw: tx.raw}
  end

  defp build_dugite_case(:expired_ttl, name, lane_in, u1, _pool_id, _pp, seed) do
    {tx, _} = build_plain_tx(lane_in, u1, 2_000_000 + rem(seed, 1_000), ttl: 1)
    %{name: name, tx_id_hex: tx.tx_id_hex, raw: tx.raw}
  end

  defp build_dugite_case(:bad_sig_bit, name, lane_in, u1, _pool_id, _pp, seed) do
    {base, _} = build_plain_tx(lane_in, u1, 2_000_000 + rem(seed, 1_000))
    {:ok, %Cbor.Annotated{term: {:array, [body_a | _]}}} = Cbor.decode(base.raw)
    {:ok, <<b0, rest::binary>>} = Crypto.ed25519_sign(u1.seed, base.tx_id)
    bad_sig = <<Bitwise.bxor(b0, 1)>> <> rest

    bad_wits =
      {:map,
       [{{:uint, 0}, {:tag, 258, {:array, [{:array, [{:bytes, u1.vk}, {:bytes, bad_sig}]}]}}}]}

    raw = Cbor.encode({:array, [{:raw, body_a.raw}, bad_wits, true, nil]})
    %{name: name, tx_id_hex: base.tx_id_hex, raw: raw}
  end

  defp start_n2n_feeder!(tonic_port, mp_pid) do
    {:ok, conn_sup} =
      Peer.Connection.start_link(
        host: "127.0.0.1",
        port: tonic_port,
        network_magic: Devnet.testnet_magic(),
        initiator_only: false,
        consumer: self(),
        chain_provider: {EmptyChainProvider, :ok},
        mempool_provider: {DugiteMempoolProvider, mp_pid}
      )

    pids = Peer.Connection.pids(conn_sup)
    :ok = Mux.activate(pids.mux)
    {:ok, conn_sup}
  end

  defp stop_n2n_feeder(nil, nil), do: :ok

  defp stop_n2n_feeder(conn_sup, mp_pid) do
    if is_pid(conn_sup) and Process.alive?(conn_sup) do
      try do
        Supervisor.stop(conn_sup, :normal, 2_000)
      catch
        _, _ -> :ok
      end
    end

    if is_pid(mp_pid) and Process.alive?(mp_pid) do
      try do
        GenServer.stop(mp_pid, :normal, 2_000)
      catch
        _, _ -> :ok
      end
    end
  end

  defp wait_n2n_feeder_connected!(metrics_port, _conn_sup, _mp_pid, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_n2n_feeder_connected(metrics_port, deadline)
  end

  defp do_wait_n2n_feeder_connected(metrics_port, deadline) do
    m = read_tonic_metrics(metrics_port)

    if Map.get(m, "tonic_peers_inbound", 0) >= 1 do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        Mix.raise("Timed out waiting for Tonic inbound N2N feeder connection")
      else
        Process.sleep(250)
        do_wait_n2n_feeder_connected(metrics_port, deadline)
      end
    end
  end

  defp wait_tonic_peered!(metrics_port, min_outbound, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_tonic_peered(metrics_port, min_outbound, deadline)
  end

  defp do_wait_tonic_peered(metrics_port, min_outbound, deadline) do
    m = read_tonic_metrics(metrics_port)

    if Map.get(m, "tonic_peers_outbound", 0) >= min_outbound do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        Mix.raise("Timed out waiting for Tonic outbound >= #{min_outbound}: #{inspect(m)}")
      else
        Process.sleep(250)
        do_wait_tonic_peered(metrics_port, min_outbound, deadline)
      end
    end
  end

  defp wait_all_min_block!(cli_bin, socks, min_block, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_all_min_block(cli_bin, socks, min_block, deadline)
  end

  defp do_wait_all_min_block(cli_bin, socks, min_block, deadline) do
    tips = Enum.map(socks, &Devnet.query_tip!(cli_bin, &1))

    if Enum.all?(tips, &(Map.get(&1, "block", 0) >= min_block)) do
      tips
    else
      if System.monotonic_time(:millisecond) >= deadline do
        Mix.raise("Timed out waiting for all nodes >= block #{min_block}: #{inspect(tips)}")
      else
        Process.sleep(300)
        do_wait_all_min_block(cli_bin, socks, min_block, deadline)
      end
    end
  end

  defp wait_tonic_forged_at_least!(metrics_port, target, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_tonic_forged_at_least(metrics_port, target, deadline)
  end

  defp do_wait_tonic_forged_at_least(metrics_port, target, deadline) do
    forged = read_tonic_metrics(metrics_port) |> Map.get("tonic_forge_blocks_forged_total", 0)

    if forged >= target do
      forged
    else
      if System.monotonic_time(:millisecond) >= deadline do
        Mix.raise(
          "Timed out waiting for tonic_forge_blocks_forged_total >= #{target} (got #{forged})"
        )
      else
        Process.sleep(400)
        do_wait_tonic_forged_at_least(metrics_port, target, deadline)
      end
    end
  end

  defp wait_kes_period_advance!(metrics_port, target_kes, timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_kes_period_advance(metrics_port, target_kes, deadline)
  end

  defp do_wait_kes_period_advance(metrics_port, target_kes, deadline) do
    kp = read_tonic_metrics(metrics_port) |> Map.get("tonic_forge_kes_period", 0)

    if kp >= target_kes do
      kp
    else
      if System.monotonic_time(:millisecond) >= deadline do
        Mix.raise("Timed out waiting for KES period >= #{target_kes} (got #{kp})")
      else
        Process.sleep(400)
        do_wait_kes_period_advance(metrics_port, target_kes, deadline)
      end
    end
  end

  defp rotate_tonic_kes_live!(cli_bin, p3, kes_period, tonic_os_pid, tonic_log) do
    before_bytes = if File.exists?(tonic_log), do: File.stat!(tonic_log).size, else: 0

    {_out1, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "node",
          "key-gen-KES",
          "--verification-key-file",
          p3.kes_vkey,
          "--signing-key-file",
          p3.kes
        ],
        stderr_to_stdout: true
      )

    {_out2, 0} =
      System.cmd(
        cli_bin,
        [
          "conway",
          "node",
          "issue-op-cert",
          "--kes-verification-key-file",
          p3.kes_vkey,
          "--cold-signing-key-file",
          p3.cold_skey,
          "--operational-certificate-issue-counter-file",
          p3.counter,
          "--kes-period",
          Integer.to_string(kes_period),
          "--out-file",
          p3.ocert
        ],
        stderr_to_stdout: true
      )

    Devnet.chmod_keys!([p3.kes, p3.ocert])
    {_out3, 0} = System.cmd("kill", ["-HUP", Integer.to_string(tonic_os_pid)])
    deadline = System.monotonic_time(:millisecond) + 15_000
    wait_log_contains!(tonic_log, before_bytes, "credentials_reloaded", deadline)
  end

  defp wait_log_contains!(path, offset, needle, deadline) do
    content =
      case File.open(path, [:read, :binary]) do
        {:ok, fd} ->
          try do
            :file.position(fd, offset)
            IO.binread(fd, :eof)
          after
            File.close(fd)
          end

        _ ->
          ""
      end

    chunk = if is_binary(content), do: content, else: ""

    if String.contains?(chunk, needle) do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        Mix.raise("Timed out waiting for #{needle} in #{path}")
      else
        Process.sleep(200)
        wait_log_contains!(path, offset, needle, deadline)
      end
    end
  end

  defp wait_valid_txs_confirmed!(cli_bin, sock_path, tx_id_hexs, timeout_ms) do
    Enum.each(tx_id_hexs, fn hex ->
      Devnet.wait_tx_confirmed!(cli_bin, sock_path, hex, timeout_ms)
    end)
  end

  defp wait_all_tips_equal!(cli_bin, [s1, s2, s3], timeout_ms) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_all_tips_equal(cli_bin, [s1, s2, s3], deadline)
  end

  defp do_wait_all_tips_equal(cli_bin, [s1, s2, s3], deadline) do
    t1 = Devnet.query_tip!(cli_bin, s1)
    t2 = Devnet.query_tip!(cli_bin, s2)
    t3 = Devnet.query_tip!(cli_bin, s3)

    if t1["hash"] != nil and t1["hash"] == t2["hash"] and t2["hash"] == t3["hash"] do
      {t1, t2, t3}
    else
      if System.monotonic_time(:millisecond) >= deadline do
        Mix.raise(
          "Timed out waiting for equal tips: c1=#{inspect(t1)} c2=#{inspect(t2)} t=#{inspect(t3)}"
        )
      else
        Process.sleep(300)
        do_wait_all_tips_equal(cli_bin, [s1, s2, s3], deadline)
      end
    end
  end

  defp query_utxo_json(cli_bin, sock_path) do
    {out, 0} =
      System.cmd(cli_bin, [
        "conway",
        "query",
        "utxo",
        "--whole-utxo",
        "--testnet-magic",
        Integer.to_string(Devnet.testnet_magic()),
        "--socket-path",
        sock_path,
        "--out-file",
        "/dev/stdout"
      ])

    JSON.decode!(out)
  end

  defp parse_txin(txin_str) do
    [txh_hex, ix_str] = String.split(txin_str, "#")
    {Base.decode16!(txh_hex, case: :lower), String.to_integer(ix_str)}
  end

  defp tx_in_mempool?(cli_bin, sock_path, tx_id_hex) do
    case System.cmd(
           cli_bin,
           [
             "conway",
             "query",
             "tx-mempool",
             "--testnet-magic",
             Integer.to_string(Devnet.testnet_magic()),
             "--socket-path",
             sock_path,
             "tx-exists",
             tx_id_hex
           ],
           stderr_to_stdout: true
         ) do
      {out, 0} ->
        case JSON.decode(out) do
          {:ok, %{"exists" => exists}} -> exists == true
          _ -> String.contains?(out, "true")
        end

      _ ->
        false
    end
  end

  defp tx_output_exists?(cli_bin, sock_path, tx_id_hex) do
    case System.cmd(
           cli_bin,
           [
             "conway",
             "query",
             "utxo",
             "--tx-in",
             tx_id_hex <> "#0",
             "--testnet-magic",
             Integer.to_string(Devnet.testnet_magic()),
             "--socket-path",
             sock_path,
             "--out-file",
             "/dev/stdout"
           ],
           stderr_to_stdout: true
         ) do
      {out, 0} ->
        case JSON.decode(out) do
          {:ok, m} when is_map(m) -> map_size(m) > 0
          _ -> false
        end

      _ ->
        false
    end
  end

  defp scan_cnode_block_errors(log_path) do
    case File.read(log_path) do
      {:ok, content} ->
        content
        |> String.split("\n", trim: true)
        |> Enum.filter(fn line ->
          (String.contains?(line, "InvalidBlock") or
             String.contains?(line, "ValidationError") or
             String.contains?(line, "BlockInvalid")) and
            not String.contains?(line, "MuxErrored")
        end)

      _ ->
        []
    end
  end

  defp read_tonic_metrics(port) do
    case Devnet.fetch_tonic_metrics(port) do
      {:ok, m} -> m
      _ -> %{}
    end
  end

  defp print_scoreboard(report, report_path) do
    IO.puts("\n=== 3-NODE DUGITE CLUSTER SCOREBOARD ===")
    IO.puts("Seed: #{report.seed}")

    IO.puts(
      "Dugite N2C accepted: #{report.dugite_n2c_accepted}/#{report.dugite_n2c_submitted} | Dugite N2N in mempool/chain: #{report.dugite_n2n_in_mempool_or_chain}/#{report.dugite_n2n_submitted}"
    )

    IO.puts(
      "Valid txs confirmed: #{report.valid_txs_confirmed}/#{report.valid_txs_submitted} | KES crossed: #{report.kes_periods_crossed}"
    )

    IO.puts(
      "Tonic forged: before_ocert=#{report.tonic_forged_before_ocert_bump} after_ocert=#{report.tonic_forged_after_ocert_bump} rejected=#{report.tonic_blocks_rejected_total}"
    )

    IO.puts(
      "cnode1 errors=#{length(report.cnode1_block_errors)} | cnode2 errors=#{length(report.cnode2_block_errors)} | TOTAL DIVERGENCES: #{report.total_divergences}"
    )

    IO.puts("Report: #{report_path}")
  end
end
