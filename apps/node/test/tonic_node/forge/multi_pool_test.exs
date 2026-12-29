defmodule TonicNode.Forge.MultiPoolTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureIO

  alias Consensus.Praos.HeaderValidator
  alias TonicNode.{ChainDB, CLI, Config, Metrics}
  alias TonicNode.Forge.{DoubleSignGuard, Manager, PoolDiscovery, Scheduler}
  alias TonicNode.Leios.VotePool

  @moduletag timeout: 180_000

  defp write_pool_material!(pool_dir, cold_byte, vrf_byte, kes_byte, opts \\ []) do
    File.mkdir_p!(pool_dir)

    cold_seed = :binary.copy(<<cold_byte>>, 32)
    vrf_seed = :binary.copy(<<vrf_byte>>, 32)
    kes_seed = :binary.copy(<<kes_byte>>, 32)
    ocert_seq = Keyword.get(opts, :ocert_seq, 0)
    kes_period = Keyword.get(opts, :kes_period, 0)
    mode = Keyword.get(opts, :mode, 0o600)

    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, ocert_seq, kes_period))

    kes_path = Path.join(pool_dir, "kes.skey")
    vrf_path = Path.join(pool_dir, "vrf.skey")
    ocert_path = Path.join(pool_dir, "opcert.cert")

    File.write!(
      kes_path,
      JSON.encode!(%{
        "type" => "KesSigningKey_ed25519_kes_2^6",
        "description" => "KES Signing Key",
        "cborHex" => Base.encode16(Cbor.encode({:bytes, kes_sk_608}), case: :lower)
      })
    )

    File.write!(
      vrf_path,
      JSON.encode!(%{
        "type" => "VrfSigningKey_PraosVRF",
        "description" => "VRF Signing Key",
        "cborHex" => Base.encode16(Cbor.encode({:bytes, vrf_sk}), case: :lower)
      })
    )

    File.write!(
      ocert_path,
      JSON.encode!(%{
        "type" => "NodeOperationalCertificate",
        "description" => "Operational Certificate",
        "cborHex" =>
          {:array,
           [
             Codec.Conway.Block.encode_operational_cert(
               {hot_vk, ocert_seq, kes_period, ocert_sig}
             ),
             {:bytes, cold_vk}
           ]}
          |> Cbor.encode()
          |> Base.encode16(case: :lower)
      })
    )

    Enum.each([kes_path, vrf_path, ocert_path], &File.chmod!(&1, mode))

    bls_path =
      case Keyword.get(opts, :bls_scalar) do
        scalar when is_integer(scalar) ->
          path = Path.join(pool_dir, "bls.skey")
          sk_bytes = <<scalar::256-big>>

          File.write!(
            path,
            JSON.encode!(%{
              "type" => "BlsSigningKey_bls12-381-BLS-Signature-Minimal-Signature-Size",
              "description" => "BLS Signing Key",
              "cborHex" => Base.encode16(Cbor.encode({:bytes, sk_bytes}), case: :lower)
            })
          )

          File.chmod!(path, mode)
          path

        nil ->
          nil
      end

    %{
      dir: pool_dir,
      cold_seed: cold_seed,
      cold_vk: cold_vk,
      pool_id: pool_id,
      pool_id_hex: Base.encode16(pool_id, case: :lower),
      vrf_hash: vrf_hash,
      kes_path: kes_path,
      vrf_path: vrf_path,
      ocert_path: ocert_path,
      bls_path: bls_path
    }
  end

  defp write_multi_pool_genesis!(genesis_dir, pools, system_start_iso, opts \\ []) do
    File.mkdir_p!(genesis_dir)
    active_slots_coeff = Keyword.get(opts, :active_slots_coeff, 0.99)
    epoch_length = Keyword.get(opts, :epoch_length, 20)
    slots_per_kes = Keyword.get(opts, :slots_per_kes_period, 10)
    max_kes_evolutions = Keyword.get(opts, :max_kes_evolutions, 62)

    pool_entries =
      Enum.with_index(pools, 1)
      |> Enum.map(fn {pool, idx} ->
        utxo_seed = :binary.copy(<<100 + idx>>, 32)
        stake_seed = :binary.copy(<<150 + idx>>, 32)
        {:ok, utxo_vk} = Crypto.ed25519_derive_public(utxo_seed)
        {:ok, stake_vk} = Crypto.ed25519_derive_public(stake_seed)
        pay_kh = Crypto.blake2b_224(utxo_vk)
        stake_kh = Crypto.blake2b_224(stake_vk)
        base_addr = <<0::4, 0::4, pay_kh::binary-size(28), stake_kh::binary-size(28)>>

        {
          Base.encode16(base_addr, case: :lower),
          Base.encode16(stake_kh, case: :lower),
          pool.pool_id_hex,
          %{
            "poolId" => pool.pool_id_hex,
            "vrf" => Base.encode16(pool.vrf_hash, case: :lower),
            "pledge" => 0,
            "cost" => 0,
            "margin" => 0,
            "owners" => [],
            "relays" => [],
            "metadata" => nil,
            "accountAddress" => %{
              "network" => "Testnet",
              "credential" => %{"keyHash" => Base.encode16(stake_kh, case: :lower)}
            }
          }
        }
      end)

    initial_funds = Map.new(pool_entries, fn {addr, _, _, _} -> {addr, 300_000_000_000} end)
    stake_creds = Map.new(pool_entries, fn {_, stake_kh, pid, _} -> {stake_kh, pid} end)
    stake_pools = Map.new(pool_entries, fn {_, _, pid, pool_def} -> {pid, pool_def} end)

    shelley = %{
      "systemStart" => system_start_iso,
      "epochLength" => epoch_length,
      "slotLength" => 1,
      "activeSlotsCoeff" => active_slots_coeff,
      "securityParam" => 2,
      "networkMagic" => 42,
      "networkId" => "Testnet",
      "slotsPerKESPeriod" => slots_per_kes,
      "maxKESEvolutions" => max_kes_evolutions,
      "maxLovelaceSupply" => 1_000_000_000_000,
      "protocolParams" => %{
        "minFeeA" => 44,
        "minFeeB" => 155_381,
        "maxBlockBodySize" => 90_112,
        "maxBlockHeaderSize" => 1_100,
        "maxTxSize" => 16_384,
        "protocolVersion" => %{"major" => 10, "minor" => 0}
      },
      "initialFunds" => %{},
      "staking" => %{"pools" => %{}, "stake" => %{}},
      "extraConfig" => %{
        "initialFunds" => %{"data" => initial_funds},
        "stakeCredentials" => %{"data" => stake_creds},
        "stakePools" => %{"data" => stake_pools}
      }
    }

    File.write!(Path.join(genesis_dir, "shelley-genesis.json"), JSON.encode!(shelley))
  end

  defp wait_until(timeout_ms, fun) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_until(deadline, fun)
  end

  defp do_wait_until(deadline, fun) do
    if fun.() do
      true
    else
      if System.monotonic_time(:millisecond) >= deadline do
        false
      else
        Process.sleep(50)
        do_wait_until(deadline, fun)
      end
    end
  end

  defp stop_sup(sup) do
    if Process.alive?(sup) do
      try do
        Supervisor.stop(sup, :normal, 10_000)
      catch
        :exit, _ -> :ok
      end
    end
  end

  describe "PoolDiscovery and Config" do
    test "discovers valid subdirs, ignores files/dotfiles, parses overrides, and loads credentials" do
      tmp = Path.join(System.tmp_dir!(), "tonic_mp_disc_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(tmp) end)
      pools_dir = Path.join(tmp, "pools")

      p1 = write_pool_material!(Path.join(pools_dir, "pool1"), 11, 21, 31)
      p2 = write_pool_material!(Path.join(pools_dir, "pool2"), 12, 22, 32, bls_scalar: 424_242)
      write_pool_material!(Path.join(pools_dir, "pool_off"), 13, 23, 33)
      File.mkdir_p!(Path.join(pools_dir, ".hidden_pool"))
      File.write!(Path.join(pools_dir, "README.md"), "ignore me")

      File.write!(
        Path.join(pools_dir, "pools.json"),
        JSON.encode!(%{
          "pool1" => %{"producer_id" => 7, "cip0203_payload" => true},
          "pool_off" => %{"enabled" => false}
        })
      )

      clock = %{max_kes_evolutions: 62}
      assert {:ok, loaded} = PoolDiscovery.load_all(pools_dir, clock, producer_id: 2)
      assert Enum.map(loaded, & &1.pool_name) == ["pool1", "pool2"]

      [e1, e2] = loaded
      assert e1.credentials.pool_id == p1.pool_id
      assert e1.bls_path == nil
      assert e1.producer_id == 7
      assert e1.cip0203_payload == true

      assert e2.credentials.pool_id == p2.pool_id
      assert e2.bls_path == Path.join([pools_dir, "pool2", "bls.skey"])
      assert e2.producer_id == 2
      assert e2.cip0203_payload == false
    end

    test "rejects missing files, insecure permissions, duplicate pool_ids, invalid pools.json, and conflicting config opts" do
      tmp = Path.join(System.tmp_dir!(), "tonic_mp_err_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(tmp) end)
      clock = %{max_kes_evolutions: 62}

      empty_dir = Path.join(tmp, "empty")
      File.mkdir_p!(empty_dir)
      assert {:error, {:no_pools_found, _}} = PoolDiscovery.discover(empty_dir)

      missing_dir = Path.join(tmp, "missing_file")
      p_miss = write_pool_material!(Path.join(missing_dir, "pool1"), 11, 21, 31)
      File.rm!(p_miss.ocert_path)
      assert {:error, {:missing_pool_file, "pool1", "opcert.cert", _}} = PoolDiscovery.discover(missing_dir)

      bad_mode_dir = Path.join(tmp, "bad_mode")
      write_pool_material!(Path.join(bad_mode_dir, "pool1"), 11, 21, 31, mode: 0o644)

      assert {:error, {:pool_credential_error, "pool1", {:insecure_key_permissions, _, "644"}}} =
               PoolDiscovery.load_all(bad_mode_dir, clock)

      dup_dir = Path.join(tmp, "dup_id")
      write_pool_material!(Path.join(dup_dir, "alpha"), 11, 21, 31)
      write_pool_material!(Path.join(dup_dir, "beta"), 11, 22, 32)
      assert {:error, {:duplicate_pool_id, "alpha", "beta", _}} = PoolDiscovery.load_all(dup_dir, clock)

      bad_json_dir = Path.join(tmp, "bad_json")
      write_pool_material!(Path.join(bad_json_dir, "pool1"), 11, 21, 31)
      File.write!(Path.join(bad_json_dir, "pools.json"), "{not-json")
      assert {:error, {:invalid_pools_config_json, _, _}} = PoolDiscovery.discover(bad_json_dir)

      File.write!(
        Path.join(bad_json_dir, "pools.json"),
        JSON.encode!(%{"pool1" => %{"producer_id" => "bad"}})
      )

      assert {:error, {:invalid_pool_override_field, _, "pool1", "producer_id", "bad"}} =
               PoolDiscovery.discover(bad_json_dir)

      File.rm!(Path.join(bad_json_dir, "pools.json"))
      gdir = Path.join(tmp, "genesis")

      write_multi_pool_genesis!(
        gdir,
        [write_pool_material!(Path.join(tmp, "gpool"), 11, 21, 31)],
        "2026-01-01T00:00:00Z"
      )

      assert {:error, :conflicting_pool_and_single_key_opts} =
               Config.load(
                 network: :devnet,
                 genesis_dir: gdir,
                 pools_dir: bad_json_dir,
                 kes_path: p_miss.kes_path,
                 vrf_path: p_miss.vrf_path,
                 ocert_path: p_miss.ocert_path
               )
    end
  end

  describe "Multi-pool runtime, isolation, reload, VotePool, and CLI" do
    test "3 pools forge independently into shared ChainDB, persist per-pool schedules, and report per-pool + min KES metrics" do
      tmp = Path.join(System.tmp_dir!(), "tonic_mp_3p_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(tmp) end)

      pools_dir = Path.join(tmp, "pools")
      gdir = Path.join(tmp, "genesis")
      data_dir = Path.join(tmp, "db")

      p1 = write_pool_material!(Path.join(pools_dir, "pool1"), 21, 31, 41, kes_period: 0)
      p2 = write_pool_material!(Path.join(pools_dir, "pool2"), 22, 32, 42, kes_period: 0)
      p3 = write_pool_material!(Path.join(pools_dir, "pool3"), 23, 33, 43, kes_period: 1)

      start_iso =
        DateTime.utc_now()
        |> DateTime.add(-65, :second)
        |> DateTime.truncate(:second)
        |> DateTime.to_iso8601()

      write_multi_pool_genesis!(gdir, [p1, p2, p3], start_iso,
        active_slots_coeff: 0.99,
        epoch_length: 120,
        slots_per_kes_period: 60
      )

      {:ok, cfg} =
        Config.load(
          network: :devnet,
          genesis_dir: gdir,
          data_dir: data_dir,
          pools_dir: pools_dir,
          metrics_port: 0
        )

      {:ok, sup} =
        TonicNode.start_link(
          config: cfg,
          pool_lock_dir: Path.join(tmp, "pool_locks"),
          print_leader_schedule: true,
          forge_opts: [
            max_forge_slot_age_ms: 60_000,
            poll_interval_ms: 15,
            sync_bin: "true",
            min_peers_to_forge: 0
          ]
        )

      on_exit(fn -> stop_sup(sup) end)
      pids = TonicNode.pids(sup)

      assert pids.forge_manager != nil
      assert map_size(pids.forge_schedulers) == 3

      assert wait_until(12_000, fn ->
               scheds = Manager.schedulers(pids.forge_manager)
               {:ok, tip} = ChainDB.tip(pids.chain_db)

               tip.block_no >= 2 and
                 Enum.all?([p1, p2, p3], fn pool ->
                   sched_file = Path.join([data_dir, "leader_schedules", "#{pool.pool_id_hex}.json"])

                   case Map.get(scheds, pool.pool_id) do
                     pid when is_pid(pid) ->
                       st = Scheduler.status(pid)

                       st.blocks_forged >= 1 and st.forging_halted_reason == nil and
                         File.regular?(sched_file)

                     _ ->
                       false
                   end
                 end)
             end)

      scheds = Manager.schedulers(pids.forge_manager)

      Enum.each([p1, p2, p3], fn pool ->
        st = Scheduler.status(Map.fetch!(scheds, pool.pool_id))
        assert st.blocks_forged >= 1
        assert st.blocks_failed == 0
        assert st.forging_halted_reason == nil
        sched_file = Path.join([data_dir, "leader_schedules", "#{pool.pool_id_hex}.json"])
        assert File.regular?(sched_file)
        decoded = sched_file |> File.read!() |> JSON.decode!()
        assert decoded["pool_id"] == pool.pool_id_hex
      end)

      {:ok, tip} = ChainDB.tip(pids.chain_db)
      assert tip.block_no >= 2

      prom = Metrics.prometheus_text(pids.metrics)
      assert prom =~ "tonic_forge_pool_blocks_forged_total{pool=\"pool1\",pool_id=\"#{p1.pool_id_hex}\"}"
      assert prom =~ "tonic_forge_pool_blocks_forged_total{pool=\"pool2\",pool_id=\"#{p2.pool_id_hex}\"}"
      assert prom =~ "tonic_forge_pool_blocks_forged_total{pool=\"pool3\",pool_id=\"#{p3.pool_id_hex}\"}"
      assert prom =~ "tonic_forge_pool_kes_remaining_periods{pool=\"pool1\",pool_id=\"#{p1.pool_id_hex}\"} 61"
      assert prom =~ "tonic_forge_pool_kes_remaining_periods{pool=\"pool3\",pool_id=\"#{p3.pool_id_hex}\"} 62"
      assert prom =~ "tonic_forge_kes_remaining_periods 61\n"
    end

    test "failure isolation: scheduler crash restarts one pool, lock loss halts one pool, duplicate external lock rejects boot" do
      tmp = Path.join(System.tmp_dir!(), "tonic_mp_iso_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(tmp) end)

      pools_dir = Path.join(tmp, "pools")
      gdir = Path.join(tmp, "genesis")
      data_dir = Path.join(tmp, "db1")
      data_dir2 = Path.join(tmp, "db2")

      p1 = write_pool_material!(Path.join(pools_dir, "pool1"), 24, 34, 44)
      p2 = write_pool_material!(Path.join(pools_dir, "pool2"), 25, 35, 45)
      p3 = write_pool_material!(Path.join(pools_dir, "pool3"), 26, 36, 46)

      start_iso =
        DateTime.utc_now()
        |> DateTime.add(-10, :second)
        |> DateTime.truncate(:second)
        |> DateTime.to_iso8601()

      write_multi_pool_genesis!(gdir, [p1, p2, p3], start_iso, active_slots_coeff: 0.99)

      {:ok, cfg} =
        Config.load(
          network: :devnet,
          genesis_dir: gdir,
          data_dir: data_dir,
          pools_dir: pools_dir,
          metrics_port: 0
        )

      {:ok, sup} =
        TonicNode.start_link(
          config: cfg,
          pool_lock_dir: Path.join(tmp, "pool_locks"),
          forge_opts: [
            max_forge_slot_age_ms: 60_000,
            poll_interval_ms: 20,
            sync_bin: "true",
            min_peers_to_forge: 0
          ]
        )

      on_exit(fn -> stop_sup(sup) end)
      pids = TonicNode.pids(sup)

      initial = Manager.schedulers(pids.forge_manager)
      pid1 = Map.fetch!(initial, p1.pool_id)
      pid2 = Map.fetch!(initial, p2.pool_id)
      pid3 = Map.fetch!(initial, p3.pool_id)

      Process.exit(pid2, :kill)

      assert wait_until(5_000, fn ->
               case Map.get(Manager.schedulers(pids.forge_manager), p2.pool_id) do
                 new_pid when is_pid(new_pid) and new_pid != pid2 -> Process.alive?(new_pid)
                 _ -> false
               end
             end)

      after_crash = Manager.schedulers(pids.forge_manager)
      assert Map.fetch!(after_crash, p1.pool_id) === pid1
      assert Map.fetch!(after_crash, p3.pool_id) === pid3
      refute Map.fetch!(after_crash, p2.pool_id) === pid2

      {:ok, cfg2} =
        Config.load(
          network: :devnet,
          genesis_dir: gdir,
          data_dir: data_dir2,
          pools_dir: pools_dir,
          metrics_port: 0
        )

      prev_trap = Process.flag(:trap_exit, true)

      boot_res =
        try do
          TonicNode.start_link(config: cfg2, pool_lock_dir: Path.join(tmp, "pool_locks"))
        after
          Process.flag(:trap_exit, prev_trap)
        end

      assert {:error,
              {:shutdown,
               {:failed_to_start_child, TonicNode.Supervisor.Peripherals,
                {:shutdown,
                 {:failed_to_start_child, TonicNode.Supervisor.Forge,
                  {:shutdown,
                   {:failed_to_start_child, TonicNode.Forge.Manager,
                    {:double_sign_pool_locked, _, _}}}}}}}} = boot_res

      guard_state = :sys.get_state(pids.double_sign_guard)
      pool1_port = Map.fetch!(guard_state.pool_locks, p1.pool_id)
      send(pids.double_sign_guard, {pool1_port, {:exit_status, 1}})

      assert wait_until(2_000, fn ->
               match?(
                 {:error, {:double_sign_guard_halted, {:pool_lock_lost, _}}},
                 DoubleSignGuard.reserve_slot(pids.double_sign_guard, p1.pool_id, 999_001, 999, 0)
               )
             end)

      assert :ok ==
               DoubleSignGuard.reserve_slot(pids.double_sign_guard, p2.pool_id, 999_002, 999, 0)
    end

    test "VotePool aggregates and removes multi-pool BLS keys cleanly" do
      tmp = Path.join(System.tmp_dir!(), "tonic_mp_vp_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(tmp) end)

      gdir = Path.join(tmp, "genesis")
      pools_dir = Path.join(tmp, "pools")
      p1 = write_pool_material!(Path.join(pools_dir, "pool1"), 27, 37, 47, bls_scalar: 111_222)
      p2 = write_pool_material!(Path.join(pools_dir, "pool2"), 28, 38, 48, bls_scalar: 333_444)

      write_multi_pool_genesis!(gdir, [p1, p2], "2026-01-01T00:00:00Z")
      {:ok, cfg} = Config.load(network: :devnet, genesis_dir: gdir, data_dir: Path.join(tmp, "db"))
      {:ok, db} = ChainDB.start_link(config: cfg)
      {:ok, vp} = VotePool.start_link(chain_db: db)

      :ok = VotePool.put_pool_bls_keys(vp, p1.pool_id, [%{skey: 111_222, vkey: <<1::768>>, vkey_compressed: <<1::384>>}])
      :ok = VotePool.put_pool_bls_keys(vp, p2.pool_id, [%{skey: 333_444, vkey: <<2::768>>, vkey_compressed: <<2::384>>}])

      st1 = :sys.get_state(vp)
      assert length(st1.bls_keys) == 2

      :ok = VotePool.delete_pool_bls_keys(vp, p1.pool_id)
      st2 = :sys.get_state(vp)
      assert length(st2.bls_keys) == 1
      assert hd(st2.bls_keys).vkey_compressed == <<2::384>>

      {_st, _pid, _mod, details} = :sys.get_status(vp)
      refute inspect(details) =~ "333444"
    end

    test "Manager.reload hot-adds pool3, reloads pool1 opcert, isolates pool2 error, and hot-removes disabled pool" do
      tmp = Path.join(System.tmp_dir!(), "tonic_mp_rel_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(tmp) end)

      pools_dir = Path.join(tmp, "pools")
      gdir = Path.join(tmp, "genesis")
      data_dir = Path.join(tmp, "db")

      p1 = write_pool_material!(Path.join(pools_dir, "pool1"), 51, 61, 71, ocert_seq: 1, bls_scalar: 10_001)
      p2 = write_pool_material!(Path.join(pools_dir, "pool2"), 52, 62, 72, ocert_seq: 2)

      p3_stage = Path.join(tmp, "stage_pool3")
      p3 = write_pool_material!(p3_stage, 53, 63, 73, bls_scalar: 10_003)

      start_iso =
        DateTime.utc_now()
        |> DateTime.add(-10, :second)
        |> DateTime.truncate(:second)
        |> DateTime.to_iso8601()

      write_multi_pool_genesis!(gdir, [p1, p2, p3], start_iso, active_slots_coeff: 0.99)

      {:ok, cfg} =
        Config.load(
          network: :devnet,
          genesis_dir: gdir,
          data_dir: data_dir,
          pools_dir: pools_dir,
          metrics_port: 0
        )

      {:ok, sup} =
        TonicNode.start_link(
          config: cfg,
          pool_lock_dir: Path.join(tmp, "pool_locks"),
          forge_opts: [
            max_forge_slot_age_ms: 60_000,
            poll_interval_ms: 25,
            sync_bin: "true",
            min_peers_to_forge: 0
          ]
        )

      on_exit(fn -> stop_sup(sup) end)
      pids = TonicNode.pids(sup)

      File.cp_r!(p3_stage, Path.join(pools_dir, "pool3"))
      Enum.each(["kes.skey", "vrf.skey", "opcert.cert", "bls.skey"], fn f ->
        File.chmod!(Path.join([pools_dir, "pool3", f]), 0o600)
      end)

      _ = write_pool_material!(Path.join(pools_dir, "pool1"), 51, 61, 81, ocert_seq: 2, bls_scalar: 10_001)
      _ = write_pool_material!(Path.join(pools_dir, "pool2"), 52, 62, 82, ocert_seq: 1)

      {:ok, rel1} = Manager.reload(pids.forge_manager)
      assert "pool3" in rel1.added
      assert "pool1" in rel1.reloaded
      assert Map.has_key?(rel1.errors, "pool2")

      scheds1 = Manager.schedulers(pids.forge_manager)
      assert map_size(scheds1) == 3
      assert Scheduler.status(Map.fetch!(scheds1, p1.pool_id)).ocert_seq_no == 2
      p2_pid = Map.fetch!(scheds1, p2.pool_id)
      assert Process.alive?(p2_pid)
      assert Scheduler.status(p2_pid).ocert_seq_no == 2

      guard_state1 = :sys.get_state(pids.double_sign_guard)
      assert Map.has_key?(guard_state1.pool_locks, p3.pool_id)

      File.write!(Path.join([pools_dir, "pool2", "kes.skey"]), "{corrupt-json")
      assert {:error, {:pool_credential_error, "pool2", _}} = Manager.reload(pids.forge_manager)
      assert Process.alive?(p2_pid)

      File.write!(
        Path.join(pools_dir, "pools.json"),
        JSON.encode!(%{"pool3" => %{"enabled" => false}})
      )

      _ = write_pool_material!(Path.join(pools_dir, "pool2"), 52, 62, 72, ocert_seq: 2)

      {:ok, rel2} = Manager.reload(pids.forge_manager)
      assert "pool3" in rel2.removed
      scheds2 = Manager.schedulers(pids.forge_manager)
      assert map_size(scheds2) == 2
      refute Map.has_key?(scheds2, p3.pool_id)

      guard_state2 = :sys.get_state(pids.double_sign_guard)
      refute Map.has_key?(guard_state2.pool_locks, p3.pool_id)
    end

    test "CLI.leader_schedule supports --pools-dir in text and --json formats" do
      tmp = Path.join(System.tmp_dir!(), "tonic_mp_cli_#{System.unique_integer([:positive])}")
      on_exit(fn -> File.rm_rf!(tmp) end)

      pools_dir = Path.join(tmp, "pools")
      gdir = Path.join(tmp, "genesis")
      data_dir = Path.join(tmp, "db")

      p1 = write_pool_material!(Path.join(pools_dir, "pool1"), 91, 92, 93)
      p2 = write_pool_material!(Path.join(pools_dir, "pool2"), 94, 95, 96)

      write_multi_pool_genesis!(gdir, [p1, p2], "2026-01-01T00:00:00Z", active_slots_coeff: 0.5)

      text_out =
        capture_io(fn ->
          CLI.leader_schedule(
            [
              "--network",
              "devnet",
              "--genesis-dir",
              gdir,
              "--database-path",
              data_dir,
              "--pools-dir",
              pools_dir,
              "--epoch",
              "0"
            ],
            []
          )
        end)

      assert text_out =~ "=== Pool: pool1 ==="
      assert text_out =~ "=== Pool: pool2 ==="
      assert text_out =~ p1.pool_id_hex
      assert text_out =~ p2.pool_id_hex
      refute File.dir?(Path.join(data_dir, "leader_schedules"))

      json_out =
        capture_io(fn ->
          CLI.leader_schedule(
            [
              "--network",
              "devnet",
              "--genesis-dir",
              gdir,
              "--database-path",
              data_dir,
              "--pools-dir",
              pools_dir,
              "--epoch",
              "0",
              "--json"
            ],
            []
          )
        end)

      parsed = JSON.decode!(String.trim(json_out))
      assert parsed["epoch"] == 0
      assert length(parsed["pools"]) == 2
      assert Enum.map(parsed["pools"], & &1["pool_name"]) == ["pool1", "pool2"]
      assert Enum.map(parsed["pools"], & &1["pool_id"]) == [p1.pool_id_hex, p2.pool_id_hex]
    end
  end

  describe "Live 2-pool Multi-BP against cardano-node 11.2.4" do
    @tag :cardano_node
    test "1 Tonic multi-pool BP serves blocks from both pool1 and pool2 adopted by cardano-node 11.2.4 relay" do
      node_bin = System.find_executable("cardano-node")
      cli_bin = System.find_executable("cardano-cli")
      assert node_bin != nil and cli_bin != nil

      config_dir =
        node_bin
        |> Path.dirname()
        |> Path.join("../share/cardano-node/preprod")
        |> Path.expand()

      rand = System.unique_integer([:positive])
      tmp_dir = Path.join(System.tmp_dir!(), "tonic-mp-cnode-#{rand}")
      genesis_dir = Path.join(tmp_dir, "genesis")
      pools_dir = Path.join(tmp_dir, "pools")
      tonic_db = Path.join(tmp_dir, "tonic_db")
      relay_db = Path.join(tmp_dir, "relay_db")
      relay_sock = "/tmp/tonic-mp-relay-#{rand}.sock"
      tonic_sock = "/tmp/tonic-mp-tonic-#{rand}.sock"
      relay_log = Path.join(tmp_dir, "relay.log")

      File.mkdir_p!(genesis_dir)
      File.mkdir_p!(tonic_db)
      File.mkdir_p!(relay_db)

      {:ok, procs} = Agent.start(fn -> %{} end)

      on_exit(fn ->
        stop_cnode(procs, :relay)
        if Process.alive?(procs), do: Agent.stop(procs)
        File.rm(relay_sock)
        File.rm(tonic_sock)
        File.rm_rf!(tmp_dir)
      end)

      start_iso =
        DateTime.utc_now()
        |> DateTime.add(3, :second)
        |> DateTime.truncate(:second)
        |> DateTime.to_iso8601()

      spec_path = Path.join(tmp_dir, "shelley.spec.json")
      write_shelley_spec!(spec_path)
      generate_genesis!(cli_bin, spec_path, start_iso, genesis_dir)

      for pool_name <- ["pool1", "pool2"] do
        src = Path.join([genesis_dir, "pools-keys", pool_name])
        dst = Path.join(pools_dir, pool_name)
        File.mkdir_p!(dst)

        for fname <- ["kes.skey", "vrf.skey", "opcert.cert"] do
          dst_file = Path.join(dst, fname)
          File.cp!(Path.join(src, fname), dst_file)
          File.chmod!(dst_file, 0o600)
        end
      end

      tonic_port = reserve_port!()
      relay_port = reserve_port!()
      cfg_path = Path.join(tmp_dir, "cnode-config.json")
      tonic_topo = Path.join(tmp_dir, "tonic-topology.json")
      relay_topo = Path.join(tmp_dir, "relay-topology.json")

      write_cnode_config!(config_dir, genesis_dir, cfg_path)
      write_topology!(relay_port, tonic_topo)
      write_topology!(tonic_port, relay_topo)

      {:ok, tonic_cfg} =
        Config.load(
          network: :devnet,
          genesis_dir: genesis_dir,
          topology_path: tonic_topo,
          data_dir: tonic_db,
          socket_path: tonic_sock,
          listen_port: tonic_port,
          metrics_port: 0,
          pools_dir: pools_dir,
          producer_id: 0
        )

      {:ok, sup} = TonicNode.start_link(config: tonic_cfg, pool_lock_dir: Path.join(tmp_dir, "pool_locks"))
      on_exit(fn -> stop_sup(sup) end)
      pids = TonicNode.pids(sup)

      start_cnode!(
        procs,
        :relay,
        node_bin,
        cfg_path,
        relay_topo,
        relay_db,
        relay_sock,
        relay_port,
        relay_log
      )

      scheds = Manager.schedulers(pids.forge_manager)
      assert map_size(scheds) == 2

      assert wait_until(45_000, fn ->
               all_forged =
                 Enum.all?(Map.values(scheds), fn pid ->
                   st = Scheduler.status(pid)
                   st.blocks_forged >= 1 and st.blocks_failed == 0
                 end)

               prom = Metrics.prometheus_text(pids.metrics)

               all_adopted =
                 Enum.all?(Map.keys(scheds), fn pool_id ->
                   hex = Base.encode16(pool_id, case: :lower)

                   case Regex.run(~r/tonic_forge_pool_blocks_adopted_total\{[^}]*pool_id="#{hex}"\} (\d+)/, prom) do
                     [_, count] -> String.to_integer(count) >= 1
                     _ -> false
                   end
                 end)

               {:ok, tip} = ChainDB.tip(pids.chain_db)
               all_forged and all_adopted and tip.block_no >= 2
             end)

      {:ok, tonic_tip} = ChainDB.tip(pids.chain_db)
      assert tonic_tip.block_no >= 2

      assert wait_until(30_000, fn ->
               File.exists?(relay_sock) and (query_tip_bno(cli_bin, relay_sock) || -1) >= tonic_tip.block_no
             end)
    end
  end

  defp reserve_port! do
    {:ok, sock} = :gen_tcp.listen(0, [:binary, {:ip, {127, 0, 0, 1}}, {:reuseaddr, true}])
    {:ok, port} = :inet.port(sock)
    :gen_tcp.close(sock)
    port
  end

  defp write_shelley_spec!(path) do
    spec = %{
      "activeSlotsCoeff" => 0.5,
      "epochLength" => 240,
      "genDelegs" => %{},
      "initialFunds" => %{},
      "maxKESEvolutions" => 62,
      "maxLovelaceSupply" => 1_000_000_000_000,
      "networkId" => "Testnet",
      "networkMagic" => 42,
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
        "protocolVersion" => %{"major" => 10, "minor" => 0},
        "rho" => 0.003,
        "tau" => 0.2
      },
      "securityParam" => 24,
      "slotLength" => 0.4,
      "slotsPerKESPeriod" => 60,
      "staking" => %{"pools" => %{}, "stake" => %{}},
      "systemStart" => "2026-01-01T00:00:00Z",
      "updateQuorum" => 1
    }

    File.write!(path, JSON.encode!(spec))
  end

  defp generate_genesis!(cli_bin, spec_path, start_iso, genesis_dir) do
    args = [
      "conway",
      "genesis",
      "create-testnet-data",
      "--spec-shelley",
      spec_path,
      "--genesis-keys",
      "1",
      "--utxo-keys",
      "2",
      "--pools",
      "2",
      "--stake-delegators",
      "2",
      "--total-supply",
      "1000000000000",
      "--delegated-supply",
      "500000000000",
      "--testnet-magic",
      "42",
      "--start-time",
      start_iso,
      "--out-dir",
      genesis_dir
    ]

    {out, 0} = System.cmd(cli_bin, args, stderr_to_stdout: true)
    out
  end

  defp write_cnode_config!(config_dir, genesis_dir, out_path) do
    base = config_dir |> Path.join("config.json") |> File.read!() |> JSON.decode!()
    cfg = Config.devnet_cnode_config(base, genesis_dir, include_peer_targets?: false)
    File.write!(out_path, JSON.encode!(cfg))
  end

  defp write_topology!(peer_port, out_path) do
    topo = %{
      "bootstrapPeers" => [],
      "localRoots" => [
        %{
          "accessPoints" => [%{"address" => "127.0.0.1", "port" => peer_port}],
          "advertise" => false,
          "trustable" => true,
          "valency" => 1
        }
      ],
      "publicRoots" => [],
      "useLedgerAfterSlot" => -1
    }

    File.write!(out_path, JSON.encode!(topo))
  end

  defp start_cnode!(procs, key, node_bin, cfg_path, topo_path, db_dir, sock_path, port_num, log_path) do
    sh_bin = System.find_executable("sh")

    cmd =
      "exec \"#{node_bin}\" run" <>
        " --config \"#{cfg_path}\"" <>
        " --topology \"#{topo_path}\"" <>
        " --database-path \"#{db_dir}\"" <>
        " --socket-path \"#{sock_path}\"" <>
        " --host-addr 127.0.0.1" <>
        " --port #{port_num}" <>
        " >\"#{log_path}\" 2>&1"

    port = Port.open({:spawn_executable, sh_bin}, [:binary, :exit_status, args: ["-c", cmd]])
    {:os_pid, os_pid} = Port.info(port, :os_pid)
    Agent.update(procs, &Map.put(&1, key, {port, os_pid}))
    :ok
  end

  defp stop_cnode(procs, key) do
    entry =
      if Process.alive?(procs) do
        Agent.get_and_update(procs, &Map.pop(&1, key))
      else
        nil
      end

    case entry do
      {port, os_pid} ->
        _ = System.cmd("kill", ["-TERM", Integer.to_string(os_pid)], stderr_to_stdout: true)
        wait_pid_gone(os_pid, 3_000)

        case System.cmd("kill", ["-0", Integer.to_string(os_pid)], stderr_to_stdout: true) do
          {_, 0} ->
            _ = System.cmd("kill", ["-KILL", Integer.to_string(os_pid)], stderr_to_stdout: true)
            wait_pid_gone(os_pid, 1_000)

          _ ->
            :ok
        end

        try do
          Port.close(port)
        catch
          _, _ -> :ok
        end

      nil ->
        :ok
    end
  end

  defp wait_pid_gone(os_pid, timeout_ms) do
    wait_until(timeout_ms, fn ->
      case System.cmd("kill", ["-0", Integer.to_string(os_pid)], stderr_to_stdout: true) do
        {_, 0} -> false
        _ -> true
      end
    end)
  end

  defp query_tip_bno(cli_bin, sock_path) do
    case System.cmd(
           cli_bin,
           ["query", "tip", "--testnet-magic", "42", "--socket-path", sock_path],
           stderr_to_stdout: true
         ) do
      {out, 0} ->
        case JSON.decode(out) do
          {:ok, %{"block" => b}} when is_integer(b) -> b
          _ -> nil
        end

      _ ->
        nil
    end
  end
end
