defmodule TonicNode.Forge.SchedulerTest do
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Consensus.Praos.HeaderValidator
  alias TonicNode.{ChainDB, Config, DevnetGenesis, Metrics}
  alias TonicNode.Forge.{Credentials, Scheduler}
  alias TonicNode.TestChainHelper

  defp write_devnet_fixture(dir, system_start_iso) do
    File.mkdir_p!(dir)

    cold_seed = :binary.copy(<<31>>, 32)
    vrf_seed = :binary.copy(<<32>>, 32)
    kes_seed = :binary.copy(<<33>>, 32)
    utxo_seed = :binary.copy(<<34>>, 32)
    stake_seed = :binary.copy(<<35>>, 32)

    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)
    pool_id = Crypto.blake2b_224(cold_vk)
    {:ok, {vrf_vk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    vrf_hash = Crypto.blake2b_256(vrf_vk)
    {:ok, {kes_sk_612, hot_vk}} = Crypto.kes_keygen(kes_seed)
    <<kes_sk_608::binary-size(608), _::binary-size(4)>> = kes_sk_612

    {:ok, ocert_sig} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk, 0, 0))

    {:ok, utxo_vk} = Crypto.ed25519_derive_public(utxo_seed)
    {:ok, stake_vk} = Crypto.ed25519_derive_public(stake_seed)
    pay_kh = Crypto.blake2b_224(utxo_vk)
    stake_kh = Crypto.blake2b_224(stake_vk)
    base_addr = <<0::4, 0::4, pay_kh::binary-size(28), stake_kh::binary-size(28)>>
    reward_kh = stake_kh

    shelley = %{
      "systemStart" => system_start_iso,
      "epochLength" => 20,
      "slotLength" => 1,
      "activeSlotsCoeff" => 0.5,
      "securityParam" => 2,
      "networkMagic" => 42,
      "networkId" => "Testnet",
      "slotsPerKESPeriod" => 10,
      "maxKESEvolutions" => 62,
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
        "initialFunds" => %{
          "data" => %{
            Base.encode16(base_addr, case: :lower) => 500_000_000_000
          }
        },
        "stakeCredentials" => %{
          "data" => %{
            Base.encode16(stake_kh, case: :lower) => Base.encode16(pool_id, case: :lower)
          }
        },
        "stakePools" => %{
          "data" => %{
            Base.encode16(pool_id, case: :lower) => %{
              "poolId" => Base.encode16(pool_id, case: :lower),
              "vrf" => Base.encode16(vrf_hash, case: :lower),
              "pledge" => 0,
              "cost" => 0,
              "margin" => 0,
              "owners" => [],
              "relays" => [],
              "metadata" => nil,
              "accountAddress" => %{
                "network" => "Testnet",
                "credential" => %{"keyHash" => Base.encode16(reward_kh, case: :lower)}
              }
            }
          }
        }
      }
    }

    File.write!(Path.join(dir, "shelley-genesis.json"), JSON.encode!(shelley))

    kes_path = Path.join(dir, "kes.skey")
    vrf_path = Path.join(dir, "vrf.skey")
    ocert_path = Path.join(dir, "opcert.cert")

    File.write!(
      kes_path,
      JSON.encode!(%{
        "type" => "KesSigningKey_ed25519_kes_2^6",
        "cborHex" => Base.encode16(Cbor.encode({:bytes, kes_sk_608}), case: :lower)
      })
    )

    File.write!(
      vrf_path,
      JSON.encode!(%{
        "type" => "VrfSigningKey_PraosVRF",
        "cborHex" => Base.encode16(Cbor.encode({:bytes, vrf_sk}), case: :lower)
      })
    )

    File.write!(
      ocert_path,
      JSON.encode!(%{
        "type" => "NodeOperationalCertificate",
        "cborHex" =>
          Base.encode16(
            Cbor.encode(
              {:array,
               [
                 Codec.Conway.Block.encode_operational_cert({hot_vk, 0, 0, ocert_sig}),
                 {:bytes, cold_vk}
               ]}
            ),
            case: :lower
          )
      })
    )

    File.chmod!(kes_path, 0o600)
    File.chmod!(vrf_path, 0o600)
    File.chmod!(ocert_path, 0o600)

    %{
      kes_path: kes_path,
      vrf_path: vrf_path,
      ocert_path: ocert_path,
      utxo_seed: utxo_seed,
      base_addr: base_addr,
      init_tx_in: {Crypto.blake2b_256(base_addr), 0},
      pool_id: pool_id
    }
  end

  test "Config and Supervisor block public networks and non-allowlisted magics from forging" do
    tmp = Path.join(System.tmp_dir!(), "tonic_guard_neg_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)
    File.mkdir_p!(tmp)

    for net <- [:preview, :preprod, :sanchonet] do
      assert {:error, {:public_network_forging_forbidden, _}} =
               Config.load(
                 network: net,
                 kes_path: "/tmp/kes.skey",
                 vrf_path: "/tmp/vrf.skey",
                 ocert_path: "/tmp/opcert.cert",
                 allow_public_testnet_forge: true
               )
    end

    assert {:error, :mainnet_forging_forbidden} =
             Config.load(
               network: :mainnet,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert",
               allow_public_testnet_forge: true
             )

    for magic <- [1, 2, 4] do
      gdir = Path.join(tmp, "gen_#{magic}")
      File.mkdir_p!(gdir)

      File.write!(
        Path.join(gdir, "shelley-genesis.json"),
        JSON.encode!(%{
          "networkMagic" => magic,
          "networkId" => "Testnet",
          "systemStart" => "2026-01-01T00:00:00Z"
        })
      )

      assert {:error, {:public_network_forging_forbidden, ^magic}} =
               Config.load(
                 network: :devnet,
                 genesis_dir: gdir,
                 kes_path: "/tmp/kes.skey",
                 vrf_path: "/tmp/vrf.skey",
                 ocert_path: "/tmp/opcert.cert"
               )

      assert {:error, {:public_network_forging_forbidden, ^magic}} =
               Config.load(
                 genesis_dir: gdir,
                 kes_path: "/tmp/kes.skey",
                 vrf_path: "/tmp/vrf.skey",
                 ocert_path: "/tmp/opcert.cert"
               )
    end

    gdir_other = Path.join(tmp, "gen_99")
    File.mkdir_p!(gdir_other)

    File.write!(
      Path.join(gdir_other, "shelley-genesis.json"),
      JSON.encode!(%{
        "networkMagic" => 99,
        "networkId" => "Testnet",
        "systemStart" => "2026-01-01T00:00:00Z"
      })
    )

    assert {:ok, cfg_other} =
             Config.load(
               network: :devnet,
               genesis_dir: gdir_other,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    assert cfg_other.network == :devnet
    assert cfg_other.network_magic == 99

    gdir_main = Path.join(tmp, "gen_main")
    File.mkdir_p!(gdir_main)

    File.write!(
      Path.join(gdir_main, "shelley-genesis.json"),
      JSON.encode!(%{
        "networkMagic" => 764_824_073,
        "networkId" => "Mainnet",
        "systemStart" => "2026-01-01T00:00:00Z"
      })
    )

    assert {:error, :mainnet_forging_forbidden} =
             TonicNode.start_link(
               network: :devnet,
               genesis_dir: gdir_main,
               kes_path: "/tmp/kes.skey",
               vrf_path: "/tmp/vrf.skey",
               ocert_path: "/tmp/opcert.cert"
             )

    {:ok, preprod_cfg} = Config.load(network: :preprod, data_dir: Path.join(tmp, "preprod_db"))

    assert {:error, {:public_network_forging_forbidden, 1}} =
             TonicNode.start_link(config: preprod_cfg, credentials: :fake_creds)

    assert {:error, {:public_network_forging_forbidden, 1}} =
             TonicNode.start_link(
               network: :preprod,
               data_dir: Path.join(tmp, "preprod_db2"),
               credentials: :fake_creds
             )

    Process.flag(:trap_exit, true)

    assert {:error, {:public_network_forging_forbidden, 1}} =
             Scheduler.start_link(
               clock: Consensus.SlotClock.preprod(),
               guard: self(),
               chain_db: self(),
               credentials: :fake_creds
             )
  end

  test "forges across KES period evolution with mempool tx and refuses double sign on restart" do
    tmp = Path.join(System.tmp_dir!(), "tonic_sched_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)

    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")

    start_iso = "2026-01-01T00:00:00Z"

    fix = write_devnet_fixture(genesis_dir, start_iso)
    {:ok, gen} = DevnetGenesis.load(genesis_dir)
    assert map_size(gen.utxos) == 1
    assert Map.has_key?(gen.ledger_state.pools, fix.pool_id)

    sup_opts = [
      network: :devnet,
      genesis_dir: genesis_dir,
      data_dir: data_dir,
      kes_path: fix.kes_path,
      vrf_path: fix.vrf_path,
      ocert_path: fix.ocert_path,
      pool_lock_dir: Path.join(tmp, "pool_locks"),
      producer_id: 66,
      auto_tick: false
    ]

    assert {:error, {:invalid_cip0203_id, 420}} = Config.load(producer_id: 420)

    {:ok, sup} = TonicNode.start_link(sup_opts)
    pids = TonicNode.pids(sup)
    assert is_pid(pids.double_sign_guard)
    assert is_pid(pids.forge_scheduler)

    {_pk2, _pkh2, recv_addr} = TestChainHelper.key_addr(:binary.copy(<<88>>, 32), 0)

    {tx_id, raw_tx, _, _} =
      TestChainHelper.build_signed_tx(
        [fix.init_tx_in],
        [{recv_addr, 10_000_000}, {fix.base_addr, 499_989_500_000}],
        500_000,
        [fix.utxo_seed]
      )

    assert {:ok, _summary} = Mempool.add_tx(pids.mempool, raw_tx)

    first_forged =
      Enum.find_value(0..20, fn s ->
        case Scheduler.check_slot(pids.forge_scheduler, s) do
          {:ok, {:forged, built}} -> built
          _ -> nil
        end
      end)

    assert first_forged != nil
    assert tx_id in first_forged.tx_ids

    later_forged =
      Enum.find_value(21..60, fn s ->
        case Scheduler.check_slot(pids.forge_scheduler, s) do
          {:ok, {:forged, built}} -> built
          _ -> nil
        end
      end)

    assert later_forged != nil
    assert later_forged.block_no >= 1

    st = Scheduler.status(pids.forge_scheduler)
    assert st.blocks_forged >= 2
    assert st.kes_period >= 2
    assert st.producer_id == 66
    assert st.header_minor_version == 66

    {:ok, tip} = ChainDB.tip(pids.chain_db)
    assert tip.block_no == later_forged.block_no
    assert tip.point == {later_forged.slot, later_forged.header_hash}

    m_snap = Metrics.snapshot(pids.metrics)
    assert m_snap.tonic_forge_blocks_forged_total >= 2
    assert m_snap.tonic_forge_blocks_adopted_total >= 2
    assert m_snap.tonic_forge_kes_period >= 2

    Supervisor.stop(sup)

    {:ok, creds} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: 62
      )

    assert is_struct(creds, Credentials)

    {:ok, sup2} = TonicNode.start_link(sup_opts)
    pids2 = TonicNode.pids(sup2)

    assert {:ok, {:skipped, {:slot_not_ahead_of_tip, _, _}}} =
             Scheduler.check_slot(pids2.forge_scheduler, later_forged.slot)

    assert {:error, {:double_sign_prevented, :slot_not_strictly_increasing, _, _}} =
             TonicNode.Forge.DoubleSignGuard.reserve_slot(
               pids2.double_sign_guard,
               fix.pool_id,
               later_forged.slot,
               later_forged.block_no + 1,
               0
             )

    Supervisor.stop(sup2)

    rollback_dir = Path.join(tmp, "db_rollback")
    File.mkdir_p!(rollback_dir)
    File.cp!(Path.join(data_dir, "forged_slots.dat"), Path.join(rollback_dir, "forged_slots.dat"))

    {:ok, sup3} = TonicNode.start_link(Keyword.put(sup_opts, :data_dir, rollback_dir))
    pids3 = TonicNode.pids(sup3)

    rollback_refusal =
      Enum.find_value(0..later_forged.slot, fn s ->
        case Scheduler.check_slot(pids3.forge_scheduler, s) do
          {:ok,
           {:skipped, {:double_sign_prevented, :slot_not_strictly_increasing, _, _}} = skipped} ->
            skipped

          _ ->
            nil
        end
      end)

    assert {:skipped, {:double_sign_prevented, :slot_not_strictly_increasing, _, _}} =
             rollback_refusal

    snap3 = Metrics.snapshot(pids3.metrics)
    assert snap3.tonic_forge_double_sign_prevented_total >= 1

    {:ok, {kes_sk_1, hot_vk_1}} = Crypto.kes_keygen(:binary.copy(<<44>>, 32))
    <<kes_sk_1_608::binary-size(608), _::binary-size(4)>> = kes_sk_1
    cold_seed = :binary.copy(<<31>>, 32)
    {:ok, cold_vk} = Crypto.ed25519_derive_public(cold_seed)

    {:ok, ocert_sig_1} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk_1, 1, 0))

    File.write!(
      fix.kes_path,
      JSON.encode!(%{
        "type" => "KesSigningKey_ed25519_kes_2^6",
        "description" => "KES",
        "cborHex" => Cbor.encode({:bytes, kes_sk_1_608}) |> Base.encode16(case: :lower)
      })
    )

    File.write!(
      fix.ocert_path,
      JSON.encode!(%{
        "type" => "NodeOperationalCertificate",
        "description" => "OCert",
        "cborHex" =>
          {:array,
           [
             Codec.Conway.Block.encode_operational_cert({hot_vk_1, 1, 0, ocert_sig_1}),
             {:bytes, cold_vk}
           ]}
          |> Cbor.encode()
          |> Base.encode16(case: :lower)
      })
    )

    assert :ok == Scheduler.reload_credentials(pids3.forge_scheduler)

    {:ok, ocert_sig_reg} =
      Crypto.ed25519_sign(cold_seed, HeaderValidator.ocert_signable(hot_vk_1, 0, 0))

    File.write!(
      fix.ocert_path,
      JSON.encode!(%{
        "type" => "NodeOperationalCertificate",
        "description" => "OCert",
        "cborHex" =>
          {:array,
           [
             Codec.Conway.Block.encode_operational_cert({hot_vk_1, 0, 0, ocert_sig_reg}),
             {:bytes, cold_vk}
           ]}
          |> Cbor.encode()
          |> Base.encode16(case: :lower)
      })
    )

    assert {:error, :ocert_seq_regressed} = Scheduler.reload_credentials(pids3.forge_scheduler)

    other_cold = :binary.copy(<<55>>, 32)
    {:ok, other_cold_vk} = Crypto.ed25519_derive_public(other_cold)

    {:ok, ocert_sig_other} =
      Crypto.ed25519_sign(other_cold, HeaderValidator.ocert_signable(hot_vk_1, 2, 0))

    File.write!(
      fix.ocert_path,
      JSON.encode!(%{
        "type" => "NodeOperationalCertificate",
        "description" => "OCert",
        "cborHex" =>
          {:array,
           [
             Codec.Conway.Block.encode_operational_cert({hot_vk_1, 2, 0, ocert_sig_other}),
             {:bytes, other_cold_vk}
           ]}
          |> Cbor.encode()
          |> Base.encode16(case: :lower)
      })
    )

    assert {:error, :credential_identity_mismatch} =
             Scheduler.reload_credentials(pids3.forge_scheduler)

    Supervisor.stop(sup3)
  end

  test "forging snapshot preserves base-tip txs, blocks future peer UTxOs, and exports ST-4 metrics" do
    tmp = Path.join(System.tmp_dir!(), "tonic_sched_atomic_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)
    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")

    start_iso = "2026-01-01T00:00:00Z"
    fix = write_devnet_fixture(genesis_dir, start_iso)

    sup_opts = [
      network: :devnet,
      genesis_dir: genesis_dir,
      data_dir: data_dir,
      kes_path: fix.kes_path,
      vrf_path: fix.vrf_path,
      ocert_path: fix.ocert_path,
      pool_lock_dir: Path.join(tmp, "pool_locks"),
      producer_id: 66,
      auto_tick: false
    ]

    {:ok, sup} = TonicNode.start_link(sup_opts)
    pids = TonicNode.pids(sup)

    {_pk2, _pkh2, recv_addr} = TestChainHelper.key_addr(:binary.copy(<<88>>, 32), 0)
    {_pk3, _pkh3, recv_addr2} = TestChainHelper.key_addr(:binary.copy(<<77>>, 32), 0)

    {tx_x_id, tx_x_raw, _, _} =
      TestChainHelper.build_signed_tx(
        [fix.init_tx_in],
        [{recv_addr, 10_000_000}, {fix.base_addr, 499_989_500_000}],
        500_000,
        [fix.utxo_seed]
      )

    {tx_p_id, tx_p_raw, _, _} =
      TestChainHelper.build_signed_tx(
        [fix.init_tx_in],
        [{recv_addr2, 15_000_000}, {fix.base_addr, 499_984_500_000}],
        500_000,
        [fix.utxo_seed]
      )

    assert {:ok, _} = Mempool.add_tx(pids.mempool, tx_x_raw)

    base_slot = 0

    {:ok, base_ctx, snap_handle, pinned_lookup} =
      ChainDB.forging_snapshot(pids.chain_db, base_slot)

    {peer_slot, peer_built} =
      Enum.find_value(0..20, fn s ->
        creds_p =
          Credentials.load(
            kes_path: fix.kes_path,
            vrf_path: fix.vrf_path,
            ocert_path: fix.ocert_path,
            max_kes_evolutions: base_ctx.clock.max_kes_evolutions
          )
          |> elem(1)

        case Consensus.check_leader(
               creds_p.vrf_skey,
               s,
               base_ctx.praos_state.epoch_nonce,
               {500_000_000_000, 500_000_000_000},
               base_ctx.clock.active_slot_coeff
             ) do
          {:ok, :leader, vrf_res} ->
            {:ok, b, _} =
              TonicNode.Forge.BlockBuilder.build_block(%{
                credentials: creds_p,
                slot: s,
                tip: base_ctx.tip,
                vrf_result: vrf_res,
                raw_praos_state: base_ctx.raw_praos_state,
                ledger_state: base_ctx.ledger_state,
                pool_distrs: base_ctx.pool_distrs,
                clock: base_ctx.clock,
                era_history: base_ctx.era_history,
                network_id: base_ctx.network_id,
                utxo_lookup: pinned_lookup,
                mempool_entries: [%{raw_tx: tx_p_raw}],
                producer_id: 0
              })

            {s, b}

          _ ->
            nil
        end
      end)

    assert {:ok, :adopted, _} =
             ChainDB.add_block(pids.chain_db, peer_built.raw_wrapped, validate_header: true)

    wait_until(1_000, fn -> not Mempool.has_tx?(pids.mempool, tx_x_id) end)
    refute Mempool.has_tx?(pids.mempool, tx_x_id)

    {tx_y_id, tx_y_raw, _, _} =
      TestChainHelper.build_signed_tx(
        [{tx_p_id, 0}],
        [{fix.base_addr, 14_500_000}],
        500_000,
        [:binary.copy(<<77>>, 32)]
      )

    assert {:ok, _} = Mempool.add_tx(pids.mempool, tx_y_raw)

    entries_for_t = Mempool.entries_for_base(pids.mempool, base_ctx.tip)
    entry_ids = Enum.map(entries_for_t, & &1.tx_id)
    assert tx_x_id in entry_ids
    assert tx_y_id in entry_ids
    assert :not_found == pinned_lookup.({tx_p_id, 0})

    creds_live =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: base_ctx.clock.max_kes_evolutions
      )
      |> elem(1)

    {:ok, :leader, vrf_t} =
      Consensus.check_leader(
        creds_live.vrf_skey,
        peer_slot,
        base_ctx.praos_state.epoch_nonce,
        {500_000_000_000, 500_000_000_000},
        base_ctx.clock.active_slot_coeff
      )

    assert {:ok, competing, _} =
             TonicNode.Forge.BlockBuilder.build_block(%{
               credentials: creds_live,
               slot: peer_slot,
               tip: base_ctx.tip,
               vrf_result: vrf_t,
               raw_praos_state: base_ctx.raw_praos_state,
               ledger_state: base_ctx.ledger_state,
               pool_distrs: base_ctx.pool_distrs,
               clock: base_ctx.clock,
               era_history: base_ctx.era_history,
               network_id: base_ctx.network_id,
               utxo_lookup: pinned_lookup,
               mempool_entries: entries_for_t,
               producer_id: 66
             })

    ChainDB.release_forging_snapshot(pids.chain_db, snap_handle)

    assert tx_x_id in competing.tx_ids
    refute tx_y_id in competing.tx_ids
    assert Mempool.has_tx?(pids.mempool, tx_y_id)

    Metrics.observe_forge_latency(pids.metrics, 4)
    Metrics.inc_counter(pids.metrics, :tonic_mempool_rejected_total, 1)
    Metrics.inc_counter(pids.metrics, :tonic_txsub_dropped_total, 1)

    prom = Metrics.prometheus_text(pids.metrics)
    assert prom =~ "tonic_forge_latency_ms_p90 4"
    assert prom =~ "tonic_forge_latency_ms_bucket{le=\"5\"} 1"
    assert prom =~ "tonic_mempool_rejected_total 1"
    assert prom =~ "tonic_txsub_dropped_total 1"

    Supervisor.stop(sup)
  end

  test "predecessor forging builds non-empty block on sibling slot, logs kept_fork details, and reuses prevalidated state" do
    tmp = Path.join(System.tmp_dir!(), "tonic_sched_pred_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)
    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")

    start_iso = "2026-01-01T00:00:00Z"
    fix = write_devnet_fixture(genesis_dir, start_iso)

    sup_opts = [
      network: :devnet,
      genesis_dir: genesis_dir,
      data_dir: data_dir,
      kes_path: fix.kes_path,
      vrf_path: fix.vrf_path,
      ocert_path: fix.ocert_path,
      pool_lock_dir: Path.join(tmp, "pool_locks"),
      producer_id: 66,
      auto_tick: false
    ]

    {:ok, sup} = TonicNode.start_link(sup_opts)
    pids = TonicNode.pids(sup)

    {_pk2, _pkh2, recv_addr} = TestChainHelper.key_addr(:binary.copy(<<88>>, 32), 0)

    {tx_x_id, tx_x_raw, _, _} =
      TestChainHelper.build_signed_tx(
        [fix.init_tx_in],
        [{recv_addr, 10_000_000}, {fix.base_addr, 499_989_500_000}],
        500_000,
        [fix.utxo_seed]
      )

    assert {:ok, _} = Mempool.add_tx(pids.mempool, tx_x_raw)

    {:ok, base_ctx, snap_handle, pinned_lookup} = ChainDB.forging_snapshot(pids.chain_db, 0)

    {:ok, creds_p} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: base_ctx.clock.max_kes_evolutions
      )

    {sibling_slot, sibling_built} =
      Enum.find_value(0..20, fn s ->
        case Consensus.check_leader(
               creds_p.vrf_skey,
               s,
               base_ctx.praos_state.epoch_nonce,
               {500_000_000_000, 500_000_000_000},
               base_ctx.clock.active_slot_coeff
             ) do
          {:ok, :leader, vrf_res} ->
            {:ok, b, _} =
              TonicNode.Forge.BlockBuilder.build_block(%{
                credentials: creds_p,
                slot: s,
                tip: base_ctx.tip,
                vrf_result: vrf_res,
                raw_praos_state: base_ctx.raw_praos_state,
                ledger_state: base_ctx.ledger_state,
                pool_distrs: base_ctx.pool_distrs,
                clock: base_ctx.clock,
                era_history: base_ctx.era_history,
                network_id: base_ctx.network_id,
                utxo_lookup: pinned_lookup,
                mempool_entries: [],
                producer_id: 0
              })

            {s, b}

          _ ->
            nil
        end
      end)

    ChainDB.release_forging_snapshot(pids.chain_db, snap_handle)

    assert {:ok, :adopted, tip_after_sibling} =
             ChainDB.add_block(pids.chain_db, sibling_built.raw_wrapped, validate_header: true)

    assert tip_after_sibling.slot == sibling_slot

    wait_until(1_000, fn -> :sys.get_state(pids.mempool).tip != :origin end)
    _ = :sys.get_state(pids.forge_scheduler)

    log_output =
      capture_log(fn ->
        assert {:ok, {:forged, built}} = Scheduler.check_slot(pids.forge_scheduler, sibling_slot)
        assert built.slot == sibling_slot
        assert built.block_no == 0
        assert tx_x_id in built.tx_ids
        assert built.prevalidated.base_tip == :origin
        send(self(), {:built_tx_check, built})
      end)

    assert_receive {:built_tx_check, _built}
    assert log_output =~ "\"event\":\"forged_block_not_tip\""
    assert log_output =~ "\"status\":\"kept_fork\""
    assert log_output =~ "\"tx_count\":1"
    assert log_output =~ "\"mempool_txs_at_forge\":1"
    assert log_output =~ "\"base_tip\":\"origin\""
    assert log_output =~ "\"latency_ms\":"

    assert {:ok, :not_found} != {:ok, ChainDB.get_utxo(pids.chain_db, fix.init_tx_in)}

    later_forged =
      Enum.find_value((sibling_slot + 1)..(sibling_slot + 30), fn s ->
        case Scheduler.check_slot(pids.forge_scheduler, s) do
          {:ok, {:forged, built}} -> built
          _ -> nil
        end
      end)

    assert later_forged != nil
    assert tx_x_id in later_forged.tx_ids
    ls = ChainDB.ledger_state(pids.chain_db)
    assert ls.blocks_cur[fix.pool_id] == 2
    assert {:ok, %{value: %{coin: 10_000_000}}} = ChainDB.get_utxo(pids.chain_db, {tx_x_id, 0})

    Supervisor.stop(sup)
  end

  test "preview Stage-2 opt-in unlocks only network :preview and prints leader schedule" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_sched_preview_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp) end)

    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")
    fix = write_devnet_fixture(genesis_dir, "2026-01-01T00:00:00Z")

    for net <- [:preprod, :sanchonet] do
      assert {:error, {:public_network_forging_forbidden, _}} =
               Config.load(
                 network: net,
                 kes_path: fix.kes_path,
                 vrf_path: fix.vrf_path,
                 ocert_path: fix.ocert_path,
                 allow_preview_forging: true
               )
    end

    assert {:error, :mainnet_forging_forbidden} =
             Config.load(
               network: :mainnet,
               kes_path: fix.kes_path,
               vrf_path: fix.vrf_path,
               ocert_path: fix.ocert_path,
               allow_preview_forging: true
             )

    assert {:error, {:public_network_forging_forbidden, 2}} =
             Config.load(
               network: :preview,
               kes_path: fix.kes_path,
               vrf_path: fix.vrf_path,
               ocert_path: fix.ocert_path
             )

    assert {:ok, preview_cfg} =
             Config.load(
               network: :preview,
               kes_path: fix.kes_path,
               vrf_path: fix.vrf_path,
               ocert_path: fix.ocert_path,
               producer_id: 66,
               cip0203_payload: true,
               allow_preview_forging: true
             )

    assert preview_cfg.network == :preview
    assert preview_cfg.network_magic == 2

    assert {:ok, expected_minor} =
             TonicNode.Forge.Cip0203.resolve_header_minor(producer_id: 66, cip0203_payload: true)

    assert preview_cfg.header_minor_version == expected_minor
    assert preview_cfg.allow_preview_forging == true

    sup_opts = [
      network: :devnet,
      genesis_dir: genesis_dir,
      data_dir: data_dir,
      kes_path: fix.kes_path,
      vrf_path: fix.vrf_path,
      ocert_path: fix.ocert_path,
      pool_lock_dir: Path.join(tmp, "pool_locks"),
      producer_id: 66,
      cip0203_payload: true,
      auto_tick: false,
      print_leader_schedule: true
    ]

    {:ok, sup} = TonicNode.start_link(sup_opts)
    pids = TonicNode.pids(sup)

    {:ok, ctx, snap_handle, _lookup} = ChainDB.forging_snapshot(pids.chain_db, 0)
    ChainDB.release_forging_snapshot(pids.chain_db, snap_handle)

    {:ok, creds} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: ctx.clock.max_kes_evolutions
      )

    log_out =
      capture_log(fn ->
        sched =
          TonicNode.Forge.SchedulePrinter.compute_and_print(creds, ctx, 0,
            network: :preview,
            producer_id: 66
          )

        assert sched.epoch == 0
        assert sched.leader_slots_count > 0
      end)

    assert log_out =~ "\"event\":\"leader_schedule\""
    assert log_out =~ "\"producer_id\":66"

    Supervisor.stop(sup)
  end

  test "N8: halts forging after consecutive orphaned blocks, resets on adoption, and ignores shadow_forge" do
    tmp = Path.join(System.tmp_dir!(), "tonic_sched_n8_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)
    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")
    fix = write_devnet_fixture(genesis_dir, "2026-01-01T00:00:00Z")

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        genesis_dir: genesis_dir,
        data_dir: data_dir,
        validate_headers: false
      )

    gen = TonicNode.DevnetGenesis.load(genesis_dir) |> elem(1)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: gen.ledger_state,
        initial_pool_distrs: gen.pool_distrs,
        initial_utxos: gen.utxos
      )

    guard_dir = Path.join(tmp, "guard")
    {:ok, guard} = TonicNode.Forge.DoubleSignGuard.start_link(data_dir: guard_dir, pool_lock_dir: Path.join(tmp, "pool_locks"))

    {:ok, creds} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: gen.clock.max_kes_evolutions
      )

    {:ok, sched} =
      Scheduler.start_link(
        clock: gen.clock,
        network: :devnet,
        network_id: 0,
        credentials: creds,
        guard: guard,
        chain_db: db,
        data_dir: data_dir,
        auto_tick: false,
        shadow_forge: false,
        max_consecutive_orphaned: 2,
        orphan_check_depth: 1
      )

    fake_hash = :binary.copy(<<0xAA>>, 32)
    other_hash = :binary.copy(<<0xBB>>, 32)

    leader_slots =
      Enum.filter(0..30, fn s ->
        match?({:ok, {:forged, _}}, Scheduler.check_slot(sched, s))
      end)

    assert length(leader_slots) >= 2
    [s1, s2 | _rest] = leader_slots
    _ = Scheduler.status(sched)
    st_adopted = Scheduler.status(sched)
    assert st_adopted.blocks_forged == length(leader_slots)
    assert st_adopted.consecutive_orphaned == 0
    assert st_adopted.forging_halted_reason == nil
    _ = {s1, s2}

    fake_canon_b1 = :binary.copy(<<0x11>>, 32)
    fake_canon_b2 = :binary.copy(<<0x22>>, 32)

    :sys.replace_state(sched, fn s ->
      %{
        s
        | pending_adoption_checks: [
            %{slot: 901, block_no: 901, hash: fake_hash},
            %{slot: 902, block_no: 902, hash: other_hash}
          ],
          consecutive_orphaned: 0,
          forging_halted_reason: nil
      }
    end)

    halt_log =
      capture_log(fn ->
        send(sched, {:chain_update, %{point: {905, fake_canon_b1}, block_no: 905}})

        wait_until(1_000, fn ->
          Scheduler.status(sched).forging_halted_reason == :consecutive_own_blocks_orphaned
        end)
      end)

    assert halt_log =~ "forged_block_orphaned"
    assert halt_log =~ "forging_halted"
    halted_status = Scheduler.status(sched)
    assert halted_status.forging_halted_reason == :consecutive_own_blocks_orphaned
    assert halted_status.consecutive_orphaned == 2

    assert {:ok, {:skipped, {:forging_halted, :consecutive_own_blocks_orphaned}}} =
             Scheduler.check_slot(sched, 31)

    GenServer.stop(sched)

    {:ok, shadow_sched} =
      Scheduler.start_link(
        clock: gen.clock,
        network: :devnet,
        network_id: 0,
        credentials: creds,
        guard: guard,
        chain_db: db,
        data_dir: data_dir,
        auto_tick: false,
        shadow_forge: true,
        max_consecutive_orphaned: 1,
        orphan_check_depth: 1
      )

    :sys.replace_state(shadow_sched, fn s ->
      %{s | pending_adoption_checks: [%{slot: 901, block_no: 901, hash: fake_hash}]}
    end)

    send(shadow_sched, {:chain_update, %{point: {905, fake_canon_b2}, block_no: 905}})
    assert Scheduler.status(shadow_sched).forging_halted_reason == nil

    GenServer.stop(shadow_sched)
    GenServer.stop(guard)
    GenServer.stop(db)
  end

  test "Findings #2/#5/#12: halts on guard persistence error and computes schedule asynchronously without blocking slots" do
    tmp = Path.join(System.tmp_dir!(), "tonic_sched_async_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)
    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")
    fix = write_devnet_fixture(genesis_dir, "2026-01-01T00:00:00Z")

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        genesis_dir: genesis_dir,
        data_dir: data_dir,
        validate_headers: false
      )

    gen = TonicNode.DevnetGenesis.load(genesis_dir) |> elem(1)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: gen.ledger_state,
        initial_pool_distrs: gen.pool_distrs,
        initial_utxos: gen.utxos
      )

    {:ok, guard} =
      TonicNode.Forge.DoubleSignGuard.start_link(
        data_dir: Path.join(tmp, "guard"),
        pool_lock_dir: Path.join(tmp, "pool_locks"),
        sync_bin: nil
      )

    {:ok, creds} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: gen.clock.max_kes_evolutions
      )

    {:ok, sched} =
      Scheduler.start_link(
        clock: gen.clock,
        network: :devnet,
        network_id: 0,
        credentials: creds,
        guard: guard,
        chain_db: db,
        data_dir: data_dir,
        auto_tick: false,
        print_leader_schedule: true,
        schedule_max_concurrency: 1
      )

    {:ok, ctx, snap_handle, _} = ChainDB.forging_snapshot(db, 0)
    ChainDB.release_forging_snapshot(db, snap_handle)
    mismatch = TonicNode.Forge.SchedulePrinter.compute_epoch_schedule(creds, ctx, 5)
    assert {:epoch_context_mismatch, 5, 0} = mismatch.status

    halt_log =
      capture_log(fn ->
        _ =
          Enum.find(0..30, fn s ->
            case Scheduler.check_slot(sched, s) do
              {:error, {:forged_slots_write_error, :sync_binary_not_found}} -> true
              _ -> false
            end
          end)
      end)

    assert halt_log =~ "double_sign_guard_persistence_failed"

    assert {:double_sign_guard_error, {:forged_slots_write_error, :sync_binary_not_found}} =
             Scheduler.status(sched).forging_halted_reason

    GenServer.stop(sched)
    GenServer.stop(guard)
    GenServer.stop(db)
  end

  test "v1 review #1 and #15: non-leader skips forging_snapshot and slow mempool obeys mempool_forge_timeout_ms" do
    tmp = Path.join(System.tmp_dir!(), "tonic_sched_v1_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)
    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")
    fix = write_devnet_fixture(genesis_dir, "2026-01-01T00:00:00Z")

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        genesis_dir: genesis_dir,
        data_dir: data_dir,
        validate_headers: false
      )

    {:ok, gen} = DevnetGenesis.load(genesis_dir)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: gen.ledger_state,
        initial_pool_distrs: gen.pool_distrs,
        initial_utxos: gen.utxos
      )

    {:ok, guard} =
      TonicNode.Forge.DoubleSignGuard.start_link(data_dir: Path.join(tmp, "guard"), pool_lock_dir: Path.join(tmp, "pool_locks"))

    {:ok, creds} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: gen.clock.max_kes_evolutions
      )

    {:ok, light0} = ChainDB.leadership_check_context(db, 0, creds.pool_id)

    non_leader_slot =
      Enum.find(0..40, fn s ->
        match?(
          {:ok, :not_leader},
          Consensus.check_leader(
            creds.vrf_skey,
            s,
            light0.epoch_nonce,
            {light0.pool_entry.stake, light0.pool_entry.total_stake},
            gen.clock.active_slot_coeff
          )
        )
      end)

    leader_slot =
      Enum.find((non_leader_slot + 1)..60, fn s ->
        match?(
          {:ok, :leader, _},
          Consensus.check_leader(
            creds.vrf_skey,
            s,
            light0.epoch_nonce,
            {light0.pool_entry.stake, light0.pool_entry.total_stake},
            gen.clock.active_slot_coeff
          )
        )
      end)

    assert non_leader_slot != nil
    assert leader_slot != nil

    slow_mempool =
      spawn_link(fn ->
        loop = fn self_fn ->
          receive do
            {:"$gen_call", from, {:entries_for_base, _tip}} ->
              Process.sleep(2_000)
              GenServer.reply(from, [])
              self_fn.(self_fn)
          end
        end

        loop.(loop)
      end)

    {:ok, sched} =
      Scheduler.start_link(
        clock: gen.clock,
        network: :devnet,
        network_id: 0,
        credentials: creds,
        guard: guard,
        chain_db: db,
        mempool: slow_mempool,
        data_dir: data_dir,
        auto_tick: false,
        mempool_forge_timeout_ms: 50
      )

    assert {:ok, :not_leader} = Scheduler.check_slot(sched, non_leader_slot)
    assert :sys.get_state(db).acquired == %{}

    {elapsed_us, forge_res} =
      :timer.tc(fn -> Scheduler.check_slot(sched, leader_slot) end)

    assert {:ok, {:forged, %{tx_count: 0}}} = forge_res
    assert elapsed_us < 1_500_000

    Process.unlink(slow_mempool)
    Process.exit(slow_mempool, :kill)
    GenServer.stop(sched)
    GenServer.stop(guard)
    GenServer.stop(db)
  end

  test "v1 review #6, #10, and #20: enforces slot deadline, skips historical backlog, allows 300-slot public lag, and rejects unstable auto next epoch" do
    tmp = Path.join(System.tmp_dir!(), "tonic_sched_dead_#{System.unique_integer([:positive])}")
    on_exit(fn -> File.rm_rf!(tmp) end)
    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")

    start_iso =
      DateTime.utc_now()
      |> DateTime.add(-120, :second)
      |> DateTime.truncate(:second)
      |> DateTime.to_iso8601()

    fix = write_devnet_fixture(genesis_dir, start_iso)

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        genesis_dir: genesis_dir,
        data_dir: data_dir,
        validate_headers: false
      )

    {:ok, gen} = DevnetGenesis.load(genesis_dir)

    ls_genesis_dir = Path.join(tmp, "ls_genesis")

    ls_start_iso =
      DateTime.utc_now()
      |> DateTime.add(-25, :second)
      |> DateTime.truncate(:second)
      |> DateTime.to_iso8601()

    ls_fix = write_devnet_fixture(ls_genesis_dir, ls_start_iso)

    assert_raise Mix.Error, ~r/Cannot compute next epoch 1 schedule/, fn ->
      Mix.Tasks.Node.LeaderSchedule.run([
        "--network",
        "devnet",
        "--genesis-dir",
        ls_genesis_dir,
        "--database-path",
        Path.join(tmp, "sched_db"),
        "--shelley-kes-key",
        ls_fix.kes_path,
        "--shelley-vrf-key",
        ls_fix.vrf_path,
        "--shelley-operational-certificate",
        ls_fix.ocert_path
      ])
    end

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: gen.ledger_state,
        initial_pool_distrs: gen.pool_distrs,
        initial_utxos: gen.utxos
      )

    {:ok, guard} =
      TonicNode.Forge.DoubleSignGuard.start_link(data_dir: Path.join(tmp, "guard"), pool_lock_dir: Path.join(tmp, "pool_locks"))

    {:ok, creds} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: gen.clock.max_kes_evolutions
      )

    {:ok, light0} = ChainDB.leadership_check_context(db, 0, creds.pool_id)

    old_leader_slot =
      Enum.find(0..15, fn s ->
        match?(
          {:ok, :leader, _},
          Consensus.check_leader(
            creds.vrf_skey,
            s,
            light0.epoch_nonce,
            {light0.pool_entry.stake, light0.pool_entry.total_stake},
            gen.clock.active_slot_coeff
          )
        )
      end)

    assert old_leader_slot != nil

    {:ok, sched} =
      Scheduler.start_link(
        clock: gen.clock,
        network: :devnet,
        network_id: 0,
        credentials: creds,
        guard: guard,
        chain_db: db,
        data_dir: data_dir,
        auto_tick: false,
        enforce_slot_deadline: true,
        max_forge_slot_age_ms: 100
      )

    assert {:ok, {:skipped, {:slot_deadline_missed, age_ms}}} =
             Scheduler.check_slot(sched, old_leader_slot)

    assert age_ms > 100
    assert Scheduler.status(sched).blocks_forged == 0

    :sys.replace_state(sched, fn st -> %{st | max_forge_slot_age_ms: -1} end)

    skip_log =
      capture_log(fn ->
        send(sched, :slot_tick)
        st = :sys.get_state(sched)
        assert st.last_checked_slot >= 100
      end)

    assert skip_log =~ "slots_skipped_behind"

    assert :sys.get_state(sched).max_public_forge_lag_slots == 300

    :sys.replace_state(sched, fn st ->
      %{
        st
        | network: :mainnet,
          auto_tick: true,
          enforce_slot_deadline: false,
          last_checked_slot: 0
      }
    end)

    {:ok, light_cur} = ChainDB.leadership_check_context(db, 1, creds.pool_id)
    assert light_cur.tip == :origin

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)

    non_skip =
      capture_log(fn ->
        send(self(), {:non_skip_res, Scheduler.check_slot(sched, 190)})
      end)

    _ = non_skip
    assert_received {:non_skip_res, res_190}
    refute match?({:ok, {:skipped, :syncing_behind_tip}}, res_190)
    assert {:ok, {:skipped, :syncing_behind_tip}} = Scheduler.check_slot(sched, 311)

    GenServer.stop(sched)
    GenServer.stop(guard)
    GenServer.stop(db)
  end

  test "precompute_next_slot and pre_reserve skip when halted or syncing behind tip, and reload_credentials clears cached state" do
    tmp = Path.join(System.tmp_dir!(), "tonic_sched_pre_#{System.unique_integer([:positive])}")
    File.mkdir_p!(tmp)
    on_exit(fn -> File.rm_rf!(tmp) end)

    start_iso =
      DateTime.utc_now()
      |> DateTime.add(-120, :second)
      |> DateTime.truncate(:second)
      |> DateTime.to_iso8601()

    fix = write_devnet_fixture(Path.join(tmp, "pre_gen"), start_iso)
    {:ok, gen} = DevnetGenesis.load(Path.join(tmp, "pre_gen"))

    data_dir = Path.join(tmp, "db_precompute_guard")
    File.mkdir_p!(data_dir)
    {:ok, cfg} = Config.load(network: :devnet, data_dir: data_dir)
    cfg = %{cfg | clock: gen.clock, era_history: Config.build_era_history(gen.clock)}

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: gen.ledger_state,
        initial_pool_distrs: gen.pool_distrs,
        initial_utxos: gen.utxos
      )

    {:ok, guard} =
      TonicNode.Forge.DoubleSignGuard.start_link(data_dir: Path.join(tmp, "guard_pre"), pool_lock_dir: Path.join(tmp, "pool_locks"))

    {:ok, creds} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: gen.clock.max_kes_evolutions
      )

    {:ok, light0} = ChainDB.leadership_check_context(db, 0, creds.pool_id)

    leader_slot =
      Enum.find(0..15, fn s ->
        match?(
          {:ok, :leader, _},
          Consensus.check_leader(
            creds.vrf_skey,
            s,
            light0.epoch_nonce,
            {light0.pool_entry.stake, light0.pool_entry.total_stake},
            gen.clock.active_slot_coeff
          )
        )
      end)

    assert leader_slot != nil

    {:ok, sched} =
      Scheduler.start_link(
        clock: gen.clock,
        network: :devnet,
        network_id: 0,
        credentials: creds,
        guard: guard,
        chain_db: db,
        data_dir: data_dir,
        auto_tick: false,
        max_public_forge_lag_slots: 50
      )

    timer = Process.send_after(sched, :noop_timer, 60_000)

    :sys.replace_state(sched, fn st ->
      %{
        st
        | network: :preview,
          auto_tick: true,
          precomputed: %{slot: leader_slot, epoch_nonce: light0.epoch_nonce, vrf_result: %{}},
          pre_timer_ref: timer
      }
    end)

    send(sched, {:pre_reserve, leader_slot})

    wait_until(1_000, fn ->
      st = :sys.get_state(sched)
      st.pre_timer_ref == nil and st.pre_reserved == nil
    end)

    :sys.replace_state(sched, fn st ->
      %{
        st
        | precomputed: %{slot: leader_slot, epoch_nonce: light0.epoch_nonce, vrf_result: %{}},
          pre_reserved: %{
            slot: leader_slot,
            ocert_seq_no: creds.ocert_seq_no,
            epoch_nonce: light0.epoch_nonce
          },
          pre_timer_ref: Process.send_after(sched, :noop_timer2, 60_000)
      }
    end)

    assert :ok = Scheduler.reload_credentials(sched)
    st_after_reload = :sys.get_state(sched)
    assert st_after_reload.precomputed == nil
    assert st_after_reload.pre_reserved == nil
    assert st_after_reload.pre_timer_ref == nil

    b1 = TestChainHelper.build_conway_block(1, 10, nil, [])
    assert {:ok, :adopted, _} = ChainDB.add_block(db, b1.raw_wrapped, validate_header: false)

    :sys.replace_state(sched, fn st ->
      %{
        st
        | forging_halted_reason: :double_sign_refused,
          precomputed: %{slot: 15, epoch_nonce: light0.epoch_nonce, vrf_result: %{}},
          pre_reserved: %{
            slot: 15,
            ocert_seq_no: creds.ocert_seq_no,
            epoch_nonce: light0.epoch_nonce
          }
      }
    end)

    send(sched, {:pre_reserve, 15})
    send(sched, :slot_tick)

    wait_until(1_000, fn ->
      st = :sys.get_state(sched)
      st.pre_reserved == nil and st.precomputed == nil
    end)

    GenServer.stop(sched)
    GenServer.stop(guard)
    GenServer.stop(db)
  end

  test "skips newly registered pool with :pool_not_in_stake_distr without incrementing slots_missed" do
    tmp =
      Path.join(System.tmp_dir!(), "tonic_sched_pending_#{System.unique_integer([:positive])}")

    on_exit(fn -> File.rm_rf!(tmp) end)
    genesis_dir = Path.join(tmp, "genesis")
    data_dir = Path.join(tmp, "db")

    start_iso =
      DateTime.utc_now()
      |> DateTime.add(-10, :second)
      |> DateTime.truncate(:second)
      |> DateTime.to_iso8601()

    fix = write_devnet_fixture(genesis_dir, start_iso)

    {:ok, cfg} =
      Config.load(
        network: :devnet,
        genesis_dir: genesis_dir,
        data_dir: data_dir,
        validate_headers: false
      )

    {:ok, gen} = DevnetGenesis.load(genesis_dir)

    {:ok, db} =
      ChainDB.start_link(
        config: cfg,
        initial_ledger_state: gen.ledger_state,
        initial_pool_distrs: %{0 => %{}},
        initial_utxos: gen.utxos
      )

    {:ok, metrics} = Metrics.start_link([])

    {:ok, guard} =
      TonicNode.Forge.DoubleSignGuard.start_link(data_dir: Path.join(tmp, "guard"), pool_lock_dir: Path.join(tmp, "pool_locks"))

    {:ok, creds} =
      Credentials.load(
        kes_path: fix.kes_path,
        vrf_path: fix.vrf_path,
        ocert_path: fix.ocert_path,
        max_kes_evolutions: gen.clock.max_kes_evolutions
      )

    {:ok, sched} =
      Scheduler.start_link(
        clock: gen.clock,
        network: :devnet,
        network_id: 0,
        credentials: creds,
        guard: guard,
        chain_db: db,
        data_dir: data_dir,
        metrics: metrics,
        pool_name: "pending_pool",
        auto_tick: false
      )

    assert {:ok, {:skipped, :pool_not_in_stake_distr}} = Scheduler.check_slot(sched, 1)
    assert Scheduler.status(sched).slots_missed == 0
    assert Metrics.snapshot(metrics).tonic_forge_slots_missed_total == 0
    rendered = Metrics.prometheus_text(metrics)
    assert rendered =~ "tonic_forge_slots_missed_total 0"
    refute rendered =~ "tonic_forge_pool_slots_missed_total"

    GenServer.stop(sched)
    GenServer.stop(guard)
    GenServer.stop(db)
    GenServer.stop(metrics)
  end

  defp wait_until(timeout_ms, fun) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait_until(deadline, fun)
  end

  defp do_wait_until(deadline, fun) do
    if fun.() do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        flunk("condition timed out")
      else
        Process.sleep(10)
        do_wait_until(deadline, fun)
      end
    end
  end
end
