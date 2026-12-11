defmodule Mix.Tasks.Crypto.Bench do
  use Mix.Task

  @impl Mix.Task
  def run(args) do
    {opts, _, _} =
      OptionParser.parse(args,
        strict: [suite: :string, impl: :string, out: :string, headers: :integer]
      )

    suite = Keyword.get(opts, :suite, "prim")
    out_path = Keyword.get(opts, :out)
    max_headers = Keyword.get(opts, :headers, 2000)

    mod = Crypto.Pure
    impl_name = "pure"

    Application.ensure_all_started(:tonic_crypto)

    result =
      case suite do
        "prim" ->
          run_prim(mod, impl_name)

        "preprod" ->
          Mix.Task.run("app.start")
          run_preprod(impl_name, max_headers)

        "schedule" ->
          Mix.Task.run("app.start")
          run_schedule(impl_name)

        other ->
          Mix.raise("unknown suite: #{other}")
      end

    if out_path do
      File.mkdir_p!(Path.dirname(out_path))
      File.write!(out_path, JSON.encode!(result))
      Mix.shell().info("Wrote benchmark report to #{out_path}")
    else
      Mix.shell().info(JSON.encode!(result))
    end
  end

  defp machine_info do
    %{
      "elixir" => System.version(),
      "otp" => List.to_string(:erlang.system_info(:otp_release)),
      "arch" => List.to_string(:erlang.system_info(:system_architecture)),
      "schedulers_online" => :erlang.system_info(:schedulers_online)
    }
  end

  defp run_prim(mod, impl_name) do
    data_1k = :binary.copy(<<0xAB>>, 1024)

    ed_seed = :crypto.hash(:sha256, "bench_ed_seed")
    {:ok, ed_pk} = mod.ed25519_derive_public(ed_seed)
    {:ok, ed_sig} = mod.ed25519_sign(ed_seed, data_1k)

    {ec_pub, ec_priv} = :crypto.generate_key(:ecdh, :secp256k1)
    <<4, ec_x::binary-size(32), ec_y::binary-size(32)>> = ec_pub
    ec_prefix = if rem(:binary.decode_unsigned(ec_y, :big), 2) == 0, do: 2, else: 3
    ec_comp = <<ec_prefix, ec_x::binary>>
    ec_digest = :crypto.hash(:sha256, "bench_ecdsa")
    ec_der = :crypto.sign(:ecdsa, :sha256, {:digest, ec_digest}, [ec_priv, :secp256k1])
    <<0x30, _, 0x02, rl, rb::binary-size(rl), 0x02, sl, sb::binary-size(sl)>> = ec_der
    secp_n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    ec_r = :binary.decode_unsigned(rb, :big)
    ec_s0 = :binary.decode_unsigned(sb, :big)
    ec_s = if ec_s0 > div(secp_n, 2), do: secp_n - ec_s0, else: ec_s0
    ec_sig = <<ec_r::256, ec_s::256>>

    schnorr_vk =
      Base.decode16!("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")

    schnorr_sig =
      Base.decode16!(
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215" <>
          "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
      )

    dst1 = "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
    dst2 = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"
    {:ok, g1_a} = mod.bls12_381_g1_hash_to_group("bench_g1_a", dst1)
    {:ok, g1_b} = mod.bls12_381_g1_hash_to_group("bench_g1_b", dst1)
    {:ok, g1_c} = mod.bls12_381_g1_compress(g1_a)
    {:ok, g2_a} = mod.bls12_381_g2_hash_to_group("bench_g2_a", dst2)
    {:ok, g2_b} = mod.bls12_381_g2_hash_to_group("bench_g2_b", dst2)
    {:ok, g2_c} = mod.bls12_381_g2_compress(g2_a)
    bls_scalars = [11, 22, 33, 44, 55, 66, 77, 88]
    bls_g1s = [g1_a, g1_b, g1_a, g1_b, g1_a, g1_b, g1_a, g1_b]
    bls_g2s = [g2_a, g2_b, g2_a, g2_b, g2_a, g2_b, g2_a, g2_b]
    bls_scalar = 0x123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0
    {:ok, g1_2a} = mod.bls12_381_g1_scalar_mul(2, g1_a)
    {:ok, g2_2b} = mod.bls12_381_g2_scalar_mul(2, g2_b)
    {:ok, ml_a} = mod.bls12_381_miller_loop(g1_2a, g2_b)
    {:ok, ml_b} = mod.bls12_381_miller_loop(g1_a, g2_2b)

    vrf_seed = :crypto.hash(:sha256, "bench_vrf_seed")
    {:ok, {vrf_pk, vrf_sk}} = mod.vrf_keypair_from_seed(vrf_seed)
    {:ok, vrf_proof_03} = mod.vrf_prove(vrf_sk, "slot_12345", :vrf03)
    {:ok, vrf_proof_13} = mod.vrf_prove(vrf_sk, "slot_12345", :vrf13)

    kes_seed = :crypto.hash(:sha256, "bench_kes_seed")
    {:ok, {kes_sk, kes_pk}} = mod.kes_keygen(kes_seed)
    {:ok, kes_sig} = mod.kes_sign(kes_sk, "header_body_hash_placeholder")

    specs = [
      {"blake2b_224 (1KB)", 5000, fn -> mod.blake2b_224(data_1k) end},
      {"blake2b_256 (1KB)", 5000, fn -> mod.blake2b_256(data_1k) end},
      {"blake2b_512 (1KB)", 5000, fn -> mod.blake2b_512(data_1k) end},
      {"blake2s_256 (1KB)", 5000, fn -> mod.blake2s_256(data_1k) end},
      {"sha2_256 (1KB)", 5000, fn -> mod.sha2_256(data_1k) end},
      {"sha3_256 (1KB)", 5000, fn -> mod.sha3_256(data_1k) end},
      {"keccak_256 (1KB)", 2000, fn -> mod.keccak_256(data_1k) end},
      {"ripemd_160 (1KB)", 5000, fn -> mod.ripemd_160(data_1k) end},
      {"ed25519_derive_public", 2000, fn -> mod.ed25519_derive_public(ed_seed) end},
      {"ed25519_sign (1KB)", 2000, fn -> mod.ed25519_sign(ed_seed, data_1k) end},
      {"ed25519_verify (1KB)", 200, fn -> mod.ed25519_verify(ed_pk, data_1k, ed_sig) end},
      {"secp256k1_ecdsa_verify", 1000,
       fn -> mod.secp256k1_ecdsa_verify(ec_comp, ec_digest, ec_sig) end},
      {"secp256k1_schnorr_verify", 200,
       fn -> mod.secp256k1_schnorr_verify(schnorr_vk, <<0::256>>, schnorr_sig) end},
      {"bls12_381_g1_add", 2000, fn -> mod.bls12_381_g1_add(g1_a, g1_b) end},
      {"bls12_381_g1_neg", 2000, fn -> mod.bls12_381_g1_neg(g1_a) end},
      {"bls12_381_g1_scalar_mul", 100, fn -> mod.bls12_381_g1_scalar_mul(bls_scalar, g1_a) end},
      {"bls12_381_g1_equal", 2000, fn -> mod.bls12_381_g1_equal(g1_a, g1_b) end},
      {"bls12_381_g1_compress", 500, fn -> mod.bls12_381_g1_compress(g1_a) end},
      {"bls12_381_g1_uncompress", 100, fn -> mod.bls12_381_g1_uncompress(g1_c) end},
      {"bls12_381_g1_hash_to_group", 50, fn -> mod.bls12_381_g1_hash_to_group("msg", dst1) end},
      {"bls12_381_g1_multi_scalar_mul (8 pts)", 30,
       fn -> mod.bls12_381_g1_multi_scalar_mul(bls_scalars, bls_g1s) end},
      {"bls12_381_g2_add", 1000, fn -> mod.bls12_381_g2_add(g2_a, g2_b) end},
      {"bls12_381_g2_neg", 1000, fn -> mod.bls12_381_g2_neg(g2_a) end},
      {"bls12_381_g2_scalar_mul", 50, fn -> mod.bls12_381_g2_scalar_mul(bls_scalar, g2_a) end},
      {"bls12_381_g2_equal", 1000, fn -> mod.bls12_381_g2_equal(g2_a, g2_b) end},
      {"bls12_381_g2_compress", 500, fn -> mod.bls12_381_g2_compress(g2_a) end},
      {"bls12_381_g2_uncompress", 50, fn -> mod.bls12_381_g2_uncompress(g2_c) end},
      {"bls12_381_g2_hash_to_group", 30, fn -> mod.bls12_381_g2_hash_to_group("msg", dst2) end},
      {"bls12_381_g2_multi_scalar_mul (8 pts)", 15,
       fn -> mod.bls12_381_g2_multi_scalar_mul(bls_scalars, bls_g2s) end},
      {"bls12_381_miller_loop", 30, fn -> mod.bls12_381_miller_loop(g1_a, g2_b) end},
      {"bls12_381_mul_ml_result", 500, fn -> mod.bls12_381_mul_ml_result(ml_a, ml_b) end},
      {"bls12_381_final_verify", 25, fn -> mod.bls12_381_final_verify(ml_a, ml_b) end},
      {"vrf_keypair_from_seed", 2000, fn -> mod.vrf_keypair_from_seed(vrf_seed) end},
      {"vrf_prove (:vrf03)", 200, fn -> mod.vrf_prove(vrf_sk, "slot_12345", :vrf03) end},
      {"vrf_verify (:vrf03)", 100,
       fn -> mod.vrf_verify(vrf_pk, "slot_12345", vrf_proof_03, :vrf03) end},
      {"vrf_proof_to_hash (:vrf03)", 1000, fn -> mod.vrf_proof_to_hash(vrf_proof_03, :vrf03) end},
      {"vrf_prove (:vrf13)", 200, fn -> mod.vrf_prove(vrf_sk, "slot_12345", :vrf13) end},
      {"vrf_verify (:vrf13)", 100,
       fn -> mod.vrf_verify(vrf_pk, "slot_12345", vrf_proof_13, :vrf13) end},
      {"vrf_proof_to_hash (:vrf13)", 1000, fn -> mod.vrf_proof_to_hash(vrf_proof_13, :vrf13) end},
      {"kes_keygen", 50, fn -> mod.kes_keygen(kes_seed) end},
      {"kes_sign", 500, fn -> mod.kes_sign(kes_sk, "header_body_hash_placeholder") end},
      {"kes_update", 500, fn -> mod.kes_update(kes_sk) end},
      {"kes_verify", 100,
       fn -> mod.kes_verify(kes_pk, 0, "header_body_hash_placeholder", kes_sig) end}
    ]

    results =
      Enum.map(specs, fn {name, iters, fun} ->
        warmup = max(3, div(iters, 10))
        for _ <- 1..warmup, do: fun.()
        t0 = System.monotonic_time(:microsecond)
        for _ <- 1..iters, do: fun.()
        elapsed = max(1, System.monotonic_time(:microsecond) - t0)
        us_per_op = Float.round(elapsed / iters, 3)
        ops_per_sec = Float.round(iters * 1_000_000 / elapsed, 2)

        %{
          "name" => name,
          "iters" => iters,
          "total_us" => elapsed,
          "us_per_op" => us_per_op,
          "ops_per_sec" => ops_per_sec
        }
      end)

    %{
      "suite" => "prim",
      "impl" => impl_name,
      "machine" => machine_info(),
      "benchmarks" => results
    }
  end

  defp run_preprod(impl_name, max_headers) do
    snap_header = "/home/spark/code/tonic/oracle/data/preprod/saved_snapshots/140140795/state"
    imm_dir = "/home/spark/code/tonic/oracle/data/preprod/db/immutable"

    {:ok, header_res} =
      apply(Consensus.OracleAudit, :validate_immutable_from_snapshot, [
        snap_header,
        imm_dir,
        [max_headers: max_headers]
      ])

    snap_start = "/home/spark/code/tonic/oracle/data/preprod/saved_snapshots/141091162"
    snap_end = "/home/spark/code/tonic/oracle/data/preprod/saved_snapshots/141102509"

    {:ok, ledger_res} =
      apply(Ledger.OracleReplay, :replay_between_snapshots, [
        snap_start,
        snap_end,
        imm_dir,
        [verify_meta: false, verify_utxo_hash: false]
      ])

    %{
      "suite" => "preprod",
      "impl" => impl_name,
      "header_validation" => %{
        "validated_count" => header_res.validated_count,
        "validation_headers_per_sec" => header_res.validation_headers_per_sec,
        "wall_headers_per_sec" => header_res.wall_headers_per_sec,
        "elapsed_val_ms" =>
          round(
            header_res.validated_count * 1000 / max(header_res.validation_headers_per_sec, 0.01)
          ),
        "snapshot_slot" => header_res.snapshot_slot,
        "last_slot" => header_res.last_slot
      },
      "ledger_replay" => %{
        "blocks_applied" => ledger_res.blocks_applied,
        "txs_applied" => ledger_res.txs_applied,
        "elapsed_ms" => ledger_res.elapsed_ms,
        "blocks_per_sec" =>
          Float.round(ledger_res.blocks_applied * 1000 / max(1, ledger_res.elapsed_ms), 2),
        "ms_per_block" =>
          Float.round(ledger_res.elapsed_ms / max(1, ledger_res.blocks_applied), 3),
        "verify_utxo_hash" => false,
        "meta_checksums_verified" => ledger_res.meta_checksums_verified,
        "chain_continuity_verified" => ledger_res.chain_continuity_verified
      }
    }
  end

  defp run_schedule(impl_name) do
    vrf_seed = :crypto.hash(:sha256, "bench_preview_schedule_vrf")
    {:ok, {_vrf_pk, vrf_sk}} = Crypto.vrf_keypair_from_seed(vrf_seed)
    epoch_nonce = {:nonce, :crypto.hash(:sha256, "preview_epoch_nonce")}
    stake = {1_000_000_000, 100_000_000_000}
    active_slot_coeff = {1, 20}

    {:ok, _} =
      apply(Consensus.Praos.LeaderSchedule, :epoch_schedule, [
        vrf_sk,
        0..9,
        epoch_nonce,
        stake,
        active_slot_coeff
      ])

    t0 = System.monotonic_time(:microsecond)

    {:ok, won} =
      apply(Consensus.Praos.LeaderSchedule, :epoch_schedule, [
        vrf_sk,
        0..86_399,
        epoch_nonce,
        stake,
        active_slot_coeff
      ])

    elapsed_us = max(1, System.monotonic_time(:microsecond) - t0)

    %{
      "suite" => "schedule",
      "impl" => impl_name,
      "slots" => 86_400,
      "leader_slots" => length(won),
      "elapsed_us" => elapsed_us,
      "elapsed_ms" => Float.round(elapsed_us / 1000, 2),
      "elapsed_sec" => Float.round(elapsed_us / 1_000_000, 3),
      "us_per_slot" => Float.round(elapsed_us / 86_400, 3)
    }
  end
end
