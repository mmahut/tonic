defmodule Storage.MithrilTest do
  use ExUnit.Case, async: true

  alias Storage.Mithril

  @g2_gen_compressed Base.decode16!(
                       "93E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8",
                       case: :upper
                     )

  defp make_signed_genesis(seed, epoch, avk, params, extra_parts \\ %{}) do
    {:ok, pk} = Crypto.ed25519_derive_public(seed)
    pp_hash = Mithril.compute_protocol_parameters_hash(params)

    parts =
      Map.merge(
        %{
          "next_aggregate_verification_key" => avk,
          "next_protocol_parameters" => pp_hash,
          "current_epoch" => Integer.to_string(epoch)
        },
        extra_parts
      )

    signed_msg = Mithril.compute_protocol_message_hash(parts)
    {:ok, sig} = Crypto.ed25519_sign(seed, signed_msg)
    sig_hex = Base.encode16(sig, case: :lower)

    cert = %{
      "previous_hash" => "",
      "epoch" => epoch,
      "metadata" => %{
        "network" => "preprod",
        "version" => "0.1.0",
        "parameters" => params,
        "initiated_at" => "2026-01-01T00:00:00.000000000Z",
        "sealed_at" => "2026-01-01T00:00:01.000000000Z",
        "signers" => []
      },
      "protocol_message" => %{"message_parts" => parts},
      "signed_message" => signed_msg,
      "aggregate_verification_key" => avk,
      "multi_signature" => "",
      "genesis_signature" => sig_hex
    }

    {:ok, hash} = Mithril.compute_certificate_hash(cert)
    {Map.put(cert, "hash", hash), pk}
  end

  defp make_attacker_bls_avk_and_sig(signed_message, sk_int, stake) do
    {:ok, g2_gen} = Crypto.bls12_381_g2_uncompress(@g2_gen_compressed)
    {:ok, vk_g2} = Crypto.bls12_381_g2_scalar_mul(sk_int, g2_gen)
    {:ok, vk_bytes} = Crypto.bls12_381_g2_compress(vk_g2)
    root = Crypto.blake2b_256(<<vk_bytes::binary-size(96), stake::64-big>>)

    avk_json =
      JSON.encode!(%{
        "mt_commitment" => %{
          "root" => :binary.bin_to_list(root),
          "nr_leaves" => 1,
          "hasher" => nil
        },
        "total_stake" => stake
      })

    avk_hex = Base.encode16(avk_json, case: :lower)
    msgp = signed_message <> root
    {:ok, h_msg} = Crypto.bls12_381_g1_hash_to_group(msgp, <<>>)
    {:ok, sig_g1} = Crypto.bls12_381_g1_scalar_mul(sk_int, h_msg)
    {:ok, sig_bytes} = Crypto.bls12_381_g1_compress(sig_g1)

    msig_json =
      JSON.encode!(%{
        "signatures" => [
          [
            %{
              "sigma" => :binary.bin_to_list(sig_bytes),
              "indexes" => [0],
              "signer_index" => 0
            },
            [:binary.bin_to_list(vk_bytes), stake]
          ]
        ],
        "batch_proof" => %{
          "values" => [],
          "indices" => [0],
          "hasher" => nil
        }
      })

    {avk_hex, Base.encode16(msig_json, case: :lower)}
  end

  test "parses pinned preprod genesis and ancillary verification keys from vendor reference" do
    base =
      Path.expand(
        "../../../../vendor/reference/mithril/mithril-infra/configuration/release-preprod",
        __DIR__
      )

    if File.dir?(base) do
      {:ok, gkey} = Mithril.parse_hex_vkey(File.read!(Path.join(base, "genesis.vkey")))
      {:ok, akey} = Mithril.parse_hex_vkey(File.read!(Path.join(base, "ancillary.vkey")))

      assert gkey == Mithril.preprod_genesis_vkey()
      assert akey == Mithril.preprod_ancillary_vkey()
    end
  end

  test "rejects B1 genesis-AVK swap forgery and enforces full certificate chain rules" do
    seed = :binary.copy(<<7>>, 32)
    honest_params = %{"k" => 5, "m" => 100, "phi_f" => 0.7}
    {honest_avk, _} = make_attacker_bls_avk_and_sig("init", 11, 1000)
    {genesis_cert, genesis_pk} = make_signed_genesis(seed, 196, honest_avk, honest_params)

    assert :ok = Mithril.verify_certificate(genesis_cert, genesis_pk)

    forged_parts = %{
      "current_epoch" => "196",
      "cardano_database_merkle_root" => String.duplicate("ab", 32)
    }

    forged_signed = Mithril.compute_protocol_message_hash(forged_parts)
    {attacker_avk, attacker_msig} = make_attacker_bls_avk_and_sig(forged_signed, 99, 1)

    tampered_genesis = Map.put(genesis_cert, "aggregate_verification_key", attacker_avk)

    forged_leaf = %{
      "previous_hash" => tampered_genesis["hash"],
      "epoch" => 196,
      "signed_entity_type" => %{
        "CardanoDatabase" => %{"epoch" => 196, "immutable_file_number" => 1}
      },
      "metadata" => %{
        "network" => "preprod",
        "version" => "0.1.0",
        "parameters" => %{"k" => 1, "m" => 1, "phi_f" => 1.0},
        "initiated_at" => "2026-01-01T00:00:02.000000000Z",
        "sealed_at" => "2026-01-01T00:00:03.000000000Z",
        "signers" => []
      },
      "protocol_message" => %{"message_parts" => forged_parts},
      "signed_message" => forged_signed,
      "aggregate_verification_key" => attacker_avk,
      "multi_signature" => attacker_msig,
      "genesis_signature" => ""
    }

    {:ok, forged_hash} = Mithril.compute_certificate_hash(forged_leaf)
    forged_leaf = Map.put(forged_leaf, "hash", forged_hash)

    certs = %{forged_hash => forged_leaf, tampered_genesis["hash"] => tampered_genesis}

    assert {:error, {:certificate_hash_mismatch, _, _}} =
             Mithril.verify_certificate_chain(
               forged_hash,
               fn h -> {:ok, Map.fetch!(certs, h)} end,
               genesis_vkey: genesis_pk
             )

    {:ok, recomputed_bad_gen_hash} = Mithril.compute_certificate_hash(tampered_genesis)
    tampered_genesis2 = Map.put(tampered_genesis, "hash", recomputed_bad_gen_hash)

    assert {:error, :genesis_certificate_avk_mismatch} =
             Mithril.verify_certificate(tampered_genesis2, genesis_pk)

    self_chain = Map.put(genesis_cert, "previous_hash", genesis_cert["hash"])
    assert {:error, :certificate_chain_cycle} = Mithril.verify_certificate(self_chain, genesis_pk)
  end

  test "validates standard certificate chaining rules (epoch after genesis, epoch gap, params)" do
    seed = :binary.copy(<<9>>, 32)
    params = %{"k" => 1, "m" => 1, "phi_f" => 1.0}
    leaf_parts = %{"current_epoch" => "197", "next_aggregate_verification_key" => "x"}
    leaf_signed = Mithril.compute_protocol_message_hash(leaf_parts)
    {avk, msig} = make_attacker_bls_avk_and_sig(leaf_signed, 42, 100)
    {genesis, pk} = make_signed_genesis(seed, 196, avk, params)

    valid_leaf = %{
      "previous_hash" => genesis["hash"],
      "epoch" => 197,
      "signed_entity_type" => %{"MithrilStakeDistribution" => 197},
      "metadata" => %{
        "network" => "preprod",
        "version" => "0.1.0",
        "parameters" => params,
        "initiated_at" => "2026-01-01T00:01:00.000000000Z",
        "sealed_at" => "2026-01-01T00:01:01.000000000Z",
        "signers" => []
      },
      "protocol_message" => %{"message_parts" => leaf_parts},
      "signed_message" => leaf_signed,
      "aggregate_verification_key" => avk,
      "multi_signature" => msig,
      "genesis_signature" => ""
    }

    {:ok, valid_hash} = Mithril.compute_certificate_hash(valid_leaf)
    valid_leaf = Map.put(valid_leaf, "hash", valid_hash)

    store = %{valid_hash => valid_leaf, genesis["hash"] => genesis}

    assert {:ok, %{depth: 2}} =
             Mithril.verify_certificate_chain(
               valid_hash,
               fn h -> {:ok, Map.fetch!(store, h)} end,
               genesis_vkey: pk
             )

    same_epoch_parts = %{"current_epoch" => "196"}
    same_epoch_signed = Mithril.compute_protocol_message_hash(same_epoch_parts)
    {_, msig_196} = make_attacker_bls_avk_and_sig(same_epoch_signed, 42, 100)

    bad_after_gen = %{
      valid_leaf
      | "epoch" => 196,
        "protocol_message" => %{"message_parts" => same_epoch_parts},
        "signed_message" => same_epoch_signed,
        "multi_signature" => msig_196
    }

    {:ok, bad_after_gen_hash} = Mithril.compute_certificate_hash(bad_after_gen)
    bad_after_gen = Map.put(bad_after_gen, "hash", bad_after_gen_hash)
    store2 = %{bad_after_gen_hash => bad_after_gen, genesis["hash"] => genesis}

    assert {:error, {:epoch_after_genesis_mismatch, 196, 196}} =
             Mithril.verify_certificate_chain(
               bad_after_gen_hash,
               fn h -> {:ok, Map.fetch!(store2, h)} end,
               genesis_vkey: pk
             )

    gap_parts = %{"current_epoch" => "198"}
    gap_signed = Mithril.compute_protocol_message_hash(gap_parts)
    {_, msig_198} = make_attacker_bls_avk_and_sig(gap_signed, 42, 100)

    gap_leaf = %{
      valid_leaf
      | "epoch" => 198,
        "protocol_message" => %{"message_parts" => gap_parts},
        "signed_message" => gap_signed,
        "multi_signature" => msig_198
    }

    {:ok, gap_hash} = Mithril.compute_certificate_hash(gap_leaf)
    gap_leaf = Map.put(gap_leaf, "hash", gap_hash)
    store3 = %{gap_hash => gap_leaf, genesis["hash"] => genesis}

    assert {:error, {:epoch_after_genesis_mismatch, 198, 196}} =
             Mithril.verify_certificate_chain(
               gap_hash,
               fn h -> {:ok, Map.fetch!(store3, h)} end,
               genesis_vkey: pk
             )
  end

  test "exact rational Taylor lottery comparison handles small stakes and rejects bad params" do
    assert {:ok, true} = Mithril.lottery_won?(0.7, <<0::512>>, 1, 1_000_000_000)
    assert {:ok, false} = Mithril.lottery_won?(0.7, :binary.copy(<<0xFF>>, 64), 1, 1_000_000_000)
    assert {:ok, false} = Mithril.lottery_won?(0.7, <<0::512>>, 0, 1_000)
    assert {:ok, true} = Mithril.lottery_won?(1.0, :binary.copy(<<0xFF>>, 64), 1, 1_000)
    assert {:error, :zero_total_stake} = Mithril.lottery_won?(0.7, <<0::512>>, 1, 0)
    assert {:error, {:phi_f_out_of_range, p0}} = Mithril.lottery_won?(0.0, <<0::512>>, 1, 10)
    assert p0 == 0.0
    assert {:error, {:phi_f_out_of_range, 1.5}} = Mithril.lottery_won?(1.5, <<0::512>>, 1, 10)
  end

  test "verifies downloaded immutable files against certified digests and rejects tampering" do
    dir = Path.join(System.tmp_dir!(), "tonic_imm_dig_#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)

    try do
      File.write!(Path.join(dir, "00000.chunk"), "chunk-data")
      File.write!(Path.join(dir, "00000.primary"), "prim-data")
      File.write!(Path.join(dir, "00000.secondary"), "sec-data")

      digests = [
        %{
          "immutable_file_name" => "00000.chunk",
          "digest" => "chunk-data" |> Crypto.sha2_256() |> Base.encode16(case: :lower)
        },
        %{
          "immutable_file_name" => "00000.primary",
          "digest" => "prim-data" |> Crypto.sha2_256() |> Base.encode16(case: :lower)
        },
        %{
          "immutable_file_name" => "00000.secondary",
          "digest" => "sec-data" |> Crypto.sha2_256() |> Base.encode16(case: :lower)
        }
      ]

      assert :ok = Mithril.verify_immutable_files_against_digests(dir, digests, 0..0)

      File.write!(Path.join(dir, "00000.chunk"), "tampered")

      assert {:error, {:immutable_file_digest_mismatch, "00000.chunk", _, _}} =
               Mithril.verify_immutable_files_against_digests(dir, digests, 0..0)
    after
      File.rm_rf(dir)
    end
  end

  test "ancillary manifest enforces path safety, raw-byte signature, component order, and no extra files" do
    dir = Path.join(System.tmp_dir!(), "tonic_anc_#{System.unique_integer([:positive])}")
    File.mkdir_p!(Path.join(dir, "a"))

    try do
      seed = :binary.copy(<<5>>, 32)
      {:ok, vkey} = Crypto.ed25519_derive_public(seed)

      File.write!(Path.join(dir, "a/b"), "file-ab")
      File.write!(Path.join(dir, "a-b"), "file-a-b")

      files = %{
        "a/b" => "file-ab" |> Crypto.sha2_256() |> Base.encode16(case: :lower),
        "a-b" => "file-a-b" |> Crypto.sha2_256() |> Base.encode16(case: :lower)
      }

      hash_bytes =
        files
        |> Enum.sort_by(fn {p, _} -> Path.split(p) end)
        |> Enum.flat_map(fn {p, d} -> [p, d] end)
        |> IO.iodata_to_binary()
        |> Crypto.sha2_256()

      {:ok, sig} = Crypto.ed25519_sign(seed, hash_bytes)
      manifest = %{"files" => files, "signature" => Base.encode16(sig, case: :lower)}

      assert :ok = Mithril.verify_ancillary_files(dir, manifest, vkey)

      {:ok, hex_sig} = Crypto.ed25519_sign(seed, Base.encode16(hash_bytes, case: :lower))
      hex_manifest = %{"files" => files, "signature" => Base.encode16(hex_sig, case: :lower)}

      assert {:error, :invalid_ancillary_signature} =
               Mithril.verify_ancillary_manifest(hex_manifest, vkey)

      unsafe_manifest = %{
        "files" => %{"../escape" => "00"},
        "signature" => Base.encode16(sig, case: :lower)
      }

      assert {:error, {:unsafe_manifest_path, "../escape"}} =
               Mithril.verify_ancillary_manifest(unsafe_manifest, vkey)

      File.write!(Path.join(dir, "evil_extra"), "injected")

      assert {:error, {:unexpected_ancillary_files, ["evil_extra"]}} =
               Mithril.verify_ancillary_files(dir, manifest, vkey)
    after
      File.rm_rf(dir)
    end
  end

  test "computes CKB-style Blake2s-256 MMR root and pins Mithril empty-DST BLS vector" do
    assert Mithril.compute_mmr_root([{"00000.chunk", "aaaa"}]) ==
             Base.encode16("aaaa", case: :lower)

    three =
      Mithril.compute_mmr_root([
        {"00000.chunk", "a"},
        {"00000.primary", "b"},
        {"00000.secondary", "c"}
      ])

    left_peak = Crypto.blake2s_256("ab")
    assert three == Crypto.blake2s_256("c" <> left_peak) |> Base.encode16(case: :lower)

    {:ok, h_empty} = Crypto.bls12_381_g1_hash_to_group("mithril-dst-pin", <<>>)
    {:ok, h_nonempty} = Crypto.bls12_381_g1_hash_to_group("mithril-dst-pin", "DST")
    assert {:ok, false} = Crypto.bls12_381_g1_equal(h_empty, h_nonempty)
  end

  test "Finding #10 & #44: network_config pins mainnet/preview/preprod keys and verifies cached snapshots" do
    assert {:ok, mainnet} = Mithril.network_config(:mainnet)
    assert {:ok, preview} = Mithril.network_config(:preview)
    assert {:ok, preprod} = Mithril.network_config(:preprod)
    assert byte_size(mainnet.genesis_vkey) == 32
    assert byte_size(mainnet.ancillary_vkey) == 32
    assert mainnet.genesis_vkey != preview.genesis_vkey
    assert preview.genesis_vkey == preprod.genesis_vkey
    assert {:error, {:unsupported_network, :devnet}} = Mithril.network_config(:devnet)

    base =
      Path.join(System.tmp_dir!(), "tonic_mithril_cache_#{System.unique_integer([:positive])}")

    snap_dir = Path.join(base, "12345")
    File.mkdir_p!(snap_dir)

    try do
      seed = :binary.copy(<<9>>, 32)
      {:ok, vkey} = Crypto.ed25519_derive_public(seed)

      File.write!(Path.join(snap_dir, "meta"), "m-bytes")
      File.write!(Path.join(snap_dir, "state"), "s-bytes")
      File.write!(Path.join(snap_dir, "tables"), "t-bytes")

      files = %{
        "ledger/12345/meta" => "m-bytes" |> Crypto.sha2_256() |> Base.encode16(case: :lower),
        "ledger/12345/state" => "s-bytes" |> Crypto.sha2_256() |> Base.encode16(case: :lower),
        "ledger/12345/tables" => "t-bytes" |> Crypto.sha2_256() |> Base.encode16(case: :lower)
      }

      hash_bytes =
        files
        |> Enum.sort_by(fn {p, _} -> Path.split(p) end)
        |> Enum.flat_map(fn {p, d} -> [p, d] end)
        |> IO.iodata_to_binary()
        |> Crypto.sha2_256()

      {:ok, sig} = Crypto.ed25519_sign(seed, hash_bytes)
      manifest = %{"files" => files, "signature" => Base.encode16(sig, case: :lower)}
      File.write!(Path.join(snap_dir, "ancillary_manifest.json"), JSON.encode!(manifest))

      assert :ok = Mithril.verify_cached_snapshot(snap_dir, vkey)

      File.write!(Path.join(snap_dir, "tables"), "tampered")

      assert {:error, {:cached_snapshot_digest_mismatch, "tables", _, _}} =
               Mithril.verify_cached_snapshot(snap_dir, vkey)
    after
      File.rm_rf(base)
    end
  end

  test "MED-20 & hardening: validates HTTPS URLs, snapshot certificate binding, and chain network" do
    assert :ok = Mithril.validate_https_url("https://aggregator.preprod.api.mithril.network/agg")
    assert {:error, {:insecure_url, _}} = Mithril.validate_https_url("http://example.com/a.zst")
    assert {:error, {:insecure_url, _}} = Mithril.validate_https_url("file:///dev/zero")
    assert {:error, {:unsafe_url, _}} = Mithril.validate_https_url("-o /tmp/pwn https://a.b")

    assert {:error, {:insecure_url, _}} =
             Mithril.download_and_extract_zst("http://example.com/a.tar.zst", System.tmp_dir!())

    assert {:error, {:insecure_url, _}} =
             Mithril.fetch_latest_snapshot("http://example.com/aggregator")

    root = String.duplicate("cd", 32)

    snap = %{
      "certificate_hash" => "cert-1",
      "merkle_root" => root,
      "beacon" => %{"epoch" => 200, "immutable_file_number" => 42}
    }

    leaf_cert = %{
      "hash" => "cert-1",
      "epoch" => 200,
      "signed_entity_type" => %{
        "CardanoDatabase" => %{"epoch" => 200, "immutable_file_number" => 42}
      },
      "metadata" => %{"network" => "preprod"},
      "protocol_message" => %{
        "message_parts" => %{"cardano_database_merkle_root" => root}
      }
    }

    assert {:ok, 42} = Mithril.verify_snapshot_certificate_binding(snap, leaf_cert, :preprod)

    assert {:error, {:certificate_network_mismatch, :mainnet, "preprod"}} =
             Mithril.verify_snapshot_certificate_binding(snap, leaf_cert, :mainnet)

    assert {:error, {:certificate_hash_binding_mismatch, "other-cert", "cert-1"}} =
             Mithril.verify_snapshot_certificate_binding(
               %{snap | "certificate_hash" => "other-cert"},
               leaf_cert,
               :preprod
             )

    assert {:error, {:immutable_file_number_mismatch, 99, 42}} =
             Mithril.verify_snapshot_certificate_binding(
               put_in(snap, ["beacon", "immutable_file_number"], 99),
               leaf_cert,
               :preprod
             )

    assert {:error, {:snapshot_merkle_root_mismatch, _, ^root}} =
             Mithril.verify_snapshot_certificate_binding(
               %{snap | "merkle_root" => String.duplicate("00", 32)},
               leaf_cert,
               :preprod
             )

    seed = :binary.copy(<<11>>, 32)
    params = %{"k" => 1, "m" => 1, "phi_f" => 1.0}
    {avk, _} = make_attacker_bls_avk_and_sig("init", 13, 100)
    {gen_cert, gen_pk} = make_signed_genesis(seed, 196, avk, params)

    assert {:error, {:certificate_network_mismatch, :mainnet, "preprod"}} =
             Mithril.verify_certificate_chain(
               gen_cert["hash"],
               fn _ -> {:ok, gen_cert} end,
               genesis_vkey: gen_pk,
               expected_network: :mainnet
             )
  end

  test "SEC-13: verify_cached_snapshot/3 binds mithril_provenance.json network, slot, and manifest SHA-256" do
    base =
      Path.join(System.tmp_dir!(), "tonic_mithril_prov_#{System.unique_integer([:positive])}")

    snap_dir = Path.join(base, "54321")
    File.mkdir_p!(snap_dir)

    try do
      seed = :binary.copy(<<7>>, 32)
      {:ok, vkey} = Crypto.ed25519_derive_public(seed)

      File.write!(Path.join(snap_dir, "meta"), "meta-b")
      File.write!(Path.join(snap_dir, "state"), "state-b")
      File.write!(Path.join(snap_dir, "tables"), "tables-b")

      files = %{
        "ledger/54321/meta" => "meta-b" |> Crypto.sha2_256() |> Base.encode16(case: :lower),
        "ledger/54321/state" => "state-b" |> Crypto.sha2_256() |> Base.encode16(case: :lower),
        "ledger/54321/tables" => "tables-b" |> Crypto.sha2_256() |> Base.encode16(case: :lower)
      }

      hash_bytes =
        files
        |> Enum.sort_by(fn {p, _} -> Path.split(p) end)
        |> Enum.flat_map(fn {p, d} -> [p, d] end)
        |> IO.iodata_to_binary()
        |> Crypto.sha2_256()

      {:ok, sig} = Crypto.ed25519_sign(seed, hash_bytes)

      manifest_bin =
        JSON.encode!(%{"files" => files, "signature" => Base.encode16(sig, case: :lower)})

      File.write!(Path.join(snap_dir, "ancillary_manifest.json"), manifest_bin)

      assert {:error, :missing_mithril_provenance} =
               Mithril.verify_cached_snapshot(snap_dir, vkey,
                 expected_network: :preprod,
                 require_provenance: true
               )

      manifest_sha = manifest_bin |> Crypto.sha2_256() |> Base.encode16(case: :lower)

      prov = %{
        "network" => "preprod",
        "certificate_hash" => String.duplicate("aa", 32),
        "merkle_root" => String.duplicate("bb", 32),
        "slot" => "54321",
        "ancillary_manifest_sha256" => manifest_sha
      }

      File.write!(Path.join(snap_dir, "mithril_provenance.json"), JSON.encode!(prov))

      assert :ok =
               Mithril.verify_cached_snapshot(snap_dir, vkey,
                 expected_network: :preprod,
                 require_provenance: true
               )

      assert {:error, {:provenance_network_mismatch, "preprod", :mainnet}} =
               Mithril.verify_cached_snapshot(snap_dir, vkey,
                 expected_network: :mainnet,
                 require_provenance: true
               )

      File.write!(
        Path.join(snap_dir, "mithril_provenance.json"),
        JSON.encode!(%{prov | "ancillary_manifest_sha256" => String.duplicate("00", 32)})
      )

      assert {:error, :provenance_manifest_mismatch} =
               Mithril.verify_cached_snapshot(snap_dir, vkey,
                 expected_network: :preprod,
                 require_provenance: true
               )
    after
      File.rm_rf(base)
    end
  end
end
