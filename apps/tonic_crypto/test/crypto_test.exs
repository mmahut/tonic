defmodule CryptoTest do
  use ExUnit.Case, async: true

  test "all published RFC, strict Ed25519, IETF VRF, and Haskell Sum6KES test vectors pass" do
    result = Crypto.Vectors.verify()
    assert result.passed == true
    assert result.vectors_passed == result.vectors_total
    assert result.vectors_total == 221

    for suite <- result.suites do
      assert suite.ok == true, "suite #{suite.name} failed: #{inspect(suite)}"
    end
  end

  test "ed25519 rejects identity universal forgery, small-order, non-canonical, and cofactored signatures" do
    alias Crypto.Pure.Curve25519

    small_order_hexes = [
      "0100000000000000000000000000000000000000000000000000000000000000",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "0000000000000000000000000000000000000000000000000000000000000000",
      "0000000000000000000000000000000000000000000000000000000000000080",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
    ]

    seed = :binary.copy(<<0x11>>, 32)
    {:ok, valid_pk} = Crypto.ed25519_derive_public(seed)
    {:ok, valid_sig} = Crypto.ed25519_sign(seed, "msg")
    <<valid_r::binary-size(32), valid_s::binary-size(32)>> = valid_sig

    for hex <- small_order_hexes do
      pt = Base.decode16!(hex, case: :lower)
      assert Crypto.ed25519_verify(pt, "", pt <> <<0::256>>) == false
      assert Crypto.ed25519_verify(pt, "hello", pt <> <<0::256>>) == false
      assert Crypto.ed25519_verify(pt, "msg", valid_sig) == false
      assert Crypto.ed25519_verify(valid_pk, "msg", pt <> valid_s) == false
    end

    non_canon_hexes = [
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "0100000000000000000000000000000000000000000000000000000000000080",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    ]

    for hex <- non_canon_hexes do
      pt = Base.decode16!(hex, case: :lower)
      assert Crypto.ed25519_verify(pt, "", pt <> <<0::256>>) == false
      assert Crypto.ed25519_verify(valid_pk, "msg", pt <> valid_s) == false
    end

    l = Curve25519.l()
    s_plus_l = :binary.decode_unsigned(valid_s, :little) + l
    assert Crypto.ed25519_verify(valid_pk, "msg", valid_r <> <<s_plus_l::little-256>>) == false

    {:ok, t2} =
      Curve25519.decode(
        Base.decode16!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
          case: :lower
        )
      )

    b_pt = Curve25519.base()
    a_mixed_bytes = b_pt |> Curve25519.point_add(t2) |> Curve25519.encode()
    r_enc = b_pt |> Curve25519.scalar_mul(12_345) |> Curve25519.encode()

    {msg_odd, k_odd} =
      Enum.find_value(1..100, fn i ->
        m = "odd-#{i}"

        k =
          :crypto.hash(:sha512, r_enc <> a_mixed_bytes <> m)
          |> :binary.decode_unsigned(:little)
          |> rem(l)

        if rem(k, 2) == 1, do: {m, k}, else: nil
      end)

    sig_odd = r_enc <> <<rem(12_345 + k_odd, l)::little-unsigned-size(256)>>
    assert Crypto.ed25519_verify(a_mixed_bytes, msg_odd, sig_odd) == false

    {msg_even, k_even} =
      Enum.find_value(1..100, fn i ->
        m = "even-#{i}"

        k =
          :crypto.hash(:sha512, r_enc <> a_mixed_bytes <> m)
          |> :binary.decode_unsigned(:little)
          |> rem(l)

        if rem(k, 2) == 0, do: {m, k}, else: nil
      end)

    sig_even = r_enc <> <<rem(12_345 + k_even, l)::little-unsigned-size(256)>>
    assert Crypto.ed25519_verify(a_mixed_bytes, msg_even, sig_even) == true
  end

  test "malformed lengths, out-of-range KES periods, and large Blake2b inputs are handled safely" do
    assert {:error, :invalid_length} = Crypto.ed25519_derive_public(<<1, 2, 3>>)
    assert {:error, :invalid_length} = Crypto.ed25519_sign(<<1, 2>>, "msg")
    assert Crypto.ed25519_verify(<<1>>, "msg", <<2>>) == false

    assert Crypto.ed25519_verify(:binary.copy(<<0xFF>>, 32), "msg", :binary.copy(<<0xFF>>, 64)) ==
             false

    assert {:error, :invalid_length} = Crypto.vrf_keypair_from_seed(<<>>)
    assert {:error, :invalid_length} = Crypto.vrf_prove(<<1, 2, 3>>, "msg", :vrf03)
    assert {:error, :invalid_length} = Crypto.vrf_prove(<<1, 2, 3>>, "msg", :vrf13)
    assert {:error, :invalid_length} = Crypto.vrf_verify(<<1>>, "msg", <<2>>, :vrf03)
    assert {:error, :invalid_length} = Crypto.vrf_verify(<<1>>, "msg", <<2>>, :vrf13)
    assert {:error, :invalid_length} = Crypto.vrf_proof_to_hash(<<1, 2>>, :vrf03)
    assert {:error, :invalid_length} = Crypto.vrf_proof_to_hash(<<1, 2>>, :vrf13)

    assert {:error, :invalid_length} = Crypto.kes_keygen(<<1, 2, 3>>)
    assert {:error, :invalid_length} = Crypto.kes_sign(<<1, 2, 3>>, "msg")
    assert {:error, :invalid_length} = Crypto.kes_update(<<1, 2, 3>>)
    assert Crypto.kes_verify(<<1>>, 0, "msg", <<2>>) == false

    bad_period_sk = :binary.copy(<<0>>, 608) <> <<64::big-unsigned-size(32)>>
    assert {:error, :invalid_key} = Crypto.kes_sign(bad_period_sk, "msg")
    assert {:error, :invalid_key} = Crypto.kes_update(bad_period_sk)

    {:ok, {sk0, pk}} = Crypto.kes_keygen(:binary.copy(<<7>>, 32))
    {:ok, sig0} = Crypto.kes_sign(sk0, "msg")
    assert Crypto.kes_verify(pk, 0, "msg", sig0) == true
    assert Crypto.kes_verify(pk, 64, "msg", sig0) == false
    assert Crypto.kes_verify(pk, 4_294_967_296, "msg", sig0) == false
    assert Crypto.kes_verify(pk, 18_446_744_073_709_551_616, "msg", sig0) == false

    large = :binary.copy(<<0xAB>>, 65_536)
    assert byte_size(Crypto.blake2b_224(large)) == 28
    assert byte_size(Crypto.blake2b_256(large)) == 32
    assert byte_size(Crypto.blake2s_256(large)) == 32
    assert byte_size(Crypto.sha2_256(large)) == 32
    assert byte_size(Crypto.sha3_256(large)) == 32
    assert byte_size(Crypto.keccak_256(large)) == 32
    assert byte_size(Crypto.ripemd_160(large)) == 20
  end

  test "M6 hashes, secp256k1 ECDSA/Schnorr, and BLS12-381 pairing bilinearity pass" do
    assert Base.encode16(Crypto.sha2_256("abc"), case: :lower) ==
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

    assert Base.encode16(Crypto.sha3_256("abc"), case: :lower) ==
             "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"

    assert Base.encode16(Crypto.keccak_256("abc"), case: :lower) ==
             "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"

    assert Base.encode16(Crypto.ripemd_160("abc"), case: :lower) ==
             "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"

    assert Base.encode16(Crypto.blake2s_256("abc"), case: :lower) ==
             "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"

    ecdsa_pk =
      Base.decode16!("0392d7b94bc6a11c335a043ee1ff326b6eacee6230d3685861cd62bce350a172e0",
        case: :lower
      )

    ecdsa_msg =
      Base.decode16!("16e0bf1f85594a11e75030981c0b670370b3ad83a43f49ae58a2fd6f6513cde9",
        case: :lower
      )

    ecdsa_sig =
      Base.decode16!(
        "5fb12954b28be6456feb080cfb8467b6f5677f62eb9ad231de7a575f4b6857512754fb5ef7e0e60e270832e7bb0e2f0dc271012fa9c46c02504aa0e798be6295",
        case: :lower
      )

    assert Crypto.secp256k1_ecdsa_verify(ecdsa_pk, ecdsa_msg, ecdsa_sig) == {:ok, true}

    assert Crypto.secp256k1_ecdsa_verify(<<4>> <> :binary.copy(<<1>>, 64), ecdsa_msg, ecdsa_sig) ==
             {:error, :invalid_key}

    assert Crypto.secp256k1_ecdsa_verify(ecdsa_pk, <<1, 2>>, ecdsa_sig) ==
             {:error, :invalid_message}

    schnorr_pk =
      Base.decode16!("599de3e582e2a3779208a210dfeae8f330b9af00a47a7fb22e9bb8ef596f301b",
        case: :lower
      )

    schnorr_msg =
      Base.decode16!(
        "30303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
        case: :lower
      )

    schnorr_sig =
      Base.decode16!(
        "5a56da88e6fd8419181dec4d3dd6997bab953d2fc71ab65e23cfc9e7e3d1a310613454a60f6703819a39fdac2a410a094442afd1fc083354443e8d8bb4461a9b",
        case: :lower
      )

    assert Crypto.secp256k1_schnorr_verify(schnorr_pk, schnorr_msg, schnorr_sig) == {:ok, true}

    assert Crypto.secp256k1_schnorr_verify(<<1, 2>>, schnorr_msg, schnorr_sig) ==
             {:error, :invalid_key}

    {:ok, g1} = Crypto.bls12_381_g1_hash_to_group("hello", "DST")
    {:ok, g2} = Crypto.bls12_381_g2_hash_to_group("world", "DST")
    {:ok, g1_comp} = Crypto.bls12_381_g1_compress(g1)
    assert byte_size(g1_comp) == 48
    {:ok, g1_uncomp} = Crypto.bls12_381_g1_uncompress(g1_comp)
    assert Crypto.bls12_381_g1_equal(g1, g1_uncomp) == {:ok, true}

    {:ok, g2_comp} = Crypto.bls12_381_g2_compress(g2)
    assert byte_size(g2_comp) == 96
    {:ok, g2_uncomp} = Crypto.bls12_381_g2_uncompress(g2_comp)
    assert Crypto.bls12_381_g2_equal(g2, g2_uncomp) == {:ok, true}

    {:ok, a_g1} = Crypto.bls12_381_g1_scalar_mul(7, g1)
    {:ok, b_g2} = Crypto.bls12_381_g2_scalar_mul(11, g2)
    {:ok, b_g1} = Crypto.bls12_381_g1_scalar_mul(11, g1)
    {:ok, a_g2} = Crypto.bls12_381_g2_scalar_mul(7, g2)

    {:ok, ml1} = Crypto.bls12_381_miller_loop(a_g1, b_g2)
    {:ok, ml2} = Crypto.bls12_381_miller_loop(b_g1, a_g2)
    assert Crypto.bls12_381_final_verify(ml1, ml2) == {:ok, true}

    {:ok, msm_g1} = Crypto.bls12_381_g1_multi_scalar_mul([3, 4], [g1, g1])
    assert Crypto.bls12_381_g1_equal(msm_g1, a_g1) == {:ok, true}

    {:ok, msm_zip} = Crypto.bls12_381_g1_multi_scalar_mul([3, 4, 99], [g1, g1])
    assert Crypto.bls12_381_g1_equal(msm_zip, a_g1) == {:ok, true}

    non_canonical_fp12 = :binary.copy(<<0xFF>>, 576)
    assert Crypto.bls12_381_final_verify(non_canonical_fp12, ml2) == {:error, :invalid_point}

    {:ok, neg_g1} = Crypto.bls12_381_g1_neg(g1)
    {:ok, sum_g1} = Crypto.bls12_381_g1_add(g1, neg_g1)
    {:ok, zero_g1} = Crypto.bls12_381_g1_scalar_mul(0, g1)
    assert Crypto.bls12_381_g1_equal(sum_g1, zero_g1) == {:ok, true}

    assert Crypto.bls12_381_g1_hash_to_group("x", :binary.copy("a", 256)) ==
             {:error, :dst_too_long}
  end

  test "dirty scheduler concurrency stress test across primitives" do
    seed = :binary.copy(<<0x42>>, 32)
    {:ok, {vrf_pk, vrf_sk}} = Crypto.vrf_keypair_from_seed(seed)
    {:ok, {kes_sk, kes_pk}} = Crypto.kes_keygen(seed)

    results =
      1..64
      |> Task.async_stream(
        fn i ->
          msg = "msg-#{i}"
          h = Crypto.blake2b_256(msg)
          {:ok, sig} = Crypto.ed25519_sign(seed, h)
          {:ok, ed_pk} = Crypto.ed25519_derive_public(seed)
          true = Crypto.ed25519_verify(ed_pk, h, sig)
          {:ok, pi} = Crypto.vrf_prove(vrf_sk, msg, :vrf03)
          {:ok, out} = Crypto.vrf_verify(vrf_pk, msg, pi, :vrf03)
          {:ok, ^out} = Crypto.vrf_proof_to_hash(pi, :vrf03)
          {:ok, ksig} = Crypto.kes_sign(kes_sk, msg)
          true = Crypto.kes_verify(kes_pk, 0, msg, ksig)
          :ok
        end,
        max_concurrency: 20,
        timeout: 30_000
      )
      |> Enum.to_list()

    assert Enum.all?(results, &(&1 == {:ok, :ok}))
  end
end
