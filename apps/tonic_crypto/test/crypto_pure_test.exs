defmodule CryptoPureTest do
  use ExUnit.Case, async: true

  @ed_l (1 |> Bitwise.bsl(252)) + 27_742_317_777_372_353_535_851_937_790_883_648_493
  @secp_n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
  @bls_r 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
  @dst1 "BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"
  @dst2 "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"

  test "all 8 hash callbacks produce exact expected digest sizes and determinism" do
    lengths = [0, 1, 55, 64, 127, 128, 129, 136, 512, 4096]

    specs = [
      {:blake2b_224, 28},
      {:blake2b_256, 32},
      {:blake2b_512, 64},
      {:blake2s_256, 32},
      {:sha2_256, 32},
      {:sha3_256, 32},
      {:keccak_256, 32},
      {:ripemd_160, 20}
    ]

    for len <- lengths do
      data = :crypto.strong_rand_bytes(len)

      for {fun, size} <- specs do
        out1 = apply(Crypto, fun, [data])
        out2 = apply(Crypto, fun, [data])
        assert out1 == out2
        assert byte_size(out1) == size
      end
    end

    assert Base.encode16(Crypto.keccak_256(""), case: :lower) ==
             "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
  end

  test "ed25519 derive_public, sign, and strict verify enforce Cardano checks" do
    for i <- 0..15 do
      seed = :crypto.hash(:sha256, "pure_ed_#{i}")
      msg = :crypto.strong_rand_bytes(i * 19)
      {:ok, pk} = Crypto.ed25519_derive_public(seed)
      {:ok, sig} = Crypto.ed25519_sign(seed, msg)
      assert Crypto.ed25519_verify(pk, msg, sig) == true

      bad_sig =
        :binary.part(sig, 0, 63) <> <<:erlang.bxor(:binary.at(sig, 63), 1)>>

      assert Crypto.ed25519_verify(pk, msg, bad_sig) == false
    end

    assert {:error, :invalid_length} = Crypto.ed25519_derive_public(<<1>>)
    assert {:error, :invalid_length} = Crypto.ed25519_sign(<<1>>, "m")
    assert Crypto.ed25519_verify(<<1, 0::248>>, "", <<0::512>>) == false
  end

  test "secp256k1 ecdsa and schnorr verify enforce strict key, low-S, and BIP-340 checks" do
    {pub, priv} = :crypto.generate_key(:ecdh, :secp256k1)
    <<4, x::binary-size(32), y::binary-size(32)>> = pub
    prefix = if rem(:binary.decode_unsigned(y, :big), 2) == 0, do: 2, else: 3
    comp_pub = <<prefix, x::binary>>
    digest = :crypto.hash(:sha256, "pure ecdsa")
    der = :crypto.sign(:ecdsa, :sha256, {:digest, digest}, [priv, :secp256k1])
    <<0x30, _, 0x02, rl, rb::binary-size(rl), 0x02, sl, sb::binary-size(sl)>> = der
    r = :binary.decode_unsigned(rb, :big)
    s = :binary.decode_unsigned(sb, :big)
    s_low = if s > div(@secp_n, 2), do: @secp_n - s, else: s
    s_high = @secp_n - s_low

    assert {:ok, true} = Crypto.secp256k1_ecdsa_verify(comp_pub, digest, <<r::256, s_low::256>>)
    assert {:ok, false} = Crypto.secp256k1_ecdsa_verify(comp_pub, digest, <<r::256, s_high::256>>)

    assert {:error, :invalid_key} =
             Crypto.secp256k1_ecdsa_verify(<<1>>, digest, <<r::256, s_low::256>>)

    assert {:error, :invalid_message} =
             Crypto.secp256k1_ecdsa_verify(comp_pub, <<1>>, <<r::256, s_low::256>>)

    assert {:error, :invalid_signature} = Crypto.secp256k1_ecdsa_verify(comp_pub, digest, <<1>>)

    assert {:error, :invalid_key} =
             Crypto.secp256k1_ecdsa_verify(<<5, x::binary>>, digest, <<r::256, s_low::256>>)

    assert {:error, :invalid_signature} =
             Crypto.secp256k1_ecdsa_verify(comp_pub, digest, <<@secp_n::256, s_low::256>>)

    assert {:error, :invalid_signature} =
             Crypto.secp256k1_ecdsa_verify(comp_pub, digest, <<r::256, @secp_n::256>>)

    vk_schnorr =
      Base.decode16!("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")

    sig_schnorr =
      Base.decode16!(
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215" <>
          "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
      )

    assert {:ok, true} = Crypto.secp256k1_schnorr_verify(vk_schnorr, <<0::256>>, sig_schnorr)
    assert {:ok, false} = Crypto.secp256k1_schnorr_verify(vk_schnorr, <<1::256>>, sig_schnorr)
    assert {:error, :invalid_key} = Crypto.secp256k1_schnorr_verify(<<1>>, "m", sig_schnorr)
    assert {:error, :invalid_signature} = Crypto.secp256k1_schnorr_verify(vk_schnorr, "m", <<1>>)
  end

  test "vrf03 and vrf13 keypair, prove, verify, and proof_to_hash roundtrip" do
    for variant <- [:vrf03, :vrf13], i <- 0..10 do
      seed = :crypto.hash(:sha256, "pure_vrf_#{variant}_#{i}")
      msg = :crypto.strong_rand_bytes(i * 11)
      assert {:ok, {pk, sk}} = Crypto.vrf_keypair_from_seed(seed)
      assert {:ok, proof} = Crypto.vrf_prove(sk, msg, variant)
      assert byte_size(proof) == 80
      assert {:ok, hash} = Crypto.vrf_proof_to_hash(proof, variant)
      assert byte_size(hash) == 64
      assert {:ok, ^hash} = Crypto.vrf_verify(pk, msg, proof, variant)

      <<g::binary-size(32), c::binary-size(16), _s::binary-size(32)>> = proof
      bad_s = g <> c <> <<@ed_l::little-unsigned-size(256)>>
      assert {:error, _} = Crypto.vrf_verify(pk, msg, bad_s, variant)
      assert {:error, _} = Crypto.vrf_proof_to_hash(bad_s, variant)
      assert {:error, _} = Crypto.vrf_verify(<<1, 0::248>>, msg, proof, variant)
    end
  end

  test "sum6kes keygen, sign, update, and verify across all 64 periods" do
    seed = :crypto.hash(:sha256, "pure_kes")
    assert {:ok, {sk0, pk}} = Crypto.kes_keygen(seed)

    Enum.reduce(0..63, sk0, fn period, sk ->
      msg = "kes_msg_#{period}"
      assert {:ok, sig} = Crypto.kes_sign(sk, msg)
      assert byte_size(sig) == 448
      assert Crypto.kes_verify(pk, period, msg, sig) == true
      assert Crypto.kes_verify(pk, period, "bad", sig) == false

      if period < 63 do
        assert {:ok, next_sk} = Crypto.kes_update(sk)
        next_sk
      else
        assert Crypto.kes_update(sk) == :expired
        sk
      end
    end)
  end

  test "all 19 bls12_381 operations pass" do
    assert {:ok, g1_a} = Crypto.bls12_381_g1_hash_to_group("a", @dst1)
    assert {:ok, g1_b} = Crypto.bls12_381_g1_hash_to_group("b", @dst1)
    assert {:ok, g2_a} = Crypto.bls12_381_g2_hash_to_group("a", @dst2)
    assert {:ok, g2_b} = Crypto.bls12_381_g2_hash_to_group("b", @dst2)

    assert {:ok, g1_sum} = Crypto.bls12_381_g1_add(g1_a, g1_b)
    assert {:ok, g1_neg} = Crypto.bls12_381_g1_neg(g1_a)
    assert {:ok, ^g1_b} = Crypto.bls12_381_g1_add(g1_sum, g1_neg)
    assert {:ok, true} = Crypto.bls12_381_g1_equal(g1_a, g1_a)
    assert {:ok, false} = Crypto.bls12_381_g1_equal(g1_a, g1_b)
    assert {:ok, c1} = Crypto.bls12_381_g1_compress(g1_a)
    assert {:ok, ^g1_a} = Crypto.bls12_381_g1_uncompress(c1)

    scalars = [-5, 0, @bls_r + 3]
    assert {:ok, g1_a_neg5} = Crypto.bls12_381_g1_scalar_mul(-5, g1_a)
    assert {:ok, g1_a_3} = Crypto.bls12_381_g1_scalar_mul(3, g1_a)
    assert {:ok, g1_expected} = Crypto.bls12_381_g1_add(g1_a_neg5, g1_a_3)
    assert {:ok, g1_msm} = Crypto.bls12_381_g1_multi_scalar_mul(scalars, [g1_a, g1_b, g1_a])
    assert {:ok, true} = Crypto.bls12_381_g1_equal(g1_msm, g1_expected)

    assert {:ok, g2_sum} = Crypto.bls12_381_g2_add(g2_a, g2_b)
    assert {:ok, g2_neg} = Crypto.bls12_381_g2_neg(g2_a)
    assert {:ok, ^g2_b} = Crypto.bls12_381_g2_add(g2_sum, g2_neg)
    assert {:ok, true} = Crypto.bls12_381_g2_equal(g2_a, g2_a)
    assert {:ok, false} = Crypto.bls12_381_g2_equal(g2_a, g2_b)
    assert {:ok, c2} = Crypto.bls12_381_g2_compress(g2_a)
    assert {:ok, ^g2_a} = Crypto.bls12_381_g2_uncompress(c2)

    assert {:ok, g2_a_neg5} = Crypto.bls12_381_g2_scalar_mul(-5, g2_a)
    assert {:ok, g2_a_3} = Crypto.bls12_381_g2_scalar_mul(3, g2_a)
    assert {:ok, g2_expected} = Crypto.bls12_381_g2_add(g2_a_neg5, g2_a_3)
    assert {:ok, g2_msm} = Crypto.bls12_381_g2_multi_scalar_mul(scalars, [g2_a, g2_b, g2_a])
    assert {:ok, true} = Crypto.bls12_381_g2_equal(g2_msm, g2_expected)

    assert {:ok, g1_2a} = Crypto.bls12_381_g1_scalar_mul(2, g1_a)
    assert {:ok, g2_2b} = Crypto.bls12_381_g2_scalar_mul(2, g2_b)
    assert {:ok, ml1} = Crypto.bls12_381_miller_loop(g1_2a, g2_b)
    assert {:ok, ml2} = Crypto.bls12_381_miller_loop(g1_a, g2_2b)
    assert {:ok, ml_sum} = Crypto.bls12_381_mul_ml_result(ml1, ml2)
    assert byte_size(ml_sum) == 576
    assert {:ok, true} = Crypto.bls12_381_final_verify(ml1, ml2)

    assert {:error, :dst_too_long} =
             Crypto.bls12_381_g1_hash_to_group("x", :binary.copy(<<1>>, 256))
  end

  test "pure Elixir RIPEMD-160 matches standard vectors and :crypto" do
    vectors = [
      {"", "9c1185a5c5e9fc54612808977ee8f548b2258d31"},
      {"a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"},
      {"abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"},
      {"message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"},
      {"abcdefghijklmnopqrstuvwxyz", "f71c27109c692c1b56bbdceb5b9d2865b3708dbc"},
      {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
       "12a053384a9c0c88e405a06c27dcf49ada62eb2b"}
    ]

    for {input, expected_hex} <- vectors do
      assert Base.encode16(Crypto.Pure.Ripemd160.hash(input), case: :lower) == expected_hex
      assert Crypto.Pure.Ripemd160.hash(input) == Crypto.Pure.ripemd_160(input)
    end

    for size <- [119, 120, 128, 256] do
      input = :binary.copy(<<0x61>>, size)
      expected = :crypto.hash(:ripemd160, input)
      assert Crypto.Pure.Ripemd160.hash(input) == expected
      assert Crypto.Pure.ripemd_160(input) == expected
    end
  end
end
