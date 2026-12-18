defmodule Crypto do
  @type vrf_variant :: :vrf03 | :vrf13

  @callback blake2b_224(binary()) :: <<_::224>>
  @callback blake2b_256(binary()) :: <<_::256>>
  @callback blake2b_512(binary()) :: <<_::512>>
  @callback blake2s_256(binary()) :: <<_::256>>
  @callback sha2_256(binary()) :: <<_::256>>
  @callback sha3_256(binary()) :: <<_::256>>
  @callback keccak_256(binary()) :: <<_::256>>
  @callback ripemd_160(binary()) :: <<_::160>>

  @callback ed25519_derive_public(binary()) :: {:ok, <<_::256>>} | {:error, atom()}
  @callback ed25519_sign(binary(), binary()) :: {:ok, <<_::512>>} | {:error, atom()}
  @callback ed25519_verify(binary(), binary(), binary()) :: boolean()
  @callback ed25519_verify_byron(binary(), binary(), binary()) :: boolean()

  @callback secp256k1_ecdsa_verify(binary(), binary(), binary()) ::
              {:ok, boolean()} | {:error, atom()}
  @callback secp256k1_schnorr_verify(binary(), binary(), binary()) ::
              {:ok, boolean()} | {:error, atom()}

  @callback bls12_381_g1_add(binary(), binary()) :: {:ok, <<_::768>>} | {:error, atom()}
  @callback bls12_381_g1_neg(binary()) :: {:ok, <<_::768>>} | {:error, atom()}
  @callback bls12_381_g1_scalar_mul(integer(), binary()) :: {:ok, <<_::768>>} | {:error, atom()}
  @callback bls12_381_g1_equal(binary(), binary()) :: {:ok, boolean()} | {:error, atom()}
  @callback bls12_381_g1_compress(binary()) :: {:ok, <<_::384>>} | {:error, atom()}
  @callback bls12_381_g1_uncompress(binary()) :: {:ok, <<_::768>>} | {:error, atom()}
  @callback bls12_381_g1_hash_to_group(binary(), binary()) ::
              {:ok, <<_::768>>} | {:error, atom()}
  @callback bls12_381_g1_multi_scalar_mul([integer()], [binary()]) ::
              {:ok, <<_::768>>} | {:error, atom()}

  @callback bls12_381_g2_add(binary(), binary()) :: {:ok, <<_::1536>>} | {:error, atom()}
  @callback bls12_381_g2_neg(binary()) :: {:ok, <<_::1536>>} | {:error, atom()}
  @callback bls12_381_g2_scalar_mul(integer(), binary()) :: {:ok, <<_::1536>>} | {:error, atom()}
  @callback bls12_381_g2_equal(binary(), binary()) :: {:ok, boolean()} | {:error, atom()}
  @callback bls12_381_g2_compress(binary()) :: {:ok, <<_::768>>} | {:error, atom()}
  @callback bls12_381_g2_uncompress(binary()) :: {:ok, <<_::1536>>} | {:error, atom()}
  @callback bls12_381_g2_hash_to_group(binary(), binary()) ::
              {:ok, <<_::1536>>} | {:error, atom()}
  @callback bls12_381_g2_multi_scalar_mul([integer()], [binary()]) ::
              {:ok, <<_::1536>>} | {:error, atom()}

  @callback bls12_381_miller_loop(binary(), binary()) :: {:ok, <<_::4608>>} | {:error, atom()}
  @callback bls12_381_mul_ml_result(binary(), binary()) :: {:ok, <<_::4608>>} | {:error, atom()}
  @callback bls12_381_final_verify(binary(), binary()) :: {:ok, boolean()} | {:error, atom()}

  @callback vrf_keypair_from_seed(binary()) :: {:ok, {<<_::256>>, <<_::512>>}} | {:error, atom()}
  @callback vrf_prove(binary(), binary(), vrf_variant()) :: {:ok, <<_::640>>} | {:error, atom()}
  @callback vrf_verify(binary(), binary(), binary(), vrf_variant()) ::
              {:ok, <<_::512>>} | {:error, atom()}
  @callback vrf_proof_to_hash(binary(), vrf_variant()) :: {:ok, <<_::512>>} | {:error, atom()}

  @callback kes_keygen(binary()) :: {:ok, {binary(), <<_::256>>}} | {:error, atom()}
  @callback kes_sign(binary(), binary()) :: {:ok, binary()} | {:error, atom()}
  @callback kes_update(binary()) :: {:ok, binary()} | :expired | {:error, atom()}
  @callback kes_verify(binary(), non_neg_integer(), binary(), binary()) :: boolean()

  def blake2b_224(data), do: Crypto.Pure.blake2b_224(data)
  def blake2b_256(data), do: Crypto.Pure.blake2b_256(data)
  def blake2b_512(data), do: Crypto.Pure.blake2b_512(data)
  def blake2s_256(data), do: Crypto.Pure.blake2s_256(data)
  def sha2_256(data), do: Crypto.Pure.sha2_256(data)
  def sha3_256(data), do: Crypto.Pure.sha3_256(data)
  def keccak_256(data), do: Crypto.Pure.keccak_256(data)
  def ripemd_160(data), do: Crypto.Pure.ripemd_160(data)

  def ed25519_derive_public(skey), do: Crypto.Pure.ed25519_derive_public(skey)
  def ed25519_sign(skey, msg), do: Crypto.Pure.ed25519_sign(skey, msg)
  def ed25519_verify(vkey, msg, sig), do: Crypto.Pure.ed25519_verify(vkey, msg, sig)
  def ed25519_verify_byron(vkey, msg, sig), do: Crypto.Pure.ed25519_verify_byron(vkey, msg, sig)

  def secp256k1_ecdsa_verify(vkey, msg_hash, sig),
    do: Crypto.Pure.secp256k1_ecdsa_verify(vkey, msg_hash, sig)

  def secp256k1_schnorr_verify(vkey, msg, sig),
    do: Crypto.Pure.secp256k1_schnorr_verify(vkey, msg, sig)

  def bls12_381_g1_add(a, b), do: Crypto.Pure.bls12_381_g1_add(a, b)
  def bls12_381_g1_neg(a), do: Crypto.Pure.bls12_381_g1_neg(a)
  def bls12_381_g1_scalar_mul(scalar, a), do: Crypto.Pure.bls12_381_g1_scalar_mul(scalar, a)
  def bls12_381_g1_equal(a, b), do: Crypto.Pure.bls12_381_g1_equal(a, b)
  def bls12_381_g1_compress(a), do: Crypto.Pure.bls12_381_g1_compress(a)
  def bls12_381_g1_uncompress(a), do: Crypto.Pure.bls12_381_g1_uncompress(a)
  def bls12_381_g1_hash_to_group(msg, dst), do: Crypto.Pure.bls12_381_g1_hash_to_group(msg, dst)

  def bls12_381_g1_multi_scalar_mul(scalars, points),
    do: Crypto.Pure.bls12_381_g1_multi_scalar_mul(scalars, points)

  def bls12_381_g2_add(a, b), do: Crypto.Pure.bls12_381_g2_add(a, b)
  def bls12_381_g2_neg(a), do: Crypto.Pure.bls12_381_g2_neg(a)
  def bls12_381_g2_scalar_mul(scalar, a), do: Crypto.Pure.bls12_381_g2_scalar_mul(scalar, a)
  def bls12_381_g2_equal(a, b), do: Crypto.Pure.bls12_381_g2_equal(a, b)
  def bls12_381_g2_compress(a), do: Crypto.Pure.bls12_381_g2_compress(a)
  def bls12_381_g2_uncompress(a), do: Crypto.Pure.bls12_381_g2_uncompress(a)
  def bls12_381_g2_hash_to_group(msg, dst), do: Crypto.Pure.bls12_381_g2_hash_to_group(msg, dst)

  def bls12_381_g2_multi_scalar_mul(scalars, points),
    do: Crypto.Pure.bls12_381_g2_multi_scalar_mul(scalars, points)

  def bls12_381_miller_loop(g1, g2), do: Crypto.Pure.bls12_381_miller_loop(g1, g2)
  def bls12_381_mul_ml_result(a, b), do: Crypto.Pure.bls12_381_mul_ml_result(a, b)
  def bls12_381_final_verify(a, b), do: Crypto.Pure.bls12_381_final_verify(a, b)

  def bls12_381_g1_add_point(a, b), do: Crypto.Pure.bls12_381_g1_add_point(a, b)
  def bls12_381_g1_neg_point(a), do: Crypto.Pure.bls12_381_g1_neg_point(a)

  def bls12_381_g1_scalar_mul_point(scalar, a),
    do: Crypto.Pure.bls12_381_g1_scalar_mul_point(scalar, a)

  def bls12_381_g1_equal_point(a, b), do: Crypto.Pure.bls12_381_g1_equal_point(a, b)
  def bls12_381_g1_compress_point(a), do: Crypto.Pure.bls12_381_g1_compress_point(a)
  def bls12_381_g1_uncompress_point(a), do: Crypto.Pure.bls12_381_g1_uncompress_point(a)

  def bls12_381_g1_hash_to_group_point(msg, dst),
    do: Crypto.Pure.bls12_381_g1_hash_to_group_point(msg, dst)

  def bls12_381_g1_multi_scalar_mul_points(scalars, points),
    do: Crypto.Pure.bls12_381_g1_multi_scalar_mul_points(scalars, points)

  def bls12_381_g2_add_point(a, b), do: Crypto.Pure.bls12_381_g2_add_point(a, b)
  def bls12_381_g2_neg_point(a), do: Crypto.Pure.bls12_381_g2_neg_point(a)

  def bls12_381_g2_scalar_mul_point(scalar, a),
    do: Crypto.Pure.bls12_381_g2_scalar_mul_point(scalar, a)

  def bls12_381_g2_equal_point(a, b), do: Crypto.Pure.bls12_381_g2_equal_point(a, b)
  def bls12_381_g2_compress_point(a), do: Crypto.Pure.bls12_381_g2_compress_point(a)
  def bls12_381_g2_uncompress_point(a), do: Crypto.Pure.bls12_381_g2_uncompress_point(a)

  def bls12_381_g2_hash_to_group_point(msg, dst),
    do: Crypto.Pure.bls12_381_g2_hash_to_group_point(msg, dst)

  def bls12_381_g2_multi_scalar_mul_points(scalars, points),
    do: Crypto.Pure.bls12_381_g2_multi_scalar_mul_points(scalars, points)

  def bls12_381_miller_loop_term(g1, g2), do: Crypto.Pure.bls12_381_miller_loop_term(g1, g2)
  def bls12_381_mul_ml_result_term(a, b), do: Crypto.Pure.bls12_381_mul_ml_result_term(a, b)
  def bls12_381_final_verify_term(a, b), do: Crypto.Pure.bls12_381_final_verify_term(a, b)

  def vrf_keypair_from_seed(seed), do: Crypto.Pure.vrf_keypair_from_seed(seed)
  def vrf_prove(skey, msg, variant \\ :vrf03), do: Crypto.Pure.vrf_prove(skey, msg, variant)

  def vrf_verify(vkey, msg, proof, variant \\ :vrf03),
    do: Crypto.Pure.vrf_verify(vkey, msg, proof, variant)

  def vrf_proof_to_hash(proof, variant \\ :vrf03),
    do: Crypto.Pure.vrf_proof_to_hash(proof, variant)

  def kes_keygen(seed), do: Crypto.Pure.kes_keygen(seed)
  def kes_sign(skey, msg), do: Crypto.Pure.kes_sign(skey, msg)
  def kes_update(skey), do: Crypto.Pure.kes_update(skey)
  def kes_verify(vkey, period, msg, sig), do: Crypto.Pure.kes_verify(vkey, period, msg, sig)
end
