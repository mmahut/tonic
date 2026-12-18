defmodule Crypto.Pure do
  @behaviour Crypto

  alias Crypto.Pure.{Blake2b, Ed25519, Keccak, Kes, Ripemd160, Secp256k1, Vrf}
  alias Crypto.Pure.Bls12381.{G1, G2, HashToCurve, Pairing}

  @impl Crypto
  def blake2b_224(data) when is_binary(data), do: Blake2b.blake2b_224(data)

  @impl Crypto
  def blake2b_256(data) when is_binary(data), do: Blake2b.blake2b_256(data)

  @impl Crypto
  def blake2b_512(data) when is_binary(data), do: :crypto.hash(:blake2b, data)

  @impl Crypto
  def blake2s_256(data) when is_binary(data), do: :crypto.hash(:blake2s, data)

  @impl Crypto
  def sha2_256(data) when is_binary(data), do: :crypto.hash(:sha256, data)

  @impl Crypto
  def sha3_256(data) when is_binary(data), do: :crypto.hash(:sha3_256, data)

  @impl Crypto
  def keccak_256(data) when is_binary(data), do: Keccak.keccak_256(data)

  @impl Crypto
  def ripemd_160(data) when is_binary(data) do
    :crypto.hash(:ripemd160, data)
  rescue
    _ -> Ripemd160.hash(data)
  catch
    _, _ -> Ripemd160.hash(data)
  end

  @impl Crypto
  def ed25519_derive_public(skey), do: Ed25519.derive_public(skey)
  @impl Crypto
  def ed25519_sign(skey, msg), do: Ed25519.sign(skey, msg)
  @impl Crypto
  def ed25519_verify(vkey, msg, sig), do: Ed25519.verify(vkey, msg, sig)
  @impl Crypto
  def ed25519_verify_byron(vkey, msg, sig), do: Ed25519.verify_byron(vkey, msg, sig)

  @impl Crypto
  def secp256k1_ecdsa_verify(vkey, msg_hash, sig),
    do: Secp256k1.ecdsa_verify(vkey, msg_hash, sig)

  @impl Crypto
  def secp256k1_schnorr_verify(vkey, msg, sig), do: Secp256k1.schnorr_verify(vkey, msg, sig)

  @impl Crypto
  def bls12_381_g1_add(a, b), do: G1.add_bytes(a, b)
  @impl Crypto
  def bls12_381_g1_neg(a), do: G1.neg_bytes(a)
  @impl Crypto
  def bls12_381_g1_scalar_mul(scalar, a), do: G1.scalar_mul_bytes(scalar, a)
  @impl Crypto
  def bls12_381_g1_equal(a, b), do: G1.equal_bytes(a, b)
  @impl Crypto
  def bls12_381_g1_compress(a), do: G1.compress_bytes(a)
  @impl Crypto
  def bls12_381_g1_uncompress(a), do: G1.uncompress_bytes(a)
  @impl Crypto
  def bls12_381_g1_hash_to_group(msg, dst), do: HashToCurve.hash_to_g1(msg, dst)
  @impl Crypto
  def bls12_381_g1_multi_scalar_mul(scalars, points),
    do: G1.multi_scalar_mul_bytes(scalars, points)

  @impl Crypto
  def bls12_381_g2_add(a, b), do: G2.add_bytes(a, b)
  @impl Crypto
  def bls12_381_g2_neg(a), do: G2.neg_bytes(a)
  @impl Crypto
  def bls12_381_g2_scalar_mul(scalar, a), do: G2.scalar_mul_bytes(scalar, a)
  @impl Crypto
  def bls12_381_g2_equal(a, b), do: G2.equal_bytes(a, b)
  @impl Crypto
  def bls12_381_g2_compress(a), do: G2.compress_bytes(a)
  @impl Crypto
  def bls12_381_g2_uncompress(a), do: G2.uncompress_bytes(a)
  @impl Crypto
  def bls12_381_g2_hash_to_group(msg, dst), do: HashToCurve.hash_to_g2(msg, dst)
  @impl Crypto
  def bls12_381_g2_multi_scalar_mul(scalars, points),
    do: G2.multi_scalar_mul_bytes(scalars, points)

  @impl Crypto
  def bls12_381_miller_loop(g1, g2), do: Pairing.miller_loop_bytes(g1, g2)
  @impl Crypto
  def bls12_381_mul_ml_result(a, b), do: Pairing.mul_ml_result(a, b)
  @impl Crypto
  def bls12_381_final_verify(a, b), do: Pairing.final_verify(a, b)

  def bls12_381_g1_add_point(a, b) do
    with {:ok, p1} <- G1.ensure_point(a),
         {:ok, p2} <- G1.ensure_point(b) do
      {:ok, G1.add(p1, p2)}
    end
  end

  def bls12_381_g1_neg_point(a) do
    with {:ok, p1} <- G1.ensure_point(a) do
      {:ok, G1.neg(p1)}
    end
  end

  def bls12_381_g1_scalar_mul_point(scalar, a) when is_integer(scalar) do
    with {:ok, p1} <- G1.ensure_point(a) do
      {:ok, G1.scalar_mul(p1, scalar)}
    end
  end

  def bls12_381_g1_equal_point(a, b) do
    with {:ok, p1} <- G1.ensure_point(a),
         {:ok, p2} <- G1.ensure_point(b) do
      {:ok, G1.equal?(p1, p2)}
    end
  end

  def bls12_381_g1_compress_point(a) do
    with {:ok, p1} <- G1.ensure_point(a) do
      {:ok, G1.compress(p1)}
    end
  end

  def bls12_381_g1_uncompress_point(a), do: G1.uncompress(a)

  def bls12_381_g1_hash_to_group_point(msg, dst), do: HashToCurve.hash_to_g1_point(msg, dst)

  def bls12_381_g1_multi_scalar_mul_points(scalars, points),
    do: G1.multi_scalar_mul_points(scalars, points)

  def bls12_381_g2_add_point(a, b) do
    with {:ok, p1} <- G2.ensure_point(a),
         {:ok, p2} <- G2.ensure_point(b) do
      {:ok, G2.add(p1, p2)}
    end
  end

  def bls12_381_g2_neg_point(a) do
    with {:ok, p1} <- G2.ensure_point(a) do
      {:ok, G2.neg(p1)}
    end
  end

  def bls12_381_g2_scalar_mul_point(scalar, a) when is_integer(scalar) do
    with {:ok, p1} <- G2.ensure_point(a) do
      {:ok, G2.scalar_mul(p1, scalar)}
    end
  end

  def bls12_381_g2_equal_point(a, b) do
    with {:ok, p1} <- G2.ensure_point(a),
         {:ok, p2} <- G2.ensure_point(b) do
      {:ok, G2.equal?(p1, p2)}
    end
  end

  def bls12_381_g2_compress_point(a) do
    with {:ok, p1} <- G2.ensure_point(a) do
      {:ok, G2.compress(p1)}
    end
  end

  def bls12_381_g2_uncompress_point(a), do: G2.uncompress(a)

  def bls12_381_g2_hash_to_group_point(msg, dst), do: HashToCurve.hash_to_g2_point(msg, dst)

  def bls12_381_g2_multi_scalar_mul_points(scalars, points),
    do: G2.multi_scalar_mul_points(scalars, points)

  def bls12_381_miller_loop_term(g1, g2), do: Pairing.miller_loop(g1, g2)
  def bls12_381_mul_ml_result_term(a, b), do: Pairing.mul_ml_result_terms(a, b)
  def bls12_381_final_verify_term(a, b), do: Pairing.final_verify(a, b)

  @impl Crypto
  def vrf_keypair_from_seed(seed), do: Vrf.keypair_from_seed(seed)
  @impl Crypto
  def vrf_prove(skey, msg, variant), do: Vrf.prove(skey, msg, variant)
  @impl Crypto
  def vrf_verify(vkey, msg, proof, variant), do: Vrf.verify(vkey, msg, proof, variant)
  @impl Crypto
  def vrf_proof_to_hash(proof, variant), do: Vrf.proof_to_hash(proof, variant)

  @impl Crypto
  def kes_keygen(seed), do: Kes.keygen(seed)
  @impl Crypto
  def kes_sign(skey, msg), do: Kes.sign(skey, msg)
  @impl Crypto
  def kes_update(skey), do: Kes.update(skey)
  @impl Crypto
  def kes_verify(vkey, period, msg, sig), do: Kes.verify(vkey, period, msg, sig)
end
