defmodule Crypto.Pure.Vrf do
  alias Crypto.Pure.{Curve25519, Ed25519}

  @l Curve25519.l()

  def keypair_from_seed(seed) when byte_size(seed) == 32 do
    {:ok, pk} = Ed25519.derive_public(seed)
    {:ok, {pk, seed <> pk}}
  end

  def keypair_from_seed(_), do: {:error, :invalid_length}

  def prove(skey, msg, variant)
      when byte_size(skey) == 64 and is_binary(msg) and variant in [:vrf03, :vrf13] do
    <<seed::binary-size(32), pk::binary-size(32)>> = skey

    case Curve25519.decode(pk) do
      {:error, _} ->
        {:error, :invalid_key}

      {:ok, _} ->
        <<raw_x::binary-size(32), ext::binary-size(32)>> = :crypto.hash(:sha512, seed)
        x_scalar = raw_x |> Curve25519.clamp_scalar() |> rem(@l)
        h_pt = hash_to_curve(pk, msg, variant)
        h_bytes = Curve25519.encode(h_pt)
        h_table = Curve25519.build_window_table(h_pt)
        gamma_pt = Curve25519.scalar_mul_table(h_table, x_scalar)
        k = nonce_generation(ext, h_bytes, variant)
        u_pt = Curve25519.base_mul(k)
        v_pt = Curve25519.scalar_mul_table(h_table, k)
        [gamma_bytes, u_bytes, v_bytes] = Curve25519.batch_encode([gamma_pt, u_pt, v_pt])
        c_bytes = compute_challenge_bytes(pk, h_bytes, gamma_bytes, u_bytes, v_bytes, variant)
        c_scalar = :binary.decode_unsigned(c_bytes, :little)
        s_scalar = rem(k + c_scalar * x_scalar, @l)
        {:ok, <<gamma_bytes::binary, c_bytes::binary, s_scalar::little-unsigned-size(256)>>}
    end
  end

  def prove(_skey, _msg, _variant), do: {:error, :invalid_length}

  def verify(vkey, msg, proof, variant)
      when byte_size(vkey) == 32 and is_binary(msg) and byte_size(proof) == 80 and
             variant in [:vrf03, :vrf13] do
    with {:ok, pk_pt} <- Curve25519.decode(vkey),
         false <- Curve25519.small_order?(pk_pt),
         {:ok, gamma_pt, gamma_bytes, c_bytes, c_scalar, s_scalar} <- decode_proof(proof, variant) do
      h_pt = hash_to_curve(vkey, msg, variant)
      u_pt = Curve25519.double_scalar_mul_base(s_scalar, c_scalar, Curve25519.point_neg(pk_pt))

      v_pt =
        Curve25519.double_scalar_mul(s_scalar, h_pt, c_scalar, Curve25519.point_neg(gamma_pt))

      gamma8_pt = Curve25519.mul_by_cofactor(gamma_pt)

      [h_bytes, u_bytes, v_bytes, gamma8_bytes] =
        Curve25519.batch_encode([h_pt, u_pt, v_pt, gamma8_pt])

      expected_c = compute_challenge_bytes(vkey, h_bytes, gamma_bytes, u_bytes, v_bytes, variant)

      if expected_c == c_bytes do
        {:ok, proof_to_hash_from_encoded(gamma8_bytes, variant)}
      else
        {:error, :verification_failed}
      end
    else
      _ -> {:error, :verification_failed}
    end
  end

  def verify(_vkey, _msg, _proof, _variant), do: {:error, :invalid_length}

  def proof_to_hash(proof, variant)
      when byte_size(proof) == 80 and variant in [:vrf03, :vrf13] do
    case decode_proof(proof, variant) do
      {:ok, gamma_pt, _gamma_bytes, _c_bytes, _c_scalar, _s_scalar} ->
        {:ok, proof_to_hash_from_point(gamma_pt, variant)}

      {:error, _} ->
        {:error, :invalid_proof}
    end
  end

  def proof_to_hash(_proof, _variant), do: {:error, :invalid_length}

  defp decode_proof(
         <<gamma_bytes::binary-size(32), c_bytes::binary-size(16), s_bytes::binary-size(32)>>,
         _variant
       ) do
    s_scalar = :binary.decode_unsigned(s_bytes, :little)

    if s_scalar >= @l do
      {:error, :invalid_proof}
    else
      case Curve25519.decode(gamma_bytes) do
        {:ok, gamma_pt} ->
          c_scalar = :binary.decode_unsigned(c_bytes, :little)
          {:ok, gamma_pt, gamma_bytes, c_bytes, c_scalar, rem(s_scalar, @l)}

        {:error, _} ->
          {:error, :invalid_proof}
      end
    end
  end

  defp hash_to_curve(pk, alpha, :vrf03) do
    <<u32::binary-size(32), _::binary-size(32)>> =
      :crypto.hash(:sha512, <<4, 1, pk::binary, alpha::binary>>)

    Curve25519.elligator2_vrf03(u32)
  end

  defp hash_to_curve(pk, alpha, :vrf13) do
    dst = "ECVRF_edwards25519_XMD:SHA-512_ELL2_NU_" <> <<4>>
    dst_len = byte_size(dst)

    b0 =
      :crypto.hash(
        :sha512,
        <<0::size(128 * 8)>> <> pk <> alpha <> <<0, 48, 0>> <> dst <> <<dst_len>>
      )

    <<uni48::binary-size(48), _::binary>> =
      :crypto.hash(:sha512, b0 <> <<1>> <> dst <> <<dst_len>>)

    uni48 |> :binary.decode_unsigned(:big) |> Curve25519.elligator2_vrf13()
  end

  defp nonce_generation(ext, h_bytes, _variant) do
    :crypto.hash(:sha512, <<ext::binary, h_bytes::binary>>)
    |> :binary.decode_unsigned(:little)
    |> rem(@l)
  end

  defp compute_challenge_bytes(_pk, h_bytes, gamma_bytes, u_bytes, v_bytes, :vrf03) do
    <<c16::binary-size(16), _::binary>> =
      :crypto.hash(
        :sha512,
        <<4, 2, h_bytes::binary, gamma_bytes::binary, u_bytes::binary, v_bytes::binary>>
      )

    c16
  end

  defp compute_challenge_bytes(pk, h_bytes, gamma_bytes, u_bytes, v_bytes, :vrf13) do
    <<c16::binary-size(16), _::binary>> =
      :crypto.hash(
        :sha512,
        <<4, 2, pk::binary, h_bytes::binary, gamma_bytes::binary, u_bytes::binary,
          v_bytes::binary, 0>>
      )

    c16
  end

  defp proof_to_hash_from_point(gamma_pt, variant) do
    gamma8_bytes = gamma_pt |> Curve25519.mul_by_cofactor() |> Curve25519.encode()
    proof_to_hash_from_encoded(gamma8_bytes, variant)
  end

  defp proof_to_hash_from_encoded(gamma8_bytes, :vrf03) do
    :crypto.hash(:sha512, <<4, 3, gamma8_bytes::binary>>)
  end

  defp proof_to_hash_from_encoded(gamma8_bytes, :vrf13) do
    :crypto.hash(:sha512, <<4, 3, gamma8_bytes::binary, 0>>)
  end
end
