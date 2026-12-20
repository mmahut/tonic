defmodule Crypto.Pure.Ed25519 do
  import Bitwise

  alias Crypto.Pure.Curve25519

  @p Curve25519.p()
  @l Curve25519.l()

  @so1 Base.decode16!("0100000000000000000000000000000000000000000000000000000000000000",
         case: :lower
       )
  @so2 Base.decode16!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
         case: :lower
       )
  @so3 Base.decode16!("0000000000000000000000000000000000000000000000000000000000000000",
         case: :lower
       )
  @so4 Base.decode16!("0000000000000000000000000000000000000000000000000000000000000080",
         case: :lower
       )
  @so5 Base.decode16!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
         case: :lower
       )
  @so6 Base.decode16!("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
         case: :lower
       )
  @so7 Base.decode16!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
         case: :lower
       )
  @so8 Base.decode16!("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
         case: :lower
       )
  @nc1 Base.decode16!("0100000000000000000000000000000000000000000000000000000000000080",
         case: :lower
       )
  @nc2 Base.decode16!("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
         case: :lower
       )

  def derive_public(seed) when byte_size(seed) == 32 do
    {pub, _priv} = :crypto.generate_key(:eddsa, :ed25519, seed)
    {:ok, pub}
  end

  def derive_public(_), do: {:error, :invalid_length}

  def sign(seed, msg) when byte_size(seed) == 32 and is_binary(msg) do
    sig = :crypto.sign(:eddsa, :none, msg, [seed, :ed25519])
    {:ok, sig}
  end

  def sign(_, _), do: {:error, :invalid_length}

  def verify(pk, msg, sig) when byte_size(pk) == 32 and is_binary(msg) and byte_size(sig) == 64 do
    <<r_bytes::binary-size(32), s_bytes::binary-size(32)>> = sig
    s = :binary.decode_unsigned(s_bytes, :little)

    if s < @l and valid_point_bytes?(pk) and valid_point_bytes?(r_bytes) do
      :crypto.verify(:eddsa, :none, msg, sig, [pk, :ed25519])
    else
      false
    end
  end

  def verify(_, _, _), do: false

  def verify_byron(pk, msg, sig)
      when byte_size(pk) == 32 and is_binary(msg) and byte_size(sig) == 64 do
    <<r_bytes::binary-size(32), s_bytes::binary-size(32)>> = sig

    if band(:binary.at(sig, 63), 0xE0) != 0 do
      false
    else
      s = :binary.decode_unsigned(s_bytes, :little)

      if s < @l and valid_point_bytes?(pk) and valid_point_bytes?(r_bytes) and
           :crypto.verify(:eddsa, :none, msg, sig, [pk, :ed25519]) do
        true
      else
        case Curve25519.decode_permissive(pk) do
          {:ok, a_pt} ->
            c =
              :crypto.hash(:sha512, r_bytes <> pk <> msg)
              |> :binary.decode_unsigned(:little)
              |> rem(@l)

            r_calc =
              s
              |> rem(@l)
              |> Curve25519.double_scalar_mul_base(c, Curve25519.point_neg(a_pt))
              |> Curve25519.encode()

            r_calc == r_bytes

          _ ->
            false
        end
      end
    end
  end

  def verify_byron(<<pk::binary-size(32), _chain_code::binary-size(32)>>, msg, sig)
      when is_binary(msg) and byte_size(sig) == 64 do
    verify_byron(pk, msg, sig)
  end

  def verify_byron(_, _, _), do: false

  defp valid_point_bytes?(@so1), do: false
  defp valid_point_bytes?(@so2), do: false
  defp valid_point_bytes?(@so3), do: false
  defp valid_point_bytes?(@so4), do: false
  defp valid_point_bytes?(@so5), do: false
  defp valid_point_bytes?(@so6), do: false
  defp valid_point_bytes?(@so7), do: false
  defp valid_point_bytes?(@so8), do: false
  defp valid_point_bytes?(@nc1), do: false
  defp valid_point_bytes?(@nc2), do: false

  defp valid_point_bytes?(<<y_low::little-unsigned-size(248), last>>) do
    bor(y_low, bsl(band(last, 0x7F), 248)) < @p
  end
end
