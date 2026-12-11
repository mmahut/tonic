defmodule Crypto.Pure.Secp256k1 do
  import Bitwise

  @compile {:inline, fp_add: 2, fp_sub: 2, fp_neg: 1, fp_mul: 2, fp_sq: 1}

  @p 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
  @mask256 (1 <<< 256) - 1
  @c_p 0x1000003D1
  @p_minus_2 @p - 2
  @p_plus_1_div_4 div(@p + 1, 4)
  @n 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
  @half_n div(@n, 2)

  @gx 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
  @gy 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

  @infinity {0, 1, 0}
  @base {@gx, @gy, 1}

  @challenge_tag :crypto.hash(:sha256, "BIP0340/challenge")
  @challenge_prefix <<@challenge_tag::binary, @challenge_tag::binary>>

  def ecdsa_verify(vkey, _msg_hash, _sig) when byte_size(vkey) != 33, do: {:error, :invalid_key}

  def ecdsa_verify(_vkey, msg_hash, _sig) when byte_size(msg_hash) != 32,
    do: {:error, :invalid_message}

  def ecdsa_verify(_vkey, _msg_hash, sig) when byte_size(sig) != 64,
    do: {:error, :invalid_signature}

  def ecdsa_verify(<<prefix, x::big-unsigned-size(256)>> = vkey, msg_hash, sig)
      when prefix in [2, 3] do
    if x >= @p or lift_x(x) == :error do
      {:error, :invalid_key}
    else
      <<r::big-unsigned-size(256), s::big-unsigned-size(256)>> = sig

      cond do
        r >= @n or s >= @n ->
          {:error, :invalid_signature}

        r == 0 or s == 0 or s > @half_n ->
          {:ok, false}

        true ->
          der = encode_der(r, s)
          {:ok, :crypto.verify(:ecdsa, :sha256, {:digest, msg_hash}, der, [vkey, :secp256k1])}
      end
    end
  end

  def ecdsa_verify(_vkey, _msg_hash, _sig), do: {:error, :invalid_key}

  def schnorr_verify(vkey, _msg, _sig) when byte_size(vkey) != 32, do: {:error, :invalid_key}
  def schnorr_verify(_vkey, msg, _sig) when not is_binary(msg), do: {:error, :invalid_signature}
  def schnorr_verify(_vkey, _msg, sig) when byte_size(sig) != 64, do: {:error, :invalid_signature}

  def schnorr_verify(<<pk_x::big-unsigned-size(256)>> = vkey, msg, sig) do
    case lift_x(pk_x) do
      :error ->
        {:error, :invalid_key}

      {:ok, pk_y} ->
        <<r_bytes::binary-size(32), s_bytes::binary-size(32)>> = sig
        r = :binary.decode_unsigned(r_bytes, :big)
        s = :binary.decode_unsigned(s_bytes, :big)

        if r >= @p or s >= @n do
          {:ok, false}
        else
          e =
            :crypto.hash(
              :sha256,
              <<@challenge_prefix::binary, r_bytes::binary, vkey::binary, msg::binary>>
            )
            |> :binary.decode_unsigned(:big)
            |> rem(@n)

          neg_p = {pk_x, fp_neg(pk_y), 1}
          {rx, ry, rz} = point_add(base_mul(s), scalar_mul(neg_p, e))

          if rz == 0 do
            {:ok, false}
          else
            rz2 = fp_sq(rz)

            if rx != fp_mul(r, rz2) do
              {:ok, false}
            else
              z_inv = fp_inv(rz)
              z_inv3 = fp_mul(fp_sq(z_inv), z_inv)
              ay = fp_mul(ry, z_inv3)
              {:ok, band(ay, 1) == 0}
            end
          end
        end
    end
  end

  defp lift_x(x) when x < @p do
    c = fp_add(fp_mul(fp_sq(x), x), 7)
    y = :crypto.mod_pow(c, @p_plus_1_div_4, @p) |> :binary.decode_unsigned(:big)

    if fp_sq(y) == c do
      {:ok, if(band(y, 1) == 0, do: y, else: @p - y)}
    else
      :error
    end
  end

  defp lift_x(_), do: :error

  defp encode_der(r, s) do
    rb = encode_der_int(r)
    sb = encode_der_int(s)
    seq = <<0x02, byte_size(rb), rb::binary, 0x02, byte_size(sb), sb::binary>>
    <<0x30, byte_size(seq), seq::binary>>
  end

  defp encode_der_int(v) do
    bytes = :binary.encode_unsigned(v, :big)
    if :binary.first(bytes) >= 0x80, do: <<0, bytes::binary>>, else: bytes
  end

  defp fp_add(a, b) do
    s = a + b
    if s >= @p, do: s - @p, else: s
  end

  defp fp_sub(a, b) do
    r = a - b
    if r < 0, do: r + @p, else: r
  end

  defp fp_neg(0), do: 0
  defp fp_neg(a), do: @p - a

  defp fp_mul(a, b) do
    x = a * b
    t1 = band(x, @mask256) + bsr(x, 256) * @c_p
    t2 = band(t1, @mask256) + bsr(t1, 256) * @c_p
    if t2 >= @p, do: t2 - @p, else: t2
  end

  defp fp_sq(a) do
    x = a * a
    t1 = band(x, @mask256) + bsr(x, 256) * @c_p
    t2 = band(t1, @mask256) + bsr(t1, 256) * @c_p
    if t2 >= @p, do: t2 - @p, else: t2
  end

  defp fp_inv(a), do: :crypto.mod_pow(rem(a, @p), @p_minus_2, @p) |> :binary.decode_unsigned(:big)

  defp double_val(a), do: fp_add(a, a)

  defp point_neg({_, _, 0}), do: @infinity
  defp point_neg({x, y, z}), do: {x, fp_neg(y), z}

  defp point_double({_, _, 0}), do: @infinity
  defp point_double({_, 0, _}), do: @infinity

  defp point_double({x, y, z}) do
    y2 = fp_sq(y)
    xy2 = fp_mul(x, y2)
    s = xy2 |> double_val() |> double_val()
    x2 = fp_sq(x)
    m = fp_add(fp_add(x2, x2), x2)
    x3 = fp_sub(fp_sq(m), double_val(s))
    y4 = fp_sq(y2)
    y4_8 = y4 |> double_val() |> double_val() |> double_val()
    y3 = fp_sub(fp_mul(m, fp_sub(s, x3)), y4_8)
    z3 = fp_mul(double_val(y), z)
    {x3, y3, z3}
  end

  defp point_add({_, _, 0}, q), do: q
  defp point_add(p, {_, _, 0}), do: p

  defp point_add({x1, y1, z1} = p, {x2, y2, z2}) do
    z1z1 = fp_sq(z1)
    z2z2 = fp_sq(z2)
    u1 = fp_mul(x1, z2z2)
    u2 = fp_mul(x2, z1z1)
    s1 = fp_mul(y1, fp_mul(z2, z2z2))
    s2 = fp_mul(y2, fp_mul(z1, z1z1))

    if u1 == u2 do
      if s1 == s2 do
        point_double(p)
      else
        @infinity
      end
    else
      h = fp_sub(u2, u1)
      i = fp_sq(double_val(h))
      j = fp_mul(h, i)
      r = fp_sub(s2, s1) |> double_val()
      v = fp_mul(u1, i)
      x3 = fp_sub(fp_sub(fp_sq(r), j), double_val(v))
      y3 = fp_sub(fp_mul(r, fp_sub(v, x3)), double_val(fp_mul(s1, j)))
      z3 = fp_mul(fp_sub(fp_sq(fp_add(z1, z2)), fp_add(z1z1, z2z2)), h)
      {x3, y3, z3}
    end
  end

  defp point_add_mixed({_, _, 0}, {x2, y2}), do: {x2, y2, 1}

  defp point_add_mixed({x1, y1, z1} = p, {x2, y2}) do
    z1z1 = fp_sq(z1)
    u2 = fp_mul(x2, z1z1)
    s2 = fp_mul(y2, fp_mul(z1, z1z1))

    if x1 == u2 do
      if y1 == s2 do
        point_double(p)
      else
        @infinity
      end
    else
      h = fp_sub(u2, x1)
      i = fp_sq(double_val(h))
      j = fp_mul(h, i)
      r = fp_sub(s2, y1) |> double_val()
      v = fp_mul(x1, i)
      x3 = fp_sub(fp_sub(fp_sq(r), j), double_val(v))
      y3 = fp_sub(fp_mul(r, fp_sub(v, x3)), double_val(fp_mul(y1, j)))
      z3 = fp_mul(double_val(z1), h)
      {x3, y3, z3}
    end
  end

  defp point_add_mixed_neg(p, {x2, y2}), do: point_add_mixed(p, {x2, fp_neg(y2)})

  defp base_mul(0), do: @infinity

  defp base_mul(s) do
    k = rem_n(s)
    {windows, w32} = base_table()
    do_base_mul_signed(k, 0, windows, w32, @infinity)
  end

  defp do_base_mul_signed(0, _pos, _windows, _w32, acc), do: acc

  defp do_base_mul_signed(s, 32, _windows, w32, acc) do
    if band(s, 1) == 1, do: point_add_mixed(acc, w32), else: acc
  end

  defp do_base_mul_signed(s, pos, windows, w32, acc) do
    byte = band(s, 0xFF)
    rest = bsr(s, 8)

    {next_acc, next_s} =
      cond do
        byte == 0 ->
          {acc, rest}

        byte <= 128 ->
          {point_add_mixed(acc, windows |> elem(pos) |> elem(byte)), rest}

        true ->
          {point_add_mixed_neg(acc, windows |> elem(pos) |> elem(256 - byte)), rest + 1}
      end

    do_base_mul_signed(next_s, pos + 1, windows, w32, next_acc)
  end

  defp scalar_mul(_pt, 0), do: @infinity

  defp scalar_mul(pt, s) do
    k = rem_n(s)

    case recode_signed5(k, []) do
      [] ->
        @infinity

      [first | rest] ->
        t = build_window_table16(pt)
        do_signed5_mul(rest, t, elem(t, first))
    end
  end

  defp rem_n(s) do
    v = rem(s, @n)
    if v < 0, do: v + @n, else: v
  end

  defp recode_signed5(0, acc), do: acc

  defp recode_signed5(s, acc) do
    d = band(s, 31)
    s1 = bsr(s, 5)

    if d >= 16 do
      recode_signed5(s1 + 1, [d - 32 | acc])
    else
      recode_signed5(s1, [d | acc])
    end
  end

  defp do_signed5_mul([], _t, acc), do: acc

  defp do_signed5_mul([d | rest], t, acc) do
    shifted =
      acc
      |> point_double()
      |> point_double()
      |> point_double()
      |> point_double()
      |> point_double()

    next =
      cond do
        d == 0 -> shifted
        d > 0 -> point_add(shifted, elem(t, d))
        true -> point_add(shifted, point_neg(elem(t, -d)))
      end

    do_signed5_mul(rest, t, next)
  end

  defp build_window_table16(pt) do
    p2 = point_double(pt)
    p3 = point_add(p2, pt)
    p4 = point_double(p2)
    p5 = point_add(p4, pt)
    p6 = point_double(p3)
    p7 = point_add(p6, pt)
    p8 = point_double(p4)
    p9 = point_add(p8, pt)
    p10 = point_double(p5)
    p11 = point_add(p10, pt)
    p12 = point_double(p6)
    p13 = point_add(p12, pt)
    p14 = point_double(p7)
    p15 = point_add(p14, pt)
    p16 = point_double(p8)
    {@infinity, pt, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16}
  end

  defp base_table do
    case :persistent_term.get({__MODULE__, :base_table_s8}, :undefined) do
      :undefined ->
        table = generate_base_table()
        :persistent_term.put({__MODULE__, :base_table_s8}, table)
        table

      table ->
        table
    end
  end

  defp generate_base_table do
    {windows_rev, g256} =
      Enum.reduce(0..31, {[], @base}, fn _pos, {acc, cur} ->
        w = build_mixed_window_128(cur)

        next_cur =
          cur
          |> point_double()
          |> point_double()
          |> point_double()
          |> point_double()
          |> point_double()
          |> point_double()
          |> point_double()
          |> point_double()

        {[w | acc], next_cur}
      end)

    {wx, wy, wz} = g256
    z_inv = fp_inv(wz)
    z2 = fp_sq(z_inv)
    z3 = fp_mul(z2, z_inv)
    w32 = {fp_mul(wx, z2), fp_mul(wy, z3)}
    {windows_rev |> Enum.reverse() |> List.to_tuple(), w32}
  end

  defp build_mixed_window_128(pt) do
    {pts_rev, prod, _} =
      Enum.reduce(1..128, {[], 1, pt}, fn _i, {acc, p, cur} ->
        {x, y, z} = cur
        {[{x, y, z, p} | acc], fp_mul(p, z), point_add(cur, pt)}
      end)

    inv0 = fp_inv(prod)

    {affine_list, _} =
      Enum.reduce(pts_rev, {[], inv0}, fn {x, y, z, prefix_prod}, {out, inv} ->
        z_inv = fp_mul(inv, prefix_prod)
        next_inv = fp_mul(inv, z)
        z2 = fp_sq(z_inv)
        z3 = fp_mul(z2, z_inv)
        {[{fp_mul(x, z2), fp_mul(y, z3)} | out], next_inv}
      end)

    [{0, 0} | affine_list] |> List.to_tuple()
  end
end
