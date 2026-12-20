defmodule Crypto.Pure.Curve25519 do
  import Bitwise

  @compile {:inline, fe_add: 2, fe_sub: 2, fe_neg: 1, fe_mul: 2, fe_sq: 1}

  @p (1 <<< 255) - 19
  @p_minus_2 @p - 2
  @p_plus_3_div_8 div(@p + 3, 8)
  @p_minus_5_div_8 div(@p - 5, 8)
  @l (1 <<< 252) + 27_742_317_777_372_353_535_851_937_790_883_648_493
  @mask255 (1 <<< 255) - 1

  @d 370_957_059_346_694_393_431_380_835_087_545_651_895_421_138_798_432_190_163_887_855_330_859_402_835_55
  @k2 rem(2 * @d, @p)
  @sqrt_m1 196_811_613_767_075_059_568_070_793_049_885_420_154_460_665_159_238_901_627_440_210_731_238_297_847_52
  @a_mont 486_662
  @neg_a_mont @p - @a_mont
  @neg_2a @p - 2 * @a_mont
  @a_mont_sq rem(@a_mont * @a_mont, @p)
  @c_bir 68_534_752_194_975_615_815_793_572_711_976_246_424_827_900_797_856_501_970_469_582_152_896_876_047_42
  @inv_sqrt_2i 387_886_029_976_828_018_342_962_859_046_662_479_710_405_294_243_720_860_912_364_065_385_401_973_023_50
  @inv_sqrt_neg2i 387_886_029_976_828_018_342_962_859_046_662_479_710_405_294_243_720_860_912_364_065_385_401_973_023_51
  @sqrt_2i @p - rem(2 * @sqrt_m1 * @inv_sqrt_2i, @p)
  @sqrt_neg2i rem(2 * @sqrt_m1 * @inv_sqrt_neg2i, @p)

  @bx 151_122_213_495_354_007_725_011_514_095_885_315_114_540_126_930_418_572_060_461_132_839_498_477_622_02
  @by 463_168_356_949_264_781_694_283_940_034_751_631_413_079_938_662_562_256_157_830_336_031_652_518_559_60
  @bt rem(@bx * @by, @p)

  @identity {0, 1, 1, 0}
  @base {@bx, @by, 1, @bt}

  def p, do: @p
  def l, do: @l
  def identity, do: @identity
  def base, do: @base

  def fe_mod(a) do
    r = rem(a, @p)
    if r < 0, do: r + @p, else: r
  end

  def fe_add(a, b) do
    s = a + b
    if s >= @p, do: s - @p, else: s
  end

  def fe_sub(a, b) do
    r = a - b
    if r < 0, do: r + @p, else: r
  end

  def fe_neg(0), do: 0
  def fe_neg(a), do: @p - a

  def fe_mul(a, b) do
    x = a * b
    t1 = band(x, @mask255) + bsr(x, 255) * 19
    t2 = band(t1, @mask255) + bsr(t1, 255) * 19
    if t2 >= @p, do: t2 - @p, else: t2
  end

  def fe_sq(a) do
    x = a * a
    t1 = band(x, @mask255) + bsr(x, 255) * 19
    t2 = band(t1, @mask255) + bsr(t1, 255) * 19
    if t2 >= @p, do: t2 - @p, else: t2
  end

  def fe_inv(0), do: 0

  def fe_inv(a) do
    :crypto.mod_pow(fe_mod(a), @p_minus_2, @p) |> :binary.decode_unsigned()
  end

  def fe_pow(a, e) do
    :crypto.mod_pow(fe_mod(a), e, @p) |> :binary.decode_unsigned()
  end

  def fe_sqrt(x) do
    x = fe_mod(x)
    r = fe_pow(x, @p_plus_3_div_8)
    r2 = fe_sq(r)

    cond do
      r2 == x ->
        {:ok, r}

      r2 == fe_neg(x) ->
        {:ok, fe_mul(r, @sqrt_m1)}

      true ->
        :not_square
    end
  end

  def point_add({x1, y1, z1, t1}, {x2, y2, z2, t2}) do
    a = fe_mul(fe_sub(y1, x1), fe_sub(y2, x2))
    b = fe_mul(fe_add(y1, x1), fe_add(y2, x2))
    c = fe_mul(fe_mul(t1, @k2), t2)
    d = fe_mul(fe_add(z1, z1), z2)
    e = fe_sub(b, a)
    f = fe_sub(d, c)
    g = fe_add(d, c)
    h = fe_add(b, a)

    {
      fe_mul(e, f),
      fe_mul(g, h),
      fe_mul(f, g),
      fe_mul(e, h)
    }
  end

  defp point_add_neg({x1, y1, z1, t1}, {x2, y2, z2, t2}) do
    a = fe_mul(fe_sub(y1, x1), fe_add(y2, x2))
    b = fe_mul(fe_add(y1, x1), fe_sub(y2, x2))
    c = fe_mul(fe_mul(t1, @k2), t2)
    d = fe_mul(fe_add(z1, z1), z2)
    e = fe_sub(b, a)
    f = fe_add(d, c)
    g = fe_sub(d, c)
    h = fe_add(b, a)

    {
      fe_mul(e, f),
      fe_mul(g, h),
      fe_mul(f, g),
      fe_mul(e, h)
    }
  end

  defp point_add_mixed({x1, y1, z1, t1}, {yp2, ym2, k2xy2}) do
    a = fe_mul(fe_sub(y1, x1), ym2)
    b = fe_mul(fe_add(y1, x1), yp2)
    c = fe_mul(t1, k2xy2)
    d = fe_add(z1, z1)
    e = fe_sub(b, a)
    f = fe_sub(d, c)
    g = fe_add(d, c)
    h = fe_add(b, a)

    {
      fe_mul(e, f),
      fe_mul(g, h),
      fe_mul(f, g),
      fe_mul(e, h)
    }
  end

  defp point_add_mixed_neg({x1, y1, z1, t1}, {yp2, ym2, k2xy2}) do
    a = fe_mul(fe_sub(y1, x1), yp2)
    b = fe_mul(fe_add(y1, x1), ym2)
    c = fe_mul(t1, k2xy2)
    d = fe_add(z1, z1)
    e = fe_sub(b, a)
    f = fe_add(d, c)
    g = fe_sub(d, c)
    h = fe_add(b, a)

    {
      fe_mul(e, f),
      fe_mul(g, h),
      fe_mul(f, g),
      fe_mul(e, h)
    }
  end

  def point_double({x1, y1, z1, _t1}) do
    a = fe_sq(x1)
    b = fe_sq(y1)
    z2 = fe_sq(z1)
    c = fe_add(z2, z2)
    d = fe_neg(a)
    e = fe_sub(fe_sub(fe_sq(fe_add(x1, y1)), a), b)
    g = fe_add(d, b)
    f = fe_sub(g, c)
    h = fe_sub(d, b)

    {
      fe_mul(e, f),
      fe_mul(g, h),
      fe_mul(f, g),
      fe_mul(e, h)
    }
  end

  defp point_double_proj({x1, y1, z1, _t1}), do: point_double_proj3({x1, y1, z1})

  defp point_double_proj3({x1, y1, z1}) do
    a = fe_sq(x1)
    b = fe_sq(y1)
    z2 = fe_sq(z1)
    c = fe_add(z2, z2)
    d = fe_neg(a)
    e = fe_sub(fe_sub(fe_sq(fe_add(x1, y1)), a), b)
    g = fe_add(d, b)
    f = fe_sub(g, c)
    h = fe_sub(d, b)
    {fe_mul(e, f), fe_mul(g, h), fe_mul(f, g)}
  end

  defp point_double_ext_from_proj({x1, y1, z1}) do
    a = fe_sq(x1)
    b = fe_sq(y1)
    z2 = fe_sq(z1)
    c = fe_add(z2, z2)
    d = fe_neg(a)
    e = fe_sub(fe_sub(fe_sq(fe_add(x1, y1)), a), b)
    g = fe_add(d, b)
    f = fe_sub(g, c)
    h = fe_sub(d, b)
    {fe_mul(e, f), fe_mul(g, h), fe_mul(f, g), fe_mul(e, h)}
  end

  def point_neg({x, y, z, t}), do: {fe_neg(x), y, z, fe_neg(t)}

  def identity?({x, y, z, _t}) do
    rem(x, @p) == 0 and fe_mod(y - z) == 0
  end

  defp identity_proj?({x, y, z}) do
    rem(x, @p) == 0 and fe_mod(y - z) == 0
  end

  def mul_by_cofactor(pt) do
    pt |> point_double_proj() |> point_double_proj3() |> point_double_ext_from_proj()
  end

  def small_order?(pt) do
    pt |> point_double_proj() |> point_double_proj3() |> point_double_proj3() |> identity_proj?()
  end

  def point_equal?({x1, y1, z1, _}, {x2, y2, z2, _}) do
    fe_mul(x1, z2) == fe_mul(x2, z1) and fe_mul(y1, z2) == fe_mul(y2, z1)
  end

  def encode({x, y, z, _t}) do
    z_inv = fe_inv(z)
    ax = fe_mul(x, z_inv)
    ay = fe_mul(y, z_inv)
    sign = band(ax, 1)
    <<prefix::binary-size(31), last>> = <<ay::little-unsigned-size(256)>>
    prefix <> <<bor(last, bsl(sign, 7))>>
  end

  def batch_encode([]), do: []
  def batch_encode([pt]), do: [encode(pt)]

  def batch_encode(pts) do
    {pairs_rev, prod} =
      Enum.reduce(pts, {[], 1}, fn {x, y, z, _t}, {acc, p} ->
        {[{x, y, z, p} | acc], fe_mul(p, z)}
      end)

    if prod == 0 do
      Enum.map(pts, &encode/1)
    else
      inv0 = fe_inv(prod)

      {encoded, _} =
        Enum.reduce(pairs_rev, {[], inv0}, fn {x, y, z, prefix_prod}, {out, inv} ->
          z_inv = fe_mul(inv, prefix_prod)
          next_inv = fe_mul(inv, z)
          ax = fe_mul(x, z_inv)
          ay = fe_mul(y, z_inv)
          sign = band(ax, 1)
          <<prefix::binary-size(31), last>> = <<ay::little-unsigned-size(256)>>
          bytes = prefix <> <<bor(last, bsl(sign, 7))>>
          {[bytes | out], next_inv}
        end)

      encoded
    end
  end

  def decode(<<prefix::binary-size(31), last>>) do
    sign = bsr(last, 7)
    y = :binary.decode_unsigned(prefix <> <<band(last, 0x7F)>>, :little)

    if y >= @p do
      {:error, :invalid_point}
    else
      decode_with_y(y, sign)
    end
  end

  def decode(_), do: {:error, :invalid_point}

  def decode_permissive(<<prefix::binary-size(31), last>>) do
    sign = bsr(last, 7)
    y = prefix |> Kernel.<>(<<band(last, 0x7F)>>) |> :binary.decode_unsigned(:little) |> fe_mod()
    decode_with_y(y, sign)
  end

  def decode_permissive(_), do: {:error, :invalid_point}

  defp decode_with_y(y, sign) do
    y2 = fe_sq(y)
    u = fe_sub(y2, 1)
    v = fe_add(fe_mul(@d, y2), 1)
    v3 = fe_mul(fe_sq(v), v)
    v7 = fe_mul(fe_sq(v3), v)
    uv3 = fe_mul(u, v3)
    uv7 = fe_mul(u, v7)
    cand = fe_mul(uv3, fe_pow(uv7, @p_minus_5_div_8))
    vx2 = fe_mul(v, fe_sq(cand))

    x_opt =
      cond do
        vx2 == u -> {:ok, cand}
        vx2 == fe_neg(u) -> {:ok, fe_mul(cand, @sqrt_m1)}
        true -> :not_square
      end

    case x_opt do
      {:ok, 0} ->
        if sign == 1 do
          {:error, :invalid_point}
        else
          {:ok, {0, y, 1, 0}}
        end

      {:ok, x} ->
        ax = if band(x, 1) == sign, do: x, else: @p - x
        {:ok, {ax, y, 1, fe_mul(ax, y)}}

      :not_square ->
        {:error, :invalid_point}
    end
  end

  def base_mul(scalar) when is_integer(scalar) do
    s = rem_l(scalar)
    table = base_table()
    do_base_mul_signed(s, 0, table, @identity)
  end

  defp do_base_mul_signed(0, _pos, _table, acc), do: acc

  defp do_base_mul_signed(s, pos, table, acc) do
    byte = band(s, 0xFF)
    rest = bsr(s, 8)

    {next_acc, next_s} =
      cond do
        byte == 0 ->
          {acc, rest}

        byte <= 128 ->
          {point_add_mixed(acc, table |> elem(pos) |> elem(byte)), rest}

        true ->
          {point_add_mixed_neg(acc, table |> elem(pos) |> elem(256 - byte)), rest + 1}
      end

    do_base_mul_signed(next_s, pos + 1, table, next_acc)
  end

  def scalar_mul(pt, scalar) when is_integer(scalar) do
    s = rem_l(scalar)

    if s == 0 do
      @identity
    else
      t = build_window_table(pt)
      scalar_mul_table(t, s)
    end
  end

  def build_window_table(pt) do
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
    {@identity, pt, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16}
  end

  def scalar_mul_table(t, scalar) when is_integer(scalar) do
    s = rem_l(scalar)

    case recode_signed5(s, []) do
      [] ->
        @identity

      [first | rest] ->
        acc0 = elem(t, first)
        do_signed5_mul(rest, t, acc0)
    end
  end

  def double_scalar_mul(s1, p1, s2, p2) when is_integer(s1) and is_integer(s2) do
    k1 = rem_l(s1)
    k2 = rem_l(s2)

    cond do
      k1 == 0 and k2 == 0 ->
        @identity

      k1 == 0 ->
        scalar_mul(p2, k2)

      k2 == 0 ->
        scalar_mul(p1, k1)

      true ->
        t1 = build_window_table(p1)
        t2 = build_window_table(p2)
        d1 = recode_signed5(k1, [])
        d2 = recode_signed5(k2, [])
        len1 = length(d1)
        len2 = length(d2)

        {a1, a2} =
          cond do
            len1 > len2 -> {d1, pad_zeros(len1 - len2, d2)}
            len2 > len1 -> {pad_zeros(len2 - len1, d1), d2}
            true -> {d1, d2}
          end

        do_double_signed5_mul(a1, t1, a2, t2, @identity)
    end
  end

  def double_scalar_mul_base(s_base, s_other, pt)
      when is_integer(s_base) and is_integer(s_other) do
    point_add(base_mul(s_base), scalar_mul(pt, s_other))
  end

  def elligator2_vrf03(<<u32::binary-size(32)>>) do
    r = u32 |> :binary.decode_unsigned(:little) |> band(@mask255) |> fe_mod()
    rq = fe_sq(r)
    r2 = fe_add(rq, rq)
    z = fe_add(1, r2)
    z2 = fe_sq(z)
    h = fe_sub(z2, fe_mul(@a_mont_sq, r2))
    eps_num = fe_mul(@neg_a_mont, fe_mul(h, z))

    {x_ed_raw, u_n} =
      if eps_num == 0 do
        {0, @neg_a_mont}
      else
        w = fe_pow(eps_num, @p_minus_5_div_8)
        t = fe_mul(fe_sq(w), eps_num)

        cond do
          t == 1 ->
            {fe_mul(@c_bir, fe_mul(fe_mul(@neg_a_mont, z), w)), @neg_a_mont}

          t == @p - 1 ->
            inv_v = fe_mul(w, @sqrt_m1)
            {fe_mul(@c_bir, fe_mul(fe_mul(@neg_a_mont, z), inv_v)), @neg_a_mont}

          t == @sqrt_m1 ->
            coeff = fe_mul(@neg_2a, fe_mul(r, z))
            {fe_mul(@c_bir, fe_mul(coeff, fe_mul(w, @inv_sqrt_2i))), fe_mul(@neg_a_mont, r2)}

          true ->
            coeff = fe_mul(@neg_2a, fe_mul(r, z))
            {fe_mul(@c_bir, fe_mul(coeff, fe_mul(w, @inv_sqrt_neg2i))), fe_mul(@neg_a_mont, r2)}
        end
      end

    x_ed = if band(x_ed_raw, 1) == 0, do: x_ed_raw, else: fe_neg(x_ed_raw)
    den = fe_add(u_n, z)

    if den == 0 do
      @identity
    else
      num = fe_sub(u_n, z)
      mul_by_cofactor({fe_mul(x_ed, den), num, den, fe_mul(x_ed, num)})
    end
  end

  def elligator2_vrf13(r_int) when is_integer(r_int) do
    r = fe_mod(r_int)
    rq = fe_sq(r)
    r2 = fe_add(rq, rq)
    denom = fe_inv(fe_add(1, r2))
    x1 = fe_mul(@neg_a_mont, denom)
    gx1 = fe_mul(x1, fe_add(fe_add(fe_sq(x1), fe_mul(@a_mont, x1)), 1))

    {u, v0, target} =
      if gx1 == 0 do
        {x1, 0, 1}
      else
        r0 = fe_pow(gx1, @p_plus_3_div_8)
        r0_2 = fe_sq(r0)

        cond do
          r0_2 == gx1 ->
            {x1, r0, 1}

          r0_2 == fe_neg(gx1) ->
            {x1, fe_mul(r0, @sqrt_m1), 1}

          r0_2 == fe_mul(@sqrt_m1, gx1) ->
            {fe_neg(fe_add(x1, @a_mont)), fe_mul(fe_mul(r0, r), @sqrt_neg2i), 0}

          true ->
            {fe_neg(fe_add(x1, @a_mont)), fe_mul(fe_mul(r0, r), @sqrt_2i), 0}
        end
      end

    v = if band(v0, 1) == target, do: v0, else: fe_neg(v0)

    if v == 0 or u == @p - 1 do
      @identity
    else
      a = fe_mul(@c_bir, u)
      b = v
      c = fe_sub(u, 1)
      d = fe_add(u, 1)
      mul_by_cofactor({fe_mul(a, d), fe_mul(c, b), fe_mul(b, d), fe_mul(a, c)})
    end
  end

  def clamp_scalar(<<b0, mid::binary-size(30), b31>>) do
    c0 = band(b0, 248)
    c31 = b31 |> band(127) |> bor(64)
    :binary.decode_unsigned(<<c0, mid::binary, c31>>, :little)
  end

  defp rem_l(s) do
    r = rem(s, @l)
    if r < 0, do: r + @l, else: r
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

  defp pad_zeros(0, list), do: list
  defp pad_zeros(n, list), do: pad_zeros(n - 1, [0 | list])

  defp double5_ext(pt) do
    pt
    |> point_double_proj()
    |> point_double_proj3()
    |> point_double_proj3()
    |> point_double_proj3()
    |> point_double_ext_from_proj()
  end

  defp do_signed5_mul([], _t, acc), do: acc

  defp do_signed5_mul([d | rest], t, acc) do
    next =
      cond do
        d == 0 ->
          double5_ext(acc)

        d > 0 ->
          acc |> double5_ext() |> point_add(elem(t, d))

        true ->
          acc |> double5_ext() |> point_add_neg(elem(t, -d))
      end

    do_signed5_mul(rest, t, next)
  end

  defp do_double_signed5_mul([], _t1, [], _t2, acc), do: acc

  defp do_double_signed5_mul([d1 | r1], t1, [d2 | r2], t2, acc) do
    shifted = double5_ext(acc)

    a1 =
      cond do
        d1 == 0 -> shifted
        d1 > 0 -> point_add(shifted, elem(t1, d1))
        true -> point_add_neg(shifted, elem(t1, -d1))
      end

    a2 =
      cond do
        d2 == 0 -> a1
        d2 > 0 -> point_add(a1, elem(t2, d2))
        true -> point_add_neg(a1, elem(t2, -d2))
      end

    do_double_signed5_mul(r1, t1, r2, t2, a2)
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
    {windows_rev, _} =
      Enum.reduce(0..31, {[], @base}, fn _pos, {acc, cur} ->
        w = build_mixed_window_128(cur)

        next_cur =
          cur
          |> point_double_proj()
          |> point_double_proj3()
          |> point_double_proj3()
          |> point_double_proj3()
          |> point_double_proj3()
          |> point_double_proj3()
          |> point_double_proj3()
          |> point_double_ext_from_proj()

        {[w | acc], next_cur}
      end)

    windows_rev |> Enum.reverse() |> List.to_tuple()
  end

  defp build_mixed_window_128(pt) do
    {pts_rev, prod, _} =
      Enum.reduce(1..128, {[], 1, pt}, fn _i, {acc, p, cur} ->
        {x, y, z, _t} = cur
        {[{x, y, z, p} | acc], fe_mul(p, z), point_add(cur, pt)}
      end)

    inv0 = fe_inv(prod)

    {mixed_list, _} =
      Enum.reduce(pts_rev, {[], inv0}, fn {x, y, z, prefix_prod}, {out, inv} ->
        z_inv = fe_mul(inv, prefix_prod)
        next_inv = fe_mul(inv, z)
        ax = fe_mul(x, z_inv)
        ay = fe_mul(y, z_inv)
        yp = fe_add(ay, ax)
        ym = fe_sub(ay, ax)
        k2xy = fe_mul(@k2, fe_mul(ax, ay))
        {[{yp, ym, k2xy} | out], next_inv}
      end)

    [{0, 0, 0} | mixed_list] |> List.to_tuple()
  end
end
