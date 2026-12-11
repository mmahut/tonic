defmodule Crypto.Pure.Bls12381.G2 do
  import Bitwise

  alias Crypto.Pure.Bls12381.{Fp, Fp2}

  @p Fp.p()
  @r Fp.r_order()
  @b_twist {4, 4}

  @psi_x {0,
          400_240_955_522_166_739_262_431_043_500_668_864_393_550_311_830_558_643_827_117_139_584_297_115_748_038_137_701_540_598_005_353_935_841_713_554_093_943_7}
  @psi_y {297_367_740_898_656_104_344_246_534_652_010_887_917_204_288_300_924_998_917_641_501_809_142_080_719_218_263_856_711_631_857_647_264_934_701_591_769_053_0,
          102_873_214_623_510_634_997_532_447_921_579_527_738_483_993_692_975_789_615_564_311_803_261_084_329_865_522_587_557_131_055_254_301_469_087_835_486_925_7}

  @infinity {Fp2.zero(), Fp2.one(), Fp2.zero()}
  @zero_uncompressed <<0x40, 0::1528>>
  @zero_compressed <<0xC0, 0::760>>

  def infinity, do: @infinity

  def is_zero?({_, _, {0, 0}}), do: true
  def is_zero?(_), do: false

  def add_bytes(a, b) do
    with {:ok, p1} <- deserialize(a),
         {:ok, p2} <- deserialize(b) do
      {:ok, serialize(add(p1, p2))}
    end
  end

  def neg_bytes(a) do
    with {:ok, p1} <- deserialize(a) do
      {:ok, serialize(neg(p1))}
    end
  end

  def scalar_mul_bytes(scalar, a) when is_integer(scalar) do
    with {:ok, p1} <- deserialize(a) do
      {:ok, serialize(scalar_mul(p1, scalar))}
    end
  end

  def equal_bytes(a, b) do
    with {:ok, p1} <- deserialize(a),
         {:ok, p2} <- deserialize(b) do
      {:ok, equal?(p1, p2)}
    end
  end

  def compress_bytes(a) do
    with {:ok, p1} <- deserialize(a) do
      {:ok, compress(p1)}
    end
  end

  def uncompress_bytes(a) do
    with {:ok, p1} <- uncompress(a) do
      {:ok, serialize(p1)}
    end
  end

  def ensure_point({{_, _}, {_, _}, {_, _}} = pt), do: {:ok, pt}
  def ensure_point(bytes) when is_binary(bytes), do: deserialize(bytes)
  def ensure_point(_), do: {:error, :invalid_point}

  def multi_scalar_mul_points(scalars, points) when is_list(scalars) and is_list(points) do
    n = min(length(scalars), length(points))
    pairs = Enum.zip(Enum.take(scalars, n), Enum.take(points, n))

    Enum.reduce_while(pairs, {:ok, []}, fn
      {s, pt_val}, {:ok, acc} when is_integer(s) ->
        case ensure_point(pt_val) do
          {:ok, pt} ->
            k = normalize_scalar(s)

            if k == 0 or is_zero?(pt),
              do: {:cont, {:ok, acc}},
              else: {:cont, {:ok, [{k, pt} | acc]}}

          err ->
            {:halt, err}
        end

      _, _ ->
        {:halt, {:error, :invalid_length}}
    end)
    |> case do
      {:ok, []} ->
        {:ok, @infinity}

      {:ok, [{k, pt}]} ->
        {:ok, scalar_mul(pt, k)}

      {:ok, active_pairs} ->
        {:ok, active_pairs |> straus_msm()}

      err ->
        err
    end
  end

  def multi_scalar_mul_bytes(scalars, points) when is_list(scalars) and is_list(points) do
    n = min(length(scalars), length(points))
    pairs = Enum.zip(Enum.take(scalars, n), Enum.take(points, n))

    Enum.reduce_while(pairs, {:ok, []}, fn
      {s, pt_bytes}, {:ok, acc} when is_integer(s) ->
        case deserialize(pt_bytes) do
          {:ok, pt} ->
            k = normalize_scalar(s)

            if k == 0 or is_zero?(pt),
              do: {:cont, {:ok, acc}},
              else: {:cont, {:ok, [{k, pt} | acc]}}

          err ->
            {:halt, err}
        end

      _, _ ->
        {:halt, {:error, :invalid_length}}
    end)
    |> case do
      {:ok, []} ->
        {:ok, @zero_uncompressed}

      {:ok, [{k, pt}]} ->
        {:ok, pt |> scalar_mul(k) |> serialize()}

      {:ok, active_pairs} ->
        {:ok, active_pairs |> straus_msm() |> serialize()}

      err ->
        err
    end
  end

  def neg({_, _, {0, 0}}), do: @infinity
  def neg({x, y, z}), do: {x, Fp2.neg(y), z}

  def double({_, _, {0, 0}}), do: @infinity
  def double({_, {0, 0}, _}), do: @infinity

  def double({x, y, z}) do
    a = Fp2.sq(x)
    b = Fp2.sq(y)
    c = Fp2.sq(b)
    t = Fp2.sub(Fp2.sq(Fp2.add(x, b)), Fp2.add(a, c))
    d = Fp2.add(t, t)
    e = Fp2.add(Fp2.add(a, a), a)
    f = Fp2.sq(e)
    x3 = Fp2.sub(f, Fp2.add(d, d))
    c2 = Fp2.add(c, c)
    c4 = Fp2.add(c2, c2)
    c8 = Fp2.add(c4, c4)
    y3 = Fp2.sub(Fp2.mul(e, Fp2.sub(d, x3)), c8)
    z3 = Fp2.mul(Fp2.add(y, y), z)
    {x3, y3, z3}
  end

  def add({_, _, {0, 0}}, q), do: q
  def add(p, {_, _, {0, 0}}), do: p

  def add({x1, y1, z1} = p, {x2, y2, {1, 0}}) do
    z1z1 = Fp2.sq(z1)
    u2 = Fp2.mul(x2, z1z1)
    s2 = Fp2.mul(y2, Fp2.mul(z1, z1z1))

    if x1 == u2 do
      if y1 == s2 do
        double(p)
      else
        @infinity
      end
    else
      h = Fp2.sub(u2, x1)
      i = Fp2.sq(Fp2.add(h, h))
      j = Fp2.mul(h, i)
      s_diff = Fp2.sub(s2, y1)
      r = Fp2.add(s_diff, s_diff)
      v = Fp2.mul(x1, i)
      x3 = Fp2.sub(Fp2.sub(Fp2.sq(r), j), Fp2.add(v, v))
      y3 = Fp2.sub(Fp2.mul(r, Fp2.sub(v, x3)), Fp2.mul(Fp2.add(y1, y1), j))
      z3 = Fp2.mul(Fp2.add(z1, z1), h)
      {x3, y3, z3}
    end
  end

  def add({x1, y1, z1} = p, {x2, y2, z2}) do
    z1z1 = Fp2.sq(z1)
    z2z2 = Fp2.sq(z2)
    u1 = Fp2.mul(x1, z2z2)
    u2 = Fp2.mul(x2, z1z1)
    s1 = Fp2.mul(y1, Fp2.mul(z2, z2z2))
    s2 = Fp2.mul(y2, Fp2.mul(z1, z1z1))

    if u1 == u2 do
      if s1 == s2 do
        double(p)
      else
        @infinity
      end
    else
      h = Fp2.sub(u2, u1)
      i = Fp2.sq(Fp2.add(h, h))
      j = Fp2.mul(h, i)
      s_diff = Fp2.sub(s2, s1)
      r = Fp2.add(s_diff, s_diff)
      v = Fp2.mul(u1, i)
      x3 = Fp2.sub(Fp2.sub(Fp2.sq(r), j), Fp2.add(v, v))
      y3 = Fp2.sub(Fp2.mul(r, Fp2.sub(v, x3)), Fp2.mul(Fp2.add(s1, s1), j))
      z3 = Fp2.mul(Fp2.sub(Fp2.sq(Fp2.add(z1, z2)), Fp2.add(z1z1, z2z2)), h)
      {x3, y3, z3}
    end
  end

  def equal?({_, _, {0, 0}}, {_, _, {0, 0}}), do: true
  def equal?({_, _, {0, 0}}, _), do: false
  def equal?(_, {_, _, {0, 0}}), do: false

  def equal?({x1, y1, z1}, {x2, y2, z2}) do
    z1z1 = Fp2.sq(z1)
    z2z2 = Fp2.sq(z2)
    u1 = Fp2.mul(x1, z2z2)
    u2 = Fp2.mul(x2, z1z1)
    s1 = Fp2.mul(y1, Fp2.mul(z2, z2z2))
    s2 = Fp2.mul(y2, Fp2.mul(z1, z1z1))
    u1 == u2 and s1 == s2
  end

  def scalar_mul(_pt, 0), do: @infinity
  def scalar_mul({_, _, {0, 0}}, _s), do: @infinity

  def scalar_mul(pt, s) do
    k = normalize_scalar(s)

    case recode_signed5(k, []) do
      [] ->
        @infinity

      [first | rest] ->
        t = build_window_table16(pt)
        do_signed5_mul(rest, t, elem(t, first))
    end
  end

  defp normalize_scalar(s) do
    v = rem(s, @r)
    if v < 0, do: v + @r, else: v
  end

  defp build_window_table8(pt) do
    p2 = double(pt)
    p3 = add(p2, pt)
    p4 = double(p2)
    p5 = add(p4, pt)
    p6 = double(p3)
    p7 = add(p6, pt)
    p8 = double(p4)
    {@infinity, pt, p2, p3, p4, p5, p6, p7, p8}
  end

  defp build_window_table16(pt) do
    p2 = double(pt)
    p3 = add(p2, pt)
    p4 = double(p2)
    p5 = add(p4, pt)
    p6 = double(p3)
    p7 = add(p6, pt)
    p8 = double(p4)
    p9 = add(p8, pt)
    p10 = double(p5)
    p11 = add(p10, pt)
    p12 = double(p6)
    p13 = add(p12, pt)
    p14 = double(p7)
    p15 = add(p14, pt)
    p16 = double(p8)
    {@infinity, pt, p2, p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16}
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

  defp recode_signed4(0, acc), do: acc

  defp recode_signed4(s, acc) do
    d = band(s, 15)
    s1 = bsr(s, 4)

    if d >= 8 do
      recode_signed4(s1 + 1, [d - 16 | acc])
    else
      recode_signed4(s1, [d | acc])
    end
  end

  defp do_signed5_mul([], _t, acc), do: acc

  defp do_signed5_mul([d | rest], t, acc) do
    shifted = acc |> double() |> double() |> double() |> double() |> double()

    next =
      cond do
        d == 0 -> shifted
        d > 0 -> add(shifted, elem(t, d))
        true -> add(shifted, neg(elem(t, -d)))
      end

    do_signed5_mul(rest, t, next)
  end

  defp straus_msm(pairs) do
    prepared =
      Enum.map(pairs, fn {k, pt} ->
        digits = recode_signed4(k, [])
        {length(digits), digits, build_window_table8(pt)}
      end)

    max_len = prepared |> Enum.map(&elem(&1, 0)) |> Enum.max()

    padded =
      Enum.map(prepared, fn {len, digits, table} ->
        {pad_zeros(max_len - len, digits), table}
      end)

    do_straus_msm(padded, max_len, @infinity)
  end

  defp pad_zeros(0, list), do: list
  defp pad_zeros(n, list), do: pad_zeros(n - 1, [0 | list])

  defp do_straus_msm(_state, 0, acc), do: acc

  defp do_straus_msm(state, remaining, acc) do
    shifted = acc |> double() |> double() |> double() |> double()

    {next_acc, next_state_rev} =
      Enum.reduce(state, {shifted, []}, fn {[d | rest], table}, {cur_acc, rest_acc} ->
        updated =
          cond do
            d == 0 -> cur_acc
            d > 0 -> add(cur_acc, elem(table, d))
            true -> add(cur_acc, neg(elem(table, -d)))
          end

        {updated, [{rest, table} | rest_acc]}
      end)

    do_straus_msm(Enum.reverse(next_state_rev), remaining - 1, next_acc)
  end

  def to_affine({_, _, {0, 0}}), do: :infinity
  def to_affine({x, y, {1, 0}}), do: {x, y}

  def to_affine({x, y, z}) do
    z_inv = Fp2.inv(z)
    z_inv2 = Fp2.sq(z_inv)
    z_inv3 = Fp2.mul(z_inv2, z_inv)
    {Fp2.mul(x, z_inv2), Fp2.mul(y, z_inv3)}
  end

  def psi({_, _, {0, 0}}), do: @infinity

  def psi({x, y, z}) do
    {Fp2.mul(Fp2.conj(x), @psi_x), Fp2.mul(Fp2.conj(y), @psi_y), Fp2.conj(z)}
  end

  def in_subgroup?({_, _, {0, 0}}), do: true

  def in_subgroup?(pt) do
    is_zero?(add(psi(pt), times_z_abs(pt)))
  end

  defp times_z_abs(pt) do
    pt
    |> double()
    |> add(pt)
    |> double_n(2)
    |> add(pt)
    |> double_n(3)
    |> add(pt)
    |> double_n(9)
    |> add(pt)
    |> double_n(32)
    |> add(pt)
    |> double_n(16)
  end

  defp double_n(pt, 0), do: pt
  defp double_n(pt, n), do: double_n(double(pt), n - 1)

  def serialize({_, _, {0, 0}}), do: @zero_uncompressed

  def serialize(pt) do
    {{x0, x1}, {y0, y1}} = to_affine(pt)

    <<x1::big-unsigned-size(384), x0::big-unsigned-size(384), y1::big-unsigned-size(384),
      y0::big-unsigned-size(384)>>
  end

  def compress({_, _, {0, 0}}), do: @zero_compressed

  def compress(pt) do
    {{x0, x1}, y} = to_affine(pt)
    <<top, rest_c1::binary-size(47)>> = <<x1::big-unsigned-size(384)>>
    flag = if Fp2.lex_largest?(y), do: 0xA0, else: 0x80
    <<bor(top, flag), rest_c1::binary, x0::big-unsigned-size(384)>>
  end

  def deserialize(bytes) when byte_size(bytes) != 192, do: {:error, :invalid_point}

  def deserialize(<<head, rest::binary-size(191)>>) do
    c_flag = band(head, 0x80) != 0
    i_flag = band(head, 0x40) != 0
    s_flag = band(head, 0x20) != 0

    if c_flag or s_flag do
      {:error, :invalid_point}
    else
      if i_flag do
        if head != 0x40 or rest != <<0::1528>> do
          {:error, :invalid_point}
        else
          {:ok, @infinity}
        end
      else
        <<x1_rest::binary-size(47), x0::big-unsigned-size(384), y1::big-unsigned-size(384),
          y0::big-unsigned-size(384)>> = rest

        x1 = :binary.decode_unsigned(<<band(head, 0x1F), x1_rest::binary>>, :big)
        check_affine_point({x0, x1}, {y0, y1})
      end
    end
  end

  def uncompress(bytes) when byte_size(bytes) != 96, do: {:error, :invalid_length}

  def uncompress(<<head, rest::binary-size(95)>>) do
    c_flag = band(head, 0x80) != 0
    i_flag = band(head, 0x40) != 0
    s_flag = band(head, 0x20) != 0

    if not c_flag do
      {:error, :invalid_point}
    else
      if i_flag do
        if s_flag or head != 0xC0 or rest != <<0::760>> do
          {:error, :invalid_point}
        else
          {:ok, @infinity}
        end
      else
        <<x1_rest::binary-size(47), x0::big-unsigned-size(384)>> = rest
        x1 = :binary.decode_unsigned(<<band(head, 0x1F), x1_rest::binary>>, :big)

        if x0 >= @p or x1 >= @p do
          {:error, :invalid_point}
        else
          x = {x0, x1}
          rhs = Fp2.add(Fp2.mul(x, Fp2.sq(x)), @b_twist)

          case Fp2.sqrt(rhs) do
            :not_square ->
              {:error, :invalid_point}

            {:ok, y0} ->
              y = if Fp2.lex_largest?(y0) == s_flag, do: y0, else: Fp2.neg(y0)
              pt = {x, y, Fp2.one()}
              if in_subgroup?(pt), do: {:ok, pt}, else: {:error, :not_in_subgroup}
          end
        end
      end
    end
  end

  defp check_affine_point({x0, x1} = x, {y0, y1} = y) do
    if x0 >= @p or x1 >= @p or y0 >= @p or y1 >= @p do
      {:error, :invalid_point}
    else
      if Fp2.sq(y) != Fp2.add(Fp2.mul(x, Fp2.sq(x)), @b_twist) do
        {:error, :invalid_point}
      else
        pt = {x, y, Fp2.one()}
        if in_subgroup?(pt), do: {:ok, pt}, else: {:error, :not_in_subgroup}
      end
    end
  end
end
