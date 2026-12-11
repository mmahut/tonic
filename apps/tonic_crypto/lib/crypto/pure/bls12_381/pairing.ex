defmodule Crypto.Pure.Bls12381.Pairing do
  alias Crypto.Pure.Bls12381.{Fp, Fp2, Fp12, G1, G2}

  def miller_loop(g1_val, g2_val) do
    with {:ok, p1} <- G1.ensure_point(g1_val),
         {:ok, p2} <- G2.ensure_point(g2_val) do
      if G1.is_zero?(p1) or G2.is_zero?(p2) do
        {:ok, Fp12.one()}
      else
        {px, py} = G1.to_affine(p1)
        {qx, qy} = G2.to_affine(p2)
        px2 = {Fp.neg(Fp.add(px, px)), Fp.add(py, py)}
        q = {qx, qy}
        t = {qx, qy, Fp2.one()}

        {line0, t} = line_dbl(t, px2)
        {l0, l1, l4} = line0
        ret = {{l0, l1, Fp2.zero()}, {Fp2.zero(), l4, Fp2.zero()}}

        {ret, t} = add_n_dbl(ret, t, q, px2, 2)
        {ret, t} = add_n_dbl(ret, t, q, px2, 3)
        {ret, t} = add_n_dbl(ret, t, q, px2, 9)
        {ret, t} = add_n_dbl(ret, t, q, px2, 32)
        {ret, _t} = add_n_dbl(ret, t, q, px2, 16)

        {:ok, Fp12.conj(ret)}
      end
    end
  end

  def miller_loop_bytes(g1_bytes, g2_bytes) do
    with {:ok, ml} <- miller_loop(g1_bytes, g2_bytes) do
      {:ok, Fp12.serialize(ml)}
    end
  end

  def ensure_ml_result(bytes) when is_binary(bytes), do: Fp12.deserialize(bytes)
  def ensure_ml_result({_, _} = fp12), do: {:ok, fp12}
  def ensure_ml_result(_), do: {:error, :invalid_ml_result}

  def mul_ml_result_terms(a_val, b_val) do
    with {:ok, a} <- ensure_ml_result(a_val),
         {:ok, b} <- ensure_ml_result(b_val) do
      {:ok, Fp12.mul(a, b)}
    end
  end

  def mul_ml_result(a_bytes, b_bytes) do
    with {:ok, prod} <- mul_ml_result_terms(a_bytes, b_bytes) do
      {:ok, Fp12.serialize(prod)}
    end
  end

  def final_verify(a_val, b_val) do
    with {:ok, a} <- ensure_ml_result(a_val),
         {:ok, b} <- ensure_ml_result(b_val) do
      one = Fp12.one()

      if a == one and b == one do
        {:ok, true}
      else
        if a == Fp12.neg(Fp12.add(one, Fp12.neg(one))) or
             b == Fp12.neg(Fp12.add(one, Fp12.neg(one))) do
          {:ok, false}
        else
          res = a |> Fp12.mul(Fp12.conj(b)) |> final_exp()
          {:ok, res == one}
        end
      end
    end
  end

  defp add_n_dbl(ret, t, q, px2, n) do
    {line, t} = line_add(t, q, px2)
    {l0, l1, l4} = line
    ret = Fp12.mul_by_014(ret, l0, l1, l4)
    do_dbls(ret, t, px2, n)
  end

  defp do_dbls(ret, t, _px2, 0), do: {ret, t}

  defp do_dbls(ret, t, px2, n) do
    ret = Fp12.sq(ret)
    {line, t} = line_dbl(t, px2)
    {l0, l1, l4} = line
    ret = Fp12.mul_by_014(ret, l0, l1, l4)
    do_dbls(ret, t, px2, n - 1)
  end

  defp line_dbl({x1, y1, z1}, {neg_2px, pos_2py}) do
    a = Fp2.sq(x1)
    b = Fp2.sq(y1)
    zz = Fp2.sq(z1)
    c = Fp2.sq(b)
    d_t = Fp2.sub(Fp2.sub(Fp2.sq(Fp2.add(x1, b)), a), c)
    d = Fp2.add(d_t, d_t)
    e = Fp2.add(Fp2.add(a, a), a)
    f = Fp2.sq(e)

    l0_base = Fp2.add(e, x1)
    x3 = Fp2.sub(f, Fp2.add(d, d))
    z3 = Fp2.sub(Fp2.sub(Fp2.sq(Fp2.add(y1, z1)), b), zz)

    c2 = Fp2.add(c, c)
    c4 = Fp2.add(c2, c2)
    c8 = Fp2.add(c4, c4)
    y3 = Fp2.sub(Fp2.mul(e, Fp2.sub(d, x3)), c8)

    b4 = Fp2.add(b, b) |> (&Fp2.add(&1, &1)).()
    l0 = Fp2.sub(Fp2.sub(Fp2.sub(Fp2.sq(l0_base), a), f), b4)
    l1 = Fp2.mul(e, zz) |> Fp2.scale(neg_2px)
    l4 = Fp2.mul(z3, zz) |> Fp2.scale(pos_2py)

    {{l0, l1, l4}, {x3, y3, z3}}
  end

  defp line_add({x1, y1, z1}, {qx, qy}, {neg_2px, pos_2py}) do
    z1z1 = Fp2.sq(z1)
    u2 = Fp2.mul(qx, z1z1)
    s2 = Fp2.mul(Fp2.mul(qy, z1), z1z1)
    h = Fp2.sub(u2, x1)
    hh = Fp2.sq(h)
    i2 = Fp2.add(hh, hh)
    i = Fp2.add(i2, i2)
    j = Fp2.mul(h, i)
    r_d = Fp2.sub(s2, y1)
    r = Fp2.add(r_d, r_d)
    v = Fp2.mul(x1, i)

    x3 = Fp2.sub(Fp2.sub(Fp2.sub(Fp2.sq(r), j), v), v)
    jy = Fp2.mul(j, y1)
    y3 = Fp2.sub(Fp2.sub(Fp2.mul(Fp2.sub(v, x3), r), jy), jy)
    z3 = Fp2.sub(Fp2.sub(Fp2.sq(Fp2.add(z1, h)), z1z1), hh)

    l0_d = Fp2.sub(Fp2.mul(r, qx), Fp2.mul(qy, z3))
    l0 = Fp2.add(l0_d, l0_d)
    l1 = Fp2.scale(r, neg_2px)
    l4 = Fp2.scale(z3, pos_2py)

    {{l0, l1, l4}, {x3, y3, z3}}
  end

  defp final_exp(f) do
    f_inv = Fp12.inv(f)
    r = Fp12.mul(Fp12.conj(f), f_inv)
    r = Fp12.mul(r, Fp12.frobenius_p2(r))

    y0 = Fp12.cyclotomic_sq(r)
    y1 = raise_to_z(y0)
    y2 = raise_to_z_div_by_2(y1)
    y3 = Fp12.conj(r)
    y1 = Fp12.mul(y1, y3) |> Fp12.conj() |> Fp12.mul(y2)
    y2 = raise_to_z(y1)
    y3 = raise_to_z(y2)
    y3 = Fp12.mul(y3, Fp12.conj(y1))
    y1 = Fp12.frobenius_p3(y1)
    y2 = Fp12.frobenius_p2(y2)
    y1 = Fp12.mul(y1, y2)
    y2 = raise_to_z(y3) |> Fp12.mul(y0) |> Fp12.mul(r)
    y1 = Fp12.mul(y1, y2)
    Fp12.mul(y1, Fp12.frobenius_p(y3))
  end

  defp raise_to_z(a) do
    a |> raise_to_z_div_by_2() |> Fp12.cyclotomic_sq()
  end

  defp raise_to_z_div_by_2(a) do
    a
    |> Fp12.cyclotomic_sq()
    |> mul_n_sqr(a, 2)
    |> mul_n_sqr(a, 3)
    |> mul_n_sqr(a, 9)
    |> mul_n_sqr(a, 32)
    |> mul_n_sqr(a, 15)
    |> Fp12.conj()
  end

  defp mul_n_sqr(ret, a, n) do
    ret = Fp12.mul(ret, a)
    Enum.reduce(1..n, ret, fn _, acc -> Fp12.cyclotomic_sq(acc) end)
  end
end
