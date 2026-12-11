defmodule Crypto.Pure.Bls12381.Fp2 do
  alias Crypto.Pure.Bls12381.Fp

  @p Fp.p()

  def zero, do: {0, 0}
  def one, do: {1, 0}
  def is_zero?({0, 0}), do: true
  def is_zero?(_), do: false

  def add({a0, a1}, {b0, b1}), do: {Fp.add(a0, b0), Fp.add(a1, b1)}
  def sub({a0, a1}, {b0, b1}), do: {Fp.sub(a0, b0), Fp.sub(a1, b1)}
  def neg({a0, a1}), do: {Fp.neg(a0), Fp.neg(a1)}
  def conj({a0, a1}), do: {a0, Fp.neg(a1)}
  def scale({a0, a1}, k), do: {Fp.mul(a0, k), Fp.mul(a1, k)}

  def mul({a0, a1}, {b0, b1}) do
    t0 = a0 * b0 - a1 * b1
    t1 = a0 * b1 + a1 * b0
    {Fp.mod(t0), rem(t1, @p)}
  end

  def sq({a0, a1}) do
    c0 = Fp.mul(Fp.add(a0, a1), Fp.sub(a0, a1))
    c1 = Fp.mul(2 * a0, a1)
    {c0, c1}
  end

  def mul_by_nonresidue({a0, a1}) do
    {Fp.sub(a0, a1), Fp.add(a0, a1)}
  end

  def inv({a0, a1}) do
    norm = Fp.add(Fp.sq(a0), Fp.sq(a1))
    norm_inv = Fp.inv(norm)
    {Fp.mul(a0, norm_inv), Fp.mul(Fp.neg(a1), norm_inv)}
  end

  def pow(a, exp) do
    do_pow(a, Integer.digits(exp, 2), one())
  end

  defp do_pow(_a, [], acc), do: acc

  defp do_pow(a, [bit | rest], acc) do
    sq_acc = sq(acc)
    next = if bit == 1, do: mul(sq_acc, a), else: sq_acc
    do_pow(a, rest, next)
  end

  def sqrt({0, 0}), do: {:ok, {0, 0}}

  def sqrt({a0, 0}) do
    case Fp.sqrt(a0) do
      {:ok, r} ->
        {:ok, {r, 0}}

      :not_square ->
        case Fp.sqrt(Fp.neg(a0)) do
          {:ok, r} -> {:ok, {0, r}}
          :not_square -> :not_square
        end
    end
  end

  def sqrt({a0, a1} = a) do
    delta = Fp.add(Fp.sq(a0), Fp.sq(a1))

    case Fp.sqrt(delta) do
      :not_square ->
        :not_square

      {:ok, gamma} ->
        half = Fp.inv(2)
        t = Fp.mul(Fp.add(a0, gamma), half)

        t =
          case Fp.sqrt(t) do
            {:ok, x0} ->
              x0

            :not_square ->
              {:ok, x0} = Fp.sqrt(Fp.mul(Fp.sub(a0, gamma), half))
              x0
          end

        if t == 0 do
          {:ok, {0, 0}}
        else
          x1 = Fp.mul(a1, Fp.inv(Fp.add(t, t)))
          cand = {t, x1}
          if sq(cand) == a, do: {:ok, cand}, else: :not_square
        end
    end
  end

  def sgn0({a0, a1}) do
    s0 = Fp.sgn0(a0)
    if a0 == 0, do: Fp.sgn0(a1), else: s0
  end

  def lex_largest?({a0, 0}), do: Fp.lex_largest?(a0)
  def lex_largest?({_a0, a1}), do: Fp.lex_largest?(a1)
end
