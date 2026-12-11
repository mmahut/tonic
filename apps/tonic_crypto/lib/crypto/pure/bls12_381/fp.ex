defmodule Crypto.Pure.Bls12381.Fp do
  import Bitwise

  @p 0x1A0111EA397FE69A4B1BA7B6434BACD764774B84F38512BF6730D2A0F6B0F6241EABFFFEB153FFFFB9FEFFFFFFFFAAAB
  @r_order 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
  @p_minus_2 @p - 2
  @p_plus_1_div_4 div(@p + 1, 4)
  @half_p div(@p - 1, 2)
  @r_mont rem(1 <<< 384, @p)
  @r_mont_inv :crypto.mod_pow(@r_mont, @p_minus_2, @p) |> :binary.decode_unsigned()

  def p, do: @p
  def r_order, do: @r_order

  def mod(a) do
    r = rem(a, @p)
    if r < 0, do: r + @p, else: r
  end

  def add(a, b) do
    s = a + b
    if s >= @p, do: s - @p, else: s
  end

  def sub(a, b) do
    d = a - b
    if d < 0, do: d + @p, else: d
  end

  def neg(0), do: 0
  def neg(a), do: @p - a

  def mul(a, b), do: rem(a * b, @p)
  def sq(a), do: rem(a * a, @p)

  def inv(0), do: 0

  def inv(a) do
    :crypto.mod_pow(mod(a), @p_minus_2, @p) |> :binary.decode_unsigned()
  end

  def pow(a, exp) do
    :crypto.mod_pow(mod(a), exp, @p) |> :binary.decode_unsigned()
  end

  def sqrt(0), do: {:ok, 0}

  def sqrt(a) do
    a = mod(a)
    r = pow(a, @p_plus_1_div_4)

    if sq(r) == a do
      {:ok, r}
    else
      :not_square
    end
  end

  def sgn0(a), do: band(a, 1)
  def lex_largest?(a), do: a > @half_p

  def to_mont_le48(a) do
    v = rem(a * @r_mont, @p)
    <<v::little-unsigned-size(384)>>
  end

  def from_mont_le48(<<v::little-unsigned-size(384)>>) do
    if v >= @p do
      {:error, :invalid_point}
    else
      {:ok, rem(v * @r_mont_inv, @p)}
    end
  end
end
