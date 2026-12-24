defmodule Plutus.BigInt do
  import Bitwise

  alias Plutus.Data

  @limb_bits 1_900_000
  @limb_mask (1 <<< @limb_bits) - 1
  @native_safe_bits 4_000_000
  @fast_int_bound 1 <<< 256
  @max_reconstruct_bits 16_000_000

  def is_big({:big, _, _}), do: true
  def is_big(_), do: false

  def to_integer(n) when is_integer(n), do: {:ok, n}
  def to_integer({:big, 0, []}), do: {:ok, 0}

  def to_integer({:big, sign, limbs} = b) when sign in [-1, 1] and is_list(limbs) do
    if bit_length(b) > @max_reconstruct_bits do
      {:error, :integer_out_of_bounds}
    else
      {:ok, sign * assemble_limbs(limbs, 0, 0)}
    end
  end

  defp assemble_limbs([], _shift, acc), do: acc

  defp assemble_limbs([limb | rest], shift, acc) do
    assemble_limbs(rest, shift + @limb_bits, acc + bsl(limb, shift))
  end

  def bit_length({:big, 0, []}), do: 0

  def bit_length({:big, _sign, limbs}) do
    {top, count} = last_and_count(limbs, 0)
    (count - 1) * @limb_bits + Data.bit_length(top)
  end

  def bit_length(0), do: 0
  def bit_length(n) when is_integer(n), do: Data.bit_length(abs(n))

  def integer_size(n)
      when is_integer(n) and n > -576_460_752_303_423_488 and n < 576_460_752_303_423_488 do
    1
  end

  def integer_size(n)
      when is_integer(n) and n > -18_446_744_073_709_551_616 and n < 18_446_744_073_709_551_616 do
    1
  end

  def integer_size({:big, _, _} = b) do
    1 + div(bit_length(b) - 1, 64)
  end

  def integer_size(n) when is_integer(n), do: Data.integer_size(n)

  def mul(a, b)
      when is_integer(a) and is_integer(b) and a > -536_870_912 and a < 536_870_912 and
             b > -536_870_912 and b < 536_870_912 do
    a * b
  end

  def mul(a, b)
      when is_integer(a) and is_integer(b) and a > -@fast_int_bound and a < @fast_int_bound and
             b > -@fast_int_bound and b < @fast_int_bound do
    a * b
  end

  def mul(a, b) when is_integer(a) and is_integer(b) do
    if a == 0 or b == 0 do
      0
    else
      if Data.bit_length(abs(a)) + Data.bit_length(abs(b)) > @native_safe_bits do
        mul_big(to_big(a), to_big(b))
      else
        a * b
      end
    end
  end

  def mul(a, b) do
    mul_big(to_big(a), to_big(b))
  end

  def add(a, b)
      when is_integer(a) and is_integer(b) and a > -288_230_376_151_711_744 and
             a < 288_230_376_151_711_744 and b > -288_230_376_151_711_744 and
             b < 288_230_376_151_711_744 do
    a + b
  end

  def add(a, b)
      when is_integer(a) and is_integer(b) and a > -@fast_int_bound and a < @fast_int_bound and
             b > -@fast_int_bound and b < @fast_int_bound do
    a + b
  end

  def add(a, b) when is_integer(a) and is_integer(b) do
    if max(bit_length(a), bit_length(b)) + 1 > @native_safe_bits do
      add_big(to_big(a), to_big(b))
    else
      a + b
    end
  end

  def add(a, b), do: add_big(to_big(a), to_big(b))

  def sub(a, b)
      when is_integer(a) and is_integer(b) and a > -288_230_376_151_711_744 and
             a < 288_230_376_151_711_744 and b > -288_230_376_151_711_744 and
             b < 288_230_376_151_711_744 do
    a - b
  end

  def sub(a, b)
      when is_integer(a) and is_integer(b) and a > -@fast_int_bound and a < @fast_int_bound and
             b > -@fast_int_bound and b < @fast_int_bound do
    a - b
  end

  def sub(a, b) when is_integer(a) and is_integer(b) do
    if max(bit_length(a), bit_length(b)) + 1 > @native_safe_bits do
      add_big(to_big(a), negate(to_big(b)))
    else
      a - b
    end
  end

  def sub(a, b), do: add_big(to_big(a), negate(to_big(b)))

  def negative?({:big, -1, _}), do: true
  def negative?({:big, _, _}), do: false
  def negative?(n) when is_integer(n), do: n < 0

  def eq?(a, b) when is_integer(a) and is_integer(b), do: a == b
  def eq?(a, b), do: to_big(a) == to_big(b)

  def lt?(a, b) when is_integer(a) and is_integer(b), do: a < b
  def lt?(a, b), do: compare_big(to_big(a), to_big(b)) == :lt

  def lte?(a, b) when is_integer(a) and is_integer(b), do: a <= b
  def lte?(a, b), do: compare_big(to_big(a), to_big(b)) != :gt

  def to_big({:big, _, _} = b), do: b
  def to_big(0), do: {:big, 0, []}
  def to_big(n) when is_integer(n) and n > 0, do: {:big, 1, split_limbs(n)}
  def to_big(n) when is_integer(n) and n < 0, do: {:big, -1, split_limbs(-n)}

  defp negate({:big, 0, []}), do: {:big, 0, []}
  defp negate({:big, s, limbs}), do: {:big, -s, limbs}

  defp split_limbs(0), do: []

  defp split_limbs(n) do
    [band(n, @limb_mask) | split_limbs(bsr(n, @limb_bits))]
  end

  defp normalize({:big, _sign, []}), do: 0

  defp normalize({:big, sign, limbs}) do
    trimmed = trim_limbs(limbs)

    case trimmed do
      [] ->
        0

      [single] ->
        sign * single

      [a, b] ->
        val = a + bsl(b, @limb_bits)
        sign * val

      _ ->
        {:big, sign, trimmed}
    end
  end

  defp trim_limbs(limbs) do
    limbs
    |> Enum.reverse()
    |> Enum.drop_while(&(&1 == 0))
    |> Enum.reverse()
  end

  defp mul_big({:big, 0, _}, _), do: 0
  defp mul_big(_, {:big, 0, _}), do: 0

  defp mul_big({:big, s1, l1}, {:big, s2, l2}) do
    limbs = mul_limbs(l1, l2)
    normalize({:big, s1 * s2, limbs})
  end

  defp mul_limbs([a0, a1], [b0, b1]) do
    z0 = a0 * b0
    z2 = a1 * b1
    z1 = (a0 + a1) * (b0 + b1) - z0 - z2
    l0 = split_limbs(z0)
    l1 = prepend_zeros(split_limbs(z1), 1)
    l2 = prepend_zeros(split_limbs(z2), 2)
    l0 |> add_limbs(l1, 0) |> add_limbs(l2, 0)
  end

  defp mul_limbs(l1, l2) do
    l1
    |> Enum.with_index()
    |> Enum.reduce([], fn {x, i}, acc ->
      partial = mul_limb_list(l2, x, 0)
      shifted = prepend_zeros(partial, i)
      add_limbs(acc, shifted, 0)
    end)
  end

  defp mul_limb_list([], _x, 0), do: []
  defp mul_limb_list([], _x, carry), do: [carry]

  defp mul_limb_list([y | rest], x, carry) do
    prod = x * y + carry
    [band(prod, @limb_mask) | mul_limb_list(rest, x, bsr(prod, @limb_bits))]
  end

  defp prepend_zeros(list, 0), do: list
  defp prepend_zeros(list, n), do: [0 | prepend_zeros(list, n - 1)]

  defp add_big({:big, 0, _}, b), do: normalize(b)
  defp add_big(a, {:big, 0, _}), do: normalize(a)

  defp add_big({:big, s, l1}, {:big, s, l2}) do
    normalize({:big, s, add_limbs(l1, l2, 0)})
  end

  defp add_big({:big, s1, l1}, {:big, s2, l2}) do
    case compare_limbs(l1, l2) do
      :eq -> 0
      :gt -> normalize({:big, s1, sub_limbs(l1, l2, 0)})
      :lt -> normalize({:big, s2, sub_limbs(l2, l1, 0)})
    end
  end

  defp add_limbs([], [], 0), do: []
  defp add_limbs([], [], carry), do: [carry]
  defp add_limbs(l, [], 0), do: l
  defp add_limbs([], l, 0), do: l

  defp add_limbs([a | ra], [], carry) do
    s = a + carry
    [band(s, @limb_mask) | add_limbs(ra, [], bsr(s, @limb_bits))]
  end

  defp add_limbs([], [b | rb], carry) do
    s = b + carry
    [band(s, @limb_mask) | add_limbs([], rb, bsr(s, @limb_bits))]
  end

  defp add_limbs([a | ra], [b | rb], carry) do
    s = a + b + carry
    [band(s, @limb_mask) | add_limbs(ra, rb, bsr(s, @limb_bits))]
  end

  defp sub_limbs([], [], 0), do: []

  defp sub_limbs([a | ra], [], borrow) do
    d = a - borrow

    if d < 0 do
      [d + (1 <<< @limb_bits) | sub_limbs(ra, [], 1)]
    else
      [d | sub_limbs(ra, [], 0)]
    end
  end

  defp sub_limbs([a | ra], [b | rb], borrow) do
    d = a - b - borrow

    if d < 0 do
      [d + (1 <<< @limb_bits) | sub_limbs(ra, rb, 1)]
    else
      [d | sub_limbs(ra, rb, 0)]
    end
  end

  defp compare_big({:big, s1, _}, {:big, s2, _}) when s1 < s2, do: :lt
  defp compare_big({:big, s1, _}, {:big, s2, _}) when s1 > s2, do: :gt
  defp compare_big({:big, 0, _}, {:big, 0, _}), do: :eq
  defp compare_big({:big, 1, l1}, {:big, 1, l2}), do: compare_limbs(l1, l2)

  defp compare_big({:big, -1, l1}, {:big, -1, l2}) do
    case compare_limbs(l1, l2) do
      :lt -> :gt
      :gt -> :lt
      :eq -> :eq
    end
  end

  defp compare_limbs(l1, l2) do
    len1 = length(l1)
    len2 = length(l2)

    cond do
      len1 < len2 -> :lt
      len1 > len2 -> :gt
      true -> compare_rev(Enum.reverse(l1), Enum.reverse(l2))
    end
  end

  defp compare_rev([], []), do: :eq
  defp compare_rev([a | _], [b | _]) when a < b, do: :lt
  defp compare_rev([a | _], [b | _]) when a > b, do: :gt
  defp compare_rev([_ | ra], [_ | rb]), do: compare_rev(ra, rb)

  defp last_and_count([last], acc), do: {last, acc + 1}
  defp last_and_count([_ | rest], acc), do: last_and_count(rest, acc + 1)
end
