defmodule Ledger.Rational do
  @type t :: {integer(), pos_integer()}

  @spec new(integer(), integer()) :: t()
  def new(0, den) when is_integer(den) and den != 0, do: {0, 1}

  def new(num, den) when is_integer(num) and is_integer(den) and den > 0 do
    g = Integer.gcd(abs(num), den)
    {div(num, g), div(den, g)}
  end

  def new(num, den) when is_integer(num) and is_integer(den) and den < 0 do
    new(-num, -den)
  end

  @spec from_int(integer()) :: t()
  def from_int(n) when is_integer(n), do: {n, 1}

  @spec from_json(map()) :: t()
  def from_json(%{"numerator" => n, "denominator" => d}) when is_integer(n) and is_integer(d) do
    new(n, d)
  end

  @spec zero() :: t()
  def zero, do: {0, 1}

  @spec one() :: t()
  def one, do: {1, 1}

  @spec add(t(), t()) :: t()
  def add({n1, d1}, {n2, d2}), do: new(n1 * d2 + n2 * d1, d1 * d2)

  @spec sub(t(), t()) :: t()
  def sub({n1, d1}, {n2, d2}), do: new(n1 * d2 - n2 * d1, d1 * d2)

  @spec mul(t(), t()) :: t()
  def mul({n1, d1}, {n2, d2}), do: new(n1 * n2, d1 * d2)

  @spec div_r(t(), t()) :: t()
  def div_r({n1, d1}, {n2, d2}) when n2 != 0, do: new(n1 * d2, d1 * n2)

  @spec neg(t()) :: t()
  def neg({n, d}), do: {-n, d}

  @spec compare(t(), t()) :: :lt | :eq | :gt
  def compare({n1, d1}, {n2, d2}) do
    lhs = n1 * d2
    rhs = n2 * d1

    cond do
      lhs < rhs -> :lt
      lhs > rhs -> :gt
      true -> :eq
    end
  end

  @spec lt?(t(), t()) :: boolean()
  def lt?(a, b), do: compare(a, b) == :lt

  @spec lte?(t(), t()) :: boolean()
  def lte?(a, b), do: compare(a, b) in [:lt, :eq]

  @spec gt?(t(), t()) :: boolean()
  def gt?(a, b), do: compare(a, b) == :gt

  @spec gte?(t(), t()) :: boolean()
  def gte?(a, b), do: compare(a, b) in [:gt, :eq]

  @spec eq?(t(), t()) :: boolean()
  def eq?(a, b), do: compare(a, b) == :eq

  @spec min_r(t(), t()) :: t()
  def min_r(a, b), do: if(lte?(a, b), do: a, else: b)

  @spec max_r(t(), t()) :: t()
  def max_r(a, b), do: if(gte?(a, b), do: a, else: b)

  @spec floor_int(t()) :: integer()
  def floor_int({n, d}), do: Integer.floor_div(n, d)

  @spec ceil_int(t()) :: integer()
  def ceil_int({n, d}) do
    q = Integer.floor_div(n, d)
    if q * d < n, do: q + 1, else: q
  end
end
