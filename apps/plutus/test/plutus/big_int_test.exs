defmodule Plutus.BigIntTest do
  use ExUnit.Case, async: true

  alias Plutus.{BigInt, Builtins, CostModel}

  test "to_integer reconstructs big integer tuples and rejects huge limbs" do
    n = Bitwise.bsl(1, 4_000_050) + 12345
    big = BigInt.to_big(n)
    assert BigInt.is_big(big)
    assert {:ok, ^n} = BigInt.to_integer(big)

    neg = -n
    neg_big = BigInt.to_big(neg)
    assert {:ok, ^neg} = BigInt.to_integer(neg_big)

    huge = {:big, 1, List.duplicate(1, 10)}
    assert {:error, :integer_out_of_bounds} = BigInt.to_integer(huge)
  end

  test "division and i_data builtins handle {:big, sign, limbs} safely without crashing" do
    costs = CostModel.default_for(:v2, 10)
    big = {:big, 1, [7, 0, 1]}
    {:ok, expected_val} = BigInt.to_integer(big)

    assert {:ok, {:con, :integer, q}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :divide_integer,
               [{:con, :integer, big}, {:con, :integer, 2}],
               10_000_000_000,
               10_000_000_000,
               costs,
               []
             )

    assert q == div(expected_val, 2)

    assert {:ok, {:con, :integer, rem_val}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :remainder_integer,
               [{:con, :integer, big}, {:con, :integer, 3}],
               10_000_000_000,
               10_000_000_000,
               costs,
               []
             )

    assert rem_val == rem(expected_val, 3)

    assert {:ok, {:con, :data, {:i, ^expected_val}}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :i_data,
               [{:con, :integer, big}],
               10_000_000_000,
               10_000_000_000,
               costs,
               []
             )
  end

  test "exp_mod_integer handles positive, zero, inverse, negative, error, and bignum cases" do
    costs = CostModel.default_for(:v3, 11)
    budget = 10_000_000_000

    assert {:error, :non_positive_modulus} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 2}, {:con, :integer, 3}, {:con, :integer, 0}],
               budget,
               budget,
               costs,
               []
             )

    assert {:error, :non_positive_modulus} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 2}, {:con, :integer, 3}, {:con, :integer, -5}],
               budget,
               budget,
               costs,
               []
             )

    assert {:error, :not_invertible} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 6}, {:con, :integer, -1}, {:con, :integer, 9}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :integer, 4}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 3}, {:con, :integer, -1}, {:con, :integer, 11}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :integer, 5}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 3}, {:con, :integer, -2}, {:con, :integer, 11}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :integer, 0}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 5}, {:con, :integer, 0}, {:con, :integer, 1}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :integer, 1}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 5}, {:con, :integer, 0}, {:con, :integer, 7}],
               budget,
               budget,
               costs,
               []
             )

    assert {:ok, {:con, :integer, 2}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, -2}, {:con, :integer, 3}, {:con, :integer, 5}],
               budget,
               budget,
               costs,
               []
             )

    p = Bitwise.bsl(1, 127) - 1

    expected =
      Enum.reduce(1..1000, 1, fn _, acc -> rem(acc * 2, p) end)

    assert {:ok, {:con, :integer, ^expected}, _cpu, _mem, _logs} =
             Builtins.apply_builtin(
               :exp_mod_integer,
               [{:con, :integer, 2}, {:con, :integer, 1000}, {:con, :integer, p}],
               budget,
               budget,
               costs,
               []
             )
  end
end
