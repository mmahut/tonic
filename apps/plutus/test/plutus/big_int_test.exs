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
end
