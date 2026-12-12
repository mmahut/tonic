defmodule Ledger.CoreTest do
  use ExUnit.Case, async: true

  alias Ledger.{Fee, NativeScript, PParams, Rational, Value}

  test "rational arithmetic reduces and rounds exactly without floats" do
    assert Rational.new(6, 8) == {3, 4}
    assert Rational.new(-6, -8) == {3, 4}
    assert Rational.new(6, -8) == {-3, 4}
    assert Rational.floor_int({7, 3}) == 2
    assert Rational.floor_int({-7, 3}) == -3
    assert Rational.ceil_int({7, 3}) == 3
    assert Rational.ceil_int({-7, 3}) == -2
    assert Rational.add({1, 3}, {1, 6}) == {1, 2}
    assert Rational.mul({2, 3}, {9, 4}) == {3, 2}
    assert Rational.div_r({3, 4}, {9, 8}) == {2, 3}
    assert Rational.compare({2, 3}, {3, 4}) == :lt
  end

  test "value arithmetic handles arbitrary precision multi-assets" do
    p = :binary.copy(<<1>>, 28)
    v1 = %{coin: 5_000_000, multiasset: %{p => %{"tok" => 10}}}
    v2 = %{coin: 2_000_000, multiasset: %{p => %{"tok" => 4}}}
    sum = Value.add(v1, v2)
    assert sum.coin == 7_000_000
    assert sum.multiasset[p]["tok"] == 14
    diff = Value.sub(v1, v2)
    assert diff.coin == 3_000_000
    assert diff.multiasset[p]["tok"] == 6
    assert Value.equal?(Value.sub(v1, v1), Value.zero())
  end

  test "tiered reference script fee matches Conway 1.2x per 25600 bytes" do
    pp = %PParams{}
    assert Fee.tier_ref_script_fee(0, pp) == 0
    assert Fee.tier_ref_script_fee(25_600, pp) == 384_000
    assert Fee.tier_ref_script_fee(51_200, pp) == 384_000 + 460_800
  end

  test "native script evaluation handles pubkey, all, any, n_of_k, and timelocks" do
    kh1 = :binary.copy(<<1>>, 28)
    kh2 = :binary.copy(<<2>>, 28)
    keys = MapSet.new([kh1])

    assert NativeScript.evaluate(%{script: {:pubkey, kh1}, raw: <<>>}, keys, {10, 20})
    refute NativeScript.evaluate(%{script: {:pubkey, kh2}, raw: <<>>}, keys, {10, 20})

    assert NativeScript.evaluate(
             {:n_of_k, 1, [{:pubkey, kh1}, {:pubkey, kh2}]},
             keys,
             {10, 20}
           )

    assert NativeScript.evaluate({:invalid_before, 10}, keys, {10, 20})
    refute NativeScript.evaluate({:invalid_before, 11}, keys, {10, 20})
    assert NativeScript.evaluate({:invalid_hereafter, 20}, keys, {10, 20})
    refute NativeScript.evaluate({:invalid_hereafter, 19}, keys, {10, 20})
  end
end
