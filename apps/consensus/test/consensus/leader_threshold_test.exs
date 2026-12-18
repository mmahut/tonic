defmodule Consensus.LeaderThresholdTest do
  use ExUnit.Case, async: true

  alias Consensus.Praos.LeaderThreshold

  @tsv_path Path.expand(
              "../../../../vendor/reference/amaru/crates/amaru-ouroboros/tests/data/leader-thresholds.tsv",
              __DIR__
            )

  test "active_slot_log computes exact Haskell Data.Fixed E34 ln'(1 - 1/20)" do
    one_minus_f = LeaderThreshold.fp_from_rational(19, 20)
    computed = LeaderThreshold.ln_fp(one_minus_f)
    assert computed == -512_932_943_875_505_334_261_962_382_072_846
    assert LeaderThreshold.active_slot_log({1, 20}) == computed
  end

  test "all 16 Haskell-generated leader-thresholds.tsv boundary vectors match exactly" do
    lines =
      @tsv_path
      |> File.read!()
      |> String.split("\n", trim: true)
      |> Enum.reject(&String.starts_with?(&1, "#"))

    assert length(lines) == 16

    for line <- lines do
      [
        stake_num_s,
        stake_den_s,
        cert_nat_s,
        eligible_s,
        sigma_raw_s,
        log_raw_s,
        recip_raw_s,
        exp_raw_s,
        ordering_s,
        iters_s
      ] = String.split(line, "\t")

      stake_num = String.to_integer(stake_num_s)
      stake_den = String.to_integer(stake_den_s)
      cert_nat = String.to_integer(cert_nat_s)
      eligible = eligible_s == "true"
      expected_sigma = String.to_integer(sigma_raw_s)
      expected_log = String.to_integer(log_raw_s)
      expected_recip = String.to_integer(recip_raw_s)
      expected_exp = String.to_integer(exp_raw_s)
      expected_iters = String.to_integer(iters_s)
      expected_ord = if ordering_s == "BELOW", do: :below, else: :above

      sigma_fp = LeaderThreshold.fp_from_rational(stake_num, stake_den)
      log_fp = LeaderThreshold.active_slot_log({1, 20})

      recip_fp =
        LeaderThreshold.fp_from_rational(
          LeaderThreshold.cert_max(),
          LeaderThreshold.cert_max() - cert_nat
        )

      exp_fp = -LeaderThreshold.fp_mul(sigma_fp, log_fp)

      assert sigma_fp == expected_sigma
      assert log_fp == expected_log
      assert recip_fp == expected_recip
      assert exp_fp == expected_exp

      {ord, _acc, iters} = LeaderThreshold.evaluate(cert_nat, {stake_num, stake_den}, {1, 20})
      assert ord == expected_ord
      assert iters == expected_iters
      assert LeaderThreshold.check_leader_nat_value(cert_nat, {stake_num, stake_den}, {1, 20}) ==
               eligible
    end
  end

  test "degenerate f = 1 always elects leader" do
    max_nat = LeaderThreshold.cert_max() - 1
    assert LeaderThreshold.check_leader_nat_value(max_nat, {0, 1}, {1, 1}) == true
    assert LeaderThreshold.active_slot_log({1, 1}) == 0
    assert LeaderThreshold.active_slot_log({2, 1}) == 0
  end

  test "active_slot_log matches GHC Data.Fixed E34 for non-terminating decimal f and tiny 1 - f" do
    assert LeaderThreshold.active_slot_log({1, 3}) == -4_054_651_081_081_643_819_780_132_467_554_583
    assert LeaderThreshold.active_slot_log({2, 3}) == -10_986_122_886_681_096_913_952_452_433_287_364
    assert LeaderThreshold.active_slot_log({6, 7}) == -19_459_101_490_553_133_051_053_527_933_328_838

    den = 100_000_000_000_000_000_000_000_000_000_000_000

    assert LeaderThreshold.active_slot_log({den - 1, den}) ==
             -780_000_000_000_000_000_000_000_000_000_000_000
  end

  test "leadership eligibility boundary witness for f = 1/3 matches upstream Haskell" do
    cert_nat =
      38_597_363_079_105_398_474_523_671_804_543_780_458_114_055_534_147_539_484_394_512_901_305_624_021_029

    assert LeaderThreshold.evaluate(cert_nat, {1, 1}, {1, 3}) ==
             {:above, 1_500_000_000_000_000_000_000_000_196_936_662_3, 24}

    assert LeaderThreshold.check_leader_nat_value(cert_nat, {1, 1}, {1, 3}) == false
  end

  test "E34 fp_div signed floor and taylor_exp_cmp invariants" do
    scale = LeaderThreshold.scale()

    assert LeaderThreshold.fp_div(-1, 3) == -3_333_333_333_333_333_333_333_333_333_333_334
    assert LeaderThreshold.fp_div(1, -3) == -3_333_333_333_333_333_333_333_333_333_333_334
    assert LeaderThreshold.fp_div(-1, -3) == 3_333_333_333_333_333_333_333_333_333_333_333

    assert LeaderThreshold.taylor_exp_cmp(3 * scale, scale, 0) == {:above, scale, 1}

    tiny_x = LeaderThreshold.fp_from_rational(1, 1_000_000_000_000)
    expected_tiny = scale + tiny_x + 5_000_000_000

    assert {:below, ^expected_tiny, 2} =
             LeaderThreshold.taylor_exp_cmp(3 * scale, scale + tiny_x, tiny_x)

    assert {:above, ^expected_tiny, 2} =
             LeaderThreshold.taylor_exp_cmp(3 * scale, expected_tiny + 1_000, tiny_x)

    neg_x = -LeaderThreshold.fp_from_rational(1, 10)
    exp_neg = LeaderThreshold.exp_fp(neg_x)
    assert {:above, _, _} = LeaderThreshold.taylor_exp_cmp(3 * scale, exp_neg + 100_000_000_000, neg_x)
    assert {:below, _, _} = LeaderThreshold.taylor_exp_cmp(3 * scale, exp_neg - 100_000_000_000, neg_x)

    assert LeaderThreshold.taylor_exp_cmp(10_000 * scale, scale, 1_001 * scale) ==
             {:max_reached, 1000}
  end
end
