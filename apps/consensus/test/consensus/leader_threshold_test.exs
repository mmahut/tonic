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
  end
end
