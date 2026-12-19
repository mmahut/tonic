defmodule Conformance.DiffFuzz.SoakFuzzTest do
  use ExUnit.Case, async: true

  alias Conformance.DiffFuzz.SoakRunner

  test "canonical JSON state diff ignores unordered drep/stake lists and catches value diffs" do
    drep_a = [
      [%{"keyHash" => "bbbb"}, %{"deposit" => 1_000_000}],
      [%{"keyHash" => "aaaa"}, %{"deposit" => 1_000_000}]
    ]

    drep_b = Enum.reverse(drep_a)
    assert {:ok, %{match?: true}} = SoakRunner.diff_state_maps(:drep_state, drep_a, drep_b)

    drep_diff = [
      [%{"keyHash" => "bbbb"}, %{"deposit" => 1_000_001}],
      [%{"keyHash" => "aaaa"}, %{"deposit" => 1_000_000}]
    ]

    assert {:mismatch, %{match?: false}} =
             SoakRunner.diff_state_maps(:drep_state, drep_a, drep_diff)

    assert {:ok, %{match?: true}} =
             SoakRunner.diff_state_maps(:treasury, 123_456, 123_456)

    assert {:mismatch, %{match?: false}} =
             SoakRunner.diff_state_maps(:treasury, 123_456, 123_457)
  end

  test "evaluate_invariants validates all required soak gates" do
    passing = %{
      tx_divergences: 0,
      state_divergences: 0,
      tonic_blocks_forged_total: 40,
      tonic_blocks_adopted_total: 35,
      tonic_blocks_rejected_total: 0,
      tonic_forge_blocks_failed_total: 0,
      cnode_block_errors: 0,
      restart_recovery_ok: true,
      kes_periods_crossed: 4,
      target_epochs: 5
    }

    assert %{passed?: true, failures: []} = SoakRunner.evaluate_invariants(passing)

    failing = %{
      passing
      | tonic_blocks_adopted_total: 0,
        state_divergences: 1,
        tonic_blocks_rejected_total: 2,
        restart_recovery_ok: false
    }

    res = SoakRunner.evaluate_invariants(failing)
    refute res.passed?
    assert "tonic_adopted_nonzero" in res.failures
    assert "state_divergences_zero" in res.failures
    assert "tonic_rejected_zero" in res.failures
    assert "restart_recovery_ok" in res.failures
  end
end
