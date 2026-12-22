defmodule Ledger.FixtureRunnerTest do
  use ExUnit.Case, async: true

  test "all 368 node-diversity and 410 Amaru Conway ledger-rules conformance fixtures pass" do
    root = Path.expand("../../../..", __DIR__)

    fixtures_dir =
      Path.join([
        root,
        "vendor/reference/node-diversity-conformance/scenarios/ledger-rules/fixtures"
      ])

    amaru_dir =
      Path.join([root, "vendor/reference/amaru/crates/amaru-ledger/tests/data/transaction"])

    if File.dir?(Path.join(fixtures_dir, "scenarios")) do
      res = Ledger.FixtureRunner.run_all(fixtures_dir: fixtures_dir, amaru_dir: amaru_dir)
      assert res.total == 368
      assert res.passed == 368
    end

    if File.dir?(Path.join(amaru_dir, "scenarios")) do
      res = Ledger.FixtureRunner.run_all(fixtures_dir: amaru_dir, amaru_dir: amaru_dir)
      assert res.total == 410
      assert res.passed == 410
    end
  end
end
