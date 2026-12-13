defmodule Conformance.ScorersTest do
  use ExUnit.Case, async: false

  alias Conformance.{Runner, Sources}
  alias Conformance.Scenarios.{CborDecoding, LedgerRules, UplcConformance, UplcTurbo}

  test "evaluate_invalid treats decoder exceptions as failures rather than rejections" do
    raising_decoder = fn _rule, _bytes -> raise "simulated crash" end
    result = CborDecoding.evaluate_invalid("address", <<0x00>>, raising_decoder)
    assert is_binary(result)
    assert String.starts_with?(result, "decode: exception")
  end

  test "uplc-conformance normalizes whitespace and parses string budgets" do
    assert UplcConformance.normalize_evaluation("( program  1.0.0\n  ( con  string \"a  b\" ) )") ==
             "(program 1.0.0 (con string \"a  b\"))"

    assert UplcConformance.budget_value("cpu: 152288\nmem: 602") == %{
             "cpu" => 152_288,
             "mem" => 602
           }

    assert UplcConformance.budget_value(%{"cpu" => 1, "mem" => 2}) == %{"cpu" => 1, "mem" => 2}
    assert UplcConformance.budget_value("invalid") == nil
  end

  @tag :tmp_dir
  @tag timeout: 300_000
  test "elixir scorers match node-diversity-conformance suite parse_report and score", %{
    tmp_dir: dir
  } do
    sources = Sources.load!()
    Runner.run_all(reports_dir: dir, sources: sources, iterations: 10, keep: 6)

    suite_root = Sources.repo_path(sources, "node-diversity-conformance")

    python_code = """
    import importlib.util, json, pathlib, sys
    suite = pathlib.Path(sys.argv[1])
    reports_dir = pathlib.Path(sys.argv[2])
    sys.path.insert(0, str(suite / "scripts"))
    import build_common

    def load_mod(name, path):
        spec = importlib.util.spec_from_file_location(name, path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    out = {}
    cbor_mod = load_mod("cbor_build", suite / "scenarios/cbor-decoding/build.py")
    cbor_parsed = build_common.parse_report((reports_dir / "cbor-decoding.json").read_bytes(), {"id": "cbor-decoding"})
    out["cbor-decoding"] = list(cbor_mod.score(cbor_parsed, None))

    ledger_mod = load_mod("ledger_build", suite / "scenarios/ledger-rules/build.py")
    ledger_parsed = build_common.parse_report((reports_dir / "ledger-rules.json").read_bytes(), {"id": "ledger-rules"})
    out["ledger-rules"] = list(ledger_mod.score(ledger_parsed, {"definitions": ledger_mod.load_definitions()}))

    uplc_mod = load_mod("uplc_build", suite / "scenarios/uplc-conformance/build.py")
    uplc_parsed = build_common.parse_report((reports_dir / "uplc-conformance.json").read_bytes(), {"id": "uplc-conformance"})
    expectations = json.loads((suite / "scenarios/uplc-conformance/expectations.json").read_text())["scenarios"]
    out["uplc-conformance"] = list(uplc_mod.score(uplc_parsed, expectations))

    turbo_mod = load_mod("turbo_build", suite / "scenarios/uplc-turbo/build.py")
    turbo_parsed = build_common.parse_report((reports_dir / "uplc-turbo.json").read_bytes(), {"id": "uplc-turbo"})
    bench_ids = turbo_mod.corpus_benchmarks({"schema": "scenarios/uplc-turbo/schema.json"})
    out["uplc-turbo"] = list(turbo_mod.score(turbo_parsed, {"benchmark_ids": bench_ids, "budget_failures": {}}, "tonic"))

    print(json.dumps(out))
    """

    {stdout, 0} =
      System.cmd("python3", ["-c", python_code, suite_root, dir], stderr_to_stdout: true)

    suite_scores = JSON.decode!(stdout)

    for {id, mod} <- [
          {"cbor-decoding", CborDecoding},
          {"ledger-rules", LedgerRules},
          {"uplc-conformance", UplcConformance},
          {"uplc-turbo", UplcTurbo}
        ] do
      report = dir |> Path.join(mod.report_filename()) |> File.read!() |> JSON.decode!()
      elixir_score = mod.score(report, sources: sources)
      assert [elixir_score.passed, elixir_score.total] == suite_scores[id]
    end
  end
end
