import argparse
import json
import pathlib
import sys
import jsonschema

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONFORMANCE = ROOT / "vendor" / "reference" / "node-diversity-conformance" / "scenarios"

parser = argparse.ArgumentParser()
parser.add_argument("reports_dir", nargs="?", default=str(ROOT / "reports"))
parser.add_argument("--scenario", action="append", dest="scenarios")
args = parser.parse_args()

REPORTS = pathlib.Path(args.reports_dir).resolve()

ALL_SCENARIOS = [
    ("cbor-decoding", REPORTS / "cbor-decoding.json", CONFORMANCE / "cbor-decoding" / "schema.json"),
    ("ledger-rules", REPORTS / "ledger-rules.json", CONFORMANCE / "ledger-rules" / "schema.json"),
    ("uplc-conformance", REPORTS / "uplc-conformance.json", CONFORMANCE / "uplc-conformance" / "schema.json"),
    ("uplc-turbo", REPORTS / "uplc-turbo.json", CONFORMANCE / "uplc-turbo" / "schema.json"),
]

if args.scenarios:
    selected = set(args.scenarios)
    known = {name for name, _, _ in ALL_SCENARIOS}
    unknown = selected - known
    if unknown:
        print(f"UNKNOWN SCENARIO: {sorted(unknown)}", file=sys.stderr)
        sys.exit(2)
    SCENARIOS = [item for item in ALL_SCENARIOS if item[0] in selected]
else:
    SCENARIOS = ALL_SCENARIOS


def display_path(path):
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return path.name


errors = 0
for name, report_path, schema_path in SCENARIOS:
    if not report_path.is_file():
        print(f"MISSING {name}: {display_path(report_path)}", file=sys.stderr)
        errors += 1
        continue
    if not schema_path.is_file():
        print(f"MISSING SCHEMA {name}: {display_path(schema_path)}", file=sys.stderr)
        errors += 1
        continue
    report = json.loads(report_path.read_text(encoding="utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    failures = sorted(validator.iter_errors(report), key=lambda err: list(err.path))
    if failures:
        print(f"INVALID {name}: {len(failures)} schema error(s)", file=sys.stderr)
        for err in failures[:10]:
            print(f"  {list(err.path)}: {err.message}", file=sys.stderr)
        errors += 1
    else:
        print(f"VALID {name}: {display_path(report_path)}")

sys.exit(1 if errors else 0)
