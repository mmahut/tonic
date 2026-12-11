set -euo pipefail

OUT_ROOT="${MAINNET_SNAPSHOT_ROOT:-oracle/data/mainnet/saved_snapshots}"
mkdir -p "$OUT_ROOT"

ARGS=(--network mainnet --out "$OUT_ROOT")
if [ -n "${MAINNET_MITHRIL_AGGREGATOR:-}" ]; then
  ARGS+=(--aggregator "$MAINNET_MITHRIL_AGGREGATOR")
fi

mix storage.fetch_snapshot "${ARGS[@]}"
