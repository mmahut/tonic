set -euo pipefail

OUT_ROOT="${PREVIEW_SNAPSHOT_ROOT:-oracle/data/preview/saved_snapshots}"
mkdir -p "$OUT_ROOT"

ARGS=(--network preview --out "$OUT_ROOT")
if [ -n "${PREVIEW_MITHRIL_AGGREGATOR:-}" ]; then
  ARGS+=(--aggregator "$PREVIEW_MITHRIL_AGGREGATOR")
fi

mix storage.fetch_snapshot "${ARGS[@]}"
