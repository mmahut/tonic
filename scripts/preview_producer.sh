set -euo pipefail

MODE="${1:-run}"
PREVIEW_DATA="${PREVIEW_DATA:-data/preview}"
PREVIEW_LOG="${PREVIEW_LOG:-$PREVIEW_DATA/producer.log}"
PREVIEW_TOPOLOGY="${PREVIEW_TOPOLOGY:-config/preview-topology.json}"
PREVIEW_PORT="${PREVIEW_PORT:-3003}"
PREVIEW_METRICS_PORT="${PREVIEW_METRICS_PORT:-12800}"
PREVIEW_PRODUCER_ID="${PREVIEW_PRODUCER_ID:-66}"
PREVIEW_CIP0203="${PREVIEW_CIP0203:-1}"
PREVIEW_EPOCH="${PREVIEW_EPOCH:-}"
PRINT_LEADER_SCHEDULE="${PRINT_LEADER_SCHEDULE:-0}"
SOAK_REPORT="${SOAK_REPORT:-}"

ulimit -n 65536 2>/dev/null || true
export ERL_CRASH_DUMP_SECONDS=0
export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"

CFG="${PREVIEW_CONFIG:-}"
if [ -z "$CFG" ]; then
  CFG="$(dirname "$(which cardano-node)")/../share/cardano-node/preview/config.json"
fi

KEYS_DIR="${PREVIEW_KEYS:-}"
if [ -z "$KEYS_DIR" ]; then
  if [ -d "oracle/data/keys/preview-pool" ]; then
    KEYS_DIR="oracle/data/keys/preview-pool"
  elif [ -d "../tonic/oracle/data/keys/preview-pool" ]; then
    KEYS_DIR="../tonic/oracle/data/keys/preview-pool"
  else
    echo "Preview pool keys not found; set PREVIEW_KEYS=/path/to/preview-pool" >&2
    exit 1
  fi
fi

for f in kes.skey vrf.skey opcert.cert; do
  if [ ! -f "$KEYS_DIR/$f" ]; then
    echo "Missing preview credential file: $KEYS_DIR/$f" >&2
    exit 1
  fi
done

mkdir -p "$PREVIEW_DATA"

SNAP="${SNAPSHOT_DIR:-}"
if [ -z "$SNAP" ] && [ ! -f "$PREVIEW_DATA/ledger/.import_complete" ]; then
  for root in "oracle/data/preview/saved_snapshots" "../tonic/oracle/data/preview/saved_snapshots"; do
    if [ -d "$root" ]; then
      cand="$(find "$root" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1 || true)"
      if [ -n "$cand" ] && [ -f "$cand/meta" ] && [ -f "$cand/state" ] && [ -f "$cand/tables" ]; then
        SNAP="$cand"
        break
      fi
    fi
  done

  if [ -z "$SNAP" ]; then
    SNAP="$(bash scripts/fetch_preview_snapshot.sh)"
  fi
fi

CIP_FLAG="--cip0203-payload"
if [ "$PREVIEW_CIP0203" = "0" ]; then
  CIP_FLAG="--no-cip0203-payload"
fi

COMMON_ARGS=(
  --config "$CFG"
  --topology "$PREVIEW_TOPOLOGY"
  --network preview
  --database-path "$PREVIEW_DATA"
  --shelley-kes-key "$KEYS_DIR/kes.skey"
  --shelley-vrf-key "$KEYS_DIR/vrf.skey"
  --shelley-operational-certificate "$KEYS_DIR/opcert.cert"
  --producer-id "$PREVIEW_PRODUCER_ID"
  "$CIP_FLAG"
  --allow-preview-forging
)

if [ -n "$SNAP" ]; then
  COMMON_ARGS+=(--snapshot-dir "$SNAP")
fi

case "$MODE" in
  schedule)
    EXTRA_ARGS=()
    if [ -n "$PREVIEW_EPOCH" ]; then
      EXTRA_ARGS+=(--epoch "$PREVIEW_EPOCH")
    fi
    mix node.leader_schedule "${COMMON_ARGS[@]}" "${EXTRA_ARGS[@]}"
    ;;
  run)
    RUN_ARGS=()
    if [ "$PRINT_LEADER_SCHEDULE" = "1" ]; then
      RUN_ARGS+=(--print-leader-schedule)
    fi
    if [ -n "$SOAK_REPORT" ]; then
      RUN_ARGS+=(--soak-report "$SOAK_REPORT")
    fi
    mix node.run \
      "${COMMON_ARGS[@]}" \
      "${RUN_ARGS[@]}" \
      --socket-path "$PREVIEW_DATA/node.socket" \
      --port "$PREVIEW_PORT" \
      --metrics-port "$PREVIEW_METRICS_PORT" \
      2>&1 | tee -a "$PREVIEW_LOG"
    ;;
  *)
    echo "Usage: bash scripts/preview_producer.sh {schedule|run}" >&2
    exit 2
    ;;
esac
