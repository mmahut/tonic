set -euo pipefail

MODE="${1:-run}"
MUSASHI_DATA="${MUSASHI_DATA:-data/musashi-producer}"
MUSASHI_LOG="${MUSASHI_LOG:-$MUSASHI_DATA/producer.log}"
MUSASHI_CONFIG="${MUSASHI_CONFIG:-data/musashi/config/config.json}"
MUSASHI_TOPOLOGY="${MUSASHI_TOPOLOGY:-config/musashi-topology.json}"
MUSASHI_PORT="${MUSASHI_PORT:-3011}"
MUSASHI_METRICS_PORT="${MUSASHI_METRICS_PORT:-12811}"
MUSASHI_PRODUCER_ID="${MUSASHI_PRODUCER_ID:-66}"
MUSASHI_CIP0203="${MUSASHI_CIP0203:-1}"
MUSASHI_EPOCH="${MUSASHI_EPOCH:-}"
PRINT_LEADER_SCHEDULE="${PRINT_LEADER_SCHEDULE:-0}"
SOAK_REPORT="${SOAK_REPORT:-}"

ulimit -n 65536 2>/dev/null || true
export ERL_CRASH_DUMP_SECONDS=0
export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"

if [ ! -f "$MUSASHI_CONFIG" ] && [ -f "../tonic/$MUSASHI_CONFIG" ]; then
  MUSASHI_CONFIG="../tonic/$MUSASHI_CONFIG"
fi

KEYS_DIR="${MUSASHI_KEYS:-}"
if [ -z "$KEYS_DIR" ]; then
  if [ -d "oracle/data/keys/musashi-pool1" ]; then
    KEYS_DIR="oracle/data/keys/musashi-pool1"
  elif [ -d "../tonic/oracle/data/keys/musashi-pool1" ]; then
    KEYS_DIR="../tonic/oracle/data/keys/musashi-pool1"
  else
    echo "Musashi pool keys not found; set MUSASHI_KEYS=/path/to/musashi-pool1" >&2
    exit 1
  fi
fi

for f in kes.skey vrf.skey opcert.cert bls.skey; do
  if [ ! -f "$KEYS_DIR/$f" ]; then
    echo "Missing Musashi credential file: $KEYS_DIR/$f" >&2
    exit 1
  fi
done

mkdir -p "$MUSASHI_DATA"

SNAP="${SNAPSHOT_DIR:-}"
if [ -z "$SNAP" ] && [ ! -f "$MUSASHI_DATA/ledger/.import_complete" ]; then
  for root in "data/musashi/db/ledger" "../tonic/data/musashi/db/ledger"; do
    if [ -d "$root" ]; then
      cand="$(find "$root" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1 || true)"
      if [ -n "$cand" ] && [ -f "$cand/state" ] && [ -f "$cand/tables/tvar" ]; then
        SNAP="$cand"
        break
      fi
    fi
  done
fi

CIP_FLAG="--cip0203-payload"
if [ "$MUSASHI_CIP0203" = "0" ]; then
  CIP_FLAG="--no-cip0203-payload"
fi

COMMON_ARGS=(
  --config "$MUSASHI_CONFIG"
  --topology "$MUSASHI_TOPOLOGY"
  --network musashi
  --database-path "$MUSASHI_DATA"
  --shelley-kes-key "$KEYS_DIR/kes.skey"
  --shelley-vrf-key "$KEYS_DIR/vrf.skey"
  --shelley-operational-certificate "$KEYS_DIR/opcert.cert"
  --shelley-bls-key "$KEYS_DIR/bls.skey"
  --producer-id "$MUSASHI_PRODUCER_ID"
  "$CIP_FLAG"
  --allow-musashi-forging
)

if [ -n "$SNAP" ]; then
  COMMON_ARGS+=(--snapshot-dir "$SNAP")
fi

case "$MODE" in
  schedule)
    EXTRA_ARGS=()
    if [ -n "$MUSASHI_EPOCH" ]; then
      EXTRA_ARGS+=(--epoch "$MUSASHI_EPOCH")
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
      --socket-path "$MUSASHI_DATA/node.socket" \
      --port "$MUSASHI_PORT" \
      --metrics-port "$MUSASHI_METRICS_PORT" \
      2>&1 | tee -a "$MUSASHI_LOG"
    ;;
  *)
    echo "Usage: bash scripts/musashi_producer.sh {schedule|run}" >&2
    exit 2
    ;;
esac
