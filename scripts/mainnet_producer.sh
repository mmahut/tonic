set -euo pipefail

MODE="${1:-run}"
MAINNET_DATA="${MAINNET_DATA:-data/mainnet}"
MAINNET_PRODUCER_LOG="${MAINNET_PRODUCER_LOG:-$MAINNET_DATA/producer.log}"
MAINNET_TOPOLOGY="${MAINNET_TOPOLOGY:-config/mainnet-topology.json}"
MAINNET_PORT="${MAINNET_PORT:-3005}"
MAINNET_METRICS_PORT="${MAINNET_METRICS_PORT:-12801}"
MAINNET_HOST="${MAINNET_HOST:-}"
MAINNET_PRODUCER_ID="${MAINNET_PRODUCER_ID:-66}"
MAINNET_CIP0203="${MAINNET_CIP0203:-1}"
MAINNET_EPOCH="${MAINNET_EPOCH:-}"
PRINT_LEADER_SCHEDULE="${PRINT_LEADER_SCHEDULE:-0}"
ALLOW_PUBLIC_PRODUCER_TOPOLOGY="${ALLOW_PUBLIC_PRODUCER_TOPOLOGY:-0}"
SOAK_REPORT="${SOAK_REPORT:-}"

ulimit -n 65536 2>/dev/null || true
export ERL_CRASH_DUMP_SECONDS=0
export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"

CFG="${MAINNET_CONFIG:-}"
if [ -z "$CFG" ]; then
  CFG="$(dirname "$(which cardano-node)")/../share/cardano-node/mainnet/config.json"
fi

KEYS_DIR="${MAINNET_KEYS:-}"
if [ -z "$KEYS_DIR" ]; then
  if [ -d "oracle/data/keys/mainnet-pool" ]; then
    KEYS_DIR="oracle/data/keys/mainnet-pool"
  elif [ -d "../tonic/oracle/data/keys/mainnet-pool" ]; then
    KEYS_DIR="../tonic/oracle/data/keys/mainnet-pool"
  else
    echo "Mainnet pool keys not found; set MAINNET_KEYS=/path/to/mainnet-pool" >&2
    exit 1
  fi
fi

for f in kes.skey vrf.skey opcert.cert; do
  if [ ! -f "$KEYS_DIR/$f" ]; then
    echo "Missing mainnet credential file: $KEYS_DIR/$f" >&2
    exit 1
  fi
done

mkdir -p "$MAINNET_DATA"

SNAP="${SNAPSHOT_DIR:-}"
if [ -z "$SNAP" ] && [ ! -f "$MAINNET_DATA/ledger/.import_complete" ]; then
  for root in "oracle/data/mainnet/saved_snapshots" "../tonic/oracle/data/mainnet/saved_snapshots"; do
    if [ -d "$root" ]; then
      cand="$(find "$root" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1 || true)"
      if [ -n "$cand" ] && [ -f "$cand/meta" ] && [ -f "$cand/state" ] && [ -f "$cand/tables" ]; then
        SNAP="$cand"
        break
      fi
    fi
  done

  if [ -z "$SNAP" ]; then
    SNAP="$(bash scripts/fetch_mainnet_snapshot.sh)"
  fi
fi

CIP_FLAG="--cip0203-payload"
if [ "$MAINNET_CIP0203" = "0" ]; then
  CIP_FLAG="--no-cip0203-payload"
fi

COMMON_ARGS=(
  --config "$CFG"
  --topology "$MAINNET_TOPOLOGY"
  --network mainnet
  --database-path "$MAINNET_DATA"
  --shelley-kes-key "$KEYS_DIR/kes.skey"
  --shelley-vrf-key "$KEYS_DIR/vrf.skey"
  --shelley-operational-certificate "$KEYS_DIR/opcert.cert"
  --producer-id "$MAINNET_PRODUCER_ID"
  "$CIP_FLAG"
  --allow-mainnet-forging
)

if [ -n "$SNAP" ]; then
  COMMON_ARGS+=(--snapshot-dir "$SNAP")
fi

case "$MODE" in
  schedule)
    EXTRA_ARGS=()
    if [ -n "$MAINNET_EPOCH" ]; then
      EXTRA_ARGS+=(--epoch "$MAINNET_EPOCH")
    fi
    mix node.leader_schedule "${COMMON_ARGS[@]}" "${EXTRA_ARGS[@]}"
    ;;
  run)
    if [ "$ALLOW_PUBLIC_PRODUCER_TOPOLOGY" != "1" ] && [ "$MAINNET_TOPOLOGY" = "config/mainnet-topology.json" ]; then
      echo "Refusing default public config/mainnet-topology.json for mainnet block producer; set MAINNET_TOPOLOGY to your private relay topology" >&2
      exit 1
    fi
    RUN_ARGS=()
    if [ -n "$MAINNET_HOST" ]; then
      RUN_ARGS+=(--host "$MAINNET_HOST")
    fi
    if [ "$PRINT_LEADER_SCHEDULE" = "1" ]; then
      RUN_ARGS+=(--print-leader-schedule)
    fi
    if [ -n "$SOAK_REPORT" ]; then
      RUN_ARGS+=(--soak-report "$SOAK_REPORT")
    fi
    mix node.run \
      "${COMMON_ARGS[@]}" \
      "${RUN_ARGS[@]}" \
      --socket-path "$MAINNET_DATA/node.socket" \
      --port "$MAINNET_PORT" \
      --metrics-port "$MAINNET_METRICS_PORT" \
      2>&1 | tee -a "$MAINNET_PRODUCER_LOG"
    ;;
  *)
    echo "Unknown mode: $MODE (expected schedule or run)" >&2
    exit 1
    ;;
esac
