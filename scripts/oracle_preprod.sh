set -eu

ACTION="${1:-status}"
ROOT_DIR="$(pwd)"
DATA_DIR="$ROOT_DIR/oracle/data/preprod"
SOCKET_DIR="$ROOT_DIR/oracle/socket"
SOCKET_PATH="$SOCKET_DIR/preprod.socket"
PID_FILE="$DATA_DIR/node.pid"
LOG_FILE="$DATA_DIR/node.log"

NODE_BIN="$(command -v cardano-node || true)"
CLI_BIN="$(command -v cardano-cli || true)"
if [ -z "$NODE_BIN" ] || [ -z "$CLI_BIN" ]; then
  echo "cardano-node or cardano-cli not found in PATH" >&2
  exit 1
fi

CONFIG_DIR="$(dirname "$NODE_BIN")/../share/cardano-node/preprod"
if [ ! -f "$CONFIG_DIR/config.json" ] || [ ! -f "$CONFIG_DIR/topology.json" ]; then
  echo "preprod config files not found in $CONFIG_DIR" >&2
  exit 1
fi

is_oracle_pid() {
  pid="$1"
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    return 1
  fi
  exe="$(readlink "/proc/$pid/exe" 2>/dev/null || true)"
  case "$exe" in
    *cardano-node*) return 0 ;;
    *) return 1 ;;
  esac
}

case "$ACTION" in
  start)
    mkdir -p "$DATA_DIR/db" "$SOCKET_DIR"
    if [ -f "$PID_FILE" ]; then
      existing_pid="$(cat "$PID_FILE")"
      if is_oracle_pid "$existing_pid"; then
        echo "cardano-node oracle already running with pid $existing_pid"
        exit 0
      fi
      rm -f "$PID_FILE"
    fi
    rm -f "$SOCKET_PATH"
    set -- "$NODE_BIN" run \
      --config "$CONFIG_DIR/config.json" \
      --topology "$CONFIG_DIR/topology.json" \
      --database-path "$DATA_DIR/db" \
      --socket-path "$SOCKET_PATH"
    if [ -n "${ORACLE_HOST_ADDR:-}" ]; then
      set -- "$@" --host-addr "$ORACLE_HOST_ADDR"
    fi
    ORACLE_PORT="${ORACLE_PORT:-3001}"
    set -- "$@" --port "$ORACLE_PORT"
    setsid "$@" >>"$LOG_FILE" 2>&1 </dev/null &
    pid="$!"
    echo "$pid" >"$PID_FILE"
    sleep 1
    if ! is_oracle_pid "$pid"; then
      rm -f "$PID_FILE"
      echo "cardano-node oracle failed to stay running; check $LOG_FILE" >&2
      exit 1
    fi
    echo "started cardano-node preprod oracle pid=$pid socket=$SOCKET_PATH"
    ;;
  stop)
    if [ ! -f "$PID_FILE" ]; then
      echo "cardano-node preprod oracle not running"
      exit 0
    fi
    pid="$(cat "$PID_FILE")"
    if ! is_oracle_pid "$pid"; then
      rm -f "$PID_FILE"
      echo "removed stale pid file ($pid)"
      exit 0
    fi
    kill -INT "$pid" 2>/dev/null || true
    waited=0
    while is_oracle_pid "$pid" && [ "$waited" -lt 60 ]; do
      sleep 0.5
      waited=$((waited + 1))
    done
    if is_oracle_pid "$pid"; then
      kill -TERM "$pid" 2>/dev/null || true
      waited=0
      while is_oracle_pid "$pid" && [ "$waited" -lt 20 ]; do
        sleep 0.5
        waited=$((waited + 1))
      done
    fi
    if is_oracle_pid "$pid"; then
      echo "cardano-node oracle pid=$pid did not exit" >&2
      exit 1
    fi
    rm -f "$PID_FILE" "$SOCKET_PATH"
    echo "stopped cardano-node preprod oracle pid=$pid"
    ;;
  status)
    if [ ! -f "$PID_FILE" ]; then
      echo "stopped" >&2
      exit 1
    fi
    pid="$(cat "$PID_FILE")"
    if ! is_oracle_pid "$pid"; then
      echo "stopped (stale pid=$pid)" >&2
      exit 1
    fi
    if [ ! -S "$SOCKET_PATH" ]; then
      echo "running pid=$pid but socket missing: $SOCKET_PATH" >&2
      exit 1
    fi
    tip="$("$CLI_BIN" query tip --testnet-magic 1 --socket-path "$SOCKET_PATH")"
    progress="$(printf '%s' "$tip" | jq -r '.syncProgress // "unknown"')"
    echo "running pid=$pid syncProgress=${progress}%"
    printf '%s\n' "$tip"
    ;;
  *)
    echo "usage: sh scripts/oracle_preprod.sh {start|stop|status}" >&2
    exit 2
    ;;
esac
