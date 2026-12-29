set -euo pipefail

CMD="${1:-status}"
PREVIEW_SHADOW_DATA="${PREVIEW_SHADOW_DATA:-data/preview-shadow}"
PREVIEW_SHADOW_PORT="${PREVIEW_SHADOW_PORT:-3013}"
PREVIEW_SHADOW_METRICS_PORT="${PREVIEW_SHADOW_METRICS_PORT:-12810}"
PREVIEW_SHADOW_CNODE_PORT="${PREVIEW_SHADOW_CNODE_PORT:-3014}"
PREVIEW_TOPOLOGY="${PREVIEW_TOPOLOGY:-config/preview-topology.json}"
PREVIEW_PRODUCER_ID="${PREVIEW_PRODUCER_ID:-66}"
PREVIEW_CIP0203="${PREVIEW_CIP0203:-1}"

ulimit -n 65536 2>/dev/null || true
export ERL_CRASH_DUMP_SECONDS=0
export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"

NODE_BIN="$(command -v cardano-node)"
CLI_BIN="$(command -v cardano-cli)"
CFG_DIR="$(dirname "$NODE_BIN")/../share/cardano-node/preview"

KEYS_DIR="${PREVIEW_KEYS:-}"
if [ -z "$KEYS_DIR" ]; then
  if [ -d "oracle/data/keys/preview-shadow-pool" ]; then
    KEYS_DIR="oracle/data/keys/preview-shadow-pool"
  elif [ -d "../tonic/oracle/data/keys/preview-shadow-pool" ]; then
    KEYS_DIR="../tonic/oracle/data/keys/preview-shadow-pool"
  else
    echo "Preview shadow pool keys not found; set PREVIEW_KEYS=/path/to/preview-shadow-pool" >&2
    exit 1
  fi
fi

for f in kes.skey vrf.skey opcert.cert pool.id.bech32 pool.id.hex; do
  if [ ! -f "$KEYS_DIR/$f" ]; then
    echo "Missing preview credential file: $KEYS_DIR/$f" >&2
    exit 1
  fi
done

CNODE_DIR="$PREVIEW_SHADOW_DATA/cnode"
TONIC_DIR="$PREVIEW_SHADOW_DATA/tonic"
CNODE_CFG="$CNODE_DIR/config.json"
CNODE_TOPO="$CNODE_DIR/topology.json"
CNODE_DB="$CNODE_DIR/db"
CNODE_SOCK="$CNODE_DIR/node.socket"
CNODE_LOG="$CNODE_DIR/cnode.log"
CNODE_PID_FILE="$PREVIEW_SHADOW_DATA/cnode.pid"
TONIC_SOCK="$TONIC_DIR/node.socket"
TONIC_LOG="$PREVIEW_SHADOW_DATA/tonic.log"
TONIC_PID_FILE="$PREVIEW_SHADOW_DATA/tonic.pid"
SNAP_MARKER="$CNODE_DIR/snapshot_slot.txt"

is_running_pid() {
  local pid_file="$1"
  local pattern="$2"
  if [ ! -f "$pid_file" ]; then
    return 1
  fi
  local pid
  pid="$(cat "$pid_file")"
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    return 1
  fi
  ps -p "$pid" -o args= 2>/dev/null | grep -q "$pattern"
}

write_cnode_configs() {
  mkdir -p "$CNODE_DIR" "$CNODE_DB"
  printf '2' >"$CNODE_DB/protocolMagicId"
  python3 - "$CFG_DIR" "$CNODE_CFG" "$CNODE_TOPO" "$PREVIEW_SHADOW_PORT" <<'PY'
import json
import os
import sys

cfg_dir, out_cfg, out_topo, shadow_port = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])

with open(os.path.join(cfg_dir, "config.json"), "r", encoding="utf-8") as fh:
    cfg = json.load(fh)

for k in ["ByronGenesisFile", "ShelleyGenesisFile", "AlonzoGenesisFile", "ConwayGenesisFile", "CheckpointsFile"]:
    if k in cfg and isinstance(cfg[k], str):
        cfg[k] = os.path.abspath(os.path.join(cfg_dir, cfg[k]))

cfg["ConsensusMode"] = "PraosMode"
cfg["PeerSharing"] = False
cfg["TurnOnLogMetrics"] = False

traces = cfg.setdefault("TraceOptions", {})
traces.setdefault("", {})["backends"] = ["Stdout HumanFormatUncoloured"]
traces["ChainDB"] = {"severity": "Info"}
traces["ChainDB.AddBlockEvent.AddBlockValidation"] = {"severity": "Info"}
traces["ChainDB.AddBlockEvent.AddBlockValidation.ValidCandidate"] = {"severity": "Info"}
traces["ChainDB.AddBlockEvent.AddedBlockToQueue"] = {"severity": "Info"}
traces["ChainDB.AddBlockEvent.AddedBlockToVolatileDB"] = {"severity": "Info"}
traces["ChainSync.Client"] = {"severity": "Info"}
traces["BlockFetch.Client"] = {"severity": "Info"}
traces["BlockFetch.Client.CompletedBlockFetch"] = {"severity": "Info"}

with open(out_cfg, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)

topo = {
    "bootstrapPeers": [],
    "localRoots": [
        {
            "accessPoints": [{"address": "127.0.0.1", "port": shadow_port}],
            "advertise": False,
            "trustable": True,
            "valency": 1,
        }
    ],
    "publicRoots": [],
    "useLedgerAfterSlot": -1,
}

with open(out_topo, "w", encoding="utf-8") as fh:
    json.dump(topo, fh, indent=2)
PY
}

do_bootstrap() {
  mkdir -p "$CNODE_DIR" "$TONIC_DIR"
  python3 scripts/fetch_preview_full_db.py "$CNODE_DIR"
  write_cnode_configs
}

wait_for_port() {
  local host="$1"
  local port="$2"
  local attempts=0
  while [ "$attempts" -lt 240 ]; do
    if python3 - "$host" "$port" <<'PY' 2>/dev/null
import socket, sys
s = socket.socket()
s.settimeout(0.5)
s.connect((sys.argv[1], int(sys.argv[2])))
s.close()
PY
    then
      return 0
    fi
    if ! is_running_pid "$TONIC_PID_FILE" "beam"; then
      echo "Shadow Tonic exited while starting; check $TONIC_LOG" >&2
      return 1
    fi
    sleep 0.5
    attempts=$((attempts + 1))
  done
  echo "Timed out waiting for Shadow Tonic port $host:$port" >&2
  return 1
}

do_start() {
  mkdir -p "$CNODE_DIR" "$TONIC_DIR"
  if [ ! -f "$SNAP_MARKER" ] || [ ! -d "$CNODE_DB/immutable" ]; then
    do_bootstrap
  else
    write_cnode_configs
  fi

  local snap_dir
  snap_dir="$(cat "$SNAP_MARKER")"
  if [ ! -f "$snap_dir/state" ]; then
    echo "Snapshot missing at $snap_dir; run preview-shadow-bootstrap" >&2
    exit 1
  fi

  local cip_flag="--cip0203-payload"
  if [ "$PREVIEW_CIP0203" = "0" ]; then
    cip_flag="--no-cip0203-payload"
  fi

  if is_running_pid "$TONIC_PID_FILE" "beam"; then
    echo "Shadow Tonic already running (pid $(cat "$TONIC_PID_FILE"))"
  else
    rm -f "$TONIC_SOCK" "$TONIC_PID_FILE"
    local snap_args=()
    if [ ! -f "$TONIC_DIR/ledger/CURRENT" ]; then
      if [ "${ALLOW_UNVERIFIED_SNAPSHOT:-0}" = "1" ]; then
        snap_args=(--snapshot-dir "$snap_dir" --allow-unverified-snapshot)
      elif [ -f "$snap_dir/ancillary_manifest.json" ] && [ -f "$snap_dir/mithril_provenance.json" ]; then
        snap_args=(--snapshot-dir "$snap_dir")
      else
        echo "Refusing unverified snapshot at $snap_dir: missing ancillary_manifest.json or mithril_provenance.json" >&2
        exit 1
      fi
    fi
    local soak_args=()
    if [ -n "${SOAK_REPORT:-}" ]; then
      soak_args=(--soak-report "$SOAK_REPORT")
    fi
    setsid mix node.run --no-compile \
      --shadow-forge \
      --host 127.0.0.1 \
      --port "$PREVIEW_SHADOW_PORT" \
      --metrics-port "$PREVIEW_SHADOW_METRICS_PORT" \
      --network preview \
      --config "$CFG_DIR/config.json" \
      --topology "$PREVIEW_TOPOLOGY" \
      --database-path "$TONIC_DIR" \
      --socket-path "$TONIC_SOCK" \
      --shelley-kes-key "$KEYS_DIR/kes.skey" \
      --shelley-vrf-key "$KEYS_DIR/vrf.skey" \
      --shelley-operational-certificate "$KEYS_DIR/opcert.cert" \
      --producer-id "$PREVIEW_PRODUCER_ID" \
      "$cip_flag" \
      --print-leader-schedule \
      "${soak_args[@]}" \
      "${snap_args[@]}" \
      >>"$TONIC_LOG" 2>&1 </dev/null &
    echo "$!" >"$TONIC_PID_FILE"
    echo "Started Shadow Tonic pid=$(cat "$TONIC_PID_FILE") port=127.0.0.1:$PREVIEW_SHADOW_PORT metrics=$PREVIEW_SHADOW_METRICS_PORT"
  fi

  wait_for_port 127.0.0.1 "$PREVIEW_SHADOW_PORT"

  if is_running_pid "$CNODE_PID_FILE" "cardano-node"; then
    echo "Isolated cardano-node already running (pid $(cat "$CNODE_PID_FILE"))"
  else
    rm -f "$CNODE_SOCK" "$CNODE_PID_FILE"
    setsid "$NODE_BIN" run \
      --config "$CNODE_CFG" \
      --topology "$CNODE_TOPO" \
      --database-path "$CNODE_DB" \
      --socket-path "$CNODE_SOCK" \
      --host-addr 127.0.0.1 \
      --port "$PREVIEW_SHADOW_CNODE_PORT" \
      >>"$CNODE_LOG" 2>&1 </dev/null &
    echo "$!" >"$CNODE_PID_FILE"
    echo "Started isolated cardano-node pid=$(cat "$CNODE_PID_FILE") port=127.0.0.1:$PREVIEW_SHADOW_CNODE_PORT socket=$CNODE_SOCK"
  fi
}

stop_one() {
  local pid_file="$1"
  local pattern="$2"
  local sig="$3"
  local label="$4"
  if [ ! -f "$pid_file" ]; then
    echo "$label not running"
    return 0
  fi
  local pid
  pid="$(cat "$pid_file")"
  if is_running_pid "$pid_file" "$pattern"; then
    kill "-$sig" "$pid" 2>/dev/null || true
    local i=0
    while is_running_pid "$pid_file" "$pattern" && [ "$i" -lt 60 ]; do
      sleep 0.5
      i=$((i + 1))
    done
    if is_running_pid "$pid_file" "$pattern"; then
      kill -TERM "$pid" 2>/dev/null || true
      sleep 1
    fi
    echo "Stopped $label pid=$pid"
  else
    echo "Removed stale pid file for $label ($pid)"
  fi
  rm -f "$pid_file"
}

do_stop() {
  stop_one "$CNODE_PID_FILE" "cardano-node" INT "isolated cardano-node"
  stop_one "$TONIC_PID_FILE" "beam" TERM "Shadow Tonic"
  rm -f "$CNODE_SOCK" "$TONIC_SOCK"
}

do_status() {
  if is_running_pid "$TONIC_PID_FILE" "beam"; then
    echo "Shadow Tonic: RUNNING pid=$(cat "$TONIC_PID_FILE")"
    curl -fsS "http://127.0.0.1:$PREVIEW_SHADOW_METRICS_PORT/metrics" 2>/dev/null | grep -E '^tonic_(chain_tip|peers|forge_|blocks_)' || true
  else
    echo "Shadow Tonic: STOPPED"
  fi
  if is_running_pid "$CNODE_PID_FILE" "cardano-node"; then
    echo "Isolated cardano-node: RUNNING pid=$(cat "$CNODE_PID_FILE")"
    "$CLI_BIN" query tip --testnet-magic 2 --socket-path "$CNODE_SOCK" 2>/dev/null || echo "isolated socket warming up"
  else
    echo "Isolated cardano-node: STOPPED"
  fi
  if [ -f "$TONIC_DIR/leader_schedule.json" ]; then
    echo "Schedule file ($TONIC_DIR/leader_schedule.json):"
    cat "$TONIC_DIR/leader_schedule.json"
    echo ""
  fi
}

do_verify() {
  local allow_inconclusive="0"
  case "${1:-}" in
    "")
      ;;
    --allow-inconclusive)
      allow_inconclusive="1"
      ;;
    *)
      echo "Unknown flag for verify: ${1}" >&2
      echo "Usage: bash scripts/preview_shadow.sh {bootstrap|start|stop|status|verify [--allow-inconclusive]}" >&2
      exit 2
      ;;
  esac

  python3 - "$PREVIEW_SHADOW_DATA" "$PREVIEW_SHADOW_PORT" "$PREVIEW_SHADOW_METRICS_PORT" "$PREVIEW_SHADOW_CNODE_PORT" "$CFG_DIR/shelley-genesis.json" "$KEYS_DIR" "$CLI_BIN" "$allow_inconclusive" <<'PY'
import json
import os
import re
import subprocess
import sys
import urllib.request

data_dir, shadow_port, metrics_port, cnode_port, shelley_path, keys_dir, cli_bin, allow_inconclusive = sys.argv[1:9]
shadow_port = int(shadow_port)
metrics_port = int(metrics_port)
cnode_port = int(cnode_port)

cnode_dir = os.path.join(data_dir, "cnode")
tonic_dir = os.path.join(data_dir, "tonic")
cnode_sock = os.path.join(cnode_dir, "node.socket")
cnode_topo_path = os.path.join(cnode_dir, "topology.json")
cnode_log_path = os.path.join(cnode_dir, "cnode.log")
tonic_log_path = os.path.join(data_dir, "tonic.log")
sched_path = os.path.join(tonic_dir, "leader_schedule.json")
out_path = os.path.join(data_dir, "shadow-verify.json")

with open(cnode_topo_path, "r", encoding="utf-8") as fh:
    topo = json.load(fh)

topo_ok = (
    topo.get("bootstrapPeers") == []
    and topo.get("publicRoots") == []
    and topo.get("useLedgerAfterSlot") == -1
    and topo.get("localRoots") == [
        {
            "accessPoints": [{"address": "127.0.0.1", "port": shadow_port}],
            "advertise": False,
            "trustable": True,
            "valency": 1,
        }
    ]
)

ss_out = subprocess.check_output(["ss", "-tln"], text=True)
shadow_listeners = [ln for ln in ss_out.splitlines() if f":{shadow_port} " in ln or ln.endswith(f":{shadow_port}")]
listener_loopback_ok = len(shadow_listeners) > 0 and all(f"127.0.0.1:{shadow_port}" in ln for ln in shadow_listeners)

metrics_txt = urllib.request.urlopen(f"http://127.0.0.1:{metrics_port}/metrics", timeout=10).read().decode("utf-8")
metrics = {}
for ln in metrics_txt.splitlines():
    m = re.match(r"^([a-zA-Z0-9_]+)\s+([0-9eE.+-]+)$", ln.strip())
    if m:
        metrics[m.group(1)] = float(m.group(2))

tip_raw = subprocess.check_output(
    [cli_bin, "query", "tip", "--testnet-magic", "2", "--socket-path", cnode_sock],
    text=True,
)
cnode_tip = json.loads(tip_raw)
tonic_tip_slot = int(metrics.get("tonic_chain_tip_slot", -1))
tonic_tip_bno = int(metrics.get("tonic_chain_tip_block_no", -1))
synced_ok = cnode_tip.get("syncProgress") == "100.00" and abs(cnode_tip.get("block", -999999) - tonic_tip_bno) <= 5

with open(os.path.join(keys_dir, "pool.id.bech32"), "r", encoding="utf-8") as fh:
    pool_bech32 = fh.read().strip()

with open(os.path.join(keys_dir, "pool.id.hex"), "r", encoding="utf-8") as fh:
    pool_hex = fh.read().strip()

vrf_skey = os.path.join(keys_dir, "vrf.skey")

with open(sched_path, "r", encoding="utf-8") as fh:
    tonic_sched = json.load(fh)

def query_cli_sched(flag):
    proc = subprocess.run(
        [
            cli_bin,
            "query",
            "leadership-schedule",
            "--testnet-magic",
            "2",
            "--socket-path",
            cnode_sock,
            "--genesis",
            shelley_path,
            "--stake-pool-id",
            pool_bech32,
            "--vrf-signing-key-file",
            vrf_skey,
            flag,
            "--output-json",
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.strip()
        if f'The stake pool: "{pool_hex}" has no stake' in stderr:
            return {"ok": True, "zero_stake": True, "slots": [], "stderr": stderr}
        return {"ok": False, "zero_stake": False, "slots": [], "stderr": stderr}
    rows = json.loads(proc.stdout)
    return {"ok": True, "zero_stake": False, "slots": sorted(r["slotNumber"] for r in rows)}

def schedules_match(cli_res, tonic_entry):
    if not isinstance(tonic_entry, dict) or cli_res.get("ok") is not True:
        return False
    tonic_slots = sorted(s["slot"] for s in tonic_entry.get("slots", []))
    if cli_res.get("zero_stake") is True:
        return tonic_entry.get("stake") == 0 and tonic_slots == []
    return tonic_entry.get("stake", 0) > 0 and cli_res.get("slots") == tonic_slots

cur_cli = query_cli_sched("--current")
cur_entry = tonic_sched.get("current") if isinstance(tonic_sched.get("current"), dict) else None
tonic_cur_slots = sorted(s["slot"] for s in cur_entry.get("slots", [])) if cur_entry else []
cur_sched_ok = schedules_match(cur_cli, cur_entry)

next_sched_check = None
next_sched_ok = True
if isinstance(tonic_sched.get("next"), dict):
    nxt_cli = query_cli_sched("--next")
    nxt_entry = tonic_sched["next"]
    tonic_nxt_slots = sorted(s["slot"] for s in nxt_entry.get("slots", []))
    next_sched_ok = schedules_match(nxt_cli, nxt_entry)
    next_sched_check = {"cli": nxt_cli, "tonic_slots": tonic_nxt_slots, "matched": next_sched_ok}

tonic_log = open(tonic_log_path, "r", encoding="utf-8", errors="replace").read() if os.path.isfile(tonic_log_path) else ""
cnode_log = open(cnode_log_path, "r", encoding="utf-8", errors="replace").read() if os.path.isfile(cnode_log_path) else ""

forged_blocks = []
for ln in tonic_log.splitlines():
    if '"event":"block_forged"' in ln:
        idx = ln.find("{")
        if idx >= 0:
            try:
                evt = json.loads(ln[idx:])
                if evt.get("event") == "block_forged":
                    h = evt.get("hash")
                    adopted = bool(h and h in cnode_log)
                    forged_blocks.append({"slot": evt.get("slot"), "block_no": evt.get("block_no"), "hash": h, "shadow_forge": evt.get("shadow_forge"), "adopted_by_cnode": adopted})
            except Exception:
                pass

all_forged_adopted = all(b["adopted_by_cnode"] and b["shadow_forge"] is True for b in forged_blocks)

invalid_block_hits = len(re.findall(r"InvalidBlock", cnode_log))
proto_error_patterns = [r"MuxError", r"DecoderFailure", r"ExceededTimeLimit", r"ChainSync\.Client.*Exception", r"BlockFetch\.Client.*Exception"]
proto_error_hits = sum(len(re.findall(pat, cnode_log)) for pat in proto_error_patterns)

checks_passed = (
    topo_ok
    and listener_loopback_ok
    and synced_ok
    and cur_sched_ok
    and next_sched_ok
    and all_forged_adopted
    and invalid_block_hits == 0
    and proto_error_hits == 0
)

forging_verified = len(forged_blocks) > 0
verdict = "failed" if not checks_passed else ("passed" if forging_verified else "inconclusive")
passed = verdict == "passed"

summary = {
    "verdict": verdict,
    "passed": passed,
    "checks_passed": checks_passed,
    "forging_verified": forging_verified,
    "isolation": {"topology_ok": topo_ok, "loopback_listener_ok": listener_loopback_ok, "listeners": shadow_listeners},
    "sync": {"synced_ok": synced_ok, "cnode_tip": cnode_tip, "tonic_tip_slot": tonic_tip_slot, "tonic_tip_block_no": tonic_tip_bno},
    "schedule": {
        "pool_id": pool_bech32,
        "current_epoch": cur_entry.get("epoch") if cur_entry else None,
        "current_status": cur_entry.get("status") if cur_entry else None,
        "current_cli": cur_cli,
        "tonic_current_slots": tonic_cur_slots,
        "current_matched": cur_sched_ok,
        "next": next_sched_check,
    },
    "forging": {
        "blocks_forged_count": len(forged_blocks),
        "all_forged_adopted": all_forged_adopted,
        "blocks": forged_blocks,
    },
    "errors": {
        "invalid_block_hits": invalid_block_hits,
        "protocol_error_hits": proto_error_hits,
    },
}

with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)

print(json.dumps(summary, indent=2))
if verdict == "passed":
    sys.exit(0)
elif verdict == "inconclusive":
    sys.exit(0 if allow_inconclusive == "1" else 2)
else:
    sys.exit(1)
PY
}

case "$CMD" in
  bootstrap)
    do_bootstrap
    ;;
  start)
    do_start
    ;;
  stop)
    do_stop
    ;;
  status)
    do_status
    ;;
  verify)
    do_verify "${2:-}"
    ;;
  *)
    echo "Usage: bash scripts/preview_shadow.sh {bootstrap|start|stop|status|verify [--allow-inconclusive]}" >&2
    exit 2
    ;;
esac
