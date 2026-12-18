set -euo pipefail

CMD="${1:-status}"
P2P_SOAK_DATA="${P2P_SOAK_DATA:-data/preview-p2p-soak}"
P2P_SOAK_PORT="${P2P_SOAK_PORT:-3015}"
P2P_SOAK_METRICS_PORT="${P2P_SOAK_METRICS_PORT:-12815}"
P2P_SOAK_SNAPSHOT="${P2P_SOAK_SNAPSHOT:-oracle/data/preview/saved_snapshots/130463972}"
P2P_SOAK_DURATION="${P2P_SOAK_DURATION:-180}"
P2P_SOAK_INTERVAL="${P2P_SOAK_INTERVAL:-15}"
export P2P_SOAK_DATA P2P_SOAK_PORT P2P_SOAK_METRICS_PORT P2P_SOAK_SNAPSHOT P2P_SOAK_DURATION P2P_SOAK_INTERVAL

PID_FILE="$P2P_SOAK_DATA/tonic.pid"
LOG_FILE="$P2P_SOAK_DATA/relay.log"
TOPO_FILE="$P2P_SOAK_DATA/topology.json"
SOAK_REPORT="$P2P_SOAK_DATA/soak.json"
METRICS_JSONL="$P2P_SOAK_DATA/metrics.jsonl"
EXPECTED_PEERS_FILE="$P2P_SOAK_DATA/expected_peers"

ulimit -n 65536 2>/dev/null || true
export ERL_CRASH_DUMP_SECONDS=0
export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536"

is_running() {
  if [ ! -f "$PID_FILE" ]; then
    return 1
  fi
  local pid
  pid="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
    return 1
  fi
  return 0
}

write_topology() {
  if (echo > /dev/tcp/127.0.0.1/3004) 2>/dev/null; then
    cat > "$TOPO_FILE" <<'EOF'
{
  "localRoots": [
    {
      "accessPoints": [
        {
          "address": "127.0.0.1",
          "port": 3004
        },
        {
          "address": "preview-node.play.dev.cardano.org",
          "port": 3001
        }
      ],
      "advertise": false,
      "valency": 2
    }
  ]
}
EOF
    echo "2" > "$EXPECTED_PEERS_FILE"
  else
    cat > "$TOPO_FILE" <<'EOF'
{
  "localRoots": [
    {
      "accessPoints": [
        {
          "address": "preview-node.play.dev.cardano.org",
          "port": 3001
        }
      ],
      "advertise": false,
      "valency": 1
    }
  ]
}
EOF
    echo "1" > "$EXPECTED_PEERS_FILE"
  fi
}

fetch_metrics() {
  curl -sf --max-time 5 "http://127.0.0.1:${P2P_SOAK_METRICS_PORT}/metrics"
}

case "$CMD" in
  start)
    if is_running; then
      echo "P2P soak node already running (pid $(cat "$PID_FILE"))"
      exit 0
    fi

    mkdir -p "$P2P_SOAK_DATA"
    write_topology

    CFG="$(dirname "$(command -v cardano-node)")/../share/cardano-node/preview/config.json"
    ARGS=(
      node.run
      --config "$CFG"
      --topology "$TOPO_FILE"
      --network preview
      --peer-sharing
      --database-path "$P2P_SOAK_DATA"
      --socket-path "$P2P_SOAK_DATA/node.socket"
      --host 127.0.0.1
      --port "$P2P_SOAK_PORT"
      --metrics-port "$P2P_SOAK_METRICS_PORT"
      --soak-report "$SOAK_REPORT"
    )

    if [ ! -d "$P2P_SOAK_DATA/ledger" ] && [ -d "$P2P_SOAK_SNAPSHOT" ]; then
      ARGS+=(--snapshot-dir "$P2P_SOAK_SNAPSHOT")
    fi

    setsid -f sh -c 'echo "$$" > "$1"; shift; exec mix "$@"' _ "$PID_FILE" "${ARGS[@]}" > "$LOG_FILE" 2>&1 < /dev/null
    for _ in $(seq 1 20); do
      if [ -s "$PID_FILE" ]; then
        break
      fi
      sleep 0.1
    done
    pid="$(cat "$PID_FILE" 2>/dev/null || true)"
    if [ -z "$pid" ]; then
      echo "Failed to start P2P soak node; check $LOG_FILE" >&2
      tail -n 30 "$LOG_FILE" >&2 || true
      exit 1
    fi

    ready=0
    for _ in $(seq 1 120); do
      if ! kill -0 "$pid" 2>/dev/null; then
        echo "P2P soak node exited unexpectedly during startup; tailing $LOG_FILE:" >&2
        tail -n 40 "$LOG_FILE" >&2 || true
        rm -f "$PID_FILE"
        exit 1
      fi
      if fetch_metrics >/dev/null 2>&1 && (echo > "/dev/tcp/127.0.0.1/${P2P_SOAK_PORT}") 2>/dev/null; then
        ready=1
        break
      fi
      sleep 1
    done

    if [ "$ready" -ne 1 ]; then
      echo "Timed out waiting for P2P soak node metrics/listener on ports $P2P_SOAK_METRICS_PORT/$P2P_SOAK_PORT" >&2
      exit 1
    fi

    echo "P2P soak node started (pid $pid, n2n=127.0.0.1:$P2P_SOAK_PORT, metrics=http://127.0.0.1:$P2P_SOAK_METRICS_PORT/metrics)"
    ;;

  stop)
    if ! is_running; then
      echo "P2P soak node is not running"
      rm -f "$PID_FILE"
      exit 0
    fi
    pid="$(cat "$PID_FILE")"
    kill -TERM "$pid"
    for _ in $(seq 1 30); do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.5
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" || true
    fi
    rm -f "$PID_FILE"
    echo "P2P soak node stopped"
    ;;

  status)
    if ! is_running; then
      echo "P2P soak node is stopped"
      exit 1
    fi
    pid="$(cat "$PID_FILE")"
    echo "P2P soak node running (pid $pid, n2n=127.0.0.1:$P2P_SOAK_PORT, metrics=http://127.0.0.1:$P2P_SOAK_METRICS_PORT/metrics)"
    fetch_metrics | grep -E "^tonic_(chain_tip|peers|headers_served|blocks_served|blocks_applied|blocks_rejected|peer_disconnects|peer_sharing|uptime)" || true
    ;;

  verify)
    if ! is_running; then
      echo "P2P soak node is not running; run make p2p-soak-start first" >&2
      exit 1
    fi

    expected_peers="$(cat "$EXPECTED_PEERS_FILE" 2>/dev/null || echo 1)"

    python3 - "$P2P_SOAK_METRICS_PORT" "$expected_peers" "$PID_FILE" <<'PY'
import os
import re
import sys
import time
import urllib.request

metrics_port = int(sys.argv[1])
expected_peers = int(sys.argv[2])
pid_file = sys.argv[3]

def scrape():
    url = f"http://127.0.0.1:{metrics_port}/metrics"
    with urllib.request.urlopen(url, timeout=5) as resp:
        text = resp.read().decode("utf-8")
    gauges = {}
    outbound_disconnects = 0
    for line in text.splitlines():
        m_plain = re.match(r"^([a-zA-Z0-9_]+)\s+([0-9]+)$", line)
        if m_plain:
            gauges[m_plain.group(1)] = int(m_plain.group(2))
            continue
        m_lbl = re.match(r'^tonic_peer_disconnects_by_reason_total\{([^}]+)\}\s+([0-9]+)$', line)
        if m_lbl and 'direction="outbound"' in m_lbl.group(1):
            outbound_disconnects += int(m_lbl.group(2))
    gauges["outbound_disconnects"] = outbound_disconnects
    return gauges

prev_disc = None
prev_tip = None
stable_count = 0
deadline = time.monotonic() + 360

while time.monotonic() < deadline:
    with open(pid_file, "r") as pf:
        pid = int(pf.read().strip())
    os.kill(pid, 0)
    s = scrape()
    out_p = s.get("tonic_peers_outbound", 0)
    disc = s.get("outbound_disconnects", 0)
    tip = s.get("tonic_chain_tip_block_no", 0)
    if (
        out_p >= expected_peers
        and prev_disc is not None
        and disc == prev_disc
        and prev_tip is not None
        and (tip - prev_tip) <= 10
    ):
        stable_count += 1
        if stable_count >= 3:
            print(f"Catchup settled at tip={tip} out={out_p}/{expected_peers} disc_out={disc}", flush=True)
            sys.exit(0)
    else:
        stable_count = 0
    prev_disc = disc
    prev_tip = tip
    print(f"Waiting for initial catchup to settle: tip={tip} out={out_p}/{expected_peers} disc_out={disc}", flush=True)
    time.sleep(5)

raise SystemExit("Timed out waiting for initial catchup to settle")
PY

    mix run --no-start -e '
      Application.ensure_all_started(:tonic_crypto)
      port = String.to_integer(System.get_env("P2P_SOAK_PORT", "3015"))
      {:ok, mux} = Network.Mux.start_link(host: "127.0.0.1", port: port, network_magic: 2, initiator_only: true, peer_sharing: 1)
      {:ok, neg} = Network.Mux.negotiated(mux)
      if neg.version_data.peer_sharing != 1 do
        raise "Expected PeerSharing negotiated=1, got: #{inspect(neg)}"
      end
      {:ok, ps} = Network.Protocol.PeerSharing.start_link(mux: mux, enabled: true)
      :ok = Network.Mux.activate(mux)
      res =
        Enum.reduce_while(1..20, {:ok, []}, fn _, _acc ->
          case Network.Protocol.PeerSharing.share_request(ps, 10) do
            {:ok, [_ | _] = peers} -> {:halt, {:ok, peers}}
            {:ok, []} ->
              Process.sleep(500)
              {:cont, {:ok, []}}
            other -> {:halt, other}
          end
        end)
      IO.inspect(res, label: :soak_peer_sharing_probe)
      Network.Protocol.PeerSharing.stop(ps)
      Network.Mux.close(mux)
      case res do
        {:ok, [_ | _]} -> :ok
        _ -> raise "PeerSharing probe failed to receive peers: #{inspect(res)}"
      end
    '

    python3 - "$P2P_SOAK_METRICS_PORT" "$P2P_SOAK_DURATION" "$P2P_SOAK_INTERVAL" "$expected_peers" "$METRICS_JSONL" "$PID_FILE" <<'PY'
import json
import re
import sys
import time
import urllib.request

metrics_port = int(sys.argv[1])
duration_s = int(sys.argv[2])
interval_s = int(sys.argv[3])
expected_peers = int(sys.argv[4])
jsonl_path = sys.argv[5]
pid_file = sys.argv[6]

def scrape():
    url = f"http://127.0.0.1:{metrics_port}/metrics"
    with urllib.request.urlopen(url, timeout=5) as resp:
        text = resp.read().decode("utf-8")
    gauges = {}
    outbound_disconnects = 0
    inbound_disconnects = 0
    for line in text.splitlines():
        if not line or line.startswith("EOF"):
            continue
        m_plain = re.match(r"^([a-zA-Z0-9_]+)\s+([0-9]+)$", line)
        if m_plain:
            gauges[m_plain.group(1)] = int(m_plain.group(2))
            continue
        m_lbl = re.match(r'^tonic_peer_disconnects_by_reason_total\{([^}]+)\}\s+([0-9]+)$', line)
        if m_lbl:
            labels = m_lbl.group(1)
            val = int(m_lbl.group(2))
            if 'direction="outbound"' in labels:
                outbound_disconnects += val
            elif 'direction="inbound"' in labels:
                inbound_disconnects += val
    gauges["outbound_disconnects"] = outbound_disconnects
    gauges["inbound_disconnects"] = inbound_disconnects
    return gauges

samples = []
start_ts = time.monotonic()
deadline = start_ts + duration_s

while True:
    with open(pid_file, "r") as pf:
        pid = int(pf.read().strip())
    try:
        import os
        os.kill(pid, 0)
    except OSError as exc:
        raise SystemExit(f"SOAK FAIL: process {pid} died: {exc}")

    snap = scrape()
    snap["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    samples.append(snap)
    with open(jsonl_path, "a") as jf:
        jf.write(json.dumps(snap) + "\n")

    print(
        f"[{snap['ts']}] tip={snap.get('tonic_chain_tip_block_no', 0)} "
        f"out={snap.get('tonic_peers_outbound', 0)}/{expected_peers} "
        f"in={snap.get('tonic_peers_inbound', 0)} "
        f"disc_out={snap.get('outbound_disconnects', 0)} "
        f"disc_in={snap.get('inbound_disconnects', 0)} "
        f"ps_req={snap.get('tonic_peer_sharing_requests_total', 0)} "
        f"ps_shared={snap.get('tonic_peer_sharing_peers_shared_total', 0)} "
        f"ps_disc={snap.get('tonic_peer_sharing_peers_discovered_total', 0)} "
        f"applied={snap.get('tonic_blocks_applied_total', 0)} "
        f"rejected={snap.get('tonic_blocks_rejected_total', 0)} "
        f"uptime={snap.get('tonic_uptime_seconds', 0)}s",
        flush=True,
    )

    now = time.monotonic()
    if now >= deadline:
        break
    time.sleep(min(interval_s, max(1.0, deadline - now)))

first = samples[0]
last = samples[-1]
errors = []

for idx, s in enumerate(samples):
    if s.get("tonic_peers_outbound", 0) < expected_peers:
        errors.append(f"sample {idx}: outbound peers {s.get('tonic_peers_outbound', 0)} < {expected_peers}")
    if s.get("tonic_blocks_rejected_total", 0) > 0:
        errors.append(f"sample {idx}: rejected blocks {s.get('tonic_blocks_rejected_total', 0)} > 0")
    if idx > 0 and s.get("tonic_uptime_seconds", 0) < samples[idx - 1].get("tonic_uptime_seconds", 0):
        errors.append(f"sample {idx}: uptime decreased (process restarted)")

if last.get("outbound_disconnects", 0) > first.get("outbound_disconnects", 0):
    errors.append(
        f"outbound disconnects increased from {first.get('outbound_disconnects', 0)} to {last.get('outbound_disconnects', 0)}"
    )

if last.get("tonic_peer_sharing_peers_discovered_total", 0) <= 0:
    errors.append("no peers discovered via PeerSharing")

if last.get("tonic_peer_sharing_requests_total", 0) < 1:
    errors.append("no PeerSharing requests served")

if last.get("tonic_peer_sharing_peers_shared_total", 0) <= 0:
    errors.append("no PeerSharing peers shared")

if duration_s >= 60 and last.get("tonic_chain_tip_block_no", 0) <= first.get("tonic_chain_tip_block_no", 0):
    errors.append(
        f"chain tip did not advance over {duration_s}s ({first.get('tonic_chain_tip_block_no')} -> {last.get('tonic_chain_tip_block_no')})"
    )

if errors:
    for err in errors:
        print(f"SOAK FAIL: {err}", file=sys.stderr)
    raise SystemExit(1)

tip_delta = last.get("tonic_chain_tip_block_no", 0) - first.get("tonic_chain_tip_block_no", 0)
print(
    f"SOAK PASS: samples={len(samples)} duration={duration_s}s tip_delta=+{tip_delta} "
    f"outbound_disconnects={last.get('outbound_disconnects', 0)} "
    f"ps_discovered={last.get('tonic_peer_sharing_peers_discovered_total', 0)} "
    f"ps_shared={last.get('tonic_peer_sharing_peers_shared_total', 0)} "
    f"rejected=0"
)
PY
    ;;

  *)
    echo "Usage: scripts/p2p_soak.sh {start|stop|status|verify}" >&2
    exit 1
    ;;
esac
