import concurrent.futures
import http.client
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

AGGREGATOR = os.environ.get(
    "PREVIEW_MITHRIL_AGGREGATOR",
    "https://aggregator.testing-preview.api.mithril.network/aggregator",
)
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_CHUNK_BYTES = 256 * 1024 * 1024
MAX_ANCILLARY_BYTES = 4 * 1024 * 1024 * 1024
MAX_IMMUTABLE_FILES = 500_000
HEX_HASH_RE = re.compile(r"^[0-9a-fA-F]{16,128}$")

thread_local = threading.local()


def validate_https_url(url):
    if not isinstance(url, str) or not url or url.startswith("-"):
        raise RuntimeError(f"Unsafe URL rejected: {url!r}")
    if any(c in url for c in ("\r", "\n", "\x00")):
        raise RuntimeError(f"Control characters in URL rejected: {url!r}")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise RuntimeError(f"Only clean HTTPS URLs are permitted: {url!r}")
    return parsed


class HttpsOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(HttpsOnlyRedirectHandler)


def fetch_json(url):
    validate_https_url(url)
    req = urllib.request.Request(url, headers={"Accept-Encoding": "identity"})
    with OPENER.open(req, timeout=30) as resp:
        data = resp.read(MAX_JSON_BYTES + 1)
        if len(data) > MAX_JSON_BYTES:
            raise RuntimeError(f"JSON response exceeds {MAX_JSON_BYTES} bytes for {url}")
        return json.loads(data.decode("utf-8"))


def get_conn(host, port):
    conn = getattr(thread_local, "conn", None)
    key = getattr(thread_local, "key", None)
    if conn is None or key != (host, port):
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        conn = http.client.HTTPSConnection(host, port, timeout=60)
        thread_local.conn = conn
        thread_local.key = (host, port)
    return conn


def download_bytes(url, retries=5, max_bytes=MAX_CHUNK_BYTES):
    last_err = None
    for attempt in range(retries):
        try:
            cur_url = url
            for _ in range(6):
                parsed = validate_https_url(cur_url)
                host = parsed.hostname
                port = parsed.port or 443
                path = parsed.path + ("?" + parsed.query if parsed.query else "")
                conn = get_conn(host, port)
                conn.request("GET", path, headers={"Connection": "keep-alive"})
                resp = conn.getresponse()
                if resp.status in (301, 302, 303, 307, 308):
                    resp.read()
                    loc = resp.getheader("Location")
                    if not loc:
                        raise RuntimeError(f"Redirect without Location for {cur_url}")
                    cur_url = urllib.parse.urljoin(cur_url, loc)
                    continue
                if resp.status != 200:
                    resp.read()
                    raise RuntimeError(f"HTTP {resp.status} for {cur_url}")
                chunks = []
                total = 0
                while True:
                    blk = resp.read(1024 * 1024)
                    if not blk:
                        break
                    total += len(blk)
                    if total > max_bytes:
                        conn.close()
                        thread_local.conn = None
                        raise RuntimeError(f"Download exceeds {max_bytes} bytes for {cur_url}")
                    chunks.append(blk)
                return b"".join(chunks)
            raise RuntimeError(f"Too many redirects for {url}")
        except Exception as exc:
            last_err = exc
            try:
                thread_local.conn.close()
            except Exception:
                pass
            thread_local.conn = None
            time.sleep(0.5 * (attempt + 1))
    raise RuntimeError(f"Failed downloading {url}: {last_err}")


def inspect_tar_stream(data=None, tar_path=None):
    cmd = ["tar", "--zstd", "-tvf", tar_path if tar_path else "-"]
    proc = subprocess.run(
        cmd,
        input=data,
        capture_output=True,
        check=True,
    )
    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        ftype = line[0]
        if ftype not in ("-", "d"):
            raise RuntimeError(f"Disallowed tar entry type {ftype!r}: {line}")
        parts = line.split(None, 5)
        if len(parts) < 6:
            raise RuntimeError(f"Unparseable tar listing entry: {line}")
        name = parts[5]
        if name.startswith("/") or ".." in name.replace("\\", "/").split("/") or "\x00" in name:
            raise RuntimeError(f"Unsafe tar member path rejected: {name!r}")


def extract_tar_zst_bytes(data, dest_dir):
    inspect_tar_stream(data=data)
    subprocess.run(
        ["tar", "--zstd", "--no-same-owner", "--no-same-permissions", "-xf", "-", "-C", dest_dir],
        input=data,
        check=True,
    )


def chunk_complete(imm_dir, chunk_str):
    chunk_p = os.path.join(imm_dir, f"{chunk_str}.chunk")
    prim_p = os.path.join(imm_dir, f"{chunk_str}.primary")
    sec_p = os.path.join(imm_dir, f"{chunk_str}.secondary")
    return (
        os.path.isfile(chunk_p)
        and os.path.getsize(chunk_p) > 0
        and os.path.isfile(prim_p)
        and os.path.getsize(prim_p) > 0
        and os.path.isfile(sec_p)
    )


def download_and_extract_chunk(args):
    chunk_str, template, db_dir = args
    url = template.replace("{immutable_file_number}", chunk_str)
    data = download_bytes(url)
    extract_tar_zst_bytes(data, db_dir)
    return chunk_str


def main():
    if len(sys.argv) < 2:
        print("Usage: fetch_preview_full_db.py <out_dir>", file=sys.stderr)
        sys.exit(2)

    out_dir = os.path.abspath(sys.argv[1])
    db_dir = os.path.join(out_dir, "db")
    imm_dir = os.path.join(db_dir, "immutable")
    vol_dir = os.path.join(db_dir, "volatile")
    snap_copy_root = os.path.join(out_dir, "snapshot_copy")
    snap_marker = os.path.join(out_dir, "snapshot_slot.txt")

    os.makedirs(imm_dir, exist_ok=True)
    os.makedirs(vol_dir, exist_ok=True)
    with open(os.path.join(db_dir, "protocolMagicId"), "wb") as fh:
        fh.write(b"2")

    validate_https_url(AGGREGATOR)
    artifacts = fetch_json(f"{AGGREGATOR}/artifact/cardano-database")
    if not isinstance(artifacts, list) or not artifacts:
        raise RuntimeError("Empty Mithril cardano-database artifact list")
    latest_hash = artifacts[0]["hash"]
    if not isinstance(latest_hash, str) or not HEX_HASH_RE.match(latest_hash):
        raise RuntimeError(f"Invalid Mithril artifact hash rejected: {latest_hash!r}")
    detail = fetch_json(f"{AGGREGATOR}/artifact/cardano-database/{latest_hash}")
    last_imm = int(detail["beacon"]["immutable_file_number"])
    if last_imm < 0 or last_imm > MAX_IMMUTABLE_FILES:
        raise RuntimeError(f"Immutable file count out of bounds: {last_imm}")

    anc_uri = next(
        (loc["uri"] for loc in detail["ancillary"]["locations"] if "uri" in loc),
        None,
    )
    imm_template = next(
        (
            loc["uri"]["Template"]
            for loc in detail["immutables"]["locations"]
            if isinstance(loc.get("uri"), dict) and "Template" in loc["uri"]
        ),
        None,
    )
    if not anc_uri or not imm_template:
        raise RuntimeError("Missing ancillary or immutable template URI in Mithril artifact")
    validate_https_url(anc_uri)
    validate_https_url(imm_template.replace("{immutable_file_number}", "00000"))

    missing = [f"{i:05d}" for i in range(last_imm + 1) if not chunk_complete(imm_dir, f"{i:05d}")]
    print(
        f"Mithril preview artifact {latest_hash[:12]} epoch={detail['beacon']['epoch']} imm=0..{last_imm} missing={len(missing)}",
        flush=True,
    )

    if missing:
        tasks = [(c, imm_template, db_dir) for c in missing]
        done = 0
        t0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=48) as pool:
            futures = [pool.submit(download_and_extract_chunk, t) for t in tasks]
            for fut in concurrent.futures.as_completed(futures):
                fut.result()
                done += 1
                if done % 2000 == 0 or done == len(tasks):
                    dt = max(time.monotonic() - t0, 0.001)
                    print(f"Extracted {done}/{len(tasks)} immutable chunks ({done / dt:.1f} chunks/s)", flush=True)

    anc_done = os.path.join(out_dir, f".ancillary_{latest_hash}")
    if not os.path.isfile(anc_done):
        print(f"Downloading ancillary snapshot from {anc_uri}...", flush=True)
        anc_tmp = os.path.join(out_dir, "ancillary.tar.zst.tmp")
        req = urllib.request.Request(anc_uri, headers={"Accept-Encoding": "identity"})
        total_anc = 0
        with OPENER.open(req, timeout=180) as resp, open(anc_tmp, "wb") as fh:
            while True:
                buf = resp.read(1024 * 1024)
                if not buf:
                    break
                total_anc += len(buf)
                if total_anc > MAX_ANCILLARY_BYTES:
                    raise RuntimeError(f"Ancillary archive exceeds {MAX_ANCILLARY_BYTES} bytes")
                fh.write(buf)
        inspect_tar_stream(tar_path=anc_tmp)
        subprocess.run(
            ["tar", "--zstd", "--no-same-owner", "--no-same-permissions", "-xf", anc_tmp, "-C", db_dir],
            check=True,
        )
        os.remove(anc_tmp)
        with open(anc_done, "w", encoding="utf-8") as fh:
            fh.write(latest_hash)

    ledger_dir = os.path.join(db_dir, "ledger")
    slots = [
        d
        for d in os.listdir(ledger_dir)
        if d.isdigit()
        and os.path.isfile(os.path.join(ledger_dir, d, "meta"))
        and os.path.isfile(os.path.join(ledger_dir, d, "state"))
        and os.path.isfile(os.path.join(ledger_dir, d, "tables"))
    ]
    if not slots:
        raise RuntimeError(f"No complete ledger snapshot found in {ledger_dir}")

    best_slot = str(max(int(s) for s in slots))
    src_snap = os.path.join(ledger_dir, best_slot)
    dst_snap = os.path.join(snap_copy_root, best_slot)
    if not (
        os.path.isfile(os.path.join(dst_snap, "meta"))
        and os.path.isfile(os.path.join(dst_snap, "state"))
        and os.path.isfile(os.path.join(dst_snap, "tables"))
    ):
        if os.path.isdir(snap_copy_root):
            shutil.rmtree(snap_copy_root)
        shutil.copytree(src_snap, dst_snap)

    with open(snap_marker, "w", encoding="utf-8") as fh:
        fh.write(dst_snap + "\n")
    verify_downloaded_snapshot(db_dir, dst_snap, AGGREGATOR, latest_hash)
    print(f"Ready: db={db_dir} snapshot={dst_snap}", flush=True)


def verify_downloaded_snapshot(db_dir, snap_copy_dir, aggregator, snap_hash):
    elixir_expr = (
        f"Storage.Mithril.verify_downloaded_db(:preview, {json.dumps(db_dir)}, "
        f"{json.dumps(snap_copy_dir)}, aggregator_url: {json.dumps(aggregator)}, "
        f"snapshot_hash: {json.dumps(snap_hash)}) |> case do :ok -> :ok; {{:error, r}} -> "
        f"IO.puts(:stderr, inspect(r)); System.halt(1) end"
    )
    if shutil.which("mix"):
        cmd = ["mix", "run", "--no-start", "-e", elixir_expr]
    else:
        cmd = ["nix", "develop", "--command", "mix", "run", "--no-start", "-e", elixir_expr]
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    subprocess.run(cmd, cwd=repo_root, check=True)


if __name__ == "__main__":
    main()
