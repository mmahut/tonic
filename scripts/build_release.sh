#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-${RELEASE_VERSION:-}}"
if [ -z "$VERSION" ]; then
  VERSION="$(git describe --tags --exact-match 2>/dev/null || true)"
fi
if [ -z "$VERSION" ]; then
  VERSION="0.1.0"
fi
VERSION="${VERSION#v}"
if ! [[ "$VERSION" =~ ^[0-9A-Za-z._+-]+$ ]]; then
  echo "Invalid release VERSION '${VERSION}': must match ^[0-9A-Za-z._+-]+$" >&2
  exit 1
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    ARCH="$RAW_ARCH"
    ;;
esac

PKG_NAME="tonic-${VERSION}-${OS}-${ARCH}"
STAGE_DIR="$ROOT_DIR/dist/$PKG_NAME"

(
  cd apps/node
  MIX_ENV=prod mix compile --warnings-as-errors
  MIX_ENV=prod mix release tonic --overwrite
)

rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/lib/tonic" "$STAGE_DIR/share/tonic/config"

cp -a "$ROOT_DIR/_build/prod/rel/tonic/." "$STAGE_DIR/lib/tonic/"
find "$STAGE_DIR/lib/tonic" -name COOKIE -delete
for rel_dir in "$STAGE_DIR/lib/tonic/releases"/*/; do
  if [ -d "$rel_dir" ]; then
    cat > "${rel_dir}env.sh" <<'ENVEOF'
export RELEASE_DISTRIBUTION=none
export ERL_CRASH_DUMP_SECONDS=0
if [ -z "${RELEASE_COOKIE:-}" ]; then
  RELEASE_COOKIE="$(od -An -tx1 -N16 /dev/urandom 2>/dev/null | tr -d ' \n')"
  export RELEASE_COOKIE="${RELEASE_COOKIE:-disabled}"
fi
ENVEOF
  fi
done
cp -a "$ROOT_DIR/config/mainnet-topology.json" \
  "$ROOT_DIR/config/preprod-topology.json" \
  "$ROOT_DIR/config/preview-topology.json" \
  "$STAGE_DIR/share/tonic/config/"

if [ -f "$ROOT_DIR/README.md" ]; then
  cp -a "$ROOT_DIR/README.md" "$STAGE_DIR/README.md"
fi

cat > "$STAGE_DIR/bin/tonic" <<EOF
#!/usr/bin/env sh
set -e

readlink_f() {
  cd "\$(dirname "\$1")" >/dev/null 2>&1
  fname="\$(basename "\$1")"
  if [ -L "\$fname" ]; then
    readlink_f "\$(readlink "\$fname")"
  else
    printf '%s/%s\n' "\$(pwd -P)" "\$fname"
  fi
}

SELF="\$(readlink_f "\$0")"
ROOT="\$(CDPATH='' cd -- "\$(dirname -- "\$SELF")/.." && pwd -P)"

ulimit -n 65536 2>/dev/null || true
export RELEASE_DISTRIBUTION=none
export ERL_CRASH_DUMP_SECONDS=0
if [ -z "\${RELEASE_COOKIE:-}" ]; then
  RELEASE_COOKIE="\$(od -An -tx1 -N16 /dev/urandom 2>/dev/null | tr -d ' \n')"
  export RELEASE_COOKIE="\${RELEASE_COOKIE:-disabled}"
fi
export RELEASE_TMP="\${RELEASE_TMP:-\${TMPDIR:-/tmp}/tonic-rel}"
if [ -z "\${TONIC_RELEASE_VERSION:-}" ]; then
  TONIC_RELEASE_VERSION='${VERSION}'
  export TONIC_RELEASE_VERSION
fi
export ELIXIR_ERL_OPTIONS="+fnu +P 1048576 +Q 65536 \${ELIXIR_ERL_OPTIONS:-}"

exec "\$ROOT/lib/tonic/bin/tonic" eval 'TonicNode.CLI.main(System.argv())' "\$@"
EOF
chmod 0755 "$STAGE_DIR/bin/tonic"

if find "$STAGE_DIR" -name COOKIE | grep -q .; then
  echo "Unexpected COOKIE file present in release staging directory" >&2
  exit 1
fi

"$STAGE_DIR/bin/tonic" version | grep -Fq "tonic ${VERSION}"
"$STAGE_DIR/bin/tonic" help | grep -Fq "leader-schedule"
if "$STAGE_DIR/bin/tonic" run --network mainnet --no-validate-headers >/dev/null 2>&1; then
  echo "Expected mainnet --no-validate-headers check to fail" >&2
  exit 1
fi

(
  cd "$ROOT_DIR/dist"
  rm -f "${PKG_NAME}.tar.gz" "${PKG_NAME}.tar.gz.sha256"
  tar -czf "${PKG_NAME}.tar.gz" "$PKG_NAME"
  sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256"
)

echo "Built $ROOT_DIR/dist/${PKG_NAME}.tar.gz"
