#!/usr/bin/env sh
set -eu

if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "ci-check requires a clean git worktree (commit changes first)" >&2
  exit 1
fi

ROOT="$(pwd)"
TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tonic-ci-check.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

TMP_HOME="$TMP_DIR/home"
TMP_REPO="$TMP_DIR/repo"
mkdir -p "$TMP_HOME"

git clone --local --quiet "$ROOT" "$TMP_REPO"

if [ -d "$ROOT/vendor/reference" ]; then
  mkdir -p "$TMP_REPO/vendor/reference"
  for entry in "$ROOT/vendor/reference"/*; do
    [ -e "$entry" ] || continue
    ln -s "$entry" "$TMP_REPO/vendor/reference/$(basename "$entry")"
  done
fi

CLEAN_PATH="$HOME/.nix-profile/bin:/nix/var/nix/profiles/default/bin:/usr/bin:/bin"
TASKSET_BIN="$(command -v taskset 2>/dev/null || true)"

cd "$TMP_REPO"

set -- sh -c '
  set -eu
  make sources
  make check-format
  make all
  make conformance validate-reports
  make gate-only MILESTONE=m1
  make gate-only MILESTONE=m3
  make gate-only MILESTONE=m4
  make gate-only MILESTONE=m5
  make gate-only MILESTONE=m6
'

if [ -n "$TASKSET_BIN" ]; then
  set -- "$TASKSET_BIN" -c 0,1 "$@"
fi

env -i \
  HOME="$TMP_HOME" \
  USER="${USER:-ci}" \
  TERM="${TERM:-xterm}" \
  LANG="C.UTF-8" \
  LC_ALL="C.UTF-8" \
  PATH="$CLEAN_PATH" \
  NIX_CONFIG="experimental-features = nix-command flakes" \
  ELIXIR_ERL_OPTIONS="+fnu" \
  ERL_FLAGS="+S 2:2" \
  ERLANG_ROCKSDB_BUILDOPTS="-j 2" \
  "$@"
