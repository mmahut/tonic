set -eu

mkdir -p vendor/reference vendor/reference/corpora

jq -r '.repositories[] | [.url, .path, .commit] | @tsv' sources.lock | while IFS="$(printf '\t')" read -r url path commit; do
  if [ ! -d "$path/.git" ]; then
    git init -q "$path"
    git -C "$path" remote add origin "$url"
  else
    origin_url="$(git -C "$path" remote get-url origin 2>/dev/null || true)"
    if [ "$origin_url" != "$url" ]; then
      echo "remote mismatch for $path: expected $url, got $origin_url" >&2
      exit 1
    fi
  fi
  dirty="$(git -C "$path" status --porcelain 2>/dev/null || true)"
  if [ -n "$dirty" ]; then
    echo "dirty worktree detected in $path" >&2
    exit 1
  fi
  current="$(git -C "$path" rev-parse HEAD 2>/dev/null || true)"
  if [ "$current" != "$commit" ]; then
    git -C "$path" fetch -q --depth 1 origin "$commit"
    git -C "$path" checkout -q --detach "$commit"
  fi
  actual="$(git -C "$path" rev-parse HEAD)"
  if [ "$actual" != "$commit" ]; then
    echo "commit mismatch for $path: expected $commit, got $actual" >&2
    exit 1
  fi
done

jq -r '.corpora[] | [.url, .path, .sha256] | @tsv' sources.lock | while IFS="$(printf '\t')" read -r url path expected; do
  if [ ! -f "$path" ]; then
    tmp="${path}.tmp.$$"
    trap 'rm -f "$tmp"' EXIT INT TERM
    curl -fsSL -o "$tmp" "$url"
    actual="$(sha256sum "$tmp" | awk '{print $1}')"
    if [ "$actual" != "$expected" ]; then
      rm -f "$tmp"
      echo "sha256 mismatch for downloaded $path: expected $expected, got $actual" >&2
      exit 1
    fi
    mv "$tmp" "$path"
    trap - EXIT INT TERM
  else
    actual="$(sha256sum "$path" | awk '{print $1}')"
    if [ "$actual" != "$expected" ]; then
      echo "sha256 mismatch for $path: expected $expected, got $actual" >&2
      exit 1
    fi
  fi
done
