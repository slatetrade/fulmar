#!/usr/bin/env bash
set -euo pipefail

workspace="${1:?prepared source directory required}"
out="${2:?artifact directory required}"
workspace="$(cd "$workspace" && pwd -P)"
mkdir -p "$out/bin" "$out/provenance"
out="$(cd "$out" && pwd -P)"
active_log=""
on_error() {
  status=$?
  if [ -n "$active_log" ] && [ -f "$active_log" ]; then
    printf 'Build failed; last 80 lines of %s\n' "$active_log" >&2
    tail -n 80 "$active_log" >&2
  fi
  exit "$status"
}
trap on_error ERR
export RUSTFLAGS=""
unset CARGO_ENCODED_RUSTFLAGS
export CARGO_TERM_COLOR=never
rustc -vV > "$out/provenance/rustc.txt"
cargo --version > "$out/provenance/cargo.txt"
printf 'RUSTFLAGS=%s\nCARGO_ENCODED_RUSTFLAGS=unset\nCARGO_TERM_COLOR=%s\n' "$RUSTFLAGS" "$CARGO_TERM_COLOR" > "$out/provenance/flags.txt"

verify_recompiled() {
  python3 - "$1" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text()
missing = [name for name in ("fulmar-http", "server-fulmar")
           if not re.search(r"(?m)^\s*Compiling\s+" + re.escape(name) + r"\s+v", text)]
if missing:
    raise SystemExit("missing compilation evidence for " + ", ".join(missing))
PY
}

relative="ecosystem-bench/bench-sockets/server-fulmar"
cargo generate-lockfile --manifest-path "$workspace/base/$relative/Cargo.toml"
cp "$workspace/base/$relative/Cargo.lock" "$out/provenance/Cargo.lock"
export CARGO_TARGET_DIR="$workspace/cargo-target"
for variant in base 16 32 64; do
  source="$workspace/$variant"
  manifest="$source/$relative/Cargo.toml"
  if [ "$variant" != base ]; then
    cp "$out/provenance/Cargo.lock" "$source/$relative/Cargo.lock"
  fi
  mkdir -p "$out/bin/$variant"
  touch "$source/fulmar-http/src/server/serve.rs"
  active_log="$out/provenance/build-$variant.log"
  cargo build --release --locked --manifest-path "$manifest" > "$active_log" 2>&1
  verify_recompiled "$active_log"
  active_log=""
  cp "$CARGO_TARGET_DIR/release/server-fulmar" "$out/bin/$variant/server-fulmar"
  cargo tree --locked --manifest-path "$manifest" --edges normal,build --prefix depth --format '{p} [{f}]' \
    | sed "s|$source|<source>|g" > "$out/provenance/graph-$variant.txt"
  touch "$source/fulmar-http/src/server/serve.rs"
  active_log="$out/provenance/count-$variant.log"
  cargo build --release --locked --features count --manifest-path "$manifest" > "$active_log" 2>&1
  verify_recompiled "$active_log"
  active_log=""
  cp "$CARGO_TARGET_DIR/release/server-fulmar" "$out/bin/$variant/server-fulmar-count"
  cargo tree --locked --features count --manifest-path "$manifest" --edges normal,build --prefix depth --format '{p} [{f}]' \
    | sed "s|$source|<source>|g" > "$out/provenance/count-graph-$variant.txt"
  cmp "$out/provenance/Cargo.lock" "$source/$relative/Cargo.lock"
  cmp "$out/provenance/graph-base.txt" "$out/provenance/graph-$variant.txt"
  cmp "$out/provenance/count-graph-base.txt" "$out/provenance/count-graph-$variant.txt"
done

python3 - "$out" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
hashes = {variant: hashlib.sha256((root / "bin" / variant / "server-fulmar").read_bytes()).hexdigest()
          for variant in ("base", "16", "32", "64")}
if len(set(hashes.values())) != 4:
    raise SystemExit("timing binaries are not all distinct")
(root / "provenance" / "timing-sha256.json").write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n")
PY
find "$out/bin" -type f -print0 | sort -z | xargs -0 sha256sum > "$out/provenance/binaries.sha256"
sha256sum "$out/provenance/Cargo.lock" "$out/provenance/graph-base.txt" \
  "$out/provenance/count-graph-base.txt" > "$out/provenance/inputs.sha256"
