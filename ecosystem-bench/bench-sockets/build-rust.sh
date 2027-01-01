#!/usr/bin/env bash
set -euo pipefail

program="${1:?program name required}"
out="${2:?output directory required}"
base="ecosystem-bench/bench-sockets/${program}"
manifest="${base}/Cargo.toml"
mkdir -p "$out/bin" "$out/provenance"
if [ ! -f "$manifest" ]; then
  printf 'manifest unavailable: %s\n' "$manifest" > "$out/provenance/omission.txt"
  exit 1
fi

cargo build --release --manifest-path "$manifest" > "$out/provenance/build.log" 2>&1
cp "${base}/target/release/${program}" "$out/bin/${program}"
if cargo build --release --locked --features count --manifest-path "$manifest" \
  > "$out/provenance/build-count.log" 2>&1; then
  cp "${base}/target/release/${program}" "$out/bin/${program}-count"
else
  printf 'counting build failed; see build-count.log\n' > "$out/provenance/count-omission.txt"
fi
if [ "$program" = "server-fulmar" ]; then
  RUSTFLAGS="--cfg trial16b_both" cargo build --release --manifest-path "$manifest" > "$out/provenance/build-both.log" 2>&1
  cp "${base}/target/release/${program}" "$out/bin/${program}-both"
  if RUSTFLAGS="--cfg trial16b_both" cargo build --release --locked --features count --manifest-path "$manifest" \
    > "$out/provenance/build-both-count.log" 2>&1; then
    cp "${base}/target/release/${program}" "$out/bin/${program}-both-count"
  fi
fi
cp "${base}/Cargo.lock" "$out/provenance/Cargo.lock"
cargo tree --locked --manifest-path "$manifest" > "$out/provenance/dependencies.txt"
rustc -vV > "$out/provenance/rustc.txt"
cargo --version > "$out/provenance/cargo.txt"
sha256sum "$out"/bin/* > "$out/provenance/binaries.sha256"
