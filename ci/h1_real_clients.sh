#!/usr/bin/env bash
# Runs all 7 HTTP/1.1 real clients (plain + TLS) against fulmar-http's h1-interop-server.
# Usage: ci/h1_real_clients.sh <plain-port> <plain-idle-port> <tls-port> <tls-idle-port> <ca.pem> <py-venv-bin>
set -euo pipefail

PLAIN_PORT="$1"
PLAIN_IDLE_PORT="$2"
TLS_PORT="$3"
TLS_IDLE_PORT="$4"
CA_PEM="$5"
PY_VENV_BIN="$6"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

python3 - "$TMP_DIR" <<'PY'
import os, sys
out = sys.argv[1]
base = bytes(33 + (i % 93) for i in range(93))
def make(n):
    q, r = divmod(n, 93)
    return base * q + base[:r]
for name, size in [
    ("pat16", 16),
    ("pat4k", 4096),
    ("pat16k", 16384),
    ("pat64k", 65536),
    ("pat1m", 1048576),
]:
    with open(os.path.join(out, name), "wb") as f:
        f.write(make(size))
PY

mkdir -p "$TMP_DIR/java-classes"
javac -d "$TMP_DIR/java-classes" ci/H1ClientJava.java

run_curl_suite() {
  local mode="$1"
  local main_url="$2"
  local idle_url="$3"
  local -a tls_args=()
  if [ "$mode" = "tls" ]; then
    tls_args=(--cacert "$CA_PEM")
  fi

  echo "curl ($mode): $(curl --version | head -n 1)"

  # 1. GET fixed
  curl -sS --fail --http1.1 "${tls_args[@]}" -o "$TMP_DIR/out" "$main_url/fixed/4096"
  cmp -s "$TMP_DIR/pat4k" "$TMP_DIR/out"

  # 2. GET stream without length (chunked)
  curl -sS --fail --http1.1 "${tls_args[@]}" -D "$TMP_DIR/hdr" -o "$TMP_DIR/out" "$main_url/stream/65536"
  grep -qi '^transfer-encoding:[[:space:]]*chunked' "$TMP_DIR/hdr"
  cmp -s "$TMP_DIR/pat64k" "$TMP_DIR/out"

  # 3. HEAD
  local head_meta
  head_meta="$(curl -sS --fail --http1.1 "${tls_args[@]}" -I -D "$TMP_DIR/hdr" -o /dev/null -w '%{http_code} %{size_download}' "$main_url/head")"
  [ "$head_meta" = "200 0" ]
  grep -qi '^content-length:[[:space:]]*13' "$TMP_DIR/hdr"
  grep -qi '^x-head-check:[[:space:]]*yes' "$TMP_DIR/hdr"

  # 4. 204
  local meta204
  meta204="$(curl -sS --fail --http1.1 "${tls_args[@]}" -o "$TMP_DIR/out" -w '%{http_code} %{size_download}' "$main_url/204")"
  [ "$meta204" = "204 0" ]

  # 5. 304
  local meta304
  meta304="$(curl -sS --http1.1 "${tls_args[@]}" -D "$TMP_DIR/hdr" -o "$TMP_DIR/out" -w '%{http_code} %{size_download}' "$main_url/304")"
  [ "$meta304" = "304 0" ]
  grep -qi '^etag:[[:space:]]*"v1"' "$TMP_DIR/hdr"

  # 6. POST 1 MiB Content-Length
  curl -sS --fail --http1.1 "${tls_args[@]}" -H 'Expect:' --data-binary "@$TMP_DIR/pat1m" -o "$TMP_DIR/out" "$main_url/echo"
  cmp -s "$TMP_DIR/pat1m" "$TMP_DIR/out"

  # 7. POST 1 MiB chunked
  curl -sS --fail --http1.1 "${tls_args[@]}" -H 'Expect:' -H 'Transfer-Encoding: chunked' --data-binary "@$TMP_DIR/pat1m" -o "$TMP_DIR/out" "$main_url/echo"
  cmp -s "$TMP_DIR/pat1m" "$TMP_DIR/out"

  # 8. Expect: 100-continue taken
  curl -sS --fail --http1.1 "${tls_args[@]}" -H 'Expect: 100-continue' --expect100-timeout 2.0 --data-binary "@$TMP_DIR/pat64k" -D "$TMP_DIR/hdr" -o "$TMP_DIR/out" "$main_url/echo"
  grep -qi '^HTTP/1.1 100 ' "$TMP_DIR/hdr"
  grep -qi '^x-saw-expect:[[:space:]]*1' "$TMP_DIR/hdr"
  cmp -s "$TMP_DIR/pat64k" "$TMP_DIR/out"

  # 9. Expect: 100-continue refused
  local exp_code
  exp_code="$(curl -sS --http1.1 "${tls_args[@]}" -H 'Expect: 100-continue' --expect100-timeout 2.0 --data-binary "@$TMP_DIR/pat64k" -D "$TMP_DIR/hdr" -o "$TMP_DIR/out" -w '%{http_code}' "$main_url/expect-refuse")"
  [ "$exp_code" = "417" ]
  ! grep -qi '^HTTP/1.1 100 ' "$TMP_DIR/hdr"
  [ "$(cat "$TMP_DIR/out")" = "expect refused" ]

  # 10. 100 requests on one connection, counted by server
  local tag="curl-$mode"
  curl -sS --fail --http1.1 "${tls_args[@]}" -X POST -o /dev/null "$main_url/reset/$tag"
  curl -sS --fail --http1.1 "${tls_args[@]}" -o /dev/null -w '%{num_connects} %{http_code}\n' "$main_url/count/$tag?i=[1-100]" \
    | sort | uniq -c | awk '{$1=$1; print}' > "$TMP_DIR/curl100.log"
  printf '99 0 200\n1 1 200\n' | cmp - "$TMP_DIR/curl100.log"
  local stats
  stats="$(curl -sS --fail --http1.1 "${tls_args[@]}" "$main_url/stats/$tag" | tr -d '\r\n')"
  [ "$stats" = "1 100" ]

  # 11. 60 and 70 header lines
  local base_count
  base_count="$(curl -sS --fail --http1.1 "${tls_args[@]}" "$main_url/headers" | tr -d '\r\n')"
  local -a h60=() h70=()
  local i
  for ((i = 0; i < 60 - base_count; i++)); do
    h60+=(-H "$(printf 'X-Hdr-%03d: v' "$i")")
  done
  local got60
  got60="$(curl -sS --fail --http1.1 "${tls_args[@]}" "${h60[@]}" "$main_url/headers" | tr -d '\r\n')"
  [ "$got60" = "60" ]

  for ((i = 0; i < 70 - base_count; i++)); do
    h70+=(-H "$(printf 'X-Hdr-%03d: v' "$i")")
  done
  local code70
  code70="$(curl -sS --http1.1 "${tls_args[@]}" "${h70[@]}" -o /dev/null -w '%{http_code}' "$main_url/headers")"
  [ "$code70" = "431" ]

  # 12. Upload refused in its middle
  local mid_code rc=0
  mid_code="$(python3 - "$TMP_DIR/pat16k" <<'PY' | curl -sS --http1.1 "${tls_args[@]}" -X POST -H 'Expect:' -T - -o "$TMP_DIR/out" -w '%{http_code}' "$main_url/refuse-mid" || rc=$?
import os, sys, time
data = open(sys.argv[1], "rb").read()
for _ in range(32):
    try:
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except BrokenPipeError:
        os._exit(0)
    time.sleep(0.01)
PY
)"
  [ "$mid_code" = "413" ]
  [ "$(cat "$TMP_DIR/out")" = "refused mid-upload" ]

  # 13. Client leaves in the middle of a download
  set +o pipefail
  curl -sS --http1.1 --no-buffer "${tls_args[@]}" "$main_url/slow-download" 2>/dev/null \
    | dd bs=16384 count=1 status=none > "$TMP_DIR/prefix" || true
  set -o pipefail
  cmp -s "$TMP_DIR/pat16k" "$TMP_DIR/prefix"
  curl -sS --fail --http1.1 "${tls_args[@]}" -o "$TMP_DIR/out" "$main_url/fixed/16"
  cmp -s "$TMP_DIR/pat16" "$TMP_DIR/out"

  # 14. Idle connection closed by server, then next request succeeds
  local idle_tag="curl-idle-$mode"
  curl -sS --fail --http1.1 "${tls_args[@]}" -X POST -o /dev/null "$idle_url/reset/$idle_tag"
  local idle_codes
  idle_codes="$(curl -sS --fail --http1.1 --rate 1/s "${tls_args[@]}" -o /dev/null -w '%{http_code} ' \
    "$idle_url/count/$idle_tag?i=1" "$idle_url/count/$idle_tag?i=2")"
  [ "$idle_codes" = "200 200 " ]
  local idle_stats
  idle_stats="$(curl -sS --fail --http1.1 "${tls_args[@]}" "$idle_url/stats/$idle_tag" | tr -d '\r\n')"
  [ "$idle_stats" = "2 2" ]

  echo "curl ($mode): PASS"
}

RESULTS=()
FAILED=0

record() {
  local label="$1"
  shift
  echo "=== $label ==="
  if "$@"; then
    RESULTS+=("PASS  $label")
  else
    RESULTS+=("FAIL  $label")
    FAILED=1
  fi
}

PLAIN_MAIN="http://127.0.0.1:$PLAIN_PORT"
PLAIN_IDLE="http://127.0.0.1:$PLAIN_IDLE_PORT"
TLS_MAIN="https://localhost:$TLS_PORT"
TLS_IDLE="https://localhost:$TLS_IDLE_PORT"

record "curl (plain)"            run_curl_suite plain "$PLAIN_MAIN" "$PLAIN_IDLE"
record "curl (tls)"              run_curl_suite tls   "$TLS_MAIN"   "$TLS_IDLE"

record "go-net-http (plain)"     go run ci/h1_client_go.go plain "$PLAIN_MAIN" "$PLAIN_IDLE"
record "go-net-http (tls)"       go run ci/h1_client_go.go tls   "$TLS_MAIN"   "$TLS_IDLE" "$CA_PEM"

record "node-http (plain)"       node ci/h1_client_node.mjs http  plain "$PLAIN_MAIN" "$PLAIN_IDLE"
record "node-http (tls)"         node ci/h1_client_node.mjs http  tls   "$TLS_MAIN"   "$TLS_IDLE" "$CA_PEM"

record "node-fetch (plain)"      node ci/h1_client_node.mjs fetch plain "$PLAIN_MAIN" "$PLAIN_IDLE"
record "node-fetch (tls)"        env NODE_EXTRA_CA_CERTS="$CA_PEM" node ci/h1_client_node.mjs fetch tls "$TLS_MAIN" "$TLS_IDLE" "$CA_PEM"

record "python-http.client (plain)" python3 ci/h1_client_py.py stdlib  plain "$PLAIN_MAIN" "$PLAIN_IDLE"
record "python-http.client (tls)"   python3 ci/h1_client_py.py stdlib  tls   "$TLS_MAIN"   "$TLS_IDLE" "$CA_PEM"

record "python-aiohttp (plain)"  "$PY_VENV_BIN/python" ci/h1_client_py.py aiohttp plain "$PLAIN_MAIN" "$PLAIN_IDLE"
record "python-aiohttp (tls)"    "$PY_VENV_BIN/python" ci/h1_client_py.py aiohttp tls   "$TLS_MAIN"   "$TLS_IDLE" "$CA_PEM"

record "java-httpclient (plain)" java -cp "$TMP_DIR/java-classes" H1ClientJava plain "$PLAIN_MAIN" "$PLAIN_IDLE"
record "java-httpclient (tls)"   java -cp "$TMP_DIR/java-classes" H1ClientJava tls   "$TLS_MAIN"   "$TLS_IDLE" "$CA_PEM"

echo "=== HTTP/1.1 real-clients summary ==="
for line in "${RESULTS[@]}"; do
  echo "  $line"
done

exit "$FAILED"
