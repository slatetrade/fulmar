#!/usr/bin/env bash
# Runs all 4 external WebSocket clients against fulmar-http's ws-interop-server.
# Usage: ci/ws_real_clients.sh <port> <py-venv-bin>
set -euo pipefail

PORT="$1"
PY_VENV_BIN="$2"
WS_BASE="ws://127.0.0.1:$PORT"
HTTP_BASE="http://127.0.0.1:$PORT"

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

run_go_client() {
  if [ -n "${WS_GO_CLIENT:-}" ]; then
    "$WS_GO_CLIENT" "$WS_BASE" "$HTTP_BASE"
  else
    (cd ci/ws-go && go run ./cmd/client "$WS_BASE" "$HTTP_BASE")
  fi
}

record "node-builtin-ws"        node ci/ws_node_builtin_client.mjs "$WS_BASE" "$HTTP_BASE"
record "node-ws"                node ci/ws-node/client.mjs "$WS_BASE" "$HTTP_BASE"
record "go-coder-websocket"     run_go_client
record "python-websockets"      "$PY_VENV_BIN/python" ci/ws_py_client.py "$WS_BASE" "$HTTP_BASE"

echo "=== WebSocket real-clients summary ==="
for line in "${RESULTS[@]}"; do
  echo "  $line"
done

exit "$FAILED"
