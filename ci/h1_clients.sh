#!/usr/bin/env bash
# 100 requests by each of three clients, over one connection each, to an echo server: h1_clients.sh <port>
set -euo pipefail
url="http://127.0.0.1:$1"

# curl says for each transfer how many connections it has opened.
curl -sS --fail -d hello -o /dev/null -w '%{num_connects} %{http_code}\n' "$url/[1-100]" | sort | uniq -c | awk '{$1=$1; print}' > curl.log
printf '99 0 200\n1 1 200\n' | cmp - curl.log
echo "curl: ok"

python3 - "$1" <<'PY'
import http.client, sys
connection = http.client.HTTPConnection("127.0.0.1", int(sys.argv[1]), timeout=10)
port = None
for i in range(100):
    body = bytes([97 + i % 26]) * (i * 700 + 1)
    if i % 2:
        connection.request("POST", f"/{i}", body=body)
    else:
        pieces = iter([body[: i * 300 + 1], body[i * 300 + 1 :] or b"-"])
        connection.request("POST", f"/{i}", body=pieces, headers={"Transfer-Encoding": "chunked"}, encode_chunked=True)
        body = body if len(body) > i * 300 + 1 else body + b"-"
    here = connection.sock.getsockname()[1]
    if port not in (None, here):
        raise SystemExit(f"request {i} went over a second connection")
    port = here
    answer = connection.getresponse()
    if (answer.status, answer.read()) != (200, body):
        raise SystemExit(f"request {i}: {answer.status}")
print("python: ok")
PY

node -e '
const http = require("http"), agent = new http.Agent({ keepAlive: true, maxSockets: 1 }), ports = new Set();
const next = (i) => {
  if (i === 100) { agent.destroy(); if (ports.size !== 1) throw new Error(`${ports.size} connections`); return console.log("node: ok"); }
  const body = "x".repeat(i * 700), request = http.request({ host: "127.0.0.1", port: process.argv[1], path: `/${i}`, method: "POST", agent }, (answer) => {
    ports.add(answer.socket.localPort);
    let got = ""; answer.on("data", (piece) => (got += piece));
    answer.on("end", () => { if (answer.statusCode !== 200 || got !== body) throw new Error(`request ${i}`); next(i + 1); });
  });
  request.end(body);
};
next(0);' "$1"
