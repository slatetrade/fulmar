// WebSocket interoperability server using npm `ws` for testing `fulmar-reactor`'s client.
// Usage: node ci/ws-node/server.mjs <port>
import http from "node:http";
import { createRequire } from "node:module";
import { WebSocketServer } from "ws";

const require = createRequire(import.meta.url);
const wsPkg = require("ws/package.json");

const port = Number(process.argv[2]);
if (!port) {
  console.error("usage: server.mjs <port>");
  process.exit(2);
}

function patternBuffer(n) {
  const buf = Buffer.allocUnsafe(n);
  for (let i = 0; i < n; i++) buf[i] = 33 + (i % 93);
  return buf;
}

const BIN_1M = patternBuffer(1024 * 1024);
const OVERSIZE = patternBuffer(96 * 1024);

function sendFragmented(ws, buf, isBinary, chunkSize = 16 * 1024) {
  for (let off = 0; off < buf.length; off += chunkSize) {
    const end = Math.min(off + chunkSize, buf.length);
    const fin = end === buf.length;
    ws.send(buf.subarray(off, end), { fin, binary: isBinary });
  }
}

function attachHandler(wss) {
  wss.on("connection", (ws) => {
    ws.on("error", () => {});
    ws.on("message", (data, isBinary) => {
      if (!isBinary) {
        const text = data.toString("utf8");
        if (text === "cmd:send-frag-1m-bin") {
          sendFragmented(ws, BIN_1M, true);
          return;
        }
        if (text === "cmd:send-frag-1m-text") {
          sendFragmented(ws, BIN_1M, false);
          return;
        }
        if (text === "cmd:server-ping") {
          ws.once("pong", () => {
            ws.send("pong-ok");
          });
          ws.ping(Buffer.from("srv-ping"));
          return;
        }
        if (text === "cmd:send-oversize") {
          ws.send(OVERSIZE, { binary: true });
          return;
        }
        if (text.startsWith("cmd:close:")) {
          const rest = text.slice("cmd:close:".length);
          const idx = rest.indexOf(":");
          const code = Number(idx === -1 ? rest : rest.slice(0, idx));
          const reason = idx === -1 ? "" : rest.slice(idx + 1);
          ws.close(code, reason);
          return;
        }
      }
      const out = !isBinary && data.length > 1 ? data.subarray(1) : data;
      ws.send(out, { binary: isBinary });
    });
  });
}

const wssEcho = new WebSocketServer({
  noServer: true,
  perMessageDeflate: { threshold: 0 },
  maxPayload: 4 * 1024 * 1024,
});
const wssNoDeflate = new WebSocketServer({
  noServer: true,
  perMessageDeflate: false,
  maxPayload: 4 * 1024 * 1024,
});
const wssLimit = new WebSocketServer({
  noServer: true,
  perMessageDeflate: false,
  maxPayload: 64 * 1024,
});

attachHandler(wssEcho);
attachHandler(wssNoDeflate);
attachHandler(wssLimit);

const server = http.createServer((req, res) => {
  res.writeHead(200);
  res.end("ok\n");
});

server.on("upgrade", (req, socket, head) => {
  const path = (req.url || "/").split("?")[0];
  let target = null;
  if (path === "/echo") target = wssEcho;
  else if (path === "/no-deflate") target = wssNoDeflate;
  else if (path === "/limit") target = wssLimit;
  if (!target) {
    socket.destroy();
    return;
  }
  target.handleUpgrade(req, socket, head, (ws) => {
    target.emit("connection", ws, req);
  });
});

server.listen(port, "127.0.0.1", () => {
  console.error(`node-ws server (node ${process.version} ws ${wsPkg.version}) listening on 127.0.0.1:${port}`);
});
