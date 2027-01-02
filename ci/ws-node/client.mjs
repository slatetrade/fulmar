// WebSocket interoperability client using npm `ws`.
// Usage: node ci/ws-node/client.mjs <ws-base-url> <http-base-url>
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { setTimeout as sleep } from "node:timers/promises";
import WebSocket from "ws";

const require = createRequire(import.meta.url);
const wsPkg = require("ws/package.json");

const [, , wsBaseArg, httpBaseArg] = process.argv;
assert(wsBaseArg && httpBaseArg, "usage: client.mjs <ws-base-url> <http-base-url>");
const wsBase = wsBaseArg.replace(/\/$/, "");
const httpBase = httpBaseArg.replace(/\/$/, "");

console.log(`node-ws client: node ${process.version} ws ${wsPkg.version}`);

function patternBuffer(n) {
  const buf = Buffer.allocUnsafe(n);
  for (let i = 0; i < n; i++) buf[i] = 33 + (i % 93);
  return buf;
}

const BIN_4K = patternBuffer(4096);
const BIN_1M = patternBuffer(1024 * 1024);
const TEXT_1M = BIN_1M.toString("ascii");

function openWs(url, options = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, options);
    const queue = [];
    const waiters = [];
    let closedInfo = null;
    const closeWaiters = [];
    let pongPayload = null;
    const pongWaiters = [];

    ws.on("message", (data, isBinary) => {
      const item = { data: isBinary ? Buffer.from(data) : data.toString("utf8"), isBinary };
      if (waiters.length > 0) waiters.shift().resolve(item);
      else queue.push(item);
    });
    ws.on("pong", (data) => {
      pongPayload = Buffer.from(data);
      while (pongWaiters.length > 0) pongWaiters.shift().resolve(pongPayload);
    });
    ws.on("close", (code, reason) => {
      closedInfo = { code, reason: reason.toString("utf8") };
      while (waiters.length > 0) waiters.shift().reject(new Error(`closed (${code})`));
      while (closeWaiters.length > 0) closeWaiters.shift().resolve(closedInfo);
    });
    ws.on("open", () => {
      resolve({
        ws,
        recv(timeoutMs = 15000) {
          if (queue.length > 0) return Promise.resolve(queue.shift());
          if (closedInfo) return Promise.reject(new Error(`already closed (${closedInfo.code})`));
          return new Promise((res, rej) => {
            const t = setTimeout(() => rej(new Error("recv timeout")), timeoutMs);
            waiters.push({
              resolve: (v) => {
                clearTimeout(t);
                res(v);
              },
              reject: (e) => {
                clearTimeout(t);
                rej(e);
              },
            });
          });
        },
        waitPong(timeoutMs = 15000) {
          if (pongPayload !== null) {
            const p = pongPayload;
            pongPayload = null;
            return Promise.resolve(p);
          }
          return new Promise((res, rej) => {
            const t = setTimeout(() => rej(new Error("pong timeout")), timeoutMs);
            pongWaiters.push({
              resolve: (v) => {
                clearTimeout(t);
                pongPayload = null;
                res(v);
              },
            });
          });
        },
        waitClose(timeoutMs = 15000) {
          if (closedInfo) return Promise.resolve(closedInfo);
          return new Promise((res, rej) => {
            const t = setTimeout(() => rej(new Error("close timeout")), timeoutMs);
            closeWaiters.push({
              resolve: (v) => {
                clearTimeout(t);
                res(v);
              },
            });
          });
        },
      });
    });
    ws.on("error", (err) => {
      if (ws.readyState === WebSocket.CONNECTING) reject(err);
    });
  });
}

function sendFragmented(ws, buf, isBinary, chunkSize = 16 * 1024) {
  for (let off = 0; off < buf.length; off += chunkSize) {
    const end = Math.min(off + chunkSize, buf.length);
    const fin = end === buf.length;
    ws.send(buf.subarray(off, end), { fin, binary: isBinary });
  }
}

// 1. Compression ON: text, binary, 1 MiB fragmented binary & text, client & server ping/pong, client close 4000
{
  const tag = "node-ws-deflate";
  const c = await openWs(`${wsBase}/echo/${tag}`, {
    perMessageDeflate: { threshold: 0 },
    maxPayload: 4 * 1024 * 1024,
  });
  assert(c.ws.extensions.includes("permessage-deflate"), `expected deflate, got "${c.ws.extensions}"`);

  // Text
  const textMsg = "hello node ws — π ✓";
  c.ws.send(textMsg);
  const rText = await c.recv();
  assert.equal(rText.isBinary, false);
  assert.equal(rText.data, textMsg);

  // Binary
  c.ws.send(BIN_4K);
  const rBin = await c.recv();
  assert.equal(rBin.isBinary, true);
  assert(rBin.data.equals(BIN_4K));

  // 1 MiB in 64 x 16 KiB binary fragments
  sendFragmented(c.ws, BIN_1M, true);
  const r1mBin = await c.recv();
  assert.equal(r1mBin.isBinary, true);
  assert(r1mBin.data.equals(BIN_1M), "1 MiB fragmented binary mismatch");

  // 1 MiB in 64 x 16 KiB text fragments
  sendFragmented(c.ws, BIN_1M, false);
  const r1mText = await c.recv();
  assert.equal(r1mText.isBinary, false);
  assert.equal(r1mText.data, TEXT_1M, "1 MiB fragmented text mismatch");

  // Client-initiated ping -> pong
  c.ws.ping(Buffer.from("ws-cli-ping"));
  const pong = await c.waitPong();
  assert.equal(pong.toString("utf8"), "ws-cli-ping");

  // Server-initiated ping -> automatic pong -> check-pong
  c.ws.send("cmd:server-ping");
  await sleep(100);
  c.ws.send("cmd:check-pong");
  const rPong = await c.recv();
  assert.equal(rPong.data, "pong-ok");

  // Client-initiated close with code 4000
  c.ws.close(4000, "client-bye");
  const ev = await c.waitClose();
  assert.equal(ev.code, 4000);
  const srvClose = (await (await fetch(`${httpBase}/last-close/${tag}`)).text()).trim();
  assert.equal(srvClose, "4000 clean");
}

// 2. Compression OFF: text, binary, 1 MiB fragmented binary, client close 1000
{
  const tag = "node-ws-nodeflate";
  const c = await openWs(`${wsBase}/no-deflate/${tag}`, {
    perMessageDeflate: false,
    maxPayload: 4 * 1024 * 1024,
  });
  assert.equal(c.ws.extensions, "");

  c.ws.send("plain-ws");
  assert.equal((await c.recv()).data, "plain-ws");

  sendFragmented(c.ws, BIN_1M, true);
  const r1m = await c.recv();
  assert.equal(r1m.isBinary, true);
  assert(r1m.data.equals(BIN_1M));

  c.ws.close(1000, "done");
  const ev = await c.waitClose();
  assert.equal(ev.code, 1000);
  const srvClose = (await (await fetch(`${httpBase}/last-close/${tag}`)).text()).trim();
  assert.equal(srvClose, "1000 clean");
}

// 3. Server-initiated close with code 4001
{
  const c = await openWs(`${wsBase}/echo`, { perMessageDeflate: false });
  c.ws.send("cmd:close:4001:server-bye");
  const ev = await c.waitClose();
  assert.equal(ev.code, 4001);
  assert.equal(ev.reason, "server-bye");
}

// 4. Message above server's 64 KiB limit
{
  const tag = "node-ws-limit";
  const c = await openWs(`${wsBase}/limit/${tag}`, { perMessageDeflate: false });
  c.ws.send(patternBuffer(96 * 1024));
  const ev = await c.waitClose();
  assert(ev.code === 1009 || ev.code === 1006, `expected 1009 or 1006, got ${ev.code}`);
  const srvLimit = (await (await fetch(`${httpBase}/last-limit/${tag}`)).text()).trim();
  assert(srvLimit === "protocol:1009" || srvLimit === "assemble", `unexpected server limit outcome: ${srvLimit}`);
}

console.log("node-ws client: PASS");
