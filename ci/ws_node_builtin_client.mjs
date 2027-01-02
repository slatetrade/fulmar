// WebSocket interoperability client using Node's built-in WHATWG WebSocket.
// Usage: node ci/ws_node_builtin_client.mjs <ws-base-url> <http-base-url>
import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";

const [, , wsBaseArg, httpBaseArg] = process.argv;
assert(wsBaseArg && httpBaseArg, "usage: ws_node_builtin_client.mjs <ws-base-url> <http-base-url>");
const wsBase = wsBaseArg.replace(/\/$/, "");
const httpBase = httpBaseArg.replace(/\/$/, "");

console.log(`node-builtin-ws: node ${process.version} undici ${process.versions.undici || "builtin"}`);

function patternBuffer(n) {
  const buf = Buffer.allocUnsafe(n);
  for (let i = 0; i < n; i++) buf[i] = 33 + (i % 93);
  return buf;
}

const BIN_4K = patternBuffer(4096);
const BIN_1M = patternBuffer(1024 * 1024);
const TEXT_1M = BIN_1M.toString("ascii");

function openWs(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.binaryType = "arraybuffer";
    const queue = [];
    const waiters = [];
    let closedEvent = null;
    const closeWaiters = [];

    ws.addEventListener("message", (ev) => {
      if (waiters.length > 0) {
        waiters.shift().resolve(ev.data);
      } else {
        queue.push(ev.data);
      }
    });
    ws.addEventListener("close", (ev) => {
      closedEvent = { code: ev.code, reason: ev.reason, wasClean: ev.wasClean };
      while (waiters.length > 0) waiters.shift().reject(new Error(`closed (${ev.code})`));
      while (closeWaiters.length > 0) closeWaiters.shift().resolve(closedEvent);
    });
    ws.addEventListener("open", () => {
      resolve({
        ws,
        recv(timeoutMs = 15000) {
          if (queue.length > 0) return Promise.resolve(queue.shift());
          if (closedEvent) return Promise.reject(new Error(`already closed (${closedEvent.code})`));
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
        waitClose(timeoutMs = 15000) {
          if (closedEvent) return Promise.resolve(closedEvent);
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
    ws.addEventListener("error", (ev) => {
      if (ws.readyState === WebSocket.CONNECTING) {
        reject(new Error(`connect failed: ${ev.message || "error"}`));
      }
    });
  });
}

// 1. /echo (with compression offered if supported by Node's built-in WebSocket):
//    text, binary, 1 MiB binary & text, server-initiated ping/pong, client close 4000.
{
  const tag = "node-builtin-echo";
  const c = await openWs(`${wsBase}/echo/${tag}`);
  console.log(`node-builtin-ws: /echo negotiated extensions="${c.ws.extensions}"`);

  // Text
  const textMsg = "hello node builtin websocket — π ✓";
  c.ws.send(textMsg);
  assert.equal(await c.recv(), textMsg);

  // Binary 4 KiB
  c.ws.send(BIN_4K);
  const got4k = Buffer.from(await c.recv());
  assert(got4k.equals(BIN_4K), "4 KiB binary mismatch");

  // 1 MiB binary
  c.ws.send(BIN_1M);
  const got1mBin = Buffer.from(await c.recv());
  assert(got1mBin.equals(BIN_1M), "1 MiB binary mismatch");

  // 1 MiB text
  c.ws.send(TEXT_1M);
  const got1mText = await c.recv();
  assert.equal(got1mText, TEXT_1M, "1 MiB text mismatch");

  // Server-initiated ping -> built-in WebSocket answers Pong automatically -> check-pong
  c.ws.send("cmd:server-ping");
  await sleep(100);
  c.ws.send("cmd:check-pong");
  assert.equal(await c.recv(), "pong-ok");

  // Client-initiated close with code 4000
  c.ws.close(4000, "client-bye");
  const ev = await c.waitClose();
  assert.equal(ev.code, 4000);
  assert.equal(ev.wasClean, true);

  const srvClose = await (await fetch(`${httpBase}/last-close/${tag}`)).text();
  assert.equal(srvClose.trim(), "4000 clean");
}

// 2. /no-deflate: compression OFF
{
  const tag = "node-builtin-nodeflate";
  const c = await openWs(`${wsBase}/no-deflate/${tag}`);
  assert.equal(c.ws.extensions, "");
  c.ws.send("plain-msg");
  assert.equal(await c.recv(), "plain-msg");
  c.ws.send(BIN_4K);
  assert(Buffer.from(await c.recv()).equals(BIN_4K));
  c.ws.close(1000, "done");
  const ev = await c.waitClose();
  assert.equal(ev.code, 1000);
  const srvClose = await (await fetch(`${httpBase}/last-close/${tag}`)).text();
  assert.equal(srvClose.trim(), "1000 clean");
}

// 3. Server-initiated close with code 4001
{
  const c = await openWs(`${wsBase}/echo`);
  c.ws.send("cmd:close:4001:server-bye");
  const ev = await c.waitClose();
  assert.equal(ev.code, 4001);
  assert.equal(ev.reason, "server-bye");
  assert.equal(ev.wasClean, true);
}

// 4. Message above server's 64 KiB limit
{
  const tag = "node-builtin-limit";
  const c = await openWs(`${wsBase}/limit/${tag}`);
  c.ws.send(patternBuffer(96 * 1024));
  const ev = await c.waitClose();
  assert(ev.code === 1009 || ev.code === 1006, `expected 1009 or 1006 on limit, got ${ev.code}`);
  const srvLimit = (await (await fetch(`${httpBase}/last-limit/${tag}`)).text()).trim();
  assert(srvLimit === "protocol:1009" || srvLimit === "assemble", `unexpected server limit outcome: ${srvLimit}`);
}

console.log("node-builtin-ws: PASS");
