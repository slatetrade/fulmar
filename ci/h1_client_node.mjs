// HTTP/1.1 real-client interoperability suite for Node's `node:http`/`node:https` and built-in `fetch`.
// Usage: node ci/h1_client_node.mjs <http|fetch> <plain|tls> <main-url> <idle-url> [ca.pem]
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { setTimeout as sleep } from "node:timers/promises";

const [, , clientKind, mode, mainBaseArg, idleBaseArg, caPath] = process.argv;
assert(clientKind === "http" || clientKind === "fetch", "first arg must be http or fetch");
assert(mode === "plain" || mode === "tls", "second arg must be plain or tls");
const mainBase = mainBaseArg.replace(/\/$/, "");
const idleBase = idleBaseArg.replace(/\/$/, "");
const ca = caPath ? fs.readFileSync(caPath) : undefined;

function patternBuffer(n) {
  const buf = Buffer.allocUnsafe(n);
  for (let i = 0; i < n; i++) buf[i] = 33 + (i % 93);
  return buf;
}

const payload1M = patternBuffer(1024 * 1024);
const payload64K = patternBuffer(64 * 1024);

function makeNodeAgent() {
  const mod = mode === "tls" ? https : http;
  const opts = { keepAlive: true, maxSockets: 1, keepAliveMsecs: 60000 };
  if (mode === "tls") opts.ca = ca;
  return new mod.Agent(opts);
}

function nodeReq(urlStr, { method = "GET", headers = {}, body = null, chunked = false, agent } = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const mod = u.protocol === "https:" ? https : http;
    const reqHeaders = { ...headers };
    if (body && !chunked && reqHeaders["content-length"] === undefined && reqHeaders["Content-Length"] === undefined) {
      reqHeaders["Content-Length"] = String(body.length);
    }
    const opts = {
      hostname: u.hostname,
      port: Number(u.port),
      path: u.pathname + u.search,
      method,
      headers: reqHeaders,
      agent,
    };
    if (u.protocol === "https:" && ca) opts.ca = ca;
    const req = mod.request(opts, (res) => {
      const parts = [];
      res.on("data", (d) => parts.push(d));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts) }));
      res.on("error", reject);
    });
    req.on("error", reject);
    if (body && chunked) {
      const step = 16 * 1024;
      for (let off = 0; off < body.length; off += step) {
        req.write(body.subarray(off, Math.min(off + step, body.length)));
      }
      req.end();
    } else if (body) {
      req.end(body);
    } else {
      req.end();
    }
  });
}

function nodeExpectReq(urlStr, body, agent) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const mod = u.protocol === "https:" ? https : http;
    let sawContinue = false;
    let sentBody = false;
    const opts = {
      hostname: u.hostname,
      port: Number(u.port),
      path: u.pathname + u.search,
      method: "POST",
      headers: {
        Expect: "100-continue",
        "Content-Length": String(body.length),
      },
      agent,
    };
    if (u.protocol === "https:" && ca) opts.ca = ca;
    const req = mod.request(opts, (res) => {
      const parts = [];
      res.on("data", (d) => parts.push(d));
      res.on("end", () =>
        resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts), sawContinue, sentBody }),
      );
      res.on("error", reject);
    });
    req.on("continue", () => {
      sawContinue = true;
      sentBody = true;
      req.end(body);
    });
    req.on("error", reject);
    req.flushHeaders();
  });
}

async function runNodeHttp() {
  console.log(`node-http (${mode}): node ${process.version}`);
  const agent = makeNodeAgent();
  try {
    // 1. GET fixed
    const rFixed = await nodeReq(`${mainBase}/fixed/4096`, { agent });
    assert.equal(rFixed.status, 200);
    assert(rFixed.body.equals(patternBuffer(4096)), "fixed/4096 body mismatch");

    // 2. GET stream (chunked)
    const rStream = await nodeReq(`${mainBase}/stream/65536`, { agent });
    assert.equal(rStream.status, 200);
    assert.equal(rStream.headers["transfer-encoding"], "chunked");
    assert(rStream.body.equals(patternBuffer(65536)), "stream/65536 body mismatch");

    // 3. HEAD
    const rHead = await nodeReq(`${mainBase}/head`, { method: "HEAD", agent });
    assert.equal(rHead.status, 200);
    assert.equal(rHead.headers["content-length"], "13");
    assert.equal(rHead.headers["x-head-check"], "yes");
    assert.equal(rHead.body.length, 0);

    // 4. 204
    const r204 = await nodeReq(`${mainBase}/204`, { agent });
    assert.equal(r204.status, 204);
    assert.equal(r204.body.length, 0);

    // 5. 304
    const r304 = await nodeReq(`${mainBase}/304`, { agent });
    assert.equal(r304.status, 304);
    assert.equal(r304.headers.etag, '"v1"');
    assert.equal(r304.body.length, 0);

    // 6. POST 1 MiB Content-Length
    const rPostCL = await nodeReq(`${mainBase}/echo`, { method: "POST", body: payload1M, agent });
    assert.equal(rPostCL.status, 200);
    assert(rPostCL.body.equals(payload1M), "POST 1M CL mismatch");

    // 7. POST 1 MiB chunked
    const rPostCh = await nodeReq(`${mainBase}/echo`, { method: "POST", body: payload1M, chunked: true, agent });
    assert.equal(rPostCh.status, 200);
    assert(rPostCh.body.equals(payload1M), "POST 1M chunked mismatch");

    // 8. Expect: 100-continue taken
    const rExpOk = await nodeExpectReq(`${mainBase}/echo`, payload64K, agent);
    assert.equal(rExpOk.status, 200);
    assert.equal(rExpOk.sawContinue, true);
    assert.equal(rExpOk.headers["x-saw-expect"], "1");
    assert(rExpOk.body.equals(payload64K), "expect-ok body mismatch");

    // 9. Expect: 100-continue refused
    const agentExpRef = makeNodeAgent();
    try {
      const rExpRef = await nodeExpectReq(`${mainBase}/expect-refuse`, payload64K, agentExpRef);
      assert.equal(rExpRef.status, 417);
      assert.equal(rExpRef.sawContinue, false);
      assert.equal(rExpRef.sentBody, false);
      assert.equal(rExpRef.body.toString(), "expect refused\n");
    } finally {
      agentExpRef.destroy();
    }

    // 10. 100 requests on one connection, counted by server
    const tag = `node-http-${mode}`;
    const rReset = await nodeReq(`${mainBase}/reset/${tag}`, { method: "POST", agent });
    assert.equal(rReset.status, 200);
    const agent100 = makeNodeAgent();
    try {
      for (let i = 1; i <= 100; i++) {
        const r = await nodeReq(`${mainBase}/count/${tag}?i=${i}`, { agent: agent100 });
        assert.equal(r.status, 200);
        assert.equal(r.body.toString().trim(), String(i));
      }
    } finally {
      agent100.destroy();
    }
    const rStats = await nodeReq(`${mainBase}/stats/${tag}`, { agent });
    assert.equal(rStats.body.toString().trim(), "1 100");

    // 11. 60 and 70 header lines
    const rBase = await nodeReq(`${mainBase}/headers`, { agent });
    assert.equal(rBase.status, 200);
    const baseCount = Number(rBase.body.toString().trim());
    assert(baseCount > 0 && baseCount < 60, `unexpected base header count ${baseCount}`);

    const hdrs60 = {};
    for (let i = 0; i < 60 - baseCount; i++) hdrs60[`X-Hdr-${String(i).padStart(3, "0")}`] = "v";
    const r60 = await nodeReq(`${mainBase}/headers`, { headers: hdrs60, agent });
    assert.equal(r60.status, 200);
    assert.equal(r60.body.toString().trim(), "60");

    const hdrs70 = {};
    for (let i = 0; i < 70 - baseCount; i++) hdrs70[`X-Hdr-${String(i).padStart(3, "0")}`] = "v";
    const agent70 = makeNodeAgent();
    try {
      const r70 = await nodeReq(`${mainBase}/headers`, { headers: hdrs70, agent: agent70 });
      assert.equal(r70.status, 431);
    } finally {
      agent70.destroy();
    }

    // 12. Mid-upload refusal
    const rMid = await new Promise((resolve, reject) => {
      const u = new URL(`${mainBase}/refuse-mid`);
      const mod = u.protocol === "https:" ? https : http;
      let finished = false;
      let timer = null;
      const opts = {
        hostname: u.hostname,
        port: Number(u.port),
        path: u.pathname,
        method: "POST",
        agent: false,
      };
      if (u.protocol === "https:" && ca) opts.ca = ca;
      const req = mod.request(opts, (res) => {
        finished = true;
        if (timer) clearInterval(timer);
        const parts = [];
        res.on("data", (d) => parts.push(d));
        res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(parts) }));
        res.on("error", reject);
      });
      req.on("error", (err) => {
        if (timer) clearInterval(timer);
        if (!finished) reject(err);
      });
      const chunk = patternBuffer(16 * 1024);
      let sent = 0;
      req.write(chunk);
      sent++;
      timer = setInterval(() => {
        if (finished || req.destroyed) {
          clearInterval(timer);
          return;
        }
        if (sent >= 32) {
          clearInterval(timer);
          req.end();
          return;
        }
        req.write(chunk);
        sent++;
      }, 10);
    });
    assert.equal(rMid.status, 413);
    assert.equal(rMid.body.toString(), "refused mid-upload\n");

    // 13. Mid-download client abort
    await new Promise((resolve, reject) => {
      const u = new URL(`${mainBase}/slow-download`);
      const mod = u.protocol === "https:" ? https : http;
      const opts = { hostname: u.hostname, port: Number(u.port), path: u.pathname, method: "GET", agent: false };
      if (u.protocol === "https:" && ca) opts.ca = ca;
      let got = 0;
      let done = false;
      const req = mod.request(opts, (res) => {
        assert.equal(res.statusCode, 200);
        res.on("data", (d) => {
          got += d.length;
          if (got >= 16 * 1024 && !done) {
            done = true;
            req.destroy();
            resolve();
          }
        });
        res.on("error", () => {
          if (done) resolve();
        });
      });
      req.on("error", (err) => {
        if (!done) reject(err);
      });
      req.end();
    });
    const rAfterAbort = await nodeReq(`${mainBase}/fixed/16`, { agent });
    assert.equal(rAfterAbort.status, 200);
    assert(rAfterAbort.body.equals(patternBuffer(16)));

    // 14. Idle connection closed by server, next request succeeds
    const idleTag = `node-http-idle-${mode}`;
    await nodeReq(`${idleBase}/reset/${idleTag}`, { method: "POST" });
    const idleAgent = makeNodeAgent();
    try {
      const r1 = await nodeReq(`${idleBase}/count/${idleTag}?i=1`, { agent: idleAgent });
      assert.equal(r1.status, 200);
      assert.equal(r1.body.toString().trim(), "1");
      await sleep(900);
      const r2 = await nodeReq(`${idleBase}/count/${idleTag}?i=2`, { agent: idleAgent });
      assert.equal(r2.status, 200);
      assert.equal(r2.body.toString().trim(), "2");
    } finally {
      idleAgent.destroy();
    }
    const rIdleStats = await nodeReq(`${idleBase}/stats/${idleTag}`);
    assert.equal(rIdleStats.body.toString().trim(), "2 2");

    console.log(`node-http (${mode}): PASS`);
  } finally {
    agent.destroy();
  }
}

async function runNodeFetch() {
  console.log(`node-fetch (${mode}): node ${process.version} undici ${process.versions.undici || "builtin"}`);

  // 1. GET fixed
  {
    const res = await fetch(`${mainBase}/fixed/4096`);
    assert.equal(res.status, 200);
    const body = Buffer.from(await res.arrayBuffer());
    assert(body.equals(patternBuffer(4096)), "fixed/4096 mismatch");
  }

  // 2. GET stream (chunked)
  {
    const res = await fetch(`${mainBase}/stream/65536`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("transfer-encoding"), "chunked");
    const body = Buffer.from(await res.arrayBuffer());
    assert(body.equals(patternBuffer(65536)), "stream/65536 mismatch");
  }

  // 3. HEAD
  {
    const res = await fetch(`${mainBase}/head`, { method: "HEAD" });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("content-length"), "13");
    assert.equal(res.headers.get("x-head-check"), "yes");
    assert.equal((await res.arrayBuffer()).byteLength, 0);
  }

  // 4. 204
  {
    const res = await fetch(`${mainBase}/204`);
    assert.equal(res.status, 204);
    assert.equal((await res.arrayBuffer()).byteLength, 0);
  }

  // 5. 304
  {
    const res = await fetch(`${mainBase}/304`);
    assert.equal(res.status, 304);
    assert.equal(res.headers.get("etag"), '"v1"');
    assert.equal((await res.arrayBuffer()).byteLength, 0);
  }

  // 6. POST 1 MiB Content-Length
  {
    const res = await fetch(`${mainBase}/echo`, { method: "POST", body: payload1M });
    assert.equal(res.status, 200);
    const body = Buffer.from(await res.arrayBuffer());
    assert(body.equals(payload1M), "POST 1M CL mismatch");
  }

  // 7. POST 1 MiB chunked (ReadableStream + duplex: "half")
  {
    const stream = new ReadableStream({
      start(controller) {
        const step = 16 * 1024;
        for (let off = 0; off < payload1M.length; off += step) {
          controller.enqueue(payload1M.subarray(off, Math.min(off + step, payload1M.length)));
        }
        controller.close();
      },
    });
    const res = await fetch(`${mainBase}/echo`, { method: "POST", body: stream, duplex: "half" });
    assert.equal(res.status, 200);
    const body = Buffer.from(await res.arrayBuffer());
    assert(body.equals(payload1M), "POST 1M chunked mismatch");
  }

  // 8 & 9. Expect: 100-continue — verify Undici's documented client-side rejection
  {
    let rejectedCode = null;
    try {
      await fetch(`${mainBase}/echo`, {
        method: "POST",
        headers: { expect: "100-continue" },
        body: payload64K,
      });
    } catch (err) {
      rejectedCode = err?.cause?.code || err?.code || String(err);
    }
    assert.equal(rejectedCode, "UND_ERR_NOT_SUPPORTED", `expected UND_ERR_NOT_SUPPORTED, got ${rejectedCode}`);
    console.log(`node-fetch (${mode}): expect-100-continue skipped (client rejects with ${rejectedCode})`);
  }

  // 10. 100 requests on one connection, counted by server
  {
    const tag = `node-fetch-${mode}`;
    const rr = await fetch(`${mainBase}/reset/${tag}`, { method: "POST" });
    assert.equal(rr.status, 200);
    await rr.text();
    const transitions = [];
    let lastPort = null;
    for (let i = 1; i <= 100; i++) {
      await new Promise((r) => setImmediate(r));
      const r = await fetch(`${mainBase}/count/${tag}?i=${i}`);
      assert.equal(r.status, 200);
      const port = r.headers.get("x-peer-port");
      if (port !== lastPort) {
        transitions.push(`${i}:${port}`);
        lastPort = port;
      }
      assert.equal((await r.text()).trim(), String(i));
    }
    const rs = await fetch(`${mainBase}/stats/${tag}`);
    const stats = (await rs.text()).trim();
    assert.equal(stats, "1 100", `expected '1 100', got '${stats}' (port transitions: ${transitions.join(", ")})`);
  }

  // 11. 60 and 70 header lines
  {
    const r0 = await fetch(`${mainBase}/headers`);
    assert.equal(r0.status, 200);
    const baseCount = Number((await r0.text()).trim());
    assert(baseCount > 0 && baseCount < 60, `unexpected base header count ${baseCount}`);

    const hdrs60 = {};
    for (let i = 0; i < 60 - baseCount; i++) hdrs60[`x-hdr-${String(i).padStart(3, "0")}`] = "v";
    const r60 = await fetch(`${mainBase}/headers`, { headers: hdrs60 });
    assert.equal(r60.status, 200);
    assert.equal((await r60.text()).trim(), "60");

    const hdrs70 = {};
    for (let i = 0; i < 70 - baseCount; i++) hdrs70[`x-hdr-${String(i).padStart(3, "0")}`] = "v";
    const r70 = await fetch(`${mainBase}/headers`, { headers: hdrs70 });
    assert.equal(r70.status, 431);
    await r70.arrayBuffer();
  }

  // 12. Mid-upload refusal
  {
    const chunk = patternBuffer(16 * 1024);
    let sent = 0;
    const stream = new ReadableStream({
      async pull(controller) {
        if (sent >= 32) {
          controller.close();
          return;
        }
        controller.enqueue(chunk);
        sent++;
        await sleep(10);
      },
    });
    const res = await fetch(`${mainBase}/refuse-mid`, { method: "POST", body: stream, duplex: "half" });
    assert.equal(res.status, 413);
    assert.equal(await res.text(), "refused mid-upload\n");
  }

  // 13. Mid-download abort
  {
    const ac = new AbortController();
    const res = await fetch(`${mainBase}/slow-download`, { signal: ac.signal });
    assert.equal(res.status, 200);
    const reader = res.body.getReader();
    let got = 0;
    while (got < 16 * 1024) {
      const { value, done } = await reader.read();
      assert(!done, "unexpected EOF on slow-download");
      got += value.byteLength;
    }
    ac.abort();
    await reader.cancel().catch(() => {});

    const rOk = await fetch(`${mainBase}/fixed/16`);
    assert.equal(rOk.status, 200);
    assert(Buffer.from(await rOk.arrayBuffer()).equals(patternBuffer(16)));
  }

  // 14. Idle connection closed by server, next request succeeds
  {
    const idleTag = `node-fetch-idle-${mode}`;
    const rr = await fetch(`${idleBase}/reset/${idleTag}`, { method: "POST" });
    assert.equal(rr.status, 200);
    await rr.text();

    const r1 = await fetch(`${idleBase}/count/${idleTag}?i=1`);
    assert.equal(r1.status, 200);
    assert.equal((await r1.text()).trim(), "1");

    await sleep(900);

    const r2 = await fetch(`${idleBase}/count/${idleTag}?i=2`);
    assert.equal(r2.status, 200);
    assert.equal((await r2.text()).trim(), "2");

    const rs = await fetch(`${idleBase}/stats/${idleTag}`);
    assert.equal((await rs.text()).trim(), "2 2");
  }

  console.log(`node-fetch (${mode}): PASS`);
}

if (clientKind === "http") {
  await runNodeHttp();
} else {
  await runNodeFetch();
}
