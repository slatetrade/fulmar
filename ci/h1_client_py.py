#!/usr/bin/env python3
"""HTTP/1.1 real-client interoperability suite for Python `http.client` and `aiohttp`.

Usage:
  python3 ci/h1_client_py.py <stdlib|aiohttp> <plain|tls> <main-url> <idle-url> [ca.pem]
"""

import asyncio
import http.client
import select
import ssl
import sys
import time
from urllib.parse import urlparse


def pattern_bytes(n: int) -> bytes:
    base = bytes(33 + (i % 93) for i in range(93))
    full, rem = divmod(n, 93)
    return base * full + base[:rem]


PAYLOAD_1M = pattern_bytes(1024 * 1024)
PAYLOAD_64K = pattern_bytes(64 * 1024)


def make_ssl_context(ca_path: str | None) -> ssl.SSLContext | None:
    if not ca_path:
        return None
    ctx = ssl.create_default_context(cafile=ca_path)
    ctx.set_alpn_protocols(["http/1.1"])
    return ctx


def open_conn(parsed, ssl_ctx: ssl.SSLContext | None):
    if parsed.scheme == "https":
        return http.client.HTTPSConnection(parsed.hostname, parsed.port, timeout=30, context=ssl_ctx)
    return http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=30)


def read_status_and_headers(sock):
    """Reads a single HTTP/1.1 response head (status line + headers) off `sock`."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("EOF while waiting for interim/final response head")
        buf.extend(chunk)
    head_end = buf.index(b"\r\n\r\n")
    head = bytes(buf[:head_end]).decode("iso-8859-1")
    rest = bytes(buf[head_end + 4 :])
    lines = head.split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = v.strip()
    return status, headers, rest


def expect_continue_stdlib(parsed, ssl_ctx, path: str, body: bytes):
    conn = open_conn(parsed, ssl_ctx)
    try:
        conn.connect()
        conn.putrequest("POST", path)
        conn.putheader("Expect", "100-continue")
        conn.putheader("Content-Length", str(len(body)))
        conn.endheaders()

        status, headers, rest = read_status_and_headers(conn.sock)
        if status == 100:
            assert rest == b"", f"unexpected trailing bytes after 100 Continue: {rest!r}"
            conn.send(body)
            resp = conn.getresponse()
            return True, resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        # Refused without 100 Continue (e.g. 417)
        cl = int(headers.get("content-length", "0"))
        data = bytearray(rest)
        while len(data) < cl:
            chunk = conn.sock.recv(cl - len(data))
            if not chunk:
                break
            data.extend(chunk)
        return False, status, headers, bytes(data)
    finally:
        conn.close()


def run_stdlib(mode: str, main_base: str, idle_base: str, ca_path: str | None) -> None:
    print(f"python-http.client ({mode}): Python {sys.version.split()[0]}")
    ssl_ctx = make_ssl_context(ca_path)
    main_u = urlparse(main_base)
    idle_u = urlparse(idle_base)

    conn = open_conn(main_u, ssl_ctx)
    try:
        # 1. GET fixed
        conn.request("GET", "/fixed/4096")
        r = conn.getresponse()
        b = r.read()
        assert r.status == 200 and b == pattern_bytes(4096), f"fixed/4096: {r.status} len={len(b)}"

        # 2. GET stream (chunked)
        conn.request("GET", "/stream/65536")
        r = conn.getresponse()
        b = r.read()
        assert r.status == 200 and r.getheader("transfer-encoding") == "chunked" and b == pattern_bytes(65536), (
            f"stream/65536: {r.status} te={r.getheader('transfer-encoding')} len={len(b)}"
        )

        # 3. HEAD
        conn.request("HEAD", "/head")
        r = conn.getresponse()
        b = r.read()
        assert r.status == 200 and b == b"" and r.getheader("content-length") == "13" and r.getheader("x-head-check") == "yes"

        # 4. 204
        conn.request("GET", "/204")
        r = conn.getresponse()
        b = r.read()
        assert r.status == 204 and b == b""

        # 5. 304
        conn.request("GET", "/304")
        r = conn.getresponse()
        b = r.read()
        assert r.status == 304 and b == b"" and r.getheader("etag") == '"v1"'

        # 6. POST 1 MiB Content-Length
        conn.request("POST", "/echo", body=PAYLOAD_1M)
        r = conn.getresponse()
        b = r.read()
        assert r.status == 200 and b == PAYLOAD_1M, f"POST 1M CL: {r.status} len={len(b)}"

        # 7. POST 1 MiB chunked
        def chunks_1m():
            step = 16 * 1024
            for off in range(0, len(PAYLOAD_1M), step):
                yield PAYLOAD_1M[off : off + step]

        conn.request("POST", "/echo", body=chunks_1m(), headers={"Transfer-Encoding": "chunked"}, encode_chunked=True)
        r = conn.getresponse()
        b = r.read()
        assert r.status == 200 and b == PAYLOAD_1M, f"POST 1M chunked: {r.status} len={len(b)}"

        # 8. Expect: 100-continue taken
        saw_100, status, hdrs, body = expect_continue_stdlib(main_u, ssl_ctx, "/echo", PAYLOAD_64K)
        assert saw_100 and status == 200 and hdrs.get("x-saw-expect") == "1" and body == PAYLOAD_64K, (
            f"expect-ok: saw_100={saw_100} status={status} len={len(body)}"
        )

        # 9. Expect: 100-continue refused
        saw_100, status, _hdrs, body = expect_continue_stdlib(main_u, ssl_ctx, "/expect-refuse", PAYLOAD_64K)
        assert (not saw_100) and status == 417 and body == b"expect refused\n", (
            f"expect-refuse: saw_100={saw_100} status={status} body={body!r}"
        )

        # 10. 100 requests on one connection, counted by server
        tag = f"py-stdlib-{mode}"
        conn.request("POST", f"/reset/{tag}")
        r = conn.getresponse()
        assert r.status == 200 and r.read() == b"ok\n"

        c100 = open_conn(main_u, ssl_ctx)
        try:
            for i in range(1, 101):
                c100.request("GET", f"/count/{tag}?i={i}")
                r = c100.getresponse()
                b = r.read()
                assert r.status == 200 and b.decode().strip() == str(i), f"100-req #{i}: {r.status} {b!r}"
        finally:
            c100.close()
        conn.request("GET", f"/stats/{tag}")
        r = conn.getresponse()
        stats = r.read().decode().strip()
        assert stats == "1 100", f"stats {tag}: want '1 100', got {stats!r}"

        # 11. 60 and 70 header lines
        conn.request("GET", "/headers")
        r = conn.getresponse()
        base_count = int(r.read().decode().strip())
        assert 0 < base_count < 60, f"unexpected base header count {base_count}"

        hdrs60 = {f"X-Hdr-{i:03d}": "v" for i in range(60 - base_count)}
        conn.request("GET", "/headers", headers=hdrs60)
        r = conn.getresponse()
        b = r.read().decode().strip()
        assert r.status == 200 and b == "60", f"60 headers: {r.status} {b!r}"

        c70 = open_conn(main_u, ssl_ctx)
        try:
            hdrs70 = {f"X-Hdr-{i:03d}": "v" for i in range(70 - base_count)}
            c70.request("GET", "/headers", headers=hdrs70)
            r = c70.getresponse()
            r.read()
            assert r.status == 431, f"70 headers: expected 431, got {r.status}"
        finally:
            c70.close()

        # 12. Mid-upload refusal
        cmid = open_conn(main_u, ssl_ctx)
        try:
            cmid.putrequest("POST", "/refuse-mid")
            cmid.putheader("Transfer-Encoding", "chunked")
            cmid.endheaders()
            piece = pattern_bytes(16 * 1024)
            frame = f"{len(piece):x}\r\n".encode("ascii") + piece + b"\r\n"
            for i in range(32):
                try:
                    cmid.send(frame)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                    break
                rlist, _, _ = select.select([cmid.sock], [], [], 0.02)
                if rlist:
                    break
            else:
                try:
                    cmid.send(b"0\r\n\r\n")
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                    pass
            r = cmid.getresponse()
            b = r.read()
            assert r.status == 413 and b == b"refused mid-upload\n", f"refuse-mid: {r.status} {b!r}"
        finally:
            cmid.close()

        # 13. Mid-download client abort
        cabort = open_conn(main_u, ssl_ctx)
        try:
            cabort.request("GET", "/slow-download")
            r = cabort.getresponse()
            assert r.status == 200
            prefix = r.read(16 * 1024)
            assert prefix == pattern_bytes(16 * 1024)
        finally:
            cabort.close()

        conn.request("GET", "/fixed/16")
        r = conn.getresponse()
        b = r.read()
        assert r.status == 200 and b == pattern_bytes(16)

        # 14. Idle connection closed by server, then next request succeeds
        idle_tag = f"py-stdlib-idle-{mode}"
        c_ctrl = open_conn(idle_u, ssl_ctx)
        try:
            c_ctrl.request("POST", f"/reset/{idle_tag}")
            assert c_ctrl.getresponse().read() == b"ok\n"
        finally:
            c_ctrl.close()

        c_idle = open_conn(idle_u, ssl_ctx)
        try:
            c_idle.request("GET", f"/count/{idle_tag}?i=1")
            r1 = c_idle.getresponse()
            assert r1.status == 200 and r1.read().decode().strip() == "1"
            time.sleep(0.9)
            try:
                c_idle.request("GET", f"/count/{idle_tag}?i=2")
                r2 = c_idle.getresponse()
                b2 = r2.read()
            except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError, ssl.SSLError, OSError):
                # Expected when server closed the idle connection: reconnect and send the next request.
                c_idle.close()
                c_idle.request("GET", f"/count/{idle_tag}?i=2")
                r2 = c_idle.getresponse()
                b2 = r2.read()
            assert r2.status == 200 and b2.decode().strip() == "2"
        finally:
            c_idle.close()

        c_ctrl = open_conn(idle_u, ssl_ctx)
        try:
            c_ctrl.request("GET", f"/stats/{idle_tag}")
            stats = c_ctrl.getresponse().read().decode().strip()
            assert stats == "2 2", f"idle stats want '2 2', got {stats!r}"
        finally:
            c_ctrl.close()
    finally:
        conn.close()

    print(f"python-http.client ({mode}): PASS")


async def run_aiohttp(mode: str, main_base: str, idle_base: str, ca_path: str | None) -> None:
    import aiohttp

    print(f"python-aiohttp ({mode}): Python {sys.version.split()[0]} aiohttp {aiohttp.__version__}")
    ssl_ctx = make_ssl_context(ca_path)

    def make_session():
        connector = aiohttp.TCPConnector(limit=1, keepalive_timeout=60, ssl=ssl_ctx if mode == "tls" else False)
        return aiohttp.ClientSession(connector=connector, auto_decompress=False)

    async with make_session() as session:
        # 1. GET fixed
        async with session.get(f"{main_base}/fixed/4096") as r:
            b = await r.read()
            assert r.status == 200 and b == pattern_bytes(4096), f"fixed/4096: {r.status} len={len(b)}"

        # 2. GET stream (chunked)
        async with session.get(f"{main_base}/stream/65536") as r:
            b = await r.read()
            assert r.status == 200 and r.headers.get("Transfer-Encoding") == "chunked" and b == pattern_bytes(65536)

        # 3. HEAD
        async with session.head(f"{main_base}/head") as r:
            b = await r.read()
            assert r.status == 200 and b == b"" and r.headers.get("Content-Length") == "13" and r.headers.get("X-Head-Check") == "yes"

        # 4. 204
        async with session.get(f"{main_base}/204") as r:
            b = await r.read()
            assert r.status == 204 and b == b""

        # 5. 304
        async with session.get(f"{main_base}/304") as r:
            b = await r.read()
            assert r.status == 304 and b == b"" and r.headers.get("ETag") == '"v1"'

        # 6. POST 1 MiB Content-Length
        async with session.post(f"{main_base}/echo", data=PAYLOAD_1M) as r:
            b = await r.read()
            assert r.status == 200 and b == PAYLOAD_1M, f"POST 1M CL: {r.status} len={len(b)}"

        # 7. POST 1 MiB chunked
        async def gen_1m():
            step = 16 * 1024
            for off in range(0, len(PAYLOAD_1M), step):
                yield PAYLOAD_1M[off : off + step]

        async with session.post(f"{main_base}/echo", data=gen_1m()) as r:
            b = await r.read()
            assert r.status == 200 and b == PAYLOAD_1M, f"POST 1M chunked: {r.status} len={len(b)}"

        # 8. Expect: 100-continue taken
        async with session.post(f"{main_base}/echo", data=PAYLOAD_64K, expect100=True) as r:
            b = await r.read()
            assert r.status == 200 and r.headers.get("X-Saw-Expect") == "1" and b == PAYLOAD_64K, (
                f"expect-ok: {r.status} saw={r.headers.get('X-Saw-Expect')} len={len(b)}"
            )

        # 9. Expect: 100-continue refused
        async with make_session() as s_exp:
            async with s_exp.post(f"{main_base}/expect-refuse", data=PAYLOAD_64K, expect100=True) as r:
                b = await r.read()
                assert r.status == 417 and b == b"expect refused\n", f"expect-refuse: {r.status} {b!r}"

        # 10. 100 requests on one connection, counted by server
        tag = f"py-aiohttp-{mode}"
        async with session.post(f"{main_base}/reset/{tag}") as r:
            assert r.status == 200 and await r.read() == b"ok\n"

        async with make_session() as s100:
            for i in range(1, 101):
                async with s100.get(f"{main_base}/count/{tag}?i={i}") as r:
                    t = (await r.text()).strip()
                    assert r.status == 200 and t == str(i), f"100-req #{i}: {r.status} {t!r}"

        async with session.get(f"{main_base}/stats/{tag}") as r:
            stats = (await r.text()).strip()
            assert stats == "1 100", f"stats {tag}: want '1 100', got {stats!r}"

        # 11. 60 and 70 header lines
        async with session.get(f"{main_base}/headers") as r:
            base_count = int((await r.text()).strip())
            assert 0 < base_count < 60, f"unexpected base header count {base_count}"

        hdrs60 = {f"X-Hdr-{i:03d}": "v" for i in range(60 - base_count)}
        async with session.get(f"{main_base}/headers", headers=hdrs60) as r:
            t = (await r.text()).strip()
            assert r.status == 200 and t == "60", f"60 headers: {r.status} {t!r}"

        hdrs70 = {f"X-Hdr-{i:03d}": "v" for i in range(70 - base_count)}
        async with make_session() as s70:
            async with s70.get(f"{main_base}/headers", headers=hdrs70) as r:
                await r.read()
                assert r.status == 431, f"70 headers: expected 431, got {r.status}"

        # 12. Mid-upload refusal
        async def slow_upload():
            piece = pattern_bytes(16 * 1024)
            for _ in range(32):
                yield piece
                await asyncio.sleep(0.01)

        async with make_session() as s_mid:
            async with s_mid.post(f"{main_base}/refuse-mid", data=slow_upload()) as r:
                b = await r.read()
                assert r.status == 413 and b == b"refused mid-upload\n", f"refuse-mid: {r.status} {b!r}"

        # 13. Mid-download client abort
        async with make_session() as s_abort:
            r = await s_abort.get(f"{main_base}/slow-download")
            assert r.status == 200
            prefix = await r.content.readexactly(16 * 1024)
            assert prefix == pattern_bytes(16 * 1024)
            r.close()

        async with session.get(f"{main_base}/fixed/16") as r:
            b = await r.read()
            assert r.status == 200 and b == pattern_bytes(16)

        # 14. Idle connection closed by server, then next request succeeds
        idle_tag = f"py-aiohttp-idle-{mode}"
        async with session.post(f"{idle_base}/reset/{idle_tag}") as r:
            assert r.status == 200 and await r.read() == b"ok\n"

        async with make_session() as s_idle:
            async with s_idle.get(f"{idle_base}/count/{idle_tag}?i=1") as r1:
                assert r1.status == 200 and (await r1.text()).strip() == "1"
            await asyncio.sleep(0.9)
            async with s_idle.get(f"{idle_base}/count/{idle_tag}?i=2") as r2:
                assert r2.status == 200 and (await r2.text()).strip() == "2"

        async with session.get(f"{idle_base}/stats/{idle_tag}") as r:
            stats = (await r.text()).strip()
            assert stats == "2 2", f"idle stats want '2 2', got {stats!r}"

    print(f"python-aiohttp ({mode}): PASS")


def main() -> None:
    if len(sys.argv) < 5:
        sys.exit("usage: h1_client_py.py <stdlib|aiohttp> <plain|tls> <main-url> <idle-url> [ca.pem]")
    kind = sys.argv[1]
    mode = sys.argv[2]
    main_base = sys.argv[3].rstrip("/")
    idle_base = sys.argv[4].rstrip("/")
    ca_path = sys.argv[5] if len(sys.argv) >= 6 and sys.argv[5] else None
    if kind == "stdlib":
        run_stdlib(mode, main_base, idle_base, ca_path)
    elif kind == "aiohttp":
        asyncio.run(run_aiohttp(mode, main_base, idle_base, ca_path))
    else:
        sys.exit(f"unknown mode: {kind}")


if __name__ == "__main__":
    main()
