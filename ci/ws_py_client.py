#!/usr/bin/env python3
"""WebSocket interoperability client using Python `websockets`.

Usage: python3 ci/ws_py_client.py <ws-base-url> <http-base-url>
"""

import asyncio
import sys
import urllib.request
import websockets
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed


def pattern_bytes(n: int) -> bytes:
    base = bytes(33 + (i % 93) for i in range(93))
    q, r = divmod(n, 93)
    return base * q + base[:r]


BIN_4K = pattern_bytes(4096)
BIN_1M = pattern_bytes(1024 * 1024)
TEXT_1M = BIN_1M.decode("ascii")


def http_get_text(url: str) -> str:
    with urllib.request.urlopen(url, timeout=10) as resp:
        assert resp.status == 200
        return resp.read().decode("utf-8").strip()


def split_chunks(data, chunk_size: int = 16 * 1024):
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]


async def run(ws_base: str, http_base: str) -> None:
    print(f"python-websockets client: Python {sys.version.split()[0]} websockets {websockets.__version__}")

    # 1. Compression ON: text, binary, 1 MiB fragmented binary & text, client & server ping/pong, client close 4000
    tag = "py-ws-deflate"
    async with connect(
        f"{ws_base}/echo/{tag}",
        compression="deflate",
        max_size=4 * 1024 * 1024,
    ) as ws:
        ext = ws.response.headers.get("Sec-WebSocket-Extensions", "")
        assert "permessage-deflate" in ext, f"expected deflate extension, got {ext!r}"

        # Text
        sample = "hello python websockets — π ✓"
        await ws.send(sample)
        assert await asyncio.wait_for(ws.recv(), 15) == sample

        # Binary
        await ws.send(BIN_4K)
        assert await asyncio.wait_for(ws.recv(), 15) == BIN_4K

        # 1 MiB in 64 x 16 KiB binary fragments
        await ws.send(split_chunks(BIN_1M))
        got_bin = await asyncio.wait_for(ws.recv(), 15)
        assert got_bin == BIN_1M, f"1M frag bin mismatch len={len(got_bin)}"

        # 1 MiB in 64 x 16 KiB text fragments
        await ws.send(split_chunks(TEXT_1M))
        got_text = await asyncio.wait_for(ws.recv(), 15)
        assert got_text == TEXT_1M, f"1M frag text mismatch len={len(got_text)}"

        # Client-initiated Ping -> Pong
        pong_waiter = await ws.ping(b"py-cli-ping")
        await asyncio.wait_for(pong_waiter, 15)

        # Server-initiated Ping -> automatic Pong -> check-pong
        await ws.send("cmd:server-ping")
        await asyncio.sleep(0.1)
        await ws.send("cmd:check-pong")
        assert await asyncio.wait_for(ws.recv(), 15) == "pong-ok"

        # Client-initiated close with code 4000
        await ws.close(code=4000, reason="client-bye")
        assert ws.close_code == 4000

    assert http_get_text(f"{http_base}/last-close/{tag}") == "4000 clean"

    # 2. Compression OFF
    tag = "py-ws-nodeflate"
    async with connect(
        f"{ws_base}/no-deflate/{tag}",
        compression=None,
        max_size=4 * 1024 * 1024,
    ) as ws:
        ext = ws.response.headers.get("Sec-WebSocket-Extensions", "")
        assert ext == "", f"unexpected extension {ext!r}"

        await ws.send("plain-py")
        assert await asyncio.wait_for(ws.recv(), 15) == "plain-py"

        await ws.send(split_chunks(BIN_1M))
        assert await asyncio.wait_for(ws.recv(), 15) == BIN_1M

        await ws.close(code=1000, reason="done")
        assert ws.close_code == 1000

    assert http_get_text(f"{http_base}/last-close/{tag}") == "1000 clean"

    # 3. Server-initiated close with code 4001
    async with connect(f"{ws_base}/echo", compression=None) as ws:
        await ws.send("cmd:close:4001:server-bye")
        try:
            await asyncio.wait_for(ws.recv(), 15)
            raise AssertionError("expected ConnectionClosed")
        except ConnectionClosed as exc:
            assert exc.rcvd is not None and exc.rcvd.code == 4001 and exc.rcvd.reason == "server-bye", (
                f"unexpected close: {exc.rcvd!r}"
            )

    # 4. Message above server's 64 KiB limit
    tag = "py-ws-limit"
    async with connect(f"{ws_base}/limit/{tag}", compression=None, max_size=4 * 1024 * 1024) as ws:
        await ws.send(pattern_bytes(96 * 1024))
        try:
            await asyncio.wait_for(ws.recv(), 15)
            raise AssertionError("expected ConnectionClosed on oversize")
        except ConnectionClosed:
            pass
    srv_limit = http_get_text(f"{http_base}/last-limit/{tag}")
    assert srv_limit in ("protocol:1009", "assemble"), f"unexpected server limit outcome: {srv_limit!r}"

    print("python-websockets client: PASS")


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit("usage: ws_py_client.py <ws-base-url> <http-base-url>")
    asyncio.run(run(sys.argv[1].rstrip("/"), sys.argv[2].rstrip("/")))


if __name__ == "__main__":
    main()
