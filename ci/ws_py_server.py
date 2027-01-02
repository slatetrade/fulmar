#!/usr/bin/env python3
"""WebSocket interoperability server using Python `websockets` for testing `fulmar-reactor`'s client.

Listens on three ports in one process:
  - <echo_port>:       compression="deflate", max_size=4 MiB
  - <no_deflate_port>: compression=None,      max_size=4 MiB
  - <limit_port>:      compression=None,      max_size=64 KiB

Usage: python3 ci/ws_py_server.py <echo_port> <no_deflate_port> <limit_port>
"""

import asyncio
import sys
import websockets
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed


def pattern_bytes(n: int) -> bytes:
    base = bytes(33 + (i % 93) for i in range(93))
    q, r = divmod(n, 93)
    return base * q + base[:r]


BIN_1M = pattern_bytes(1024 * 1024)
TEXT_1M = BIN_1M.decode("ascii")
OVERSIZE = pattern_bytes(96 * 1024)


def split_chunks(data, chunk_size: int = 16 * 1024):
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]


async def handler(ws) -> None:
    try:
        async for msg in ws:
            if isinstance(msg, str):
                if msg == "cmd:send-frag-1m-bin":
                    await ws.send(split_chunks(BIN_1M))
                    continue
                if msg == "cmd:send-frag-1m-text":
                    await ws.send(split_chunks(TEXT_1M))
                    continue
                if msg == "cmd:server-ping":
                    pong_waiter = await ws.ping(b"srv-ping")
                    await asyncio.wait_for(pong_waiter, 10)
                    await ws.send("pong-ok")
                    continue
                if msg == "cmd:send-oversize":
                    await ws.send(OVERSIZE)
                    continue
                if msg.startswith("cmd:close:"):
                    rest = msg[len("cmd:close:") :]
                    parts = rest.split(":", 1)
                    code = int(parts[0])
                    reason = parts[1] if len(parts) == 2 else ""
                    await ws.close(code=code, reason=reason)
                    return
            out = msg[1:] if isinstance(msg, str) and len(msg) > 1 else msg
            await ws.send(out)
    except ConnectionClosed:
        pass


async def run(echo_port: int, no_deflate_port: int, limit_port: int) -> None:
    async with (
        serve(handler, "127.0.0.1", echo_port, compression="deflate", max_size=4 * 1024 * 1024),
        serve(handler, "127.0.0.1", no_deflate_port, compression=None, max_size=4 * 1024 * 1024),
        serve(handler, "127.0.0.1", limit_port, compression=None, max_size=64 * 1024),
    ):
        print(
            f"python-websockets server (Python {sys.version.split()[0]} websockets {websockets.__version__}) "
            f"listening on {echo_port}, {no_deflate_port}, {limit_port}",
            file=sys.stderr,
            flush=True,
        )
        await asyncio.Future()


def main() -> None:
    if len(sys.argv) < 4:
        sys.exit("usage: ws_py_server.py <echo_port> <no_deflate_port> <limit_port>")
    asyncio.run(run(int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])))


if __name__ == "__main__":
    main()
