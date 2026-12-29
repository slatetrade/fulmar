#!/usr/bin/env python3
"""Hold established idle connections while another process drives busy traffic."""

import argparse
import asyncio
import json
import resource
import sys


async def open_h1(port):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET /small HTTP/1.1\r\nHost: localhost\r\n\r\n")
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200 "):
        raise RuntimeError(f"unexpected idle response: {head[:80]!r}")
    if b"content-length: 400" not in head.lower().split(b"\r\n"):
        raise RuntimeError("idle response has no 400-byte content length")
    if await reader.readexactly(400) != b"a" * 400:
        raise RuntimeError("idle response body differs")
    return reader, writer, None


async def open_h2(port):
    import h2.config
    import h2.connection
    import h2.events

    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
        client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.send_headers(1, [(":method", "GET"), (":scheme", "http"),
                          (":authority", "localhost"), (":path", "/small")], end_stream=True)
    writer.write(conn.data_to_send())
    await writer.drain()
    body = bytearray()
    status = None
    ended = False
    while not ended:
        data = await reader.read(65536)
        if not data:
            raise RuntimeError("idle H2 connection ended before response")
        for event in conn.receive_data(data):
            if isinstance(event, h2.events.ResponseReceived):
                status = dict(event.headers).get(":status")
            elif isinstance(event, h2.events.DataReceived):
                body.extend(event.data)
                conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            elif isinstance(event, h2.events.StreamEnded) and event.stream_id == 1:
                ended = True
        writer.write(conn.data_to_send())
        await writer.drain()
    if status != "200" or body != b"a" * 400:
        raise RuntimeError(f"unexpected idle H2 response: {status}, {len(body)} bytes")
    return reader, writer, conn


async def monitor(item, failures):
    reader, writer, conn = item
    try:
        while data := await reader.read(65536):
            if conn is not None:
                conn.receive_data(data)
                writer.write(conn.data_to_send())
                await writer.drain()
    except Exception as exc:
        failures.append(str(exc))
    else:
        failures.append("peer closed an idle connection")


async def run(args):
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = args.count + 256
    if hard != resource.RLIM_INFINITY and hard < wanted:
        raise RuntimeError(f"file limit {hard} is below {wanted}")
    if soft != resource.RLIM_INFINITY and soft < wanted:
        resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
    failures = []
    connections = []
    monitors = []
    try:
        for first in range(0, args.count, 50):
            opener = open_h1 if args.protocol == "h1" else open_h2
            batch = await asyncio.gather(*(opener(args.port) for _ in range(min(50, args.count - first))))
            connections.extend(batch)
            monitors.extend(asyncio.create_task(monitor(item, failures)) for item in batch)
        print("READY " + json.dumps({"opened": len(connections), "closed": len(failures)}), flush=True)
        while line := await asyncio.to_thread(sys.stdin.readline):
            if line.strip() == "status":
                print("STATUS " + json.dumps({"opened": len(connections), "closed": len(failures),
                                               "errors": failures[:10]}), flush=True)
            elif line.strip() == "stop":
                break
    finally:
        for task in monitors:
            task.cancel()
        for _, writer, _ in connections:
            writer.close()
        await asyncio.gather(*monitors, return_exceptions=True)
    print("FINAL " + json.dumps({"opened": len(connections), "closed": len(failures),
                                   "errors": failures[:10]}), flush=True)
    if len(connections) != args.count or failures:
        raise SystemExit(1)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--protocol", choices=("h1", "h2"), required=True)
    parser.add_argument("--count", type=int, default=1000)
    args = parser.parse_args()
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
