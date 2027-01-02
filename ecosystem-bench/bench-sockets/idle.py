#!/usr/bin/env python3
"""Hold established idle connections while another process drives busy traffic."""

import argparse
import asyncio
import json
import resource
import ssl
import sys


def make_ssl_context(protocol, ca_path):
    if not ca_path:
        raise ValueError("--ca is required when --tls is set")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=ca_path)
    ctx.set_alpn_protocols(["h2"] if protocol == "h2" else ["http/1.1"])
    return ctx


async def open_h1(port, path="/small", ssl_ctx=None):
    kwargs = {"ssl": ssl_ctx, "server_hostname": "localhost"} if ssl_ctx is not None else {}
    reader, writer = await asyncio.open_connection("127.0.0.1", port, **kwargs)
    if ssl_ctx is not None:
        ssl_obj = writer.get_extra_info("ssl_object")
        alpn = ssl_obj.selected_alpn_protocol() if ssl_obj is not None else None
        if alpn not in ("http/1.1", None):
            raise RuntimeError(f"unexpected idle H1 ALPN: {alpn!r}")
    writer.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode("ascii"))
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    if not head.startswith(b"HTTP/1.1 200 "):
        raise RuntimeError(f"unexpected idle response: {head[:80]!r}")
    if b"content-length: 400" not in head.lower().split(b"\r\n"):
        raise RuntimeError("idle response has no 400-byte content length")
    if await reader.readexactly(400) != b"a" * 400:
        raise RuntimeError("idle response body differs")
    return reader, writer, None


async def open_h2(port, path="/small", ssl_ctx=None):
    import h2.config
    import h2.connection
    import h2.events

    kwargs = {"ssl": ssl_ctx, "server_hostname": "localhost"} if ssl_ctx is not None else {}
    reader, writer = await asyncio.open_connection("127.0.0.1", port, **kwargs)
    if ssl_ctx is not None:
        ssl_obj = writer.get_extra_info("ssl_object")
        alpn = ssl_obj.selected_alpn_protocol() if ssl_obj is not None else None
        if alpn != "h2":
            raise RuntimeError(f"unexpected idle H2 ALPN: {alpn!r}")
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
        client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    scheme = "https" if ssl_ctx is not None else "http"
    conn.send_headers(1, [(":method", "GET"), (":scheme", scheme),
                          (":authority", "localhost"), (":path", path)], end_stream=True)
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
    wanted = args.count + 512
    if hard != resource.RLIM_INFINITY and hard < wanted:
        raise RuntimeError(f"file limit {hard} is below {wanted}")
    if soft != resource.RLIM_INFINITY and soft < wanted:
        resource.setrlimit(resource.RLIMIT_NOFILE, (wanted, hard))
    ssl_ctx = make_ssl_context(args.protocol, args.ca) if args.tls else None
    opener = open_h1 if args.protocol == "h1" else open_h2
    failures = []
    connections = []
    monitors = []
    try:
        ready_payload = {}
        if args.rate > 0:
            loop = asyncio.get_running_loop()
            start = loop.time()

            async def open_and_track():
                item = await opener(args.port, args.path, ssl_ctx)
                connections.append(item)
                monitors.append(asyncio.create_task(monitor(item, failures)))

            pending_opens = []
            for index in range(args.count):
                if index > 0:
                    delay = start + (index / args.rate) - loop.time()
                    if delay > 0:
                        await asyncio.sleep(delay)
                pending_opens.append(asyncio.create_task(open_and_track()))
            await asyncio.gather(*pending_opens)
            arrival_seconds = loop.time() - start
            if args.settle_seconds > 0:
                await asyncio.sleep(args.settle_seconds)
            ready_payload = {
                "opened": len(connections),
                "closed": len(failures),
                "arrival_seconds": round(arrival_seconds, 3),
                "settle_seconds": args.settle_seconds,
            }
        else:
            for first in range(0, args.count, 50):
                batch = await asyncio.gather(*(
                    opener(args.port, args.path, ssl_ctx)
                    for _ in range(min(50, args.count - first))
                ))
                connections.extend(batch)
                monitors.extend(asyncio.create_task(monitor(item, failures)) for item in batch)
            if args.settle_seconds > 0:
                await asyncio.sleep(args.settle_seconds)
            ready_payload = {"opened": len(connections), "closed": len(failures)}
        print("READY " + json.dumps(ready_payload), flush=True)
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
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--ca", default=None)
    parser.add_argument("--path", default="/small")
    parser.add_argument("--rate", type=float, default=0.0)
    parser.add_argument("--settle-seconds", type=float, default=0.0)
    args = parser.parse_args()
    asyncio.run(run(args))


if __name__ == "__main__":
    main()
