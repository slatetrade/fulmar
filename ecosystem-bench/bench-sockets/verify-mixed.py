#!/usr/bin/env python3
"""Check four active long HTTP/2 responses and a completed small response."""

import argparse
import json
import socket
import time

import h2.config
import h2.connection
import h2.events


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--suffix", default="")
    args = parser.parse_args()
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
        client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    long_ids = (1, 3, 5, 7)
    for stream_id in (*long_ids, 9):
        path = ("/long" if stream_id in long_ids else "/small") + args.suffix
        conn.send_headers(stream_id, [(":method", "GET"), (":scheme", "http"),
                                      (":authority", "localhost"), (":path", path)], end_stream=True)
    received = {stream_id: 0 for stream_id in long_ids}
    headers = {}
    small = bytearray()
    ended = set()
    with socket.create_connection(("127.0.0.1", args.port), timeout=10) as sock:
        sock.sendall(conn.data_to_send())
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and (9 not in ended or not all(received.values())):
            data = sock.recv(65536)
            if not data:
                raise RuntimeError("connection ended during mixed preflight")
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.ResponseReceived):
                    headers[event.stream_id] = dict(event.headers)
                elif isinstance(event, h2.events.DataReceived):
                    if event.stream_id in received:
                        received[event.stream_id] += len(event.data)
                    elif event.stream_id == 9:
                        small.extend(event.data)
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    ended.add(event.stream_id)
            outgoing = conn.data_to_send()
            if outgoing:
                sock.sendall(outgoing)
    if 9 not in ended or small != b"a" * 400 or set(long_ids) & ended or not all(received.values()):
        raise RuntimeError(f"invalid mixed streams: long={received}, ended={sorted(ended)}, small={len(small)}")
    for stream_id in (*long_ids, 9):
        values = headers.get(stream_id, {})
        if values.get(":status") != "200" or values.get("content-type") != "application/octet-stream":
            raise RuntimeError(f"invalid mixed response headers on {stream_id}: {values}")
    print(json.dumps({"long_stream_bytes": received, "long_ended": False,
                      "small_status": 200, "small_body_bytes": len(small)}))


if __name__ == "__main__":
    main()
