#!/usr/bin/env python3
"""Verify an HTTP/2 upload receives no response before END_STREAM."""

import argparse
import json
import select
import socket
import time

import h2.config
import h2.connection
import h2.events


def verify(port, path, length, hold_seconds=0.2):
    if (path, length) not in (("/up", 500000), ("/small", 200)):
        raise ValueError("unsupported upload fixture")
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(
        client_side=True, header_encoding="utf-8"))
    conn.initiate_connection()
    conn.send_headers(1, [(":method", "POST"), (":scheme", "http"),
                          (":authority", "localhost"), (":path", path),
                          ("content-length", str(length)),
                          ("content-type", "application/octet-stream")], end_stream=False)
    body = bytearray()
    headers = []
    ended = False
    end_sent = False
    sent = 0

    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        def read_events():
            nonlocal ended, headers
            data = sock.recv(65536)
            if not data:
                raise RuntimeError("connection ended during upload")
            for event in conn.receive_data(data):
                if isinstance(event, (h2.events.ResponseReceived, h2.events.InformationalResponseReceived)):
                    if event.stream_id == 1:
                        if not end_sent:
                            raise RuntimeError("response arrived before upload END_STREAM")
                        if isinstance(event, h2.events.ResponseReceived):
                            headers = list(event.headers)
                elif isinstance(event, h2.events.DataReceived) and event.stream_id == 1:
                    if not end_sent:
                        raise RuntimeError("response data arrived before upload END_STREAM")
                    body.extend(event.data)
                    if len(body) > 400:
                        raise RuntimeError("upload response body is too long")
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded) and event.stream_id == 1:
                    if not end_sent:
                        raise RuntimeError("response ended before upload END_STREAM")
                    ended = True
                elif isinstance(event, (h2.events.StreamReset, h2.events.ConnectionTerminated)):
                    raise RuntimeError(f"upload connection failed: {event!r}")
            outgoing = conn.data_to_send()
            if outgoing:
                sock.settimeout(15)
                sock.sendall(outgoing)

        def wait_without_response():
            deadline = time.monotonic() + hold_seconds
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return
                sock.settimeout(remaining)
                try:
                    read_events()
                except socket.timeout:
                    return

        def send_through(target):
            nonlocal sent
            deadline = time.monotonic() + 15
            while sent < target:
                available = min(conn.local_flow_control_window(1), conn.max_outbound_frame_size, target - sent)
                if available <= 0:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("upload flow-control credit did not arrive")
                    sock.settimeout(remaining)
                    read_events()
                    continue
                conn.send_data(1, b"a" * available, end_stream=False)
                sock.settimeout(15)
                sock.sendall(conn.data_to_send())
                sent += available
                while select.select([sock], [], [], 0)[0]:
                    sock.settimeout(1)
                    read_events()

        sock.sendall(conn.data_to_send())
        first = min(1000, length - 1)
        send_through(first)
        wait_without_response()
        send_through(length - 1)
        wait_without_response()
        deadline = time.monotonic() + 15
        while conn.local_flow_control_window(1) < 1:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("last upload byte lacked flow-control credit")
            sock.settimeout(remaining)
            read_events()
        conn.send_data(1, b"a", end_stream=True)
        sock.settimeout(15)
        sock.sendall(conn.data_to_send())
        sent += 1
        end_sent = True
        deadline = time.monotonic() + 15
        while not ended:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("upload response did not complete")
            sock.settimeout(remaining)
            read_events()

    values = dict(headers)
    if (sent != length or values.get(":status") != "200"
            or values.get("content-type") != "application/octet-stream"
            or values.get("content-length") != "400" or body != b"a" * 400):
        raise RuntimeError(f"unexpected upload response: sent={sent}, headers={values}, body={len(body)}")
    return {"http_version": "2", "path": path, "declared_bytes": length,
            "first_partial_bytes": first, "before_end_bytes": length - 1,
            "sent_bytes": sent, "hold_intervals": 2,
            "hold_seconds_each": hold_seconds, "early_response": False, "end_stream_sent": end_sent,
            "status": 200, "content_type": "application/octet-stream", "content_length": 400,
            "body_verified": True, "headers": headers,
            "additional_fields": [(k, v) for k, v in headers
                                  if k not in (":status", "content-type", "content-length")]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--path", choices=("/up", "/small"), required=True)
    parser.add_argument("--bytes", type=int, required=True)
    args = parser.parse_args()
    print(json.dumps(verify(args.port, args.path, args.bytes)))


if __name__ == "__main__":
    main()
