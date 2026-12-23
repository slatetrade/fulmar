#!/usr/bin/env python3
"""Live TCP probe of h1-proto's conformance server: smuggling, pipelining, errors."""

import socket
import sys
import time

# How many checks a complete run passes. A run with fewer is a failure: a probe
# that finds nothing to test must not pass.
EXPECTED_PASSES = 14


def require(condition: object, message: str) -> None:
    """`assert` that `python -O` cannot switch off."""
    if not condition:
        raise SystemExit(f"FAIL: {message}")


def send_and_read(host: str, port: int, chunks: list[bytes], delay: float = 0.0) -> bytes:
    """Sends `chunks`, then reads until the server closes the connection."""
    with socket.create_connection((host, port), timeout=1.5) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(1.5)
        for chunk in chunks:
            try:
                sock.sendall(chunk)
            except (BrokenPipeError, ConnectionResetError):
                break
            if delay > 0:
                time.sleep(delay)
        out = bytearray()
        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                require(False, f"timed out waiting for server EOF; received so far: {bytes(out)!r}")
            except ConnectionResetError:
                break
            if not data:
                break
            out.extend(data)
        return bytes(out)


def first_status(raw: bytes) -> int:
    line = raw.split(b"\r\n", 1)[0]
    parts = line.split(b" ")
    require(len(parts) >= 2 and parts[0].startswith(b"HTTP/1."), f"invalid status line: {line!r}")
    return int(parts[1])


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
    passed = 0

    def ok(what: str) -> None:
        nonlocal passed
        passed += 1
        print(f"PASS: {what}")

    # 1. A fragmented chunked request whose body is a decoy request, then a pipelined one.
    decoy = b"GET /admin HTTP/1.1\r\nHost: evil\r\n\r\n"
    req1 = (
        b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"
        + f"{len(decoy):x};ext=\"a\\\"b\"\r\n".encode()
        + decoy
        + b"\r\n0\r\nX-Trailer: ok\r\n\r\n"
    )
    req2 = b"POST /two HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong"
    raw = send_and_read(host, port, [req1[:17], req1[17:45], req1[45:] + req2], delay=0.01)
    require(raw.count(b"HTTP/1.1 200 OK\r\n") == 2, f"expected 2 responses (no decoy leak), got: {raw!r}")
    require(decoy in raw and raw.endswith(b"pong"), f"echo mismatch: {raw!r}")
    ok("fragmented chunked + decoy isolation + pipelined keep-alive")

    # 2. Expect: 100-continue, with the body sent only once the interim response is in.
    with socket.create_connection((host, port), timeout=1.5) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.settimeout(1.5)
        sock.sendall(
            b"POST /c HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
        )
        interim = bytearray()
        while b"\r\n\r\n" not in interim:
            data = sock.recv(4096)
            require(data, f"EOF before 100-continue interim: {bytes(interim)!r}")
            interim.extend(data)
        require(interim.startswith(b"HTTP/1.1 100"), f"expected 100 interim, got: {bytes(interim)!r}")
        sock.sendall(b"hello")
        rest = bytearray(interim)
        while True:
            data = sock.recv(4096)
            if not data:
                break
            rest.extend(data)
        raw = bytes(rest)
    require(b"HTTP/1.1 200 OK\r\n" in raw and raw.endswith(b"hello"), f"expected 200 echo, got: {raw!r}")
    ok("Expect: 100-continue interim + delayed body")

    # 3. An unknown expectation is answered 417 and closed, whether or not a body is coming.
    for label, payload in [
        ("bodiless GET", b"GET / HTTP/1.1\r\nHost: example.com\r\nExpect: unknown-token\r\n\r\n"),
        (
            "bodied POST with withheld body",
            b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nExpect: unknown-token\r\n\r\n",
        ),
    ]:
        raw = send_and_read(host, port, [payload])
        require(first_status(raw) == 417, f"[{label}] expected 417, got: {raw!r}")
        require(b"connection: close" in raw.lower(), f"[{label}] expected Connection: close, got: {raw!r}")
        ok(f"Expect unknown ({label}) -> 417")

    # 4. Each of these is refused with its status, and the connection is closed.
    reject_cases = [
        ("bare LF line ending", b"GET / HTTP/1.1\nHost: example.com\r\n\r\n", 400),
        ("bare CR in value", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: a\rb\r\n\r\n", 400),
        ("obs-fold header", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: 1\r\n 2\r\n\r\n", 400),
        ("space before colon", b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A : 1\r\n\r\n", 400),
        ("CL+TE smuggling", b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
        ("conflicting duplicate CL", b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n", 400),
        ("unsupported transfer coding", b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: bogus, chunked\r\n\r\n", 501),
        ("unsupported HTTP/2.0", b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n", 505),
        ("too many headers (>64)", b"GET / HTTP/1.1\r\nHost: example.com\r\n" + b"".join(f"X-H{i}: v\r\n".encode() for i in range(65)) + b"\r\n", 431),
        ("overlong request line (>16KiB)", b"GET /" + b"a" * 17000 + b" HTTP/1.1\r\nHost: example.com\r\n\r\n", 414),
    ]
    for name, payload, expected in reject_cases:
        raw = send_and_read(host, port, [payload])
        code = first_status(raw)
        require(code == expected, f"[{name}] expected {expected}, got {code} ({raw!r})")
        require(b"connection: close" in raw.lower(), f"[{name}] error response must state Connection: close: {raw!r}")
        ok(f"{name} -> {code}")

    require(passed == EXPECTED_PASSES, f"{passed} checks passed, expected {EXPECTED_PASSES}")
    print(f"ALL {passed} H1 WIRE PROBES PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
