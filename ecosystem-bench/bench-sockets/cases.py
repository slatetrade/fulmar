"""Suite 8 case selection and independent runner groups."""

import argparse
import fnmatch
import json


MIXED_DURATION_SECONDS = 16
LEGACY_MIXED_DURATION_SECONDS = 5
MIXED_LONG_STREAMS = 4
MIXED_SMALL_URIS = 300_000
MIXED_MAX_STARTED = MIXED_LONG_STREAMS + MIXED_SMALL_URIS
MIXED_BURST_BYTES = 256 * 1024
MIXED_LONG_BYTES = 256 * 1024 * 1024
STEADY_IDLE_CONNECTIONS = 4000
STEADY_ARRIVAL_RATE = 200
STEADY_SETTLE_SECONDS = 2


def mixed_duration(case):
    """Return the declared interval, using five seconds only for older records."""
    duration = case.get("interval_seconds", LEGACY_MIXED_DURATION_SECONDS)
    rate = case.get("link_mbit", 100)
    size = case.get("long_bytes", MIXED_LONG_BYTES)
    if any(type(value) is not int or value <= 0 for value in (duration, rate, size)):
        raise ValueError("mixed interval, link rate and long body size must be positive integers")
    if rate != 100 or size != MIXED_LONG_BYTES:
        raise ValueError("mixed workload requires a 100 Mbit link and 256 MiB long bodies")
    # Allow the initial token bucket burst as well as all bytes sent at the link rate.
    if duration * rate * 1_000_000 + MIXED_BURST_BYTES * 8 >= size * 8:
        raise ValueError("mixed interval and burst cannot prove the long downloads remain unfinished")
    return duration


def case(row, protocol, tls, method="GET", connections=1, streams=1, workers=1,
         concurrency=1, path="/small", request_bytes=0, response_bytes=400, **extra):
    fields = {"row": row, "protocol": protocol, "tls": tls, "method": method,
              "connections": connections, "streams": streams, "workers": workers,
              "concurrency": concurrency, "path": path, "request_bytes": request_bytes,
              "response_bytes": response_bytes, **extra}
    tls_name = "tls" if tls else "plain"
    if row == "8a":
        ident = f"{row}-{protocol}-{tls_name}-c{connections}-m{streams}"
    elif row in ("8b", "8b-steady"):
        ident = f"{row}-{protocol}-{tls_name}"
    elif row == "8c":
        ident = f"{row}-{protocol}-{tls_name}"
    elif row == "8d":
        ident = f"{row}-{protocol}-{tls_name}-{method.lower()}"
    elif row == "8e":
        ident = f"{row}-{protocol}-{tls_name}-{method.lower()}-c{concurrency}"
    else:
        ident = f"{row}-{protocol}-{tls_name}-w{workers}"
    fields["id"] = ident
    return fields


def cases():
    all_cases = []
    for protocol in ("h1", "h2"):
        for tls in (False, True):
            for connections in (1, 32):
                for streams in ((1,) if protocol == "h1" else (1, 100)):
                    all_cases.append(case("8a", protocol, tls, connections=connections, streams=streams))
            for method in ("GET", "POST"):
                all_cases.append(case("8d", protocol, tls, method=method,
                                      path="/down" if method == "GET" else "/up",
                                      request_bytes=500000 if method == "POST" else 0,
                                      response_bytes=500000 if method == "GET" else 400))
            all_cases.append(case("8e", protocol, tls, concurrency=1))
            for concurrency in ((20,) if protocol == "h1" else (20, 100)):
                all_cases.append(case("8e", protocol, tls, method="POST", concurrency=concurrency,
                                      request_bytes=200))
            for workers in range(1, 9):
                all_cases.append(case("8f", protocol, tls, workers=workers, concurrency=20))
        all_cases.append(case("8b", protocol, False, connections=20, idle_connections=1000))
        for tls in (False, True):
            all_cases.append(case("8b-steady", protocol, tls, connections=1,
                                  idle_connections=STEADY_IDLE_CONNECTIONS,
                                  arrival_rate=STEADY_ARRIVAL_RATE,
                                  settle_seconds=STEADY_SETTLE_SECONDS))
    all_cases.append(case("8c", "h2", False, streams=5, long_streams=MIXED_LONG_STREAMS,
                          long_bytes=MIXED_LONG_BYTES, link_mbit=100,
                          interval_seconds=MIXED_DURATION_SECONDS))
    return all_cases


def group(entry):
    row = entry["row"]
    transport = f'{entry["protocol"]}-{"tls" if entry["tls"] else "plain"}'
    if row == "8a" and entry["protocol"] == "h2":
        return f'{row}-{transport}-c{entry["connections"]}'
    if row in ("8a", "8b-steady", "8d", "8e", "8f"):
        return f"{row}-{transport}"
    return f'{row}-{entry["protocol"]}'


def select(entries, expression):
    filters = [part.strip() for part in expression.split(",") if part.strip()]
    if not filters or filters == ["suite8"]:
        return entries
    result = [entry for entry in entries if any(
        token == entry["row"] or token == group(entry)
        or (entry["id"].startswith(token + "-") and (token != "8b" or entry["row"] == "8b"))
        or fnmatch.fnmatchcase(entry["id"], token)
        for token in filters)]
    if not result:
        raise ValueError(f"no suite 8 cases match {expression!r}")
    return result


def plan(expression, smoke=False):
    selected = select(cases(), expression)
    groups = sorted({group(entry) for entry in selected})
    slots = [("ubuntu-24.04", "x86_64", n) for n in range(1, 5)] + [
        ("ubuntu-24.04-arm", "aarch64", n) for n in range(1, 3)]
    if smoke:
        slots = slots[:1]
        first = {}
        for entry in selected:
            first.setdefault(entry["row"], group(entry))
        smoke_groups = set(first.values())
        if any(entry["row"] == "8a" and entry["protocol"] == "h2" and entry["tls"] for entry in selected):
            smoke_groups.add(next(group(entry) for entry in selected if entry["row"] == "8a" and entry["protocol"] == "h2" and entry["tls"]))
        groups = sorted(smoke_groups)
    return {"include": [{"os": os_name, "arch": arch, "slot": slot, "group": name}
                        for name in groups for os_name, arch, slot in slots]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--select", default="suite8")
    parser.add_argument("--smoke", action="store_true")
    parser.add_argument("--list", action="store_true")
    args = parser.parse_args()
    print(json.dumps(select(cases(), args.select) if args.list else plan(args.select, args.smoke)))


if __name__ == "__main__":
    main()
