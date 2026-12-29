"""Isolate the server-to-client side of a loopback benchmark link."""

import contextlib
import json
from pathlib import Path
import re
import subprocess
import time


def command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise RuntimeError(f"tc command failed ({result.returncode}): {result.stderr.strip()}")
    return result.stdout


def tbf_counters(text):
    marker = "qdisc tbf 20:"
    if marker not in text:
        raise ValueError("shaped qdisc is absent")
    section = text.split(marker, 1)[1].split("\nqdisc ", 1)[0]
    sent = re.search(r"Sent\s+(\d+)\s+bytes\s+(\d+)\s+pkts?\s+\(dropped\s+(\d+),\s*overlimits\s+(\d+)(?:\s+requeues\s+(\d+))?\)", section)
    backlog = re.search(r"backlog\s+(\S+)\s+(\d+)p\s+requeues\s+(\d+)", section)
    if not sent or not backlog:
        raise ValueError("tc did not report drops, backlog and requeues")
    return {"sent_bytes": int(sent.group(1)), "sent_packets": int(sent.group(2)),
            "dropped": int(sent.group(3)), "overlimits": int(sent.group(4)),
            "requeues": int(sent.group(5) if sent.group(5) is not None else backlog.group(3)),
            "backlog": backlog.group(1),
            "backlog_packets": int(backlog.group(2)), "backlog_requeues": int(backlog.group(3))}


def snapshot(port):
    qdisc = command(["tc", "-s", "qdisc", "show", "dev", "lo"])
    classes = command(["tc", "-s", "class", "show", "dev", "lo"])
    filters = command(["tc", "-s", "filter", "show", "dev", "lo", "parent", "1:"])
    expected_port = f"{port:04x}0000/ffff0000"
    if not re.search(r"\b(?:flowid|classid)\s+1:2\b", filters) or expected_port not in filters.lower():
        raise ValueError("server-source-port filter is missing or does not match")
    return {"monotonic_ns": time.monotonic_ns(), "qdisc": qdisc, "classes": classes,
            "filters": filters, "tbf": tbf_counters(qdisc)}


class Shaper:
    def __init__(self, output):
        self.output = Path(output)
        self.before = None
        self.active_port = None

    def __enter__(self):
        self.before = command(["tc", "qdisc", "show", "dev", "lo"])
        if self.before.strip() and "noqueue" not in self.before:
            raise RuntimeError(f"loopback already has a qdisc: {self.before.strip()}")
        root = ["sudo", "-n", "tc", "qdisc", "add", "dev", "lo", "root", "handle", "1:",
                "prio", "bands", "2", "priomap", *(["0"] * 16)]
        leaf = ["sudo", "-n", "tc", "qdisc", "add", "dev", "lo", "parent", "1:2", "handle", "20:",
                "tbf", "rate", "100mbit", "burst", "256kb", "limit", "1mb"]
        try:
            command(root)
            command(leaf)
            current = command(["tc", "-s", "qdisc", "show", "dev", "lo"])
            if "qdisc prio 1:" not in current or "qdisc tbf 20:" not in current or "100Mbit" not in current:
                raise RuntimeError(f"could not verify shaped loopback: {current}")
            self.output.write_text(json.dumps({"before": self.before, "after": current,
                                               "root_command": root, "leaf_command": leaf}, indent=2) + "\n")
        except BaseException:
            current = command(["tc", "qdisc", "show", "dev", "lo"])
            if "qdisc prio 1: root" in current:
                command(["sudo", "-n", "tc", "qdisc", "del", "dev", "lo", "root"])
            raise
        return self

    @contextlib.contextmanager
    def port(self, port):
        if self.active_port is not None:
            raise RuntimeError("a shaped port is already active")
        if not 1 <= port <= 65535:
            raise ValueError("invalid server port")
        argv = ["sudo", "-n", "tc", "filter", "add", "dev", "lo", "protocol", "ip", "parent", "1:",
                "prio", "10", "u32", "match", "ip", "protocol", "6", "0xff", "match", "ip", "sport",
                str(port), "0xffff", "flowid", "1:2"]
        command(argv)
        self.active_port = port
        try:
            yield {"rate_mbit": 100, "kind": "tbf", "direction": "server-to-client",
                   "server_port": port, "burst_bytes": 262144, "limit_bytes": 1048576,
                   "filter_command": argv, "setup_raw": str(self.output)}
        finally:
            command(["sudo", "-n", "tc", "filter", "del", "dev", "lo", "protocol", "ip",
                     "parent", "1:", "prio", "10"])
            self.active_port = None

    def __exit__(self, exc_type, exc, traceback):
        command(["sudo", "-n", "tc", "qdisc", "del", "dev", "lo", "root"])
