#!/usr/bin/env python3
"""Runs cost.c in rounds, and prints the medians as a table.

    run.py <core of the server> <cores of the clients> <rounds>
"""

import re
import statistics
import subprocess
import sys

CORE, CLIENTS, ROUNDS = sys.argv[1], sys.argv[2], int(sys.argv[3])


def run(*words: object) -> dict[str, float]:
    line = subprocess.run(["./cost", *map(str, words)], check=True, stdout=subprocess.PIPE,
                          text=True, timeout=120).stdout
    return {name: float(value) for name, value in re.findall(r"(\w+)=([\d.]+)", line)}


def middle(found: list[dict[str, float]], name: str) -> float:
    return statistics.median(one[name] for one in found)


def main() -> None:
    small = [run("micro", CORE) for _ in range(ROUNDS)]
    print(f"\nOne empty system call {middle(small, 'getppid'):.0f} ns, one empty entry in a call "
          f"of its own {middle(small, 'nop_alone'):.0f} ns, one of 256 in a call "
          f"{middle(small, 'nop_of_256'):.0f} ns.\n")
    cases: list[tuple[str, list[str], list[object]]] = []
    for clients, messages in ((10_000, 30), (1_000, 300)):
        for size in (200, 1_000, 4_000):
            cases.append(("fan", ["send", "uring", "files"], [clients, size, messages]))
    for clients in (1, 32, 1_000, 5_000):
        cases.append(("ask", ["epoll", "uring"], [clients, 200, 400, 2]))
    for clients in (1, 32, 1_000):
        cases.append(("proxy", ["epoll", "uring"], [clients, 200, 2]))
    print("| | Clients | Bytes | How | Core, us | Wall, us | Thread: user | Thread: system "
          "| Softirq | Steal | Calls | Against the first | Spread |")
    print("|---|---|---|---|---|---|---|---|---|---|---|---|---|", flush=True)
    for what, ways, numbers in cases:
        found: dict[str, list[dict[str, float]]] = {way: [] for way in ways}
        for turn in range(ROUNDS):
            for way in ways if turn % 2 == 0 else reversed(ways):
                found[way].append(run(what, way, *numbers, CORE, CLIENTS))
        # The loop of `fan` never waits, so its time is the core's time.
        cost = "wall" if what == "fan" else "busy"
        base = middle(found[ways[0]], cost)
        for way in ways:
            mine = found[way]
            costs = [one[cost] for one in mine]
            us = {name: middle(mine, name) / 1000 for name in
                  ("busy", "wall", "user", "sys", "softirq", "steal")}
            sizes = "/".join(map(str, numbers[1:-1]))
            print(f"| {what} | {numbers[0]} | {sizes} | {way} | {middle(mine, cost) / 1000:.2f} "
                  f"| {us['wall']:.2f} | {us['user']:.2f} | {us['sys']:.2f} | {us['softirq']:.2f} "
                  f"| {us['steal']:.2f} | {middle(mine, 'calls'):.3f} "
                  f"| {middle(mine, cost) / base:.3f} "
                  f"| {(max(costs) - min(costs)) / middle(mine, cost):.0%} |", flush=True)


if __name__ == "__main__":
    main()
