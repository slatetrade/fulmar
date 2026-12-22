#!/usr/bin/env python3
"""Cut a disassembly to the entries of the index-first prototype, and count what matters in them.

    objdump -d --demangle --no-show-raw-insn BINARY | python3 ci/h1_index_code.py > code.txt

On x86-64 the prototype's code is in `memspan`'s `enter_avx512` and `enter_avx2`, with the prototype's
type in the name. On aarch64 that region is inlined, and the prototype's public functions hold it. The
variant is in the name as well.
Stops with status 1 when an entry is missing, or when a bit count in it is done in software.
"""

import collections
import re
import sys

HEADER = re.compile(r"^[0-9a-f]+ <(.*)>:$")
BIT_COUNTS = {"x86": ("tzcnt", "blsr", "popcnt", "vpcompressb"), "arm": ("clz", "cnt", "rbit")}
SOFTWARE = ("bsf", "bsr")


def functions(lines):
    name, body = None, []
    for line in lines:
        line = line.rstrip("\n")
        found = HEADER.match(line)
        if found:
            if name is not None:
                yield name, body
            name, body = found.group(1), []
        elif name is not None and line.strip():
            body.append(line)
    if name is not None:
        yield name, body


def instruction(line):
    """The mnemonic and its operands, without the address and any comment."""
    text = line.split(":", 1)[-1].split("#")[0].split("//")[0].split(";")[0].strip()
    parts = text.split(None, 1)
    if parts and parts[0] in ("notrack", "bnd", "rep", "lock", "cs", "data16"):
        parts = parts[1].split(None, 1) if len(parts) > 1 else []
    return (parts + ["", ""])[:2]


def main():
    entries = []
    for name, body in functions(sys.stdin):
        if "bench_h1_index" not in name or "closure" in name:
            continue
        if "enter_avx" in name:
            entries.append(("x86", name, body))
        elif re.search(r"::(parse_request|parse_response|[a-z]+_only)(::<.*>)?$", name) and "enter_" not in name:
            entries.append(("arm", name, body))
    kinds = {kind for kind, _, _ in entries}
    if "x86" in kinds:
        entries = [entry for entry in entries if entry[0] == "x86"]

    wrong = [] if entries else ["no entry of the prototype was found"]
    print(f"{len(entries)} entries of the prototype")
    for kind, name, body in entries:
        counts = collections.Counter(instruction(line)[0] for line in body)
        calls = collections.Counter(
            instruction(line)[1] for line in body if instruction(line)[0] in ("call", "bl", "callq")
        )
        print(f"\n{name}")
        print(f"  {len(body)} instructions; " + ", ".join(f"{op} {counts[op]}" for op in BIT_COUNTS[kind] + ("shld", "shrd", "extr")))
        for target, times in calls.most_common():
            print(f"  calls {target}" + (f", {times} times" if times > 1 else ""))
        if kind == "x86" and any(counts[op] for op in SOFTWARE):
            wrong.append(f"a bit count in software in {name}")
        if kind == "x86" and "ParseRequest" in name:
            if not (counts["tzcnt"] and counts["popcnt"] and (counts["blsr"] or counts["vpcompressb"])):
                wrong.append(f"no tzcnt, no popcnt, or neither blsr nor vpcompressb in {name}")
    for kind, name, body in entries:
        print(f"\n\n==== {name}")
        print("\n".join(body))
    for what in wrong:
        print(f"::error::{what}", file=sys.stderr)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
