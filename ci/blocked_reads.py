#!/usr/bin/env python3
"""Counts the loads of one call that have to wait for earlier stores.

A CPU keeps a store in a buffer until it is in the cache, and hands it on to a later load of the
same bytes. It can do that when one store holds all that the load wants. A load that needs two
stores, or one store and the cache, waits until all of them are in the cache, and that takes some
5 ns.

Nothing in the source shows such a load: a struct is written field by field, and then something
copies it whole. `h1-proto` had them in every head. A benchmark says no more than that a head takes
longer, and the instruction counts say nothing. So this script goes through one call of each case
of `h1-proto/examples/blocked_reads.rs`, instruction by instruction, works out the address of every
access from the registers, and holds what it finds against `LIMITS`:

    cargo build -p h1-proto --release --features memspan --example blocked_reads
    python3 ci/blocked_reads.py target/release/examples/blocked_reads

It names each load, the function it is in, and the stores that it waits for. A struct that comes
back in registers, or that is written where it stays, takes such a load away.

The count is an alarm and no measure. One wait for the address of the head block, which the walk
over the fields hangs on, has cost more than three others together. Before a change is judged by
it, measure the time as well.

x86-64 Linux only, with `objdump`. `--selftest` checks how it reads instructions, anywhere.
"""

import ctypes
import os
import re
import subprocess
import sys

# The most that each case may have. Lower a limit when the count has come down. `short` is a
# head below 64 bytes, which the exact path reads.
LIMITS = {
    "stateless_request": 0,
    # What the stateless parser's own scanner has read comes back through memory.
    "stateless_request short": 7,
    "stateless_response": 0,
    # Four answers of the validation, each a byte, that are tested as one number. Only
    # branches depend on them.
    "connection_request": 1,
    "connection_request short": 1,
    "connection_request_into": 1,
    "connection_request_into short": 1,
    "connection_response": 0,
    # That one, and the state of the body's decoder, which the head's end has just written.
    "connection_items": 4,
}

# A store further back than this many instructions is taken to be in the cache.
WINDOW = 150

# The calls that pass before the one that is counted.
WARM_UP = 5

REGISTERS = (
    "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss "
    "fs_base gs_base ds es fs gs"
).split()

BYTE = {"al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl"}
WORD = {"ax", "bx", "cx", "dx", "si", "di", "bp", "sp"}
SUFFIX = {"b": 1, "w": 2, "l": 4, "q": 8}

# Mnemonics whose memory operand is not as wide as their register.
WIDTHS = {
    32: r"v(broadcast|insert|extract)[fi](64x4|32x8)",
    16: r"v(broadcast|insert|extract)[fi](128|32x4|64x2)",
    8: r"v?(movq|movsd|mov[hl]p[sd]|pinsrq|pextrq)|vpbroadcastq|kmovq",
    4: r"v?(movd|movss|pinsrd|pextrd)|vpbroadcastd|kmovd|movslq",
    2: r"v?(pinsrw|pextrw)|vpbroadcastw|kmovw|mov[zs]w[lq]",
    1: r"v?(pinsrb|pextrb)|vpbroadcastb|kmovb|mov[zs]b[wlq]|set[a-z]+",
}
# These widen what they load, by the ratio of the two letters.
WIDENS = re.compile(r"v?pmov[zs]x([bwd])([wdq])")

# With a memory operand in the last place these only read it.
READ_ONLY = ("cmp", "test", "bt", "ptest", "vptest", "mul", "imul", "div", "idiv")
MOVES = ("mov", "vmov", "kmov", "set", "stos", "pextr", "vpextr", "vextract", "cvt", "vcvt")

MEMORY = re.compile(r"^\*?(?:%[a-z]s:)?(-?(?:0x)?[0-9a-f]+)?\((%\w+)?(?:,(%\w+)(?:,(\d))?)?\)")


class Unreadable(Exception):
    """An instruction whose memory operand has no known width."""


def register_width(name):
    if name.startswith(("xmm", "ymm", "zmm")):
        return {"x": 16, "y": 32, "z": 64}[name[0]]
    if name in BYTE or re.fullmatch(r"r\d+b", name):
        return 1
    if name in WORD or re.fullmatch(r"r\d+w", name):
        return 2
    if name.startswith("e") or re.fullmatch(r"r\d+d", name):
        return 4
    if name.startswith("k"):
        return None
    return 8


def operands(text):
    """Splits at the commas that stand in no parentheses."""
    parts, depth, part = [], 0, ""
    for c in text:
        depth += (c == "(") - (c == ")")
        if c == "," and depth == 0:
            parts.append(part.strip())
            part = ""
        else:
            part += c
    if part.strip():
        parts.append(part.strip())
    return parts


def memory_width(op, others, instruction):
    for width, pattern in WIDTHS.items():
        if re.fullmatch(pattern, op):
            return width
    widths = [w for w in map(register_width, others) if w]
    if widths and (widens := WIDENS.fullmatch(op)):
        return max(widths) >> "bwdq".index(widens[2]) - "bwdq".index(widens[1])
    if widths:
        return max(widths)
    if op[-1] in SUFFIX:
        return SUFFIX[op[-1]]
    raise Unreadable(instruction)


def accesses(instruction, registers):
    """The loads and stores of an instruction in AT&T syntax, as (kind, address, width)."""
    op, _, rest = instruction.partition(" ")
    while op in ("rep", "repz", "repnz", "lock", "bnd", "notrack", "data16", "cs", "ds"):
        op, _, rest = rest.strip().partition(" ")
    rsp = registers["rsp"]
    if op.startswith("push"):
        return [("store", rsp - 8, 8)]
    if op.startswith(("pop", "ret")) and not op.startswith("popcnt"):
        return [("load", rsp, 8)]
    found = [("store", rsp - 8, 8)] if op.startswith("call") else []
    if op.startswith(("lea", "nop", "prefetch", "endbr")):
        return found
    parts = operands(rest)
    for i, part in enumerate(parts):
        operand = MEMORY.match(part)
        # What stands beside the instructions is constant.
        if not operand or "%rip" in part:
            continue
        displacement, base, index, scale = operand.groups()
        address = int(displacement, 16) if displacement else 0
        address += registers[base[1:]] if base else 0
        address += registers[index[1:]] * int(scale or 1) if index else 0
        address &= (1 << 64) - 1
        others = [p[1:].split("{")[0] for j, p in enumerate(parts) if j != i and p.startswith("%")]
        is_jump = op.startswith(("call", "jmp"))
        width = 8 if is_jump else memory_width(op, others, instruction)
        is_last = i == len(parts) - 1 and not is_jump
        if is_last and op.startswith(MOVES):
            found.append(("store", address, width))
        else:
            found.append(("load", address, width))
            if is_last and not op.startswith(READ_ONLY) and not op.startswith("v"):
                found.append(("store", address, width))
    return found


def blocked(steps):
    """The loads among `steps`, pairs of an instruction and its registers, that wait.

    Yields the step, the width of the load and the steps of the stores it needs, with None for the
    cache.
    """
    last_store = {}
    for n, (instruction, registers) in enumerate(steps):
        for kind, address, width in accesses(instruction, registers):
            span = range(address, address + width)
            if kind == "store":
                last_store.update(dict.fromkeys(span, n))
                continue
            sources = {last_store.get(at) for at in span}
            sources = {s if s is not None and n - s <= WINDOW else None for s in sources}
            if len(sources) > 1:
                yield n, width, sources


class Process:
    """A program that stops after each instruction."""

    TRACEME, PEEK, POKE, CONT, STEP, GETREGS, SETREGS = 0, 1, 4, 7, 9, 12, 13

    def __init__(self, argv):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
        self.libc.ptrace.restype = ctypes.c_long
        self.buffer = (ctypes.c_ulonglong * len(REGISTERS))()
        self.pid = os.fork()
        if self.pid == 0:
            self.libc.ptrace(self.TRACEME, 0, None, None)
            os.execv(argv[0], argv)
        self.wait()

    def wait(self):
        _, status = os.waitpid(self.pid, 0)
        if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != 5:
            sys.exit(f"blocked_reads: the program ended or crashed, wait status {status:#x}")

    def ask(self, request, address=None, data=None):
        ctypes.set_errno(0)
        answer = self.libc.ptrace(request, self.pid, address, data)
        if answer == -1 and ctypes.get_errno():
            sys.exit(f"blocked_reads: ptrace: {os.strerror(ctypes.get_errno())}")
        return answer

    def registers(self):
        self.ask(self.GETREGS, None, ctypes.cast(self.buffer, ctypes.c_void_p))
        return dict(zip(REGISTERS, self.buffer))

    def resume(self, request):
        self.ask(request)
        self.wait()

    def run_to(self, address):
        """Runs until `address`, which is where it then stands."""
        word = self.ask(self.PEEK, address) & ((1 << 64) - 1)
        self.ask(self.POKE, address, word & ~0xFF | 0xCC)
        self.resume(self.CONT)
        self.ask(self.POKE, address, word)
        self.registers()
        self.buffer[REGISTERS.index("rip")] = address
        self.ask(self.SETREGS, None, ctypes.cast(self.buffer, ctypes.c_void_p))

    def bases(self):
        """Where each file that has code in this process begins."""
        found = {}
        with open(f"/proc/{self.pid}/maps") as maps:
            for line in maps:
                span, _, offset, _, _, *path = line.split(maxsplit=5)
                if path and path[0].startswith("/") and int(offset, 16) == 0:
                    found.setdefault(path[0].strip(), int(span.split("-")[0], 16))
        return found

    def end(self):
        os.kill(self.pid, 9)
        os.waitpid(self.pid, 0)


def disassembly(path):
    """The instructions of a file by address, each with its function, and the functions' entries."""
    dump = ["objdump", "-d", "-C", "--no-show-raw-insn", path]
    text = subprocess.run(dump, capture_output=True, text=True, check=True).stdout
    code, entries, function = {}, {}, ""
    for line in text.splitlines():
        if at := re.match(r"^([0-9a-f]+) <(.*)>:$", line):
            function = at[2]
            entries[function] = int(at[1], 16)
        elif at := re.match(r"^ *([0-9a-f]+):\t(.*)$", line):
            code[int(at[1], 16)] = (" ".join(at[2].split("#")[0].split()), function)
    return code, entries


def one_call(program, case, files):
    """Every step of one call of `case`: its instruction, function and registers."""
    program = os.path.realpath(program)
    if program not in files:
        files[program] = disassembly(program)
    function = f"blocked_reads::{case.split()[0]}"
    entry = files[program][1].get(function)
    if entry is None:
        sys.exit(f"blocked_reads: {program} has no function {function}")
    process = Process([program, *case.split()])
    entry += process.bases()[program]
    for _ in range(WARM_UP):
        process.run_to(entry)
        process.resume(process.STEP)
    process.run_to(entry)
    steps = [process.registers()]
    caller = steps[0]["rsp"] + 8
    while steps[-1]["rsp"] < caller:
        process.resume(process.STEP)
        steps.append(process.registers())
    steps.pop()
    bases = sorted(((base, path) for path, base in process.bases().items()), reverse=True)
    process.end()

    out = []
    for registers in steps:
        base, path = next((b, p) for b, p in bases if b <= registers["rip"])
        if path not in files:
            files[path] = disassembly(path)
        step = files[path][0].get(registers["rip"] - base)
        if step is None:
            sys.exit(f"blocked_reads: no instruction known at {registers['rip']:#x}, in {path}")
        out.append((*step, registers))
    return out


def check(program):
    files, failed = {}, False
    for case, limit in [("canary", None), *LIMITS.items()]:
        steps = one_call(program, case, files)
        found = list(blocked([(instruction, registers) for instruction, _, registers in steps]))
        if case == "canary":
            if not found:
                sys.exit("::error::blocked_reads: the canary's load waits, and was not found")
            continue
        print(f"{case}: {len(steps)} instructions, {len(found)} loads wait, {limit} may")
        for n, width, sources in found:
            instruction, function, _ = steps[n]
            print(f"  {function[:90]}: {instruction}, {width} bytes from")
            for source in sorted((s for s in sources if s is not None), reverse=True):
                print(f"    {n - source:4} instructions before: {steps[source][0]}")
            if None in sources:
                print("    the cache")
        if len(found) > limit:
            print(f"::error::blocked_reads: {len(found)} loads wait in {case}, {limit} may")
            failed = True
    sys.exit(failed)


def selftest():
    registers = dict.fromkeys(REGISTERS, 0) | {"rsp": 0x1000, "rax": 0x2000, "rcx": 3}
    for instruction, expected in {
        "mov %rdx,0x8(%rax)": [("store", 0x2008, 8)],
        "mov %ecx,-0x4(%rsp)": [("store", 0xFFC, 4)],
        "mov %r8w,(%rax,%rcx,2)": [("store", 0x2006, 2)],
        "mov 0x10(%rax),%r9b": [("load", 0x2010, 1)],
        "movq $0x0,(%rax)": [("store", 0x2000, 8)],
        "movzwl 0x2(%rax),%edx": [("load", 0x2002, 2)],
        "movslq (%rax,%rcx,4),%rcx": [("load", 0x200C, 4)],
        "movups 0x10(%rax),%xmm0": [("load", 0x2010, 16)],
        "vmovdqu64 %zmm1,(%rax)": [("store", 0x2000, 64)],
        "vpcmpeqb (%rax),%ymm0,%ymm1": [("load", 0x2000, 32)],
        "vinserti128 $0x1,(%rax),%ymm0,%ymm1": [("load", 0x2000, 16)],
        "kmovq (%rax),%k1": [("load", 0x2000, 8)],
        "vmovd (%rax),%xmm0": [("load", 0x2000, 4)],
        "vpmovzxbw (%rax),%zmm0": [("load", 0x2000, 32)],
        "vpmovzxbd 0x10(%rax),%ymm1": [("load", 0x2010, 8)],
        "addq $0x1,(%rax)": [("load", 0x2000, 8), ("store", 0x2000, 8)],
        "cmpb $0x2,0x1c(%rax)": [("load", 0x201C, 1)],
        "sete 0x1(%rax)": [("store", 0x2001, 1)],
        "rep stos %al,%es:(%rdi)": [("store", 0, 1)],
        "push %rbp": [("store", 0xFF8, 8)],
        "ret": [("load", 0x1000, 8)],
        "call *0x18(%rax)": [("store", 0xFF8, 8), ("load", 0x2018, 8)],
        "lea 0x8(%rax),%rdx": [],
        "mov 0x546e6(%rip),%rax": [],
        "popcnt %rax,%rcx": [],
    }.items():
        found = accesses(instruction, registers)
        assert found == expected, f"{instruction}: {found}, not {expected}"
    halves = ["mov %rdx,(%rax)", "mov %rdx,0x8(%rax)"]
    for steps, expected in [
        ([*halves, "movups (%rax),%xmm0"], [(2, 16, {0, 1})]),
        ([halves[0], "movups (%rax),%xmm0"], [(1, 16, {0, None})]),
        ([*halves, "mov 0x8(%rax),%rdx"], []),
        (["movups %xmm0,(%rax)", "mov 0x4(%rax),%edx"], []),
        # The first store has left the window, then both.
        ([*halves, *["nop"] * (WINDOW - 1), "movups (%rax),%xmm0"], [(WINDOW + 1, 16, {1, None})]),
        ([*halves, *["nop"] * WINDOW, "movups (%rax),%xmm0"], []),
    ]:
        found = list(blocked([(step, registers) for step in steps]))
        assert found == expected, f"{steps[:3]}: {found}, not {expected}"
    print("blocked_reads: the self-test passes")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    elif len(sys.argv) == 2:
        check(sys.argv[1])
    else:
        sys.exit(__doc__)
