#!/usr/bin/env python3
"""What one of each thing that the RIB does takes: instructions, calls and allocations, counted by
valgrind (callgrind), with tables of several sizes. What is O(1) takes as many in each.

    scripts/calls.py [ROUTES...]        50000 200000 800000 without any
"""

import json
import os
import re
import subprocess as sp
import sys
import tempfile
from pathlib import Path

ALLOCATING = re.compile(r"\b(malloc|calloc|realloc|posix_memalign|aligned_alloc)\b")
ROOT = Path(__file__).resolve().parent.parent


def built():
    """The bench of `crates/bgpfc-rib/benches/calls.rs`."""
    asked = "cargo bench -q -p bgpfc-rib --bench calls --no-run --message-format=json"
    out = sp.run(asked.split(), cwd=ROOT, check=True, stdout=sp.PIPE, text=True).stdout
    made = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    found = [m["executable"] for m in made if m.get("target", {}).get("name") == "calls"]
    return [f for f in found if f][-1]


def read(path):
    """The instructions, calls and allocations of one dump."""
    instructions = calls = allocations = 0
    names, callee = {}, ""
    for line in path.read_text().splitlines():
        if line.startswith("cfn="):
            number, _, name = line[4:].partition(" ")
            callee = names.setdefault(number, name) if name else names.get(number, number)
        elif line.startswith("fn="):
            number, _, name = line[3:].partition(" ")
            if name:
                names[number] = name
        elif line.startswith("calls="):
            n = int(line[6:].split()[0])
            calls += n
            allocations += n if ALLOCATING.search(callee) else 0
        elif line.startswith("totals:"):
            instructions = int(line.split()[1])
    return instructions, calls, allocations


def count(bench, routes, where):
    """What each thing takes, by its name."""
    out = where / str(routes)
    asked = ["valgrind", "-q", "--tool=callgrind", "--instr-atstart=no", f"--callgrind-out-file={out}"]
    env = {**os.environ, "BGPFC_BENCH_ROUTES": str(routes)}
    run = sp.Popen([*asked, bench], env=env, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.DEVNULL, text=True)

    def tell(*words):
        sp.run(["callgrind_control", *words, str(run.pid)], check=True, stdout=sp.DEVNULL, stderr=sp.DEVNULL)

    found, before = {}, None
    for line in run.stdout:
        what, _, times = line.strip().partition(": ")
        if before is None:
            # The table is there: it was made without counting, which is quicker.
            tell("-i", "on")
        else:
            tell("-d")
            dump = max(where.glob(f"{routes}.*"), key=lambda p: int(p.suffix[1:]))
            found[before[0]] = [n / before[1] for n in read(dump)]
        before = what, int(times)
        tell("-z")
        run.stdin.write("\n")
        run.stdin.flush()
    run.wait()
    return found


def main():
    sizes = [int(a) for a in sys.argv[1:]] or [50_000, 200_000, 800_000]
    bench = built()
    with tempfile.TemporaryDirectory() as where:
        found = {n: count(bench, n, Path(where)) for n in sizes}
    wide = 11 * len(sizes)
    print(f"{'':24}{'instructions':>{wide}}{'calls':>{wide}}{'allocations':>{wide}}")
    print(f"{'destinations':24}" + "".join(f"{n:>11}" for n in sizes) * 3)
    for what in found[sizes[0]]:
        row = "".join(f"{found[n][what][k]:>11.1f}" for k in range(3) for n in sizes)
        print(f"{what:24}{row}")


main()
