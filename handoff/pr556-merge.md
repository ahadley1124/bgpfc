# Handoff: PR #556 on today's main

State of 2026-12-29, 02:15 UTC. The session that wrote this has stopped. Nothing was merged into main.

## Goal

1. PR #556 (branch `claude/funny-bell-0p3atv`) merges cleanly with main and keeps its speed.
2. Three builds measured against each other on one machine: main (`823727cc`), #556 before the merge
   work (`7b280801`), and main with #556 merged in (`8cd04711`).
3. See which memory ideas of #556 are worth having on main's new table.
4. The maintainer's words of 29 December, 01:18 UTC: if all three have been tested against each other and
   the merged one looks good, merge it before Wednesday (30 December).

## Done

- `aff2e848`: main `823727cc` merged into the branch. `8cd04711`: "look for a set before making one", ported.
  Both pushed. GitHub says that the PR merges cleanly.
- Taken from main where they conflicted: `attr_set`, `lists`, `numbers`, `pacing`, `pool`, `prefix_map`,
  `profiling`, `sorted` and `store` of `bgpfc-rib`. This branch's 24-octet pool entries were in main already;
  its two routes without a list (`7b280801`) are gone, as main's 16-octet destinations and slabs replace them.
- Kept from the branch, on main's structures: `show memory`, `#[expect]`, `assert_matches!`. In
  `bgpfc-sys/src/memory.rs` main's settings, without the `unsafe` that `mallopt` no longer needs.
- `export.rs` is main's: keeping lists of prefixes in a batch brought nothing measurable.

Still new compared with main: `show memory` and `GET /v1/memory`; the attribute lookup of `8cd04711`; full LTO and
`trim-paths`; `scripts/build.sh --pgo`; `safe fn` and `std::io::pipe` in `bgpfc-sys`; the lint and test cleanups; docs.

## Results

On `8cd04711`: `cargo test --workspace` 2383 passed, 0 failed; clippy with and without `profiling` clean.
`show memory` with two tables of a million counted 68.3 MiB, with allocator overhead; the allocator had 66.6 MiB
live, without it.

Load of a million routes, `bgp_bench` (`--features bgpfcd/profiling`, one neighbor, 4 cores, builds in turn,
medians of 15). The baseline is the merge `aff2e848` with main's `export.rs`. **It is not main itself**: it has
full LTO and `show memory` too.

| | 50,000 sets | 200,000 sets |
|---|---|---|
| baseline | 628 ms | 1135 ms |
| with the attribute half (what `8cd04711` has) | 600 ms | 1035 ms |
| with the export half alone | 673 ms | 1257 ms |
| with both | 600 ms | 1038 ms |

- That the export half alone is slower is probably where the code lies in the binary: with one neighbor it hardly
  runs. So differences of 5 % between builds can be chance. Counts are not: by `scripts/calls.py 50000` the
  attribute half saves 4 allocations for each UPDATE (7 to 3 for one sent again) and 3 to 9 % of the instructions.
- Peak RSS was the same in all: about 62 MB, and 135 MB with a set for each route.
- `convergence` with 3 peers: all within noise, in time and memory.
- The earlier 853 to 799 ms was against 1.2.1, not today's main.

## Stopped before it was done

A run of the long checks on `8cd04711`, stopped in its first step (building `scripts/calls.py`). So **not run on
the merged code**: tests with `--features profiling`, `check-deps.sh`, `cargo doc`, Miri, the fuzz targets, interop.
The last interop run was on `7b280801`: 169 passed, 1 failed (`the_same_babel_does_the_same`, no IPv6 in the kernel).

## Left, in order

1. Those checks: `scripts/check.sh`, `cargo doc --workspace --no-deps`, the fuzz targets, and interop:
   `cargo build -p bgpfcd -p bgpfcctl -p bgpfc-igpd -p interop && cargo test -p interop --no-fail-fast --
   --include-ignored --test-threads=1`, as root, with BIRD 3.4.1, FRR, GoBGP, StayRTR, bgpdump, pmacct and Routinator 0.15.3.
2. The three builds against each other, in turn, several runs: load time and memory, with one neighbor and with
   many (another machine saw the old version of the attribute half about 4 % slower with 20 neighbors and 22.2 million
   routes), and the same routes chosen as main.
3. Memory ideas for main's table: none measured yet. `show memory` says where to look: with two tables of a
   million, destinations 24.5 MiB, attribute index 15.7, routes 15.3, attribute sets 7.5, not counted 36.0.
4. The PR description still tells of the version before the merge. The allocations and instructions in
   `docs/PROFILING.md` ("What one of each thing takes") are of 27 December: `scripts/calls.py` gives new ones.
5. Merge if it looks good, under the maintainer's condition above.
6. Take this file off the branch before that merge, unless it is to be on main.

## To know

- GitHub Actions starts no job: the account is locked for billing. Local checks are the only ones.
- Whether Wednesday's comparison runs the merged build or `823727cc` is for the maintainer to decide. No tag was made.
- Only on the machine of this session, and not needed: the benchmark binaries and logs. All code is pushed.
