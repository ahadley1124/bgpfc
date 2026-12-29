# Handoff: the long tests of main with PR #556

State of 2026-12-29, 02:50 UTC. The session that wrote this has stopped, as the maintainer asked. **The two long tests
themselves have not begun.** What is ready: the code to test, the test program, the table, and a pass on a small table.

## Goal

1. A full comparison with BIRD 2.20.1, and part of it with 3.4.1: about 40 neighbors and 13 million public routes, without
   filters, then with real filters and RPKI. Load, three neighbors lost and back, filter reload, RPKI changes, memory.
   Every route and best path has to match BIRD's, apart from the differences written down in COMPLIANCE.md.
2. Then 12 hours with neighbors going down and coming back, filter reloads and RPKI cache restarts, and the routes checked
   against BIRD at the end. **It has to start by 06:00 UTC on Wednesday, 30 December** (1 AM New York).

`823727c` beside it where time allows, to show whether the merged build is slower or bigger. Report a real fault at once, and
do not start the 12 hours on a build that has one. If #556 is not ready by 19:00 UTC on Tuesday, say so. No private test
data in the repository, no tag, and do not merge #556 from here. End with a short summary and the exact commit tested.

## What to test

Branch `claude/funny-bell-0p3atv`, code of **`8cd04711`** (its tip `c2efce86` adds a note alone). It holds main `823727c`,
merges cleanly and passed `cargo test --workspace` (2383). Its other checks were not run on the merged code; see
`handoff/pr556-merge.md` there. If main gets something else than that code, test that instead.

## Results so far

A **small table only** (11 sessions, 986,151 routes, 4 receivers), with filters and RPKI (1,053,192 real ROAs), one run each:

| Compared with BIRD 2.20.1 | What receivers were sent | Tables: every route, and which is best |
|---|---|---|
| merged build, `8cd04711` | the same in all 7 states | the same in 3 states (load, loss, return); 4 not compared |
| main, `823727c` | same sums after load, loss, return; others not looked at | not compared |
| BIRD 3.4.1 | the same in 3 states; differs after the first reload | not compared |

The 7 states: load, three lost, three back, filter B, ROAs Y, filter A, ROAs X.

- **BIRD 3.4.1 goes wrong after a filter reload**: 552 records of the receivers after the first, 990 after the second. In the one network
  looked at it keeps a path of 7 ASes over one of 4 at the same local preference. BIRD 2.20.1 and bgpfcd take
  the short one. `vm-tests/results/002-same-routes-as-bird.md` saw the same kind of thing. So take 2.20.1 as the reference.
- `malformed update ... Malformed AS_PATH` in bgpfcd's log (4 a load here) are routes with an AS_SET (RFC 9774). BIRD drops them too.
- No session was lost by itself, and there was no fault, in the finished runs of the merged build and of BIRD.
- Times and memory of these runs are not measurements: one run each, and builds ran beside some.

## The test program

`handoff/pr556-long-tests/`: Go, standard library only, written for this. It plays all neighbors, writes one file in BIRD's
language for all daemons, times the events, and writes and compares the routes. The paths in it are `/root/lt`.

- `lt run KIND BIN plain|filter DATA OUT snaps|no`: one run with its events. KIND is `bird2`, `bird3` or `bgpfcd`; BIN has to be
  named `bird` (for bgpfcd a link). `LT_FAST=1` leaves out the 60 s before memory is read, `LT_PART=1` the reloads.
- `lt cmp A B [N]`: compares two `.wire` files (what receivers have) or `.table` files (`show route all`).
- `lt soak KIND BIN DATA OUT HOURS REFS`: the 12 hours. **Never run yet.** REFS has a line for each state (`AX`, `BX`, `BY`, `AY`):
  the name, a space, and what follows `receivers ` in the SNAP lines `7-AX`, `4-BX`, `5-BY`, `6-AY` of BIRD 2.20.1's run on the
  whole table. It compares after every event, and writes `final-AX` to compare with BIRD's `7-AX`.
- `net.sh` makes the two network namespaces, `q.sh` runs one test at a time, `full.sh` is the whole of part 1, never run yet.

What it does by itself: ROA changes are timed from the change of the file, so up to about 10 s of them are StayRTR reading it.
It leaves out of the comparison the order of communities, the Partial bit, and the metric beside the preference. BIRD 3.4.1 has no
`import table` with filters, as its memory would probably not fit in 15 GB; it asks the neighbors again instead.

## To set it up again

Everything is under `/root/lt` on that machine (4 cores, 15 GB, no IPv6 in the kernel, so IPv6 routes go over IPv4 sessions).
Elsewhere, as root, with Go, Rust, `flex`, `bison`, `libreadline-dev`, `iproute2` and `lbzip2`:

```
mkdir -p /root/lt/{dl/mrt,data,runs,log,bin/pr,bin/main}; cp -r handoff/pr556-long-tests/* /root/lt/
cd /root/lt/bench && go build -o ../lt . && GOBIN=/root/lt go install github.com/bgp/stayrtr/cmd/stayrtr@latest   # was v0.6.4
```

- BIRD: `https://bird.nic.cz/download/bird-{2.20.1,3.4.1}.tar.gz`, `./configure --prefix=/opt/bird-VERSION`, `make install`. SHA-256
  `553dca02...` and `7f56164e...`.
- bgpfcd: `CARGO_TARGET_DIR=/root/lt/t-main scripts/build.sh --locked` in a worktree of `823727c`, the same with `t-pr` for the merged
  code; then `ln -s /root/lt/t-pr/release/bgpfcd bin/pr/bird`, and so for `main`.
- Table: `https://archive.routeviews.org/route-views.linx/bgpdata/2026.12/RIBS/rib.20261229.0000.bz2` as `dl/mrt/linx.bz2`, SHA-256 `e27cfac6...`.
- ROAs: `https://console.rpki-client.org/vrps.csv` as `dl/mrt/vrps.csv` (`2922b989...`). It changes all the time; any copy will do if every
  daemon gets the same. The network has to allow that host; the environment `bgpfc` does since today.

```
./lt prep dl/mrt/linx.bz2 data/t40 v4:3 v4:32 v4:41 v4:13 v4:29 v4:39 v4:61 v4:12 v4:18 v4:36 v4:56 v4:37 v4:38 v4:16 v4:9 \
  v6:102 v6:104 v6:85 v6:78 v6:120 v6:77 v6:68 v6:88 v6:79 v6:99 v4:22 v4:33 v4:64 v4:54 v4:47 \
  v6:124 v6:95 v4:46 v4:53 v6:74 v4:7 v6:67 v6:105 v4:65 v4:40
./lt prep dl/mrt/linx.bz2 data/small v4:37 v4:38 v4:16 v6:88 v6:89 v6:99 v4:22 v4:33 v4:64 v6:124 v6:95
./lt vrps dl/mrt/vrps.csv data/t40 data/vrps-X.json data/vrps-Y.json     # Y differs by 5251 gone and 5251 new
sh net.sh
```

`data/t40` is the whole table: 40 sessions, 13,333,810 routes, 1,455,204 networks.

## Left, in order

1. `lt soak` for a few minutes on `data/small`, since it has never run.
2. `setsid nohup ./full.sh &`. Compare each `p-*` and `f-*` run with that of BIRD 2.20.1, `.wire` and `.table`, state by state.
   It ends with two more rounds of main and the merged build in turns, for times and memory.
3. The 12 hours on the merged build, then `lt cmp` of `final-AX` with BIRD's `7-AX`.

## To know

- **The machine restarted between 01:38 and 02:28 UTC**, while the session waited and nothing ran. That would end a run of 12 hours: keep
  something running or the session awake, or use a machine that stays. After a restart remove the namespaces and run `net.sh` again.
- Only one run at a time: they share addresses and ports. `q.sh` sees to it.

## Stopped

A run of BIRD 3.4.1 on the small table, of no further use. No timer and no scheduled task was set. Only on that machine, and not needed:
the builds, the downloads and the outputs of the small runs. No open questions but whether `8cd04711` is what goes to main.
