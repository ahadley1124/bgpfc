# Handoff: the cloud session that builds and checks Wednesday's version

Written 2026-12-29, 01:35 UTC, for a new session that has none of the conversation. Times are UTC; New York is five hours
behind. This repository is public: this file leaves out what may not be public, and says where to get it ("Only on that machine").

## The goal

Built already: every step of the roadmap in `AGENTS.md`. Since then the work is to be better than BIRD at the same setup:
the same routes first, then load time, time to recover from a lost neighbor, reload time and memory, with work for each route
in O(1). bgpfc reads BIRD's configuration and answers BIRD's commands as BIRD 3.4.1 does. It is compared with BIRD 2.20.1
and 3.4.1. Where BIRD breaks a MUST of an RFC, the RFC wins; everywhere else bgpfc does as BIRD does.

**Wednesday's version** is main, `823727c`: the code of `14ddae8` (PR 558 on PR 557), with the same tree. The fallback is
`77463f0` (branch `checks-6`). The code freezes Wednesday, 2026-12-30, 18:00.

The maintainer's rules for these tests: no code change, tag or release because of them. If a real fault turns up, say so
at once and do not start the 12-hour run until the maintainer has decided. Each report opens with whether anything found is
a reason not to use the version.

## Done

* `77463f0`: the whole comparison with BIRD, and a run of 12.03 hours with 2,188 rounds: 1,363 neighbors lost and back,
  488 reloads of all filters, 235 restarts of the RPKI cache, no trouble. Mean memory of each quarter 803, 819, 819 and
  823 MB, the peak 998 MB. At the end all 919,394 networks were as BIRD has them.
* PR 557 on the desktop: `vm-tests/results/012-desktop.md` and `013-desktop-pr557.md`. No reason against it.
* `14ddae8`: built, and the first part of the comparison is done, with all routes as BIRD's. PR 558 reports 2,377 tests
  passed. Not run on it so far: interop, Miri, fuzzing.

## Running now, in the cloud container of the old session

The comparison of `14ddae8` with BIRD, since 01:05 on 2026-12-29, expected to end between 09:00 and 10:00. It runs 13
parts, each with bgpfcd and BIRD in turn, then compares the routes. **It ends with that container.** If the old session is not kept, start again from the
beginning; do not count parts of it that nobody reported.

| part | what |
|---|---|
| small | everything once, with filters and RPKI, three neighbors lost during a listing: done, routes the same |
| keep | with filters and RPKI, and BIRD with `import table on`: 3 runs |
| plain, real | without and with filters and RPKI: 5 runs each |
| mem5, mem10, mem20 | memory with 5, 10 and 20 neighbors: 5 runs each |
| one | one full table: 5 runs |
| kernel | routes installed in the kernel: 5 runs |
| dropin | bgpfcd in BIRD's place, with BIRD's file and `birdc`: 2 runs |
| public | public RouteViews tables: 5 runs |
| bird3, own | BIRD 3.4.1; an export policy for each neighbor: 2 runs each |

Known and expected:

* 2 differences in `mem10`, both the attribute with code 39 that names another next hop, which RFC 10093 §2.3 has a speaker
  discard and BIRD passes on. Any other difference is to be explained, and counts as our fault until it is.
* `real` is compared with BIRD of `keep`: without `import table`, BIRD does not follow later RPKI changes.

The figures of `77463f0` to hold the new ones against, on 4 cores with a private table (totals and times only):

| | bgpfcd | BIRD 2.20.1 |
|---|---|---|
| keep: load / reload / memory | 21.9 s / 12.0 s / 509 MB | 207.8 s / 486.4 s / 3,758 MB |
| plain: load / three neighbors lost / back / memory | 16.6 s / 0.6 s / 4.4 s / 502 MB | 129.8 s / 30.6 s / 35.2 s / 1,691 MB |
| real: load | 18.7 s | 150.3 s |
| memory with 5 / 10 / 20 neighbors | 226 / 380 / 483 MB | 635 / 1,221 / 1,598 MB |
| kernel: load | 21.0 s | 177.9 s |
| public: load / memory | 24.2 s / 816 MB | 140.9 s / 2,703 MB |
| own: load / processor time | 73.3 s / 235 s | 155.6 s / 155 s |

## Left, in order

1. Look at every route check and at the times of the comparison. A real fault: stop and ask the maintainer.
2. Interop on `823727c`, best routes against BIRD and FRR first (`matrix`, `bird`), because PR 558 changed route selection.
3. The 12-hour run of `823727c`, then its routes against a BIRD that has just loaded the same tables. **Start it by 06:00 on
   2026-12-30**; right after 1 and 2 is better. Nothing else runs beside it.
4. After a clean run, the kit for the maintainer's own comparison: the program, the test program, no table of routes.
5. On the desktop: the 4, 2 and 1 thread times again, since another program disturbed them (`013`). Look first at three
   neighbors lost with one thread: 6.34 s with PR 557, 5.20 s with `checks-6`.
6. After the comparison, on a branch from the latest main: the fault in `NextHop::encode` below; the private notes; the time
   that "number of routes" and lists of all neighbors take; load with an export policy for each neighbor.

## How to run things

* Build: `scripts/build.sh`, Rust 1.101.0. The gates: `scripts/check.sh` (`AGENTS.md` §5).
* Interop needs root, `ip`, FRR and BIRD: `cargo build -p bgpfcd -p bgpfcctl -p bgpfc-igpd`, then
  `cargo test -p interop --test matrix -- --include-ignored --test-threads=2`, and likewise `bird` and the others.
  `docs/lab.md` says what the kernel must have.
* The comparison with BIRD, from the directory of the test program (`bet.py`, in the private bundle; its README has the rest):

  ```sh
  D="bgpfc=bin/bgpfc/bgpfcd bird=bin/bird2/bird"; R="--real --vrps VRPS --late 60"
  python3 bet.py --rest 20 --data TABLES $R --keep --runs 3 --tests A,M,F,G --out out/keep $D
  python3 bet.py --rest 20 --data TABLES --runs 5 --tests A,M,C,D,E,H --out out/plain $D
  python3 -I same.py out/plain/bgpfc-1 out/plain/bird-1     # ALL THE SAME, or how many differ
  ```

  `t6.sh` of the bundle has all 13 parts with their options.
* The 12-hour run, and its check:

  ```sh
  python3 -u bet.py --data TABLES --real --vrps VRPS --tests A,L --hours 12 --seed 28 --runs 1 --out out/soak13 bgpfc=bin/bgpfc/bgpfcd
  python3 -I same.py out/soak13/bgpfc-1 out/small/bird-1
  ```

* Settings: no `GLIBC_TUNABLES` in any of these runs. The systemd unit sets them for less memory (README, "Memory"), so a run by
  hand uses more than the service does. One measured run at a time, no build beside it, and bgpfcd and BIRD in turn.

## Known faults and open questions

* `NextHop::encode` (`crates/bgpfc-wire/src/mp.rs`) clears the second group of an IPv6 next hop in `fe80:N::/64` with N not 0,
  taking it for an interface of this process. In every version; found by the fuzz target `attributes`. Still to be fixed.
* Nine interop tests fail on the desktop with PR 557, and with the versions before it (`013`), most for reasons of that machine.
  Nobody has traced `links_without_a_network` and `pmbmpd_follows_the_sessions_and_the_routes`.
* "peer queue full, dropping connection" and, at a stop, "peer thread gone" in the log are harmless.
* GitHub Actions does not run (billing), so its failures say nothing. This session could not push tags or releases (403).
* Open issues #160, #161, #169 and #268 wait for the maintainer.

## Branches

* `main` `823727c`; `checks-6` `77463f0`; `claude/empty-path-med` `14ddae8`; `vm-tests`, never merged: requests and results.
* `claude/nifty-franklin-dr2adp`, the branch of this session, is merged. New work starts from the latest main.
* No finished code is unpushed. The local branches of the container are old steps of work that is on main.

## Only on that machine

* The test program with its scripts, and notes that are not public. The maintainer is given them as an archive, and has to hand
  it to the new session. They must not go into this repository.
* The tables of routes, private and public, and the RPKI records. The maintainer has the private ones. They must never be
  committed, uploaded or announced, and no single route or neighbor of them goes into a report.
* The builds of `77463f0` and `14ddae8`, the logs, and all results of the comparison that this file does not have.
