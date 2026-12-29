# PR 557 (`d897bc5a`, the code of main at `dc938e9a`): the rest of the checks, from the desktop

2026-12-28, Rust 1.101.0, BIRD 3.4.1 and 2.20.1, the Fortaleza table of 2026-12-27 22:00 for the timings. No code was changed. The 12-thread comparison is in `012-desktop.md`.

**Nothing found is a reason not to use PR 557.** The 4, 2 and 1 thread *times* were disturbed and are to be run again.

## Checks

* fmt, clippy, `check-deps.sh`: pass.
* Workspace tests: 2,375 passed, 1 failed, 186 ignored; with `--features profiling` 2,391, 1 and 188. The one failure, `a_restricted_socket` (port 179), passes with the permission to take that port.
* Interop, with BIRD 3.4.1, FRR tests included, `bgpfc-igpd` beside `bgpfcd`: 161 passed, 9 failed. None fails with PR 557 only: each also fails with v1.2.1 and `checks-6`.
  * No SEG6 in this kernel: `ipv6_over_srv6`, `a_vpn_over_srv6_with_frr` (the second hangs the run of the whole file).
  * This test machine: `check_and_capabilities_stop_a_start_that_cannot_join` (`unshare` in the chroot), `the_real_routinator_is_started_wired_and_validates` (a path in the chroot), `a_topology_is_handed_on_as_it_came` (gobgp panics), `the_kernel_filters_what_the_rules_say` (taken to be the missing `nft`).
  * Not traced: `links_without_a_network`, `pmbmpd_follows_the_sessions_and_the_routes`.
  * Intermittent with all three builds: `a_neighbor_that_starts_again`.
* `bird.rs` with 2.20.1: 14 of 14 pass.
* Fuzz, 20 minutes each: `table` 506,550 runs and `update` 21,469,441 runs, no finding; `attributes`, run on past crashes, 14 crashes, all of the one cause below.
* Miri: pass.

## The two known failures

* `attributes`: `NextHop::encode` passes the first address through `scope::raw_v6`, which clears the second group of any `fe80:N:0:0::/64` with `N` not 0, taking it for a scope of this process. An address that a peer sent so is decoded as it is and so is changed on the way out. All 14 crashes differ in that group alone.
* "number of routes": the test program expects the number of networks sent to its first receiver, 1,114,523. `bgpfcd` answers with all networks in the table, 1,114,596. The 73 others have `NO_EXPORT` on their best route and are not sent. The expectation of the test is wrong, not the answer.

## Commands, 12 threads

| test | | v121 | checks6 | pr557 |
|---|---|---|---|---|
| A | load of everything | 13.71 s (12.87 s to 18.05 s) | 14.97 s (13.13 s to 17.04 s) | 12.62 s (11.90 s to 14.58 s) |
| H-net | command: one net | 2.4 ms (2.2 ms to 2.8 ms) | 2.3 ms (2.2 ms to 2.4 ms) | 2.2 ms (2.1 ms to 2.8 ms) |
| H-peer | command: one peer | 2.2 ms (2.1 ms to 2.4 ms) | 2.1 ms (2.0 ms to 2.3 ms) | 2.1 ms (1.9 ms to 2.2 ms) |
| H-peers | command: all peers | 2.8 ms (2.5 ms to 2.8 ms) | 2.5 ms (2.5 ms to 2.6 ms) | 2.3 ms (2.2 ms to 2.6 ms) |
| H-count | command: number of routes | **FAILED** (6 of 6) | **FAILED** (6 of 6) | **FAILED** (6 of 6) |
| H-all | command: all best IPv4 routes | 543.8 ms (529.4 ms to 667.8 ms) | 559.2 ms (528.2 ms to 646.8 ms) | 540.2 ms (516.9 ms to 580.0 ms) |

No reference for the routes. The load times of this run spread widely and its last minute and a half overlapped the disturbance below.

## 4, 2 and 1 threads: times not reliable

A camera program on the Windows host, outside WSL, started at 15:31, just before these runs, and used over two processor cores. The same v1.2.1 binary took 35 to 45 % longer to load than the night before, with as much more processor time. Memory is not affected by this. All routes were as those of the reference (v1.2.1 with 12 threads).

**Test C** of the present bench program is reported by its author to have a bug: its times, here and in `012-desktop.md`, are not to be relied on.

### 4 threads

| test | | v121 | checks6 | pr557 |
|---|---|---|---|---|
| A | load of everything | 22.82 s (21.09 s to 23.94 s) | 21.29 s (19.82 s to 21.73 s) | 18.70 s (17.03 s to 21.56 s) |
| C | that peer is lost | 737.5 ms (666.9 ms to 803.8 ms) | 694.6 ms (637.4 ms to 721.0 ms) | 703.4 ms (583.0 ms to 780.7 ms) |
| D | that peer comes back | 2.80 s (2.74 s to 3.15 s) | 2.79 s (2.78 s to 2.87 s) | 2.28 s (2.17 s to 2.41 s) |
| E | three large peers are lost | 2.12 s (1.66 s to 2.32 s) | 1.67 s (1.61 s to 1.78 s) | 1.60 s (1.48 s to 2.02 s) |
| F | all filters reloaded | 13.05 s (12.81 s to 13.93 s) | 12.93 s (12.24 s to 15.08 s) | 13.28 s (11.71 s to 13.64 s) |
| Mall | memory, everything | 693 MB (691 MB to 694 MB) | 628 MB (626 MB to 630 MB) | 566 MB (565 MB to 566 MB) |

### 2 threads

| test | | v121 | checks6 | pr557 |
|---|---|---|---|---|
| A | load of everything | 32.31 s (31.97 s to 35.21 s) | 29.81 s (29.34 s to 30.60 s) | 27.17 s (26.57 s to 27.86 s) |
| C | that peer is lost | 1.28 s (1.21 s to 1.53 s) | 1.22 s (1.15 s to 1.27 s) | 1.38 s (1.25 s to 1.47 s) |
| D | that peer comes back | 4.24 s (4.13 s to 5.07 s) | 4.04 s (4.03 s to 4.12 s) | 3.54 s (3.50 s to 3.85 s) |
| E | three large peers are lost | 3.25 s (2.95 s to 3.78 s) | 3.23 s (2.64 s to 3.71 s) | 2.95 s (2.89 s to 3.14 s) |
| F | all filters reloaded | 23.65 s (23.17 s to 27.81 s) | 22.25 s (21.88 s to 22.84 s) | 22.84 s (22.66 s to 23.84 s) |
| Mall | memory, everything | 667 MB (667 MB to 668 MB) | 606 MB (606 MB to 608 MB) | 545 MB (545 MB to 546 MB) |

### 1 thread

| test | | v121 | checks6 | pr557 |
|---|---|---|---|---|
| A | load of everything | 51.91 s (50.84 s to 53.31 s) | 44.74 s (42.85 s to 45.15 s) | 42.44 s (41.27 s to 43.26 s) |
| C | that peer is lost | 2.57 s (2.44 s to 2.61 s) | 2.42 s (2.37 s to 2.45 s) | 2.70 s (2.65 s to 2.81 s) |
| D | that peer comes back | 7.10 s (6.95 s to 7.14 s) | 6.46 s (6.30 s to 6.60 s) | 6.36 s (6.29 s to 6.54 s) |
| E | three large peers are lost | 5.62 s (5.33 s to 7.13 s) | 5.20 s (5.08 s to 5.43 s) | 6.34 s (6.12 s to 6.66 s) |
| F | all filters reloaded | 38.01 s (37.53 s to 38.48 s) | 35.51 s (35.31 s to 35.81 s) | 38.05 s (37.12 s to 38.11 s) |
| Mall | memory, everything | 637 MB (635 MB to 638 MB) | 585 MB (584 MB to 587 MB) | 526 MB (525 MB to 526 MB) |
