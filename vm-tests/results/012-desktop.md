# 012: results from the desktop

WSL2 on a Ryzen 7 5700X (12 threads), 11.7 GB, swap off while timing, Rust 1.101.0. Table: RouteViews route-views.fortaleza, 2026-12-27 22:00 (22 + 23 sessions, 13,595,856 routes), real filters, RPKI list from a file. 5 runs of each in turn. BIRD 2.20.1 is the reference for the routes in the 12-thread runs of A to F; the 4, 2 and 1 thread and `checks-7` runs use v1.2.1 with 12 threads; the command run has none. `GLIBC_TUNABLES` was not set.

## PR 557 (`d897bc5a`; the tree of the merge `dc938e9a` is the same)

12 threads, run on 2026-12-28. All routes were as those of BIRD; no failures. The command tests, 4, 2 and 1 threads, the interop suite, fuzz and Miri were not run on this build.

| test | | v121 | checks6 | pr557 |
|---|---|---|---|---|
| A | load of everything | 12.48 s (12.16 s to 12.85 s) | 12.20 s (11.81 s to 13.22 s) | 10.96 s (10.51 s to 11.44 s) |
| C | that peer is lost | 247.5 ms (237.5 ms to 261.1 ms) | 234.6 ms (222.5 ms to 250.9 ms) | 247.5 ms (230.4 ms to 284.6 ms) |
| D | that peer comes back | 1.67 s (1.60 s to 1.69 s) | 1.67 s (1.63 s to 1.69 s) | 1.23 s (1.21 s to 1.32 s) |
| E | three large peers are lost | 695.1 ms (654.1 ms to 831.5 ms) | 713.7 ms (551.0 ms to 802.4 ms) | 620.5 ms (554.4 ms to 805.2 ms) |
| F | all filters reloaded | 4.80 s (4.71 s to 5.02 s) | 4.57 s (4.31 s to 4.75 s) | 4.71 s (4.56 s to 4.76 s) |
| Mall | memory, everything | 733 MB (730 MB to 735 MB) | 661 MB (660 MB to 662 MB) | 603 MB (602 MB to 604 MB) |

Memory:

| test | daemon | counts | peak | processes |
|---|---|---|---|---|
| Mall | v121 | 733 MB | 760 MB | 1 |
| Mall | checks6 | 661 MB | 681 MB | 1 |
| Mall | pr557 | 603 MB | 628 MB | 1 |

Against `checks-6`, C (+5.5 %) and F (+3.1 %) took longer by their medians; the ranges overlap. Nothing took more than 3 % longer than with `v1.2.1`.

## checks-6 (`77463f0`) against v1.2.1 (`ab71071`)

Nothing took more than 3 % longer than with `v1.2.1`. All routes were as those of the reference, where there was one.

The reload (F) was run with 12 threads only, not with 4 or 1. Its processor time, median CPU seconds: v1.2.1 93.3 and `checks-6` 90.7 (2026-12-27); v1.2.1 93.0, `checks-6` 90.3 and PR 557 94.5 (2026-12-28). The most memory during the reload was not measured apart.

### 12 threads

| test | | v121 | checks6 |
|---|---|---|---|
| A | load of everything | 12.85 s (12.36 s to 12.99 s) | 12.48 s (11.93 s to 12.74 s) |
| C | that peer is lost | 236.5 ms (230.2 ms to 248.3 ms) | 231.6 ms (226.2 ms to 242.6 ms) |
| D | that peer comes back | 1.70 s (1.67 s to 1.77 s) | 1.74 s (1.72 s to 1.77 s) |
| E | three large peers are lost | 944.7 ms (684.5 ms to 1.14 s) | 724.9 ms (658.7 ms to 840.9 ms) |
| F | all filters reloaded | 4.80 s (4.69 s to 4.92 s) | 4.59 s (4.55 s to 4.69 s) |
| Mall | memory, everything | 734 MB (728 MB to 736 MB) | 661 MB (659 MB to 661 MB) |

Memory:

| test | daemon | counts | peak | processes |
|---|---|---|---|---|
| Mall | v121 | 734 MB | 758 MB | 1 |
| Mall | checks6 | 661 MB | 681 MB | 1 |

### 4 threads

| test | | v121 | checks6 |
|---|---|---|---|
| A | load of everything | 16.26 s (15.83 s to 16.34 s) | 15.17 s (14.76 s to 15.83 s) |
| C | that peer is lost | 479.7 ms (467.3 ms to 496.0 ms) | 480.4 ms (467.9 ms to 506.6 ms) |
| D | that peer comes back | 2.04 s (2.03 s to 2.06 s) | 2.03 s (2.00 s to 2.07 s) |
| E | three large peers are lost | 1.09 s (963.0 ms to 1.11 s) | 991.6 ms (925.6 ms to 1.10 s) |
| Mall | memory, everything | 693 MB (692 MB to 693 MB) | 628 MB (628 MB to 629 MB) |

Reference for the routes: v1.2.1 with 12 threads.

### 2 threads

| test | | v121 | checks6 |
|---|---|---|---|
| A | load of everything | 24.62 s (24.37 s to 26.09 s) | 22.87 s (22.07 s to 23.11 s) |
| C | that peer is lost | 906.6 ms (888.4 ms to 914.4 ms) | 861.7 ms (851.2 ms to 925.3 ms) |
| D | that peer comes back | 3.03 s (3.01 s to 3.29 s) | 2.96 s (2.89 s to 2.99 s) |
| E | three large peers are lost | 1.82 s (1.76 s to 1.87 s) | 1.75 s (1.67 s to 1.90 s) |
| Mall | memory, everything | 667 MB (667 MB to 668 MB) | 608 MB (605 MB to 608 MB) |

Reference for the routes: v1.2.1 with 12 threads.

### 1 thread

| test | | v121 | checks6 |
|---|---|---|---|
| A | load of everything | 38.57 s (38.49 s to 39.35 s) | 34.68 s (33.14 s to 34.92 s) |
| C | that peer is lost | 1.62 s (1.62 s to 1.69 s) | 1.64 s (1.59 s to 1.68 s) |
| D | that peer comes back | 4.84 s (4.76 s to 5.03 s) | 4.56 s (4.46 s to 4.62 s) |
| E | three large peers are lost | 3.21 s (3.19 s to 3.30 s) | 3.04 s (3.00 s to 3.13 s) |
| Mall | memory, everything | 638 MB (635 MB to 639 MB) | 587 MB (583 MB to 590 MB) |

Reference for the routes: v1.2.1 with 12 threads.

### Commands

| test | | v121 | checks6 |
|---|---|---|---|
| A | load of everything | 12.54 s (12.02 s to 12.84 s) | 12.31 s (11.82 s to 12.49 s) |
| H-net | command: one net | 2.2 ms (2.1 ms to 2.3 ms) | 2.2 ms (2.2 ms to 2.3 ms) |
| H-peer | command: one peer | 1.9 ms (1.9 ms to 2.1 ms) | 1.9 ms (1.9 ms to 2.0 ms) |
| H-peers | command: all peers | 2.5 ms (2.4 ms to 2.5 ms) | 2.3 ms (2.3 ms to 2.4 ms) |
| H-count | command: number of routes | **FAILED** (6 of 6) | **FAILED** (6 of 6) |
| H-all | command: all best IPv4 routes | 528.9 ms (521.2 ms to 551.5 ms) | 523.2 ms (512.2 ms to 540.3 ms) |

H-count failed with both builds alike (the answer did not hold the number the program expects, 1,114,523); open: the answer itself was not kept.

### checks-6 against checks-7 (`8f2edd2`)

| test | | checks6 | checks7 |
|---|---|---|---|
| A | load of everything | 12.09 s (11.87 s to 12.60 s) | 12.21 s (11.68 s to 12.39 s) |
| Mall | memory, everything | 660 MB (658 MB to 663 MB) | 662 MB (658 MB to 663 MB) |

`checks-7` was not slower here (load 12.21 s against 12.09 s, ranges overlap).

## Checks on checks-6

* fmt, clippy, `check-deps.sh`: pass. Tests, with and without `--features profiling`: one failure, `a_restricted_socket` (port 179), which passes with the permission to take that port.
* Interop: with BIRD 3.4.1, 120 passed and 26 failed at first; `bgpfc-igpd` was missing beside the binaries (a mistake in the setup). Of the 26 run again with it: 18 pass; 7 fail on checks-6 and v1.2.1 alike (`a_topology_is_handed_on`: gobgp panics; `check_and_capabilities`: `unshare` in the chroot; `ipv6_over_srv6`: no SEG6 in the kernel; `links_without_a_network`; `pmbmpd_follows`; `the_kernel_filters`: no `nft`; `the_real_routinator`: a path in the chroot); 1, `areas_and_routes_from_outside`, is flaky (counting the first run of those 26 again: checks-6 passed 4 of 5 and v1.2.1 4 of 5; PR 557 4 of 4).
* `bird.rs` with 2.20.1: 14 of 14 pass. Tests named for FRR were skipped.
* Fuzz, 20 minutes each: `table` pass (895,651 runs), `update` pass (22,451,031 runs), `attributes` **fails** (below).
* Miri: pass.

## The `attributes` fuzz failure

`MpReach` does not come back the same after decode, encode and decode: an IPv6 next hop `fe80:ff02::` is written as `fe80::`. `scope::raw_v6` (`crates/bgpfc-wire/src/mp.rs`, `NextHop::encode`) clears the second group of any `fe80:N::` with `N` not 0, which it takes for a scope of its own making, also when the address came so from a peer. `mp.rs` and `scope.rs` are the same in `v1.2.1` and PR 557 as in checks-6.
