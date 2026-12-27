# 007: results from the desktop

Ryzen 7 5700X, WSL 2 (kernel 6.18.58.1), Ubuntu 22.04, 12 threads, 12 GB, swap off. `main` at `8d15a50`, built with
`scripts/build.sh --locked`. Measured with a bench program outside this repository, BIRD 2.20.1 as the reference, nothing else
running. Median of 5 runs (smallest to largest).

**Not the request's table:** a public RouteViews dump of 2026-12-26 08:00, 43 IPv4 and 39 IPv6 sessions, 28,507,431 routes
(1,158,859 + 293,543 nets), accept-all filters.

**All five points are here.**

## 1. Load, memory and loss

A: load of everything. C: the largest session lost. D: it comes back. E: the three largest lost. Memory: 60 s after the load.

### threads 1 and 4, beside BIRD



| test | | t1 | t4 | BIRD 2.20.1 |
|---|---|---|---|---|
| A | load of everything | 88.85 s (88.06 s to 89.67 s) | 33.82 s (33.73 s to 34.05 s) | 313.88 s (305.59 s to 316.99 s) |
| C | that peer is lost | 2.16 s (2.12 s to 2.23 s) | 604.7 ms (571.3 ms to 609.2 ms) | 13.67 s (13.32 s to 13.87 s) |
| D | that peer comes back | 5.90 s (5.84 s to 6.01 s) | 2.08 s (2.04 s to 2.08 s) | 19.88 s (19.73 s to 20.11 s) |
| E | three large peers are lost | 7.21 s (7.10 s to 7.68 s) | 2.03 s (2.00 s to 2.12 s) | 42.78 s (41.45 s to 45.15 s) |
| Mall | memory, everything | 1224 MB (1222 MB to 1225 MB) | 1327 MB (1325 MB to 1328 MB) | 3658 MB (3656 MB to 3659 MB) |

### Beside the times

Medians. `first`: first UPDATE. `last, peers too`: the last UPDATE at any session, also at the peers of the dump. CPU seconds are those of the daemon; `program`: the share of the test program in the CPU time of both together; `others`: CPU seconds of all other processes of the machine.

| test | daemon | first | last | last, peers too | CPU s | program | others | nets sent | longest silence |
|---|---|---|---|---|---|---|---|---|---|
| A | t1 | 18.7 ms | 88.85 s | 88.85 s | 132.9 | 12 % | 0.0 | 10520680 | 27 s |
| A | t4 | 6.6 ms | 33.82 s | 33.82 s | 185.7 | 12 % | 0.0 | 11274860 | 14 s |
| A | BIRD 2.20.1 | 29.9 ms | 313.88 s | 313.88 s | 313.7 | 28 % | 0.0 | 8718570 | 30 s |
| C | t1 | 165.9 ms | 2.16 s | 2.16 s | 2.2 | 2 % | 0.0 | 77104 | 27 s |
| C | t4 | 50.2 ms | 604.7 ms | 605.1 ms | 2.3 | 2 % | 0.0 | 77104 | 30 s |
| C | BIRD 2.20.1 | 36.7 ms | 13.67 s | 13.71 s | 15.4 | 13 % | 0.0 | 77104 | 30 s |
| D | t1 | 134.1 ms | 5.90 s | 5.90 s | 7.6 | 7 % | 0.0 | 98596 | 30 s |
| D | t4 | 88.2 ms | 2.08 s | 2.08 s | 9.9 | 8 % | 0.0 | 98596 | 29 s |
| D | BIRD 2.20.1 | 193.0 ms | 19.88 s | 19.89 s | 19.8 | 23 % | 0.0 | 98596 | 30 s |
| E | t1 | 160.6 ms | 7.21 s | 7.21 s | 7.3 | 3 % | 0.0 | 358582 | 30 s |
| E | t4 | 112.5 ms | 2.03 s | 2.03 s | 8.0 | 2 % | 0.0 | 384782 | 26 s |
| E | BIRD 2.20.1 | 26.7 ms | 42.78 s | 42.78 s | 44.3 | 16 % | 0.0 | 354600 | 30 s |

Memory: `Rss` + `Swap` counts; the peak (`VmHWM`) stands beside it.

| test | daemon | counts | peak | processes |
|---|---|---|---|---|
| Mall | t1 | 1224 MB | 1278 MB | 1 |
| Mall | t4 | 1327 MB | 1399 MB | 1 |
| Mall | BIRD 2.20.1 | 3658 MB | 3658 MB | 1 |


### threads 2, 8 and 12



| test | | t2 | t8 | t12 |
|---|---|---|---|---|
| A | load of everything | 53.78 s (53.20 s to 53.85 s) | 24.39 s (23.70 s to 24.87 s) | 23.38 s (23.12 s to 23.78 s) |
| C | that peer is lost | 1.11 s (1.10 s to 1.13 s) | 354.5 ms (342.2 ms to 366.7 ms) | 285.6 ms (268.8 ms to 293.5 ms) |
| D | that peer comes back | 3.40 s (3.37 s to 3.42 s) | 1.70 s (1.67 s to 1.80 s) | 1.78 s (1.74 s to 1.82 s) |
| Mall | memory, everything | 1288 MB (1284 MB to 1290 MB) | 1368 MB (1359 MB to 1369 MB) | 1395 MB (1388 MB to 1395 MB) |

### Beside the times

Medians. `first`: first UPDATE. `last, peers too`: the last UPDATE at any session, also at the peers of the dump. CPU seconds are those of the daemon; `program`: the share of the test program in the CPU time of both together; `others`: CPU seconds of all other processes of the machine.

| test | daemon | first | last | last, peers too | CPU s | program | others | nets sent | longest silence |
|---|---|---|---|---|---|---|---|---|---|
| A | t2 | 10.1 ms | 53.78 s | 53.78 s | 158.8 | 12 % | 0.0 | 11589898 | 19 s |
| A | t8 | 5.0 ms | 24.39 s | 24.39 s | 204.3 | 12 % | 0.0 | 10706870 | 12 s |
| A | t12 | 8.6 ms | 23.38 s | 23.38 s | 213.1 | 12 % | 0.0 | 10781926 | 12 s |
| C | t2 | 88.1 ms | 1.11 s | 1.11 s | 2.2 | 2 % | 0.0 | 77104 | 30 s |
| C | t8 | 299.3 ms | 354.5 ms | 354.5 ms | 2.6 | 2 % | 0.0 | 77104 | 29 s |
| C | t12 | 233.0 ms | 285.6 ms | 285.6 ms | 3.1 | 2 % | 0.0 | 77104 | 29 s |
| D | t2 | 86.7 ms | 3.40 s | 3.40 s | 8.7 | 7 % | 0.0 | 98596 | 26 s |
| D | t8 | 150.2 ms | 1.70 s | 1.70 s | 13.0 | 9 % | 0.0 | 98596 | 30 s |
| D | t12 | 105.1 ms | 1.78 s | 1.78 s | 14.6 | 10 % | 0.0 | 98596 | 30 s |

Memory: `Rss` + `Swap` counts; the peak (`VmHWM`) stands beside it.

| test | daemon | counts | peak | processes |
|---|---|---|---|---|
| Mall | t2 | 1288 MB | 1371 MB | 1 |
| Mall | t8 | 1368 MB | 1433 MB | 1 |
| Mall | t12 | 1395 MB | 1460 MB | 1 |

## 2. The same routes

`threads` 1, 2, 4, 8 and 12, after the load, the loss, the return (and, for 1 and 4, the loss of three): **0 differences** from BIRD
2.20.1 in every run. No session was lost that the test did not reset, and every event came to its end.

## 3. BIRD's file for both daemons, filters and ROAs

1,052,752 ROAs. Median of 5 runs (smallest to largest), except where 1 run is said.

| | bgpfcd, BIRD's file | BIRD 2.20.1 |
|---|---|---|
| load of everything | 33.91 s (32.74 to 34.31) | 590.63 s (586.60 to 596.96) |
| largest session lost | 311 ms (308 to 317) | 16.32 s (15.75 to 16.37) |
| it comes back | 2.74 s (2.60 to 2.80) | 36.27 s (35.77 to 38.64) |
| memory, everything | 1649 MB (1643 to 1651) | 8320 MB (8318 to 8320) |
| all filters reloaded | 14.40 s (13.93 to 14.47) | 1173.81 s (**1 run**) |
| processor time of the reload | 160.3 s | 1173.7 s |

The reload was measured apart from the other three, without a reference daemon, with a limit of 3600 s (bgpfcd) and 5400 s
(BIRD): with the usual 900 s BIRD does not finish. For BIRD that is one run only.

**One thing differs, in every check run: what `show route` answers.** 8 nets (5 when only they are loaded) have several hundred
communities each. BIRD writes such a list over several lines. bgpfcd writes it as one line, longer than the 4096 bytes that
`birdc` takes for a line of a reply (`client/client.c`), and `birdc` drops it: **the route is shown without its communities.** What
bgpfcd sends its neighbors has them, and no difference from BIRD was found there. Seen with BIRD 2.20.1's `birdc`, with 8d15a50.
The bench counts this as a failed check, so these runs gave bgpfcd no passing result, although the timed rounds themselves had
no failure.

### Lines of the logs at `warn` or above (point 3 only; 6 runs of each)

| | kind | count |
|---|---|---|
| bgpfcd, load, loss, return | WARN `rib: peer thread gone` | 2978 |
| bgpfcd, the same | ERROR `malformed update`, Malformed AS_PATH, treat-as-withdraw | 264 (44 in every run) |
| bgpfcd, the same | WARN `running as root` | 6 |
| bgpfcd, the same | WARN `connect failed` | 6 |
| bgpfcd, load and reload | WARN `rib: peer thread gone` | 4926 |
| BIRD, load, loss, return | WARN missing link-local address | 246 |
| BIRD, the same | WARN slow I/O loop cycle | 6 |

BIRD's log as configured here does not have the class in which it writes what a neighbor sent wrongly, so that no line of it is
about the AS paths says nothing. The routes compare as equal. The counts of `peer thread gone` differ much from run to run
(44 to 990 in the first set); why was not looked into.

No session was lost that the test did not reset.

## 4. A neighbor that reads nothing

**Not the request's setup:** routes made by a script of this desktop, not the table. 11 sessions, 600,000 /24 networks: the
largest session sends all of them, 8 others an eighth each, one receiver reads, one stops reading. Accept-all, `threads`
left out, send hold time left out (8 minutes). One run of each case. Times are those at the reading receiver.

| | loss | return | memory after the loss | after the return | unread session |
|---|---|---|---|---|---|
| reads again: all reading | 0.93 s | 0.85 s | 90 MB | 88 MB | up |
| stopped, loss 1 | 0.55 s | 0.44 s | 98 MB | 78 MB | up |
| stopped, loss 2 | 0.53 s | 0.43 s | 98 MB | 82 MB | up |
| stopped, loss 3 | 0.49 s | 0.43 s | 104 MB | 88 MB | up |
| never reads: all reading | 0.95 s | 0.82 s | 87 MB | 87 MB | up |
| stopped, loss 1 | 0.52 s | 0.44 s | 93 MB | 79 MB | up |
| stopped, loss 2 | 0.54 s | 0.45 s | 98 MB | 83 MB | up |
| stopped, loss 3 | 0.54 s | 0.45 s | 103 MB | 89 MB | up |
| after the unread session ended | 0.55 s | 0.43 s | 92 MB | 75 MB | ended |

- **Reads again** after 300 s: the session stayed up, and it held the same routes as the receiver beside it 2.48 s later
  (0 networks differ). Memory just before it read again: 88 MB, as when it stopped.
- **Never reads again:** `send hold timer expired` 481 s after it stopped reading, by the log, and the session was not up
  afterwards. (The script's own lines said it was still up: it looked for the neighbor's name in `show neighbors`, which lists
  addresses.)
- No other session ended in either run. The others did not wait: loss and return were no slower than with all reading.
- Memory did not grow from loss to loss beyond what it was with all reading after the return (89 MB at most, 88 MB before);
  the largest sample was 104 MB. Within one case the number after the return rose by some 5 MB with each loss, from below
  the starting value.
- Log at `warn` or above: 11 x WARN `configuration` and 1 x WARN `running as root` in each run; in the second also 1 x ERROR
  `send hold timer expired` and 1 x WARN `sending notification`.

## 5. The long run

**On `edd55c1`, not `8d15a50`** (asked for by the user of this desktop), `threads` left out, the public table above, accept-all,
graceful restart off. 09:46 to 16:08, of it six hours of cycles: **92 cycles**, each about 4 minutes: the largest session (in
every other cycle the three largest) lost and back, the queries, a reload that changes a community on every route.

- **Sessions lost that the test did not reset:** none. Every event came to its end.
- **Memory** (bgpfcd, by the minute): 1577 MB after half an hour, 1589 MB after five and a half hours in the same state;
  between 1.58 and 1.63 GB at most samples, largest 1753 MB. No growth.
- **Times**, median of the first and of the second half of the run: loss 0.63 s and 0.63 s, return 1.67 s and 1.69 s.
- **Processor time** stood still between the cycles.
- **Routes against BIRD**, taken before the run: after cycle 30, every compared state had 0 differences. Before that, and at the
  end, this desktop's bench copy reported differences that are its own doing:
  - cycles 1 to 29: with accept-all filters one reference table had been written without the community that the run adds. It was
    replaced during the run by BIRD's table with it.
  - at the end: what the two receivers held did not differ from BIRD's. bgpfcd's table as listed differed for 4139 nets, in
    communities only. These have long lists, which `edd55c1` writes over several lines (the fix for point 3), and the adapter
    here read only the first. With the adapter mended, a few such nets compare as equal (tried on `aa6c49b`); the end state itself
    was not taken again.
- **Queries:** the answer to the count of routes did not hold the number asked for, in every cycle; BIRD's did not either.
- **Log at `warn` or above** (the whole run): WARN `configuration` 15792 (at each reload), WARN `rib: peer thread gone` 468,
  ERROR `malformed update` (Malformed AS_PATH) 225, WARN `connect failed` 184, WARN `write failed` 1, WARN `running as root` 1.

## Not here yet

- Lines of the logs at `warn` or above for points 1 and 2: the bench did not keep the logs of those runs.
- Other commands answered differently: the bench's command test failed for BIRD itself on this table (its `count`
  did not hold the number asked for) and was left out.
