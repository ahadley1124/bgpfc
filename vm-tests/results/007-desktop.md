# 007: results from the desktop

Ryzen 7 5700X, WSL 2 (kernel 6.18.58.1), Ubuntu 22.04, 12 threads, 12 GB, swap off. `main` at `8d15a50`, built with
`scripts/build.sh --locked`. Measured with a bench program outside this repository, BIRD 2.20.1 as the reference, nothing else
running. Median of 5 runs (smallest to largest).

**Not the request's table:** a public RouteViews dump of 2026-12-26 08:00, 43 IPv4 and 39 IPv6 sessions, 28,507,431 routes
(1,158,859 + 293,543 nets), accept-all filters.

**So far:** points 1 and 2. Point 3: the first try did not count (below), to be run again. Points 4 and 5: to come.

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

## 3. BIRD's file for both daemons: not yet

Both tries ended without a result: with the real filters and ROAs, BIRD (the reference) had not finished sending after the reload
of the filters within the limit of 900 s, and the bench then throws the whole run away. It will be run again with the reload apart
from the rest.

## Not here yet

- Lines of the logs at `warn` or above: the bench did not keep the logs of these runs. A later run keeps them.
- Commands answered differently by BIRD and bgpfcd: the bench's command test failed for BIRD itself on this table (its `count`
  did not hold the number asked for) and was left out.
