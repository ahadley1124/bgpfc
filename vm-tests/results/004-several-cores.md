# 004: the route table over several cores

Commit `5ed4794` against `9700d6e`, both `cargo build --release --locked`, rustc 1.99.0. Middle of five runs,
with the smallest and largest, in turns, 60 s of rest, nothing else running.

**Parts 1, 2 and 4 are here. Part 3, the long run, comes after 001 to 003, as nothing else can be measured while it
goes.**

**In short**

- Four threads load 2.2 times as fast as one, for 22 % more memory at the peak.
- `threads 1` costs 2.5 % of the time and 3.4 % of the processor time against `9700d6e`, and no memory.
- Each step helps less: two threads give most of it on four CPUs that the peers share.
- No session was lost in 25 runs, and every count of routes was right.
- **The routes are the same** with 1, 2 and 4 threads, to the octet, and those of BIRD 2.20.1 but for the next hop.

The machine and the table are those of
[the comparison with BIRD](2026-12-26-bird-3.4.1-against-0c565f9.md): 4 CPUs, 78 sessions, 4 receivers,
15,881,156 routes, accept-all policies, FIB in dry-run, `advertisement-interval 0`, `enforce-first-as no`.
`5ed4794` had `graceful-restart no` for each neighbor. Memory in MB of 1024 kB.

## 1. Time and memory

| | Load, s | CPU, s | Peak memory, MB | Memory 60 s after, MB |
|---|---|---|---|---|
| `9700d6e` | 81.5 (80.5 to 82.9) | 109.5 (107.7 to 111.9) | 773 (770 to 775) | 725 (721 to 740) |
| `5ed4794`, `threads 1` | 83.5 (83.0 to 89.1) | 113.2 (111.7 to 118.8) | 772 (770 to 776) | 726 (725 to 749) |
| `5ed4794`, `threads 2` | 54.0 (52.8 to 56.3) | 126.9 (124.2 to 132.7) | 888 (874 to 904) | 819 (812 to 827) |
| `5ed4794`, `threads 3` | 43.2 (41.6 to 45.1) | 129.9 (125.8 to 135.5) | 926 (912 to 941) | 864 (857 to 875) |
| `5ed4794`, `threads 4` | 38.5 (37.7 to 39.7) | 135.1 (132.0 to 138.9) | 942 (942 to 950) | 893 (892 to 895) |

The single runs of the load, in seconds, in the order they ran:

| | |
|---|---|
| `9700d6e` | 81.7 80.5 81.5 80.6 82.9 |
| `threads 1` | 89.1 83.0 83.5 83.1 86.4 |
| `threads 2` | 54.0 55.6 52.8 53.9 56.3 |
| `threads 3` | 45.1 43.2 41.6 44.5 42.0 |
| `threads 4` | 38.5 39.7 37.7 38.8 37.9 |

All five runs with `threads 1` are slower than all five of `9700d6e`, by little: 83.0 s is the fastest of the one,
82.9 s the slowest of the other.

### Sessions lost and back

Until the last UPDATE at the receivers, in seconds. One after the other in the same run, after the load.

| | `threads 1` | `threads 4` |
|---|---|---|
| The peer with the most best routes is lost | 2.5 (2.4 to 2.7) | 0.8 (0.8 to 0.8) |
| ... and back with its whole table | 6.3 (6.2 to 6.4) | 3.1 (3.1 to 3.3) |
| All sessions but the largest are lost at once | 28.4 (27.8 to 30.0) | 8.7 (8.6 to 9.9) |

The largest session lost and back, as asked, cannot be timed on this table: none of its routes is a best one, so no
receiver is told anything. Processor time says what it cost: 1.1 s and 5.6 s with one thread, 1.2 s and 7.4 s
with four. The peer with the most best routes was taken as well for that reason.

## 2. The same routes

One recorded run each, not timed: BIRD 2.20.1, and `5ed4794` with `threads 1`, `2` and `4`. What the receivers had been told
was compared for each network (AS path, origin, next hop, MED, communities of all three kinds, unknown attributes),
after five steps: the load, the peer with the most best routes lost, that peer back, a reload with another import
filter (paths with one AS refused, local preference 200) and a reload back to the first one.

| After | Networks, IPv4 / IPv6 | 1, 2 and 4 threads | Against BIRD 2.20.1, next hop aside |
|---|---|---|---|
| the load | 1,100,360 / 271,122 | identical | identical |
| the loss | 1,100,360 / 271,122 | identical | 1 network differs, in attribute 39 |
| the return | 1,100,360 / 271,122 | identical | identical |
| the reload | 1,050,310 / 266,250 | identical | identical |
| the reload back | 1,100,360 / 271,122 | identical | identical |

- **Next hop:** it differs for every network, as bgpfcd names itself to a neighbor on a shared link and BIRD passes on the
  router's address. By bgpfcd's own table (`show routes`, after the load) it chose the route of the same peer as BIRD 2.20.1
  for all 1,371,482 networks. That table is identical for the three thread counts too.
- **Attribute 39** is Next Hop-Dependent Characteristics. BIRD passes it on as an unknown attribute; bgpfcd takes it off, as it sends
  another next hop (RFC 10093).
- Routes with an empty AS_PATH are taken now: `5ed4794` has all 15,881,156 routes, where `0c565f9` refused three.
- No session was lost at a reload; `reload` said `policy 82`, `reset 0`.

## 4. One command again

**It is fixed.** One network with all its routes, on a daemon that holds the big table: 10 networks, 10 times each, from
the start of the client to its end, in ms. `5ed4794` had `threads 4`. Every answer was right.

| | Middle | Smallest to largest |
|---|---|---|
| `5ed4794`, `bgpfcctl show route NET all` | 2.46 | 2.08 to 25.8 |
| `5ed4794`, `bgpfcctl bird show route NET all` | 2.25 | 1.87 to 3.88 |
| `5ed4794`, client of `scripts/build.sh`, `show route NET all` | 1.89 | 1.53 to 84.5 |
| `5ed4794`, client of `scripts/build.sh`, `bird show route NET all` | 1.78 | 1.54 to 2.10 |
| `de88fc0`, `bgpfcctl show route NET all` | 12.75 | 12.4 to 26.1 |
| `de88fc0`, `bgpfcctl bird show route NET all` | 12.57 | 12.2 to 13.3 |
| BIRD 2.20.1, `birdc "show route for NET all"` | 1.73 | 1.55 to 3.01 |

`bgpfcctl show status` takes 1.73 ms, and 1.26 ms with the client of `scripts/build.sh`: most of the rest is the start of the program.

Two single answers of `5ed4794` took 25.8 ms and 84.5 ms, both with the form that asks twice. One each in 100; what held them up is not known.

This is not the setup of "Five public tables", so the figures there and here are not to be mixed. There, `c66fce5`, main of this evening, took
2.9 ms for the same command in a short trial, where BIRD 2.20.1 took 3.0 ms.
