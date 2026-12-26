# 004: the route table over several cores

Commit `5ed4794` against `9700d6e`, both `cargo build --release --locked`, rustc 1.99.0. Middle of five runs,
with the smallest and largest, in turns, 60 s of rest, nothing else running.

**Parts 1 and 2 are here. Part 4 (one command again) follows soon. Part 3, the long run, comes after 001 to 003, as
nothing else can be measured while it goes.**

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
