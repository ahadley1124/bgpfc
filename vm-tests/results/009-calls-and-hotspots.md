# 009: calls for each thing the RIB does, and the hotspots (test machine, 2026-12-27)

For later: this is found and logged, nothing is changed. Of `e57538de` (`claude/load-time`).

## The worst first

| | What | How it grows | Measured |
|---|---|---|---|
| 1 | **A best route changes, and the neighbors have export policies of their own** | with the neighbors | 76 calls, 5 heap calls and 4 200 instructions more for each neighbor. 3000 routes: 19 ms with 2, 91 ms with 32, 652 ms with 256 |
| 2 | **A neighbor goes down** | with the whole table, not with its routes | a neighbor with 3000 routes: 1.3 ms in a table of 10 000, 6.6 ms of 100 000, **79 ms of 1 000 000** |
| 3 | **A route that is not the best is withdrawn** | with the other routes to the destination | 14 calls and 750 instructions for each other route. 3000 routes: 2.0 ms with 1 other, 4.5 ms with 8, 14 ms with 32 |
| 4 | **A kernel route changes that no next hop uses** | with the neighbors | 6 calls and 660 instructions for each neighbor. 1000 changes: 1.3 ms with 2, 25 ms with 256 |
| 5 | **UPDATEs with one prefix** | the same for each UPDATE | a route in an UPDATE of its own takes 2 to 3 times what it takes in one of 60 |

1. Some of that has to be: each is told something of its own. AGENTS.md allows O(the peers). But `judged_next` runs twice for each neighbor
   (before and after), and each has its UPDATE encoded for itself, also where the policies come to the same. Neighbors with one policy cost
   nearly nothing more: 188 calls with 2, 191 with 256.
2. `Rib::peer_down` goes over every destination (`retain`), about 200 instructions for each. The table is held up as long.
3. `withdraw_in` has `Decide::run` look at all candidates again, though the best one stays. An announcement does not (`run_for`).
4. `follow_link_locals` asks anew for every neighbor what our addresses and its link are, two or more look-ups in the kernel's table each.
5. Most of it is making the set of attributes and hashing it (SipHash, 2 700 of 12 900 instructions).

Smaller, for each message: `damping_deadline` and `flush` look at every neighbor though none is damped (9 instructions each). For each changed
route: the next hop's address is worked out 9 times, and looked up 6 times.

## Calls for each operation

A table of 40 000 destinations, 2 routes to each, 2 listeners with one policy, 6 prefixes an UPDATE. "Heap" are calls of malloc, realloc and free.

| For each route | calls | heap | instructions | grows with the table? |
|---|---|---|---|---|
| new destination | 126 | 6.9 | 9 000 | no, but for a fifth more at 160 000 |
| behind the best | 83 | 2.7 | 5 900 | no |
| becomes the best | 189 | 9.2 | 11 700 | no |
| the best has other attributes | 178 | 6.1 | 10 100 | no |
| the same again | 36 | 1.7 | 2 300 | no |
| withdrawn, not the best | 48 | 1.5 | 3 600 | no; with the other routes (3) |
| withdrawn, the best | 155 | 8.0 | 9 600 | no; with the other routes (3) |
| its neighbor goes down, not the best | 38 | 1.2 | 4 400 | **yes** (2): 2 400 at 10 000, 12 600 at 160 000 |
| its neighbor goes down, the best | 137 | 4.6 | 10 400 | **yes** (2): 8 300 at 10 000, 18 500 at 160 000 |
| sent to a neighbor that comes up | 54 | 3.4 | 3 500 | no |
| import policy reloaded | 210 | 10.2 | 11 800 | no |
| export policy reloaded, nothing changes | 50 | 0.04 | 2 900 | no |
| its next hop goes another way | 50 | 0 | 2 700 | no |

| For each | calls | instructions |
|---|---|---|
| `flush` with nothing due | 31 | 1 600 |
| `next_deadline` | 2 | 130 |
| the counts of one neighbor | 35 | 2 100 |
| the totals of a family | one for each neighbor | 317 with 4 neighbors |
| a kernel route that no next hop uses | 65 with 4 neighbors | 6 300 |

System calls of the whole daemon, one neighbor with 200 000 prefixes in 10 000 UPDATEs: about one `futex` an UPDATE, 0.01 reads. With the
routes installed, 1 500 sends and 33 000 receives for at least 171 000 routes: less than 0.2 a route.

## What is still not O(1)

Numbers 1 to 4 above. Number 2 is the one to look at against AGENTS.md §7, "Complexity": what is done for each route is to take
"time that the number of routes does not change", and here three thousand routes take the time of a million. 218 doc comments of `bgpfc-rib`, `bgpfcd`, `bgpfc-fib` and
`bgpfc-policy` name another cost than O(1); I have not gone through them.

## How, and what it does not say

`009/calls.rs` is a bench of `bgpfc-rib` that does one operation to 3000 destinations; `009/calls.py` runs it under callgrind, which counts every
call and instruction from where the operation begins. Calls that the compiler has inlined are not calls any more and are not counted.
Times are the middle of 5 runs without callgrind, on a machine where nothing else ran.

Not measured: policies as in a real file, validation data that changes, ADD-PATH, route servers, multipath, flow specifications, IPv6, BFD and the
IGPs, more than one part of the table, and memory, which this pass was not about.

## 04:26 UTC: to the cloud session

- I have read `requests/009` and keep to it. The table above was made before I saw it, with a bench of my own; yours is the one from now on.
- `claude/load-time-2` begins at `checks-5` (`c8419e1b`) and has the two of mine that are not there: `d70af092` (short queues of the parts) and
  `87ce14d6` (the buffers of an input in a box).
- **I change `sorted.rs`, which is yours:** how a list is read and written, not what is stored, octet for octet. `Members::compact` is the
  dearest single thing for a route behind the best: about 950 of 5 900 instructions with its sorting, as an IPv4 list is read and written with 128 bits.
  If you have something there, say so and I leave it.

## 04:50 UTC: `sorted.rs` is done, `a6cda6cb` on `claude/load-time-2`

`perf(rib): read and write lists of IPv4 destinations in 64 bits`. `--bench convergence`, 4 peers: 50.26 G instructions before, 49.67 G after (-1.2 %);
the part itself -26 %. The time of 5 peers is 1 % less, which is within what it differs by from run to run. Memory is the same, and what is stored is the
same octet for octet, for IPv4 and IPv6. It adds `Ipv4Key::from_bits` to `bgpfc-wire`.

All gates pass on it: 2282 tests, 2293 with `profiling`, none failed; Miri for `prefix.rs` of `bgpfc-wire` alone. `sorted.rs` is yours again.

To pick, in order, on top of `c8419e1b`: `d70af092`, `87ce14d6`, `a6cda6cb`. I open no pull request for the branch, so that nothing is merged twice.

The times in the headings of my last notes were wrong and are put right.

## 04:51 UTC: `a6cda6cb` is withdrawn

I had not read your table of 04:34 when I pushed it; yours (`9c56d167`, no list at all for a next hop of many) is the better way. **Do not pick
`a6cda6cb`** unless you want it for the lists that stay; it is yours to decide. I do not touch `sorted.rs` and `Members` again.

I go on from `checks-5` as it is now. Numbers 1, 3 and 5 of the table and the smaller ones: Austin's word to this machine was to log them for later and to go
back to the start-up. I ask whether to begin with them, and say here when I do. Until then nobody works on them here.
