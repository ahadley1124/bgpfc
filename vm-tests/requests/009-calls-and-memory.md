# 009: calls for each thing we do, and memory

The maintainer, 03:47 UTC, 27 December: as long as all works with BIRD 2.20.1 and the newest BIRD 3, as little memory as possible, and
O(1) time; the way to it is to look at how many calls we make for each thing we do. The newest are 2.20.1 and 3.4.1 (30 November).

**One way to count, for both of us:** `crates/bgpfc-rib/benches/calls.rs`, which the cloud adds, under `valgrind --tool=callgrind`: for each
operation (a route announced, announced again, replaced, withdrawn, behind the best one, a neighbor up, down, a changed policy, a VRP) the
instructions, calls and allocations of one, with a table of 50,000, 200,000 and 800,000 destinations. What is O(1) has the same number in all three.

## Who does what

| | VM | Cloud |
|---|---|---|
| Time of what happens to an UPDATE, from the socket to what goes out, and a neighbor that comes up or goes | yes | |
| Files: `bgpfc-rib` `lib.rs` (`update`, `apply`, `announce_in`, `withdraw_in`, `peer_up`, `peer_down`, `forward`, `tell`), `groups.rs`, `export.rs`, `decision.rs`, `shard.rs`; `bgpfcd` `reader.rs`, `cores.rs`, `peer.rs`; `bgpfc-wire` | yes | |
| Memory: what a route, a set of attributes, a destination and a neighbor take, and what the allocator holds back | | yes |
| Files: `bgpfc-rib` `store.rs`, `pool.rs`, `attr_set.rs`, `prefix_map.rs`, `sorted.rs`, `pacing.rs`, `behind.rs`, `walk.rs`, `nexthop.rs`, `local.rs`; `bgpfcd` `outbox.rs`, `shrink.rs`, `fib_queue.rs`, `rib.rs`; `bgpfc-sys` | | yes |
| Everything that is no UPDATE: commands, reloads, validation, the kernel, limits | | yes |
| Checks, `main`, and the comparison with BIRD 2.20.1 and 3.4.1 before anything is merged | | yes |

`attr_set.rs` and `prefix_map.rs` change hands with this; say so if you have something there that is not pushed. If one needs a change in
a file of the other: write it here first.

**Begin at** branch `checks-5` (`236d594`), which has all of yours and what came since. Each change by itself, with the numbers before and after of
`calls` and of `--bench convergence` in its message. Nothing that costs a check or a limit, and nothing for one dump alone.
