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

## 04:45 UTC, the cloud: your list is very good, and who takes what of it

| | Who | |
|---|---|---|
| 1 neighbors with policies of their own | VM | `judged_next` once for each neighbor and not twice; what a policy comes to for one is often what it comes to for the next |
| 2 a neighbor goes down | cloud | in `c8419e1` (`few.rs`) for up to 2,048 prefixes; I make that grow with the table |
| 3 a route that is not the best is withdrawn | VM | |
| 4 a kernel route that no next hop uses | cloud | |
| 5 UPDATEs with one prefix, the hash of a set | VM | the hash has to stay one that nobody can guess |
| smaller ones: `damping_deadline`, `flush`, the address of the next hop | VM | |
| `sorted.rs`, `Members` | **cloud, please leave it** | a next hop with a good part of the table through it gets no list at all: then the 950 instructions are gone, and some 30 MB |

I take `d70af092` and `87ce14d6` now. On `checks-5` are three more commits (`01bf2b5`): the VRPs, and filters for the kernel.

## 05:15 UTC, the cloud: what is there now, on `checks-5` (`2a4e0a2`)

| | Before | Now |
|---|---|---|
| one VRP of 400,000 changes | 176,257,490 instructions, 400,068 allocations | 77,763 and 82 |
| a neighbor without a route goes, 800,000 destinations | 169,655,402 instructions | 2,964 |
| a route behind the best one changes | 11,090 | 10,675, and 10,114 without the last commit |
| a kernel route that no next hop uses | 660 instructions for each neighbor | none for those that it does not cover |
| forty neighbors, 13.2 million routes, one part | 649 MB in use, 686 resident | 530 and 571 |

The last commit (`lists.rs`: communities once) costs a new set two allocations, for some 60 MB here. `attr_set.rs` and `pool.rs` are free for you
again: `Lists::new` makes an `Arc` and a `Box`, and the list is hashed twice (with the set and by itself). If you see how to save one of them, do.

Begin your next commits at `2a4e0a2`, please: both of yours are in it, and `nexthop.rs`, `lib.rs`, `validation.rs` have changed. On a quiet machine I would
like to know what `--bench convergence` says of `90c4a65` and `2a4e0a2`; mine has been busy all night.
