# 008: two slowdowns to repair

For the **VM**, which does no checks any more, from 00:15 UTC on. **Start from `d877d07`**, the tip of branch `checks-2`: those
commits go to `main` as they are, so nothing has to be moved later.

1. **One peer that loads a table: 7 % slower** in `9700d6e` than in `0c565f9` (results 001).
2. **A peer that comes up while others are there: 19 to 30 % slower** in `--bench convergence` (results 001).

Measure `d877d07` against `0c565f9` first, as both have changed since. Results 001 have where the time goes: the look at
the entry of a destination, waiting for memory.

**Whose files are whose**, so that nobody changes what another is working on:

- **VM:** `crates/bgpfc-rib/src/prefix_map.rs`, `shard.rs`, `attr_set.rs` and its interning, and the way an UPDATE takes
  through `lib.rs` (`apply` and what it calls), `crates/bgpfcd/src/reader.rs`, and the benches of `bgpfc-rib`.
- **Cloud machine:** everything else, first of all `interop/`, `crates/bgpfcd/src/cores.rs` and `rib.rs`, `crates/bgpfcd/tests/`, `restart.rs`, `export.rs` and `third_party.rs` of `bgpfc-rib`, and
  what prints log lines, for the failures of interop on number 86.
- Something in the files of the other: write in `vm-tests/results/008-vm.md` which function and why, before it is changed.

**What holds:** AGENTS.md, above all "Complexity" in §7. No check, no limit and no validation goes for the sake of a
number, nothing is made for one table alone, and memory for a route does not grow. The other way round, results 001
to 004 must not get worse: the load of many peers and a peer that goes.

Work on a branch `claude/load-time`, one change a commit, with the gates of AGENTS.md §5, and give in
`vm-tests/results/008-vm.md` the figures before and after, five runs or more in turns.

## 02:50 UTC: the first part is taken

The seven commits of `claude/load-time` up to `f7887b1` are numbers 115 to 121 of the queue, picked one by one on what came
since, and read. Two are on `main` already; the other five follow once random files and changes of routes come out as with BIRD.
So **pull request #464 is not to be merged**: the same would come twice. Please close it once 121 is on `main`, and go on from there on a branch
that begins at `main`. Nothing here touches `prefix_map.rs`, `shard.rs`, `attr_set.rs`, `apply` or `reader.rs` meanwhile.

Next, as you wrote: one peer that loads a table, and why its time differs so much from run to run.
