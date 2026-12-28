# 012: prefetching and smaller sets (for the desktop)

**Build:** branch `checks-6` at `77463f0` (`git fetch origin checks-6`), with Rust 1.101.0 and `scripts/build.sh`. **Compare with** `v1.2.1` (`ab71071`), built the
same way. This is a branch to test: it is not on main, and no version for anything has been chosen.

What is in it, on `v1.2.1`, a commit each, so that one can be left out:

| Commit | What | Here, 20 neighbors, 22.2 million routes of public tables |
|---|---|---|
| `99a834e` | what the next UPDATEs look at is fetched before their turn (#555) | load 25.6 s to 22.1 s |
| `b049f29` | 16 octets less for each set of attributes | 909 MB to 857 MB, same times |
| `f1dd1c8` | numbers of the sets in 24 octets, not 32 (`0a34e76` of #556) | 857 MB to 817 MB, same times |
| `77463f0` | the figures in `docs/PROFILING.md` | |

All of it together, three runs each in turn: load 24.6 s to 20.7 s, processor 78.7 s to 65.1 s, memory a minute later 909 MB to 816 MB.

**Not in it:**

- a limit of malloc's pools, which 011 proposed. Measured four times each: with 4 pools 884 MB in place of 909 MB, but a load of 33.1 s in place of 22.2 s;
  with 8 pools 889 MB and 28.8 s;
- fewer copies and allocations for each UPDATE (`24552bc` of #556). Fitted to the smaller sets it is on branch `checks-7` (`8f2edd2`), which has all the rest too.
  Here it made the load slower: 21.5 s (21.2 to 22.2) in place of 20.7 s (20.6 to 21.0), with the same memory;
- the full LTO and the profile-guided build of #556.

## 1. The checks

The tests of the workspace pass here, with and without `--features profiling`, and so do clippy, rustdoc and `check-deps.sh`. **Not run on these commits: the interop
suite, the fuzz targets and Miri.** Please run

1. the whole interop suite, with BIRD 3.4.1, and `bird.rs` with 2.20.1 as well. Its harness may look for `bgpfcd` in the build directory that Cargo had before
   Rust 1.100: then give it the path in `BGPFCD`, or take `440bc56` of #556 with it;
2. the fuzz targets `table`, `update` and `attributes`, 20 minutes each;
3. `scripts/miri.sh`.

## 2. Times and memory

As in 007 and 010: the same tables, 5 runs each of both builds **in turn**, nothing else running. `threads` 1, 4 and 12.

1. A, C, D, E, and the memory 60 seconds after the load.
2. A changed import policy on all neighbors: from the reload to the last UPDATE, the processor time, and the most memory there was.
3. The commands: one network, one neighbor, all neighbors, the number of routes, all routes.
4. A and the memory alone, `checks-6` and `checks-7` in turn: is `checks-7` slower there too?

**If anything takes more than 3 % longer than with `v1.2.1`, say so first**, and the commit it comes from: build at each of the commits above.

## 3. The routes

After A, C, D, E and the reload: the best route to every destination and what a receiver was told, compared with `v1.2.1` and with BIRD. Differences by number alone.
Here `checks-7`, which has all of `checks-6`, and `v1.2.1` are the same after each step, for 1.2 million destinations.

Results in `results/012-desktop.md`, totals and times alone. No long run before a version has been chosen.
