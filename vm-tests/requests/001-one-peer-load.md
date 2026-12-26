# 001: is the slower load from one peer gone?

**Commit:** `9700d6e`. It is not on `main` yet, as its gates still run. Get it from the bundle here,
in a clone that has `main` at `42f2ab2` or later:

    git bundle unbundle vm-tests/requests/9700d6e.bundle
    git checkout --detach 9700d6e

**Compare with:** `0c565f9` (before the loss) and `40b8261` (the commit before the fix, in the
same bundle).

**Why:** `05d9736` looks at the destinations of an UPDATE together before it changes them. The first
neighbor to send a table has no routes there to look at, and paid for it all the same. `ca19551`
leaves that out. Here, seven runs in turns gave a middle of 1.38, 1.41 and 1.34 s, on a machine
that shows the loss less clearly than yours.

**Measure:** `bgp_bench --scenario load --runs 1 --no-record`, seven runs of each in turns, as in
round 1 of your comparison. Then once each `--bench convergence` of `bgpfc-rib` for `0c565f9` and
`9700d6e`, one right after the other: the ninth peer up, and memory.

If `9700d6e` is still more than 3 % slower than `0c565f9`, please say which part of
`perf record` has grown.
