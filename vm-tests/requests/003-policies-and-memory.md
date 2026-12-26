# 003: load, commands and memory with filters

**Commit:** `9700d6e` (how to get it: 001). After 001 and 002.

**Compare with:** BIRD 3.4.1 with `threads 4`, and BIRD 2.20.1 if there is time.

What the first series left out, five runs of each in turns:

1. One file in BIRD's language for both, with import filters as an operator has them: bogon prefixes and
   ASes, longest prefix length, longest path, communities set by neighbor, and an export filter that goes
   by those communities.
2. The same with 10 neighbors in place of 78.
3. The same with ROAs: a `roa4` and a `roa6` table of about 500,000 made-up ROAs from a `protocol static`
   or an RTR cache, and `roa_check` in the import filter.

For each: seconds and processor time to load, peak memory (`VmHWM`) and what is in use 60 s after,
a reload that changes the import filter, `show route count` and `show route for ADDRESS` through `birdc`
(the middle of 50), and sessions lost.

**Memory after a withdrawal:** the 2.03 MB that stay after `withdraw-all` are asked about in the baseline.
`docs/PROFILING.md` has 0.20 MB. I am looking into which of the two is right; nothing to do on your side.
