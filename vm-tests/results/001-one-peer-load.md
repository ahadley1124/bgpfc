# 001: is the slower load from one peer gone?

**No, not here.** `9700d6e` loads a million routes from one peer 7 % slower than `0c565f9`. `ca19551` helps: `40b8261`,
before it, is 12 % slower. With more peers the RIB alone has lost more, 20 to 30 % for each peer that comes up.

Machine as in [the baseline](2026-12-26-baseline-0c565f9.md), nothing else running.

## bgp_bench

`bgp_bench --scenario load --runs 1 --no-record`, seven runs of each in turns. Seconds, sorted. `5ed4794` was added; it had as many
threads as it takes by itself, four.

| Commit | Runs | Middle | Peak RSS, MB |
|---|---|---|---|
| `0c565f9` | 1.82 1.82 1.82 **1.90** 1.91 1.92 1.97 | 1.90 | 77.5 |
| `40b8261` | 2.08 2.10 2.12 **2.12** 2.14 2.19 2.23 | 2.12 (+12 %) | 79.3 |
| `9700d6e` | 2.01 2.02 2.02 **2.03** 2.04 2.05 2.06 | 2.03 (+7 %) | 80.4 |
| `5ed4794` | 1.94 1.99 2.01 **2.02** 2.11 2.15 2.18 | 2.02 (+6 %) | 90.5 |

Every run of `9700d6e` is slower than every run of `0c565f9`.

## The RIB alone

`--bench convergence` of `bgpfc-rib`, nine peers with 1,000,000 routes. The one run each that was asked for had the ninth peer up in 2014 ms
and 2782 ms, so three more of each were made in turns. Middle of the three, ms:

| | `0c565f9` | `9700d6e` | |
|---|---|---|---|
| Peer 1 up | 1661 | 2015 | +21 % |
| Peer 2 up | 1841 | 2386 | +30 % |
| Peer 5 up | 1928 | 2446 | +27 % |
| Peer 9 up | 1982 (1922 to 2032) | 2489 (2483 to 2517) | +26 % |
| One route changes, ns | 7932 | 8845 | +12 % |
| Peer 6 down | 1381 | 1406 | +2 % |
| Peer 9 down | 834 | 925 | +11 % |
| Memory with nine peers, MiB, first run | 353 | 353 | |

## What has grown

`perf record -F 499 -g` of that bench, once each. Seconds of samples in the function itself, over the whole bench, by type and name of the
function; 39.8 s in all for `0c565f9` and 44.5 s for `9700d6e`:

| | `0c565f9` | `9700d6e` | |
|---|---|---|---|
| `Rib::apply` | 0.88 | 3.76 | +2.88 |
| `decision::Step::compare` | 0.29 | 1.05 | +0.76 |
| `Sessions::forward` | 0.37 | 0.76 | +0.39 |
| `Sessions::egress` | | 0.34 | +0.34 |
| `Decide::candidate` | 1.60 | 1.86 | +0.26 |
| `receive` | 0.42 | 0.68 | +0.26 |
| `prefix_map::Buckets::...` | 4.18 | 3.31 | -0.87 |
| `announce` | 1.55 | 0.94 | -0.62 |

`AttrSet::target` (2.24) and `AttrSet::next_hop_addr` (2.05) look like the same work under another name, and so do `Sessions::exported` and
`exported_next`. Some of what `apply` has gained is code that the compiler now puts into it, and that `Buckets` and `announce` have lost.

Of the samples in `apply`, the largest groups that are at one place are the comparison of a key with that of an entry just read from the
table: `prefix_map.rs:749`, inlined into `apply`, right after the loads of the entry (`cmp %r10d,(%rax)`). That fits waiting for memory, in
the look at the destinations before they are changed. The other at one place is the entry of `apply` itself (`lib.rs:2444`).

Not looked into: which commit after `05d9736` added the rest. A bisection of the bench would tell, some 5 minutes a commit; please say if
that helps.
