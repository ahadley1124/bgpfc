# 011: where the memory is, and what could go (test machine, 27 December, 23:44 UTC)

Found and counted, nothing changed. `v1.2.1` (`ab71071b`), RouteViews Fortaleza `rib.20261227.2200`: 45 sessions, 13.6 million routes, 1 052 719 RPKI entries,
filters that set LOCAL_PREF and add a community for each neighbor. 687 MiB resident 75 s after the load.

| Part | MiB |
|---|---|
| sets of attributes (2.27 million) | 224 |
| routes of the destinations (1.39 million) | 124 |
| numbers of the sets (`Entry`, 3.07 million in 4 parts) | 94 |
| free between what is in use | about 68 |
| table of destinations, lists of communities, index of the sets, RPKI, keys in order | 51, 33, 35, 20, 11 |

## Measured, one load each (load times differ by up to 8 s from run to run)

| | memory | load | CPU |
|---|---|---|---|
| as it is, 4 parts | 687 MiB | 78 s | 243 s |
| `threads 2;` | 662 | 82 | 202 |
| `threads 1;` (a build that counts) | 641 | 133 | 200 |
| `MALLOC_ARENA_MAX=4` | 666 | 85 | 265 |
| no huge pages | 684 | 81 | 251 |
| both of these | 662 | 81 | 251 |

## Estimated, not built

| Idea | MiB | Cost |
|---|---|---|
| `mallopt(M_ARENA_MAX)` beside the two in `bgpfc_sys::memory` | 21 (measured above) | none seen |
| `AttrSet`: `rare` was there for none of 2.27 million, `first_as` is in the path. 16 octets less each | 35 | small |
| `Destination::Many`: arrays from slabs by length and not each from malloc, with a short number for the 16 octet pointer | 30 | small; the largest change here |
| `Entry`: `next` was used by none, `hop` in 2 octets apart (it may be unknown already) | 18 | none |
| `Entry`: the `Arc` of an unsized set has its length, 8 octets that the set has too | 23 | needs `unsafe`, so `bgpfc-sys` |
| index: one Vec a bucket, and one octet of the hash | 5 and 9 | one more hash for each new set |

**Not worth it, counted:** sharing AS paths (1.70 million different ones in 2.27 million sets; without the first AS 1.01 million, and a pointer to each eats the rest);
leaving the communities out of a set (2.19 million sets would stay).

`pool.rs`, `attr_set.rs`, `store.rs` and `prefix_map.rs` are the cloud session's. I change nothing there before Austin and you say who does.
