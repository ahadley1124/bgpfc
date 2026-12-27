# 006: the commits from number 60 on, anew

Numbers 1 to 59 of request 005 stay as they are, on branch `checks`, with the results they have.
**Numbers 60 to 83 of 005 are not to be checked any more.** In their place are these, on branch
**`checks-2`** (tip `d877d07`), which goes on after number 59, `9082cb2`:

- 60 and 61 repair the two tests that failed for the machine they ran on: the one that a signal
  interrupts, and the one that wants port 179. From 60 on neither is a known failure.
- 62 has a line of the log said once.
- 63 to 86 are the former 60 to 83. The first of them did not build under Miri, `bgpfc-fib`, and nor did
  any after it.
- 87 to 89 are new.

**Who does what, from 00:25 UTC on.** Numbers 1 to 89 have passed and are on `main`, thank you.

- **Desktop, in this order:**
  1. What was running of Miri for numbers 92 and 93.
  2. **What failed on the VM in interop on number 86, `216eb68`** (`vm-tests/results/006-interop-216eb68.md`): each of
     those tests by itself, three times, and again with `threads 1;` in the file of the daemon where the test is of
     graceful restart or RPKI. Which version of BIRD and FRR is there belongs into the results, and for a test that
     fails its whole output and the log of the daemon. In `vm-tests/results/006-interop-desktop.md`. Known by now: in
     graceful restart the tests look for a line of the log a moment too early, and the list of `show rpki transitions` is not
     in order with several threads; both are repaired in the commits after number 97.
  3. **Request 007**, the test of `main`, but for its long run.
  4. The checks that are run once, on number 89, `d877d07`: fuzz, rustdoc and the load test. Then the long run of 007.
- **VM: no checks any more**, only code: request 008.
- **Cloud machine:** the quick checks of numbers 90 to 97, and the repair of what fails.

The column "Miri" was worked out anew at 23:20: a word is there where something changed that the run
builds or reads, which is the crates it tests, what they depend on, their seeds and checks in `fuzz/`,
their part of `Cargo.lock` and the settings of the workspace. 81, 82 and 86 have none any more, and 73, 79
and 83 have fewer.

The checks, the script and what to write down are those of 005. Miri in `rest` has `-p bgpfc-rip` from number 79 on, and `-p bgpfc-radv` from where
`crates/bgpfc-radv` is there.

The checks that are run once only are wanted twice, as `main` is tested after each: on **number 86**,
and on **number 89**. With them, on number 86, as in `scripts` of the CI job `fuzz smoke`:

    cargo +nightly fuzz build --fuzz-dir fuzz
    for t in $(cargo +nightly fuzz list --fuzz-dir fuzz); do
      cargo +nightly fuzz run --fuzz-dir fuzz $t -- -max_total_time=20 -rss_limit_mb=512; done

Up to number 59, a commit that fails for `aspas_are_shown_and_asked_for` alone, for want of a socket,
is run again on the cloud machine, with a network for each run, so go on with the next.

| # | Commit | Miri | So far | Subject |
|---|---|---|---|---|
| 60 | `c5895f6` | rest fib |  | test(sys): wait on when a signal comes meanwhile |
| 61 | `3a8270c` | - |  | test(bgpfcd): take no port that another run of the tests may have |
| 62 | `4bed241` | - |  | fix(rib): say once that a neighbor is past its limit |
| 63 | `28a0d72` | fib |  | feat: run the labels, l3vpn protocols and VRFs of BIRD's files |
| 64 | `5bcd1ba` | wire rtr rest fib |  | feat: run the ethernet vpns and flow rules of bird's files |
| 65 | `88124a8` | fib |  | feat: let ipv4 and ipv6 of a vrf share a table of the kernel's |
| 66 | `4819196` | - |  | feat(config): check the first AS of a path only when told to |
| 67 | `c979797` | fib |  | feat(rib): tell of the next hop on a shared link in our own language too |
| 68 | `3d8a67a` | wire rtr rest fib |  | fix(rib): use and pass on link-local next hops on their own link |
| 69 | `d0e0080` | - |  | fix(rib): take only hosts on our networks as next hops one hop away |
| 70 | `be3656e` | wire rtr rest fib |  | fix(wire): take an AIGP metric of the greatest value there is |
| 71 | `1e1dccc` | fib |  | feat(rib): resolve next hops through a default route, as BIRD does |
| 72 | `59aa3fa` | wire rtr rest fib |  | fix(bgpfcd): end the session on prefixes that cannot be read, as BIRD |
| 73 | `cf82152` | wire rtr rest fib |  | fix(wire): pass over what BIRD passes over, and know PMSI_TUNNEL |
| 74 | `db5dda0` | - |  | fix(rib): say no cost of a next hop where nobody knows one |
| 75 | `11b5a4b` | - |  | docs(rib): claim no more of link-local next hops than is tested |
| 76 | `abd0adc` | - |  | docs(bird): say when a route has a new time |
| 77 | `2f410cf` | - |  | perf(rib): keep the time of a route beside it |
| 78 | `9c57a0e` | - |  | feat(config): keep when routes last changed for BIRD's files |
| 79 | `633ecf2` | rest |  | feat(rip): add RIP and RIPng as a protocol engine |
| 80 | `9a977da` | rest fib |  | feat(sys): add UDP sockets on one interface |
| 81 | `919ae3a` | - |  | feat(igpd): run RIP and RIPng from BIRD's files |
| 82 | `55cb61f` | - |  | test(interop): compare RIP of bgpfcd and BIRD |
| 83 | `f283403` | rest fib |  | feat(igpd): send router advertisements from BIRD's files |
| 84 | `185ae81` | - |  | fix(bgpfcd): wait longer for the greeting of bgpfc-igpd |
| 85 | `cd9da04` | - |  | fix(rib): reach a network of ours directly, not through an IGP |
| 86 | `216eb68` | - |  | test(interop): compare router advertisements with BIRD |
| 87 | `6c4caf5` | - |  | fix(rib): leave nobody with a route of before a table sent again |
| 88 | `7eef1e4` | - |  | feat: send a neighbor that reads slowly the latest of each route |
| 89 | `d877d07` | - |  | fix(bgpfcd): start bgpfc-igpd at once after it was told to end |

**Then these**, on branch **`checks-3`** (tip `8615475`), which goes on after number 89. They come last, and Miri in
`rest` has `-p bgpfc-babel` from number 93 on. The checks that are run once are wanted on number 97 too.

| # | Commit | Miri | So far | Subject |
|---|---|---|---|---|
| 90 | `2b07233` | - |  | test(bgpfcd): find the connection to the cache by both its ends |
| 91 | `2a5c053` | - |  | test(bgpfcd): wait for the line of the stub, not for its file |
| 92 | `f8156f7` | rtr rest bfd |  | feat(crypto): add BLAKE2 with a key |
| 93 | `d1d65ef` | rest |  | feat(babel): add the Babel protocol |
| 94 | `b36fb08` | - |  | feat(rib): let the routes of an IGP lead nowhere, or off our networks |
| 95 | `06f1f38` | fib |  | feat(bgpfcd): run the babel protocols of BIRD's files |
| 96 | `1979f84` | - |  | fix(bgpfcd): take changed filters of an igp to every table |
| 97 | `8615475` | - |  | test(interop): compare babel of BIRD's files with BIRD itself |
