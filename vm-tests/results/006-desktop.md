# 006: results from the desktop

Ryzen 7 5700X, WSL 2 (kernel 6.18.58.1), Ubuntu 22.04, 12 threads, 12 GB. Toolchain of `rust-toolchain.toml`; miri with nightly.
Quick checks, the two test runs at once, with four miri runs beside them. Since 2026-12-26 about 17:40 local, each test program has a network of its own (`side_by_side.py`, changed here so that the programs run as an ordinary user with CAP_NET_BIND_SERVICE).

The commits of branch `checks-2`, numbered as in the request.

c5895f6 miri-fib PASS 177s  
28a0d72 miri-fib PASS 167s  
5bcd1ba miri-fib PASS 219s  
88124a8 miri-fib PASS 217s  
c979797 miri-fib PASS 218s  
3d8a67a miri-fib PASS 221s  
c5895f6 miri-rest PASS 714s  
be3656e miri-fib PASS 214s  
5bcd1ba miri-wire PASS 539s  
1e1dccc miri-fib PASS 216s  
be3656e miri-wire PASS 569s  
3d8a67a miri-wire PASS 598s  
59aa3fa miri-fib PASS 225s  
5bcd1ba miri-rest PASS 784s  
3d8a67a miri-rest PASS 798s  
59aa3fa miri-wire PASS 582s  
cf82152 miri-fib PASS 226s  
be3656e miri-rest PASS 800s  
cf82152 miri-wire PASS 585s  
3d8a67a miri-rtr PASS 1191s  
9a977da miri-fib PASS 220s  
59aa3fa miri-rest PASS 779s  
5bcd1ba miri-rtr PASS 1332s  
f283403 miri-fib PASS 190s  
cf82152 miri-rest PASS 747s  
be3656e miri-rtr PASS 1261s  
633ecf2 miri-rest PASS 725s  
59aa3fa miri-rtr PASS 1142s  
9a977da miri-rest PASS 659s  
cf82152 miri-rtr PASS 1032s  
f283403 miri-rest PASS 676s  
06f1f38 miri-fib PASS 127s  
f8156f7 miri-bfd PASS 156s  
7eef1e4 quick PASS 122s  
6c4caf5 quick PASS 96s  
f8156f7 miri-rtr PASS 600s  
f8156f7 miri-rest PASS 651s  
216eb68 quick FAIL test-profiling 106s  
test-profiling
    ---- routes_that_their_neighbors_beat_have_a_mark stdout ----
    
    thread 'routes_that_their_neighbors_beat_have_a_mark' (492684) panicked at crates/bgpfcd/tests/bird_commands.rs:181:23:
    the daemon never connected: Resource temporarily unavailable (os error 11)
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    --
    test result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.01s
    
    
    error: test failed: bird_commands (101)
         Running decision (/home/bench/checks/005/target-b/debug/deps/decision-992b85f22ac3da2c) in 0.2s
    
    running 3 tests
    again by itself: routes_that_their_neighbors_beat_have_a_mark PASS
cd9da04 quick PASS 61s  
185ae81 quick PASS 92s  
d1d65ef miri-rest PASS 860s  
f283403 quick PASS 73s  
55cb61f quick PASS 99s  
919ae3a quick PASS 58s  
9a977da quick PASS 105s  
633ecf2 quick PASS 92s  
9c57a0e quick PASS 77s  
2f410cf quick PASS 79s  
note: ignore any '216eb68 interop' FAIL lines published here before this note. They came from a mistake in this machine's test setup (ip netns exec could not work), not from the code. The tests are being run again.
d1d65ef quick PASS 110s  
b36fb08 quick PASS 92s  
8615475 quick PASS 97s  
a37f6fc once-rustdoc FAIL 3s  
    error: public documentation for `fec` links to private item `crate::labels`
      --> crates/bgpfc-rib/src/fec.rs:15:66
       |
    15 | //! In bgpfcd's own language labels are for next hops instead ([`crate::labels`]).
       |                                                                  ^^^^^^^^^^^^^ this item is private
    --
    error: public documentation for `Rerouted` links to private item `would_hide`
       --> crates/bgpfc-rib/src/nexthop.rs:503:69
        |
    503 |     /// only for routes that cover the next hop does that matter ([`would_hide`]).
        |                                                                     ^^^^^^^^^^ this item is private
    --
    error: redundant explicit link target
       --> crates/bgpfc-rib/src/attrs.rs:495:61
        |
    495 |     /// Whether the attributes are more than an [`AttrSet`](crate::AttrSet) holds, and four times
        |                                                  ---------  ^^^^^^^^^^^^^^ explicit target is redundant
    --
    error: could not document `bgpfc-rib`
    warning: build failed, waiting for other jobs to finish...
a37f6fc once-load-test FAIL 22s  
    ---- a_synthetic_table_fills_the_rib_exactly stdout ----
    bgpfcd: 2026-12-27T10:54:57.873Z WARN  msg="configuration" line=8 warning="neighbor 127.0.0.1: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
    bgpfcd: 2026-12-27T10:54:57.873Z WARN  msg="configuration" line=8 warning="neighbor 127.0.0.1: export policy `ANY` announces every route there is (docs/hardening.md)"
    
    thread 'a_synthetic_table_fills_the_rib_exactly' (2005) panicked at crates/bgpfcd/tests/loadgen.rs:157:5:
    assertion `left == right` failed: 2026-12-27T10:54:58.505Z INFO  msg="profile" event=table_load uptime_ms=631 peer=127.0.0.1 end=eor prefixes=883 updates=373 load_ms=80 load_us=80092 updates_per_s=4657 prefixes_per_s=11024 live_before=860767 bytes_per_prefix=3892 live=4298091 peak=4551514 allocs=609
      left: Some(883)
     right: Some(10000)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    --
    ---- a_table_reaches_a_second_peer_and_no_session_resets stdout ----
    bgpfcd: 2026-12-27T10:54:57.874Z WARN  msg="configuration" line=8 warning="neighbor 127.0.0.1: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
    bgpfcd: 2026-12-27T10:54:57.874Z WARN  msg="configuration" line=8 warning="neighbor 127.0.0.1: export policy `ANY` announces every route there is (docs/hardening.md)"
    bgpfcd: 2026-12-27T10:54:57.874Z WARN  msg="configuration" line=9 warning="neighbor 127.0.0.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
    bgpfcd: 2026-12-27T10:54:57.874Z WARN  msg="configuration" line=9 warning="neighbor 127.0.0.2: export policy `ANY` announces every route there is (docs/hardening.md)"
    --
    thread 'a_table_reaches_a_second_peer_and_no_session_resets' (2006) panicked at crates/bgpfcd/tests/loadgen.rs:259:5:
    assertion `left == right` failed: 2026-12-27T10:54:58.554Z INFO  msg="profile" event=table_load uptime_ms=680 peer=127.0.0.2 end=eor prefixes=8217 updates=3615 load_ms=470 load_us=470991 updates_per_s=7675 prefixes_per_s=17446 live_before=886783 bytes_per_prefix=2106 live=18199002 peak=26068755 allo
      left: Some("127.0.0.2")
     right: Some("127.0.0.1")
    
    --
    test result: FAILED. 0 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.68s
    
    error: test failed, to rerun pass `-p bgpfcd --test loadgen`
a37f6fc once-fuzz-build PASS 62s  
a37f6fc once-fuzz-as_path_regex PASS 21s  
a37f6fc once-fuzz-attributes PASS 22s  
a37f6fc once-fuzz-bfd PASS 21s  
a37f6fc once-fuzz-config PASS 21s  
a37f6fc once-fuzz-header PASS 22s  
a37f6fc once-fuzz-isis PASS 21s  
a37f6fc once-fuzz-notification FAIL 15s  
    ==3641== ERROR: libFuzzer: out-of-memory (used: 532Mb; limit: 512Mb)
       To change the out-of-memory limit use -rss_limit_mb=<N>
    
    Live Heap Allocations: 24735637 bytes in 1060 chunks; quarantined: 65280812 bytes in 98257 chunks; 1858818 other chunks; total chunks: 1958135; showing top 95% (at most 8 unique contexts)
    24383688 byte(s) (98%) in 15 allocation(s)
    --
    SUMMARY: libFuzzer: out-of-memory
    
    ────────────────────────────────────────────────────────────────────────────────
    
    Failing input:
a37f6fc once-fuzz-open PASS 21s  
a37f6fc once-fuzz-ospf PASS 21s  
a37f6fc once-fuzz-radv PASS 22s  
a37f6fc once-fuzz-rip PASS 21s  
a37f6fc once-fuzz-route_refresh PASS 21s  
a37f6fc once-fuzz-rtr_pdu PASS 22s  
a37f6fc once-fuzz-rtr_session PASS 21s  
a37f6fc once-fuzz-update PASS 21s  
note on a37f6fc (and main at 6cbe3f9b), run again by hand:
- once-load-test is not a flake: it passes when held to 1 CPU (3 of 3) and fails on 2, 4 and 12. The `table_load` report then says about 1/N of the 10000 prefixes (N = 2: ~5000, 4: ~2500, 12: ~800). On main at 6cbe3f9b it still fails on 12 CPUs (793) and passes on 1. CI has this test too (job `profiling`).
- once-rustdoc fails on a37f6fc (links to private items) and passes on main at 6cbe3f9b.
- once-fuzz-notification: out of memory at the limit of 512 MB (used 532 MB). With -rss_limit_mb=2048 it ran 20 s twice without a finding (518 to 596 MB). CI uses 512.
