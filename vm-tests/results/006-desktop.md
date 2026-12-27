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
note: the tests that failed on the VM in the once-only interop run on number 86, each run alone here: Debian 12 in a folder of its own inside this WSL 2 distribution (kernel 6.18.58.1-microsoft-standard-WSL2), BIRD 2.17.6 built from its tag, FRR 8.4.4 as packaged (8.4.4-1.1~deb12u2), bgpfc's table in as many parts as it chooses on 12 threads. Quick checks were running beside them.
216eb68 interop matrix::ipv6_routes_reach_frr_and_bird FAIL 0s, run again: FAIL  
    thread 'ipv6_routes_reach_frr_and_bird' (625317) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-m65316-a addr add 10.99.45.1/24 dev vm65316a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        ipv6_routes_reach_frr_and_bird
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.10s
    
    error: test failed, to rerun pass `-p interop --test matrix`
216eb68 interop birdc::birdc_is_answered_as_by_bird FAIL 1s, run again: FAIL  
    thread 'birdc_is_answered_as_by_bird' (625399) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-bc5397-a addr add 10.99.1.1/24 dev vbc5397a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        birdc_is_answered_as_by_bird
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
    
    error: test failed, to rerun pass `-p interop --test birdc`
216eb68 interop graceful_restart::bgpfcd_keeps_the_routes_of_a_bird_that_restarts_gracefully FAIL 0s, run again: FAIL  
    thread 'bgpfcd_keeps_the_routes_of_a_bird_that_restarts_gracefully' (625500) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-ga5498-a addr add 10.99.21.1/24 dev vga5498a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        bgpfcd_keeps_the_routes_of_a_bird_that_restarts_gracefully
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 7 filtered out; finished in 0.08s
    
    error: test failed, to rerun pass `-p interop --test graceful_restart`
216eb68 interop graceful_restart::bgpfcd_keeps_the_routes_of_an_frr_that_restarts FAIL 0s, run again: FAIL  
    thread 'bgpfcd_keeps_the_routes_of_an_frr_that_restarts' (625591) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-gf5590-a addr add 10.99.26.1/24 dev vgf5590a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        bgpfcd_keeps_the_routes_of_an_frr_that_restarts
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 7 filtered out; finished in 0.09s
    
    error: test failed, to rerun pass `-p interop --test graceful_restart`
216eb68 interop graceful_restart::the_restart_time_ends_the_wait_for_a_bird_that_does_not_return FAIL 1s, run again: FAIL  
    thread 'the_restart_time_ends_the_wait_for_a_bird_that_does_not_return' (625696) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-gc5694-a addr add 10.99.23.1/24 dev vgc5694a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        the_restart_time_ends_the_wait_for_a_bird_that_does_not_return
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 7 filtered out; finished in 0.08s
    
    error: test failed, to rerun pass `-p interop --test graceful_restart`
216eb68 interop rpki::a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update FAIL 0s, run again: FAIL  
    thread 'a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update' (625787) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-o5785-a addr add 10.99.22.1/24 dev vo5785a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 10 filtered out; finished in 0.11s
    
    error: test failed, to rerun pass `-p interop --test rpki`
216eb68 interop igp::a_restart_loses_nothing_with_the_hooks FAIL 0s, run again: FAIL  
    thread 'a_restart_loses_nothing_with_the_hooks' (625888) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-cn5887-a addr add 10.99.23.1/24 dev vcn5887a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        a_restart_loses_nothing_with_the_hooks
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 3 filtered out; finished in 0.10s
    
    error: test failed, to rerun pass `-p interop --test igp`
216eb68 interop vpn::a_vpn_over_srv6_with_frr FAIL 1s, run again: FAIL  
    thread 'a_vpn_over_srv6_with_frr' (625987) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-vs5985-a addr add 10.99.56.1/24 dev vvs5985a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        a_vpn_over_srv6_with_frr
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 6 filtered out; finished in 0.10s
    
    error: test failed, to rerun pass `-p interop --test vpn`
216eb68 interop vpn::labels_of_our_own_with_frr FAIL 0s, run again: FAIL  
    thread 'labels_of_our_own_with_frr' (626080) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-lu6079-a addr add 10.99.57.1/24 dev vlu6079a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        labels_of_our_own_with_frr
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 6 filtered out; finished in 0.08s
    
    error: test failed, to rerun pass `-p interop --test vpn`
216eb68 interop bird_rip::the_same_rip_does_the_same FAIL 0s, run again: FAIL  
    thread 'the_same_rip_does_the_same' (626213) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-br6212-a addr add 10.99.214.1/24 dev vbr6212a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        the_same_rip_does_the_same
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.10s
    
    error: test failed, to rerun pass `-p interop --test bird_rip`
216eb68 interop bird_rip::the_same_ripng_does_the_same FAIL 1s, run again: FAIL  
    thread 'the_same_ripng_does_the_same' (626294) panicked at interop/src/lib.rs:46:5:
    ip -n bgpfc-bs6293-a addr add 10.99.215.1/24 dev vbs6293a failed: "mount --make-rslave /" failed: Invalid argument
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    
    failures:
        the_same_ripng_does_the_same
    
    test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.10s
    
    error: test failed, to rerun pass `-p interop --test bird_rip`
9c57a0e quick PASS 77s  
2f410cf quick PASS 79s  
