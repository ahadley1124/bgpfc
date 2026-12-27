# 005: results from the desktop

Ryzen 7 5700X, WSL 2 (kernel 6.18.58.1), Ubuntu 22.04, 12 threads, 12 GB. Toolchain of `rust-toolchain.toml`; miri with nightly.
Quick checks, the two test runs at once, with four miri runs beside them. Since 2026-12-26 about 17:40 local, each test program has a network of its own (`side_by_side.py`, changed here so that the programs run as an ordinary user with CAP_NET_BIND_SERVICE).

Numbers 60 on are those of request 006: see `006-desktop.md`.

Known here up to number 59: `auth::socket_tests::a_connection_older_than_the_key_goes_no_further` fails under load with `Interrupted system call`, also on `main` at c9a9978, where it passed 8 of 8 runs by itself. A `quick FAIL` whose only failures are this test with `again by itself: PASS` is that.

note: quick FAIL lines published earlier for e956ddc, 907df54, c4d4524, 6c64ab9, 5d8864a, 1ff33ae, 4836f6e were wrong: aspas_are_shown_and_asked_for, a_missing_routinator_stops_the_start and a_user_namespace_weakens_the_owner_check failed because of how this machine ran them. They were taken out. The cloud machine has since run these commits: see 005-cloud.md. The test programs now run as an ordinary user with CAP_NET_BIND_SERVICE.
9ca4d7d quick FAIL test test-profiling 172s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (18172) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (18035) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
c8ec169 miri-fib PASS 194s  
77ee2b0 quick FAIL test test-profiling 122s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (28625) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.02s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (28508) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
01ccdf4 miri-fib PASS 167s  
0479bf9 quick FAIL test test-profiling 81s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (38759) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (38883) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
01ccdf4 miri-wire PASS 462s  
01ccdf4 miri-bfd PASS 186s  
eedab1e quick FAIL test test-profiling 112s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (48337) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (48217) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
01ccdf4 miri-rest PASS 630s  
c8ec169 quick FAIL test test-profiling 109s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (58034) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (57816) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
3dae4e9 miri-fib PASS 152s  
01ccdf4 miri-rtr PASS 704s  
ddc5e94 quick FAIL test test-profiling 111s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (68395) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (68261) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
62d25d6 quick FAIL test test-profiling 109s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (77606) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (77477) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.02s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
8958ad7 quick FAIL test test-profiling 121s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (87906) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (88018) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    error: 1 target failed:
        `-p bgpfc-sys --lib`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
cd458fb miri-rest PASS 606s  
1d6eb02 miri-wire PASS 434s  
1d6eb02 miri-fib PASS 141s  
1d6eb02 miri-rest PASS 588s  
1d6eb02 miri-rtr PASS 666s  
59d48ed miri-wire PASS 387s  
59d48ed miri-fib PASS 158s  
59d48ed miri-rtr PASS 680s  
59d48ed miri-rest PASS 601s  
dae4ec1 miri-wire PASS 437s  
dae4ec1 miri-fib PASS 193s  
dae4ec1 miri-bfd PASS 233s  
dae4ec1 miri-rtr PASS 793s  
dae4ec1 miri-rest PASS 681s  
811de5a miri-wire PASS 488s  
a72c3bf quick FAIL test test-profiling 90s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (257650) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (256354) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.02s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
811de5a miri-fib PASS 192s  
6f02287 quick FAIL test test-profiling 91s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (270577) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.02s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (270430) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
cd458fb quick FAIL test test-profiling 54s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (282854) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.02s
    
    
    error: test failed: bgpfc_sys (101)
         Running seeds (/home/bench/checks/005/target-b/debug/deps/seeds-63bafba9531c1096) in 0.0s
    
    running 1 test
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (282100) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
a2a28ea quick FAIL test test-profiling 90s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (293892) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bird_ospf (/home/bench/checks/005/target-b/debug/deps/bird_ospf-e9d71bb26e20f4ef) in 0.0s
    
    running 1 test
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (293290) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bird_ospf (/home/bench/checks/005/target-a/debug/deps/bird_ospf-ad005dcaa029467d) in 0.0s
    
    running 1 test
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
811de5a miri-rtr PASS 794s  
f606fa0 quick FAIL test test-profiling 89s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (306171) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.02s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (305878) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
811de5a miri-rest PASS 706s  
742ccba quick FAIL test test-profiling 124s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (321644) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpsec (/home/bench/checks/005/target-b/debug/deps/bgpsec-0ffef25e32844ba8) in 0.1s
    
    running 7 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (321384) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
e4b4330 quick FAIL test test-profiling 104s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (340337) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_filter (/home/bench/checks/005/target-b/debug/deps/bgpfc_filter-0f98c3a630f4d0fb) in 0.0s
    
    running 11 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (340539) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_filter (/home/bench/checks/005/target-a/debug/deps/bgpfc_filter-79a1f945589cf10d) in 0.0s
    
    running 11 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
9082cb2 miri-wire PASS 539s  
cb9205b quick FAIL test test-profiling 96s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (356179) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (355890) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
cbb987f quick FAIL test test-profiling 97s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (371371) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (371566) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
ddf6441 miri-rtr PASS 901s  
9082cb2 miri-fib PASS 198s  
7527d2e quick FAIL test test-profiling 76s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (388367) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (387698) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
4d22adf quick FAIL test test-profiling 98s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (398755) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (398608) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
858bdc9 quick FAIL test test-profiling 54s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (413909) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
        Finished `test` profile [unoptimized] target(s) in 0.06s
       Doc-tests bgpfc_bench
    
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (414065) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
9082cb2 miri-rest PASS 716s  
8d4b3fd quick FAIL test test-profiling 77s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (425772) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running several_cores (/home/bench/checks/005/target-b/debug/deps/several_cores-e411546677b8854e) in 13.4s
    
    running 1 test
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (425431) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
9082cb2 miri-rtr PASS 889s  
4c2cf91 quick FAIL test test-profiling 101s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (664933) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_bmp (/home/bench/checks/005/target-b/debug/deps/bgpfc_bmp-ea33af0b165d4a40) in 0.1s
    
    running 10 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (665475) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_sidecar (/home/bench/checks/005/target-a/debug/deps/bgpfc_sidecar-30e114304544f271) in 3.0s
    
    running 93 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
f0ac3d6 quick FAIL test test-profiling 86s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (683945) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running golden (/home/bench/checks/005/target-b/debug/deps/golden-b8f3ee2f74a70dd4) in 0.0s
    
    running 4 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (683598) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
032ebed quick FAIL test test-profiling 104s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (701894) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running graceful_restart (/home/bench/checks/005/target-b/debug/deps/graceful_restart-43ffe904abf2a3e4) in 0.0s
    
    running 3 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (701673) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running graceful_restart (/home/bench/checks/005/target-a/debug/deps/graceful_restart-c23457914418e2e0) in 0.0s
    
    running 3 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
1d6eb02 quick FAIL test test-profiling 103s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (722699) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpsec (/home/bench/checks/005/target-b/debug/deps/bgpsec-0ffef25e32844ba8) in 0.1s
    
    running 7 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (721449) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
da0e735 quick FAIL test test-profiling 95s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (741744) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (741968) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
d5ca05c quick FAIL test test-profiling 79s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (766310) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (765182) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
5c6146c quick FAIL test test-profiling 76s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (788985) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (788472) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
80bcc05 quick FAIL test test-profiling 80s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (804719) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (804299) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
4c2ebc7 quick FAIL test test-profiling 77s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (818327) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (817871) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
174edd0 quick FAIL test test-profiling 75s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (831409) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (831258) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
c614ab1 quick FAIL test test-profiling 78s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (844670) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (845014) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running golden (/home/bench/checks/005/target-a/debug/deps/golden-d9da46db54e90b14) in 0.0s
    
    running 4 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
01ccdf4 quick FAIL test test-profiling 68s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (856844) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (857124) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-a/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
