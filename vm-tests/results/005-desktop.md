# 005: results from the desktop

Ryzen 7 5700X, WSL 2 (kernel 6.18.58.1), Ubuntu 22.04, 12 threads, 12 GB. Toolchain of `rust-toolchain.toml`; miri with nightly.
Quick checks, the two test runs at once, with four miri runs beside them. Since 2026-12-26 about 17:40 local, each test program has a network of its own (`side_by_side.py`).

Numbers 60 on are those of request 006: see `006-desktop.md`.

Known here up to number 59: `auth::socket_tests::a_connection_older_than_the_key_goes_no_further` fails under load with `Interrupted system call`, also on `main` at c9a9978, where it passed 8 of 8 runs by itself. A `quick FAIL` whose only failures are this test with `again by itself: PASS` is that.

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
e956ddc quick FAIL test test-profiling 196s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (102541) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.02s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    ---- aspas_are_shown_and_asked_for stdout ----
    
    thread 'aspas_are_shown_and_asked_for' (104952) panicked at crates/bgpfcd/tests/bird_commands.rs:116:27:
    /tmp/bgpfcd-aspas-104950/bird.ctl: No such file or directory (os error 2)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    --
    test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.00s
    
    error: test failed, to rerun pass `-p bgpfcd --test bird_commands`
         Running tests/enhanced_refresh.rs (/home/bench/checks/005/target-b/debug/deps/enhanced_refresh-f698e5d691db85fc)
    
    running 10 tests
    --
    error: 2 targets failed:
        `-p bgpfc-sys --lib`
        `-p bgpfcd --test bird_commands`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
    again by itself: aspas_are_shown_and_asked_for FAIL
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (102412) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    ---- aspas_are_shown_and_asked_for stdout ----
    
    thread 'aspas_are_shown_and_asked_for' (104836) panicked at crates/bgpfcd/tests/bird_commands.rs:116:27:
    /tmp/bgpfcd-aspas-104834/bird.ctl: No such file or directory (os error 2)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    --
    test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.02s
    
    error: test failed, to rerun pass `-p bgpfcd --test bird_commands`
         Running tests/enhanced_refresh.rs (/home/bench/checks/005/target-a/debug/deps/enhanced_refresh-5f9c40fd07277fcf)
    
    running 10 tests
    --
    error: 2 targets failed:
        `-p bgpfc-sys --lib`
        `-p bgpfcd --test bird_commands`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
    again by itself: aspas_are_shown_and_asked_for FAIL
1d6eb02 miri-fib PASS 141s  
1d6eb02 miri-rest PASS 588s  
907df54 quick FAIL test test-profiling 142s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (110918) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    ---- aspas_are_shown_and_asked_for stdout ----
    
    thread 'aspas_are_shown_and_asked_for' (113333) panicked at crates/bgpfcd/tests/bird_commands.rs:116:27:
    /tmp/bgpfcd-aspas-113331/bird.ctl: No such file or directory (os error 2)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    --
    test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.02s
    
    error: test failed, to rerun pass `-p bgpfcd --test bird_commands`
         Running tests/enhanced_refresh.rs (/home/bench/checks/005/target-b/debug/deps/enhanced_refresh-f698e5d691db85fc)
    
    running 10 tests
    --
    error: 2 targets failed:
        `-p bgpfc-sys --lib`
        `-p bgpfcd --test bird_commands`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
    again by itself: aspas_are_shown_and_asked_for FAIL
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (110794) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    ---- aspas_are_shown_and_asked_for stdout ----
    
    thread 'aspas_are_shown_and_asked_for' (113227) panicked at crates/bgpfcd/tests/bird_commands.rs:116:27:
    /tmp/bgpfcd-aspas-113225/bird.ctl: No such file or directory (os error 2)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    --
    test result: FAILED. 3 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.02s
    
    error: test failed, to rerun pass `-p bgpfcd --test bird_commands`
         Running tests/enhanced_refresh.rs (/home/bench/checks/005/target-a/debug/deps/enhanced_refresh-5f9c40fd07277fcf)
    
    running 10 tests
    --
    error: 2 targets failed:
        `-p bgpfc-sys --lib`
        `-p bgpfcd --test bird_commands`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
    again by itself: aspas_are_shown_and_asked_for FAIL
1d6eb02 miri-rtr PASS 666s  
59d48ed miri-wire PASS 387s  
59d48ed miri-fib PASS 158s  
c4d4524 quick FAIL test test-profiling 186s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (122106) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    ---- aspas_are_shown_and_asked_for stdout ----
    
    thread 'aspas_are_shown_and_asked_for' (124566) panicked at crates/bgpfcd/tests/bird_commands.rs:116:27:
    /tmp/bgpfcd-aspas-124564/bird.ctl: No such file or directory (os error 2)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    --
    test result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.01s
    
    error: test failed, to rerun pass `-p bgpfcd --test bird_commands`
         Running tests/enhanced_refresh.rs (/home/bench/checks/005/target-b/debug/deps/enhanced_refresh-f698e5d691db85fc)
    
    running 10 tests
    --
    error: 2 targets failed:
        `-p bgpfc-sys --lib`
        `-p bgpfcd --test bird_commands`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
    again by itself: aspas_are_shown_and_asked_for FAIL
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (121977) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    ---- aspas_are_shown_and_asked_for stdout ----
    
    thread 'aspas_are_shown_and_asked_for' (124407) panicked at crates/bgpfcd/tests/bird_commands.rs:116:27:
    /tmp/bgpfcd-aspas-124405/bird.ctl: No such file or directory (os error 2)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    --
    test result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.01s
    
    error: test failed, to rerun pass `-p bgpfcd --test bird_commands`
         Running tests/enhanced_refresh.rs (/home/bench/checks/005/target-a/debug/deps/enhanced_refresh-5f9c40fd07277fcf)
    
    running 10 tests
    --
    error: 2 targets failed:
        `-p bgpfc-sys --lib`
        `-p bgpfcd --test bird_commands`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
    again by itself: aspas_are_shown_and_asked_for FAIL
6c64ab9 quick FAIL test test-profiling 171s  
test-profiling
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (131725) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-b/debug/deps/signals-1f1f5ea16994cf55)
    
    running 1 test
    --
    ---- aspas_are_shown_and_asked_for stdout ----
    
    thread 'aspas_are_shown_and_asked_for' (134139) panicked at crates/bgpfcd/tests/bird_commands.rs:116:27:
    /tmp/bgpfcd-aspas-134137/bird.ctl: No such file or directory (os error 2)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    --
    test result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.02s
    
    error: test failed, to rerun pass `-p bgpfcd --test bird_commands`
         Running tests/enhanced_refresh.rs (/home/bench/checks/005/target-b/debug/deps/enhanced_refresh-f698e5d691db85fc)
    
    running 10 tests
    --
    error: 2 targets failed:
        `-p bgpfc-sys --lib`
        `-p bgpfcd --test bird_commands`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
    again by itself: aspas_are_shown_and_asked_for FAIL
test
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (131837) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 82 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    error: test failed, to rerun pass `-p bgpfc-sys --lib`
         Running tests/signals.rs (/home/bench/checks/005/target-a/debug/deps/signals-ae7c34ea2504bb88)
    
    running 1 test
    --
    ---- aspas_are_shown_and_asked_for stdout ----
    
    thread 'aspas_are_shown_and_asked_for' (134268) panicked at crates/bgpfcd/tests/bird_commands.rs:116:27:
    /tmp/bgpfcd-aspas-134266/bird.ctl: No such file or directory (os error 2)
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    
    --
    test result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 30.02s
    
    error: test failed, to rerun pass `-p bgpfcd --test bird_commands`
         Running tests/enhanced_refresh.rs (/home/bench/checks/005/target-a/debug/deps/enhanced_refresh-5f9c40fd07277fcf)
    
    running 10 tests
    --
    error: 2 targets failed:
        `-p bgpfc-sys --lib`
        `-p bgpfcd --test bird_commands`
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
    again by itself: aspas_are_shown_and_asked_for FAIL
5d8864a quick FAIL test test-profiling 76s  
test-profiling
    ---- a_missing_routinator_stops_the_start stdout ----
    
    thread 'a_missing_routinator_stops_the_start' (141081) panicked at crates/bgpfcd/tests/start.rs:372:28:
    2026-12-26T22:47:58.370Z INFO  msg="profiling build" spans=true interval_secs=0
    2026-12-26T22:47:58.370Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfcd-test-141056-missing-routinator/bgpfcd.conf netns=- vrf=- local_as=AS65000 router_id=192.0.2.1 fib_mode=dry-run rpki=sidecar enforcement=drop-invalid startup=accept
    2026-12-26T22:47:58.371Z INFO  msg="kernel: table read" routes=2 links=3 reason=startup
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.86s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-b/debug/deps/bgpfc_config-af1ef39dcf314ff3) in 0.1s
    
    running 87 tests
    again by itself: a_missing_routinator_stops_the_start FAIL
test
    ---- a_missing_routinator_stops_the_start stdout ----
    
    thread 'a_missing_routinator_stops_the_start' (139614) panicked at crates/bgpfcd/tests/start.rs:372:28:
    2026-12-26T22:47:54.453Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfcd-test-139573-missing-routinator/bgpfcd.conf netns=- vrf=- local_as=AS65000 router_id=192.0.2.1 fib_mode=dry-run rpki=sidecar enforcement=drop-invalid startup=accept
    2026-12-26T22:47:54.456Z INFO  msg="kernel: table read" routes=2 links=3 reason=startup
    2026-12-26T22:47:54.456Z INFO  msg="listening" address=127.0.0.1:37253
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.88s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-a/debug/deps/bgpfc_config-15d1337d790f4232) in 0.1s
    
    running 87 tests
    again by itself: a_missing_routinator_stops_the_start FAIL
59d48ed miri-rtr PASS 680s  
1ff33ae quick FAIL test test-profiling 87s  
test-profiling
    ---- a_missing_routinator_stops_the_start stdout ----
    
    thread 'a_missing_routinator_stops_the_start' (151861) panicked at crates/bgpfcd/tests/start.rs:372:28:
    2026-12-26T22:49:22.937Z INFO  msg="profiling build" spans=true interval_secs=0
    2026-12-26T22:49:22.937Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfcd-test-151834-missing-routinator/bgpfcd.conf netns=- vrf=- local_as=AS65000 router_id=192.0.2.1 fib_mode=dry-run rpki=sidecar enforcement=drop-invalid startup=accept
    2026-12-26T22:49:22.939Z INFO  msg="kernel: table read" routes=2 links=3 reason=startup
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.87s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-b/debug/deps/bgpfc_config-af1ef39dcf314ff3) in 0.1s
    
    running 87 tests
    again by itself: a_missing_routinator_stops_the_start FAIL
test
    ---- a_missing_routinator_stops_the_start stdout ----
    
    thread 'a_missing_routinator_stops_the_start' (152467) panicked at crates/bgpfcd/tests/start.rs:372:28:
    2026-12-26T22:49:23.157Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfcd-test-152419-missing-routinator/bgpfcd.conf netns=- vrf=- local_as=AS65000 router_id=192.0.2.1 fib_mode=dry-run rpki=sidecar enforcement=drop-invalid startup=accept
    2026-12-26T22:49:23.168Z INFO  msg="kernel: table read" routes=2 links=3 reason=startup
    2026-12-26T22:49:23.168Z INFO  msg="listening" address=127.0.0.1:38117
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.90s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-a/debug/deps/bgpfc_config-15d1337d790f4232) in 0.2s
    
    running 87 tests
    again by itself: a_missing_routinator_stops_the_start FAIL
59d48ed miri-rest PASS 601s  
dae4ec1 miri-wire PASS 437s  
4836f6e quick FAIL test test-profiling 88s  
test-profiling
    ---- a_missing_routinator_stops_the_start stdout ----
    
    thread 'a_missing_routinator_stops_the_start' (165464) panicked at crates/bgpfcd/tests/start.rs:372:28:
    2026-12-26T22:50:50.714Z INFO  msg="profiling build" spans=true interval_secs=0
    2026-12-26T22:50:50.714Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfcd-test-165363-missing-routinator/bgpfcd.conf netns=- vrf=- local_as=AS65000 router_id=192.0.2.1 fib_mode=dry-run rpki=sidecar enforcement=drop-invalid startup=accept
    2026-12-26T22:50:50.718Z INFO  msg="kernel: table read" routes=2 links=3 reason=startup
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.87s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-b/debug/deps/bgpfc_config-af1ef39dcf314ff3) in 0.2s
    
    running 87 tests
    --
    ---- auth::socket_tests::a_connection_older_than_the_key_goes_no_further stdout ----
    
    thread 'auth::socket_tests::a_connection_older_than_the_key_goes_no_further' (171092) panicked at crates/bgpfc-sys/src/auth.rs:728:13:
    assertion `left == right` failed: Interrupted system call (os error 4)
      left: Interrupted
     right: WouldBlock
    --
    test result: FAILED. 87 passed; 1 failed; 5 ignored; 0 measured; 0 filtered out; finished in 9.01s
    
    
    error: test failed: bgpfc_sys (101)
         Running bgpfc_prof (/home/bench/checks/005/target-b/debug/deps/bgpfc_prof-e7c27e45e1b238ff) in 0.0s
    
    running 15 tests
    again by itself: a_missing_routinator_stops_the_start FAIL
    again by itself: auth::socket_tests::a_connection_older_than_the_key_goes_no_further PASS
test
    ---- a_missing_routinator_stops_the_start stdout ----
    
    thread 'a_missing_routinator_stops_the_start' (164753) panicked at crates/bgpfcd/tests/start.rs:372:28:
    2026-12-26T22:50:50.229Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfcd-test-164703-missing-routinator/bgpfcd.conf netns=- vrf=- local_as=AS65000 router_id=192.0.2.1 fib_mode=dry-run rpki=sidecar enforcement=drop-invalid startup=accept
    2026-12-26T22:50:50.230Z INFO  msg="kernel: table read" routes=2 links=3 reason=startup
    2026-12-26T22:50:50.230Z INFO  msg="listening" address=127.0.0.1:38533
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.87s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-a/debug/deps/bgpfc_config-15d1337d790f4232) in 0.1s
    
    running 87 tests
    again by itself: a_missing_routinator_stops_the_start FAIL
