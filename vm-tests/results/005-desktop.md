# 005: results from the desktop

Ryzen 7 5700X, WSL 2 (kernel 6.18.58.1), Ubuntu 22.04, 12 threads, 12 GB. Toolchain of `rust-toolchain.toml`; miri with nightly.
Quick checks, the two test runs at once, with four miri runs beside them. Since 2026-12-26 about 17:40 local, each test program has a network of its own (`side_by_side.py`).

Numbers 60 on are those of request 006: see `006-desktop.md`.

Known here up to number 59: `auth::socket_tests::a_connection_older_than_the_key_goes_no_further` fails under load with `Interrupted system call`, also on `main` at c9a9978, where it passed 8 of 8 runs by itself. A `quick FAIL` whose only failures are this test with `again by itself: PASS` is that.

note: the earlier quick FAIL lines of e956ddc, 907df54, c4d4524, 6c64ab9, 5d8864a, 1ff33ae, 4836f6e were taken out and are being run again. Their failures of aspas_are_shown_and_asked_for and a_missing_routinator_stops_the_start came from this machine: an ordinary user cannot open port 179 here, and in an unprivileged network namespace the daemon cannot give up root. The quick checks run as root from now on.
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
e956ddc quick FAIL test test-profiling 89s  
test-profiling
    ---- a_user_namespace_weakens_the_owner_check stdout ----
    
    thread 'a_user_namespace_weakens_the_owner_check' (181736) panicked at crates/bgpfcd/tests/start.rs:510:5:
    unshare: failed to execute /home/bench/checks/005/target-b/debug/bgpfcd: Permission denied
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.85s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-b/debug/deps/bgpfc_config-af1ef39dcf314ff3) in 0.1s
    
    running 87 tests
    again by itself: a_user_namespace_weakens_the_owner_check FAIL
test
    ---- a_user_namespace_weakens_the_owner_check stdout ----
    
    thread 'a_user_namespace_weakens_the_owner_check' (180120) panicked at crates/bgpfcd/tests/start.rs:510:5:
    unshare: failed to execute /home/bench/checks/005/target-a/debug/bgpfcd: Permission denied
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.86s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-a/debug/deps/bgpfc_config-15d1337d790f4232) in 0.1s
    
    running 87 tests
    again by itself: a_user_namespace_weakens_the_owner_check FAIL
dae4ec1 miri-bfd PASS 233s  
907df54 quick FAIL test test-profiling 49s  
test-profiling
    ---- a_user_namespace_weakens_the_owner_check stdout ----
    
    thread 'a_user_namespace_weakens_the_owner_check' (189985) panicked at crates/bgpfcd/tests/start.rs:510:5:
    unshare: failed to execute /home/bench/checks/005/target-b/debug/bgpfcd: Permission denied
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.88s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-b/debug/deps/bgpfc_config-af1ef39dcf314ff3) in 0.1s
    
    running 87 tests
    again by itself: a_user_namespace_weakens_the_owner_check FAIL
test
    ---- a_user_namespace_weakens_the_owner_check stdout ----
    
    thread 'a_user_namespace_weakens_the_owner_check' (190145) panicked at crates/bgpfcd/tests/start.rs:510:5:
    unshare: failed to execute /home/bench/checks/005/target-a/debug/bgpfcd: Permission denied
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.85s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-a/debug/deps/bgpfc_config-15d1337d790f4232) in 0.2s
    
    running 87 tests
    again by itself: a_user_namespace_weakens_the_owner_check FAIL
c4d4524 quick FAIL test test-profiling 88s  
test-profiling
    ---- a_user_namespace_weakens_the_owner_check stdout ----
    
    thread 'a_user_namespace_weakens_the_owner_check' (203782) panicked at crates/bgpfcd/tests/start.rs:510:5:
    unshare: failed to execute /home/bench/checks/005/target-b/debug/bgpfcd: Permission denied
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.87s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-b/debug/deps/bgpfc_config-af1ef39dcf314ff3) in 0.1s
    
    running 87 tests
    again by itself: a_user_namespace_weakens_the_owner_check FAIL
test
    ---- a_user_namespace_weakens_the_owner_check stdout ----
    
    thread 'a_user_namespace_weakens_the_owner_check' (202350) panicked at crates/bgpfcd/tests/start.rs:510:5:
    unshare: failed to execute /home/bench/checks/005/target-a/debug/bgpfcd: Permission denied
    
    note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
    --
    test result: FAILED. 8 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 36.87s
    
    
    error: test failed: start (101)
         Running bgpfc_config (/home/bench/checks/005/target-a/debug/deps/bgpfc_config-15d1337d790f4232) in 0.1s
    
    running 87 tests
    again by itself: a_user_namespace_weakens_the_owner_check FAIL
