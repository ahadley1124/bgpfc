# 006: the tests that failed on the VM, on the desktop, number 86 `216eb68`

Debian 12 in a folder of its own inside WSL 2 (kernel 6.18.58.1-microsoft-standard-WSL2), Ryzen 7 5700X, 12 threads. BIRD: BIRD version 2.17.6 (built from tag v2.17.6). FRR 8.4.4-1.1~deb12u2 (Debian package). Each test by itself. The quick checks were running beside some of the runs.

For the `threads 1` runs the test harness (`interop/src/lib.rs`, `start_bgpfcd`) was changed to put `threads 1;` at the top of the daemon's file when an environment variable is set; without it the harness does what it did. Logs of runs that pass are not kept by the tests.

| Test | As it is, 3 runs | With `threads 1;` |
|---|---|---|
| `matrix::ipv6_routes_reach_frr_and_bird` | FAIL, FAIL, FAIL |  |
| `birdc::birdc_is_answered_as_by_bird` | FAIL, FAIL, FAIL |  |
| `graceful_restart::bgpfcd_keeps_the_routes_of_a_bird_that_restarts_gracefully` | pass, pass, pass | pass, pass, pass |
| `graceful_restart::bgpfcd_keeps_the_routes_of_an_frr_that_restarts` | FAIL, pass, FAIL | pass, pass, pass |
| `graceful_restart::the_restart_time_ends_the_wait_for_a_bird_that_does_not_return` | FAIL, FAIL, pass | pass, pass, pass |
| `rpki::a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update` | FAIL, FAIL, FAIL | pass, pass, pass |
| `igp::a_restart_loses_nothing_with_the_hooks` | FAIL, FAIL, FAIL |  |
| `vpn::a_vpn_over_srv6_with_frr` | FAIL, FAIL, FAIL |  |
| `vpn::labels_of_our_own_with_frr` | pass, pass, pass |  |
| `bird_rip::the_same_rip_does_the_same` | FAIL, FAIL, FAIL |  |
| `bird_rip::the_same_ripng_does_the_same` | FAIL, stopped |  |

## `matrix::ipv6_routes_reach_frr_and_bird`

Output of `run1`:

````

running 1 test
test ipv6_routes_reach_frr_and_bird ... FAILED

failures:

---- ipv6_routes_reach_frr_and_bird stdout ----

thread 'ipv6_routes_reach_frr_and_bird' (689751) panicked at interop/tests/matrix.rs:507:5:
frr:
BGP table version is 2, local router ID is 10.99.45.2, vrf id 0
Default local pref 100, local AS 65020
Status codes:  s suppressed, d damped, h history, * valid, > best, = multipath,
               i internal, r RIB-failure, S Stale, R Removed
Nexthop codes: @NNN nexthop's vrf id, < announce-nh-self
Origin codes:  i - IGP, e - EGP, ? - incomplete
RPKI validation codes: V valid, I invalid, N Not found

   Network          Next Hop            Metric LocPrf Weight Path
*> 2001:db8:b::/48  fe80::54a5:a5ff:fe52:dd73
                                                           0 65000 65030 i
*> 2001:db8:f::/48  ::                       0         32768 i

Displayed  2 routes and 2 total paths

bird:
BIRD 2.17.6 ready.
Table master6:
2001:db8:f::/48      unicast [six 00:17:11.743] * (100) [AS65020i]
	via 2001:db8:8::1 on vm69750c
	Type: BGP univ
	BGP.origin: IGP
	BGP.as_path: 65000 65020
	BGP.next_hop: 2001:db8:8::1 fe80::448b:5bff:fe71:5491
	BGP.local_pref: 100
2001:db8:a::/48      unicast [six 00:17:10.115] * (100) [AS65010i]
	via 2001:db8:8::1 on vm69750c
	Type: BGP univ
	BGP.origin: IGP
	BGP.as_path: 65000 65010
	BGP.next_hop: 2001:db8:8::1 fe80::448b:5bff:fe71:5491
	BGP.local_pref: 100
2001:db8:b::/48      blackhole [static2 00:17:09.615] * (200)
	Type: static univ

2026-12-27T00:17:09.617Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-m69750/bgpfcd-bgpfc-m69750-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.45.1 fib_mode=dry-run rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=9 warning="neighbor 2001:db8:9::2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=9 warning="neighbor 2001:db8:9::2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=10 warning="neighbor 2001:db8:8::2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=10 warning="neighbor 2001:db8:8::2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=11 warning="neighbor 10.99.45.21: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=11 warning="neighbor 10.99.45.21: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:17:09.618Z INFO  msg="kernel: table read" routes=5 links=3 reason=startup
2026-12-27T00:17:09.619Z INFO  msg="neighbor configured" peer=2001:db8:9::2 remote_as=AS65020 passive=true import=ANY export=ANY
2026-12-27T00:17:09.619Z INFO  msg="neighbor configured" peer=2001:db8:8::2 remote_as=AS65030 passive=false import=ANY export=ANY
2026-12-27T00:17:09.619Z INFO  msg="neighbor configured" peer=10.99.45.21 remote_as=AS65010 passive=true import=ANY export=ANY
2026-12-27T00:17:09.619Z INFO  msg="listening" address=10.99.45.1:179
2026-12-27T00:17:09.619Z INFO  msg="listening" address=[2001:db8:9::1]:179
2026-12-27T00:17:09.619Z INFO  msg="listening" address=[2001:db8:8::1]:179
2026-12-27T00:17:09.620Z INFO  msg="route table" threads=12
2026-12-27T00:17:09.623Z INFO  msg="session state" peer=2001:db8:9::2 from=Idle to=Active event=1
2026-12-27T00:17:09.623Z INFO  msg="session state" peer=2001:db8:8::2 from=Idle to=Connect event=1
2026-12-27T00:17:09.623Z INFO  msg="session state" peer=10.99.45.21 from=Idle to=Active event=1
2026-12-27T00:17:09.624Z INFO  msg="session state" peer=2001:db8:8::2 from=Connect to=OpenSent event=16
2026-12-27T00:17:09.624Z INFO  msg="session state" peer=2001:db8:8::2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:17:09.624Z INFO  msg="session state" peer=2001:db8:8::2 from=OpenConfirm to=Established event=26
2026-12-27T00:17:09.624Z INFO  msg="session established" peer=2001:db8:8::2 remote_as=AS65030 router_id=10.98.45.2 hold=30s families=1
2026-12-27T00:17:09.624Z INFO  msg="rib: peer up" peer=2001:db8:8::2 local=2001:db8:8::1 families=ipv6-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=0
2026-12-27T00:17:09.624Z DEBUG msg="rib: update" peer=2001:db8:8::2 announced=1 withdrawn=0
2026-12-27T00:17:09.625Z DEBUG msg="fib: dry-run" op=install prefix=2001:db8:b::/48 gateway=2001:db8:8::2 oif=5
2026-12-27T00:17:09.625Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=2001:db8:b::/48
2026-12-27T00:17:09.625Z DEBUG msg="rib: send" peer=2001:db8:8::2 octets=29
2026-12-27T00:17:09.625Z DEBUG msg="end-of-rib" peer=2001:db8:8::2 family=ipv6-unicast
2026-12-27T00:17:09.625Z INFO  msg="rib: end-of-rib" peer=2001:db8:8::2 family=ipv6-unicast
2026-12-27T00:17:09.675Z INFO  msg="bgp converged" seconds=0 waited_in_vain_for=-
2026-12-27T00:17:09.916Z DEBUG msg="incoming connection" peer=10.99.45.21
2026-12-27T00:17:09.916Z INFO  msg="session state" peer=10.99.45.21 from=Active to=OpenSent event=17
2026-12-27T00:17:09.916Z INFO  msg="session state" peer=10.99.45.21 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:17:09.916Z INFO  msg="session state" peer=10.99.45.21 from=OpenConfirm to=Established event=26
2026-12-27T00:17:09.916Z INFO  msg="session established" peer=10.99.45.21 remote_as=AS65010 router_id=10.99.45.21 hold=30s families=2
2026-12-27T00:17:09.917Z INFO  msg="rib: peer up" peer=10.99.45.21 local=10.99.45.1 families=ipv4-unicast,ipv6-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:17:09.917Z DEBUG msg="rib: send" peer=10.99.45.21 octets=87
2026-12-27T00:17:09.917Z DEBUG msg="rib: send" peer=10.99.45.21 octets=23
2026-12-27T00:17:09.917Z DEBUG msg="rib: send" peer=10.99.45.21 octets=29
2026-12-27T00:17:10.114Z DEBUG msg="rib: update" peer=10.99.45.21 announced=1 withdrawn=0
2026-12-27T00:17:10.115Z DEBUG msg="rib: send" peer=2001:db8:8::2 octets=87
2026-12-27T00:17:10.115Z DEBUG msg="fib: dry-run" op=install prefix=2001:db8:a::/48 gateway=2001:db8:9::2 oif=3
2026-12-27T00:17:10.625Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=2001:db8:a::/48
2026-12-27T00:17:10.641Z DEBUG msg="connection from unconfigured address" from=10.99.45.2:55250
2026-12-27T00:17:10.641Z DEBUG msg="incoming connection" peer=2001:db8:9::2
2026-12-27T00:17:10.641Z INFO  msg="session state" peer=2001:db8:9::2 from=Active to=OpenSent event=17
2026-12-27T00:17:10.641Z INFO  msg="session state" peer=2001:db8:9::2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:17:10.642Z INFO  msg="session state" peer=2001:db8:9::2 from=OpenConfirm to=Established event=26
2026-12-27T00:17:10.642Z INFO  msg="session established" peer=2001:db8:9::2 remote_as=AS65020 router_id=10.99.45.2 hold=30s families=1
2026-12-27T00:17:10.642Z INFO  msg="rib: peer up" peer=2001:db8:9::2 local=2001:db8:9::1 families=ipv6-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=0
2026-12-27T00:17:10.642Z DEBUG msg="rib: send" peer=2001:db8:9::2 octets=87
2026-12-27T00:17:10.642Z DEBUG msg="rib: send" peer=2001:db8:9::2 octets=29
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.037Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.037Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.037Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.037Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.742Z DEBUG msg="end-of-rib" peer=2001:db8:9::2 family=ipv6-unicast
2026-12-27T00:17:11.742Z DEBUG msg="rib: update" peer=2001:db8:9::2 announced=1 withdrawn=0
2026-12-27T00:17:11.742Z INFO  msg="rib: end-of-rib" peer=2001:db8:9::2 family=ipv6-unicast
2026-12-27T00:17:11.743Z DEBUG msg="rib: update" peer=2001:db8:9::2 announced=1 withdrawn=0
2026-12-27T00:17:11.743Z DEBUG msg="rib: send" peer=10.99.45.21 octets=87
2026-12-27T00:17:11.743Z DEBUG msg="fib: dry-run" op=install prefix=2001:db8:f::/48 gateway=2001:db8:9::2 oif=3
2026-12-27T00:17:11.743Z DEBUG msg="rib: send" peer=2001:db8:8::2 octets=87
2026-12-27T00:17:11.743Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=2001:db8:f::/48

note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-m69750


failures:
    ipv6_routes_reach_frr_and_bird

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 5 filtered out; finished in 41.68s

error: test failed, to rerun pass `-p interop --test matrix`
````

Log of the daemon, `bgpfcd-bgpfc-m69750-a.log`:

````
2026-12-27T00:17:09.617Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-m69750/bgpfcd-bgpfc-m69750-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.45.1 fib_mode=dry-run rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=9 warning="neighbor 2001:db8:9::2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=9 warning="neighbor 2001:db8:9::2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=10 warning="neighbor 2001:db8:8::2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=10 warning="neighbor 2001:db8:8::2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=11 warning="neighbor 10.99.45.21: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="configuration" line=11 warning="neighbor 10.99.45.21: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:17:09.617Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:17:09.618Z INFO  msg="kernel: table read" routes=5 links=3 reason=startup
2026-12-27T00:17:09.619Z INFO  msg="neighbor configured" peer=2001:db8:9::2 remote_as=AS65020 passive=true import=ANY export=ANY
2026-12-27T00:17:09.619Z INFO  msg="neighbor configured" peer=2001:db8:8::2 remote_as=AS65030 passive=false import=ANY export=ANY
2026-12-27T00:17:09.619Z INFO  msg="neighbor configured" peer=10.99.45.21 remote_as=AS65010 passive=true import=ANY export=ANY
2026-12-27T00:17:09.619Z INFO  msg="listening" address=10.99.45.1:179
2026-12-27T00:17:09.619Z INFO  msg="listening" address=[2001:db8:9::1]:179
2026-12-27T00:17:09.619Z INFO  msg="listening" address=[2001:db8:8::1]:179
2026-12-27T00:17:09.620Z INFO  msg="route table" threads=12
2026-12-27T00:17:09.623Z INFO  msg="session state" peer=2001:db8:9::2 from=Idle to=Active event=1
2026-12-27T00:17:09.623Z INFO  msg="session state" peer=2001:db8:8::2 from=Idle to=Connect event=1
2026-12-27T00:17:09.623Z INFO  msg="session state" peer=10.99.45.21 from=Idle to=Active event=1
2026-12-27T00:17:09.624Z INFO  msg="session state" peer=2001:db8:8::2 from=Connect to=OpenSent event=16
2026-12-27T00:17:09.624Z INFO  msg="session state" peer=2001:db8:8::2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:17:09.624Z INFO  msg="session state" peer=2001:db8:8::2 from=OpenConfirm to=Established event=26
2026-12-27T00:17:09.624Z INFO  msg="session established" peer=2001:db8:8::2 remote_as=AS65030 router_id=10.98.45.2 hold=30s families=1
2026-12-27T00:17:09.624Z INFO  msg="rib: peer up" peer=2001:db8:8::2 local=2001:db8:8::1 families=ipv6-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=0
2026-12-27T00:17:09.624Z DEBUG msg="rib: update" peer=2001:db8:8::2 announced=1 withdrawn=0
2026-12-27T00:17:09.625Z DEBUG msg="fib: dry-run" op=install prefix=2001:db8:b::/48 gateway=2001:db8:8::2 oif=5
2026-12-27T00:17:09.625Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=2001:db8:b::/48
2026-12-27T00:17:09.625Z DEBUG msg="rib: send" peer=2001:db8:8::2 octets=29
2026-12-27T00:17:09.625Z DEBUG msg="end-of-rib" peer=2001:db8:8::2 family=ipv6-unicast
2026-12-27T00:17:09.625Z INFO  msg="rib: end-of-rib" peer=2001:db8:8::2 family=ipv6-unicast
2026-12-27T00:17:09.675Z INFO  msg="bgp converged" seconds=0 waited_in_vain_for=-
2026-12-27T00:17:09.916Z DEBUG msg="incoming connection" peer=10.99.45.21
2026-12-27T00:17:09.916Z INFO  msg="session state" peer=10.99.45.21 from=Active to=OpenSent event=17
2026-12-27T00:17:09.916Z INFO  msg="session state" peer=10.99.45.21 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:17:09.916Z INFO  msg="session state" peer=10.99.45.21 from=OpenConfirm to=Established event=26
2026-12-27T00:17:09.916Z INFO  msg="session established" peer=10.99.45.21 remote_as=AS65010 router_id=10.99.45.21 hold=30s families=2
2026-12-27T00:17:09.917Z INFO  msg="rib: peer up" peer=10.99.45.21 local=10.99.45.1 families=ipv4-unicast,ipv6-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:17:09.917Z DEBUG msg="rib: send" peer=10.99.45.21 octets=87
2026-12-27T00:17:09.917Z DEBUG msg="rib: send" peer=10.99.45.21 octets=23
2026-12-27T00:17:09.917Z DEBUG msg="rib: send" peer=10.99.45.21 octets=29
2026-12-27T00:17:10.114Z DEBUG msg="rib: update" peer=10.99.45.21 announced=1 withdrawn=0
2026-12-27T00:17:10.115Z DEBUG msg="rib: send" peer=2001:db8:8::2 octets=87
2026-12-27T00:17:10.115Z DEBUG msg="fib: dry-run" op=install prefix=2001:db8:a::/48 gateway=2001:db8:9::2 oif=3
2026-12-27T00:17:10.625Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=2001:db8:a::/48
2026-12-27T00:17:10.641Z DEBUG msg="connection from unconfigured address" from=10.99.45.2:55250
2026-12-27T00:17:10.641Z DEBUG msg="incoming connection" peer=2001:db8:9::2
2026-12-27T00:17:10.641Z INFO  msg="session state" peer=2001:db8:9::2 from=Active to=OpenSent event=17
2026-12-27T00:17:10.641Z INFO  msg="session state" peer=2001:db8:9::2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:17:10.642Z INFO  msg="session state" peer=2001:db8:9::2 from=OpenConfirm to=Established event=26
2026-12-27T00:17:10.642Z INFO  msg="session established" peer=2001:db8:9::2 remote_as=AS65020 router_id=10.99.45.2 hold=30s families=1
2026-12-27T00:17:10.642Z INFO  msg="rib: peer up" peer=2001:db8:9::2 local=2001:db8:9::1 families=ipv6-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=0
2026-12-27T00:17:10.642Z DEBUG msg="rib: send" peer=2001:db8:9::2 octets=87
2026-12-27T00:17:10.642Z DEBUG msg="rib: send" peer=2001:db8:9::2 octets=29
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.909Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:10.910Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.037Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.037Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.037Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.037Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.038Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:17:11.742Z DEBUG msg="end-of-rib" peer=2001:db8:9::2 family=ipv6-unicast
2026-12-27T00:17:11.742Z DEBUG msg="rib: update" peer=2001:db8:9::2 announced=1 withdrawn=0
2026-12-27T00:17:11.742Z INFO  msg="rib: end-of-rib" peer=2001:db8:9::2 family=ipv6-unicast
2026-12-27T00:17:11.743Z DEBUG msg="rib: update" peer=2001:db8:9::2 announced=1 withdrawn=0
2026-12-27T00:17:11.743Z DEBUG msg="rib: send" peer=10.99.45.21 octets=87
2026-12-27T00:17:11.743Z DEBUG msg="fib: dry-run" op=install prefix=2001:db8:f::/48 gateway=2001:db8:9::2 oif=3
2026-12-27T00:17:11.743Z DEBUG msg="rib: send" peer=2001:db8:8::2 octets=87
2026-12-27T00:17:11.743Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=2001:db8:f::/48
2026-12-27T00:17:50.388Z INFO  msg="session state" peer=10.99.45.21 from=Established to=Idle event=18
2026-12-27T00:17:50.388Z INFO  msg="session down" peer=10.99.45.21 routes_kept=false
````

## `birdc::birdc_is_answered_as_by_bird`

Output of `run1`:

````

running 1 test
test birdc_is_answered_as_by_bird ... FAILED

failures:

---- birdc_is_answered_as_by_bird stdout ----

thread 'birdc_is_answered_as_by_bird' (711858) panicked at interop/tests/birdc.rs:155:5:
["Table master4:", "NET unicast [peer TIME] * (100) [ASASNi]", "via HOP", "preference: 100", "from: HOP", "source: BGP", "bgp_origin: IGP", "bgp_path: ASN", "bgp_next_hop: HOP", "bgp_local_pref: 100", "Internal route handling values: 0L 0G 0S id 0"]
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-bc1845


failures:
    birdc_is_answered_as_by_bird

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.57s

error: test failed, to rerun pass `-p interop --test birdc`
````

Log of the daemon, `bgpfcd-bgpfc-bc1845-a.log`:

````
2026-12-27T00:19:14.520Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-bc1845/bgpfcd-bgpfc-bc1845-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.1.1 fib_mode=dry-run rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:19:14.520Z WARN  msg="configuration" line=8 warning="neighbor 10.99.1.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:19:14.520Z WARN  msg="configuration" line=8 warning="neighbor 10.99.1.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:19:14.520Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:19:14.521Z INFO  msg="kernel: table read" routes=2 links=2 reason=startup
2026-12-27T00:19:14.521Z INFO  msg="neighbor configured" peer=10.99.1.2 remote_as=AS65001 passive=false import=ANY export=ANY
2026-12-27T00:19:14.521Z INFO  msg="listening" address=10.99.1.1:179
2026-12-27T00:19:14.531Z INFO  msg="control socket" path=/tmp/bgpfc-interop-bc1845/bgpfcd.sock
2026-12-27T00:19:14.531Z INFO  msg="socket for bird's commands" path=/tmp/bgpfc-interop-bc1845/bird-of-bgpfcd.ctl
2026-12-27T00:19:14.532Z INFO  msg="route table" threads=12
2026-12-27T00:19:14.539Z INFO  msg="session state" peer=10.99.1.2 from=Idle to=Connect event=1
2026-12-27T00:19:14.547Z INFO  msg="session state" peer=10.99.1.2 from=Connect to=OpenSent event=16
2026-12-27T00:19:14.555Z INFO  msg="session state" peer=10.99.1.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:19:14.555Z INFO  msg="session state" peer=10.99.1.2 from=OpenConfirm to=Established event=26
2026-12-27T00:19:14.555Z INFO  msg="session established" peer=10.99.1.2 remote_as=AS65001 router_id=10.99.1.2 hold=30s families=1
2026-12-27T00:19:14.555Z INFO  msg="rib: peer up" peer=10.99.1.2 local=10.99.1.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:19:14.556Z DEBUG msg="rib: send" peer=10.99.1.2 octets=47
2026-12-27T00:19:14.556Z DEBUG msg="end-of-rib" peer=10.99.1.2 family=ipv4-unicast
2026-12-27T00:19:14.559Z INFO  msg="rib: end-of-rib" peer=10.99.1.2 family=ipv4-unicast
2026-12-27T00:19:14.559Z DEBUG msg="rib: update" peer=10.99.1.2 announced=1 withdrawn=0
2026-12-27T00:19:14.559Z DEBUG msg="rib: send" peer=10.99.1.2 octets=23
2026-12-27T00:19:14.560Z DEBUG msg="fib: dry-run" op=install prefix=192.0.2.0/24 gateway=10.99.1.2 oif=15
2026-12-27T00:19:14.560Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=192.0.2.0/24
2026-12-27T00:19:14.611Z INFO  msg="bgp converged" seconds=0 waited_in_vain_for=-
````

## `graceful_restart::bgpfcd_keeps_the_routes_of_an_frr_that_restarts`

Output of `run1`:

````

running 1 test
test bgpfcd_keeps_the_routes_of_an_frr_that_restarts ... FAILED

failures:

---- bgpfcd_keeps_the_routes_of_an_frr_that_restarts stdout ----

thread 'bgpfcd_keeps_the_routes_of_an_frr_that_restarts' (721951) panicked at interop/tests/graceful_restart.rs:818:5:
2026-12-27T00:19:50.355Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-gf1950/bgpfcd-bgpfc-gf1950-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.26.1 fib_mode=dry-run rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:19:50.355Z WARN  msg="configuration" line=8 warning="neighbor 10.99.26.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:19:50.355Z WARN  msg="configuration" line=8 warning="neighbor 10.99.26.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:19:50.355Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:19:50.355Z INFO  msg="kernel: table read" routes=2 links=2 reason=startup
2026-12-27T00:19:50.355Z INFO  msg="neighbor configured" peer=10.99.26.2 remote_as=AS65001 passive=false import=ANY export=ANY
2026-12-27T00:19:50.355Z INFO  msg="listening" address=10.99.26.1:179
2026-12-27T00:19:50.356Z INFO  msg="control socket" path=/tmp/bgpfc-interop-gf1950/ctl.sock
2026-12-27T00:19:50.356Z INFO  msg="route table" threads=12
2026-12-27T00:19:50.359Z INFO  msg="session state" peer=10.99.26.2 from=Idle to=Connect event=1
2026-12-27T00:19:50.359Z WARN  msg="connect failed" peer=10.99.26.2 error="Connection refused (os error 111)" ttl=1
2026-12-27T00:19:50.359Z INFO  msg="session state" peer=10.99.26.2 from=Connect to=Idle event=18
2026-12-27T00:19:51.378Z DEBUG msg="incoming connection" peer=10.99.26.2
2026-12-27T00:19:51.378Z DEBUG msg="connection while idle, closing" peer=10.99.26.2
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:54.607Z INFO  msg="session state" peer=10.99.26.2 from=Idle to=Connect event=13
2026-12-27T00:19:54.607Z INFO  msg="session state" peer=10.99.26.2 from=Connect to=OpenSent event=16
2026-12-27T00:19:54.608Z INFO  msg="session state" peer=10.99.26.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:19:54.608Z INFO  msg="session state" peer=10.99.26.2 from=OpenConfirm to=Established event=26
2026-12-27T00:19:54.608Z INFO  msg="session established" peer=10.99.26.2 remote_as=AS65001 router_id=10.99.26.2 hold=30s families=1
2026-12-27T00:19:54.608Z INFO  msg="rib: peer up" peer=10.99.26.2 local=10.99.26.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:19:54.608Z DEBUG msg="rib: send" peer=10.99.26.2 octets=23
2026-12-27T00:19:55.708Z DEBUG msg="end-of-rib" peer=10.99.26.2 family=ipv4-unicast
2026-12-27T00:19:55.709Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:19:55.709Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:19:55.709Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:19:55.709Z INFO  msg="rib: end-of-rib" peer=10.99.26.2 family=ipv4-unicast
2026-12-27T00:19:55.709Z DEBUG msg="fib: dry-run" op=install prefix=198.51.100.0/24 gateway=10.99.26.2 oif=33
2026-12-27T00:19:55.709Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=198.51.100.0/24
2026-12-27T00:19:55.709Z DEBUG msg="fib: dry-run" op=install prefix=203.0.113.0/24 gateway=10.99.26.2 oif=33
2026-12-27T00:19:55.709Z DEBUG msg="fib: dry-run" op=install prefix=192.0.2.0/24 gateway=10.99.26.2 oif=33
2026-12-27T00:19:55.902Z INFO  msg="session state" peer=10.99.26.2 from=Established to=Idle event=18
2026-12-27T00:19:55.902Z INFO  msg="session down" peer=10.99.26.2 routes_kept=true
2026-12-27T00:19:55.903Z INFO  msg="rib: peer down, routes kept as stale" peer=10.99.26.2 routes_kept=3 routes_deleted=0 restart_time=120
2026-12-27T00:19:56.709Z INFO  msg="fib: changes" mode=dry-run install=2 delete=0 failed=0 prefixes=203.0.113.0/24,192.0.2.0/24
2026-12-27T00:19:56.932Z DEBUG msg="incoming connection" peer=10.99.26.2
2026-12-27T00:19:56.932Z DEBUG msg="connection while idle, closing" peer=10.99.26.2
2026-12-27T00:19:59.788Z INFO  msg="session state" peer=10.99.26.2 from=Idle to=Connect event=13
2026-12-27T00:19:59.788Z INFO  msg="session state" peer=10.99.26.2 from=Connect to=OpenSent event=16
2026-12-27T00:19:59.788Z INFO  msg="session state" peer=10.99.26.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:19:59.788Z INFO  msg="session state" peer=10.99.26.2 from=OpenConfirm to=Established event=26
2026-12-27T00:19:59.788Z INFO  msg="session established" peer=10.99.26.2 remote_as=AS65001 router_id=10.99.26.2 hold=30s families=1
2026-12-27T00:19:59.788Z INFO  msg="rib: peer up" peer=10.99.26.2 local=10.99.26.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:19:59.789Z DEBUG msg="rib: send" peer=10.99.26.2 octets=23
2026-12-27T00:20:00.889Z DEBUG msg="end-of-rib" peer=10.99.26.2 family=ipv4-unicast
2026-12-27T00:20:00.890Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:20:00.890Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:20:00.890Z INFO  msg="rib: end-of-rib" peer=10.99.26.2 family=ipv4-unicast
2026-12-27T00:20:00.890Z DEBUG msg="fib: dry-run" op=delete prefix=203.0.113.0/24 gateway=10.99.26.2 oif=33
2026-12-27T00:20:00.890Z INFO  msg="fib: changes" mode=dry-run install=0 delete=1 failed=0 prefixes=203.0.113.0/24

note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-gf1950


failures:
    bgpfcd_keeps_the_routes_of_an_frr_that_restarts

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 7 filtered out; finished in 10.75s

error: test failed, to rerun pass `-p interop --test graceful_restart`
````

Log of the daemon, `bgpfcd-bgpfc-gf1950-a.log`:

````
2026-12-27T00:19:50.355Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-gf1950/bgpfcd-bgpfc-gf1950-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.26.1 fib_mode=dry-run rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:19:50.355Z WARN  msg="configuration" line=8 warning="neighbor 10.99.26.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:19:50.355Z WARN  msg="configuration" line=8 warning="neighbor 10.99.26.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:19:50.355Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:19:50.355Z INFO  msg="kernel: table read" routes=2 links=2 reason=startup
2026-12-27T00:19:50.355Z INFO  msg="neighbor configured" peer=10.99.26.2 remote_as=AS65001 passive=false import=ANY export=ANY
2026-12-27T00:19:50.355Z INFO  msg="listening" address=10.99.26.1:179
2026-12-27T00:19:50.356Z INFO  msg="control socket" path=/tmp/bgpfc-interop-gf1950/ctl.sock
2026-12-27T00:19:50.356Z INFO  msg="route table" threads=12
2026-12-27T00:19:50.359Z INFO  msg="session state" peer=10.99.26.2 from=Idle to=Connect event=1
2026-12-27T00:19:50.359Z WARN  msg="connect failed" peer=10.99.26.2 error="Connection refused (os error 111)" ttl=1
2026-12-27T00:19:50.359Z INFO  msg="session state" peer=10.99.26.2 from=Connect to=Idle event=18
2026-12-27T00:19:51.378Z DEBUG msg="incoming connection" peer=10.99.26.2
2026-12-27T00:19:51.378Z DEBUG msg="connection while idle, closing" peer=10.99.26.2
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.161Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:52.162Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:19:54.607Z INFO  msg="session state" peer=10.99.26.2 from=Idle to=Connect event=13
2026-12-27T00:19:54.607Z INFO  msg="session state" peer=10.99.26.2 from=Connect to=OpenSent event=16
2026-12-27T00:19:54.608Z INFO  msg="session state" peer=10.99.26.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:19:54.608Z INFO  msg="session state" peer=10.99.26.2 from=OpenConfirm to=Established event=26
2026-12-27T00:19:54.608Z INFO  msg="session established" peer=10.99.26.2 remote_as=AS65001 router_id=10.99.26.2 hold=30s families=1
2026-12-27T00:19:54.608Z INFO  msg="rib: peer up" peer=10.99.26.2 local=10.99.26.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:19:54.608Z DEBUG msg="rib: send" peer=10.99.26.2 octets=23
2026-12-27T00:19:55.708Z DEBUG msg="end-of-rib" peer=10.99.26.2 family=ipv4-unicast
2026-12-27T00:19:55.709Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:19:55.709Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:19:55.709Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:19:55.709Z INFO  msg="rib: end-of-rib" peer=10.99.26.2 family=ipv4-unicast
2026-12-27T00:19:55.709Z DEBUG msg="fib: dry-run" op=install prefix=198.51.100.0/24 gateway=10.99.26.2 oif=33
2026-12-27T00:19:55.709Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=198.51.100.0/24
2026-12-27T00:19:55.709Z DEBUG msg="fib: dry-run" op=install prefix=203.0.113.0/24 gateway=10.99.26.2 oif=33
2026-12-27T00:19:55.709Z DEBUG msg="fib: dry-run" op=install prefix=192.0.2.0/24 gateway=10.99.26.2 oif=33
2026-12-27T00:19:55.902Z INFO  msg="session state" peer=10.99.26.2 from=Established to=Idle event=18
2026-12-27T00:19:55.902Z INFO  msg="session down" peer=10.99.26.2 routes_kept=true
2026-12-27T00:19:55.903Z INFO  msg="rib: peer down, routes kept as stale" peer=10.99.26.2 routes_kept=3 routes_deleted=0 restart_time=120
2026-12-27T00:19:56.709Z INFO  msg="fib: changes" mode=dry-run install=2 delete=0 failed=0 prefixes=203.0.113.0/24,192.0.2.0/24
2026-12-27T00:19:56.932Z DEBUG msg="incoming connection" peer=10.99.26.2
2026-12-27T00:19:56.932Z DEBUG msg="connection while idle, closing" peer=10.99.26.2
2026-12-27T00:19:59.788Z INFO  msg="session state" peer=10.99.26.2 from=Idle to=Connect event=13
2026-12-27T00:19:59.788Z INFO  msg="session state" peer=10.99.26.2 from=Connect to=OpenSent event=16
2026-12-27T00:19:59.788Z INFO  msg="session state" peer=10.99.26.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:19:59.788Z INFO  msg="session state" peer=10.99.26.2 from=OpenConfirm to=Established event=26
2026-12-27T00:19:59.788Z INFO  msg="session established" peer=10.99.26.2 remote_as=AS65001 router_id=10.99.26.2 hold=30s families=1
2026-12-27T00:19:59.788Z INFO  msg="rib: peer up" peer=10.99.26.2 local=10.99.26.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:19:59.789Z DEBUG msg="rib: send" peer=10.99.26.2 octets=23
2026-12-27T00:20:00.889Z DEBUG msg="end-of-rib" peer=10.99.26.2 family=ipv4-unicast
2026-12-27T00:20:00.890Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:20:00.890Z DEBUG msg="rib: update" peer=10.99.26.2 announced=1 withdrawn=0
2026-12-27T00:20:00.890Z INFO  msg="rib: end-of-rib" peer=10.99.26.2 family=ipv4-unicast
2026-12-27T00:20:00.890Z DEBUG msg="fib: dry-run" op=delete prefix=203.0.113.0/24 gateway=10.99.26.2 oif=33
2026-12-27T00:20:00.890Z INFO  msg="fib: changes" mode=dry-run install=0 delete=1 failed=0 prefixes=203.0.113.0/24
2026-12-27T00:20:00.986Z INFO  msg="session state" peer=10.99.26.2 from=Established to=Idle event=18
2026-12-27T00:20:00.986Z INFO  msg="session down" peer=10.99.26.2 routes_kept=true
````

## `graceful_restart::the_restart_time_ends_the_wait_for_a_bird_that_does_not_return`

Output of `run1`:

````

running 1 test
test the_restart_time_ends_the_wait_for_a_bird_that_does_not_return ... FAILED

failures:

---- the_restart_time_ends_the_wait_for_a_bird_that_does_not_return stdout ----

thread 'the_restart_time_ends_the_wait_for_a_bird_that_does_not_return' (733016) panicked at interop/tests/graceful_restart.rs:312:5:
2026-12-27T00:20:59.380Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-gc3015/bgpfcd-bgpfc-gc3015-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.23.1 fib_mode=dry-run rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:20:59.380Z WARN  msg="configuration" line=8 warning="neighbor 10.99.23.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:20:59.380Z WARN  msg="configuration" line=8 warning="neighbor 10.99.23.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:20:59.380Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:20:59.381Z INFO  msg="kernel: table read" routes=2 links=2 reason=startup
2026-12-27T00:20:59.381Z INFO  msg="neighbor configured" peer=10.99.23.2 remote_as=AS65001 passive=false import=ANY export=ANY
2026-12-27T00:20:59.381Z INFO  msg="listening" address=10.99.23.1:179
2026-12-27T00:20:59.390Z INFO  msg="control socket" path=/tmp/bgpfc-interop-gc3015/ctl.sock
2026-12-27T00:20:59.391Z INFO  msg="route table" threads=12
2026-12-27T00:20:59.400Z INFO  msg="session state" peer=10.99.23.2 from=Idle to=Connect event=1
2026-12-27T00:20:59.409Z INFO  msg="session state" peer=10.99.23.2 from=Connect to=OpenSent event=16
2026-12-27T00:20:59.409Z INFO  msg="session state" peer=10.99.23.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:20:59.418Z INFO  msg="session state" peer=10.99.23.2 from=OpenConfirm to=Established event=26
2026-12-27T00:20:59.419Z INFO  msg="session established" peer=10.99.23.2 remote_as=AS65001 router_id=10.99.23.2 hold=30s families=1
2026-12-27T00:20:59.423Z INFO  msg="rib: peer up" peer=10.99.23.2 local=10.99.23.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:20:59.425Z DEBUG msg="rib: send" peer=10.99.23.2 octets=23
2026-12-27T00:20:59.425Z DEBUG msg="end-of-rib" peer=10.99.23.2 family=ipv4-unicast
2026-12-27T00:20:59.425Z DEBUG msg="rib: update" peer=10.99.23.2 announced=1 withdrawn=0
2026-12-27T00:20:59.425Z DEBUG msg="rib: update" peer=10.99.23.2 announced=1 withdrawn=0
2026-12-27T00:20:59.426Z INFO  msg="rib: end-of-rib" peer=10.99.23.2 family=ipv4-unicast
2026-12-27T00:20:59.426Z DEBUG msg="rib: update" peer=10.99.23.2 announced=1 withdrawn=0
2026-12-27T00:20:59.426Z DEBUG msg="fib: dry-run" op=install prefix=192.0.2.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:20:59.426Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=192.0.2.0/24
2026-12-27T00:20:59.426Z DEBUG msg="fib: dry-run" op=install prefix=198.51.100.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:20:59.426Z DEBUG msg="fib: dry-run" op=install prefix=203.0.113.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:20:59.677Z INFO  msg="session state" peer=10.99.23.2 from=Established to=Idle event=18
2026-12-27T00:20:59.677Z INFO  msg="session down" peer=10.99.23.2 routes_kept=true
2026-12-27T00:20:59.679Z INFO  msg="rib: peer down, routes kept as stale" peer=10.99.23.2 routes_kept=3 routes_deleted=0 restart_time=6
2026-12-27T00:21:00.413Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.415Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.415Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.415Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.419Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.419Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.431Z INFO  msg="fib: changes" mode=dry-run install=2 delete=0 failed=0 prefixes=198.51.100.0/24,203.0.113.0/24
2026-12-27T00:21:03.652Z INFO  msg="session state" peer=10.99.23.2 from=Idle to=Connect event=13
2026-12-27T00:21:03.655Z WARN  msg="connect failed" peer=10.99.23.2 error="Connection refused (os error 111)" ttl=1
2026-12-27T00:21:03.655Z INFO  msg="session state" peer=10.99.23.2 from=Connect to=Idle event=18
2026-12-27T00:21:05.678Z DEBUG msg="fib: dry-run" op=delete prefix=203.0.113.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:21:05.678Z INFO  msg="fib: changes" mode=dry-run install=0 delete=1 failed=0 prefixes=203.0.113.0/24
2026-12-27T00:21:05.678Z DEBUG msg="fib: dry-run" op=delete prefix=192.0.2.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:21:05.679Z DEBUG msg="fib: dry-run" op=delete prefix=198.51.100.0/24 gateway=10.99.23.2 oif=45

note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-gc3015


failures:
    the_restart_time_ends_the_wait_for_a_bird_that_does_not_return

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 7 filtered out; finished in 6.52s

error: test failed, to rerun pass `-p interop --test graceful_restart`
````

Log of the daemon, `bgpfcd-bgpfc-gc3015-a.log`:

````
2026-12-27T00:20:59.380Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-gc3015/bgpfcd-bgpfc-gc3015-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.23.1 fib_mode=dry-run rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:20:59.380Z WARN  msg="configuration" line=8 warning="neighbor 10.99.23.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:20:59.380Z WARN  msg="configuration" line=8 warning="neighbor 10.99.23.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:20:59.380Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:20:59.381Z INFO  msg="kernel: table read" routes=2 links=2 reason=startup
2026-12-27T00:20:59.381Z INFO  msg="neighbor configured" peer=10.99.23.2 remote_as=AS65001 passive=false import=ANY export=ANY
2026-12-27T00:20:59.381Z INFO  msg="listening" address=10.99.23.1:179
2026-12-27T00:20:59.390Z INFO  msg="control socket" path=/tmp/bgpfc-interop-gc3015/ctl.sock
2026-12-27T00:20:59.391Z INFO  msg="route table" threads=12
2026-12-27T00:20:59.400Z INFO  msg="session state" peer=10.99.23.2 from=Idle to=Connect event=1
2026-12-27T00:20:59.409Z INFO  msg="session state" peer=10.99.23.2 from=Connect to=OpenSent event=16
2026-12-27T00:20:59.409Z INFO  msg="session state" peer=10.99.23.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:20:59.418Z INFO  msg="session state" peer=10.99.23.2 from=OpenConfirm to=Established event=26
2026-12-27T00:20:59.419Z INFO  msg="session established" peer=10.99.23.2 remote_as=AS65001 router_id=10.99.23.2 hold=30s families=1
2026-12-27T00:20:59.423Z INFO  msg="rib: peer up" peer=10.99.23.2 local=10.99.23.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:20:59.425Z DEBUG msg="rib: send" peer=10.99.23.2 octets=23
2026-12-27T00:20:59.425Z DEBUG msg="end-of-rib" peer=10.99.23.2 family=ipv4-unicast
2026-12-27T00:20:59.425Z DEBUG msg="rib: update" peer=10.99.23.2 announced=1 withdrawn=0
2026-12-27T00:20:59.425Z DEBUG msg="rib: update" peer=10.99.23.2 announced=1 withdrawn=0
2026-12-27T00:20:59.426Z INFO  msg="rib: end-of-rib" peer=10.99.23.2 family=ipv4-unicast
2026-12-27T00:20:59.426Z DEBUG msg="rib: update" peer=10.99.23.2 announced=1 withdrawn=0
2026-12-27T00:20:59.426Z DEBUG msg="fib: dry-run" op=install prefix=192.0.2.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:20:59.426Z INFO  msg="fib: changes" mode=dry-run install=1 delete=0 failed=0 prefixes=192.0.2.0/24
2026-12-27T00:20:59.426Z DEBUG msg="fib: dry-run" op=install prefix=198.51.100.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:20:59.426Z DEBUG msg="fib: dry-run" op=install prefix=203.0.113.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:20:59.677Z INFO  msg="session state" peer=10.99.23.2 from=Established to=Idle event=18
2026-12-27T00:20:59.677Z INFO  msg="session down" peer=10.99.23.2 routes_kept=true
2026-12-27T00:20:59.679Z INFO  msg="rib: peer down, routes kept as stale" peer=10.99.23.2 routes_kept=3 routes_deleted=0 restart_time=6
2026-12-27T00:21:00.413Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.414Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.415Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.415Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.415Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.419Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.419Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:21:00.431Z INFO  msg="fib: changes" mode=dry-run install=2 delete=0 failed=0 prefixes=198.51.100.0/24,203.0.113.0/24
2026-12-27T00:21:03.652Z INFO  msg="session state" peer=10.99.23.2 from=Idle to=Connect event=13
2026-12-27T00:21:03.655Z WARN  msg="connect failed" peer=10.99.23.2 error="Connection refused (os error 111)" ttl=1
2026-12-27T00:21:03.655Z INFO  msg="session state" peer=10.99.23.2 from=Connect to=Idle event=18
2026-12-27T00:21:05.678Z DEBUG msg="fib: dry-run" op=delete prefix=203.0.113.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:21:05.678Z INFO  msg="fib: changes" mode=dry-run install=0 delete=1 failed=0 prefixes=203.0.113.0/24
2026-12-27T00:21:05.678Z DEBUG msg="fib: dry-run" op=delete prefix=192.0.2.0/24 gateway=10.99.23.2 oif=45
2026-12-27T00:21:05.679Z DEBUG msg="fib: dry-run" op=delete prefix=198.51.100.0/24 gateway=10.99.23.2 oif=45
````

## `rpki::a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update`

Output of `run1`:

````

running 1 test
test a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update ... FAILED

failures:

---- a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update stdout ----

thread 'a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update' (743847) panicked at interop/tests/rpki.rs:1460:5:
assertion `left == right` failed: [("192.0.2.128/25", "valid"), ("198.51.100.0/24", "not-found"), ("203.0.113.0/24", "valid")]
--- bgpfcd ---
2026-12-27T00:21:40.253Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-o3846/bgpfcd-bgpfc-o3846-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.22.1 fib_mode=install rpki=external enforcement=drop-invalid startup=accept
2026-12-27T00:21:40.253Z WARN  msg="configuration" line=11 warning="neighbor 10.99.22.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:21:40.253Z WARN  msg="configuration" line=11 warning="neighbor 10.99.22.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:21:40.253Z WARN  msg="configuration" line=12 warning="neighbor 10.98.22.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:21:40.253Z WARN  msg="configuration" line=12 warning="neighbor 10.98.22.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:21:40.253Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:21:40.254Z INFO  msg="kernel: table read" routes=3 links=3 reason=startup
2026-12-27T00:21:40.254Z INFO  msg="neighbor configured" peer=10.99.22.2 remote_as=AS65001 passive=false import=ANY export=ANY
2026-12-27T00:21:40.254Z INFO  msg="neighbor configured" peer=10.98.22.2 remote_as=AS65002 passive=false import=ANY export=ANY
2026-12-27T00:21:40.254Z INFO  msg="listening" address=10.99.22.1:179
2026-12-27T00:21:40.254Z INFO  msg="listening" address=10.98.22.1:179
2026-12-27T00:21:40.255Z INFO  msg="control socket" path=/tmp/bgpfc-interop-o3846/ctl.sock
2026-12-27T00:21:40.255Z INFO  msg="http api" address=127.0.0.1:8179 writes=false token=false
2026-12-27T00:21:40.255Z INFO  msg="route table" threads=12
2026-12-27T00:21:40.258Z INFO  msg="rpki: starting the rtr client" caches=127.0.0.1:3323 version=1 tcp_keepalive="idle 60 interval 10 count 6" held_vrps=0
2026-12-27T00:21:40.258Z INFO  msg="rpki: no validation data yet; routes are used unvalidated until the first full set" mode=external enforcement=drop-invalid startup=accept
2026-12-27T00:21:40.258Z INFO  msg="session state" peer=10.99.22.2 from=Idle to=Connect event=1
2026-12-27T00:21:40.258Z INFO  msg="rtr cache connected" cache=127.0.0.1:3323 version=1
2026-12-27T00:21:40.258Z DEBUG msg="rtr query sent" cache=127.0.0.1:3323 query="Reset Query"
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.98.22.2 from=Idle to=Connect event=1
2026-12-27T00:21:40.259Z INFO  msg="rtr validation data committed" cache=127.0.0.1:3323 vrps=2 affected=all aspas=none aspas_changed=true router_keys=0
2026-12-27T00:21:40.259Z INFO  msg="rpki: validation data arrived; routes are validated from now on" waited=0s
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.99.22.2 from=Connect to=OpenSent event=16
2026-12-27T00:21:40.259Z INFO  msg="rtr in sync with the cache" cache=127.0.0.1:3323 session_id=1876 serial=0 vrps=2 aspas=none refresh=3600s expire=7200s
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.98.22.2 from=Connect to=OpenSent event=16
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.99.22.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.98.22.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.99.22.2 from=OpenConfirm to=Established event=26
2026-12-27T00:21:40.259Z INFO  msg="session established" peer=10.99.22.2 remote_as=AS65001 router_id=10.99.22.2 hold=30s families=1
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.98.22.2 from=OpenConfirm to=Established event=26
2026-12-27T00:21:40.259Z INFO  msg="session established" peer=10.98.22.2 remote_as=AS65002 router_id=10.98.22.2 hold=30s families=1
2026-12-27T00:21:40.259Z INFO  msg="rib: peer up" peer=10.99.22.2 local=10.99.22.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:21:40.260Z INFO  msg="rib: peer up" peer=10.98.22.2 local=10.98.22.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=1
2026-12-27T00:21:40.260Z DEBUG msg="rib: send" peer=10.99.22.2 octets=23
2026-12-27T00:21:40.260Z DEBUG msg="rib: send" peer=10.98.22.2 octets=23
2026-12-27T00:21:40.260Z DEBUG msg="end-of-rib" peer=10.99.22.2 family=ipv4-unicast
2026-12-27T00:21:40.260Z DEBUG msg="rib: update" peer=10.99.22.2 announced=1 withdrawn=0
2026-12-27T00:21:40.260Z DEBUG msg="end-of-rib" peer=10.98.22.2 family=ipv4-unicast
2026-12-27T00:21:40.260Z DEBUG msg="rib: update" peer=10.99.22.2 announced=1 withdrawn=0
2026-12-27T00:21:40.260Z DEBUG msg="rib: update" peer=10.99.22.2 announced=2 withdrawn=0
2026-12-27T00:21:40.260Z INFO  msg="rib: end-of-rib" peer=10.99.22.2 family=ipv4-unicast
2026-12-27T00:21:40.260Z INFO  msg="rib: end-of-rib" peer=10.98.22.2 family=ipv4-unicast
2026-12-27T00:21:40.260Z DEBUG msg="rib: send" peer=10.98.22.2 octets=51
2026-12-27T00:21:40.260Z DEBUG msg="rib: send" peer=10.98.22.2 octets=51
2026-12-27T00:21:40.260Z DEBUG msg="fib: applied" op=install prefix=203.0.113.0/24 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.260Z INFO  msg="fib: changes" mode=install install=1 delete=0 failed=0 prefixes=203.0.113.0/24
2026-12-27T00:21:40.261Z DEBUG msg="fib: applied" op=install prefix=192.0.2.0/24 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.925Z DEBUG msg="rtr query sent" cache=127.0.0.1:3323 query="Serial Query"
2026-12-27T00:21:40.925Z INFO  msg="rtr validation data committed" cache=127.0.0.1:3323 vrps=3 affected=4 aspas=none aspas_changed=false router_keys=0
2026-12-27T00:21:40.925Z INFO  msg="rtr in sync with the cache" cache=127.0.0.1:3323 session_id=1876 serial=1 vrps=3 aspas=none refresh=3600s expire=7200s
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z DEBUG msg="rib: send" peer=10.98.22.2 octets=51
2026-12-27T00:21:40.926Z DEBUG msg="fib: applied" op=install prefix=198.51.100.0/24 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.926Z DEBUG msg="rib: send" peer=10.98.22.2 octets=79
2026-12-27T00:21:40.926Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z DEBUG msg="fib: applied" op=delete prefix=192.0.2.0/24 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.926Z DEBUG msg="fib: applied" op=install prefix=192.0.2.128/25 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.926Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z INFO  msg="rib: validation states changed" routes=4 changed=4 changes=valid->invalid:1,invalid->valid:1,invalid->not-found:1,not-found->valid:1 destinations=4 prefixes=192.0.2.0/24,192.0.2.128/25,198.51.100.0/24,203.0.113.0/24 best_changed=3 held=1 released=2 logged=4 unlogged=0
2026-12-27T00:21:40.926Z INFO  msg="rib: route validation state changed" prefix=192.0.2.0/24 peer=10.99.22.2 origin=AS65001 from=valid to=invalid route=held by=enforcement
2026-12-27T00:21:40.926Z INFO  msg="rib: route validation state changed" prefix=192.0.2.128/25 peer=10.99.22.2 origin=AS65001 from=invalid to=valid route=best
2026-12-27T00:21:40.926Z INFO  msg="rib: route validation state changed" prefix=198.51.100.0/24 peer=10.99.22.2 origin=AS65001 from=invalid to=not-found route=best
2026-12-27T00:21:40.926Z INFO  msg="rib: route validation state changed" prefix=203.0.113.0/24 peer=10.99.22.2 origin=AS65001 from=not-found to=valid route=best

--- cache ---
time="2026-12-27T00:21:39Z" level=debug msg="Refreshing cache from /tmp/bgpfc-interop-o3846/vrps-bgpfc-o3846-a-3323.json"
time="2026-12-27T00:21:39Z" level=info msg="new cache file: Updating sha256 hash  -> 86aa2047537fb799b542cacf3e8c9ed8031633c9dd752d01253d12b387adc6db"
time="2026-12-27T00:21:39Z" level=info msg="New update (2 uniques, 2 total prefixes)."
time="2026-12-27T00:21:39Z" level=debug msg="Computed diff: added ([VRP 192.0.2.0/24 -> /24, AS65001, Flags: 1 VRP 198.51.100.0/24 -> /24, AS64999, Flags: 1]), removed ([]), unchanged ([])"
time="2026-12-27T00:21:39Z" level=info msg="Updated added, new serial 0"
time="2026-12-27T00:21:39Z" level=debug msg="Sending notifications to clients"
time="2026-12-27T00:21:39Z" level=debug msg="Starting refresh routine (file: /tmp/bgpfc-interop-o3846/vrps-bgpfc-o3846-a-3323.json, interval: 1s, slurm: )"
time="2026-12-27T00:21:39Z" level=info msg="StayRTR Server started (sessionID:1876, refresh:3600, retry:2, expire:7200)"
time="2026-12-27T00:21:40Z" level=info msg="Accepted tcp connection from 127.0.0.1:60352 (1/0)"
time="2026-12-27T00:21:40Z" level=debug msg="127.0.0.1:60352 (v1) / Serial: 0: Received PDU Reset Query v1"
time="2026-12-27T00:21:40Z" level=debug msg="127.0.0.1:60352 (v1) / Serial: 0 > Request Cache"
time="2026-12-27T00:21:40Z" level=debug msg="127.0.0.1:60352 (v1) / Serial: 0 < Sent VRPs (current serial 0, session: 1876)"
time="2026-12-27T00:21:40Z" level=debug msg="Refreshing cache from /tmp/bgpfc-interop-o3846/vrps-bgpfc-o3846-a-3323.json"
time="2026-12-27T00:21:40Z" level=info msg="new cache file: Updating sha256 hash 86aa2047537fb799b542cacf3e8c9ed8031633c9dd752d01253d12b387adc6db -> dd9442e4df8025402ac254b9e63cc9410cfec123be2f7562de87522d3eabf0ca"
time="2026-12-27T00:21:40Z" level=info msg="New update (3 uniques, 3 total prefixes)."
time="2026-12-27T00:21:40Z" level=debug msg="Computed diff: added ([VRP 192.0.2.128/25 -> /25, AS65001, Flags: 1 VRP 192.0.2.0/24 -> /24, AS64999, Flags: 1 VRP 203.0.113.0/24 -> /24, AS65001, Flags: 1]), removed ([VRP 192.0.2.0/24 -> /24, AS65001, Flags: 0 VRP 198.51.100.0/24 -> /24, AS64999, Flags: 0]), unchanged ([])"
time="2026-12-27T00:21:40Z" level=info msg="Updated added, new serial 1"
time="2026-12-27T00:21:40Z" level=debug msg="Sending notifications to clients"
time="2026-12-27T00:21:40Z" level=debug msg="127.0.0.1:60352 (v1) / Serial: 0: Received PDU Serial Query v1 (session: 1876): serial: 0"
time="2026-12-27T00:21:40Z" level=debug msg="127.0.0.1:60352 (v1) / Serial: 0 > Request New Version"
time="2026-12-27T00:21:40Z" level=debug msg="127.0.0.1:60352 (v1) / Serial: 0 < Sent VRPs (current serial 1, session from client: 1876)"

--- bird ---
2026-12-27 00:21:40.253 <INFO> Started

--- relay ---
BIRD 2.17.6 ready.
Table master4:
198.51.100.0/24      unicast [peer 00:21:40.926] * (100) [AS65001i]
	via 10.98.22.1 on vo3846c
192.0.2.128/25       unicast [peer 00:21:40.926] * (100) [AS65001i]
	via 10.98.22.1 on vo3846c
203.0.113.0/24       unicast [peer 00:21:40.260] * (100) [AS65001i]
	via 10.98.22.1 on vo3846c
2026-12-27 00:21:40.252 <INFO> Started

  left: (["198.51.100.0/24 peer 10.99.22.2 origin AS65001 invalid->not-found best", "203.0.113.0/24 peer 10.99.22.2 origin AS65001 not-found->valid best", "192.0.2.0/24 peer 10.99.22.2 origin AS65001 valid->invalid held by enforcement", "192.0.2.128/25 peer 10.99.22.2 origin AS65001 invalid->valid best"], "4 kept (most recent 1024); 0 not recorded")
 right: (["192.0.2.0/24 peer 10.99.22.2 origin AS65001 valid->invalid held by enforcement", "192.0.2.128/25 peer 10.99.22.2 origin AS65001 invalid->valid best", "198.51.100.0/24 peer 10.99.22.2 origin AS65001 invalid->not-found best", "203.0.113.0/24 peer 10.99.22.2 origin AS65001 not-found->valid best"], "4 kept (most recent 1024); 0 not recorded")
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-o3846


failures:
    a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 10 filtered out; finished in 1.35s

error: test failed, to rerun pass `-p interop --test rpki`
````

Log of the daemon, `bgpfcd-bgpfc-o3846-a.log`:

````
2026-12-27T00:21:40.253Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-o3846/bgpfcd-bgpfc-o3846-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.22.1 fib_mode=install rpki=external enforcement=drop-invalid startup=accept
2026-12-27T00:21:40.253Z WARN  msg="configuration" line=11 warning="neighbor 10.99.22.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:21:40.253Z WARN  msg="configuration" line=11 warning="neighbor 10.99.22.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:21:40.253Z WARN  msg="configuration" line=12 warning="neighbor 10.98.22.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:21:40.253Z WARN  msg="configuration" line=12 warning="neighbor 10.98.22.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:21:40.253Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:21:40.254Z INFO  msg="kernel: table read" routes=3 links=3 reason=startup
2026-12-27T00:21:40.254Z INFO  msg="neighbor configured" peer=10.99.22.2 remote_as=AS65001 passive=false import=ANY export=ANY
2026-12-27T00:21:40.254Z INFO  msg="neighbor configured" peer=10.98.22.2 remote_as=AS65002 passive=false import=ANY export=ANY
2026-12-27T00:21:40.254Z INFO  msg="listening" address=10.99.22.1:179
2026-12-27T00:21:40.254Z INFO  msg="listening" address=10.98.22.1:179
2026-12-27T00:21:40.255Z INFO  msg="control socket" path=/tmp/bgpfc-interop-o3846/ctl.sock
2026-12-27T00:21:40.255Z INFO  msg="http api" address=127.0.0.1:8179 writes=false token=false
2026-12-27T00:21:40.255Z INFO  msg="route table" threads=12
2026-12-27T00:21:40.258Z INFO  msg="rpki: starting the rtr client" caches=127.0.0.1:3323 version=1 tcp_keepalive="idle 60 interval 10 count 6" held_vrps=0
2026-12-27T00:21:40.258Z INFO  msg="rpki: no validation data yet; routes are used unvalidated until the first full set" mode=external enforcement=drop-invalid startup=accept
2026-12-27T00:21:40.258Z INFO  msg="session state" peer=10.99.22.2 from=Idle to=Connect event=1
2026-12-27T00:21:40.258Z INFO  msg="rtr cache connected" cache=127.0.0.1:3323 version=1
2026-12-27T00:21:40.258Z DEBUG msg="rtr query sent" cache=127.0.0.1:3323 query="Reset Query"
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.98.22.2 from=Idle to=Connect event=1
2026-12-27T00:21:40.259Z INFO  msg="rtr validation data committed" cache=127.0.0.1:3323 vrps=2 affected=all aspas=none aspas_changed=true router_keys=0
2026-12-27T00:21:40.259Z INFO  msg="rpki: validation data arrived; routes are validated from now on" waited=0s
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.99.22.2 from=Connect to=OpenSent event=16
2026-12-27T00:21:40.259Z INFO  msg="rtr in sync with the cache" cache=127.0.0.1:3323 session_id=1876 serial=0 vrps=2 aspas=none refresh=3600s expire=7200s
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.98.22.2 from=Connect to=OpenSent event=16
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.99.22.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.98.22.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z DEBUG msg="rib: validation change" affected=all
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.99.22.2 from=OpenConfirm to=Established event=26
2026-12-27T00:21:40.259Z INFO  msg="session established" peer=10.99.22.2 remote_as=AS65001 router_id=10.99.22.2 hold=30s families=1
2026-12-27T00:21:40.259Z INFO  msg="session state" peer=10.98.22.2 from=OpenConfirm to=Established event=26
2026-12-27T00:21:40.259Z INFO  msg="session established" peer=10.98.22.2 remote_as=AS65002 router_id=10.98.22.2 hold=30s families=1
2026-12-27T00:21:40.259Z INFO  msg="rib: peer up" peer=10.99.22.2 local=10.99.22.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:21:40.260Z INFO  msg="rib: peer up" peer=10.98.22.2 local=10.98.22.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=1
2026-12-27T00:21:40.260Z DEBUG msg="rib: send" peer=10.99.22.2 octets=23
2026-12-27T00:21:40.260Z DEBUG msg="rib: send" peer=10.98.22.2 octets=23
2026-12-27T00:21:40.260Z DEBUG msg="end-of-rib" peer=10.99.22.2 family=ipv4-unicast
2026-12-27T00:21:40.260Z DEBUG msg="rib: update" peer=10.99.22.2 announced=1 withdrawn=0
2026-12-27T00:21:40.260Z DEBUG msg="end-of-rib" peer=10.98.22.2 family=ipv4-unicast
2026-12-27T00:21:40.260Z DEBUG msg="rib: update" peer=10.99.22.2 announced=1 withdrawn=0
2026-12-27T00:21:40.260Z DEBUG msg="rib: update" peer=10.99.22.2 announced=2 withdrawn=0
2026-12-27T00:21:40.260Z INFO  msg="rib: end-of-rib" peer=10.99.22.2 family=ipv4-unicast
2026-12-27T00:21:40.260Z INFO  msg="rib: end-of-rib" peer=10.98.22.2 family=ipv4-unicast
2026-12-27T00:21:40.260Z DEBUG msg="rib: send" peer=10.98.22.2 octets=51
2026-12-27T00:21:40.260Z DEBUG msg="rib: send" peer=10.98.22.2 octets=51
2026-12-27T00:21:40.260Z DEBUG msg="fib: applied" op=install prefix=203.0.113.0/24 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.260Z INFO  msg="fib: changes" mode=install install=1 delete=0 failed=0 prefixes=203.0.113.0/24
2026-12-27T00:21:40.261Z DEBUG msg="fib: applied" op=install prefix=192.0.2.0/24 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.925Z DEBUG msg="rtr query sent" cache=127.0.0.1:3323 query="Serial Query"
2026-12-27T00:21:40.925Z INFO  msg="rtr validation data committed" cache=127.0.0.1:3323 vrps=3 affected=4 aspas=none aspas_changed=false router_keys=0
2026-12-27T00:21:40.925Z INFO  msg="rtr in sync with the cache" cache=127.0.0.1:3323 session_id=1876 serial=1 vrps=3 aspas=none refresh=3600s expire=7200s
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.925Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z DEBUG msg="rib: send" peer=10.98.22.2 octets=51
2026-12-27T00:21:40.926Z DEBUG msg="fib: applied" op=install prefix=198.51.100.0/24 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.926Z DEBUG msg="rib: send" peer=10.98.22.2 octets=79
2026-12-27T00:21:40.926Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z DEBUG msg="fib: applied" op=delete prefix=192.0.2.0/24 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.926Z DEBUG msg="fib: applied" op=install prefix=192.0.2.128/25 gateway=10.99.22.2 oif=57
2026-12-27T00:21:40.926Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z DEBUG msg="rib: validation change" affected=4
2026-12-27T00:21:40.926Z INFO  msg="rib: validation states changed" routes=4 changed=4 changes=valid->invalid:1,invalid->valid:1,invalid->not-found:1,not-found->valid:1 destinations=4 prefixes=192.0.2.0/24,192.0.2.128/25,198.51.100.0/24,203.0.113.0/24 best_changed=3 held=1 released=2 logged=4 unlogged=0
2026-12-27T00:21:40.926Z INFO  msg="rib: route validation state changed" prefix=192.0.2.0/24 peer=10.99.22.2 origin=AS65001 from=valid to=invalid route=held by=enforcement
2026-12-27T00:21:40.926Z INFO  msg="rib: route validation state changed" prefix=192.0.2.128/25 peer=10.99.22.2 origin=AS65001 from=invalid to=valid route=best
2026-12-27T00:21:40.926Z INFO  msg="rib: route validation state changed" prefix=198.51.100.0/24 peer=10.99.22.2 origin=AS65001 from=invalid to=not-found route=best
2026-12-27T00:21:40.926Z INFO  msg="rib: route validation state changed" prefix=203.0.113.0/24 peer=10.99.22.2 origin=AS65001 from=not-found to=valid route=best
2026-12-27T00:21:41.116Z WARN  msg="rtr cache connection lost" cache=127.0.0.1:3323 error="the cache closed the connection" serving_vrps=3 expires_in=7199s retry_in=1s
````

## `igp::a_restart_loses_nothing_with_the_hooks`

Output of `run1`:

````

running 1 test
test a_restart_loses_nothing_with_the_hooks ... FAILED

failures:

---- a_restart_loses_nothing_with_the_hooks stdout ----

thread 'a_restart_loses_nothing_with_the_hooks' (746685) panicked at interop/tests/igp.rs:515:5:
2026-12-27T00:22:02.896Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-cn6684/bgpfcd-bgpfc-cn6684-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.23.1 fib_mode=install rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:22:02.897Z INFO  msg="kernel: table read" routes=7 links=3 reason=startup
2026-12-27T00:22:02.897Z INFO  msg="neighbor configured" peer=10.98.23.2 remote_as=AS65000 passive=false import=ANY export=ANY
2026-12-27T00:22:02.897Z INFO  msg="listening" address=10.98.23.1:179
2026-12-27T00:22:02.898Z INFO  msg="privileges dropped" uid=65534 gid=65534
2026-12-27T00:22:02.899Z INFO  msg="route table" threads=12
2026-12-27T00:22:02.902Z INFO  msg="session state" peer=10.98.23.2 from=Idle to=Connect event=1
2026-12-27T00:22:02.902Z INFO  msg="session state" peer=10.98.23.2 from=Connect to=OpenSent event=16
2026-12-27T00:22:02.902Z INFO  msg="session state" peer=10.98.23.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:22:02.902Z INFO  msg="session state" peer=10.98.23.2 from=OpenConfirm to=Established event=26
2026-12-27T00:22:02.902Z INFO  msg="session established" peer=10.98.23.2 remote_as=AS65000 router_id=10.98.23.2 hold=30s families=1
2026-12-27T00:22:02.902Z INFO  msg="rib: peer up" peer=10.98.23.2 local=10.98.23.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=5
2026-12-27T00:22:02.902Z DEBUG msg="rib: update" peer=10.98.23.2 announced=1 withdrawn=0
2026-12-27T00:22:02.903Z DEBUG msg="rib: send" peer=10.98.23.2 octets=23
2026-12-27T00:22:02.903Z DEBUG msg="end-of-rib" peer=10.98.23.2 family=ipv4-unicast
2026-12-27T00:22:02.903Z INFO  msg="rib: end-of-rib" peer=10.98.23.2 family=ipv4-unicast
2026-12-27T00:22:02.903Z DEBUG msg="fib: applied" op=install prefix=203.0.113.0/24 gateway=10.98.23.2 oif=83
2026-12-27T00:22:02.903Z INFO  msg="fib: changes" mode=install install=1 delete=0 failed=0 prefixes=203.0.113.0/24

note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-cn6684


failures:
    a_restart_loses_nothing_with_the_hooks

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 3 filtered out; finished in 52.88s

error: test failed, to rerun pass `-p interop --test igp`
````

Log of the daemon, `bgpfcd-bgpfc-cn6684-a.log`:

````
2026-12-27T00:22:02.896Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-cn6684/bgpfcd-bgpfc-cn6684-a.conf netns=- vrf=- local_as=AS65000 router_id=10.99.23.1 fib_mode=install rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:22:02.897Z INFO  msg="kernel: table read" routes=7 links=3 reason=startup
2026-12-27T00:22:02.897Z INFO  msg="neighbor configured" peer=10.98.23.2 remote_as=AS65000 passive=false import=ANY export=ANY
2026-12-27T00:22:02.897Z INFO  msg="listening" address=10.98.23.1:179
2026-12-27T00:22:02.898Z INFO  msg="privileges dropped" uid=65534 gid=65534
2026-12-27T00:22:02.899Z INFO  msg="route table" threads=12
2026-12-27T00:22:02.902Z INFO  msg="session state" peer=10.98.23.2 from=Idle to=Connect event=1
2026-12-27T00:22:02.902Z INFO  msg="session state" peer=10.98.23.2 from=Connect to=OpenSent event=16
2026-12-27T00:22:02.902Z INFO  msg="session state" peer=10.98.23.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:22:02.902Z INFO  msg="session state" peer=10.98.23.2 from=OpenConfirm to=Established event=26
2026-12-27T00:22:02.902Z INFO  msg="session established" peer=10.98.23.2 remote_as=AS65000 router_id=10.98.23.2 hold=30s families=1
2026-12-27T00:22:02.902Z INFO  msg="rib: peer up" peer=10.98.23.2 local=10.98.23.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=5
2026-12-27T00:22:02.902Z DEBUG msg="rib: update" peer=10.98.23.2 announced=1 withdrawn=0
2026-12-27T00:22:02.903Z DEBUG msg="rib: send" peer=10.98.23.2 octets=23
2026-12-27T00:22:02.903Z DEBUG msg="end-of-rib" peer=10.98.23.2 family=ipv4-unicast
2026-12-27T00:22:02.903Z INFO  msg="rib: end-of-rib" peer=10.98.23.2 family=ipv4-unicast
2026-12-27T00:22:02.903Z DEBUG msg="fib: applied" op=install prefix=203.0.113.0/24 gateway=10.98.23.2 oif=83
2026-12-27T00:22:02.903Z INFO  msg="fib: changes" mode=install install=1 delete=0 failed=0 prefixes=203.0.113.0/24
````

## `vpn::a_vpn_over_srv6_with_frr`

Output of `run1`:

````

running 1 test
test a_vpn_over_srv6_with_frr ... FAILED

failures:

---- a_vpn_over_srv6_with_frr stdout ----

thread 'a_vpn_over_srv6_with_frr' (792896) panicked at interop/tests/vpn.rs:298:9:
2026-12-27T00:24:31.863Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-vs2895/pe.conf netns=- vrf=red local_as=AS65000 router_id=10.9.0.1 fib_mode=install rpki=disabled enforcement=drop-invalid startup=accept
2026-12-27T00:24:31.863Z WARN  msg="configuration" line=4 warning="neighbor 10.1.0.2: import policy `ANY` accepts every route, and there is no `maximum-prefix` (docs/hardening.md)"
2026-12-27T00:24:31.863Z WARN  msg="configuration" line=4 warning="neighbor 10.1.0.2: export policy `ANY` announces every route there is (docs/hardening.md)"
2026-12-27T00:24:31.863Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:24:31.864Z ERROR msg="fib: cannot tell the kernel where packets go that come to us" arrival="sid 2001:db8:1:100::" error="kernel refused: Operation not supported (os error 95)" hint="an SRv6 SID needs a kernel with seg6local, and one for a VRF net.vrf.strict_mode set to 1"
2026-12-27T00:24:31.864Z INFO  msg="kernel: table read" routes=3 links=4 reason=startup
2026-12-27T00:24:31.864Z INFO  msg="kernel: table read" routes=7 links=4 reason=startup
2026-12-27T00:24:31.864Z INFO  msg="neighbor configured" peer=10.1.0.2 remote_as=AS65001 passive=false import=ANY export=ANY
2026-12-27T00:24:31.864Z INFO  msg="neighbor configured" peer=2001:db8:2::1 remote_as=AS65000 passive=false import=ANY export=ANY
2026-12-27T00:24:31.864Z INFO  msg="listening" address=[::]:179
2026-12-27T00:24:31.865Z INFO  msg="control socket" path=/tmp/bgpfc-interop-vs2895/pe.sock
2026-12-27T00:24:31.865Z INFO  msg="the route table has one thread" why="there are labels, SRv6 or a VRF"
2026-12-27T00:24:31.866Z INFO  msg="session state" peer=10.1.0.2 from=Idle to=Connect event=1
2026-12-27T00:24:31.866Z INFO  msg="session state" peer=2001:db8:2::1 from=Idle to=Connect event=1
2026-12-27T00:24:31.867Z INFO  msg="session state" peer=10.1.0.2 from=Connect to=OpenSent event=16
2026-12-27T00:24:31.867Z INFO  msg="session state" peer=10.1.0.2 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:24:31.867Z INFO  msg="session state" peer=10.1.0.2 from=OpenConfirm to=Established event=26
2026-12-27T00:24:31.867Z INFO  msg="session established" peer=10.1.0.2 remote_as=AS65001 router_id=10.1.0.2 hold=90s families=1
2026-12-27T00:24:31.867Z INFO  msg="rib: peer up" peer=10.1.0.2 local=10.1.0.1 families=ipv4-unicast extended_next_hop_send="" role=none route_reflector=no advertisement_interval=30
2026-12-27T00:24:31.867Z DEBUG msg="rib: send" peer=10.1.0.2 octets=23
2026-12-27T00:24:31.867Z DEBUG msg="rib: update" peer=10.1.0.2 announced=1 withdrawn=0
2026-12-27T00:24:31.867Z DEBUG msg="end-of-rib" peer=10.1.0.2 family=ipv4-unicast
2026-12-27T00:24:31.867Z INFO  msg="rib: end-of-rib" peer=10.1.0.2 family=ipv4-unicast
2026-12-27T00:24:31.868Z DEBUG msg="fib: applied" op=install prefix=198.51.100.0/24 gateway=10.1.0.2 oif=95
2026-12-27T00:24:31.868Z INFO  msg="fib: changes" mode=install install=1 delete=0 failed=0 prefixes=198.51.100.0/24
2026-12-27T00:24:33.021Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:24:33.022Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:24:33.757Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:24:33.758Z DEBUG msg="rib: kernel routes" routes=0 gone=0 links=0 links_gone=0
2026-12-27T00:24:33.907Z INFO  msg="session state" peer=2001:db8:2::1 from=Connect to=OpenSent event=16
2026-12-27T00:24:33.907Z INFO  msg="session state" peer=2001:db8:2::1 from=OpenSent to=OpenConfirm event=19
2026-12-27T00:24:33.908Z INFO  msg="session state" peer=2001:db8:2::1 from=OpenConfirm to=Established event=26
2026-12-27T00:24:33.908Z INFO  msg="session established" peer=2001:db8:2::1 remote_as=AS65000 router_id=10.9.0.2 hold=90s families=2
2026-12-27T00:24:33.908Z INFO  msg="rib: peer up" peer=2001:db8:2::1 local=2001:db8:1::1 families=ipv4-vpn,ipv6-vpn extended_next_hop_send=ipv4-vpn role=none route_reflector=no advertisement_interval=5
2026-12-27T00:24:33.908Z DEBUG msg="rib: send" peer=2001:db8:2::1 octets=190
2026-12-27T00:24:35.008Z DEBUG msg="end-of-rib" peer=2001:db8:2::1 family=ipv4-vpn
2026-12-27T00:24:35.008Z DEBUG msg="end-of-rib" peer=2001:db8:2::1 family=ipv6-vpn
2026-12-27T00:24:35.008Z DEBUG msg="rib: update" peer=2001:db8:2::1 announced=0 withdrawn=0
2026-12-27T00:24:35.009Z DEBUG msg="rib: update" peer=2001:db8:2::1 announced=0 withdrawn=0
2026-12-27T00:24:35.009Z DEBUG msg="rib: send" peer=10.1.0.2 octets=47
2026-12-27T00:24:35.009Z INFO  msg="rib: end-of-rib" peer=2001:db8:2::1 family=ipv4-vpn
2026-12-27T00:24:35.009Z INFO  msg="rib: end-of-rib" peer=2001:db8:2::1 family=ipv6-vpn
2026-12-27T00:24:35.009Z ERROR msg="fib: failed" op=install prefix=203.0.113.0/24 gateway=2001:db8:fe::2 oif=93 onlink=yes encap="sid 2001:db8:2:2:100::" error="kernel refused: Operation not supported (os error 95)"
2026-12-27T00:24:35.009Z ERROR msg="fib: failed" op=install prefix=2001:db8:c::/64 gateway=2001:db8:fe::2 oif=93 onlink=yes encap="sid 2001:db8:2:2:200::" error="kernel refused: Operation not supported (os error 95)"
2026-12-27T00:24:35.009Z ERROR msg="fib: changes" mode=install install=0 delete=0 failed=2 prefixes=203.0.113.0/24,2001:db8:c::/64

next-hop                                state      gateway                                 interface       through                                       routes
10.1.0.2                                resolved   10.1.0.2                                vvs2895a2       10.1.0.0/24                                        1
2001:db8:2::1 sid 2001:db8:2:2:100::    resolved   2001:db8:fe::2 onlink                   vvs2895a        2001:db8:2::/48                                    1
2001:db8:2::1 sid 2001:db8:2:2:200::    resolved   2001:db8:fe::2 onlink                   vvs2895a        2001:db8:2::/48                                    1
kernel routes 3

BGP table version is 1, local router ID is 10.9.0.2, vrf id 0
Default local pref 100, local AS 65000
Status codes:  s suppressed, d damped, h history, * valid, > best, = multipath,
               i internal, r RIB-failure, S Stale, R Removed
Nexthop codes: @NNN nexthop's vrf id, < announce-nh-self
Origin codes:  i - IGP, e - EGP, ? - incomplete
RPKI validation codes: V valid, I invalid, N Not found

   Network          Next Hop            Metric LocPrf Weight Path
Route Distinguisher: 65000:1
*>i198.51.100.0/24  2001:db8:1::1                 100      0 65001 i
    UN=2001:db8:1::1 EC{65000:100} label=3 sid=2001:db8:1:100:: type=bgp, subtype=0
Route Distinguisher: 65000:2
*> 203.0.113.0/24   0.0.0.0@2<               0         32768 ?
    UN=0.0.0.0 EC{65000:100} label=4096 sid=2001:db8:2:2:: sid_structure=[40,24,16,0] type=bgp, subtype=5

Displayed  2 routes and 2 total paths

BGP routing table entry for 198.51.100.0/24, version 2
Paths: (1 available, best #1, vrf red)
  Not advertised to any peer
  Imported from 65000:1:198.51.100.0/24
  65001
    2001:db8:1::1 (metric 1024) from :: (10.9.0.2) vrf default(0) announce-nh-self
      Origin IGP, localpref 100, valid, sourced, local, best (First path received)
      Extended Community: RT:65000:100
      Remote label: 3
      Remote SID: 2001:db8:1:100::
      Last update: Sun Dec 27 00:24:33 2026

Codes: K - kernel route, C - connected, S - static, R - RIP,
       O - OSPF, I - IS-IS, B - BGP, E - EIGRP, N - NHRP,
       T - Table, v - VNC, V - VNC-Direct, A - Babel, F - PBR,
       f - OpenFabric,
       > - selected route, * - FIB route, q - queued, r - rejected, b - backup
       t - trapped, o - offload failure

VRF red:
B>r 198.51.100.0/24 [20/0] via 2001:db8:1::1 (vrf default) (recursive), label implicit-null, seg6local unspec unknown(seg6local_context2str), seg6 2001:db8:1:100::, weight 1, 00:01:30
  r                          via 2001:db8:fe::1, vvs2895b (vrf default), label implicit-null, seg6local unspec unknown(seg6local_context2str), seg6 2001:db8:1:100::, weight 1, 00:01:30
C>* 203.0.113.0/24 is directly connected, customer, 00:01:32

10.9.0.2 via 10.99.56.2 dev vvs2895a 
10.99.56.0/24 dev vvs2895a proto kernel scope link src 10.99.56.1 
2001:db8:1::1 dev lo proto kernel metric 256 pref medium
2001:db8:2::/48 via 2001:db8:fe::2 dev vvs2895a metric 1024 pref medium
2001:db8:9::/64 dev vvs2895a proto kernel metric 256 pref medium
2001:db8:fe::/64 dev vvs2895a proto kernel metric 256 pref medium
fe80::/64 dev vvs2895a proto kernel metric 256 pref medium
10.1.0.0/24 dev vvs2895a2 proto kernel scope link src 10.1.0.1 
local 10.1.0.1 dev vvs2895a2 proto kernel scope host src 10.1.0.1 
broadcast 10.1.0.255 dev vvs2895a2 proto kernel scope link src 10.1.0.1 
198.51.100.0/24 via 10.1.0.2 dev vvs2895a2 proto bgp metric 20 
anycast 2001:db8:8:: dev vvs2895a2 proto kernel metric 0 pref medium
local 2001:db8:8::1 dev vvs2895a2 proto kernel metric 0 pref medium
2001:db8:8::/64 dev vvs2895a2 proto kernel metric 256 pref medium
anycast fe80:: dev vvs2895a2 proto kernel metric 0 pref medium
local fe80::a42b:4eff:fe68:db94 dev vvs2895a2 proto kernel metric 0 pref medium
fe80::/64 dev vvs2895a2 proto kernel metric 256 pref medium
multicast ff00::/8 dev vvs2895a2 proto kernel metric 256 pref medium

10.99.56.0/24 dev vvs2895b proto kernel scope link src 10.99.56.2 
2001:db8:1::/48 via 2001:db8:fe::1 dev vvs2895b metric 1024 pref medium
2001:db8:2::1 dev lo proto kernel metric 256 pref medium
2001:db8:9::/64 dev vvs2895b proto kernel metric 256 pref medium
2001:db8:fe::/64 dev vvs2895b proto kernel metric 256 pref medium
fe80::/64 dev vvs2895b proto kernel metric 256 pref medium
203.0.113.0/24 dev customer proto kernel scope link src 203.0.113.1 
local 203.0.113.1 dev customer proto kernel scope host src 203.0.113.1 
broadcast 203.0.113.255 dev customer proto kernel scope link src 203.0.113.1 
anycast 2001:db8:c:: dev customer proto kernel metric 0 pref medium
local 2001:db8:c::1 dev customer proto kernel metric 0 pref medium
2001:db8:c::/64 dev customer proto kernel metric 256 pref medium
anycast fe80:: dev customer proto kernel metric 0 pref medium
local fe80::d875:5aff:fefe:7353 dev customer proto kernel metric 0 pref medium
fe80::/64 dev customer proto kernel metric 256 pref medium
multicast ff00::/8 dev customer proto kernel metric 256 pref medium

note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-vs2895


failures:
    a_vpn_over_srv6_with_frr

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 6 filtered out; finished in 92.70s

error: test failed, to rerun pass `-p interop --test vpn`
````

## `bird_rip::the_same_rip_does_the_same`

Output of `run1`:

````

running 1 test
test the_same_rip_does_the_same ... FAILED

failures:

---- the_same_rip_does_the_same stdout ----

thread 'the_same_rip_does_the_same' (837944) panicked at interop/tests/bird_rip.rs:274:5:
2026-12-27T00:32:38.432Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-br7943/bird-1.conf netns=- vrf=- local_as=AS64512 router_id=192.0.2.1 fib_mode=install rpki=disabled enforcement=off startup=accept
2026-12-27T00:32:38.432Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:32:38.433Z INFO  msg="kernel: table read" routes=3 links=3 reason=startup
2026-12-27T00:32:38.433Z INFO  msg="listening" address=[::]:179
2026-12-27T00:32:38.434Z INFO  msg="socket for bird's commands" path=/tmp/bgpfc-interop-br7943/run.ctl
2026-12-27T00:32:38.434Z INFO  msg="route table" threads=12
2026-12-27T00:32:38.434Z INFO  msg="bgpfc-igpd started" pid=879171
2026-12-27T00:32:38.437Z INFO  msg="fib: changes" mode=install install=1 delete=0 failed=0 prefixes=10.9.3.0/24
2026-12-27T00:32:38.438Z INFO  msg="bgpfc-igpd started" router_id=192.0.2.1 fib=dry-run
2026-12-27T00:32:38.438Z INFO  msg="rip: interface" rip=r interface=vbr7943a state=up
2026-12-27T00:32:38.438Z INFO  msg="rip: interface" rip=r interface=vbr7943a2 state=up
2026-12-27T00:32:38.439Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a address=10.99.214.2 state=heard
2026-12-27T00:32:38.439Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a2 address=10.98.214.2 state=heard
2026-12-27T00:32:38.440Z INFO  msg="bgp converged" seconds=0 waited_in_vain_for=-
2026-12-27T00:32:39.437Z INFO  msg="fib: changes" mode=install install=10 delete=0 failed=0 prefixes=10.200.1.0/24,10.200.2.0/24,10.200.3.0/24,10.200.4.0/24,10.200.5.0/24,10.77.1.0/24,10.77.2.0/24,10.9.1.0/24,...
2026-12-27T00:33:07.670Z INFO  msg="protocols switched" protocols=r to=disabled
2026-12-27T00:33:07.670Z INFO  msg="bgpfcd is gone"
2026-12-27T00:33:07.670Z INFO  msg="stopping"
2026-12-27T00:33:07.670Z INFO  msg="rip: interface" rip=r interface=vbr7943a state=down
2026-12-27T00:33:07.670Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a address=10.99.214.2 state=gone
2026-12-27T00:33:07.670Z INFO  msg="rip: interface" rip=r interface=vbr7943a2 state=down
2026-12-27T00:33:07.670Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a2 address=10.98.214.2 state=gone
2026-12-27T00:33:07.671Z INFO  msg="fib: changes" mode=install install=0 delete=2 failed=0 prefixes=10.77.1.0/24,10.77.2.0/24
2026-12-27T00:33:07.680Z INFO  msg="bgpfc-igpd ended" status="exit status: 0"
2026-12-27T00:33:08.671Z INFO  msg="fib: changes" mode=install install=1 delete=2 failed=0 prefixes=10.9.1.0/24,10.9.2.0/24,10.9.3.0/24
2026-12-27T00:33:53.100Z INFO  msg="protocols switched" protocols=r to=enabled
2026-12-27T00:33:53.100Z INFO  msg="bgpfc-igpd started" pid=891196
2026-12-27T00:33:53.104Z INFO  msg="bgpfc-igpd started" router_id=192.0.2.1 fib=dry-run
2026-12-27T00:33:53.104Z INFO  msg="rip: interface" rip=r interface=vbr7943a state=up
2026-12-27T00:33:53.104Z INFO  msg="rip: interface" rip=r interface=vbr7943a2 state=up
2026-12-27T00:33:53.104Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a2 address=10.98.214.2 state=heard
2026-12-27T00:33:53.105Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a address=10.99.214.2 state=heard
2026-12-27T00:33:53.105Z INFO  msg="fib: changes" mode=install install=2 delete=0 failed=0 prefixes=10.77.1.0/24,10.77.2.0/24
2026-12-27T00:33:54.105Z INFO  msg="fib: changes" mode=install install=3 delete=0 failed=0 prefixes=10.9.1.0/24,10.9.2.0/24,10.9.3.0/24
2026-12-27T00:34:03.332Z INFO  msg="bgpfcd is gone"
2026-12-27T00:34:03.332Z INFO  msg="stopping"
2026-12-27T00:34:03.332Z INFO  msg="protocols switched" protocols=r to=disabled
2026-12-27T00:34:03.332Z INFO  msg="rip: interface" rip=r interface=vbr7943a state=down
2026-12-27T00:34:03.332Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a address=10.99.214.2 state=gone
2026-12-27T00:34:03.332Z INFO  msg="rip: interface" rip=r interface=vbr7943a2 state=down
2026-12-27T00:34:03.332Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a2 address=10.98.214.2 state=gone
2026-12-27T00:34:03.332Z INFO  msg="protocols switched" protocols=r to=enabled
2026-12-27T00:34:03.332Z INFO  msg="fib: changes" mode=install install=0 delete=2 failed=0 prefixes=10.77.1.0/24,10.77.2.0/24
2026-12-27T00:34:03.342Z INFO  msg="bgpfc-igpd ended" status="exit status: 0"
2026-12-27T00:34:03.342Z ERROR msg="bgpfc-igpd ended, and is started again" in_seconds=1
2026-12-27T00:34:04.333Z INFO  msg="fib: changes" mode=install install=1 delete=2 failed=0 prefixes=10.9.1.0/24,10.9.2.0/24,10.9.3.0/24
2026-12-27T00:34:04.342Z INFO  msg="bgpfc-igpd started" pid=894741
2026-12-27T00:34:04.345Z INFO  msg="bgpfc-igpd started" router_id=192.0.2.1 fib=dry-run
2026-12-27T00:34:04.346Z INFO  msg="rip: interface" rip=r interface=vbr7943a state=up
2026-12-27T00:34:04.346Z INFO  msg="rip: interface" rip=r interface=vbr7943a2 state=up
2026-12-27T00:34:04.346Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a2 address=10.98.214.2 state=heard
2026-12-27T00:34:05.333Z INFO  msg="fib: changes" mode=install install=3 delete=0 failed=0 prefixes=10.9.1.0/24,10.77.1.0/24,10.77.2.0/24
2026-12-27T00:34:06.306Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a address=10.99.214.2 state=heard
2026-12-27T00:34:06.333Z INFO  msg="fib: changes" mode=install install=2 delete=0 failed=0 prefixes=10.9.2.0/24,10.9.3.0/24
2026-12-27T00:34:36.876Z INFO  msg="reloaded" summary="added 0 removed 0 reset 0 policy 0 interval 0 limit 0 paths 0 unchanged 0"
2026-12-27T00:34:41.306Z WARN  msg="rip: packet dropped" rip=r interface=vbr7943a from=10.99.214.2 why="wrong authentication length" and_before=0
2026-12-27T00:34:56.306Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a address=10.99.214.2 state=gone
2026-12-27T00:34:56.323Z INFO  msg="fib: changes" mode=install install=1 delete=1 failed=0 prefixes=10.9.2.0/24,10.9.3.0/24
2026-12-27T00:35:40.471Z INFO  msg="rip: interface" rip=r interface=vbr7943a2 state=down
2026-12-27T00:35:40.471Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a2 address=10.98.214.2 state=gone
2026-12-27T00:35:40.572Z INFO  msg="fib: changes" mode=install install=0 delete=1 failed=0 prefixes=10.9.1.0/24
2026-12-27T00:35:41.572Z INFO  msg="fib: changes" mode=install install=0 delete=2 failed=0 prefixes=10.77.1.0/24,10.77.2.0/24
2026-12-27T00:35:46.306Z WARN  msg="rip: packet dropped" rip=r interface=vbr7943a from=10.99.214.2 why="wrong authentication length" and_before=13
2026-12-27T00:35:50.749Z INFO  msg="rip: interface" rip=r interface=vbr7943a2 state=up
2026-12-27T00:35:51.739Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a2 address=10.98.214.2 state=heard
2026-12-27T00:35:56.204Z INFO  msg="fib: changes" mode=install install=1 delete=0 failed=0 prefixes=10.9.1.0/24
2026-12-27T00:35:57.205Z INFO  msg="fib: changes" mode=install install=2 delete=0 failed=0 prefixes=10.77.1.0/24,10.77.2.0/24
2026-12-27T00:36:06.219Z INFO  msg="shutting down" signal=Term
2026-12-27T00:36:06.520Z INFO  msg="bgpfcd is gone"
2026-12-27T00:36:06.520Z INFO  msg="stopping"
2026-12-27T00:36:06.520Z INFO  msg="rip: interface" rip=r interface=vbr7943a state=down
2026-12-27T00:36:06.520Z INFO  msg="rip: interface" rip=r interface=vbr7943a2 state=down
2026-12-27T00:36:06.520Z INFO  msg="rip: neighbor" rip=r interface=vbr7943a2 address=10.98.214.2 state=gone
2026-12-27T00:36:06.530Z INFO  msg="bgpfc-igpd ended" status="exit status: 0"
2026-12-27T00:36:06.540Z INFO  msg="fib: changes" mode=install install=0 delete=9 failed=0 prefixes=10.9.1.0/24,10.9.3.0/24,10.77.1.0/24,10.77.2.0/24,10.200.1.0/24,10.200.2.0/24,10.200.3.0/24,10.200.4.0/24,...
2026-12-27T00:36:06.540Z INFO  msg="bgpfcd stopped"

=== show route all, after the start
--- BIRD
                     unicast [own TIME] (100)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
10.200.1.0/24        blackhole [own TIME] * (200)
	Type: static univ
10.200.2.0/24        unicast [own TIME] * (200)
	via 10.99.214.2 on vbr7943a
	Type: static univ
	RIP.metric: 3
10.200.3.0/24        unreachable [own TIME] * (200)
	Type: static univ
	RIP.metric: 4
	RIP.tag: 0009
10.200.4.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
10.200.5.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
	RIP.metric: 16
10.77.1.0/24         unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
10.77.2.0/24         unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
10.9.1.0/24          unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
10.9.2.0/24          unicast [r TIME] * (120/7) [004d]
	via 10.99.214.2 on vbr7943a
	Type: RIP univ
	RIP.metric: 7
	RIP.tag: 004d
10.9.3.0/24          unicast [r TIME] * (120/3)
	via 10.99.214.2 on vbr7943a
	Type: RIP univ
	RIP.metric: 3
	RIP.tag: 0000
Table master4:
--- we
                     unicast [own TIME] (100)
	via 10.98.214.2 on vbr7943a2
	preference: 100
	source: static
10.200.1.0/24        blackhole [own TIME] * (200)
	preference: 200
	source: static
10.200.2.0/24        unicast [own TIME] * (200)
	via 10.99.214.2 on vbr7943a
	preference: 200
	source: static
	rip_metric: 3
10.200.3.0/24        unreachable [own TIME] * (200)
	preference: 200
	source: static
	rip_metric: 4
	rip_tag: 0009
10.200.4.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	preference: 200
	source: static
10.200.5.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	preference: 200
	source: static
	rip_metric: 16
10.77.1.0/24         unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	preference: 120
	source: RIP
	rip_metric: 2
	rip_tag: 0000
10.77.2.0/24         unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	preference: 120
	source: RIP
	rip_metric: 2
	rip_tag: 0000
10.9.1.0/24          unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	preference: 120
	source: RIP
	rip_metric: 2
	rip_tag: 0000
10.9.2.0/24          unicast [r TIME] * (120/7) [004d]
	via 10.99.214.2 on vbr7943a
	preference: 120
	source: RIP
	rip_metric: 7
	rip_tag: 004d
10.9.3.0/24          unicast [r TIME] * (120/3)
	via 10.99.214.2 on vbr7943a
	preference: 120
	source: RIP
	rip_metric: 3
	rip_tag: 0000
Table master4:
=== show route where rip_tag = 77 all, after the start
--- BIRD
10.9.2.0/24          unicast [r TIME] * (120/7) [004d]
	via 10.99.214.2 on vbr7943a
	Type: RIP univ
	RIP.metric: 7
	RIP.tag: 004d
Table master4:
--- we
10.9.2.0/24          unicast [r TIME] * (120/7) [004d]
	via 10.99.214.2 on vbr7943a
	preference: 120
	source: RIP
	rip_metric: 7
	rip_tag: 004d
Table master4:
=== show protocols all r, after the start
--- BIRD

    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   accepted
    Routes:         5 imported, 9 exported, 5 preferred
    State:          UP
    Table:          master4
  Channel ipv4
Name       Proto      Table      State  Since         Info
r          RIP        master4    up TIME
--- we

    Export state:   READY
    Import state:   UP
    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
    Routes:         5 imported, 9 exported, 5 preferred
    State:          UP
    Table:          master4
  Channel ipv4
  Created: TIME
Name       Proto      Table      State  Since         Info
r          RIP        master4    up TIME
=== show route all, after disable r
--- BIRD
10.200.1.0/24        blackhole [own TIME] * (200)
	Type: static univ
10.200.2.0/24        unicast [own TIME] * (200)
	via 10.99.214.2 on vbr7943a
	Type: static univ
	RIP.metric: 3
10.200.3.0/24        unreachable [own TIME] * (200)
	Type: static univ
	RIP.metric: 4
	RIP.tag: 0009
10.200.4.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
... 751 lines left out ...
	preference: 120
	from: 10.98.214.2
	source: RIP
	rip_metric: 2
	rip_tag: 0000
10.9.1.0/24          unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	preference: 120
	from: 10.98.214.2
	source: RIP
	rip_metric: 2
	rip_tag: 0000
10.9.3.0/24          unicast [own TIME] * (100)
	via 10.98.214.2 on vbr7943a2
	preference: 100
	source: static
Table master4:
=== show protocols all r, after configure "/tmp/bgpfc-interop-br7943/bird-2.conf"
--- BIRD

    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   accepted
    Routes:         3 imported, 8 exported, 3 preferred
    State:          UP
    Table:          master4
  Channel ipv4
Name       Proto      Table      State  Since         Info
r          RIP        master4    up TIME
--- we

    Export state:   READY
    Import state:   UP
    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
    Routes:         3 imported, 8 exported, 3 preferred
    State:          UP
    Table:          master4
  Channel ipv4
  Created: TIME
Name       Proto      Table      State  Since         Info
r          RIP        master4    up TIME
=== show route all, after the link is down
--- BIRD
10.200.1.0/24        blackhole [own TIME] * (200)
	Type: static univ
10.200.2.0/24        unicast [own TIME] * (200)
	via 10.99.214.2 on vbr7943a
	Type: static univ
	RIP.metric: 3
10.200.3.0/24        unreachable [own TIME] * (200)
	Type: static univ
	RIP.metric: 4
	RIP.tag: 0009
10.200.4.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
10.200.5.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
	RIP.metric: 16
10.9.3.0/24          unicast [own TIME] * (100)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
Table master4:
--- we
10.200.1.0/24        blackhole [own TIME] * (200)
	preference: 200
	source: static
10.200.2.0/24        unicast [own TIME] * (200)
	via 10.99.214.2 on vbr7943a
	preference: 200
	source: static
	rip_metric: 3
10.200.3.0/24        unreachable [own TIME] * (200)
	preference: 200
	source: static
	rip_metric: 4
	rip_tag: 0009
10.200.4.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	preference: 200
	source: static
10.200.5.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	preference: 200
	source: static
	rip_metric: 16
10.9.3.0/24          unicast [own TIME] * (100)
	via 10.98.214.2 on vbr7943a2
	preference: 100
	source: static
Table master4:
=== show protocols all r, after the link is down
--- BIRD

    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   accepted
    Routes:         0 imported, 5 exported, 0 preferred
    State:          UP
    Table:          master4
  Channel ipv4
Name       Proto      Table      State  Since         Info
r          RIP        master4    up TIME
--- we

    Export state:   READY
    Import state:   UP
    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
    Routes:         0 imported, 5 exported, 0 preferred
    State:          UP
    Table:          master4
  Channel ipv4
  Created: TIME
Name       Proto      Table      State  Since         Info
r          RIP        master4    up TIME
=== show route all, after the link is up
--- BIRD
10.200.1.0/24        blackhole [own TIME] * (200)
	Type: static univ
10.200.2.0/24        unicast [own TIME] * (200)
	via 10.99.214.2 on vbr7943a
	Type: static univ
	RIP.metric: 3
10.200.3.0/24        unreachable [own TIME] * (200)
	Type: static univ
	RIP.metric: 4
	RIP.tag: 0009
10.200.4.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
10.200.5.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
	RIP.metric: 16
10.77.1.0/24         unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
10.77.2.0/24         unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
10.9.1.0/24          unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
10.9.3.0/24          unicast [own TIME] * (100)
	via 10.98.214.2 on vbr7943a2
	Type: static univ
Table master4:
--- we
10.200.1.0/24        blackhole [own TIME] * (200)
	preference: 200
	source: static
10.200.2.0/24        unicast [own TIME] * (200)
	via 10.99.214.2 on vbr7943a
	preference: 200
	source: static
	rip_metric: 3
10.200.3.0/24        unreachable [own TIME] * (200)
	preference: 200
	source: static
	rip_metric: 4
	rip_tag: 0009
10.200.4.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	preference: 200
	source: static
10.200.5.0/24        unicast [own TIME] * (200)
	via 10.98.214.2 on vbr7943a2
	preference: 200
	source: static
	rip_metric: 16
10.77.1.0/24         unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	preference: 120
	from: 10.98.214.2
	source: RIP
	rip_metric: 2
	rip_tag: 0000
10.77.2.0/24         unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	preference: 120
	from: 10.98.214.2
	source: RIP
	rip_metric: 2
	rip_tag: 0000
10.9.1.0/24          unicast [r TIME] * (120/2)
	via 10.98.214.2 on vbr7943a2
	preference: 120
	from: 10.98.214.2
	source: RIP
	rip_metric: 2
	rip_tag: 0000
10.9.3.0/24          unicast [own TIME] * (100)
	via 10.98.214.2 on vbr7943a2
	preference: 100
	source: static
Table master4:
=== show protocols all r, after the link is up
--- BIRD

    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   accepted
    Routes:         3 imported, 8 exported, 3 preferred
    State:          UP
    Table:          master4
  Channel ipv4
Name       Proto      Table      State  Since         Info
r          RIP        master4    up TIME
--- we

    Export state:   READY
    Import state:   UP
    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
    Routes:         3 imported, 8 exported, 3 preferred
    State:          UP
    Table:          master4
  Channel ipv4
  Created: TIME
Name       Proto      Table      State  Since         Info
r          RIP        master4    up TIME
=== end
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-br7943


failures:
    the_same_rip_does_the_same

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out; finished in 415.77s

error: test failed, to rerun pass `-p interop --test bird_rip`
````

## `bird_rip::the_same_ripng_does_the_same`

Output of `run1`:

````

running 1 test
test the_same_ripng_does_the_same ... FAILED

failures:

---- the_same_ripng_does_the_same stdout ----

thread 'the_same_ripng_does_the_same' (923355) panicked at interop/tests/bird_rip.rs:274:5:
2026-12-27T00:53:34.628Z INFO  msg="bgpfcd starting" version=1.1.0 config=/tmp/bgpfc-interop-bs3354/bird-1.conf netns=- vrf=- local_as=AS64512 router_id=192.0.2.1 fib_mode=install rpki=disabled enforcement=off startup=accept
2026-12-27T00:53:34.628Z WARN  msg="running as root; consider --user or capabilities (README, Run)"
2026-12-27T00:53:34.629Z INFO  msg="kernel: table read" routes=5 links=3 reason=startup
2026-12-27T00:53:34.629Z INFO  msg="listening" address=[::]:179
2026-12-27T00:53:34.629Z INFO  msg="socket for bird's commands" path=/tmp/bgpfc-interop-bs3354/run.ctl
2026-12-27T00:53:34.630Z INFO  msg="route table" threads=12
2026-12-27T00:53:34.630Z INFO  msg="bgpfc-igpd started" pid=925070
2026-12-27T00:53:34.634Z INFO  msg="bgpfc-igpd started" router_id=192.0.2.1 fib=dry-run
2026-12-27T00:53:34.635Z INFO  msg="fib: changes" mode=install install=4 delete=0 failed=0 prefixes=2001:db8:a1::/48,2001:db8:a2::/48,2001:db8:a3::/48,2001:db8:a4::/48
2026-12-27T00:53:34.635Z INFO  msg="rip: interface" rip=r interface=vbs3354a state=up
2026-12-27T00:53:34.635Z INFO  msg="rip: interface" rip=r interface=vbs3354a2 state=up
2026-12-27T00:53:34.635Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a address=fe80::54ae:82ff:fe1e:2bce state=heard
2026-12-27T00:53:34.635Z WARN  msg="rip: packet dropped" rip=r interface=vbs3354a2 from=fe80::f857:e9ff:fe18:8a37 why="wrong TTL (64)" and_before=0
2026-12-27T00:53:34.636Z INFO  msg="bgp converged" seconds=0 waited_in_vain_for=-
2026-12-27T00:53:35.635Z INFO  msg="fib: changes" mode=install install=3 delete=0 failed=0 prefixes=2001:db8:b1::/48,2001:db8:b2::/48,2001:db8:b3::/48
2026-12-27T00:53:40.328Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a2 address=fe80::f857:e9ff:fe18:8a37 state=heard
2026-12-27T00:53:40.329Z INFO  msg="fib: changes" mode=install install=4 delete=0 failed=0 prefixes=2001:db8:8::/64,2001:db8:b1::/48,2001:db8:c1::/48,2001:db8:c2::/48
2026-12-27T00:54:09.384Z INFO  msg="protocols switched" protocols=r to=disabled
2026-12-27T00:54:09.384Z INFO  msg="bgpfcd is gone"
2026-12-27T00:54:09.384Z INFO  msg="stopping"
2026-12-27T00:54:09.384Z INFO  msg="rip: interface" rip=r interface=vbs3354a state=down
2026-12-27T00:54:09.384Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a address=fe80::54ae:82ff:fe1e:2bce state=gone
2026-12-27T00:54:09.384Z INFO  msg="rip: interface" rip=r interface=vbs3354a2 state=down
2026-12-27T00:54:09.384Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a2 address=fe80::f857:e9ff:fe18:8a37 state=gone
2026-12-27T00:54:09.385Z INFO  msg="fib: changes" mode=install install=0 delete=6 failed=0 prefixes=2001:db8:8::/64,2001:db8:b1::/48,2001:db8:b2::/48,2001:db8:b3::/48,2001:db8:c1::/48,2001:db8:c2::/48
2026-12-27T00:54:09.394Z INFO  msg="bgpfc-igpd ended" status="exit status: 0"
2026-12-27T00:54:54.578Z INFO  msg="protocols switched" protocols=r to=enabled
2026-12-27T00:54:54.578Z INFO  msg="bgpfc-igpd started" pid=925465
2026-12-27T00:54:54.581Z INFO  msg="bgpfc-igpd started" router_id=192.0.2.1 fib=dry-run
2026-12-27T00:54:54.581Z INFO  msg="rip: interface" rip=r interface=vbs3354a state=up
2026-12-27T00:54:54.581Z INFO  msg="rip: interface" rip=r interface=vbs3354a2 state=up
2026-12-27T00:54:54.581Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a address=fe80::54ae:82ff:fe1e:2bce state=heard
2026-12-27T00:54:54.581Z WARN  msg="rip: packet dropped" rip=r interface=vbs3354a2 from=fe80::f857:e9ff:fe18:8a37 why="wrong TTL (64)" and_before=0
2026-12-27T00:54:54.582Z INFO  msg="fib: changes" mode=install install=3 delete=0 failed=0 prefixes=2001:db8:b1::/48,2001:db8:b2::/48,2001:db8:b3::/48
2026-12-27T00:54:56.361Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a2 address=fe80::f857:e9ff:fe18:8a37 state=heard
2026-12-27T00:54:56.363Z INFO  msg="fib: changes" mode=install install=4 delete=0 failed=0 prefixes=2001:db8:8::/64,2001:db8:b1::/48,2001:db8:c1::/48,2001:db8:c2::/48
2026-12-27T00:55:07.421Z INFO  msg="bgpfcd is gone"
2026-12-27T00:55:07.421Z INFO  msg="stopping"
2026-12-27T00:55:07.421Z INFO  msg="rip: interface" rip=r interface=vbs3354a state=down
2026-12-27T00:55:07.421Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a address=fe80::54ae:82ff:fe1e:2bce state=gone
2026-12-27T00:55:07.421Z INFO  msg="rip: interface" rip=r interface=vbs3354a2 state=down
2026-12-27T00:55:07.421Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a2 address=fe80::f857:e9ff:fe18:8a37 state=gone
2026-12-27T00:55:07.421Z INFO  msg="protocols switched" protocols=r to=disabled
2026-12-27T00:55:07.421Z INFO  msg="protocols switched" protocols=r to=enabled
2026-12-27T00:55:07.422Z INFO  msg="fib: changes" mode=install install=0 delete=6 failed=0 prefixes=2001:db8:8::/64,2001:db8:b1::/48,2001:db8:b2::/48,2001:db8:b3::/48,2001:db8:c1::/48,2001:db8:c2::/48
2026-12-27T00:55:07.431Z INFO  msg="bgpfc-igpd ended" status="exit status: 0"
2026-12-27T00:55:07.431Z ERROR msg="bgpfc-igpd ended, and is started again" in_seconds=1
2026-12-27T00:55:08.431Z INFO  msg="bgpfc-igpd started" pid=925681
2026-12-27T00:55:08.434Z INFO  msg="bgpfc-igpd started" router_id=192.0.2.1 fib=dry-run
2026-12-27T00:55:08.435Z INFO  msg="rip: interface" rip=r interface=vbs3354a state=up
2026-12-27T00:55:08.435Z INFO  msg="rip: interface" rip=r interface=vbs3354a2 state=up
2026-12-27T00:55:08.435Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a address=fe80::54ae:82ff:fe1e:2bce state=heard
2026-12-27T00:55:08.435Z WARN  msg="rip: packet dropped" rip=r interface=vbs3354a2 from=fe80::f857:e9ff:fe18:8a37 why="wrong TTL (64)" and_before=0
2026-12-27T00:55:08.436Z INFO  msg="fib: changes" mode=install install=3 delete=0 failed=0 prefixes=2001:db8:b1::/48,2001:db8:b2::/48,2001:db8:b3::/48
2026-12-27T00:55:09.362Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a2 address=fe80::f857:e9ff:fe18:8a37 state=heard
2026-12-27T00:55:09.436Z INFO  msg="fib: changes" mode=install install=4 delete=0 failed=0 prefixes=2001:db8:8::/64,2001:db8:b1::/48,2001:db8:c1::/48,2001:db8:c2::/48
2026-12-27T00:55:40.710Z INFO  msg="reloaded" summary="added 0 removed 0 reset 0 policy 0 interval 0 limit 0 paths 0 unchanged 0"
2026-12-27T00:56:44.650Z INFO  msg="rip: interface" rip=r interface=vbs3354a2 state=down
2026-12-27T00:56:44.650Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a2 address=fe80::f857:e9ff:fe18:8a37 state=gone
2026-12-27T00:56:44.750Z INFO  msg="fib: changes" mode=install install=0 delete=4 failed=0 prefixes=2001:db8:8::/64,2001:db8:b1::/48,2001:db8:c1::/48,2001:db8:c2::/48
2026-12-27T00:56:49.470Z INFO  msg="fib: changes" mode=install install=1 delete=0 failed=0 prefixes=2001:db8:b1::/48
2026-12-27T00:56:58.785Z INFO  msg="rip: interface" rip=r interface=vbs3354a2 state=up
2026-12-27T00:57:01.788Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a2 address=fe80::f857:e9ff:fe18:8a37 state=heard
2026-12-27T00:57:06.383Z INFO  msg="fib: changes" mode=install install=4 delete=0 failed=0 prefixes=2001:db8:8::/64,2001:db8:b1::/48,2001:db8:c1::/48,2001:db8:c2::/48
2026-12-27T00:57:16.835Z INFO  msg="shutting down" signal=Term
2026-12-27T00:57:17.136Z INFO  msg="bgpfcd is gone"
2026-12-27T00:57:17.136Z INFO  msg="stopping"
2026-12-27T00:57:17.136Z INFO  msg="rip: interface" rip=r interface=vbs3354a state=down
2026-12-27T00:57:17.136Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a address=fe80::54ae:82ff:fe1e:2bce state=gone
2026-12-27T00:57:17.136Z INFO  msg="rip: interface" rip=r interface=vbs3354a2 state=down
2026-12-27T00:57:17.136Z INFO  msg="rip: neighbor" rip=r interface=vbs3354a2 address=fe80::f857:e9ff:fe18:8a37 state=gone
2026-12-27T00:57:17.146Z INFO  msg="bgpfc-igpd ended" status="exit status: 0"
2026-12-27T00:57:17.147Z INFO  msg="fib: changes" mode=install install=0 delete=10 failed=0 prefixes=2001:db8:8::/64,2001:db8:a1::/48,2001:db8:a2::/48,2001:db8:a3::/48,2001:db8:a4::/48,2001:db8:b1::/48,2001:db8:b2::/48,2001:db8:b3::/48,...
2026-12-27T00:57:17.147Z INFO  msg="bgpfcd stopped"

=== show route all, after the start
--- BIRD
2001:db8:8::/64      unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
2001:db8:a1::/48     blackhole [own TIME] * (200)
	Type: static univ
2001:db8:a2::/48     unicast [own TIME] * (200)
	via 2001:db8:9::2 on vbs3354a
	Type: static univ
	RIP.metric: 3
2001:db8:a3::/48     unreachable [own TIME] * (200)
	Type: static univ
	RIP.metric: 4
	RIP.tag: 0009
2001:db8:a4::/48     unicast [own TIME] * (200)
	via 2001:db8:8::2 on vbs3354a2
	Type: static univ
2001:db8:b1::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
2001:db8:b2::/48     unicast [r TIME] * (120/7) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	Type: RIP univ
	RIP.metric: 7
	RIP.tag: 004d
2001:db8:b3::/48     unicast [r TIME] * (120/3)
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	Type: RIP univ
	RIP.metric: 3
	RIP.tag: 0000
2001:db8:c1::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
2001:db8:c2::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
Table master6:
--- we
2001:db8:8::/64      unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	preference: 120
	source: RIP
	rip_metric: 2
	rip_tag: 0000
2001:db8:a1::/48     blackhole [own TIME] * (200)
	preference: 200
	source: static
2001:db8:a2::/48     unicast [own TIME] * (200)
	via 2001:db8:9::2 on vbs3354a
	preference: 200
	source: static
	rip_metric: 3
2001:db8:a3::/48     unreachable [own TIME] * (200)
	preference: 200
	source: static
	rip_metric: 4
	rip_tag: 0009
2001:db8:a4::/48     unicast [own TIME] * (200)
	via 2001:db8:8::2 on vbs3354a2
	preference: 200
	source: static
2001:db8:b1::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	preference: 120
	source: RIP
	rip_metric: 2
	rip_tag: 0000
2001:db8:b2::/48     unicast [r TIME] * (120/7) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	source: RIP
	rip_metric: 7
	rip_tag: 004d
2001:db8:b3::/48     unicast [r TIME] * (120/3)
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	source: RIP
	rip_metric: 3
	rip_tag: 0000
2001:db8:c1::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	preference: 120
	source: RIP
	rip_metric: 2
	rip_tag: 0000
2001:db8:c2::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	preference: 120
	source: RIP
	rip_metric: 2
	rip_tag: 0000
Table master6:
=== show route where rip_tag = 77 all, after the start
--- BIRD
2001:db8:b2::/48     unicast [r TIME] * (120/7) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	Type: RIP univ
	RIP.metric: 7
	RIP.tag: 004d
Table master6:
--- we
2001:db8:b2::/48     unicast [r TIME] * (120/7) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	source: RIP
	rip_metric: 7
	rip_tag: 004d
Table master6:
=== show protocols all r, after the start
--- BIRD

    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   accepted
    Routes:         6 imported, 9 exported, 6 preferred
    State:          UP
    Table:          master6
  Channel ipv6
Name       Proto      Table      State  Since         Info
r          RIP        master6    up TIME
--- we

    Export state:   READY
    Import state:   UP
    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
    Routes:         6 imported, 9 exported, 6 preferred
    State:          UP
    Table:          master6
  Channel ipv6
  Created: TIME
Name       Proto      Table      State  Since         Info
r          RIP        master6    up TIME
=== show route all, after disable r
--- BIRD
2001:db8:a1::/48     blackhole [own TIME] * (200)
	Type: static univ
2001:db8:a2::/48     unicast [own TIME] * (200)
	via 2001:db8:9::2 on vbs3354a
	Type: static univ
	RIP.metric: 3
2001:db8:a3::/48     unreachable [own TIME] * (200)
	Type: static univ
	RIP.metric: 4
	RIP.tag: 0009
2001:db8:a4::/48     unicast [own TIME] * (200)
	via 2001:db8:8::2 on vbs3354a2
	Type: static univ
Table master6:
--- we
2001:db8:a1::/48     blackhole [own TIME] * (200)
	preference: 200
	source: static
2001:db8:a2::/48     unicast [own TIME] * (200)
... 819 lines left out ...
	RIP.tag: 0000
Table master6:
--- we
2001:db8:a1::/48     blackhole [own TIME] * (200)
	preference: 200
	source: static
2001:db8:a2::/48     unicast [own TIME] * (200)
	via 2001:db8:9::2 on vbs3354a
	preference: 200
	source: static
	rip_metric: 3
2001:db8:a3::/48     unreachable [own TIME] * (200)
	preference: 200
	source: static
	rip_metric: 4
	rip_tag: 0009
2001:db8:a4::/48     unicast [own TIME] * (200)
	via 2001:db8:8::2 on vbs3354a2
	preference: 200
	source: static
2001:db8:b1::/48     unicast [r TIME] * (120/3)
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	from: fe80::54ae:82ff:fe1e:2bce
	source: RIP
	rip_metric: 3
	rip_tag: 0000
2001:db8:b2::/48     unicast [r TIME] * (120/6) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	from: fe80::54ae:82ff:fe1e:2bce
	source: RIP
	rip_metric: 6
	rip_tag: 004d
2001:db8:b3::/48     unicast [r TIME] * (120/2)
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	from: fe80::54ae:82ff:fe1e:2bce
	source: RIP
	rip_metric: 2
	rip_tag: 0000
Table master6:
=== show route where rip_tag = 77 all, after the link is down
--- BIRD
2001:db8:b2::/48     unicast [r TIME] * (120/6) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	Type: RIP univ
	RIP.metric: 6
	RIP.tag: 004d
Table master6:
--- we
2001:db8:b2::/48     unicast [r TIME] * (120/6) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	from: fe80::54ae:82ff:fe1e:2bce
	source: RIP
	rip_metric: 6
	rip_tag: 004d
Table master6:
=== show protocols all r, after the link is down
--- BIRD

    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   accepted
    Routes:         3 imported, 3 exported, 3 preferred
    State:          UP
    Table:          master6
  Channel ipv6
Name       Proto      Table      State  Since         Info
r          RIP        master6    up TIME
--- we

    Export state:   READY
    Import state:   UP
    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
    Routes:         3 imported, 3 exported, 3 preferred
    State:          UP
    Table:          master6
  Channel ipv6
  Created: TIME
Name       Proto      Table      State  Since         Info
r          RIP        master6    up TIME
=== show route all, after the link is up
--- BIRD
2001:db8:8::/64      unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
2001:db8:a1::/48     blackhole [own TIME] * (200)
	Type: static univ
2001:db8:a2::/48     unicast [own TIME] * (200)
	via 2001:db8:9::2 on vbs3354a
	Type: static univ
	RIP.metric: 3
2001:db8:a3::/48     unreachable [own TIME] * (200)
	Type: static univ
	RIP.metric: 4
	RIP.tag: 0009
2001:db8:a4::/48     unicast [own TIME] * (200)
	via 2001:db8:8::2 on vbs3354a2
	Type: static univ
2001:db8:b1::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
2001:db8:b2::/48     unicast [r TIME] * (120/6) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	Type: RIP univ
	RIP.metric: 6
	RIP.tag: 004d
2001:db8:b3::/48     unicast [r TIME] * (120/2)
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
2001:db8:c1::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
2001:db8:c2::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	Type: RIP univ
	RIP.metric: 2
	RIP.tag: 0000
Table master6:
--- we
2001:db8:8::/64      unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	preference: 120
	from: fe80::f857:e9ff:fe18:8a37
	source: RIP
	rip_metric: 2
	rip_tag: 0000
2001:db8:a1::/48     blackhole [own TIME] * (200)
	preference: 200
	source: static
2001:db8:a2::/48     unicast [own TIME] * (200)
	via 2001:db8:9::2 on vbs3354a
	preference: 200
	source: static
	rip_metric: 3
2001:db8:a3::/48     unreachable [own TIME] * (200)
	preference: 200
	source: static
	rip_metric: 4
	rip_tag: 0009
2001:db8:a4::/48     unicast [own TIME] * (200)
	via 2001:db8:8::2 on vbs3354a2
	preference: 200
	source: static
2001:db8:b1::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	preference: 120
	from: fe80::f857:e9ff:fe18:8a37
	source: RIP
	rip_metric: 2
	rip_tag: 0000
2001:db8:b2::/48     unicast [r TIME] * (120/6) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	from: fe80::54ae:82ff:fe1e:2bce
	source: RIP
	rip_metric: 6
	rip_tag: 004d
2001:db8:b3::/48     unicast [r TIME] * (120/2)
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	from: fe80::54ae:82ff:fe1e:2bce
	source: RIP
	rip_metric: 2
	rip_tag: 0000
2001:db8:c1::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	preference: 120
	from: fe80::f857:e9ff:fe18:8a37
	source: RIP
	rip_metric: 2
	rip_tag: 0000
2001:db8:c2::/48     unicast [r TIME] * (120/2)
	via fe80::f857:e9ff:fe18:8a37 on vbs3354a2
	preference: 120
	from: fe80::f857:e9ff:fe18:8a37
	source: RIP
	rip_metric: 2
	rip_tag: 0000
Table master6:
=== show route where rip_tag = 77 all, after the link is up
--- BIRD
2001:db8:b2::/48     unicast [r TIME] * (120/6) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	Type: RIP univ
	RIP.metric: 6
	RIP.tag: 004d
Table master6:
--- we
2001:db8:b2::/48     unicast [r TIME] * (120/6) [004d]
	via fe80::54ae:82ff:fe1e:2bce on vbs3354a
	preference: 120
	from: fe80::54ae:82ff:fe1e:2bce
	source: RIP
	rip_metric: 6
	rip_tag: 004d
Table master6:
=== show protocols all r, after the link is up
--- BIRD

    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   accepted
    Routes:         6 imported, 6 exported, 6 preferred
    State:          UP
    Table:          master6
  Channel ipv6
Name       Proto      Table      State  Since         Info
r          RIP        master6    up TIME
--- we

    Export state:   READY
    Import state:   UP
    Input filter:   (unnamed)
    Output filter:  (unnamed)
    Preference:     120
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
    Routes:         6 imported, 6 exported, 6 preferred
    State:          UP
    Table:          master6
  Channel ipv6
  Created: TIME
Name       Proto      Table      State  Since         Info
r          RIP        master6    up TIME
=== end
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
lab logs kept in /tmp/bgpfc-interop-bs3354


failures:
    the_same_ripng_does_the_same

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 1 filtered out; finished in 443.13s

error: test failed, to rerun pass `-p interop --test bird_rip`
````
