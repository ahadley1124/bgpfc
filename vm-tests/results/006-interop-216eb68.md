# 006: interop on number 86, `216eb68`: handed over to the desktop

The VM does no more checks; it codes from 00:10 UTC on. This is all that is known here. **Every interop program ran once: 43 programs, 13 tests failed.**
Nine of the 13 were run again by themselves, one of them not to its end.

## Not run at all here

- fuzz, rustdoc and the load test on number 86, and everything on numbers 89 and 97
- the second run of `bird_rip`, `bird_radv`, `blackhole` and `rpki`
- quick checks from number 60 on but for number 87, which passes ([005-vm.md](005-vm.md), and at the end of this file)

## How it was run

Debian 13, Linux 6.12.122, 4 CPUs, as root. BIRD **2.17.6**, FRR **8.4.4** (Debian 12's `8.4.4-1.1~deb12u2`; Debian 13 has 10.3), GoBGP 3.36.0, StayRTR 0.6.2,
Routinator 0.15.3, bgpdump 1.6.2, pmacct 1.7.8. Three programs at a time, one test at a time in each.

    cargo build --locked -p bgpfcd -p bgpfcctl -p bgpfc-igpd -p interop --tests --bins
    cargo test --locked -p interop --test PROGRAM -- --include-ignored --test-threads=1 --exact TEST

(The programs were started by themselves, in `interop/`, which is the same.)

## What failed

| `PROGRAM` | `TEST` | By itself | Known |
|---|---|---|---|
| `matrix` | `ipv6_routes_reach_frr_and_bird` | fails | **A change of the commits**, 1 below |
| `birdc` | `birdc_is_answered_as_by_bird` | fails | **The test is behind the code**, 2 |
| `rpki` | `a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update` | not run | **The table in parts**, 3 |
| `graceful_restart` | `the_restart_time_ends_the_wait_for_a_bird_that_does_not_return` | fails | likely the table in parts, 4 |
| `graceful_restart` | `bgpfcd_keeps_the_routes_of_a_bird_that_restarts_gracefully` | passes | likely the same, 4 |
| `graceful_restart` | `bgpfcd_keeps_the_routes_of_an_frr_that_restarts` | passes | likely the same, 4 |
| `bird_rip` | `the_same_rip_does_the_same`, `the_same_ripng_does_the_same` | cut short | **BIRD 2.17.6 is the wrong one**, 5 |
| `bird_radv` | `the_same_radv_does_the_same` | not run | **the same**, 5 |
| `igp` | `a_restart_loses_nothing_with_the_hooks` | fails | not known, 6 |
| `blackhole` | `a_customer_has_the_traffic_to_a_host_dropped` | not run | not known, 7 |
| `vpn` | `a_vpn_over_srv6_with_frr` | fails | failed on `c9a9978` too ([here](2026-12-26-interop-frr-8.4.4.md)) |
| `vpn` | `labels_of_our_own_with_frr` | passes | chance; three programs at a time |

`matrix`, `birdc`, `rpki`, `graceful_restart`, `igp` and `blackhole` passed on this machine on main on 2026-12-26 (`5487cd1`; `matrix` on `c9a9978` with FRR 8.4.4, in 4 of 6 runs).

1. **matrix.rs:507.** FRR's session is up and it has `2001:db8:b::/48`, but is never sent `2001:db8:a::/48`, whose next hop is 2001:db8:9::2: FRR's own address. bgpfcd used to
   name itself. By its subject, number 67 (`c979797`, "tell of the next hop on a shared link in our own language too") has it pass the next hop on, and with the neighbor's own
   address there the route is kept back. Either the test has to expect that, or bgpfcd names itself then.
2. **birdc.rs:155.** `ours.len() == 8`, but bgpfcd answers with 11 lines: `preference:`, `from:`, `source: BGP`, `bgp_origin:` ..., `Internal route handling values:`. That is
   the form of BIRD 3.4.1. The test is of `e54e1a1`, for the commands of BIRD 2.20.1; number 25 (`6f02287`) changed the answers. It does not depend on the BIRD installed.
3. **rpki.rs:1460.** All four changes are there and right, but `show rpki transitions` has them in another order: 198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24, 192.0.2.128/25. The test
   wants the order of the prefixes. The log lines are in order. bgpfcd had the table in four parts (`msg="route table" threads=4`), so each part's come together.
4. **graceful_restart.rs:312, :218, :818.** Each looks for a log line, `stale routes removed` with `why="restart timer"` or `why=end-of-rib`, and it is not there. What the routes did was
   right in all three: kept, and gone or back when they should. A guess, not tested: with the table in parts the line is lost if the part that writes it had no stale route.
   To try: `taskset -c 0 cargo test ...`, with which bgpfcd takes one part.
5. **bird_rip.rs:274, bird_radv.rs:112.** They compare with BIRD 3.4.1. BIRD 2.17.6 refuses the configuration of `bird_radv` (`syntax error, unexpected CF_SYM_UNDEFINED`), and in
   `bird_rip` its answers have the old form (`Type: RIP univ`, `RIP.metric: 6` for our `source: RIP`, `rip_metric: 6`). To be run with 3.4.1 as `bird` and `birdc`.
   Both parts of `bird_rip` together take about 14 minutes.
6. **igp.rs:515**, `assert_eq!(away, hooks)`: whether B's way went off A while bgpfcd was down is not what the test wants. Seen twice. Not looked into.
7. **blackhole.rs:117**: the kernel did not get, or did not keep, `blackhole VICTIM proto bgp`, or the other host was not reached. Seen once. Not looked into.

The other programs passed: `aspa authentication bfd bgpsec bird bird_config bird_ospf bmp confederation damping dynamic examples families frr gobgp graceful_shutdown isis
long_lived mrt multihop multipath netns orf ospf roles route_reflector route_refresh route_server routinator sidecar unnumbered`, and those without tests of their own.
In the programs with a failure the other tests passed.

## Quick checks done here

Numbers 3 to 54, every third one, and number 87: 19 commits, all PASS, no test failed even once.
