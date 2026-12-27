# 006: interop on number 86, `216eb68`: what fails, and why as far as known

First word, 00:10 UTC; the runner still repeats each failure by itself, and its whole result comes in `006-vm.md`.
44 programs, three at a time, with BIRD 2.17.6 and FRR 8.4.4. **On number 86 at least two failures are no chance.** All of them passed on this
machine on 2026-12-26 on 5487cd1, or on c9a9978 with FRR 8.4.4, but the first and the last.

| Test | By itself | What is known |
|---|---|---|
| `matrix::ipv6_routes_reach_frr_and_bird` | fails again | **The commits.** FRR is not sent `2001:db8:a::/48`, whose next hop, 2001:db8:9::2, is FRR's own address. FRR's session is up, and it has the other route. bgpfcd named itself before; since a next hop on a shared link is passed on in our own language too (number 67, `c979797`, by its subject), this route would have the neighbor itself as next hop and is kept back. BIRD keeps such a route back as well. So either the test has to expect that, or bgpfcd names itself in this case |
| `birdc::birdc_is_answered_as_by_bird` | not yet | **Most likely the test.** It wants 8 lines (`ours.len() == 8`, birdc.rs:155) and gets 11: `preference:`, `from:`, `source: BGP`, `bgp_origin:` ... and `Internal route handling values:`, which is how BIRD 3.4.1 answers (number 25, `6f02287`, by its subject) |
| `graceful_restart::bgpfcd_keeps_the_routes_of_a_bird_that_restarts_gracefully` | not yet | graceful_restart.rs:218: the log has no `stale routes removed` with `why=end-of-rib` that the test looks for. The rest of the restart went as it should: 5 routes kept, session back, both End-of-RIBs |
| `graceful_restart::bgpfcd_keeps_the_routes_of_an_frr_that_restarts`, `graceful_restart::the_restart_time_ends_the_wait_for_a_bird_that_does_not_return` | not yet | :818 and :312, not looked at |
| `rpki::a_roa_created_changed_and_deleted_moves_installed_routes_without_an_update` | not yet | rpki.rs:1460: the lines or the order of the routes moved are others than the test has |
| `igp::a_restart_loses_nothing_with_the_hooks` | running | igp.rs:515, not looked at |
| `bird_rip::the_same_rip_does_the_same`, and its RIPng twin | running | new tests, about 8 minutes for both |
| `vpn::labels_of_our_own_with_frr` | passes | chance |
| `vpn::a_vpn_over_srv6_with_frr` | fails again | failed on c9a9978 as well: no news |

The three of graceful restart and that of RPKI look at log lines. The table is in four parts here (`msg="route table" threads=4`); whether they pass with one
part is tried next.
