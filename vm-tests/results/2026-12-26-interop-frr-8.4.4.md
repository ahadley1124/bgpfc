# The 8 interop tests that need FRR 8.4.4 (2026-12-26)

[The baseline](2026-12-26-baseline-0c565f9.md) had 8 tests fail with FRR 10.3, the release of Debian 13. Run again on main at `c9a9978` with FRR
8.4.4 (Debian 12's package `8.4.4-1.1~deb12u2`), mounted over the installed one for these tests alone.

| Test | Outcome |
|---|---|
| `bfd::a_cut_path_ends_the_session_and_a_disabled_bfd_does_not` | passes |
| `unnumbered::routes_go_over_links_with_link_local_addresses_alone` | passes |
| `matrix::the_best_routes_are_those_of_frr_and_bird` | passes |
| `vpn::a_vpn_over_mpls_with_frr` | passes |
| `vpn::labels_of_our_own_with_frr` | passes |
| `vpn::prefix_sids_with_frr` | passes |
| `matrix::ipv6_routes_reach_frr_and_bird` | **passes, but not always**: 4 of 6 runs |
| `vpn::a_vpn_over_srv6_with_frr` | **fails**, 2 of 2 runs |

The other tests of these four files pass too, `vpn::ipv6_over_srv6` between two bgpfcd among them. So six of the eight had failed for FRR 10.3 alone.

**`ipv6_routes_reach_frr_and_bird`:** in the failure that was looked at, FRR's session had not come up in the 40 s that the test waits, and FRR had only its own
route. bgpfcd is passive there, so FRR has to connect. Likely, but not proven: FRR's first attempt came before bgpfcd listened, and its next one takes longer than
the test waits; other tests set `timers connect 2`. One failure was with other tests beside it, the other with nothing but an untimed trial.

**`a_vpn_over_srv6_with_frr`:** the last step fails, `works`: the ping from 198.51.100.1 to 203.0.113.1 (`interop/tests/vpn.rs:279`). All that comes before it holds: the
session, the routes on both sides with their SIDs, and in the kernels

- A, table 101: `203.0.113.0/24 encap seg6 mode encap segs 1 [ 2001:db8:2:2:100:: ]`, and `2001:db8:1:100:: encap seg6local action End.DT46 vrftable 101`
- B, table 101: `198.51.100.0/24 encap seg6 mode encap segs 1 [ 2001:db8:1:100:: ]`, and `2001:db8:2:2:100:: encap seg6local action End.DT4 vrftable 101`

Why no packet gets through is not known. The kernel here is Linux 6.12.122 (Debian), and the tests were written on another. No packets were captured; please say
if that would help.
