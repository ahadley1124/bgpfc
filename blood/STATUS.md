# Status of the port

| Package | State | Rust tests | Blood tests | Missing |
|---|---|---|---|---|
| bgpfc.log | ported | 9 (+3 doctests) | 25 | nothing. The real `Syslog` is `bgpfc.sys.SystemSyslog`. The daemons are to call `bgpfc.sys.ignore_sigpipe`: a `File` target that is a FIFO whose reader has gone would kill them |
| bgpfc.crypto | ported | 12 | 15 | nothing. `bgpfc_crypto::p256` has no namespace of its own here |
| bgpfc.sys | more than half ported | 59 of 99 | 76 | process, netns, inherit, alloc, raw, link, link_udp, icmp6, fetch. TCP-AO was not tried on a kernel that has it: its three tests pass without doing anything where the option is missing, as in Rust |
| bgpfc.wire | ported | 272 | 296 | profiling hooks. Scope names of link-local addresses are kept by the service `ScopeNames`, as there are no mutable globals. Decoding an UPDATE takes 1.5 to 1.7 times as long as in the Rust |
| bgpfc.control | ported | 11 (+1 doctest) | 28 | nothing. It does no I/O itself: readers take a block that reads more |
| bgpfc.policy | ported for our own language | 25 of 56 | 39 | RPKI, own routes, dynamic neighbors, and the filters of BIRD's files. Groups in an AS-path expression may be nested 200 deep, which the Rust does not limit |
| bgpfc.rib | first stage ported: eBGP and iBGP, IPv4 and IPv6 unicast, policies, next hops resolved in the kernel's table, prefix limits, slow peers | about 205 of 586 | 225 | Next hops resolve against the kernel's table (holds, `igp-cost`, `resolve-via-default`), and third-party next hops and `next-hop-self` are as in `third_party.rs`, but for routes of our own and link-local next hops from neighbors on sessions over global addresses. Pacing (MRAI), graceful restart, ADD-PATH, validation, damping, multipath, labels, VPNs, aggregates, own routes, reflection of routes, roles, several RIB threads, groups of peers. A look-up in the tables takes twice the time of the Rust's. The pool takes less memory, but keeps a chunk of 64 KiB as long as one set is in it |
| bgpfc.fsm | ported | 67 | 68 | nothing |
| bgpfc.config | first stage ported: sessions, policies, IPv4 and IPv6 unicast | about 37 of 121 | 65 | what the first stage does not have is refused with an error at its place: RPKI, MRT, BMP, add-path, graceful restart, roles, reflection, own routes, VRFs, HTTP, files in the language of BIRD and more (`blood/config/unsupported_tests.blood`) |
| bgpfc.bgpfcd | first stage ported: sessions, BFD, next hops, one RIB thread, the FIB in dry-run and install mode, the control socket with `show` (`show fib` included), `reload` and `clear`, signals | about 90 of 418 | 131 | `--netns`, HTTP and JSON, BIRD's commands, pacing, graceful restart, TCP MD5 and TCP-AO, link-local and dynamic neighbors, ORF, groups of peers, and what the other packages lack. **A trap ends the daemon**, where the Rust resets the one session whose thread panicked. Lines go to stderr alone, not to files or syslog. It starts itself again with `BLOOD_RT_NOCACHE=1`, for the Blood runtime 0.0.26 does not use memory again that another thread freed |
| bgpfc.bfd | ported and joined to the daemon | 35 | 40 | not tried against another program: authentication, several hops, IPv6 |
| bgpfc.fib | ported for routes: rtnetlink, the copy of the kernel's table and following it, reconciling and installing | 71 of 84 | 73 | flow specifications as nftables rules, MPLS, encapsulation, VRFs, watching interfaces for the IGPs. The daemon follows the kernel's table with it and installs through it; graceful restart keeps no routes |

## Six hours with BIRD

On 2026-12-30 the daemon of commit 722c5fb (`--release --lto full`) ran for six hours beside BIRD
2.20.1 and BIRD 3.4.1, which announced it peers of the Fortaleza table of RouteViews
(`rib.20261230.0200`): 1,371,376 and 1,384,531 routes, IPv4 and IPv6. One round of about five
minutes: a BIRD killed and started again, a link cut without a word and joined again, the import
and the export policy changed and changed back, 10,000 routes flapping, 100,000 withdrawn and
announced again. A cold start every twelfth round. The FIB was in dry-run mode, and as the machine
has no IPv6 the IPv6 routes were held and not passed on.

68 rounds, 346 checks of the routes, no failure, no crash, and no session lost that the test had
not ended. What both BIRDs got for IPv4 was the same as from the Rust, attributes included, in
every round.

The Rust (1.2.1) then ran four rounds with the same file, `threads 1` in both. Medians, in seconds
until both BIRDs had the right routes:

| | Rust | Blood |
|---|---|---|
| cold start | 5.9 (once) | 8.8 |
| a BIRD killed | 1.5 | 1.7 |
| it comes back | 5.5 | 5.9 |
| link cut, BFD at 100 ms, three lost | 1.9 | 2.1 |
| link back | 5.4 | 5.4 |
| import policy changed | 3.4 | 3.5 |
| and back | 6.6 | 6.9 |
| export policy changed | 1.5 | 1.3 |
| and back | 1.6 | 1.6 |
| flapping | 6.2 | 7.0 |
| 100,000 withdrawn | 3.6 | 3.8 |
| announced again | 3.8 | 3.9 |
| resident at the end of a round | 150 MiB | 139 MiB |
| most resident | 167 MiB | 165 MiB |
| processor time a round | 64 s | 86 s |

Within the life of one daemon the memory at the end of a round moved up and down by up to 12 MiB,
with no steady rise. Listing all routes for the checks is a good part of the processor time, and is
slower than in the Rust.
