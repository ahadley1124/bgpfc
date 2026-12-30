# Status of the port

| Package | State | Rust tests | Blood tests | Missing |
|---|---|---|---|---|
| bgpfc.log | ported | 9 (+3 doctests) | 25 | nothing. The real `Syslog` is `bgpfc.sys.SystemSyslog`. The daemons are to call `bgpfc.sys.ignore_sigpipe`: a `File` target that is a FIFO whose reader has gone would kill them |
| bgpfc.crypto | ported | 12 | 15 | nothing. `bgpfc_crypto::p256` has no namespace of its own here |
| bgpfc.sys | more than half ported | 59 of 99 | 70 | process, netns, inherit, alloc, raw, link, link_udp, icmp6, fetch. TCP-AO was not tried on a kernel that has it: its three tests pass without doing anything where the option is missing, as in Rust |
| bgpfc.wire | ported | 272 | 296 | profiling hooks. Scope names of link-local addresses are kept by the service `ScopeNames`, as there are no mutable globals. Decoding an UPDATE takes 1.5 to 1.7 times as long as in the Rust |
| bgpfc.control | ported | 11 (+1 doctest) | 28 | nothing. It does no I/O itself: readers take a block that reads more |
| bgpfc.policy | ported for our own language | 25 of 56 | 39 | RPKI, own routes, dynamic neighbors, and the filters of BIRD's files. Groups in an AS-path expression may be nested 200 deep, which the Rust does not limit |
| bgpfc.rib | first stage ported: eBGP and iBGP, IPv4 and IPv6 unicast, policies, prefix limits, slow peers | about 170 of 586 | 169 | Next hops resolve against the kernel's table (holds, `igp-cost`, `resolve-via-default`); third-party IPv6 next hops (`third_party.rs`) are not ported. Pacing (MRAI), graceful restart, ADD-PATH, validation, damping, multipath, labels, VPNs, aggregates, own routes, reflection of routes, roles, several RIB threads, groups of peers. A look-up in the tables takes twice the time of the Rust's. The pool takes less memory, but keeps a chunk of 64 KiB as long as one set is in it |
| bgpfc.fsm | ported | 67 | 68 | nothing |
| bgpfc.config | first stage ported: sessions, policies, IPv4 and IPv6 unicast | about 35 of 121 | 60 | what the first stage does not have is refused with an error at its place: RPKI, MRT, BMP, BFD, add-path, graceful restart, roles, reflection, own routes, VRFs, `fib mode install`, HTTP, files in the language of BIRD and more (`blood/config/unsupported_tests.blood`) |
| bgpfc.bgpfcd | first stage ported: sessions, one RIB thread, the FIB in dry-run mode, the control socket with `show`, `reload` and `clear`, signals | about 75 of 418 | 90 | `fib mode install`, `--netns`, HTTP and JSON, BIRD's commands, pacing, graceful restart, TCP MD5 and TCP-AO, link-local and dynamic neighbors, ORF, BFD, groups of peers, and what the other packages lack. **A trap ends the daemon**, where the Rust resets the one session whose thread panicked. Lines go to stderr alone, not to files or syslog |
| bgpfc.bfd | ported | 35 | 40 | it is not joined to the daemon yet |
| bgpfc.fib | ported for routes: rtnetlink, the copy of the kernel's table and following it, reconciling and installing | 71 of 84 | 73 | flow specifications as nftables rules, MPLS, encapsulation, VRFs, watching interfaces for the IGPs. The daemon follows the kernel's table with it, and installs nothing yet |
