# Status of the port

| Package | State | Rust tests | Blood tests | Missing |
|---|---|---|---|---|
| bgpfc.log | ported | 9 (+3 doctests) | 25 | nothing. The real `Syslog` is `bgpfc.sys.SystemSyslog`. The daemons are to call `bgpfc.sys.ignore_sigpipe`: a `File` target that is a FIFO whose reader has gone would kill them |
| bgpfc.crypto | ported | 12 | 15 | nothing. `bgpfc_crypto::p256` has no namespace of its own here |
| bgpfc.sys | first half ported | 55 of 99 | 63 | process, netns, inherit, alloc, raw, udp, link, link_udp, icmp6, fetch. TCP-AO was not tried on a kernel that has it: its three tests pass without doing anything where the option is missing, as in Rust |
| bgpfc.wire | base ported: header, OPEN, capabilities, NOTIFICATION, ROUTE-REFRESH, AS paths, communities, prefixes, ORF, signed paths | 108 of 272 | 129 | UPDATE, path attributes and the families beside unicast. Scope names of link-local addresses are kept by the service `ScopeNames`, as there are no mutable globals |
| bgpfc.control | ported | 11 (+1 doctest) | 28 | nothing. It does no I/O itself: readers take a block that reads more |
| bgpfc.policy | AS-path expressions ported | 5 | 11 | everything else |
| bgpfc.rib | storage ported: tables, packed routes, lists | 24 of 586, 3 more in part | 28 | attributes, the pool, the decision process, export and everything after. A look-up takes twice the Rust's time, and an insert has 10 MB more in a table of 1.25 million, as the allocator rounds up |
