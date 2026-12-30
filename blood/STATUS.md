# Status of the port

| Package | State | Rust tests | Blood tests | Missing |
|---|---|---|---|---|
| bgpfc.log | ported | 9 (+3 doctests) | 25 | nothing. The real `Syslog` is `bgpfc.sys.SystemSyslog`. The daemons are to call `bgpfc.sys.ignore_sigpipe`: a `File` target that is a FIFO whose reader has gone would kill them |
| bgpfc.crypto | ported | 12 | 15 | nothing. `bgpfc_crypto::p256` has no namespace of its own here |
| bgpfc.sys | first half ported | 55 of 99 | 63 | process, netns, inherit, alloc, raw, udp, link, link_udp, icmp6, fetch. TCP-AO was not tried on a kernel that has it: its three tests pass without doing anything where the option is missing, as in Rust |
