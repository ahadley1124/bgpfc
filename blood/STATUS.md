# Status of the port

| Package | State | Rust tests | Blood tests | Missing |
|---|---|---|---|---|
| bgpfc.log | ported; syslog open until bgpfc.sys has the layer | 9 (+3 doctests) | 25 | no real layer for `bgpfc.log.Syslog` (socket, connect, send, close, getpid), which bgpfc.sys is to supply: until then `Log.Live` can be provided by tests only, and no line reaches /dev/log. The daemons must ignore SIGPIPE, or a `File` target that is a FIFO whose reader has gone kills them |
| bgpfc.crypto | ported | 12 | 15 | nothing. `bgpfc_crypto::p256` has no namespace of its own here |
