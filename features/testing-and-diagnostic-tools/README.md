# Testing and diagnostic tools

Tools that ship with a routing daemon to test it or to see what it is
doing below the level of `show` commands: route generators that load a
large table, MRT replay, packet and state dumps, internal structure dumps,
and the projects' own test harnesses. Operators use them for capacity
tests and troubleshooting; developers use them for regression testing.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 6396 | MRT Routing Information Export Format | format of most packet/table dumps and replay inputs (see `mrt-dump`) |
| (none) | | the tools themselves are project-specific |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | `debug ... packets`, `mrtdump`, `birdc dump ...`, `show memory`, `eval`; the 2.x "Perf" protocol is not in 3.4.0 |
| FRR 10.9-dev | yes | `sharpd` route generator, `dump bgp`, per-peer `debug`, `show ... json`, topotests |
| GoBGP 4.11 | yes | `gobgp mrt inject`, `gobgp monitor`, `tools/mrt-updates`, pprof, scenario tests |
| bgpfc | partial | dev-only `bgpfc-bench` (`bgp_loadgen`, `bgp_bench`, MRT reader), `bgpfc-prof`, fuzz targets, interop harness; no packet dump in the daemon |

## BIRD

Diagnostics are CLI commands and log classes: `debug NAME { states,
routes, filters, events, packets }` traces one protocol, the global
`mrtdump` file with per-protocol `mrtdump { states, messages }` records BGP
messages in MRT, `dump resources|sockets|events|interfaces|neighbors|
attributes|routes|protocols "FILE"` writes internal structures (SIGUSR1
dumps all of them to `bird.dump`), `show memory` and `show status` report
usage, `eval EXPR` tests filter expressions, and `debug latency` /
`watchdog warning` report scheduler stalls. BIRD 2.0.3's NEWS lists "Perf:
Protocol to measure BIRD performance internally", but BIRD 3.4.0 has no
`proto/perf` and documents none; only the route source constant `RTS_PERF`
remains (`lib/route.h`). Developers have unit tests in `test/` (birdtest)
and `*_test.c` files. Sources: `bird doc/bird.sgml` (§ "Remote control" ›
`dump`, `debug`, `eval`; § "Global options" › `mrtdump`, `debug latency`),
`bird NEWS`, `bird lib/route.h`.

```
$ birdc debug transit all
$ birdc dump routes "/tmp/bird-routes.dump"
$ birdc show memory
```

## FRR

`sharpd` ("Super Happy Advanced Routing Process") is a test daemon:
`sharp install routes A.B.C.D nexthop X (1-1000000) [repeat N]` pushes up to
a million /32s into zebra and the kernel and times it (`sharp data route`),
and further commands install labels, LSPs, SRv6 routes, watch next hops
and neighbors, and exchange opaque messages. Routes are `ZEBRA_ROUTE_SHARP`
and can be redistributed into BGP. For BGP: `dump bgp all|updates|routes-mrt`
(MRT), `debug bgp updates in|out PEER`, `debug bgp neighbor-events`, and
`json` on show commands. The test suite has unit tests and several hundred
topotest suites (`tests/topotests`) that run whole topologies in namespaces.
Sources: `frr doc/user/sharp.rst`, `frr doc/user/bgp.rst` (§ "Debugging",
§ "Dumping Messages and Routing Tables"), `frr tests/topotests/`.

```frr
! enable mode (sharpd running): install 100000 /32s through zebra
sharp install routes 10.0.0.0 nexthop 192.0.2.1 100000
!
! configuration: announce them over BGP
router bgp 65000
 address-family ipv4 unicast
  redistribute sharp
 exit-address-family
```

## GoBGP

`gobgp mrt inject global FILE [COUNT]` loads a `TABLE_DUMP_V2` file into
the global RIB (`--only-best`, `--nexthop`, `--peer-asn`, `--no-ipv4`,
`--no-ipv6`), a quick way to give a lab GoBGP a real Internet table to send.
`gobgp monitor global rib` and `gobgp monitor neighbor` stream changes;
`gobgp -j` prints full objects. `gobgpd` serves Go's pprof profiler and
Prometheus metrics on `--pprof-host` (default `localhost:6060`), and MRT
update dumps record received UPDATEs. `tools/mrt-updates` converts a RIB
dump into BGP4MP update records for the UPDATE-packing benchmarks. The
repository has Go unit tests and container-based scenario tests
(`test/scenario_test`). Sources: `gobgp docs/sources/mrt.md`,
`gobgp docs/sources/cli-command-syntax.md` (§ "monitor", § "mrt"),
`gobgp cmd/gobgp/mrt.go`, `gobgp tools/mrt-updates/main.go`,
`gobgp docs/sources/metrics.md`.

```
$ gobgp mrt inject global --only-best --nexthop 192.0.2.1 rib.20261001.0000 500000
$ gobgp monitor neighbor 203.0.113.1
$ go tool pprof http://localhost:6060/debug/pprof/heap
```

## bgpfc

Partial. The daemon itself has no packet or MRT dump; `log { level trace;
}` logs FSM events and one line per announced or withdrawn prefix, and
`bgpfcctl show ...` covers state. The tooling is dev-only and never linked
by bgpfcd (AGENTS.md §2): `bgpfc-bench` provides `bgp_loadgen` (a BGP
speaker that sends a synthetic 1M-prefix table or replays one peer of a
`TABLE_DUMP_V2` file, with `load`, `churn`, `withdraw-all` and `flap`
scenarios) and `bgp_bench` (time and memory history in
`bench/results.csv`); profiling builds add `bgpfc-prof` counters,
histograms and the `bgpfcctl stats` report (`docs/PROFILING.md`). Testing:
criterion benches, proptest, `cargo-fuzz` targets for every decoder
(`fuzz/fuzz_targets/`), Miri, and `interop/`, which drives BIRD, FRR, GoBGP,
StayRTR and Routinator in network namespaces (AGENTS.md §5).

```
$ ./target/profiling/bgp_loadgen --connect 127.0.0.1:11179 --scenario churn --rate 1000 --duration 10
$ ./target/profiling/bgp_loadgen --connect 127.0.0.1:11179 --mrt rib.20261001.0000 --mrt-peer 39
$ ./target/profiling/bgpfcctl -s /tmp/bgpfc-bench.sock stats
```

## Differences that matter

- Load generation: FRR's `sharpd` injects into zebra (FIB and
  redistribution); GoBGP injects MRT tables into its own RIB; bgpfc's
  `bgp_loadgen` is a separate BGP speaker that tests the daemon over a real
  session; BIRD 3.4 has none built in.
- Packet capture: BIRD and FRR write received BGP messages as MRT, GoBGP
  received UPDATEs; bgpfc has no message dump, so use `tcpdump` on port 179.
- Profiling: GoBGP exposes pprof at runtime; bgpfc needs a `profiling`
  build; BIRD and FRR rely on external profilers.
- Large-scale test suites: FRR's topotests and bgpfc's `interop/` run real
  topologies in namespaces; bgpfc's also run against the other two daemons.
