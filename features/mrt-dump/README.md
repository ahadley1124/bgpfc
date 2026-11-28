# MRT dumps

MRT is the binary file format route collectors (RouteViews, RIPE RIS) and
routers use to record BGP data. There are two kinds of dump: table dumps
(`TABLE_DUMP_V2`), a snapshot of a RIB at one moment, and update dumps
(`BGP4MP`), a log of every received message and session state change.
Operators use them for post-mortems, offline analysis with bgpdump or
bgpkit, replaying a real table into a lab router, and long-term archives.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 6396 | Multi-Threaded Routing Toolkit (MRT) Routing Information Export Format | `TABLE_DUMP_V2` (§4.3), `BGP4MP` / `BGP4MP_ET` (§4.4, §3) |
| RFC 8050 | MRT Routing Information Export Format with BGP Additional Path Extensions | `*_ADDPATH` subtypes that keep the path ID |
| RFC 6397 | MRT BGP Routing Information Export Format with Geo-Location Extensions | not used by any of the three |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol mrt` periodic table dumps, `mrt dump table` CLI, `mrtdump` message/state logging; RFC 8050 |
| FRR 10.9-dev | yes | `dump bgp all|updates|routes-mrt` (with `-et` variants); add-path subtypes |
| GoBGP 4.11 | yes | `[[mrt-dump]]` `updates` or `table`; `gobgp mrt inject` reads dumps; add-path subtypes |
| bgpfc | not planned | daemon has no MRT export; `bgpfc-bench` reads `TABLE_DUMP_V2` for load tests (`docs/bgp-rfcs.md`) |

## BIRD

Table dumps come from `protocol mrt` (no channels): `table` (a name or a
pattern, default the master table), `filter`/`where`, `filename` with
strftime sequences and `%N` for the table name, and `period` in seconds;
both `filename` and `period` are mandatory. Routes received with ADD_PATH
go into RFC 8050 records; `always add path` puts every route in ADD_PATH
records so the order (and so the best route) is kept. `mrt dump table NAME
to "FILE"` makes a one-off dump from `birdc`. Update dumps are separate:
the global `mrtdump "FILE"` and per-protocol `mrtdump states|messages`
record BGP state changes and received messages (only BGP supports it).
Sources: `bird doc/bird.sgml` (§ "MRT", § "Global options" › `mrtdump`,
§ "Protocol options" › `mrtdump`, § "Remote control" › `mrt dump table`),
`bird proto/mrt/mrt.c`.

```bird
mrtdump "/var/log/bird/updates.mrt";

protocol mrt rib_dumps {
	table "master*";
	where source = RTS_BGP;
	filename "/var/log/bird/%N_%F_%T.mrt";
	period 300;
}

protocol bgp transit {
	local as 65000;
	neighbor 203.0.113.1 as 64511;
	mrtdump { states, messages };
	ipv4 { import all; export none; };
}
```

## FRR

All dumps are `bgpd` configuration commands. `dump bgp all PATH
[INTERVAL]` records every received packet and every state change, `dump bgp updates PATH
[INTERVAL]` only UPDATEs, and the `all-et` / `updates-et` forms use the
`BGP4MP_ET` header with microseconds. `dump bgp routes-mrt PATH [INTERVAL]`
writes a `TABLE_DUMP_V2` snapshot of the whole table ("heavy"), every
INTERVAL if given (seconds, or `HHhMMmSSs`). PATH takes strftime
sequences, and a new file is started each interval. `bgp_dump.c` writes the
RFC 8050 subtypes (`RIB_*_ADDPATH`, `BGP4MP_MESSAGE*_ADDPATH`) for peers
with add-path receive. Sources: `frr doc/user/bgp.rst` (§ "Dumping Messages
and Routing Tables"), `frr doc/user/packet-dumps.rst`,
`frr bgpd/bgp_dump.c`.

```frr
dump bgp updates-et /var/log/frr/updates.%Y%m%d.%H%M 900
dump bgp routes-mrt /var/log/frr/rib.%Y%m%d.%H%M 7200
```

## GoBGP

`[[mrt-dump]]` entries take `dump-type = "updates"` (BGP4MP records of
received UPDATEs, with `rotation-interval` seconds and a Go time layout in
`file-name`) or `"table"` (`TABLE_DUMP_V2` every `dump-interval` seconds,
of the global RIB or, with `table-name`, of a route-server client's RIB).
Table dumps use the `*_ADDPATH` subtypes for peers with add-path receive;
update dumps use `MESSAGE_AS4_ADDPATH` / `MESSAGE_ADDPATH` likewise. The
other direction is `gobgp mrt inject global FILE [COUNT]` (flags
`--only-best`, `--nexthop`, `--peer-asn`, `--no-ipv4`, `--no-ipv6`), which
loads a table dump into the global RIB, and `tools/mrt-updates` turns a RIB
dump into BGP4MP update records for benchmarks. Runtime: gRPC
`EnableMrt`/`DisableMrt`. Sources: `gobgp docs/sources/mrt.md`,
`gobgp pkg/server/mrt.go`, `gobgp cmd/gobgp/mrt.go`,
`gobgp tools/mrt-updates/main.go`.

```toml
[[mrt-dump]]
  [mrt-dump.config]
    dump-type = "updates"
    file-name = "/var/log/gobgp/updates.20060102.1504.dump"
    rotation-interval = 900

[[mrt-dump]]
  [mrt-dump.config]
    dump-type = "table"
    file-name = "/var/log/gobgp/rib.20060102.1504.dump"
    dump-interval = 7200
```

## bgpfc

Not planned for the daemon: `docs/bgp-rfcs.md` says "the daemon has no MRT
export". The dev-only crate `bgpfc-bench` has a reader
(`crates/bgpfc-bench/src/mrt.rs`) for uncompressed `TABLE_DUMP_V2` files
(`PEER_INDEX_TABLE`, `RIB_IPV4_UNICAST`, `RIB_IPV6_UNICAST`; RFC 6396 §2,
§4.3), which `bgp_loadgen --mrt FILE --mrt-peer N` replays into bgpfcd for
benchmarks (`docs/PROFILING.md`, "A real table from MRT"). It never ships
in the daemon (AGENTS.md §2).

## Differences that matter

- Table dumps: all three can dump periodically; only BIRD has an on-demand
  CLI dump (`mrt dump table`), and only BIRD filters what is dumped.
- Update dumps: FRR (`all`) and BIRD (`mrtdump { states, messages }`)
  record received messages and state changes; FRR `updates` and GoBGP
  record received UPDATEs only. None records what it sent.
- Timestamps: only FRR offers `BGP4MP_ET` microsecond timestamps.
- Reading MRT: GoBGP can inject a dump into its RIB; BIRD and FRR only
  write. bgpfc only reads, and only in test tooling.
- Add-path: all three write RFC 8050 records for add-path peers; BIRD's
  `always add path` keeps route order, the others do not document it.
