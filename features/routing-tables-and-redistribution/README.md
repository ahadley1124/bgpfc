# Routing tables and redistribution

Routers often keep more than one routing table (per customer, per policy
domain, per kernel table) and move routes between tables and between
protocols: OSPF routes into BGP, static routes into OSPF, a subset of one
table into another. Redistribution is where most route leaks happen, so the
filtering available at each hop matters as much as the mechanism.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §3.2 | A Border Gateway Protocol 4 (BGP-4) | Adj-RIB-In / Loc-RIB / Adj-RIB-Out and the separate Routing Table |
| RFC 4271 §9.4 | A Border Gateway Protocol 4 (BGP-4) | originating BGP routes from other sources |
| — | no RFC for multiple tables or redistribution; implementation feature | Linux tables: `ip-rule(8)`, `rtnetlink(7)` `RTA_TABLE` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | any number of typed tables; protocols attach through channels with import/export filters; `protocol pipe` links tables |
| FRR 10.9-dev | yes | per-VRF RIB in `zebra`; `redistribute` per daemon; `ip import-table`; `redistribute table`/`table-direct` |
| GoBGP 4.11 | partial | global RIB, per-route-server-client local RIBs, VRF RIBs; redistribution only from zebra into the global RIB |
| bgpfc | not planned | one Loc-RIB per family, one kernel table (`fib { table }`); no redistribution |

## BIRD

BIRD's design is built on tables. Each table holds one net type (`ipv4`,
`ipv6`, `vpn4`, `flow4`, `roa4`, `eth`, `mpls`, ...); `master4` and
`master6` exist by default. A protocol connects to a table through a
channel, and every channel has an `import` and an `export` filter, so
"redistribution" is just exporting from the table into another protocol's
channel, filtered by `source`, `proto` or any attribute. Selection between
sources is by `preference` (per channel). Table options include `sorted`,
`trie`, `gc threshold`/`gc period`. `protocol pipe` copies routes between
two tables of the same type (export: primary → `peer table`; import: the
other way), keeping their source and attributes; `max generation` (default
16) stops loops. A Kernel protocol per table maps BIRD tables to kernel
tables; the `ip rule` that selects the kernel table is outside BIRD.
Sources: `bird doc/bird.sgml` (§ "Routing tables", "Protocols and channels",
"Routing table options", "Channel options", "Pipe").

```bird
ipv4 table cust;

protocol kernel kcust {
	kernel table 100;
	ipv4 { table cust; export all; };
}

protocol pipe {
	table master4;
	peer table cust;
	export where net ~ [ 10.0.0.0/8+ ];	# master4 -> cust
	import none;
}

protocol ospf v2 {
	ipv4 { export where source = RTS_STATIC; };	# redistribute static
	area 0 { interface "eth0"; };
}
```

## FRR

`zebra` holds one RIB per VRF (and per kernel table id), selected by
administrative distance. Each protocol daemon pulls routes from zebra with
`redistribute <connected|static|kernel|ospf|isis|...> [metric] [route-map]`
under its own configuration; bgpd also has `network` statements. Other
kernel tables are reached in three ways: `ip import-table (1-252) [mrib]
[distance] [route-map]` copies a kernel table into the main RIB (shown as
`T[id]`), `redistribute table ID` then takes those into a daemon, and
`redistribute table-direct ID` imports a table straight into BGP without
passing the main RIB. `ip protocol PROTO route-map` filters what zebra
installs. Sources: `frr doc/user/zebra.rst` (§ "zebra Table Import",
"Administrative Distance", "zebra Route Filtering"), `frr doc/user/bgp.rst`
(§ "Redistribution").

```frr
ip import-table 100 distance 210
!
route-map T100 permit 10
 match ip address prefix-list CUSTOMERS
!
router bgp 64512
 address-family ipv4 unicast
  redistribute static route-map STATIC-OUT
  redistribute table-direct 100 route-map T100
 exit-address-family
!
router ospf
 redistribute bgp metric 100 route-map BGP-TO-OSPF
```

## GoBGP

GoBGP keeps a global RIB (Loc-RIB per address family), a separate local RIB
per route-server client (`route-server-client = true`; shown with `gobgp
neighbor ADDR local`), and VRF RIBs that import and export VPN routes by
route target. There is no second IP table and no protocol to copy routes
between tables. "Redistribution" is limited to zebra: the route types in
`redistribute-route-type-list` (for example `connect`, `static`, `kernel`)
are requested from zebra in the default VRF and appear as paths in the global
RIB, subject to export policy. Sources: `gobgp docs/sources/zebra.md`,
`gobgp docs/sources/route-server.md`, `gobgp
docs/sources/cli-command-syntax.md` (§ "Show Rib"), `gobgp
pkg/server/zclient.go`.

```toml
[global.config]
  as = 64512
  router-id = "192.0.2.1"

[zebra.config]
  enabled = true
  url = "unix:/var/run/frr/zserv.api"
  version = 6
  redistribute-route-type-list = ["connect", "static"]
```

## bgpfc

Not planned. bgpfc has one Loc-RIB per family (`bgpfc-rib`) and writes it to
one kernel table chosen with `fib { table main|local|default|N; }`
(`docs/config.md`). Import and export policies filter between neighbors and
that RIB, but there is no second table, no pipe and no redistribution from
other sources (AGENTS.md §9 does not list them).

## Differences that matter

- BIRD redistributes by filters on channels between tables; FRR by
  `redistribute` commands that pull from zebra's RIB; GoBGP only by asking
  zebra.
- Cross-protocol preference: BIRD uses `preference` (direct 240, static 200,
  OSPF 150, BGP 100; `bird nest/route.h`), higher wins, and leaves ties
  between different protocols undefined; FRR uses
  administrative distance (eBGP 20, OSPF 110, iBGP 200).
- Kernel tables: BIRD maps one BIRD table to one kernel table per Kernel
  protocol; FRR imports kernel tables into its main RIB (`import-table`) or
  directly into BGP (`table-direct`); bgpfc writes one table.
- BIRD's pipe keeps the route's original source and attributes; FRR
  redistribution creates a new route owned by the receiving daemon.
