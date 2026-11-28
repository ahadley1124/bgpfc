# BGP Monitoring Protocol (BMP)

BMP streams a router's BGP view to a collector (OpenBMP, pmacct, GoBMP and
similar) over a TCP session the router opens or accepts. The collector gets
peer up/down events, the routes each peer sent before and after import
policy (Adj-RIB-In), optionally the routes sent to each peer (Adj-RIB-Out)
or the router's own best routes (Loc-RIB), periodic statistics counters,
and optionally verbatim copies of received messages ("route mirroring").
Operators use it for looking glasses, route analytics and leak detection
without polling the router.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7854 | BGP Monitoring Protocol (BMP) | version 3; Adj-RIB-In pre/post policy, stats, peer up/down, mirroring |
| RFC 8671 | Support for Adj-RIB-Out in the BGP Monitoring Protocol (BMP) | none of the three implements it |
| RFC 9069 | Support for Local RIB in the BGP Monitoring Protocol (BMP) | Loc-RIB instance peer type; FRR and GoBGP |
| RFC 9972 | Advanced BGP Monitoring Protocol (BMP) Statistics Types | per `docs/bgp-rfcs.md`; not cited by any of the three |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | `protocol bmp`, "preliminary"; pre/post-policy Adj-RIB-In and peer state only; no stats, no mirroring |
| FRR 10.9-dev | yes | `bgpd -M bmp`; pre/post-policy, Loc-RIB, stats, mirroring, active and passive sessions |
| GoBGP 4.11 | yes | `[[bmp-servers]]`; pre/post-policy, local-rib, stats, mirroring |
| bgpfc | not planned | `docs/bgp-rfcs.md` marks 7854, 8671, 9069 as `no` |

## BIRD

`protocol bmp` connects to one station (`station address ip ... port ...`)
and monitors every BGP protocol automatically. `monitoring rib in
pre_policy` reports what is in each BGP channel's import table (so the
channel needs `import table on`), `monitoring rib in post_policy` what the
import filter accepted. `tx buffer limit` (MB, default 1024) bounds the
queue before the session is declared stuck and restarted. The user guide
calls it a preliminary release with a limited feature set and its
configuration section "incomplete"; `proto/bmp/bmp.c` cites only RFC 7854
and lists missing pieces (peer distinguisher, RD instance peers, some
peer-down reasons). Statistics Report and Route Mirroring exist only as
message-type constants. Sources: `bird doc/bird.sgml` (§ "BMP"),
`bird proto/bmp/bmp.c`, `bird proto/bmp/config.Y`.

```bird
protocol bmp collector {
	station address ip 198.51.100.10 port 1790;
	monitoring rib in pre_policy;
	monitoring rib in post_policy;
	tx buffer limit 64;
}

protocol bgp transit {
	local as 65000;
	neighbor 203.0.113.1 as 64511;
	ipv4 { import table on; import all; export none; };
}
```

## FRR

BMP is a loadable `bgpd` module (`-M bmp`), configured inside `router bgp`
as one or more `bmp targets` groups. A group can connect out (`bmp connect
HOST port N min-retry MS max-retry MS`) and listen (`bmp listener ADDR port
N`), filtered by access lists. `bmp monitor AFI SAFI
pre-policy|post-policy|loc-rib` selects the feed for IPv4/IPv6
unicast, multicast, EVPN and VPN; `loc-rib` is the RFC 9069 instance peer.
`bmp stats interval MS` sends statistics (codes 0, 2, 3, 4, 5, 7, 8, 11 and
the experimental 65531); `bmp mirror` copies raw messages, bounded by the
instance-wide `bmp mirror buffer-limit`. Pre-policy monitoring keeps an
Adj-RIB-In for covered peers by itself and refreshes it with route refresh
when enabled at runtime. Add-path sessions give unpredictable path choice;
Adj-RIB-Out (RFC 8671) is not implemented. Sources: `frr doc/user/bmp.rst`,
`frr bgpd/bgp_bmp.c`.

```frr
router bgp 65000
 bmp targets collectors
  bmp connect 198.51.100.10 port 1790 min-retry 1000 max-retry 30000
  bmp monitor ipv4 unicast pre-policy
  bmp monitor ipv4 unicast post-policy
  bmp monitor ipv6 unicast loc-rib
  bmp stats interval 60000
  bmp mirror
 exit
 bmp mirror buffer-limit 268435456
```

## GoBGP

Each `[[bmp-servers]]` entry is an outbound session.
`route-monitoring-policy` is `pre-policy` (default), `post-policy`,
`local-rib` (RFC 9069 Loc-RIB instance peer, which also covers routes GoBGP
originates or injects), `all`, or the obsolete `both`.
`statistics-timeout` (15–65535 s; 0, the default, sends none) enables Stats
Reports, which carry types 7 and 8 (Adj-RIB-In, Loc-RIB) and 11 and 12
filled from the received withdraw counters. `route-mirroring-enabled`
copies messages ("mainly for debugging"). `sys-name` / `sys-descr` set the
Initiation TLVs. Runtime: `gobgp bmp add|del`, gRPC `AddBmp`/`DeleteBmp`/
`ListBmp`. No Adj-RIB-Out monitoring: the 8671 stat types exist only as
constants in `pkg/packet/bmp`. Sources: `gobgp docs/sources/bmp.md`,
`gobgp pkg/server/bmp.go`, `gobgp pkg/packet/bmp/bmp.go`.

```toml
[[bmp-servers]]
  [bmp-servers.config]
    address = "198.51.100.10"
    port = 1790
    route-monitoring-policy = "all"
    statistics-timeout = 300
    sys-name = "edge1"
```

## bgpfc

Not planned. `docs/bgp-rfcs.md` lists RFC 7854, 8671, 9069 and 9972 as `no`
("outside what bgpfc is for"); nothing in COMPLIANCE.md, AGENTS.md or the
crates implements BMP. State is read through `bgpfcctl` and the HTTP/JSON
API (`docs/control.md`).

## Differences that matter

- Session direction: BIRD and GoBGP only connect out; FRR can also listen
  for collectors and accepts several targets per group.
- Coverage: only FRR and GoBGP send Loc-RIB (RFC 9069), statistics and route
  mirroring; BIRD sends neither stats nor mirroring.
- Pre-policy data: BIRD needs `import table on` on each monitored channel;
  FRR keeps the Adj-RIB-In itself; GoBGP always keeps it.
- Stats content differs: FRR sends codes 0, 2, 3, 4, 5, 7, 8 and 11 (plus
  experimental 65531); GoBGP sends 7, 8, 11 and 12, the last two filled
  from its received withdraw counters rather than treat-as-withdraw
  counts. Collectors that graph per-type counters see different sets.
- No Adj-RIB-Out (RFC 8671) anywhere, so what a router announced to a peer
  has to come from the peer's side or from MRT.
