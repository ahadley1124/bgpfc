# Bidirectional Forwarding Detection (BFD)

BFD is a light hello protocol, separate from any routing protocol, that
detects a dead forwarding path between two systems in well under a second.
Routing protocols ask for a BFD session to a neighbor and tear down their
own adjacency (BGP session, OSPF neighbor, static next hop) when BFD reports
it down, instead of waiting for a hold timer of tens of seconds. Single-hop
sessions run on directly connected links; multihop sessions cover iBGP or
eBGP-multihop peers.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5880 | Bidirectional Forwarding Detection (BFD) | base protocol, async/demand/echo modes, authentication |
| RFC 5881 | BFD for IPv4 and IPv6 (Single Hop) | UDP 3784, TTL 255 |
| RFC 5882 | Generic Application of BFD | how client protocols react |
| RFC 5883 | BFD for Multihop Paths | UDP 4784 |
| RFC 9384 | A BGP Cease NOTIFICATION Subcode for BFD | Cease subcode 10 "BFD Down"; FRR and GoBGP send it |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol bfd`; clients: BGP, OSPF, static, RIP (RIP only in code); no echo mode |
| FRR 10.9-dev | yes | `bfdd`; clients: BGP, OSPF, OSPFv3, IS-IS, OpenFabric, PIM, RIP, static; echo, demand, auth, distributed data plane |
| GoBGP 4.11 | partial | built into `gobgpd`, BGP neighbors only; async mode only, no authentication |
| bgpfc | not planned | `docs/bgp-rfcs.md`: "No BFD"; a received Cease subcode 10 is logged as unrecognised |

## BIRD

`protocol bfd` owns all sessions. Sessions are created on request by client
protocols or explicitly with `neighbor IP [dev "IF"] [local IP] [multihop
switch]`. Per-session options come from the matching `interface` block or
the single `multihop` block: `interval`, `min rx interval`, `min tx
interval`, `idle tx interval`, `multiplier`, `passive`, and
`authentication none|simple|[meticulous] keyed md5|sha1` with `password`.
`accept [ipv4|ipv6] [direct|multihop]` splits sessions between instances.
Echo mode is not implemented. Clients: BGP `bfd on|graceful|{ options }`
(restart the session, or with `graceful` trigger graceful restart), OSPF
`bfd` per interface, and static `bfd` per next hop, where unlike the
advisory clients the route is announced only while BFD is up. RIP also
accepts `bfd` per interface (`proto/rip/config.Y`) but the user guide does
not document it. A BGP session brought down by BFD is closed with a plain
Cease, not the RFC 9384 subcode (`proto/bgp/bgp.c`). `show bfd sessions`
lists sessions. Sources: `bird doc/bird.sgml` (§ "BFD", § "BGP" ›
`bfd`, § "OSPF" › `bfd`, § "Static" › `bfd`), `bird proto/bfd/`,
`bird proto/bgp/bgp.c`.

```bird
protocol bfd {
	interface "eth*" {
		min rx interval 100 ms;
		min tx interval 100 ms;
		multiplier 3;
	};
	multihop {
		interval 300 ms;
		multiplier 5;
	};
}

protocol bgp transit {
	local as 65000;
	neighbor 203.0.113.1 as 64511;
	bfd graceful;
	ipv4 { import all; export none; };
}
```

## FRR

`bfdd` is a daemon of its own. Sessions are `peer` entries under `bfd`
(with `multihop`, `local-address`, `interface`, `vrf`), or are created by
client daemons; shared settings live in `profile` blocks. Options:
`detect-multiplier` (3), `receive-interval` and `transmit-interval` (300
ms), `echo-mode` with `echo receive-interval`/`echo transmit-interval`
(single hop only), `demand-mode`, `passive-mode`, `minimum-ttl`, `shutdown`,
and keychain-based authentication. `--dplaneaddr` moves packet I/O to an
external data plane ("distributed BFD"). BGP: `neighbor PEER bfd [profile
NAME]`, `bfd strict [hold-time N]` (no session until BFD is up), and `bfd
check-control-plane-failure` for graceful restart; a BFD down sends Cease
subcode BFD Down (RFC 9384, `bgp_bfd.c`). Other clients: OSPF, OSPFv3,
IS-IS, OpenFabric, PIM, RIP, and `ip route ... bfd` static routes, which are
installed only while BFD is up. Sources: `frr doc/user/bfd.rst`,
`frr bfdd/`, `frr bgpd/bgp_bfd.c`.

```frr
bfd
 profile fast
  receive-interval 100
  transmit-interval 100
  detect-multiplier 3
 exit
 peer 203.0.113.1
  profile fast
 exit
exit
!
router bgp 65000
 neighbor 203.0.113.1 remote-as 64511
 neighbor 203.0.113.1 bfd profile fast
```

## GoBGP

`gobgpd` has its own BFD implementation, scoped to BGP neighbors:
asynchronous control packets over UDP, single hop (3784, TTL 255 enforced)
or `multihop = true` (4784, minimum TTL derived from `ebgp-multihop`), Poll
Sequences for timer changes, and states Down/Init/Up/AdminDown. Echo mode,
demand mode and authentication are out of scope; packets with the A bit are
discarded. Configured per neighbor or peer group under `bfd.config`
(intervals in microseconds, defaults 1 s and multiplier 3). When an Up
session expires or the peer signals Down, GoBGP resets the BGP session with
Cease / BFD Down (RFC 9384). Changes through `UpdatePeer` apply at runtime;
state is visible only in JSON (`gobgp -j neighbor ADDR`). Sources:
`gobgp docs/sources/bfd.md`, `gobgp pkg/server/bfd_server.go`,
`gobgp pkg/server/bfd_peer.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "203.0.113.1"
    peer-as = 64511
  [neighbors.bfd.config]
    enabled = true
    desired-minimum-tx-interval = 300000
    required-minimum-receive = 300000
    detection-multiplier = 3
```

## bgpfc

Not planned. AGENTS.md does not mention BFD, and `docs/bgp-rfcs.md` marks
RFC 9384 `no` with "No BFD. A received Cease subcode 10 is logged as
unrecognised." Session liveness relies on the hold timer and the RFC 9687
send hold timer (COMPLIANCE.md "RFC 7607 / 9072 / 9687 / 9774").

## Differences that matter

- Architecture: FRR runs BFD in a separate daemon with many clients; BIRD in
  a `bfd` protocol inside the same process; GoBGP inside the BGP server for
  BGP only.
- Feature depth: only FRR has echo and demand mode; BIRD and FRR support
  authentication, GoBGP does not.
- BGP reaction: FRR and GoBGP send Cease subcode 10 (RFC 9384); BIRD sends
  a plain Cease or, with `bfd graceful`, starts graceful restart.
- Strictness: FRR's `bfd strict` keeps BGP down until BFD is up; BIRD's and
  GoBGP's BGP use BFD only as an advisory down signal. Static routes in BIRD
  and FRR are the exception: they depend on BFD being up.
- Units: GoBGP intervals are microseconds, FRR milliseconds, BIRD takes a
  time with unit (`100 ms`).
