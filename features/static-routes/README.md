# Static routes

Static routes are routes an operator writes into the configuration instead of
learning them from a protocol: a default route to an upstream, a blackhole
("sink") route for an aggregate so traffic to unused space is dropped instead
of looping, or a route to a network with no routing protocol. Variants are
recursive next hops (resolved through another route), multipath routes, and
routes kept only while BFD confirms the next hop is alive. In a BGP-only
speaker the same need appears as "originate this prefix".

## Standards

| Document | Title | Notes |
|---|---|---|
| — | no RFC; implementation feature | |
| RFC 5880 / RFC 5881 | Bidirectional Forwarding Detection / BFD for IPv4 and IPv6 (single hop) | used for BFD-tracked static next hops |
| RFC 1812 §5.2.7.1 | Requirements for IP Version 4 Routers | ICMP Destination Unreachable, what `unreachable`/`reject` routes send |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol static`: via, recursive, blackhole/unreachable/prohibit, multipath, BFD, MPLS |
| FRR 10.9-dev | yes | `staticd`: `ip route` / `ipv6 route`, Null0/blackhole/reject, distance, VRF, BFD, SR-TE, SRv6 |
| GoBGP 4.11 | partial | no kernel static routes; prefixes are originated into the BGP RIB with `gobgp global rib add` or the gRPC API |
| bgpfc | not planned | no route origination or static routes; not on the AGENTS.md §9 roadmap |

## BIRD

A Static protocol instance has one channel (so IPv4 and IPv6 need two
instances) and announces its routes into the connected table, where they
compete by `preference` and `igp_metric`. Route kinds: `via` IP or interface
(with per-next-hop `weight`, `dev`, `onlink`, `bfd`, `mpls` label stack),
`recursive` (resolved in `igp table`, default the protocol's own table), and
`blackhole` / `unreachable` / `prohibit`. A route whose next hop is not a
neighbour, or whose interface is down (with `check link`), is withdrawn until
it is reachable again. With `bfd` the route is announced only while the BFD
session is up, which is stricter than other protocols' advisory use of BFD.
Per-route filter blocks set attributes (`bgp_community.add(...)`,
`ospf_metric1`, ...). The same protocol also builds ROA, ASPA, flowspec and
ethernet entries. Sources: `bird doc/bird.sgml` (§ "Static").

```bird
protocol static {
	ipv4;
	check link;
	route 0.0.0.0/0 via 198.51.100.130;
	route 10.0.0.0/8
		via 198.51.100.10 weight 2
		via 198.51.100.20 bfd;
	route 203.0.113.0/24 blackhole {
		bgp_large_community.add((64512, 1, 1));
	};
	route 192.0.2.0/24 recursive 198.51.100.1;
}
```

## FRR

`staticd` sends configured routes to `zebra` (protocol number 196,
`RTPROT_ZSTATIC`), which resolves the gateway recursively and installs the
route. Forms: gateway, interface, gateway + interface (`onlink`), and
`Null0`/`blackhole` (drop) or `reject` (ICMP unreachable). Options: `tag`,
distance (default 1; a higher one makes a floating route), `metric`,
`weight`, `table`, `nexthop-vrf`, `vrf`, MPLS `label`, IPv6 `from`
source prefix, SR-TE `color`, SRv6 `segments`. Repeating the statement with
another gateway builds a multipath route. `... bfd [multi-hop|source|profile]`
makes the route depend on a BFD session (`show bfd static route`). Sources:
`frr doc/user/static.rst`, `frr doc/user/bfd.rst` (§ "BFD Static Route
Monitoring Configuration").

```frr
ip route 0.0.0.0/0 198.51.100.130
ip route 10.0.0.0/8 198.51.100.10 weight 10
ip route 10.0.0.0/8 198.51.100.20 weight 100
ip route 10.0.0.0/8 Null0 255
ip route 192.0.2.0/24 198.51.100.1 bfd profile fast
ipv6 route 2001:db8::/32 reject
vrf red
 ip route 10.1.0.0/16 10.1.255.1
exit-vrf
```

## GoBGP

GoBGP has no static-route protocol and installs nothing in the kernel by
itself. Locally originated BGP routes are added at runtime with the CLI (or
the gRPC `AddPath` call), with attributes on the command line; they live
until deleted or the daemon restarts. With zebra integration, FRR static
routes can instead be redistributed into GoBGP
(`redistribute-route-type-list = ["static"]`). Sources:
`gobgp docs/sources/cli-command-syntax.md` (§ "global subcommand"),
`gobgp pkg/zebra/zapi.go`.

```shell
gobgp global rib add -a ipv4 203.0.113.0/24 origin igp community 65000:666
gobgp global rib add -a ipv6 2001:db8::/32 nexthop 2001:db8::1 med 10
gobgp global rib del -a ipv4 203.0.113.0/24
```

## bgpfc

Not planned. bgpfc has no `network`/`announce` statement and no static
routes: it only relays and installs routes learned from neighbors
(`docs/config.md` grammar; AGENTS.md §9 does not list origination).

## Differences that matter

- BIRD treats BFD on a static next hop as a hard condition; FRR does the same
  for `bfd` static routes; GoBGP's BFD (if used) is per BGP neighbor only.
- Drop routes: BIRD has three (`blackhole`, `unreachable`, `prohibit`); FRR
  has drop (`Null0`/`blackhole`) and `reject`, no `prohibit`.
- Floating statics: FRR uses distance; BIRD uses `preference`.
- Recursive resolution: FRR resolves gateways recursively by default (with
  `ip nht resolve-via-default` for the default route); BIRD only for
  `recursive` routes, through `igp table`.
- GoBGP "static" prefixes are runtime state from the CLI/API, not part of
  `gobgpd.conf`.
