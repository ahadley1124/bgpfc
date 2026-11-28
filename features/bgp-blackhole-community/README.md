# BLACKHOLE community

Remote-triggered blackholing: a network under attack announces a more
specific prefix (often a /32 or /128) to its upstream or IXP route server,
tagged with the well-known BLACKHOLE community (65535:666). The receiver, if
it has agreed to honour it, installs a discard route for that prefix and
keeps the announcement from spreading further. This drops attack traffic at
the edge of the provider instead of on the victim's link.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7999 | BLACKHOLE Community | informational; 0xFFFF029A (65535:666); receivers SHOULD add NO_EXPORT or NO_ADVERTISE |
| RFC 5635 | Remote Triggered Black Hole Filtering with Unicast Reverse Path Forwarding (uRPF) | background |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | no built-in handling; filters can set `dest = RTD_BLACKHOLE` |
| FRR 10.9-dev | partial | `bgpd` adds NO_EXPORT on receipt; discard route needs a route-map |
| GoBGP 4.11 | partial | knows the name `blackhole` only; matching and tagging by policy |
| bgpfc | not planned | `65535:666` can be matched and set in policy; no discard routes (docs/bgp-rfcs.md: `n/a`, operator practice) |

## BIRD

No BLACKHOLE constant or special handling exists in BIRD's BGP code. An
import filter turns a tagged route into a discard route by assigning
`dest = RTD_BLACKHOLE` (the route attribute `dest` can be changed only to
`RTD_BLACKHOLE`, `RTD_UNREACHABLE` or `RTD_PROHIBIT`), and can add NO_EXPORT
so it does not travel further. The kernel protocol then installs a blackhole
route. Sources: `bird doc/bird.sgml` (§ "Route attributes": `dest`;
§ "Data types": `clist`).

```bird
filter customer_in {
	if net.len = 32 && (65535, 666) ~ bgp_community then {
		bgp_community.add((65535, 65281));	# NO_EXPORT
		dest = RTD_BLACKHOLE;
		accept;
	}
	if net ~ CUSTOMER_PREFIXES then accept;
	reject;
}
```

## FRR

`bgpd` recognises the `blackhole` keyword. In `bgp_update`, a received route
with BLACKHOLE gets NO_EXPORT added (the code cites RFC 7999). The user guide
says NO_ADVERTISE is added; the code (`bgp_attr_add_no_export_community` in
`bgpd/bgp_route.c`) adds NO_EXPORT. Installing a discard route is left to
policy: the guide's example sets the next hop to an address routed to a
blackhole (`set ip next-hop ...`) in a route-map that matches the community.
Sources: `frr doc/user/bgp.rst` (§ "Communities Attribute": `blackhole`;
§ "Miscellaneous Configuration Examples"), `frr bgpd/bgp_route.c`.

```frr
ip route 192.0.2.66/32 Null0
!
bgp community-list standard BLACKHOLE permit blackhole
!
route-map CUSTOMER-IN permit 10
 match community BLACKHOLE
 set ip next-hop 192.0.2.66
 set community no-export additive
route-map CUSTOMER-IN permit 20
```

## GoBGP

`blackhole` is in `WellKnownCommunityNameMap` and can be used in community
sets and actions; nothing in `pkg/server` acts on it. Matching and adding
NO_EXPORT or a next hop is ordinary policy; installing a discard route
depends on the FIB integration (zebra) and is not documented. Sources:
`gobgp pkg/packet/bgp/bgp.go`, `gobgp docs/sources/policy.md`.

```toml
[[defined-sets.bgp-defined-sets.community-sets]]
  community-set-name = "rtbh"
  community-list = ["blackhole"]

[[policy-definitions]]
  name = "rtbh-in"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.bgp-conditions.match-community-set]
      community-set = "rtbh"
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"
    [policy-definitions.statements.actions.bgp-actions.set-community]
      options = "add"
      [policy-definitions.statements.actions.bgp-actions.set-community.set-community-method]
        communities-list = ["no-export"]
```

## bgpfc

Not planned. docs/bgp-rfcs.md marks RFC 7999 `n/a` ("Operator practice;
`65535:666` can be matched and set in policy"). Policy can match it and add
`no-export`, but has no action that turns a route into a discard route, and
`set next-hop` only knows `self`. The FIB crate encodes only unicast routes
for installation (`crates/bgpfc-fib`).

```
policy CUSTOMER-IN {
    term rtbh { match community 65535:666; set community add no-export; action accept; }
}
```

## Differences that matter

- FRR alone adds a scoping community automatically (NO_EXPORT, despite its
  docs saying NO_ADVERTISE).
- BIRD can mark the route itself as a blackhole (`dest`); FRR and GoBGP
  steer the next hop to something null-routed.
- None restricts BLACKHOLE to agreed neighbors or prefix lengths; that is
  the operator's import policy.
