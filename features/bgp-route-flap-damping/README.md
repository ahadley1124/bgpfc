# Route flap damping

Route flap damping (RFD) gives each route a penalty that grows every time it
is withdrawn or changed and decays exponentially. Above a suppress
threshold the route is not used or advertised; once the penalty decays
below a reuse threshold it comes back. It limits the churn one unstable
prefix can cause. RFC 7196 found that the RFC 2439 defaults suppress
routes after a few ordinary path-exploration updates and recommends a much
higher suppress threshold (6000).

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2439 | BGP Route Flap Damping | penalty, half-life, suppress / reuse thresholds, max suppress time |
| RFC 7196 | Making Route Flap Damping Usable | raise the suppress threshold to at least 6000 |
| RIPE-378 | RIPE Routing Working Group Recommendations on Route-flap Damping | cited by FRR |

Not to be confused with RFC 4271 §8.1.1 DampPeerOscillations, which damps
session restarts, not routes.

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | listed under "Future work" |
| FRR 10.9-dev | yes | `bgpd` `bgp dampening` per address family, `neighbor PEER dampening`; RFC 2439 defaults |
| GoBGP 4.11 | no | `route-flap-damping` config key exists but nothing implements it |
| bgpfc | not planned | not in AGENTS.md §9 or COMPLIANCE.md |

## BIRD

Not supported. `doc/bird.sgml` § "Future work" lists "Route aggregation
and flap dampening"; `proto/bgp/` has no damping code.

## FRR

`bgp dampening [half-life reuse suppress max-suppress]` in an address
family, and `neighbor PEER|GROUP dampening [...]` per peer or peer group;
the most specific parameter set applies (peer, then group, then instance).
Defaults: half-life 15 min, reuse 750, suppress 2000, max-suppress 60 min,
the RFC 2439 values, not RFC 7196's higher threshold, although FRR lists
RFC 7196 among supported RFCs. The guide says damping does not work per
VRF and "is working only for IPv4 unicast and multicast", while the
commands are also installed for IPv6 address families in
`bgp_route.c`/`bgp_vty.c`; it also calls the feature "not recommended
nowadays". `show bgp [afi] [safi] dampening dampened-paths |
flap-statistics | parameters` inspect it. Sources: `frr doc/user/bgp.rst`
(§ "Route Flap Dampening"), `frr doc/user/about.rst` (§ "Supported RFCs"),
`frr bgpd/bgp_damp.c`, `frr bgpd/bgp_damp.h`.

```frr
router bgp 65001
 neighbor 192.0.2.2 remote-as 64500
 address-family ipv4 unicast
  bgp dampening 15 750 6000 60
 exit-address-family
!
! show bgp ipv4 unicast dampening flap-statistics
```

## GoBGP

Not supported. `neighbors.config.route-flap-damping` (a boolean from the
OpenConfig model) is parsed in `pkg/config/oc/bgp_configs.go` and copied by
the gRPC API, but no server or table code reads it, and no doc describes
damping.

## bgpfc

`not planned`. Route flap damping is not mentioned in AGENTS.md §9 or
COMPLIANCE.md. What bgpfc has is session damping: RFC 4271 §8.1.1
DampPeerOscillations with a doubling IdleHoldTime and `restart-limit`
(COMPLIANCE.md "RFC 4486 / 6608 / 9003" §4), and per-destination MRAI
pacing, which bounds how often a flapping route is re-advertised
(`bgp-mrai-and-update-groups`).

## Differences that matter

- FRR is the only one of the three with RFD; configuring
  `route-flap-damping = true` in GoBGP silently does nothing.
- FRR's default suppress threshold (2000) is the RFC 2439 value; set it to
  6000 or more by hand to follow RFC 7196.
