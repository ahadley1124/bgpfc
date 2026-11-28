# ACCEPT_OWN community

A speaker normally discards routes it originated itself when they come back
(ORIGINATOR_ID equals its router ID, or the next hop is its own address).
In BGP/MPLS VPNs, a route reflector may change a route (for example its
route targets) and send it back to the originating PE so that it is
imported into another VRF on the same box. The well-known ACCEPT_OWN
community (65535:1) tells the receiver to accept such a route anyway.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7611 | BGP ACCEPT_OWN Community Attribute | community 0xFFFF0001; VPN routes from a route reflector |
| RFC 4456 | BGP Route Reflection | ORIGINATOR_ID check being bypassed |
| RFC 4364 | BGP/MPLS IP Virtual Private Networks (VPNs) | the use case |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no ACCEPT_OWN handling in docs or code |
| FRR 10.9-dev | yes | `bgpd` `neighbor PEER accept-own`, VPN routes only, off by default |
| GoBGP 4.11 | no | community name `accept-own` is known, no processing |
| bgpfc | not planned | not listed; needs VPN families and route reflection, both out of scope in AGENTS.md §9 |

## BIRD

Not supported. Neither `doc/bird.sgml` nor `proto/bgp`, `nest`, `filter`
mention ACCEPT_OWN, 65535:1 or RFC 7611.

## FRR

`neighbor PEER accept-own` (default disabled) makes bgpd accept
self-originated VPN routes from that neighbor, typically a route reflector,
when they carry the `accept-own` community and their route targets import
them into a local VRF, skipping the ORIGINATOR_ID and next-hop self checks
(`bgp_accept_own` returns false for anything but SAFI MPLS VPN, and the
command exists only in the VPNv4/VPNv6 address families). `accept-own` and `accept-own-nexthop` are usable as
well-known community names in community lists and route-maps. FRR lists RFC
7611 among supported RFCs. Sources: `frr doc/user/bgp.rst` (`neighbor PEER
accept-own`; § "Communities Attribute"), `frr doc/user/about.rst`,
`frr bgpd/bgp_route.c` (`bgp_accept_own`), `frr bgpd/bgp_vty.c`.

```frr
router bgp 65001
 neighbor 10.255.0.1 remote-as 65001
 neighbor 10.255.0.1 update-source lo
 address-family ipv4 vpn
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 accept-own
 exit-address-family
```

## GoBGP

Not supported. `COMMUNITY_ACCEPT_OWN` is defined with the name
`accept-own` in `pkg/packet/bgp/bgp.go`, so it can be matched or set in
policy, but no code in `pkg/server` or `internal/pkg/table` acts on it.

## bgpfc

`not planned`. ACCEPT_OWN is not mentioned in AGENTS.md §9 or
COMPLIANCE.md. Its only use is VPN routes returned by a route reflector,
and both VPN families and route reflection are on AGENTS.md §9's
out-of-scope list. bgpfcd treats 65535:1 as an ordinary community.

## Differences that matter

- FRR is the only implementation; with BIRD or GoBGP as the PE, a route
  reflector's ACCEPT_OWN routes are dropped as self-originated.
- FRR applies it only to VPN address families and only on neighbors where
  `accept-own` is configured.
