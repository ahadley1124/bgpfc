# Outbound Route Filtering (ORF)

ORF lets a speaker push its inbound filter to the neighbor, so the neighbor
filters before sending and routes that would be dropped never cross the
link. The only widely deployed ORF type is the address-prefix ORF: a prefix
list carried inside a ROUTE-REFRESH message. Operators use it on customer
links where the upstream would otherwise send a full table that the
customer immediately discards.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5291 | Outbound Route Filtering Capability for BGP-4 | capability 3, ORF entries in ROUTE-REFRESH |
| RFC 5292 | Address-Prefix-Based Outbound Route Filter for BGP-4 | ORF type 64 |
| RFC 2918 | Route Refresh Capability for BGP-4 | carrier message |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no mention in docs or `proto/bgp` |
| FRR 10.9-dev | yes | `bgpd`: prefix-list ORF; config command in code, only the `show` commands are in the user guide |
| GoBGP 4.11 | no | no ORF capability or message in `pkg/packet/bgp` |
| bgpfc | not planned | not in AGENTS.md §9 |

## BIRD

Not supported. `doc/bird.sgml` and `proto/bgp/` contain no ORF, RFC 5291 or
RFC 5292 reference.

## FRR

`bgpd` implements the Cooperative Route Filtering capability (code 3) with
the prefix ORF type 64, in send, receive or both modes. The prefix list sent
to the neighbor is the neighbor's inbound `prefix-list ... in`; a received
ORF is turned into an outbound prefix list for that peer's update group.
The configuration command `neighbor PEER capability orf prefix-list
<both|send|receive>` exists in `bgp_vty.c` but is not described in
`bgp.rst`; the guide documents only `show bgp ... neighbors PEER
received prefix-filter` and `... orf-prefix-list`. `clear bgp ... PEER in
prefix-filter` re-sends the ORF. Sources: `frr bgpd/bgp_vty.c`,
`frr bgpd/bgp_open.h`, `frr bgpd/bgp_packet.c` (`bgp_orf_plist_update`),
`frr doc/user/bgp.rst` (neighbor show commands).

```frr
ip prefix-list CUSTOMER-IN seq 5 permit 0.0.0.0/0
ip prefix-list CUSTOMER-IN seq 10 permit 198.51.100.0/24
!
router bgp 64500
 neighbor 192.0.2.1 remote-as 65001
 address-family ipv4 unicast
  neighbor 192.0.2.1 capability orf prefix-list both
  neighbor 192.0.2.1 prefix-list CUSTOMER-IN in
 exit-address-family
!
! show bgp ipv4 unicast neighbors 192.0.2.1 received prefix-filter
```

## GoBGP

Not supported. The capability codes in `pkg/packet/bgp/bgp.go` include no
ORF type, and no doc mentions it.

## bgpfc

`not planned`. ORF is not in AGENTS.md §9 or COMPLIANCE.md. bgpfc does
implement the RFC 2918 carrier (`crates/bgpfc-wire/src/route_refresh.rs`),
which decodes only the plain four-octet form.

## Differences that matter

- Only FRR implements ORF; with BIRD, GoBGP or bgpfc on either end the
  capability is not negotiated and full filtering stays on the receiver.
- FRR's configuration command is undocumented in the user guide, so
  operators find it only through `?` in vtysh or the source.
