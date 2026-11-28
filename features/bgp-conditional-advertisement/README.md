# Conditional advertisement

Conditional advertisement sends a set of routes to a neighbor only when
some other route is present (exist-map) or absent (non-exist-map) in the
BGP table. The typical use is a backup link: announce customer prefixes to
the secondary upstream only when the route learned from the primary
upstream has disappeared. It is a vendor feature (Cisco `advertise-map`),
with no RFC.

## Standards

| Document | Title | Notes |
|---|---|---|
| none | | vendor feature; no IETF document |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no documented equivalent |
| FRR 10.9-dev | yes | `bgpd` `neighbor PEER advertise-map NAME exist-map|non-exist-map NAME`, scanner every 60 s |
| GoBGP 4.11 | no | no such policy condition |
| bgpfc | not planned | not in AGENTS.md §9 |

## BIRD

No conditional advertisement feature: `doc/bird.sgml` has no advertise-map,
exist-map or equivalent, and the filter language documents no lookup of
other routes in a table apart from the ROA and ASPA checks.

## FRR

`neighbor A.B.C.D advertise-map NAME [exist-map|non-exist-map] NAME` under
an address family. The routes matched by the advertise-map are sent only if
the prefixes matched by the exist-map are present in the BGP table, or
only if those of the non-exist-map are absent. The check runs in a scanner,
every 60 s by default, set with `bgp conditional-advertisement timer
(5-240)`; it skips work when neither the policy nor the table changed, so
the reaction time is up to one period. While it acts, the neighbor's
`advertisement-interval` is ignored. The conditional routes are sent in
addition to normal announcements. Sources: `frr doc/user/bgp.rst` (§ "BGP
Conditional Advertisement", `advertisement-interval`),
`frr bgpd/bgp_conditional_adv.c`.

```frr
ip prefix-list PRIMARY seq 5 permit 0.0.0.0/0
ip prefix-list CUSTOMER seq 5 permit 198.51.100.0/24
!
route-map PRIMARY-UP permit 10
 match ip address prefix-list PRIMARY
route-map ADV-BACKUP permit 10
 match ip address prefix-list CUSTOMER
!
router bgp 65001
 bgp conditional-advertisement timer 30
 neighbor 192.0.2.2 remote-as 64500
 neighbor 203.0.113.2 remote-as 64501
 address-family ipv4 unicast
  neighbor 203.0.113.2 advertise-map ADV-BACKUP non-exist-map PRIMARY-UP
 exit-address-family
```

## GoBGP

Not supported: no advertise-map, exist-map or table-lookup condition in
`docs/sources/policy.md`, `pkg/config/oc/bgp_configs.go` or `pkg/server`.
An external program can get the same effect through the gRPC API
(`WatchEvent` to observe the table, `AddPath` / `DeletePath` to change what
is announced, `proto/api/gobgp.proto`).

## bgpfc

`not planned`. Not in AGENTS.md §9 or COMPLIANCE.md. bgpfc policy clauses
match the route being evaluated (docs/config.md, "Grammar" and
"Semantics"), and bgpfcd originates no routes of its own.

## Differences that matter

- Only FRR implements it, and it is periodic, not event-driven: failover
  takes up to the scanner period (60 s default, 5 s minimum).
- With BIRD, GoBGP or bgpfc the behaviour has to come from outside the
  daemon: a reconfiguration, or with GoBGP the gRPC API.
