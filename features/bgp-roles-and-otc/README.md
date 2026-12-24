# BGP roles and Only-to-Customer (OTC)

BGP roles let each side of an eBGP session declare the relationship
(provider, customer, peer, route server, route-server client) in a new OPEN
capability, and refuse the session on a mismatch. The Only-to-Customer
attribute (OTC, type 35) then marks routes that may only travel down to
customers; it is set on ingress from providers and peers and on egress to
customers and peers, and a route carrying OTC that arrives from a customer
or a lateral peer is a leak and is dropped. It automates the most common
route-leak filters without per-neighbor community schemes.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 9234 | Route Leak Prevention and Detection Using Roles in UPDATE and OPEN Messages | Role capability (code 9), OTC attribute (35), Role Mismatch NOTIFICATION (2, 11) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `local role`, `require roles`, channel `ignore otc`, filter attribute `bgp_otc` |
| FRR 10.9-dev | yes | `bgpd`: `neighbor X local-role ROLE [strict-mode]` |
| GoBGP 4.11 | no | no Role capability or OTC code in `pkg/packet/bgp` or `pkg/server`; OTC is passed on as an unknown transitive attribute |
| bgpfc | done | `role` and `role-strict` per neighbor (`docs/config.md`); a leaked route is dropped and logged |

## BIRD

`local role provider|rs_server|rs_client|customer|peer` on an eBGP protocol
advertises the capability and turns on OTC handling; `require roles yes` is
RFC 9234 strict mode (no session unless the neighbor sends a role). With a
role set, BIRD drops leaked routes on import and sets/checks OTC on export
(`proto/bgp/attrs.c`: "Do not export routes marked with OTC to upstream").
`ignore otc` on a channel accepts offending routes so a filter (with `import
keep filtered`) can inspect them. Filters read and write `bgp_otc`; the
manual gives the equivalent filter checks. BIRD advises against roles inside
confederations. Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol options":
`local role`, `require roles`; § "BGP" › "Channel configuration": `ignore otc`;
§ "BGP" › "Attributes": `bgp_otc`).

```bird
protocol bgp transit1 {
	local 192.0.2.1 as 64500;
	neighbor 192.0.2.2 as 65010;
	local role customer;
	require roles yes;
	ipv4 { import filter transit_in; export filter transit_out; };
}
```

## FRR

`neighbor X local-role provider|rs-server|rs-client|customer|peer
[strict-mode]`. The role is negotiated in the capability; a wrong pair sends
OPEN Roles Mismatch (2, 11), and `strict-mode` also requires the neighbor to
send its role. OTC is marked and checked automatically once a role is set.
`neighbor X path-attribute discard` refuses to discard OTC "because RFC 9234
does not allow the operator to alter" it. `show bgp neighbor` reports local
and neighbor role. Sources: `frr doc/user/bgp.rst` (§ "BGP Roles and Only to
Customers", `path-attribute discard`).

```frr
router bgp 64500
 neighbor 192.0.2.2 remote-as 65010
 neighbor 192.0.2.2 local-role customer strict-mode
 neighbor 198.51.100.2 remote-as 65020
 neighbor 198.51.100.2 local-role peer
```

## GoBGP

Not supported. A grep for role, OTC and attribute 35 in `pkg/packet/bgp`,
`pkg/server` and `pkg/config/oc/bgp_configs.go` finds nothing. A received
OTC attribute is an unknown optional transitive attribute: GoBGP keeps it
and sets the Partial bit when passing it on (`UpdatePathAttrs` in
`internal/pkg/table/path.go`). Leak prevention has to be built with
communities and policy.

## bgpfc

`role provider|rs|rs-client|customer|peer;` on an external neighbor sends the
Role capability and turns on the Only to Customer procedures of RFC 9234 §5;
`role-strict yes;` refuses a neighbor that sends no role. A route leak is
neither kept nor advertised, whatever import policy says, and is logged once
per UPDATE. `show neighbor` prints both roles, `show routes` the `otc` of a
route. Without a `role`, a received OTC is relayed unchanged
(`docs/control.md`, "Only to Customer"; `crates/bgpfc-rib/src/otc.rs`).

## Differences that matter

- Role names are spelled `rs_server`/`rs_client` in BIRD and
  `rs-server`/`rs-client` in FRR.
- Strict mode is a separate option in BIRD (`require roles`) and a keyword
  on the role command in FRR (`strict-mode`); both default off.
- BIRD can accept leaked routes for inspection (`ignore otc`); FRR has no
  such knob and does not let you discard the attribute.
- GoBGP neither negotiates roles nor filters on OTC, but forwards the
  attribute, so leak marks survive through it.
