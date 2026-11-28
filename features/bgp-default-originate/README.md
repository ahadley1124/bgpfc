# Default route origination

Many sessions, such as to a customer, a stub site or a server, only need a
default route (0.0.0.0/0, ::/0) instead of a full table. "Default
originate" generates that route towards chosen neighbors without having a
default route in the RIB, optionally only while some condition holds.
Where no dedicated knob exists, operators create a local default route and
let export policy decide who gets it.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §9.1.3, §9.2 | A Border Gateway Protocol 4 (BGP-4) | locally originated routes go through export policy like others |

No RFC defines a "default-originate" mechanism; it is vendor behaviour.

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | no knob; a `static` default route plus an export filter |
| FRR 10.9-dev | yes | `bgpd` `neighbor PEER default-originate [route-map NAME]`, conditional on match clauses |
| GoBGP 4.11 | partial | no knob; inject `0.0.0.0/0` with `gobgp global rib add` and control it with export policy |
| bgpfc | not planned | bgpfcd originates no routes; not in AGENTS.md §9 |

## BIRD

There is no `default-originate` option. A default route is defined in a
`static` protocol (`via` a gateway, or `blackhole` / `unreachable`) and the
BGP channel's export filter sends it only to the sessions that should get
it; a static route can be tied to BFD or `check link`. The static route is
an ordinary route in the table, so the kernel protocol also installs it if
its export filter accepts it. Sources: `bird doc/bird.sgml` (§ "Static" ›
"Example"; § "Filters" › `net`, `source`).

```bird
protocol static default4 {
	ipv4;
	route 0.0.0.0/0 blackhole;
}

protocol bgp customer1 {
	local 192.0.2.1 as 65001;
	neighbor 192.0.2.9 as 64511;
	ipv4 {
		import filter customer_in;
		export where net = 0.0.0.0/0 && source = RTS_STATIC;
	};
}
```

## FRR

`neighbor PEER default-originate [route-map NAME]` per address family.
The generated default always replaces a 0.0.0.0/0 or ::/0 that exists in
the BGP table for that peer. Without a route-map, or with a route-map that
has only `set` clauses, the default is unconditional and the `set` clauses
set its attributes. A route-map with `match` clauses makes it conditional:
the default is sent only while some route in the BGP table matches. One
catch is documented: a set-only route-map still needs at least one route in
the BGP table unless `bgp default-originate set-only-unconditional` is
configured, which is planned to become the default. Sources: `frr
doc/user/bgp.rst` (`neighbor PEER default-originate`, `bgp
default-originate set-only-unconditional`), `frr bgpd/bgp_updgrp_adv.c`.

```frr
ip prefix-list UPSTREAM-UP seq 5 permit 203.0.113.0/24
!
route-map DEFAULT-IF-UP permit 10
 match ip address prefix-list UPSTREAM-UP
 set community 65001:100
!
router bgp 65001
 neighbor 192.0.2.9 remote-as 64511
 address-family ipv4 unicast
  neighbor 192.0.2.9 default-originate route-map DEFAULT-IF-UP
 exit-address-family
```

## GoBGP

There is no default-originate option in `bgp_configs.go` or the docs. A
default route is added to the global RIB through the CLI or gRPC API and
reaches every neighbor whose export policy accepts it, so per-neighbor
control is an export policy on a prefix set. There is no condition on other
routes. Sources: `gobgp docs/sources/cli-command-syntax.md` (`gobgp global
rib add`), `gobgp docs/sources/policy.md`.

```toml
[[defined-sets.prefix-sets]]
  prefix-set-name = "default-v4"
  [[defined-sets.prefix-sets.prefix-list]]
    ip-prefix = "0.0.0.0/0"

[[policy-definitions]]
  name = "only-default"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.match-prefix-set]
      prefix-set = "default-v4"
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.9"
    peer-as = 64511
  [neighbors.apply-policy.config]
    export-policy-list = ["only-default"]
    default-export-policy = "reject-route"
# gobgp global rib add -a ipv4 0.0.0.0/0 origin igp
```

## bgpfc

`not planned`. bgpfcd relays what neighbors send and originates no routes
(COMPLIANCE.md "RFC 4271" §10 row: "no routes are originated"); there is no
static route or network statement in docs/config.md, and AGENTS.md §9 does
not mention origination. A neighbor gets a default route only if another
neighbor sent one and export policy passes it.

## Differences that matter

- Only FRR has a dedicated, per-neighbor knob that does not need a default
  route in the RIB, and only FRR can make it conditional on other routes.
- In BIRD the static default is a normal route that can also end up in the
  kernel; in GoBGP the injected route goes to every neighbor whose export
  policy does not reject it.
- FRR's set-only route-map behaviour on an empty table is a known
  compatibility trap (`set-only-unconditional`).
