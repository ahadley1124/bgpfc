# Routing policy language

Routing policy decides which routes are accepted from a neighbor, which are
advertised to it, and how their attributes are changed on the way. Every
daemon needs some way to express "accept these prefixes from this customer,
tag them, prefer them, and announce only our own space upstream". The three
projects take very different approaches: BIRD has a small programming
language, FRR uses Cisco-style route-maps built from named lists (with an
optional Lua hook), and GoBGP uses OpenConfig-shaped policy definitions made
of statements, conditions and actions. This page compares the overall model;
prefix lists, AS-path matching and community matching have their own pages.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §9.1.1, §9.1.3 | A Border Gateway Protocol 4 (BGP-4) | import policy before Phase 1, export policy in Phase 3; policy itself is local |
| RFC 8212 | Default EBGP Route Propagation Behavior without Policies | see `bgp-default-ebgp-policy` |

No RFC defines a policy language. GoBGP's model follows the OpenConfig
`openconfig-routing-policy` / `openconfig-bgp-policy` YANG modules (its config
structs are generated from them, `pkg/config/oc/bgp_configs.go`).

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | filter language: typed variables, functions, `if`/`case`/`for`, sets; per-channel `import`/`export` |
| FRR 10.9-dev | yes | route-maps + prefix/access/community/as-path lists; `match script` Lua hook (build option) |
| GoBGP 4.11 | yes | defined-sets + policy-definitions (statements: conditions → actions); global/per-neighbor apply-policy; gRPC/CLI at run time |
| bgpfc | done | `policy` blocks of ordered `term`s with `match`/`set`/`action` (AGENTS.md §3 "Policy (v1)", docs/config.md) |

## BIRD

A `filter` is a block of statements run on each route; it must end in
`accept` or `reject`, and a runtime error rejects the route. `function`s take
typed parameters and may return values. Control flow is `if/then/else`,
`case` and `for ... in` over paths and community lists (no general loops).
Data types include `prefix`, `bgppath`, `bgpmask`, `clist`/`eclist`/`lclist`,
and sets of most types; `define` names constants, including prefix sets, and
`attribute` declares custom route attributes for marking routes between
import and export. Every route attribute (`net`, `bgp_path`, `bgp_local_pref`,
`bgp_community`, `dest`, ...) is readable and most are writable. Filters
attach per channel: `import` / `export` take `all`, `none`, `filter NAME`, an
inline `filter { ... }` or `where EXPR`; `import keep filtered` keeps
rejected routes for inspection. ROA/ASPA checks (`roa_check`, `aspa_check_*`)
are filter operators. Sources: `bird doc/bird.sgml` (chapter "Filters":
§ "Introduction", "Data types", "Operators", "Control structures", "Route
attributes"; § "Channel options": `import`, `export`).

```bird
define OUR_PREFIXES = [ 198.51.100.0/24 ];

function is_bogon_asn() -> bool {
	return bgp_path ~ [0, 23456, 64496..131071, 4200000000..4294967295];
}

filter customer_in {
	if is_bogon_asn() then reject "bogon ASN";
	if net !~ [ 203.0.113.0/24{24,24} ] then reject;
	bgp_local_pref = 200;
	bgp_community.add((64500, 100));
	accept;
}
```

## FRR

A `route-map NAME permit|deny SEQ` entry has `match` clauses (all must
hold), `set` actions, an optional `call` of another route-map, and an exit
policy (`on-match next`, `on-match goto N`, `continue N`). The first matching
entry decides unless the exit policy continues; a route that matches no
entry is denied. Matches reference named objects defined separately:
`ip prefix-list`, `access-list`, `bgp as-path access-list`,
`bgp community-list`, `bgp extcommunity-list`, `bgp large-community-list`,
plus direct matches (`match peer`, `match metric`, `match local-preference`,
`match rpki`, `match source-protocol`, ...). Sets cover local-preference
(absolute or +/-), weight, metric, origin, next hop, AS-path prepend/exclude/
replace, communities of all three kinds, tag and more. Apply points in
`bgpd`: `neighbor X route-map NAME in|out` alongside `prefix-list`,
`distribute-list` and `filter-list`, `redistribute ... route-map`,
`network ... route-map`, `table-map`; zebra has its own `ip protocol ...
route-map`. With `--enable-scripting`, `match script NAME` calls a Lua 5.3
function `route_match(prefix, attributes, peer, ...)` that can return
no-match, match, or match-and-change with modified attributes; on errors it
defaults to no match. Sources: `frr doc/user/routemap.rst`,
`frr doc/user/bgp.rst` (neighbor filtering commands), `frr doc/user/filter.rst`,
`frr doc/user/scripting.rst`, `frr doc/developer/scripting.rst`
("Examples": `match script`), `frr bgpd/bgp_routemap.c`.

```frr
ip prefix-list CUST seq 5 permit 203.0.113.0/24
bgp as-path access-list CUST-AS permit ^65030_
!
route-map CUSTOMER-IN permit 10
 match ip address prefix-list CUST
 match as-path CUST-AS
 set local-preference 200
 set community 64500:100 additive
route-map CUSTOMER-IN deny 20
!
router bgp 64500
 neighbor 203.0.113.2 remote-as 65030
 address-family ipv4 unicast
  neighbor 203.0.113.2 route-map CUSTOMER-IN in
 exit-address-family
```

## GoBGP

`defined-sets` hold named prefix, neighbor, AS-path, community,
ext-community and large-community sets. A `policy-definition` is an ordered
list of `statements`; each has `conditions` (all must hold; set matches take
`match-set-options` `any`/`all`/`invert`) and `actions`. Conditions also
cover AS-path length, community count, next hop, origin, MED, local-pref,
route type (internal/external/local), AFI-SAFI and RPKI result. Actions set
MED (absolute or +/-), local-pref, origin, next hop (`self`, `unchanged`,
address), AS-path prepend (`last-as` allowed), and add/remove/replace
communities of each kind. A `route-disposition` stops evaluation; without
one, evaluation continues and the default applies at the end. Policies are
attached as lists with a default (`accept-route`/`reject-route`, default
accept) to the global RIB, to a route-server client, or to a neighbor or peer
group, which then replaces the global assignment for that direction. Policy
can be changed at run time with the `gobgp` CLI or gRPC. Sources:
`gobgp docs/sources/policy.md`, `gobgp docs/sources/configuration.md`,
`gobgp docs/sources/cli-command-syntax.md`, `gobgp internal/pkg/table/policy.go`.

```toml
[[defined-sets.prefix-sets]]
  prefix-set-name = "cust"
  [[defined-sets.prefix-sets.prefix-list]]
    ip-prefix = "203.0.113.0/24"

[[policy-definitions]]
  name = "customer-in"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.match-prefix-set]
      prefix-set = "cust"
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"
    [policy-definitions.statements.actions.bgp-actions]
      set-local-pref = 200

[[neighbors]]
  [neighbors.config]
    neighbor-address = "203.0.113.2"
    peer-as = 65030
  [neighbors.apply-policy.config]
    import-policy-list = ["customer-in"]
    default-import-policy = "reject-route"
```

```
$ gobgp neighbor 203.0.113.2 policy import set customer-in default reject
```

## bgpfc

Done for v1 (AGENTS.md §3 "Policy (v1)"; docs/config.md, "Policies";
`crates/bgpfc-policy`). A `policy` is an ordered list of `term`s; each has
`match` clauses (all must hold), `set` actions, and an `action` of `accept`,
`reject` or `next`; a route no term decides is rejected. Matches: `prefix`,
`prefix-list` (with `ge`/`le`), `as-path` regex (own Thompson-NFA engine),
`community`, `ext-community`, `large-community`, `origin`, `neighbor`,
`rpki`. Sets: `local-pref`, `med`, add/remove/replace for the three community
kinds, `as-path prepend`, `next-hop self`, and `rpki` (import only). Each
neighbor must name one `import` and one `export` policy; there is no global
policy, no functions or variables, and no scripting. Policy-only changes
apply on reload without a session reset.

```
prefix-list CUST { 203.0.113.0/24; }
policy CUSTOMER-IN {
    term ok {
        match prefix-list CUST;
        match as-path "^65030";
        set local-pref 200;
        set community add 64500:100;
        action accept;
    }
}
neighbor 203.0.113.2 { remote-as 65030; import CUSTOMER-IN; export CUSTOMER-OUT; }
```

## Differences that matter

- Defaults when nothing decides: BIRD filters must end explicitly (an
  error rejects), FRR route-maps deny, GoBGP falls to the configured default
  (accept unless set), bgpfc rejects.
- BIRD is the only one with variables, functions, arithmetic and loops;
  FRR gets comparable power only through the optional Lua `match script`.
- FRR evaluates several independent filters per neighbor (distribute-list,
  prefix-list, filter-list, route-map); BIRD, GoBGP and bgpfc have one policy
  chain per direction.
- GoBGP has a global policy that applies unless a neighbor has its own
  assignment; BIRD, FRR and bgpfc attach policy per session (BIRD per
  channel).
- GoBGP and FRR can change policy at run time from the CLI/API; BIRD and
  bgpfc change it by editing the file and reloading.
