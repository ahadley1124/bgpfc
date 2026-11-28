# BGP route aggregation

Aggregation replaces a set of more-specific routes with one covering
prefix, to shrink tables and hide internal churn. RFC 4271 §9.2.2.2 says
how the aggregate's attributes are built: ORIGIN and AS_PATH are merged
(with an AS_SET for ASes that cannot be kept in sequence), ATOMIC_AGGREGATE
marks that path information was lost, and AGGREGATOR names the router that
did it. RFC 9774 now forbids generating AS_SET and makes received AS_SETs
malformed, so modern aggregation drops the set and relies on
ATOMIC_AGGREGATE.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §9.2.2.2, §5.1.6, §5.1.7 | A Border Gateway Protocol 4 (BGP-4) | aggregation rules, ATOMIC_AGGREGATE, AGGREGATOR |
| RFC 6793 §4.2.2 | BGP Support for Four-Octet AS Number Space | AS4_AGGREGATOR |
| RFC 9774 | Deprecation of AS_SET and AS_CONFED_SET in BGP | must not send AS_SET; received AS_SET is treat-as-withdraw |
| RFC 6472 | Recommendation for Not Using AS_SET and AS_CONFED_SET in BGP | earlier BCP, cited by BIRD |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | experimental `aggregator` protocol merges routes of the same prefix only; covering prefixes come from static routes |
| FRR 10.9-dev | yes | `bgpd` `aggregate-address` with `summary-only`, `as-set`, `suppress-map`, `matching-MED-only`, UPA |
| GoBGP 4.11 | no | no aggregation; AGGREGATOR can be set on routes injected by CLI |
| bgpfc | not planned | no aggregation (COMPLIANCE.md "RFC 4271" §5.1.7 n/a); RFC 9774 receive rules done |

## BIRD

BIRD has no `aggregate-address` equivalent; its "Future work" section still
lists "Route aggregation". The `aggregator` protocol (marked experimental)
takes routes from `table`, filters them with `export`, groups them into
buckets by the `aggregate on` expressions, builds one route per bucket in
`merge by { ... }` and imports the result into `peer table`. `aggregate on`
must currently include `net`: it merges routes of the same prefix (for
example to combine attributes), not more-specifics into a shorter prefix.
A covering prefix can instead be announced as a `static` route (often
`blackhole`) exported to BGP; the route also reaches the kernel if
the kernel protocol's export filter accepts it. The guide says
`bgp_aggregator` is not accessible from filters. Received AS_SETs
are malformed (treat-as-withdraw) unless `allow as sets` is on (default
off since 2.18 / 3.2). Sources: `bird doc/bird.sgml` (§ "Aggregator", §
"BGP" › `allow as sets`, § "BGP" › route attributes, § "Future work").

```bird
protocol static agg4 {
	ipv4;
	route 198.51.100.0/22 blackhole;
}

protocol bgp upstream {
	local 192.0.2.1 as 65001;
	neighbor 192.0.2.2 as 64500;
	ipv4 {
		import all;
		export where proto = "agg4";
	};
}
```

## FRR

`aggregate-address PREFIX` under an address family creates the aggregate
when at least one more-specific exists in the BGP table. Options:
`summary-only` (suppress all more-specifics), `suppress-map NAME` (suppress
some), `as-set` (put the component ASes in an AS_SET), `origin`,
`route-map` (set attributes on the aggregate), `matching-MED-only`, and
`upa [drop] [max-routes N]` (originate Unreachable Prefix Announcements
when components go away). `bgp reject-as-sets` rejects received and
outgoing routes containing AS_SET or AS_CONFED_SET; the guide says both
"enabled by default" and "Default: disabled", and the code sets it to true
in `bgpd.c`, so it is on. With it on, an `as-set` aggregate is not
sent. Sources: `frr doc/user/bgp.rst` (§ "Route Aggregation", § "Reject
routes with AS_SET or AS_CONFED_SET types"), `frr bgpd/bgp_route.c`,
`frr bgpd/bgpd.c`.

```frr
router bgp 65001
 neighbor 192.0.2.2 remote-as 64500
 address-family ipv4 unicast
  network 198.51.100.0/24
  network 198.51.100.128/25
  aggregate-address 198.51.100.0/22 summary-only
 exit-address-family
```

## GoBGP

No aggregation feature in the server, config or docs. `gobgp global rib
add PREFIX ... aggregator AS:ADDR` can attach an AGGREGATOR to a route
injected by hand, and AS_PATH sets can be given in `aspath "10 20 {30,40}
50"`. Received AS_SETs are accepted (no RFC 9774 handling found in
`pkg/packet/bgp` or `pkg/server`); RPKI treats a final AS_SET as origin
NONE. Sources: `gobgp cmd/gobgp/global.go` (`extractAggregator`),
`gobgp docs/sources/cli-command-syntax.md`, `gobgp internal/pkg/table/roa.go`.

```shell
gobgp global rib add -a ipv4 198.51.100.0/22 origin igp aggregator 65001:192.0.2.1
```

## bgpfc

`not planned`. bgpfcd originates and aggregates nothing; COMPLIANCE.md
"RFC 4271" marks §5.1.7 (AGGREGATOR when aggregating) `n/a` and §5.1.6 done
because received ATOMIC_AGGREGATE and AGGREGATOR are passed on unchanged
(`crates/bgpfc-rib/src/attrs.rs`). The receive side of RFC 9774 is done
(COMPLIANCE.md "RFC 7607 / 9072 / 9687 / 9774"): AS_SET or AS_CONFED_SET in
AS_PATH or AS4_PATH is treat-as-withdraw unless the neighbor has
`allow-as-set yes;`, and bgpfcd never generates AS_SET.

## Differences that matter

- Only FRR builds aggregates of more-specific routes in BGP itself; BIRD
  needs a static covering route, GoBGP a route injected by API or CLI.
- AS_SET on receipt: BIRD and bgpfc treat-as-withdraw by default with a
  per-neighbor override; FRR rejects them by default with a global knob;
  GoBGP accepts them.
- FRR's `as-set` aggregates conflict with its own default `bgp
  reject-as-sets`.
