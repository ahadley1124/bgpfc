# BGP best path selection

When several routes to the same prefix are usable, the decision process
(RFC 4271 §9.1) picks one: highest degree of preference (LOCAL_PREF), then
the tie-breakers of §9.1.2.2: shortest AS_PATH, lowest ORIGIN, lowest MED
among routes from the same neighboring AS, eBGP over iBGP, lowest IGP cost
to the next hop, lowest BGP Identifier, lowest peer address. Every
implementation adds steps and knobs around this: MED across ASes,
order-independent MED handling, how a missing MED counts, ignoring AS_PATH
length, and RFC 5004's "keep the older external route" to reduce churn.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §9.1 | A Border Gateway Protocol 4 (BGP-4) | decision process, §9.1.2.2 tie-breakers |
| RFC 4456 §9 | BGP Route Reflection | ORIGINATOR_ID for router ID, CLUSTER_LIST length |
| RFC 5004 | Avoid BGP Best Path Transitions from One External to Another | prefer the older external route |
| RFC 7311 §4 | The Accumulated IGP Metric Attribute for BGP | AIGP step; see `bgp-aigp` |
| RFC 9494 §4.3 | Long-Lived Graceful Restart for BGP | LLGR_STALE routes ranked last |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `med metric`, `deterministic med`, `default bgp_med`, `path metric`, `igp metric`, `prefer older` |
| FRR 10.9-dev | yes | `bgpd`: weight and local-route steps, `always-compare-med`, `deterministic-med`, `med missing-as-worst`, `compare-routerid`, `as-path ignore`/`multipath-relax` |
| GoBGP 4.11 | partial | global `route-selection-options`; no IGP-cost step, `enable-aigp` and `ignore-next-hop-igp-metric` are parsed but unused |
| bgpfc | partial | RFC 4271 order done (COMPLIANCE.md "RFC 4271" §9.1.2.2 rows); NEXT_HOP resolvability deviates; no knobs |

## BIRD

Order (`bgp_rte_better` in `proto/bgp/attrs.c`): unresolvable next hop
loses; LLGR-stale loses; highest LOCAL_PREF (`default bgp_local_pref`, 100);
lowest AIGP if enabled; shortest AS_PATH (`path metric`, default on);
ORIGIN; MED; eBGP over iBGP; IGP metric (`igp metric`, default on);
router ID or ORIGINATOR_ID; with `prefer older` (default off) the older of
two external routes from different peers (RFC 5004); CLUSTER_LIST length;
peer address. Knobs, all per BGP protocol: `med metric` compares MED across
ASes (default off); `deterministic med` switches to an RFC-correct,
order-independent algorithm (default off, incompatible with `sorted`
tables); `default bgp_med` sets the value of a missing MED (default 0, so
setting 4294967295 gives "missing as worst"). Before BGP rules apply, BIRD
compares the generic route `preference` across protocols. Sources: `bird
doc/bird.sgml` (§ "BGP" › "Route selection rules", "Protocol
configuration"), `bird proto/bgp/attrs.c`.

```bird
protocol bgp transit1 {
	local 192.0.2.1 as 65001;
	neighbor 192.0.2.2 as 64500;
	med metric on;			# compare MED across neighbor ASes
	deterministic med on;
	default bgp_med 4294967295;	# missing MED counts as worst
	prefer older on;		# RFC 5004
	ipv4 { import all; export none; };
}
```

## FRR

Documented order: admin distance between local and received routes, weight
(Cisco-style, local to the router), LOCAL_PREF, locally originated routes,
AIGP (only with `bgp bestpath aigp`), AS_PATH length, ORIGIN, MED, eBGP
over iBGP, IGP cost, multipath check, MPLS over SRv6, already-selected
external route (RFC 5004 behaviour, skipped under `compare-routerid`),
router ID / ORIGINATOR_ID, CLUSTER_LIST length, peer address. Knobs: `bgp
always-compare-med`, `bgp deterministic-med` (off by default, on in the
`datacenter` profile), `bgp bestpath med missing-as-worst` (and `confed`),
`bgp bestpath compare-routerid`, `bgp bestpath as-path confed`, `bgp
bestpath as-path multipath-relax`, `bgp bestpath peer-type
multipath-relax`. `bgp bestpath as-path ignore` exists in `bgp_vty.c` but
is not in the user guide. The guide says the last step prefers the higher
peer address; the code (`bgp_path_info_cmp`) prefers the lower one, as RFC
4271 does. Sources: `frr doc/user/bgp.rst` (§ "Route Selection", §
"Multi-Exit Discriminator"), `frr bgpd/bgp_route.c`, `frr bgpd/bgp_vty.c`.

```frr
router bgp 65001
 bgp always-compare-med
 bgp deterministic-med
 bgp bestpath med missing-as-worst
 bgp bestpath compare-routerid
 neighbor 192.0.2.2 remote-as 64500
 neighbor 192.0.2.6 remote-as 64501
```

## GoBGP

Order (`internal/pkg/table/destination.go`): non-LLGR-stale, reachable next
hop, LOCAL_PREF, locally originated, AS_PATH length (skipped with
`ignore-as-path-length`), ORIGIN, MED (same first AS, both internal, or
`always-compare-med`; a missing MED counts as 0), eBGP over iBGP, older
route between two eBGP routes (RFC 5004, disabled by
`external-compare-router-id`), router ID (only between two iBGP routes
unless `external-compare-router-id`), neighbor address. There is no IGP
cost step, no deterministic-MED or missing-as-worst option, and the keys
`enable-aigp` and `ignore-next-hop-igp-metric` are copied into the config
but no selection code reads them. Options are global
(`[global.route-selection-options.config]`); the per-AFI-SAFI copy is not
used by the RIB. The keys are listed in `pkg/config/oc/bgp_configs.go`, not
in the docs. Sources: `gobgp internal/pkg/table/destination.go`,
`gobgp pkg/config/oc/bgp_configs.go`, `gobgp pkg/server/server.go`.

```toml
[global.config]
  as = 65001
  router-id = "192.0.2.1"

[global.route-selection-options.config]
  always-compare-med = true
  external-compare-router-id = true
  ignore-as-path-length = false
```

## bgpfc

`partial`. The order is RFC 4271 §9.1.2.2 exactly, as an explicit list
(`crates/bgpfc-rib/src/decision.rs` `ORDER`, docs/config.md "Route
selection"): LOCAL_PREF (100 if absent), AS_PATH length (AS_SET counts
one), ORIGIN, MED among routes of the same neighboring AS still under
consideration (missing = 0), eBGP over iBGP, IGP cost (always equal, no
IGP), BGP Identifier, peer address. The MED step removes routes only
against candidates still in play, so the result does not depend on arrival
order; a proptest checks this. Under `rpki { enforcement prefer-valid; }`
the RFC 6811 validation state is compared before LOCAL_PREF. Deviations:
NEXT_HOP resolvability is not checked (RFC 4271 §9.1.2 row, "deviates"),
and none of the knobs above (always-compare-med, missing-as-worst, router-ID
or RFC 5004 behaviour) is configurable.

## Differences that matter

- MED determinism: bgpfc is order-independent by construction; BIRD and FRR
  need `deterministic med` / `bgp deterministic-med`; GoBGP has no option.
- RFC 5004: on by default in FRR and GoBGP, off by default in BIRD
  (`prefer older`), absent in bgpfc. The same inputs can give a different
  best path depending on age.
- IGP cost: BIRD and FRR compare it; GoBGP and bgpfc never do.
- FRR's weight and local-origin steps sit above LOCAL_PREF and have no
  counterpart in BIRD (which uses protocol `preference` instead) or bgpfc.
