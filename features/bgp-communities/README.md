# BGP communities (RFC 1997) and well-known communities

The COMMUNITIES attribute (type 8, optional transitive) tags a route with
32-bit values, written `ASN:value`. Operators use them to signal policy
between and within ASes: customer/peer/transit origin, local-preference
requests, selective announcement. A few values in `65535:*` are well-known
and change propagation by themselves: NO_EXPORT (stay inside the AS or
confederation), NO_ADVERTISE (go to no peer), NO_EXPORT_SUBCONFED (stay inside
the member AS), and NOPEER (do not send to bilateral peers). Others are
covered in their own folders: GRACEFUL_SHUTDOWN (`bgp-graceful-shutdown`) and
BLACKHOLE (`bgp-blackhole-community`). How policies match and edit
communities is in `policy-community-matching`.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 1997 | BGP Communities Attribute | NO_EXPORT 0xFFFFFF01, NO_ADVERTISE 0xFFFFFF02, NO_EXPORT_SUBCONFED 0xFFFFFF03 |
| RFC 1998 | An Application of the BGP Community Attribute in Multi-home Routing | informational |
| RFC 3765 | NOPEER Community for BGP Route Scope Control | informational; NOPEER 0xFFFFFF04 |
| RFC 7606 §7.8 | Revised Error Handling for BGP UPDATE Messages | bad length is treat-as-withdraw |
| RFC 8642 | Policy Behavior for Well-Known BGP Communities | operators must be told how `set` treats well-known values |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `bgp_community` clist; RFC 1997 handling via `interpret communities` (default on); NOPEER not acted on |
| FRR 10.9-dev | yes | `bgpd`; RFC 1997 handling built in; NOPEER named (`no-peer`) but not acted on |
| GoBGP 4.11 | yes | RFC 1997 handling in `pkg/server/server.go`; NOPEER named (`no-peer`) but not acted on |
| bgpfc | done | COMPLIANCE.md "RFC 1997 / 4360 / 8092 — Communities"; NOPEER not acted on |

## BIRD

Communities are the `bgp_community` attribute, a `clist` of `pair` values
`(asn, value)`. With `interpret communities` on (the default), BIRD enforces
NO_ADVERTISE, NO_EXPORT_SUBCONFED and NO_EXPORT just before the export
filter, plus LLGR_STALE towards LLGR-unaware peers; with it off, the filter
must do it. NOPEER has no constant or special handling. Sources:
`bird doc/bird.sgml` (§ "BGP" › "Protocol options": `interpret communities`;
§ "Data types": `pair`, `clist`; § "BGP" › "Attributes"),
`bird proto/bgp/attrs.c`, `bird proto/bgp/bgp.h` (`BGP_COMM_*`).

```bird
filter tag_customer {
	bgp_community.add((64500, 100));		# learned from customer
	if (64500, 999) ~ bgp_community then
		bgp_community.add((65535, 65281));	# NO_EXPORT
	accept;
}
```

## FRR

`bgpd` parses `AS:VAL` and the keywords `internet`, `graceful-shutdown`,
`accept-own`, `route-filter-*`, `llgr-stale`, `no-llgr`,
`accept-own-nexthop`, `blackhole`, `no-export`, `no-advertise`, `local-AS`
(NO_EXPORT_SUBCONFED) and `no-peer`. The RFC 1997 trio is enforced on export
(`bgp_community_filter`); confederation peers count as inside for NO_EXPORT
and outside for NO_EXPORT_SUBCONFED. Communities are only sent to a neighbor
with `send-community`, which is enabled by default. Duplicates
are removed and values sorted on receipt. Sources: `frr doc/user/bgp.rst`
(§ "Communities Attribute", `neighbor PEER send-community`),
`frr bgpd/bgp_route.c`.

```frr
route-map CUSTOMER-IN permit 10
 set community 64500:100 additive
!
router bgp 64500
 neighbor 203.0.113.2 remote-as 65030
 address-family ipv4 unicast
  neighbor 203.0.113.2 route-map CUSTOMER-IN in
  neighbor 203.0.113.2 send-community standard
 exit-address-family
```

## GoBGP

`rejectedByWellKnownCommunities` drops a path on export: NO_ADVERTISE to
every peer, NO_EXPORT_SUBCONFED to every external peer (members included),
NO_EXPORT to external peers outside the confederation. The check is skipped
for route-server clients and local paths. Well-known names (`no-export`,
`no-advertise`, `no-export-subconfed`, `no-peer`, `blackhole`, `planned-shut`,
...) are accepted in community sets and actions. Sources:
`gobgp pkg/server/server.go`, `gobgp pkg/packet/bgp/bgp.go`
(`WellKnownCommunityNameMap`), `gobgp internal/pkg/table/policy.go`
(`ParseCommunity`), `gobgp docs/sources/policy.md`.

```toml
[[policy-definitions]]
  name = "tag-customer"
  [[policy-definitions.statements]]
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"
    [policy-definitions.statements.actions.bgp-actions.set-community]
      options = "add"
      [policy-definitions.statements.actions.bgp-actions.set-community.set-community-method]
        communities-list = ["64500:100"]
```

## bgpfc

Done: COMPLIANCE.md "RFC 1997 / 4360 / 8092 — Communities" rows are `done`.
`crates/bgpfc-wire/src/community.rs` holds the values and constants;
`crates/bgpfc-rib/src/export.rs` (`export`) withholds NO_ADVERTISE routes from
all peers and NO_EXPORT / NO_EXPORT_SUBCONFED routes from external peers.
Policy syntax: `community` values are `asn:value` or `no-export`,
`no-advertise`, `no-export-subconfed` (docs/config.md). NOPEER has no keyword
or handling (match it as `65535:65284`). docs/bgp-rfcs.md notes an open RFC
8642 §6 item: docs/config.md does not yet say that `set community replace`
also drops well-known values.

```
policy CUSTOMER-IN {
    term tag { set community add 64500:100; action accept; }
}
```

## Differences that matter

- None of the four acts on NOPEER; all accept it as a plain value.
- BIRD can turn RFC 1997 handling off (`interpret communities off`); FRR,
  GoBGP and bgpfc always apply it (FRR and GoBGP skip it between
  route-server clients).
- FRR can stop sending communities per neighbor (`no neighbor X
  send-community`); BIRD, GoBGP and bgpfc need a policy that strips them.
- Without confederations (bgpfc), NO_EXPORT and NO_EXPORT_SUBCONFED behave
  the same.
