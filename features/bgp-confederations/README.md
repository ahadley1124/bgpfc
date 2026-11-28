# BGP confederations

A confederation splits one AS into several member ASes that run eBGP-like
sessions between them while the outside world sees a single AS, the
confederation identifier. Inside, AS_PATH carries AS_CONFED_SEQUENCE and
AS_CONFED_SET segments, which are stripped when a route leaves the
confederation; LOCAL_PREF, MED and NEXT_HOP pass between members as within
one AS. Operators use it, like route reflection, to avoid a full iBGP mesh,
or during mergers.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5065 | Autonomous System Confederations for BGP | obsoletes RFC 3065 |
| RFC 9774 | Deprecation of AS_SET and AS_CONFED_SET in BGP | AS_CONFED_SET is treat-as-withdraw unless configured |
| RFC 6793 §3, §6 | BGP Support for Four-Octet AS Number Space | no confederation segments in AS4_PATH |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `confederation`, `confederation member` per protocol |
| FRR 10.9-dev | yes | `bgpd`: `bgp confederation identifier/peers`; in code, only RFC listed in `about.rst` |
| GoBGP 4.11 | yes | `[global.confederation.config]` |
| bgpfc | out of scope | AGENTS.md §9 ("confederations"); codec knows the segment types |

## BIRD

`confederation <id>` turns on confederation behaviour and sets the identifier
(default 0, none); `confederation member yes` marks an eBGP neighbor as a
member of the same confederation (ignored on iBGP). `local as` is the member
AS. On export BIRD prepends AS_CONFED_SEQUENCE inside the confederation and
strips confederation segments when leaving it; both the member AS and the
identifier count as "own AS" for loop detection. Roles (RFC 9234) are not
recommended inside confederations. Sources: `bird doc/bird.sgml` (§ "BGP" ›
"Protocol options": `confederation`, `confederation member`, `local role`),
`bird proto/bgp/attrs.c` (`bgp_update_attrs`, `bgp_rte_update` loop checks).

```bird
protocol bgp member2 {
	local 10.0.0.1 as 65001;
	neighbor 10.0.0.2 as 65002;
	confederation 64500;
	confederation member yes;
	ipv4 { import all; export all; };
}
```

## FRR

`bgp confederation identifier ASN` and `bgp confederation peers ASN...` under
`router bgp <member-AS>`. Peers whose AS is in the peers list are of sort
"confed". The user guide documents neither command (only the RFC appears in
`about.rst`, plus `bgp bestpath as-path confed`, which counts confederation
segments in path length); they are defined in `bgpd/bgp_vty.c`. NO_EXPORT
stays inside the confederation; NO_EXPORT_SUBCONFED (`local-AS`) is not sent
to confederation peers. Sources: `frr bgpd/bgp_vty.c`
(`bgp_confederation_identifier`, `bgp_confederation_peers`), `frr bgpd/bgp_attr.c`,
`frr doc/user/bgp.rst` (§ "Route Selection", § "Communities Attribute").

```frr
router bgp 65001
 bgp router-id 10.0.0.1
 bgp confederation identifier 64500
 bgp confederation peers 65002 65003
 neighbor 10.0.0.2 remote-as 65002
 neighbor 192.0.2.1 remote-as 65010
```

## GoBGP

`[global.confederation.config]` with `enabled`, `identifier` and
`member-as-list` (the other member ASes). On export to an eBGP peer,
GoBGP prepends the local AS as a confederation segment when the peer is a
member and removes confederation segments otherwise. The confederation ID
counts as own AS in loop detection (`pkg/server/peer.go`). NO_EXPORT is
not applied towards members. Sources: `gobgp docs/sources/bgp-confederation.md`,
`gobgp internal/pkg/table/path.go` (`UpdatePathAttrs`, `removeConfedAs`),
`gobgp pkg/server/server.go` (`rejectedByWellKnownCommunities`).

```toml
[global.config]
  as = 65001
  router-id = "10.0.0.1"
[global.confederation.config]
  enabled = true
  identifier = 64500
  member-as-list = [ 65002 ]

[[neighbors]]
  [neighbors.config]
    peer-as = 65002
    neighbor-address = "10.0.0.2"
```

## bgpfc

Out of scope (AGENTS.md §9). `crates/bgpfc-wire/src/as_path.rs` decodes
AS_CONFED_SEQUENCE / AS_CONFED_SET and counts them as zero hops in path
length (COMPLIANCE.md, RFC 4271 §9.1.2.2 a); confederation segments in
AS4_PATH are discarded (COMPLIANCE.md, RFC 6793 §6). AS_CONFED_SET is
treat-as-withdraw unless `allow-as-set yes` (RFC 9774 rows). There is no
configuration for an identifier or members, and RFC 8481 §4 is `n/a` for
that reason.

## Differences that matter

- BIRD marks members per session (`confederation member`); FRR and GoBGP
  list member ASes globally.
- FRR's confederation commands are undocumented in the user guide; the
  only documented knob is `bgp bestpath as-path confed`.
- BIRD (`as_path_getlen`), GoBGP (`ASLen`) and bgpfc count confederation
  segments as zero in path length (RFC 5065 §5.3); only FRR can be told to
  count them, with `bgp bestpath as-path confed`.
