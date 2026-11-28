# BGP large communities

Large communities (attribute type 32, optional transitive) are 12-octet
values written `global:local1:local2`, each part 32 bits. They exist because
RFC 1997 communities have only 16 bits for the ASN and cannot name a 4-octet
AS. RFC 8195 describes the usual conventions: the global part is the ASN of
the network that defines the meaning, `local1` a function (informational
tag, "prepend to AS X", "do not announce to AS X", set local-pref), and
`local2` its parameter. They are widely used at IXPs and by transit
providers.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8092 | BGP Large Communities Attribute | no duplicates sent; duplicates removed on receipt; length multiple of 12 |
| RFC 8195 | Use of BGP Large Communities | informational; usage conventions |
| RFC 7606 | Revised Error Handling for BGP UPDATE Messages | RFC 8092 §6 applies treat-as-withdraw |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `bgp_large_community` lclist, `lc` sets with ranges/wildcards |
| FRR 10.9-dev | yes | `bgpd`: large-community-list standard/expanded, `set large-community`, cites RFC 8195 |
| GoBGP 4.11 | yes | `large-community-sets`, `set-large-community` add/replace/remove (regex for remove) |
| bgpfc | done | COMPLIANCE.md "RFC 1997 / 4360 / 8092 — Communities" (RFC 8092 rows) |

## BIRD

`bgp_large_community` is an `lclist` of `lc` triplets `(asn, data1, data2)`,
with `.asn`, `.data1`, `.data2` accessors and the same `add`, `delete`,
`filter`, `~` operations as `clist`. LC sets allow ranges and wildcards when
later fields are wildcards: `(64500, 20..30, *)` is valid, `(64500, *,
20..30)` is not. Sources: `bird doc/bird.sgml` (§ "Data types": `lc`,
`lclist`, sets; § "BGP" › "Attributes": `bgp_large_community`).

```bird
filter rs_actions {
	if (64500, 0, 65010) ~ bgp_large_community then reject;   # do not announce to AS65010
	bgp_large_community.delete([(64500, *, *)]);               # strip our action tags
	bgp_large_community.add((64500, 1, 1));                    # informational: learned at IXP 1
	accept;
}
```

## FRR

`bgp large-community-list standard NAME permit|deny G:L1:L2` and `expanded`
lists, where the regex runs over the whole attribute as a string sorted from
lowest to highest. Route-maps: `match large-community LIST [exact-match]`,
`set large-community VALUE... [additive]` (without `additive` it replaces),
`set large-comm-list delete LIST`. Expanded lists are only for matching.
Sending follows `neighbor X send-community` (enabled by default). The guide cites RFC
8195 for the function/parameter convention. Sources: `frr doc/user/bgp.rst`
(§ "Large Communities Attribute", § "Large Community Lists", § "Large
Communities in Route Map").

```frr
bgp large-community-list standard NO-TO-65010 permit 64500:0:65010
bgp large-community-list expanded OURS permit 64500:.*
!
route-map TO-65010 deny 10
 match large-community NO-TO-65010
route-map TO-65010 permit 20
 set large-comm-list delete OURS
```

## GoBGP

`large-community-sets` hold `G:L1:L2` strings (regular expressions allowed);
`match-large-community-set` with `any`/`all`/`invert`;
`set-large-community` with `options = "add"|"replace"|"remove"`, where remove
accepts regular expressions such as `"^200:"`. Sources:
`gobgp docs/sources/configuration.md` (large-community-policy example),
`gobgp docs/sources/policy.md` (§ "Policy Structure"),
`gobgp pkg/config/oc/bgp_configs.go` (`SetLargeCommunity`, `MatchLargeCommunitySet`).

```toml
[[defined-sets.bgp-defined-sets.large-community-sets]]
  large-community-set-name = "no-to-65010"
  large-community-list = ["64500:0:65010"]

[[policy-definitions]]
  name = "to-65010"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.bgp-conditions.match-large-community-set]
      large-community-set = "no-to-65010"
      match-set-options = "any"
    [policy-definitions.statements.actions]
      route-disposition = "reject-route"
```

## bgpfc

Done: the RFC 8092 rows of COMPLIANCE.md "RFC 1997 / 4360 / 8092 —
Communities" are `done` (decode with duplicate removal and §6 error
handling, canonical display), in `crates/bgpfc-wire/src/community.rs`
(`LargeCommunity`, `decode_large_communities`). Policy has `match
large-community G:L1:L2` and `set large-community add|remove|replace ...`
(docs/config.md); matching is one exact value per clause, with no ranges or
wildcards, so RFC 8195-style "strip all of ours" needs every value listed.

```
policy TO-65010 {
    term block { match large-community 64500:0:65010; action reject; }
    term rest  { set large-community remove 64500:1:1; action accept; }
}
```

## Differences that matter

- FRR's expanded list and `match large-community` regex run over the whole
  sorted attribute string; GoBGP matches each value; BIRD uses typed sets.
- FRR expanded lists cannot be used in `set`, but `set large-comm-list ...
  delete` takes any list; GoBGP's `remove` takes regexes; BIRD deletes by set.
- bgpfc has no wildcard match or delete, so RFC 8195 action schemes need
  one term per value.
