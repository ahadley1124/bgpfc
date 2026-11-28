# Community matching and manipulation in policy

Policies read communities to decide what to do with a route (customer
action communities, informational tags, BLACKHOLE, GRACEFUL_SHUTDOWN) and
write them to tag routes or to strip tags before sending them on. This page
covers the policy side for all three kinds: standard (RFC 1997), extended
(RFC 4360) and large (RFC 8092): how lists are defined, how values are
matched (exact, wildcard, regex, any/all), and how add, delete and replace
work. The attributes themselves are described in `bgp-communities`,
`bgp-extended-communities` and `bgp-large-communities`.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 1997 | BGP Communities Attribute | standard communities |
| RFC 4360 | BGP Extended Communities Attribute | extended communities |
| RFC 8092 | BGP Large Communities Attribute | large communities |
| RFC 8642 | Policy Behavior for Well-Known BGP Communities | how "set"/"replace" should treat well-known values |
| RFC 8195 | Use of BGP Large Communities | action/informational conventions |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `clist`/`eclist`/`lclist` with `~`, `add`, `delete`, `filter`, `empty`, `min`/`max`, typed sets with ranges and `*` |
| FRR 10.9-dev | yes | standard/expanded community, extcommunity and large-community lists; `match ... [exact-match\|any]`; `set community ... additive`, `set comm-list add\|delete\|replace` |
| GoBGP 4.11 | yes | community/ext/large sets (regex allowed), `any`/`all`/`invert`, `community-count`; `add`/`remove`/`replace` |
| bgpfc | partial | exact single-value `match`; `set ... add\|remove\|replace` lists; no sets, wildcards or regex |

## BIRD

The three attributes are lists you can test and edit directly.
`(64500, 100) ~ bgp_community` tests one value; `bgp_community ~ SET` is true
when any member is in a pair set such as `[(64500, *)]` or `[(64500,
100..199)]`. `add` takes a value or a list (union), `delete` a value, set or
list (difference), `filter` keeps only members of a set (intersection),
`empty` clears; `.len`, `.min`, `.max` help pick a value out of a range
(e.g. `filter(bgp_community, [(64500, 1000..1099)]).min`), and `for` loops
over members. EC sets use `(rt, 64500, *)`, LC sets `(64500, 20..30, *)`
(wildcards only in trailing fields). Sources: `bird doc/bird.sgml` (chapter
"Filters" › "Data types": `pair`, `ec`, `lc`, sets, `clist`, `eclist`,
`lclist`; "Operators"; "Control structures").

```bird
filter customer_in {
	if (64500, 666) ~ bgp_community then reject;
	if bgp_community ~ [(64500, 2100..2400)] then
		bgp_local_pref = filter(bgp_community, [(64500, 2100..2400)]).min.data - 2000;
	bgp_community.delete([(64500, *)]);
	bgp_large_community.delete([(64500, *, *)]);
	bgp_community.add((64500, 3100));
	accept;
}
```

## FRR

Named lists, each `standard` (exact values; usable for match and for `set
comm-list`) or `expanded` (regex on the text form; for matching and, in the code
(`bgp_clist.c`), for `... delete`, though the guide documents `set comm-list`
with standard lists only):
`bgp community-list`, `bgp extcommunity-list` (values need a `rt`, `soo`,
`nt` or `color` keyword), `bgp large-community-list`. Numbered lists 1-99 are
standard, 100-500 expanded. Entries are permit/deny, first match wins, no
match is deny. Route-maps: `match community LIST [exact-match]`,
`match extcommunity LIST [exact-match|any]`, `match large-community LIST
[exact-match]`, `match community-limit N`, `match alias NAME`; `set community
VALUES [additive]` (replaces without `additive`, `none` removes),
`set comm-list add|delete|replace LIST`, `set extcommunity rt|soo|...`,
`set extended-comm-list delete LIST`, `set large-community VALUES
[additive]`, `set large-comm-list delete LIST`. `bgp community alias` names
values for display. Sources: `frr doc/user/bgp.rst` (§ "Community Lists",
"Numbered Community Lists", "Community alias", "Using Communities in Route
Maps", "Extended Community Lists", "Large Community Lists", "Large
Communities in Route Map").

```frr
bgp community-list standard RTBH permit 64500:666
bgp community-list expanded PREFMOD permit 64500:2[1-4]00
bgp community-list expanded OURS permit 64500:.*
!
route-map CUSTOMER-IN deny 10
 match community RTBH
route-map CUSTOMER-IN permit 20
 match community PREFMOD
 set local-preference 150
 on-match next
route-map CUSTOMER-IN permit 30
 set comm-list delete OURS
 set community 64500:3100 additive
```

## GoBGP

`community-sets`, `ext-community-sets` and `large-community-sets` hold
values or regular expressions (the guide says POSIX 1003.2 for standard
communities; the code compiles all of them with Go's `regexp`; for
ext-communities the `RT:`/`SoO:` tag itself is not a regex). Conditions `match-community-set`, `match-ext-community-set`,
`match-large-community-set` take `any`, `all` or `invert`; `community-count`
compares the number of communities. Actions `set-community`,
`set-ext-community`, `set-large-community` take `options = "add"|"remove"|
"replace"` and a `communities-list`; `remove` accepts regexes. Well-known
names (`no-export`, `blackhole`, ...) are accepted. Sets can be edited at run
time (`gobgp policy community add ...`). Sources: `gobgp docs/sources/policy.md`
(§ "community-sets", "ext-community-sets", policy-definitions),
`gobgp docs/sources/configuration.md`, `gobgp internal/pkg/table/policy.go`
(`ParseCommunity`, `ParseCommunityRegexp`).

```toml
[[defined-sets.bgp-defined-sets.community-sets]]
  community-set-name = "rtbh"
  community-list = ["64500:666"]

[[policy-definitions]]
  name = "customer-in"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.bgp-conditions.match-community-set]
      community-set = "rtbh"
      match-set-options = "any"
    [policy-definitions.statements.actions]
      route-disposition = "reject-route"
  [[policy-definitions.statements]]
    [policy-definitions.statements.actions.bgp-actions.set-community]
      options = "remove"
      [policy-definitions.statements.actions.bgp-actions.set-community.set-community-method]
        communities-list = ["^64500:.*$"]
```

## bgpfc

Partial relative to the others (AGENTS.md §3 "Policy (v1)"; docs/config.md,
"Policies" and value syntax; `crates/bgpfc-policy/src/lib.rs`). `match
community V`, `match ext-community V`, `match large-community V` each test
one exact value; several `match` lines in a term are ANDed, so "any of" needs
one term per value. `set community|ext-community|large-community
add|remove|replace V...` edits the list (exact values). There are no named
community sets, ranges, wildcards, regexes, "all"/"exact" options or
community counts. Well-known keywords: `no-export`, `no-advertise`,
`no-export-subconfed`. docs/bgp-rfcs.md notes that docs/config.md does not
yet say `replace` also drops well-known values (RFC 8642 §6).

```
policy CUSTOMER-IN {
    term rtbh    { match community 64500:666; action reject; }
    term pref150 { match community 64500:2150; set local-pref 150; action next; }
    term tag     { set community remove 64500:2150; set community add 64500:3100; action accept; }
}
```

## Differences that matter

- Deleting "all of our communities" is one statement in BIRD (`delete([(64500,
  *)])`), FRR (`set comm-list ... delete` with an expanded list) and GoBGP
  (`remove` with a regex); bgpfc must list every value.
- FRR's expanded large-community match runs a regex over the whole sorted
  attribute string; GoBGP and BIRD test individual values.
- `set community` without `additive` in FRR replaces the whole attribute,
  well-known values included; GoBGP `replace` and bgpfc `replace` do the
  same.
- BIRD can compute with community values (`.min`, `.data`, arithmetic);
  the others can only match and set constants.
