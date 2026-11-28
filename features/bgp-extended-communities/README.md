# BGP extended communities

The Extended Communities attribute (type 16, optional transitive) carries
8-octet values with a type and sub-type: route targets and route origins
(site of origin) for VPNs, link bandwidth, encapsulation, flowspec actions,
and operator-defined values. The type's high bit pair says whether the value
is IANA- or locally assigned and whether it is transitive across ASes. RFC
5668 adds a 4-octet-AS form; RFC 5701 defines a separate attribute (type 25)
with 20-octet IPv6-address-specific values. Outside VPNs, operators use them
mostly as a wider community space and for link bandwidth.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4360 | BGP Extended Communities Attribute | two-octet AS, IPv4 and opaque types; §6 non-transitive values stay in the AS |
| RFC 5668 | 4-Octet AS Specific BGP Extended Community | type 0x02 / 0x42 |
| RFC 5701 | IPv6 Address Specific BGP Extended Community Attribute | attribute type 25, 20-octet values |
| RFC 7153 | IANA Registries for BGP Extended Communities | type/sub-type registries |
| RFC 7606 §7.14 | Revised Error Handling for BGP UPDATE Messages | length not a multiple of 8 is treat-as-withdraw |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | `bgp_ext_community` eclist; `rt`/`ro`/`generic`/`unknown` kinds, AS2/AS4/IPv4 forms; no RFC 5701 attribute |
| FRR 10.9-dev | yes | `bgpd`: rt, soo, nt, color, bandwidth, EVPN; IPv6-specific (type 25) used only for flowspec `rt6 redirect import` and link bandwidth |
| GoBGP 4.11 | yes | RT/SoO/encap/LB/validation types, 4-octet AS, IPv6-specific values in type 25 |
| bgpfc | partial | RFC 4360 and 5668 `done`; RFC 5701 not parsed (relayed as unknown) |

## BIRD

`bgp_ext_community` is an `eclist` of `ec` values written `(kind, key,
value)`. Kinds are `rt`, `ro`, `generic` and `unknown N`; the key may be a
2-octet AS, a 4-octet AS (RFC 5668, value then limited to 16 bits) or an
IPv4 address. Sets use ranges and wildcards such as `(rt, 64500, *)`. BIRD
has no knowledge of attribute type 25: it is kept and passed on as an
unknown optional transitive attribute and is not visible to filters as
communities. Sources: `bird doc/bird.sgml` (§ "Data types": `ec`, `eclist`,
sets; § "BGP" › "Attributes": `bgp_ext_community`; § "BGP" › "Supported
standards" lists RFC 4360 and 5668), `bird lib/attrs.h` (`ec_as2`, `ec_as4`,
`ec_ip4`), `bird filter/config.Y` (`ec_kind`).

```bird
filter set_soo {
	bgp_ext_community.delete([(ro, 64500, *)]);
	bgp_ext_community.add((ro, 64500, 10));
	if (rt, 4200000001, 5) ~ bgp_ext_community then reject;
	accept;
}
```

## FRR

Extended communities are written `AS:VAL` or `IP-Address:VAL` with a type
keyword (`rt`, `soo`, `nt`, `color`) in standard extcommunity-lists; expanded
lists match a regex against the text form (`RT:65001:100`). Route-maps
`set extcommunity rt|soo|nt|color|bandwidth|none`, `set extended-comm-list
delete`, `match extcommunity` and `match extcommunity-limit`. `bgpd` stores
the IPv6-address-specific attribute (type 25) separately
(`bgp_attr_get_ipv6_ecommunity`) and uses it for `rt6 redirect import` route targets
in flowspec VRFs and for IPv6 link bandwidth; there
is no route-map `set` for arbitrary IPv6-specific values. Sending is
controlled by `neighbor X send-community extended`. Sources:
`frr doc/user/bgp.rst` (§ "Extended Communities Attribute", § "Extended
Community Lists", § "BGP Extended Communities in Route Map"),
`frr doc/user/flowspec.rst`, `frr bgpd/bgp_ecommunity.c`, `frr bgpd/bgp_attr.h`.

```frr
bgp extcommunity-list standard CUST-RT permit rt 64500:100
!
route-map CUST-IN permit 10
 match extcommunity CUST-RT
 set extcommunity soo 64500:10
route-map CUST-IN permit 20
```

## GoBGP

Ext-community sets and `set-ext-community` take `RT:`, `SoO:`, `encap:` and
`LB:` strings; RT and SoO values may be 2-octet AS, 4-octet AS (asplain or
asdot), IPv4 or IPv6 global administrators (`ParseExtendedCommunity`). On
`set-ext-community`, 20-octet IPv6-address-specific values go into the type
25 attribute and 8-octet ones into type 16 (`internal/pkg/table/policy.go`).
Matching supports Go regular expressions after the sub-type tag. Sources:
`gobgp docs/sources/policy.md` (§ "ext-community-sets"),
`gobgp pkg/packet/bgp/bgp.go` (`EC_TYPE_*`, `IPv6AddressSpecificExtended`),
`gobgp internal/pkg/table/path.go`.

```toml
[[defined-sets.bgp-defined-sets.ext-community-sets]]
  ext-community-set-name = "cust-rt"
  ext-community-list = ["RT:64500:100", "RT:4200000001:5"]

[[policy-definitions]]
  name = "set-soo"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.bgp-conditions.match-ext-community-set]
      ext-community-set = "cust-rt"
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"
    [policy-definitions.statements.actions.bgp-actions.set-ext-community]
      options = "add"
      [policy-definitions.statements.actions.bgp-actions.set-ext-community.set-ext-community-method]
        communities-list = ["SoO:64500:10"]
```

## bgpfc

Partial. RFC 4360 rows in COMPLIANCE.md "RFC 1997 / 4360 / 8092 —
Communities" are `done`, including §6 (non-transitive values are not sent to
external peers, `crates/bgpfc-rib/src/export.rs`). `crates/bgpfc-wire/src/community.rs`
(`ExtendedCommunity`) gives typed forms `as2:SUB:ASN:LOCAL`,
`as4:SUB:ASN:LOCAL` (RFC 5668, docs/bgp-rfcs.md `done`) and
`ipv4:SUB:ADDR:LOCAL`, with `nt-` for non-transitive, or `0x` + 16 hex digits
for any other type (docs/config.md, value syntax). RFC 5701 is `no` in
docs/bgp-rfcs.md: attribute 25 is passed on as an unrecognised optional
transitive attribute. Matching is exact only.

```
policy CUST-IN {
    term rt { match ext-community as2:2:64500:100; set ext-community add as2:3:64500:10; action accept; }
}
```

## Differences that matter

- Only GoBGP lets policy match and set arbitrary IPv6-address-specific
  values; FRR uses them for specific features, BIRD and bgpfc just relay
  the attribute.
- Text forms differ: BIRD `(rt, 64500, 100)`, FRR `rt 64500:100`, GoBGP
  `RT:64500:100`, bgpfc `as2:2:64500:100` (sub-type explicit).
- BIRD and bgpfc can express any type (`generic`/`unknown N`, hex); FRR and
  GoBGP only the types they have keywords for.
- FRR and GoBGP match with regular expressions; BIRD uses ranges and `*`
  in sets; bgpfc matches one exact value per clause.
