# Prefix lists and prefix sets

A prefix list matches a route's destination against a list of prefixes, each
with an optional range of accepted lengths (`ge`/`le`). It is the basic tool
for customer and peer filtering (accept only registered prefixes, reject
bogons and too-specific routes) and appears in nearly every BGP import
policy. Implementations differ in whether entries are ordered permit/deny
rules or a plain set, and in how the length range is written.

## Standards

| Document | Title | Notes |
|---|---|---|
| — | — | No RFC defines prefix lists; they are local policy (RFC 4271 §9.1). |
| RFC 7454 | BGP Operations and Security | BCP 194; recommends prefix filtering on every eBGP session |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | prefix sets `[ net{low,high}, net+, net- ]`, usually via `define`; `~` / `!~` in filters |
| FRR 10.9-dev | yes | `ip prefix-list` / `ipv6 prefix-list` with `seq`, permit/deny, `ge`/`le`; used by route-maps and `neighbor X prefix-list` |
| GoBGP 4.11 | yes | `prefix-sets` with `masklength-range "a..b"`; `any`/`invert` in conditions |
| bgpfc | done | `prefix-list NAME { prefix [ge N] [le N]; }`, `match prefix` / `match prefix-list` (docs/config.md) |

## BIRD

A prefix set literal is a list of patterns `addr/len{low,high}`: a prefix
matches when its first `min(len, len2)` bits agree and its length is in
`low..high`. Shorthands: `addr/len+` (the prefix and all subnets),
`addr/len-` (the prefix and all supernets); a bare `addr/len` is exact. The
manual maps Cisco-style `ge`/`le` to the `{low,high}` form. IPv4 and IPv6
cannot be mixed in one set. Sets are written inline or named with `define`
and tested with `net ~ SET`. There are no deny entries; negation is `!~` or
`if ... then reject`. Sources: `bird doc/bird.sgml` (chapter "Filters" ›
"Data types": `prefix`, sets; "Operators"; § "Global options": `define`).

```bird
define BOGONS_V4 = [ 0.0.0.0/8+, 10.0.0.0/8+, 100.64.0.0/10+, 127.0.0.0/8+,
                     169.254.0.0/16+, 172.16.0.0/12+, 192.168.0.0/16+,
                     224.0.0.0/3+, 0.0.0.0/0{25,32} ];
define CUST_V4 = [ 203.0.113.0/24{24,24}, 198.51.100.0/22{22,24} ];

filter customer_in {
	if net ~ BOGONS_V4 then reject;
	if net ~ CUST_V4 then accept;
	reject;
}
```

## FRR

`ip prefix-list NAME [seq N] permit|deny PREFIX [ge LEN] [le LEN]` (and
`ipv6 prefix-list`). Entries are checked in `seq` order (auto-numbered in
steps of 5) and the first match decides; no match is deny. Without `ge`/`le`
the length must match exactly. An undefined list acts as permit. Apply with
`match ip address prefix-list NAME` in a route-map or directly with
`neighbor X prefix-list NAME in|out`. Route-map prefix-tree optimisation
(on by default) indexes the prefix lists a route-map uses. Sources:
`frr doc/user/filter.rst` (§ "IP Prefix List"), `frr doc/user/routemap.rst`
(`match ip address prefix-list`, `route-map ... optimization`),
`frr doc/user/bgp.rst` (`neighbor PEER prefix-list NAME [in|out]`).

```frr
ip prefix-list BOGONS seq 5 permit 10.0.0.0/8 le 32
ip prefix-list BOGONS seq 10 permit 0.0.0.0/0 ge 25
ip prefix-list CUST seq 5 permit 203.0.113.0/24
ip prefix-list CUST seq 10 permit 198.51.100.0/22 le 24
!
route-map CUSTOMER-IN deny 10
 match ip address prefix-list BOGONS
route-map CUSTOMER-IN permit 20
 match ip address prefix-list CUST
```

## GoBGP

`[[defined-sets.prefix-sets]]` with `prefix-list` entries of `ip-prefix` and
optional `masklength-range = "min..max"`; a set holds either IPv4 or IPv6
prefixes. `match-prefix-set` takes `match-set-options = "any"` or
`"invert"`. There are no per-entry deny rules. Prefix sets can be added at
run time with `gobgp policy prefix add`. They also match RTC NLRI
(`rtc-prefix`) and the prefix inside VPN and EVPN type-2/5 routes. Sources:
`gobgp docs/sources/policy.md` (§ "prefix-sets"),
`gobgp docs/sources/cli-command-syntax.md`.

```toml
[[defined-sets.prefix-sets]]
  prefix-set-name = "cust-v4"
  [[defined-sets.prefix-sets.prefix-list]]
    ip-prefix = "203.0.113.0/24"
  [[defined-sets.prefix-sets.prefix-list]]
    ip-prefix = "198.51.100.0/22"
    masklength-range = "22..24"
```

```
$ gobgp policy prefix add cust-v4 192.0.2.0/24 24..24
```

## bgpfc

Done (AGENTS.md §3 "Policy (v1)"; docs/config.md, "Prefix entries").
`prefix-list NAME { PREFIX [ge N] [le N]; ... }` and inline `match prefix
PREFIX [ge N] [le N]`. A bare prefix matches exactly; `le` alone allows the
entry's length up to `le`; `ge` alone allows `ge` up to the address size.
Bounds must lie between the entry's length and the address size, and `ge`
must not exceed `le`. A list is a set (no deny entries, no sequence numbers);
negation is a term that rejects. Code: `crates/bgpfc-policy/src/prefix_list.rs`.

```
prefix-list BOGONS { 10.0.0.0/8 le 32; 0.0.0.0/0 ge 25; }
prefix-list CUST   { 203.0.113.0/24; 198.51.100.0/22 le 24; }
policy CUSTOMER-IN {
    term bogon { match prefix-list BOGONS; action reject; }
    term cust  { match prefix-list CUST; action accept; }
}
```

## Differences that matter

- FRR prefix lists are ordered permit/deny rules; BIRD, GoBGP and bgpfc
  have unordered sets and express "deny" in the surrounding policy.
- FRR treats a reference to an undefined prefix list as permit; bgpfc's
  validation rejects the configuration (`crates/bgpfc-config/src/validate.rs`).
- `ge` without `le`: FRR and bgpfc allow up to the full address length;
  BIRD has no `ge`, use `{ge,32}`; GoBGP needs an explicit `masklength-range`.
- BIRD and GoBGP forbid mixing IPv4 and IPv6 in one set.
