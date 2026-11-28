# AS-path filtering

AS-path filters match a route's AS_PATH against a pattern: "learned directly
from AS X", "originated by AS X", "passes through AS X", "path contains a
private or reserved ASN", "path longer than N". They are used for customer
filtering when prefix lists are impractical, for bogon-ASN filtering, and to
pick routes for prepending or local-pref changes. Engines differ: Cisco-style
regular expressions over the path as text, token-based masks, or
special-cased fast paths.

## Standards

| Document | Title | Notes |
|---|---|---|
| — | — | No RFC defines AS-path patterns; they are local policy. |
| RFC 4271 §4.3, §5.1.2 | A Border Gateway Protocol 4 (BGP-4) | AS_PATH segments (AS_SEQUENCE, AS_SET) |
| RFC 7454 §6.3 | BGP Operations and Security | filtering on AS path |
| RFC 7607, RFC 6996, RFC 7300 | AS 0; private-use and last ASNs | common bogon-ASN lists |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `bgpmask` `[= ... =]` with `*`, `?`, `+`, ranges, sets; `bgppath` methods (`first`, `last`, `len`, membership) |
| FRR 10.9-dev | yes | `bgp as-path access-list` with POSIX regex and `_`; `match as-path`, `match as-path-count`, `neighbor X filter-list` |
| GoBGP 4.11 | yes | `as-path-sets` with Go (RE2) regex and `_`; fast paths for `^N_`, `_N$`, `_N_`, `^N$`; `as-path-length` condition |
| bgpfc | done | `match as-path "..."`: own ASN-token regex, Thompson NFA, bounded time (docs/config.md, "AS-path regular expressions") |

## BIRD

There is no regex. A `bgpmask` `[= ... =]` matches the whole path token by
token: an ASN matches itself, `?` any one ASN, `*` any (possibly empty)
sequence, `+` one or more of the preceding element; elements may be integer
expressions, ranges `3..5` and sets `[3, 5, 7]`. Other tests are operators on
`bgp_path` (`bgppath`): `.first` (neighbor AS), `.last` (origin AS; 0 if the
path ends in an AS_SET), `.last_nonaggregated`, `.len`, `N ~ bgp_path` (ASN
in path), `bgp_path ~ INTSET` (any ASN in a set). Sources: `bird doc/bird.sgml`
(chapter "Filters" › "Data types": `bgppath`, `bgpmask`; "Operators").

```bird
define BOGON_ASNS = [ 0, 23456, 64496..131071, 4200000000..4294967295 ];

filter peer_in {
	if bgp_path ~ BOGON_ASNS then reject "bogon ASN in path";
	if bgp_path.first != 65010 then reject;
	if bgp_path.len > 50 then reject;
	if bgp_path ~ [= 65010 * 64600 =] then bgp_local_pref = 90;
	accept;
}
```

## FRR

`bgp as-path access-list NAME [seq N] permit|deny REGEX` entries are POSIX
1003.2 extended regexes (`regcomp`, or PCRE/PCRE2 POSIX wrappers with
`--enable-pcreposix` / `--enable-pcre2posix`) run against the path as text.
`_` matches a space, comma, `{`, `}`, `(`, `)`, start or end, so `_65010_`
matches the ASN as a token. Use in route-maps with `match as-path NAME`, or
directly with `neighbor X filter-list NAME in|out`; `match as-path-count N`
compares the path length. AS-path lists also drive `set as-path exclude
as-path-access-list` and `set as-path replace as-path-access-list`. Sources:
`frr doc/user/bgp.rst` (§ "AS Path Access Lists", § "Bogon ASN filter policy
configuration example", § "Using AS Path in Route Map", § "BGP Regular
Expressions", `neighbor PEER filter-list`), `frr bgpd/bgp_regex.c`,
`frr configure.ac`.

```frr
bgp as-path access-list BOGON-ASN permit _0_
bgp as-path access-list BOGON-ASN permit _23456_
bgp as-path access-list BOGON-ASN permit _(6449[6-9]|64[5-9][0-9][0-9]|65[0-9][0-9][0-9])_
bgp as-path access-list FROM-65010 permit ^65010_
!
route-map PEER-IN deny 10
 match as-path BOGON-ASN
route-map PEER-IN permit 20
 match as-path FROM-65010
```

## GoBGP

`as-path-sets` hold patterns "compatible with Quagga and Cisco", where `_`
expands to `(^|[,{}() ]|$)`. Four shapes are not run as regexes but compiled
to direct checks (`singleAsPathMatch`): `^N_` (leftmost), `_N$` (origin),
`_N_` (anywhere), `^N$` (only). Everything else uses Go's `regexp` (RE2,
linear time). `match-as-path-set` takes `any`/`all`/`invert`; a separate
`as-path-length` condition compares the length with `eq`/`ge`/`le`. Sets can
be changed at run time with `gobgp policy as-path add`. Sources:
`gobgp docs/sources/policy.md` (§ "as-path-sets", match-as-path-length),
`gobgp internal/pkg/table/policy.go` (`ASPATH_REGEXP_MAGIC`,
`NewSingleAsPathMatch`).

```toml
[[defined-sets.bgp-defined-sets.as-path-sets]]
  as-path-set-name = "from-65010"
  as-path-list = ["^65010_"]

[[policy-definitions]]
  name = "peer-in"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.bgp-conditions.match-as-path-set]
      as-path-set = "from-65010"
      match-set-options = "invert"
    [policy-definitions.statements.actions]
      route-disposition = "reject-route"
```

## bgpfc

Done (AGENTS.md §3 "Policy (v1)"; docs/config.md, "AS-path regular
expressions"; `crates/bgpfc-policy/src/regex.rs`). `match as-path "..."`
treats each ASN as one token: `65001`, `.`, `[64512-65534 1 2]`, `[^...]`,
`^`, `$`, `*`, `+`, `?`, `( )`, `|`; space and `_` only separate tokens.
Without `^` the pattern matches anywhere. AS_SET members are matched as a
sequence. The engine simulates a Thompson NFA, so time is bounded by pattern
size times path length; patterns over 4096 NFA instructions are rejected at
load. There is no path-length condition and no AS-path rewriting besides
`set as-path prepend`.

```
policy PEER-IN {
    term bogon { match as-path "[0 23456 64496-131071 4200000000-4294967295]"; action reject; }
    term peer  { match as-path "^65010"; action accept; }
}
```

## Differences that matter

- FRR and GoBGP match characters, so ASN ranges must be written as digit
  regexes; BIRD and bgpfc match whole ASNs and take numeric ranges.
- `_` means a token boundary in FRR and GoBGP but is just a separator in
  bgpfc; a FRR pattern `^65010_` and bgpfc's `^65010` are equivalent.
- BIRD masks are anchored at both ends; the others match anywhere unless
  anchored.
- Catastrophic patterns: GoBGP (RE2) and bgpfc (NFA) are linear; FRR
  depends on the libc or PCRE regex engine.
- FRR and GoBGP have a path-length match; BIRD uses `bgp_path.len`;
  bgpfc has none.
