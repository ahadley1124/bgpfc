# Local AS and AS_PATH overrides

A family of per-neighbor knobs that bend the normal AS_PATH rules: present a
different AS to one neighbor (`local-as`, with `no-prepend`, `replace-as`,
`dual-as` for AS migrations), accept routes that contain our own AS
(`allowas-in`, for sites of one customer AS joined by a provider), rewrite
the peer's AS to ours on export (`as-override`), and strip private ASNs before
sending to the Internet (`remove-private-as`). They are common in provider
edge, migration and hub-and-spoke designs, and each one weakens AS-path loop
detection in some way.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §5.1.2, §9.1.2 | A Border Gateway Protocol 4 (BGP-4) | the rules these knobs override (prepend, AS loop) |
| RFC 7705 | Autonomous System Migration Mechanisms and Their Effects on the BGP AS_PATH Attribute | describes `local-as`, `no-prepend`, `replace-as`, `dual-as` |
| RFC 6996, RFC 7300 | AS Reservation for Private Use; Reservation of Last AS Numbers | the private ranges `remove-private-as` acts on |

None of the three projects cites RFC 7705.

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | per-protocol `local as`, `allow local as [n]`; private-AS removal and overrides only in filters |
| FRR 10.9-dev | yes | `bgpd`: `local-as [no-prepend [replace-as [dual-as]]]`, `allowas-in`, `as-override`, `remove-private-AS [all] [replace-AS]` |
| GoBGP 4.11 | partial | `local-as`, `allow-own-as`, `replace-peer-as`, `remove-private-as = "all"\|"replace"`; no `no-prepend` / `dual-as` |
| bgpfc | todo | one global `local-as`; RFC 7705 is `later` (RESOURCES.md, docs/bgp-rfcs.md) |

## BIRD

BIRD has no global AS: every BGP protocol states its own `local [ip] as N`,
and only that AS is prepended on export. Running sessions with different
local ASes is supported, but BIRD warns that paths then need manual tweaking
in filters. `allow local as [N]` lets received paths contain the local AS up
to N times (no argument: no check). There is no `as-override`,
`remove-private-as` or `dual-as`; the filter language does it with
`bgp_path.delete(...)`, `bgp_path.filter(...)` and `bgp_path.prepend(...)`.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol options": `local`,
`allow local as`; § "Data types": `bgppath`), `bird proto/bgp/attrs.c`.

```bird
define PRIVATE_ASNS = [ 64512..65534, 4200000000..4294967294 ];

protocol bgp upstream {
	local 192.0.2.1 as 64999;		# AS presented to this neighbor
	neighbor 192.0.2.2 as 65010;
	allow local as 1;
	ipv4 {
		import all;
		export filter { bgp_path.delete(PRIVATE_ASNS); accept; };
	};
}
```

## FRR

All four are `bgpd` neighbor commands, allowed on eBGP peers only.

- `neighbor X local-as N [no-prepend [replace-as [dual-as]]]`: present N; by
  default N is prepended to received paths and, after the real AS, to sent
  ones. `no-prepend` stops the inbound prepend, `replace-as` sends only N,
  `dual-as` accepts the session with either AS.
- `neighbor X allowas-in [(1-10)|origin]`, and `allowas-in route-map NAME`
  to limit it to matching routes.
- `neighbor X as-override` replaces the neighbor's AS in sent paths with ours.
- `neighbor X remove-private-AS [all] [replace-AS]`: without `all` it acts
  only when the whole path is private; peer-AS instances are kept to preserve
  loop detection. The user guide does not document this command; it is in
  `bgpd/bgp_vty.c`.

Route-map actions add `set as-path exclude`, `set as-path replace`,
`set as-path prepend [last-as N]`. Sources: `frr doc/user/bgp.rst`
(§ "Configuring Peers", § "Using AS Path in Route Map"),
`frr bgpd/bgp_vty.c`, `frr bgpd/bgp_route.c` (`bgp_peer_remove_private_as`,
`bgp_peer_as_override`).

```frr
router bgp 65000
 neighbor 192.0.2.2 remote-as 65010
 neighbor 192.0.2.2 local-as 64999 no-prepend replace-as
 neighbor 198.51.100.2 remote-as 65020
 !
 address-family ipv4 unicast
  neighbor 192.0.2.2 remove-private-AS all
  neighbor 198.51.100.2 as-override
  neighbor 198.51.100.2 allowas-in 1
 exit-address-family
```

## GoBGP

`local-as` in `[neighbors.config]` overrides `global.config.as` for that
session; only that AS is prepended (there is no dual prepend, `no-prepend` or
`dual-as`). `[neighbors.as-path-options.config]` has `allow-own-as` (count of
own AS tolerated; the confederation ID also counts as own AS) and
`replace-peer-as` (rewrite the peer's AS to ours on export, i.e.
as-override). `remove-private-as = "all"` deletes private ASNs from the
whole path; `"replace"` replaces each with the local AS; both apply only to
eBGP. Policy adds `set-as-path-prepend` (with `last-as`). Sources:
`gobgp docs/sources/configuration.md`, `gobgp pkg/config/oc/bgp_configs.go`
(`AsPathOptionsConfig`, `RemovePrivateAsOption`),
`gobgp internal/pkg/table/path.go` (`RemovePrivateAS`, `ReplaceAS`),
`gobgp pkg/server/peer.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-as = 65010
    local-as = 64999
    remove-private-as = "all"
  [neighbors.as-path-options.config]
    allow-own-as = 1
    replace-peer-as = true
```

## bgpfc

Out of scope until the maintainer says otherwise: RFC 7705 is listed under
"Later: features" in RESOURCES.md, and docs/bgp-rfcs.md notes "There is no
per-neighbor `local-as`." The global `local-as` (docs/config.md) is used on
every session. A received path containing the local AS is always excluded
(`crates/bgpfc-rib/src/lib.rs`, RFC 4271 §9.1.2); there is no allowas-in.
Policy can only prepend (`set as-path prepend`); there is no delete or
replace. `allow-as-set` is unrelated: it accepts AS_SET (RFC 9774).

## Differences that matter

- FRR's plain `local-as` prepends both ASes on export and the local-as on
  receipt; BIRD's and GoBGP's per-session AS behaves like FRR's
  `no-prepend replace-as` (only that AS appears).
- FRR `remove-private-AS` without `all` does nothing on a mixed path; GoBGP
  `"all"` and BIRD's `delete` remove every private ASN regardless.
- FRR's `allowas-in` without a count allows 3 occurrences (`BGP_ALLOWAS_IN_DEFAULT`); GoBGP's `allow-own-as` and
  BIRD's `allow local as` default to 0.
- Only FRR has `dual-as` for a hitless migration of the session's AS.
