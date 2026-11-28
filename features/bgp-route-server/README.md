# BGP route server

A route server (RS) at an Internet exchange replaces a full mesh of eBGP
sessions between members. It redistributes routes between its clients
without inserting its own AS into AS_PATH and without changing NEXT_HOP or
MED, so traffic flows directly between members. Because each client may
apply its own policy, a full RS keeps a per-client view (a separate best path
per client) so that one client's filter does not hide a route from another.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7947 | Internet Exchange BGP Route Server | transparency rules, per-client path selection ("path hiding") |
| RFC 7948 | Internet Exchange BGP Route Server Operations | informational; operator guidance |
| RFC 9234 | Route Leak Prevention and Detection Using Roles | `rs-server` / `rs-client` roles; see `bgp-roles-and-otc` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `rs client`; per-client views via tables/pipes or `secondary` |
| FRR 10.9-dev | partial | `bgpd`: `route-server-client` gives transparency only; no per-client RIB in current code |
| GoBGP 4.11 | yes | `route-server-client`: one local RIB per client, transparent attributes |
| bgpfc | todo | RESOURCES.md "Later: features"; docs/bgp-rfcs.md marks RFC 7947 `later` |

None of the three cites RFC 7948.

## BIRD

`rs client` on a BGP protocol makes BIRD behave "like plain EBGP but ...
transparent": it does not prepend its AS and keeps MED, and `next hop keep`
defaults to on for route servers. BIRD says it implements RFC 7947 with an
ad-hoc design rather than the obsolete RFC 1863. Per-client best paths are
built either with one routing table per client linked by `pipe` protocols, or
with the channel option `secondary`, which exports the next-best route when
an export filter rejects the best one ("for route servers that need to
propagate different tables to each client"). `enforce first as` is off by
default because RS paths do not start with the RS's AS. Sources:
`bird doc/bird.sgml` (§ "BGP" › "Protocol options": `rs client`,
`enforce first as`; § "BGP" › "Channel configuration": `next hop keep`,
`secondary`; § "Routing table options": `sorted`).

```bird
ipv4 table rs4 { sorted yes; };	# `secondary` needs a sorted table

protocol bgp member_a {
	local 192.0.2.254 as 64500;
	neighbor 192.0.2.1 as 64501;
	rs client yes;
	ipv4 {
		table rs4;
		secondary yes;
		import filter rs_import_a;
		export filter rs_export_a;
	};
}
```

## FRR

`neighbor X route-server-client` (per address family) sets the transparent
mode: AS_PATH, NEXT_HOP and MED are not modified towards that peer
(`PEER_FLAG_RSERVER_CLIENT`, which also sets next-hop-unchanged), and RFC 1997
well-known communities are not enforced between two RS clients
(`subgroup_announce_check`). `doc/user/routeserver.rst` still describes a
"route server patch" that creates a Loc-RIB per RS client; no such per-client
RIB exists in current `bgpd` code, so per-client policy is done with outbound
route-maps (`match peer`, `call`) or with separate `router bgp ... view`
instances. Sources: `frr doc/user/routeserver.rst`, `frr doc/user/bgp.rst`
(§ "Views"), `frr bgpd/bgpd.c`, `frr bgpd/bgp_route.c`, `frr bgpd/bgp_attr.c`.

```frr
router bgp 64500
 bgp router-id 192.0.2.254
 neighbor 192.0.2.1 remote-as 64501
 neighbor 192.0.2.2 remote-as 64502
 !
 address-family ipv4 unicast
  neighbor 192.0.2.1 route-server-client
  neighbor 192.0.2.1 route-map RS-A-IN in
  neighbor 192.0.2.1 route-map RS-A-OUT out
  neighbor 192.0.2.2 route-server-client
 exit-address-family
```

## GoBGP

`route-server-client = true` gives each client its own local RIB ("GoBGP
implements multiple RIBs, that is, each peer has own local RIB";
`gobgp neighbor <addr> local` shows it). `UpdatePathAttrs` returns the path
unchanged for an RS client, and RFC 1997 well-known communities are not
applied to RS clients. Import/export policies are attached per client and do
not inherit global policy. `secondary-route = true` tries the next path when
export policy rejects the best one. Sources: `gobgp docs/sources/route-server.md`,
`gobgp docs/sources/policy.md` (§ "Route Server Policy Model", § 4.2),
`gobgp internal/pkg/table/path.go`, `gobgp pkg/server/server.go`,
`gobgp pkg/config/oc/bgp_configs.go` (`RouteServerConfig`).

```toml
[global.config]
  as = 64500
  router-id = "192.0.2.254"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.1"
    peer-as = 64501
  [neighbors.transport.config]
    passive-mode = true
  [neighbors.route-server.config]
    route-server-client = true
    secondary-route = true
  [neighbors.apply-policy.config]
    import-policy-list = ["rs-in-64501"]
    default-import-policy = "reject-route"
    default-export-policy = "accept-route"
```

## bgpfc

Out of scope: RFC 7947 is under "Later: features" in RESOURCES.md and `later`
in docs/bgp-rfcs.md. `crates/bgpfc-rib/src/export.rs` always prepends the
local AS and sets next-hop-self towards external peers (COMPLIANCE.md,
RFC 4271 §5.1.2, §5.1.3), and the RIB has one Loc-RIB.

## Differences that matter

- GoBGP is the only one with true per-client RIBs out of the box; BIRD
  needs per-client tables and pipes (or `secondary`), FRR has no per-client
  best path at all despite what `routeserver.rst` says.
- BIRD's and GoBGP's `secondary` / `secondary-route` both fall back to the
  next route when export policy rejects the best one.
- FRR and GoBGP skip RFC 1997 well-known community handling between RS
  clients; BIRD applies it unless `interpret communities off`.
- GoBGP RS clients get their own policy assignment and never the global one.
