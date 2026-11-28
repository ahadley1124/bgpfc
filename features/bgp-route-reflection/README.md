# BGP route reflection

Route reflection removes the need for a full iBGP mesh. A route reflector
(RR) re-advertises routes learned from one iBGP peer to other iBGP peers,
which plain RFC 4271 §9.2 forbids. Its clients are ordinary iBGP speakers.
Loops are prevented by two optional non-transitive attributes: ORIGINATOR_ID
(the router ID of the route's originator in the AS) and CLUSTER_LIST (the
cluster IDs of the reflectors the route passed through). Operators use it in
any AS with more than a handful of iBGP routers.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4456 | BGP Route Reflection: An Alternative to Full Mesh Internal BGP (IBGP) | obsoletes RFC 2796; ORIGINATOR_ID (type 9), CLUSTER_LIST (type 10) |
| RFC 7606 §7.9–7.10 | Revised Error Handling for BGP UPDATE Messages | malformed ORIGINATOR_ID / CLUSTER_LIST are treat-as-withdraw |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | per-protocol `rr client`, `rr cluster id` |
| FRR 10.9-dev | yes | `bgpd`: `neighbor X route-reflector-client`, `bgp cluster-id` |
| GoBGP 4.11 | yes | `[neighbors.route-reflector.config]` per neighbor |
| bgpfc | out of scope | AGENTS.md §9 ("route reflection"); docs/bgp-rfcs.md marks RFC 4456 `later` |

## BIRD

Each BGP protocol instance (one per neighbor) carries `rr client` to make
BIRD a reflector for that neighbor. `rr cluster id` defaults to the router ID
and must be set to a common value when a cluster has more than one RR; it is
not allowed on clients. BIRD drops routes whose CLUSTER_LIST already holds
its cluster ID, both on receipt and again on export (`bgp_cluster_list_loopy`
in `proto/bgp/attrs.c`). Filters see the attributes as `bgp_originator_id`
(quad) and `bgp_cluster_list` (clist). `next hop keep` defaults to `ibgp` for
reflectors. Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol options":
`rr client`, `rr cluster id`; § "BGP" › "Attributes"), `bird proto/bgp/attrs.c`.

```bird
protocol bgp client1 {
	local 10.0.0.1 as 65000;
	neighbor 10.0.0.11 as 65000;
	rr client yes;
	rr cluster id 10.0.0.1;
	ipv4 { import all; export all; };
}
```

## FRR

`bgpd` reflects to every neighbor marked `route-reflector-client` (an
address-family flag). `bgp cluster-id` takes an IPv4-style or numeric ID and
defaults to the router ID. `no bgp client-to-client reflection` stops
client-to-client reflection when clients are meshed. By default outbound
route-map changes are not applied to reflected routes; `bgp route-reflector
allow-outbound-policy` enables them. Sources: `frr doc/user/bgp.rst`
(§ "Route Reflector", `bgp route-reflector allow-outbound-policy`),
`frr bgpd/bgp_vty.c`, `frr bgpd/bgp_route.c` (`bgp_cluster_filter`).

```frr
router bgp 65000
 bgp router-id 10.0.0.1
 bgp cluster-id 10.0.0.1
 neighbor 10.0.0.11 remote-as 65000
 neighbor 10.0.0.12 remote-as 65000
 !
 address-family ipv4 unicast
  neighbor 10.0.0.11 route-reflector-client
  neighbor 10.0.0.12 route-reflector-client
 exit-address-family
```

## GoBGP

Configured per neighbor: `route-reflector-client = true` and
`route-reflector-cluster-id`. On export to an internal peer, a reflected
route gets ORIGINATOR_ID (unless already present) and the cluster ID
prepended to CLUSTER_LIST; on any other export those attributes are removed
(`UpdatePathAttrs`). Routes from clients go to clients and non-clients; routes
from non-clients go to clients only. Sources: `gobgp docs/sources/route-reflector.md`,
`gobgp internal/pkg/table/path.go`.

```toml
[global.config]
  as = 65000
  router-id = "10.0.0.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.11"
    peer-as = 65000
  [neighbors.route-reflector.config]
    route-reflector-client = true
    route-reflector-cluster-id = "10.0.0.1"
```

## bgpfc

Out of scope (AGENTS.md §9). `crates/bgpfc-rib/src/export.rs` (`eligible`)
never advertises a route learned from an internal peer to another internal
peer (RFC 4271 §9.2). The codec has no typed ORIGINATOR_ID or CLUSTER_LIST;
received ones are kept as unknown optional attributes. A bgpfc speaker can
still be an RR *client*, since a client needs no special behaviour.

## Differences that matter

- The cluster ID is global in FRR (`bgp cluster-id`), per protocol in BIRD
  and per neighbor in GoBGP; a GoBGP config can give one reflector several
  cluster IDs by mistake.
- FRR does not apply outbound route-map changes to reflected routes unless
  `bgp route-reflector allow-outbound-policy` is set; BIRD and GoBGP run
  export policy as for any other route.
- Only FRR has a switch to turn off client-to-client reflection.
- BIRD keeps the next hop on iBGP (`next hop keep` defaults to `ibgp` for
  reflectors); GoBGP leaves iBGP next hops alone (`path.go` has a `TODO:
  NEXT-HOP-SELF`) unless a policy uses `set-next-hop = "self"`.
