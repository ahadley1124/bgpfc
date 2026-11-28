# BGP multipath (ECMP / weighted ECMP)

BGP multipath installs several equally good routes for a prefix in the FIB
so traffic is spread over them, instead of only the best path. Each
implementation decides which routes count as "equal" (same tie-breakers up
to IGP cost, same neighbor AS or relaxed), how many to keep
(`maximum-paths`), and how to hand them to the kernel. Weighted ECMP (UCMP)
uses the link bandwidth extended community to give next hops unequal
shares.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §9.1.2.2 | A Border Gateway Protocol 4 (BGP-4) | tie-breakers that define "equal" |
| draft-ietf-idr-link-bandwidth | BGP Link Bandwidth Extended Community | still a draft; FRR follows it for UCMP |
| draft-mohanty-bess-ebgp-dmz | EBGP DMZ link bandwidth | FRR cites it for the data-center use case |
| RFC 7938 | Use of BGP for Routing in Large-Scale Data Centers | context for eBGP multipath and `multipath-relax` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | mergeable BGP routes combined by the kernel protocol's `merge paths`; `weight` route attribute |
| FRR 10.9-dev | yes | `bgpd` `maximum-paths` / `maximum-paths ibgp`, link-bandwidth UCMP; `zebra` installs nexthop groups |
| GoBGP 4.11 | partial | `use-multiple-paths` sends multipath to zebra; `maximum-paths` keys unused; link bandwidth only decoded |
| bgpfc | out of scope | AGENTS.md §9 ("ECMP"), §3 "Single best path only. Do not use nexthop groups." |

## BIRD

BGP decides which routes may be merged (`bgp_rte_mergable` in
`proto/bgp/attrs.c`): equal resolvability, stale state, LOCAL_PREF, AS_PATH
length (not contents), ORIGIN, MED (when compared), eBGP/iBGP type and IGP
metric. The kernel protocol option `merge paths on [limit N]` (default
off, limit 16) then exports the best route plus the mergeable non-best ones
as one multipath kernel route. iBGP and eBGP paths are never merged
together, but eBGP paths from different neighbor ASes with equal AS_PATH
length are. The `weight` route attribute (1-256) set in a filter gives the
merged next hops unequal weights; BIRD has no link-bandwidth community
handling. Sources: `bird doc/bird.sgml` (§ "Kernel" › `merge paths`; §
"Filters" › `weight`), `bird proto/bgp/attrs.c`.

```bird
protocol kernel {
	ipv4 { export all; };
	merge paths on limit 8;
}

protocol bgp spine1 { local 10.0.0.1 as 65101; neighbor 10.0.0.0 as 65000;
	ipv4 { import all; export none; }; }
protocol bgp spine2 { local 10.0.1.1 as 65101; neighbor 10.0.1.0 as 65000;
	ipv4 { import all; export none; }; }
```

## FRR

`maximum-paths (1-128)` (eBGP) and `maximum-paths ibgp (1-128)
[equal-cluster-length]` per instance or address family. The default is the
build's `MULTIPATH_NUM` (16 unless configured with `--enable-multipath`),
so multipath is on out of the box (`bgpd/bgpd.c`, `bgp_mpath.c`). Routes
tied through IGP cost are multipath if they came via iBGP with identical
AS_PATHs or from eBGP neighbors in the same AS; `bgp bestpath as-path
multipath-relax` accepts any equal-length AS_PATH and `bgp bestpath
peer-type multipath-relax` mixes eBGP, iBGP and confederation peers. UCMP:
`set extcommunity bandwidth` in an outbound route-map attaches link
bandwidth; receivers turn it into next-hop weights by default, and `bgp
bestpath bandwidth ignore|skip-missing|default-weight-for-missing` controls
paths that lack it. `zebra` installs the set as a kernel nexthop object
(`nhid`) with per-hop weights; its ECMP width is capped by `zebra -e`.
Sources: `frr doc/user/bgp.rst` (§ "Route Selection", `maximum-paths`),
`frr doc/user/wecmp_linkbw.rst`, `frr doc/user/zebra.rst` (§ "ECMP"),
`frr bgpd/bgp_mpath.c`.

```frr
router bgp 65101
 bgp bestpath as-path multipath-relax
 neighbor 10.0.0.0 remote-as external
 neighbor 10.0.1.0 remote-as external
 address-family ipv4 unicast
  maximum-paths 8
  maximum-paths ibgp 8
 exit-address-family
 bgp bestpath bandwidth skip-missing
```

## GoBGP

`[global.use-multiple-paths.config] enabled = true` makes the global RIB
compute a multipath set: every path that ties with the best on
local-origin, eBGP/iBGP type, LOCAL_PREF, AS_PATH length, ORIGIN and MED
(`Path.Compare`), with no neighbor-AS condition. GoBGP does not program the
kernel itself; the set reaches the FIB only through the zebra integration
(FRR's or Quagga's `zebra`, built with multipath). The
`use-multiple-paths.ebgp/ibgp` `maximum-paths` and `allow-multiple-as`
keys exist in `bgp_configs.go` and the gRPC API, but the RIB does not read
them. The link bandwidth extended community is decoded and shown, not used
for weights. Sources: `gobgp docs/sources/zebra-multipath.md`,
`gobgp internal/pkg/table/path.go`, `gobgp internal/pkg/table/destination.go`
(`getMultiBestPath`), `gobgp pkg/server/server.go`.

```toml
[global.config]
  as = 65101
  router-id = "10.0.0.1"

[global.use-multiple-paths.config]
  enabled = true

[zebra.config]
  enabled = true
  url = "unix:/var/run/frr/zserv.api"
  version = 6
```

## bgpfc

`out of scope`. ECMP is on AGENTS.md §9's out-of-scope list, AGENTS.md §3
("FIB") says "Single best path only. Do not use nexthop groups.", and the
README says "Only single best path, with no ECMP." The FIB thread installs
one gateway per prefix with `rtm_protocol` 186 (`crates/bgpfc-fib`).

## Differences that matter

- Default: FRR does multipath out of the box (up to the build limit); BIRD
  needs `merge paths` on the kernel protocol; GoBGP needs
  `use-multiple-paths` and zebra.
- "Equal" differs: FRR requires the same neighbor AS unless relaxed; BIRD
  and GoBGP compare only AS_PATH length, so they behave as if relaxed.
  GoBGP also ignores IGP cost.
- Path count: FRR enforces `maximum-paths`; BIRD limits at the kernel
  (`limit`); GoBGP has no working limit.
- Weighted ECMP from link bandwidth is FRR-only; BIRD can only set weights
  by filter.
