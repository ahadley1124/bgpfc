# Nexthop groups

A nexthop group is a named or numbered set of next hops (with weights) that
many routes share. The Linux kernel has nexthop objects (`RTM_NEWNEXTHOP`,
`ip nexthop`): routes point at a group id (`RTA_NH_ID`) instead of carrying
their own next hops, so a link failure is one update to the group rather
than one per route, and resilient groups (fixed hash buckets) keep flows on
surviving paths. In a daemon the same idea
also names ECMP sets for policy-based routing and backup paths.

## Standards

| Document | Title | Notes |
|---|---|---|
| — | no RFC; implementation feature | Linux `ip-nexthop(8)`, `<linux/nexthop.h>` (`NHA_*` attributes) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | multipath routes are sent with per-route `RTA_MULTIPATH`; no kernel nexthop objects |
| FRR 10.9-dev | yes | `zebra` uses kernel nexthop objects by default; named `nexthop-group` config for PBR, sharpd, static; resilient groups |
| GoBGP 4.11 | no | sends multipath next hops to zebra per route; zebra may turn them into kernel groups |
| bgpfc | not planned | AGENTS.md §3 "FIB": "Single best path only. Do not use nexthop groups."; ECMP out of scope (§9) |

## BIRD

BIRD has no nexthop-group objects. A route can have several next hops, each
with a weight (and an MPLS stack of up to 8 labels), and the Kernel protocol
writes them inside each route as `RTA_MULTIPATH`; `merge paths` builds such
ECMP routes from equal best and non-best routes (limit 16 by default). The
netlink code has no `RTA_NH_ID` or `RTM_NEWNEXTHOP` handling
(`bird sysdep/linux/netlink.c`). Sources: `bird doc/bird.sgml` (§ "Route next
hops", § "Kernel").

```bird
protocol kernel {
	merge paths yes limit 8;	# ECMP from equal routes
	ipv4 { export all; };
}
```

## FRR

`zebra` deduplicates the next hops of all routes into nexthop-group entries
and, by default, installs them as kernel nexthop objects; routes reference
them by id (`show ip route ... nexthop-group` shows received and installed
NHG ids). The hidden command `no zebra nexthop kernel enable` turns kernel
objects off and `zebra nexthop proto only` restricts them to groups that
protocols create (`frr zebra/zebra_vty.c`). Unused groups are kept 180 s by
default (`zebra nexthop-group keep`). Daemons can hand zebra their own
groups (BGP EVPN uses L2/L3 NHGs). Named groups are configured with
`nexthop-group NAME` and `nexthop ADDR [IFNAME] [label] [weight] [backup-idx]`,
plus `backup-group` and `resilient buckets N idle-timer T unbalanced-timer U`
(Linux 5.19+ per the docs); `zebra nexthop-group resilience ...` makes every
zebra-created group resilient. `--nexthop-weight-16-bit` allows 16-bit
weights. Named groups are used by `pbrd` (`set nexthop-group`) and `sharpd`.
`fpm use-next-hop-groups` sends groups over FPM too. Sources:
`frr doc/user/nexthop_groups.rst`, `frr doc/user/zebra.rst` (§ "Nexthop
Tracking", "show ip route"), `frr doc/user/pbr.rst`.

```frr
nexthop-group UPLINKS
 resilient buckets 64 idle-timer 120 unbalanced-timer 300
 nexthop 198.51.100.1 eth0 weight 10
 nexthop 198.51.100.2 eth1 weight 20
!
zebra nexthop-group keep 300
!
pbr-map WEB seq 10
 match dst-ip 203.0.113.0/24
 set nexthop-group UPLINKS
```

## GoBGP

GoBGP has no nexthop-group concept. With `use-multiple-paths` it sends each
prefix's multipath set to zebra as a list of next hops in one route message
(`gobgp pkg/server/zclient.go` `newIPRouteBody`); with FRR's zebra those are
then installed as kernel nexthop objects by zebra, not by GoBGP. Sources:
`gobgp docs/sources/zebra-multipath.md`.

```toml
[global.use-multiple-paths.config]
  enabled = true

[zebra.config]
  enabled = true
  url = "unix:/var/run/frr/zserv.api"
  version = 6
```

## bgpfc

Not planned. AGENTS.md §3 ("FIB") says "Single best path only. Do not use
nexthop groups.", and ECMP is on the §9 out-of-scope list. Each route is a
plain `RTM_NEWROUTE` with one `RTA_GATEWAY`/`RTA_VIA`
(`crates/bgpfc-fib/src/route.rs`).

## Differences that matter

- Only FRR uses kernel nexthop objects; on a host where FRR and BIRD (or
  bgpfc) both install routes, `ip route` shows `nhid N` only on FRR's.
- FRR's named nexthop groups are a configuration object; BIRD's multipath is
  a property of each route.
- Resilient hashing exists only in FRR (kernel support required).
- GoBGP and bgpfc never create groups; GoBGP relies on zebra, bgpfc installs
  single-path routes.
