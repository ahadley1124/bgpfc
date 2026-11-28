# Long-lived graceful restart (LLGR)

LLGR extends graceful restart for outages measured in hours rather than
minutes. When the GR restart time runs out, the helper keeps the restarting
peer's routes for a further long-lived stale time, tags them with the
`LLGR_STALE` community (65535:6), ranks them below every non-stale route,
and stops advertising them to neighbors that did not advertise LLGR. Routes
tagged `NO_LLGR` (65535:7) are dropped instead. It is mainly used for VPN
and control-plane routes where a stale route beats no route.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 9494 | Long-Lived Graceful Restart for BGP | capability 71, LLGR_STALE / NO_LLGR |
| RFC 4724 | Graceful Restart Mechanism for BGP | prerequisite |
| draft-uttaro-idr-bgp-persistence | Support for Long-lived BGP Graceful Restart | earlier draft; GoBGP's docs still link it |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `aware` by default whenever GR is not disabled |
| FRR 10.9-dev | yes | `bgpd`; docs say restarter only, code also has helper handling |
| GoBGP 4.11 | yes | helper and restarting speaker, per-family stale time |
| bgpfc | not planned | not listed; depends on graceful restart, which AGENTS.md §9 puts out of scope |

## BIRD

`long lived graceful restart on|off|aware` (default `aware` unless
`graceful restart` is off) and `long lived stale time` (default 3600 s),
with `min`/`max long lived stale time` to clamp the neighbor's value and
`require long lived graceful restart`. Stale time can be set per channel.
Stale routes are depreferenced first in route selection (`bgp_rte_better`,
"LLGR 9494 - depreference stale routes") and not merged into ECMP with
non-stale ones. Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol
configuration" › `long lived graceful restart`), `bird proto/bgp/attrs.c`,
`bird proto/bgp/bgp.c`.

```bird
protocol bgp rr1 {
	local 192.0.2.1 as 65001;
	neighbor 192.0.2.10 as 65001;
	graceful restart on;
	long lived graceful restart on;
	long lived stale time 86400;
	ipv4 { import all; export all; };
}
```

## FRR

`bgp long-lived-graceful-restart stale-time (1-16777215)`; default 0, which
leaves LLGR off. The capability is advertised only when GR is negotiated,
and the guide recommends `bgp graceful-restart restart-time 0` so routes go
straight to the long-lived phase. The guide says "only restarter mode is
supported", but `bgpd` also marks a restarting peer's routes with
`LLGR_STALE`, skips `NO_LLGR` routes, runs the peer's advertised stale
timer (`bgp_set_llgr_stale` in `bgp_fsm.c`), ranks `LLGR_STALE` routes last
in `bgp_path_info_cmp` and keeps them from peers without LLGR
(`bgp_route.c`). Treat the doc line as out of date. `llgr-stale` and
`no-llgr` are usable in community lists. Sources: `frr doc/user/bgp.rst`
(§ "Long-lived Graceful Restart"), `frr bgpd/bgp_fsm.c`,
`frr bgpd/bgp_route.c`.

```frr
router bgp 65001
 bgp graceful-restart
 bgp graceful-restart restart-time 0
 bgp long-lived-graceful-restart stale-time 86400
 neighbor 192.0.2.10 remote-as 65001
```

## GoBGP

`long-lived-enabled = true` under `[neighbors.graceful-restart.config]`
enables the helper side; a per-family `long-lived-graceful-restart` block
with `restart-time` makes GoBGP announce a long-lived stale time for that
family. It can be combined with normal GR. The helper attaches
`LLGR_STALE`, removes `NO_LLGR` routes (`internal/pkg/gr/helper.go`), ranks
stale paths last (`compareByLLGRStaleCommunity`) and withdraws them from
peers without LLGR for the family (`postFilterpath`). The code cites RFC
9494; `docs/sources/graceful-restart.md` still links the persistence draft.
Sources: `gobgp docs/sources/graceful-restart.md`, `gobgp
internal/pkg/gr/`, `gobgp pkg/server/server.go`,
`gobgp internal/pkg/table/destination.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.10"
    peer-as = 65001
  [neighbors.graceful-restart.config]
    enabled = true
    long-lived-enabled = true
    restart-time = 120
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [neighbors.afi-safis.mp-graceful-restart.config]
      enabled = true
    [neighbors.afi-safis.long-lived-graceful-restart.config]
      enabled = true
      restart-time = 86400
```

## bgpfc

`not planned`. LLGR is not named in AGENTS.md §9, and it builds on
graceful restart, which is on the out-of-scope list. bgpfcd does not
advertise capability 71. `LLGR_STALE` and `NO_LLGR` received on a route are
ordinary communities to bgpfcd: no special ranking or export rule applies.

## Differences that matter

- BIRD is LLGR-aware by default; FRR (stale-time 0) and GoBGP
  (`long-lived-enabled` false) need explicit configuration.
- FRR's documentation understates its helper support; check behaviour
  against the code before relying on it.
- GoBGP announces the long-lived stale time per family; BIRD per protocol
  or channel; FRR once per instance.
