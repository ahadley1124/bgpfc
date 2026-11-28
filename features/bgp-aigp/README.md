# AIGP (Accumulated IGP Metric)

BGP normally forgets the IGP distance once a route leaves an AS. The AIGP
attribute carries an accumulated IGP metric across several ASes run by one
administration (or confederation members), and is added to at each next-hop
change. Route selection can then prefer the path with the lowest total
metric, just after LOCAL_PREF. It is optional non-transitive and disabled
by default on ordinary eBGP sessions.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7311 | The Accumulated IGP Metric Attribute for BGP | attribute type 26, AIGP TLV, decision step §4 |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | channel `aigp on|off|originate`; on for iBGP/confed, off for eBGP; compared after LOCAL_PREF |
| FRR 10.9-dev | yes | `bgpd`: `neighbor PEER aigp` for eBGP, `set aigp-metric`, `bgp bestpath aigp` (off by default) |
| GoBGP 4.11 | partial | codec, CLI injection, propagated on iBGP/confed only; not used in selection (`enable-aigp` unused) |
| bgpfc | not planned | not in AGENTS.md §9; an unknown non-transitive attribute is ignored |

## BIRD

The channel option `aigp on|off|originate` controls whether the attribute
is accepted and sent; default on for iBGP and intra-confederation eBGP, off
for other eBGP. `originate` also attaches a new AIGP to non-BGP routes with
a valid IGP metric (for example `ospf_metric1`) when they are exported. The
metric is increased by the IGP distance to the next hop
(`bgp_total_aigp_metric`), and the total is compared right after
LOCAL_PREF and before AS_PATH length. `bgp_aigp` is not accessible from
filters. Changing `aigp` reloads the channel. Sources: `bird doc/bird.sgml`
(§ "BGP" › "Channel configuration" › `aigp`; route attribute `bgp_aigp`),
`bird proto/bgp/attrs.c`.

```bird
protocol bgp as2_border {
	local 10.1.0.1 as 65001;
	neighbor 10.1.0.2 as 65002;	# same administration, different AS
	ipv4 {
		aigp originate;
		import all;
		export where source = RTS_OSPF;
	};
}
```

## FRR

iBGP and confederation neighbors carry AIGP implicitly; `neighbor PEER aigp`
enables it on an eBGP neighbor. A route gets the attribute from `set
aigp-metric igp-metric|N|+N` in a route-map or from an AIGP-enabled
neighbor; when the next hop changes to self, the metric is increased by the
IGP metric to the old next hop (or a static route's metric). `bgp bestpath
aigp` (off by default) makes selection compare AIGP after LOCAL_PREF and
locally originated routes, and only when both paths have it. Sources: `frr
doc/user/bgp.rst` (§ "Route Selection", `bgp bestpath aigp`, `neighbor
PEER aigp`), `frr doc/user/routemap.rst` (`set aigp-metric`),
`frr bgpd/bgp_attr.c`.

```frr
route-map AIGP-OUT permit 10
 set aigp-metric +10
!
router bgp 65001
 bgp bestpath aigp
 neighbor 10.1.0.2 remote-as 65002
 neighbor 10.1.0.2 aigp
 address-family ipv4 unicast
  neighbor 10.1.0.2 route-map AIGP-OUT out
 exit-address-family
```

## GoBGP

The AIGP attribute is decoded and encoded (`PathAttributeAigp`), and `gobgp
global rib add ... aigp metric N` attaches one to an injected route. When a
route is sent, AIGP is removed unless both the sending and receiving
sessions are iBGP or confederation (`aigpSession` in `path.go`); there is no
knob to enable it on eBGP and the metric is not increased at a next-hop
change. `route-selection-options.enable-aigp` exists in the config model but
the decision process (`destination.go`) has no AIGP step. Sources:
`gobgp internal/pkg/table/path.go`, `gobgp internal/pkg/table/destination.go`,
`gobgp cmd/gobgp/global.go` (`extractAigp`),
`gobgp docs/sources/cli-command-syntax.md`.

```shell
gobgp global rib add -a ipv4 10.0.0.0/24 aigp metric 200
```

## bgpfc

`not planned`. AIGP is not in AGENTS.md §9 or COMPLIANCE.md. Since it is an
optional non-transitive attribute bgpfcd does not recognise, it is quietly
ignored and not passed on (COMPLIANCE.md "RFC 4271" §5 row "Quietly ignore
unrecognised non-transitive optional attributes",
`crates/bgpfc-wire/src/update.rs`), and route selection has no AIGP step
(`crates/bgpfc-rib/src/decision.rs`).

## Differences that matter

- Selection: BIRD compares AIGP whenever it is enabled on the channel;
  FRR only with `bgp bestpath aigp` and only when both paths carry it;
  GoBGP and bgpfc never.
- Origination: BIRD can create AIGP from IGP metrics (`aigp originate`),
  FRR from a route-map; GoBGP only on hand-injected routes.
- Accumulation on next-hop change is done by BIRD and FRR, not GoBGP.
