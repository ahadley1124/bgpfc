# Next hop handling

What a BGP speaker puts in `NEXT_HOP` when it sends a route (its own address,
the received one unchanged, or a third party's), and how it turns a received
`NEXT_HOP` into a forwarding gateway: directly if the next hop is on a
connected link, or recursively through the IGP. Next-hop tracking re-runs that
resolution when the IGP changes, so routes whose next hop became unreachable
leave the best-path computation. These choices decide whether iBGP works
without the external links in the IGP, whether a route server stays out of the
forwarding path, and how fast BGP converges after an IGP failure.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §5.1.3 | A Border Gateway Protocol 4 (BGP-4) | NEXT_HOP rules: unchanged to iBGP, own address to eBGP, third party on a shared subnet (MAY) |
| RFC 4271 §6.3 | | semantic checks on a received NEXT_HOP |
| RFC 4271 §9.1.2, §9.1.2.2 (e) | | unresolvable next hop excluded; interior cost to next hop as a tie-break |
| RFC 4760 §3 | Multiprotocol Extensions for BGP-4 | next hop in `MP_REACH_NLRI` |
| RFC 7947 | Internet Exchange BGP Route Server | route servers leave NEXT_HOP unchanged |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `next hop self/keep/address`, `gateway direct` or `recursive`, `igp table`; hostcache tracks IGP changes |
| FRR 10.9-dev | yes | `bgpd` `next-hop-self [force]`, `attribute-unchanged next-hop`, route-map `set ip next-hop`; zebra NHT |
| GoBGP 4.11 | partial | policy `set-next-hop` (self, unchanged or an address); NHT only through zebra, and it writes the IGP metric into MED |
| bgpfc | partial | COMPLIANCE.md "RFC 4271" rows 5.1.3, 6.3, 9.1.2; no IGP, no recursive resolution |

## BIRD

Sending, per channel: by default BIRD keeps the next hop towards iBGP, sets
its own address towards eBGP, and keeps a third-party next hop when both BGP
sessions are single-hop on the same interface (`bird proto/bgp/packets.c`,
`bgp_use_next_hop`). `next hop self` and `next hop keep` override that for all
routes or only for routes learned over `ibgp`/`ebgp`; `next hop keep` is the
default for route servers (`rs client`) and `ibgp` for route reflectors.
`next hop address` sets the address used when BIRD sends its own.

Receiving: `gateway direct` takes the next hop as the gateway and requires it
to be on a connected link; `gateway recursive` looks it up in an IGP table
(default: the channel's own table, or `igp table NAME`, one per nettype) with
one level of recursion. Default: direct for single-hop sessions, recursive
for multihop (iBGP is multihop by default). A hostcache records every
recursive next hop and recomputes the routes using it when the IGP table
changes (`bird nest/rt-table.c`). `igp metric` (default on) uses the IGP
distance in route selection. Sources: `bird doc/bird.sgml` (§ "BGP" ›
"IGP routing table", › "Channel configuration": `next hop keep`, `next hop self`,
`next hop address`, `gateway`, `igp table`).

```bird
ipv4 table igp4;

protocol bgp ibgp_rr {
	local 10.0.0.1 as 65000;
	neighbor 10.0.0.9 as 65000;
	ipv4 {
		import all;
		export all;
		next hop self ebgp;
		gateway recursive;
		igp table igp4;
	};
}
```

## FRR

Sending: eBGP gets our address unless the next hop is on a subnet shared with
the peer (third-party next hop); iBGP gets the next hop unchanged.
`neighbor PEER next-hop-self` rewrites routes learned via eBGP (and bypasses
third-party next hops), `force` also rewrites iBGP-learned routes (for route
reflectors). `neighbor PEER attribute-unchanged next-hop` keeps the next hop
towards eBGP. Route-maps: `set ip next-hop A.B.C.D|peer-address|unchanged`,
`set ipv6 next-hop global X:X::X:X|peer-address|prefer-global`.

Receiving: `bgpd` registers every next hop with `zebra`'s next-hop tracking
(NHT); zebra resolves it recursively over its RIB and notifies `bgpd` on
change, which re-runs best-path selection and uses the IGP metric. NHT does
not resolve through the default route unless `ip nht resolve-via-default` /
`ipv6 nht resolve-via-default`. `bgp disable-ebgp-connected-route-check`
allows a single-hop eBGP peer whose next hop is not on a connected subnet.
Sources: `frr doc/user/bgp.rst` (§ "Defining Peers": `next-hop-self`,
`attribute-unchanged`; § "Displaying Nexthop Information"),
`frr doc/user/routemap.rst`, `frr doc/user/zebra.rst` (§ "Nexthop Tracking"),
`frr bgpd/bgp_nht.c`, `frr bgpd/bgp_updgrp_packet.c`.

```frr
ip nht resolve-via-default
!
router bgp 65000
 neighbor 10.0.0.9 remote-as 65000
 neighbor 10.0.0.9 update-source lo
 neighbor 198.51.100.1 remote-as 65001
 !
 address-family ipv4 unicast
  neighbor 10.0.0.9 next-hop-self
  neighbor 198.51.100.1 route-map RM-OUT out
 exit-address-family
!
route-map RM-OUT permit 10
 set ip next-hop unchanged
```

## GoBGP

Sending: towards eBGP the next hop is always our local session address;
towards iBGP it is left unchanged, except for locally originated routes with
no next hop (`gobgp internal/pkg/table/path.go`, `UpdatePathAttrs`; the code
carries "TODO: NEXT-HOP-SELF support" for iBGP). There is no per-neighbor
next-hop-self knob: it is a policy action, `set-next-hop = "self"`, or
`"unchanged"`, or an address. Route-server clients get routes with all
attributes untouched.

Receiving: GoBGP has no RIB of its own to resolve against. With zebra
integration (Zebra API version 3 or later) and `nexthop-trigger-enable`,
next hops are registered with zebra; an unreachable one marks the path
invalid, and a reachable one's IGP metric is written into the path's MED
(`gobgp pkg/server/zclient.go`, `nexthopStateCache`). Sources:
`gobgp docs/sources/policy.md` (`set-next-hop`), `gobgp docs/sources/zebra.md`,
`gobgp pkg/config/oc/bgp_configs.go` (`nexthop-trigger-enable`,
`nexthop-trigger-delay`).

```toml
[zebra.config]
  enabled = true
  url = "unix:/var/run/frr/zserv.api"
  version = 6
  nexthop-trigger-enable = true

[[policy-definitions]]
  name = "nh-self"
  [[policy-definitions.statements]]
    [policy-definitions.statements.actions]
      route-disposition = "accept-route"
    [policy-definitions.statements.actions.bgp-actions]
      set-next-hop = "self"
```

## bgpfc

`partial`. Sending follows RFC 4271 §5.1.3: unchanged to internal peers, our
session address to external peers (next-hop self), never the peer's own
address; third-party next hops (MAY) are not used. `set next-hop self` exists
in policies and matters only towards internal peers (`docs/config.md`, § on
set actions). Receiving: the §6.3 syntactic checks are done; the §6.3 a)
check compares a next hop with our address on that session only (partial),
and §6.3 b) is `deviates` because bgpfc tracks no interfaces. There is no IGP
and no route is read from the kernel, so every next hop counts as resolvable
and every interior cost as equal: §9.1.2 is `deviates` and §9.1.2.2 e) `n/a`
(COMPLIANCE.md "RFC 4271"; `docs/config.md`, "Route selection"). In install
mode the kernel refuses a gateway it cannot reach and the failure is logged.
Code: `crates/bgpfc-rib/src/export.rs`, `crates/bgpfc-rib/src/decision.rs`,
`crates/bgpfc-wire/src/update.rs` (`invalid_next_hop`).

## Differences that matter

- Next-hop-self knob: BIRD and FRR have it per neighbor/channel; GoBGP and
  bgpfc only as a policy action.
- Third-party next hop on a shared subnet: BIRD and FRR keep it by default,
  GoBGP and bgpfc always rewrite to their own address towards eBGP.
- Recursive resolution: BIRD does it itself against any table you name; FRR
  delegates to zebra NHT; GoBGP needs an external zebra and then overwrites MED
  with the IGP metric; bgpfc does none.
- FRR NHT ignores the default route unless told otherwise; BIRD's recursive
  lookup has no such exception.
