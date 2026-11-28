# Connected and interface routes

A routing daemon needs to know the host's interfaces, their addresses and
link state, both to run protocols on them and to turn the subnets of those
addresses into "connected" (direct) routes. Operators redistribute connected
routes into BGP or an IGP to announce local networks (loopbacks, server
subnets), and use link state to withdraw routes when a cable is pulled.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §3.2 | A Border Gateway Protocol 4 (BGP-4) | the Routing Table "accumulates routes to directly connected networks" |
| `rtnetlink(7)` (`RTM_NEWLINK`, `RTM_NEWADDR`) | Linux interface and address messages | no RFC; implementation feature |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol device` (interface list, no routes) + `protocol direct` (connected routes) |
| FRR 10.9-dev | yes | `zebra` tracks interfaces and adds `C` (connected) and `L` (local) routes; daemons use `redistribute connected` |
| GoBGP 4.11 | partial | only through zebra: `redistribute-route-type-list = ["connect"]` |
| bgpfc | not planned | bgpfcd reads no interfaces or kernel routes for routing (docs/config.md, "Route selection") |

## BIRD

Two protocols split the work. `protocol device` reads the interface list
(asynchronous netlink notifications plus a scan, `scan time`, default 60 s)
and has no channel; nearly every configuration needs it. Its `interface`
block can pick the `preferred` address per class (IPv4, IPv6, IPv6
link-local), used as source address and as announced next hop. `protocol
direct` generates a device route for each interface prefix, on IPv4, IPv6 or
IPv6 SADR channels. Options: `interface` patterns, `check link` (only while
the link is up; default no), `prefix` (whole-prefix route; default yes) and
`host` (a /32 or /128 per address; default no, and such routes must be kept
out of the kernel by filters). The docs advise not exporting direct routes to
the kernel, since the kernel already has them; they exist mainly for RIP,
Babel and BGP to announce. Sources: `bird doc/bird.sgml` (§ "Device",
§ "Direct").

```bird
protocol device {
	scan time 10;
	interface "eth0" { preferred 192.0.2.1; };
}

protocol direct {
	ipv4;
	ipv6;
	check link;
	interface -"docker*", "*";
}

protocol bgp uplink {
	local as 64512;
	neighbor 198.51.100.1 as 64500;
	ipv4 { export where source = RTS_DEVICE; };
}
```

## FRR

`zebra` learns interfaces, addresses and link state from the kernel and
keeps connected routes (`C`, distance 0) for each subnet and local host
routes (`L`) for each address. Link state follows `IFF_RUNNING`
(`link-detect`, on by default). FRR does not create interfaces; `ip address`
under `interface` adds an address through zebra. Daemons import connected
routes with `redistribute connected [metric N] [route-map MAP]` (bgpd under
the address family, ospfd, ripd, ...). Kernel routes added by other
programs show as `K` and can be redistributed with `redistribute kernel`.
Sources: `frr doc/user/zebra.rst` (§ "Configuration Addresses behaviour",
"Interface Commands", "show ip route"), `frr doc/user/bgp.rst`
(§ "Redistribution").

```frr
interface lo
 ip address 192.0.2.1/32
!
ip prefix-list LOOPBACKS seq 5 permit 192.0.2.0/24 ge 32
route-map CONNECTED permit 10
 match ip address prefix-list LOOPBACKS
!
router bgp 64512
 neighbor 198.51.100.1 remote-as 64500
 address-family ipv4 unicast
  redistribute connected route-map CONNECTED
 exit-address-family
```

## GoBGP

GoBGP reads no interface addresses for routing. With zebra integration it
asks zebra to redistribute route types; `connect` is the connected type
(kept for backward compatibility with older names, `gobgp
pkg/zebra/zapi.go`). The routes appear in the global RIB with next hop
`0.0.0.0` and are exported subject to policy. Interface names are used only
for unnumbered neighbors (`neighbor-interface`) and socket binding. Sources:
`gobgp docs/sources/zebra.md`, `gobgp docs/sources/unnumbered-bgp.md`.

```toml
[zebra.config]
  enabled = true
  url = "unix:/var/run/frr/zserv.api"
  version = 6
  redistribute-route-type-list = ["connect"]
```

## bgpfc

Not planned. bgpfcd does not read interfaces, addresses or kernel routes for
routing: it runs no IGP and treats every next hop as resolvable
(`docs/config.md`, "Route selection", RFC 4271 §9.1.2 note), and it has no
redistribution or origination of local prefixes (AGENTS.md §9).

## Differences that matter

- BIRD needs two protocols (`device` for interfaces, `direct` for routes);
  in FRR zebra does both implicitly and every daemon sees connected routes.
- FRR has local `/32`/`/128` routes (`L`) by default; BIRD only with
  `direct { host yes; }`.
- Link-state tracking: on by default in FRR, off by default in BIRD
  (`check link`).
- GoBGP depends on zebra; without it there is no way to learn connected
  prefixes except adding them with `gobgp global rib add`.
