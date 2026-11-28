# IPv6 Router Advertisements

IPv6 routers announce themselves on each link with Router Advertisements
(RAs): router lifetime and preference (so hosts pick a default router),
on-link prefixes for stateless address autoconfiguration, the M/O flags that
point hosts to DHCPv6, MTU, more-specific routes, DNS servers and search
lists, and NAT64 prefixes. A routing daemon that sends RAs can tie them to
routing state, for example stop advertising itself as default router when it
loses its uplink. RAs are also used to find link-local neighbours for BGP
unnumbered sessions.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4861 | Neighbor Discovery for IP version 6 (IPv6) | RA format, timers, prefix information |
| RFC 4862 | IPv6 Stateless Address Autoconfiguration | obsoletes RFC 2462, which FRR's docs still cite |
| RFC 4191 | Default Router Preferences and More-Specific Routes | router preference; Route Information option |
| RFC 8106 | IPv6 Router Advertisement Options for DNS Configuration | RDNSS/DNSSL; obsoletes RFC 6106, which BIRD cites |
| RFC 6275 | Mobility Support in IPv6 | home agent flag and option (FRR) |
| RFC 8781 | Discovering PREF64 in Router Advertisements | NAT64 prefix option |
| RFC 7772 | Reducing Energy Consumption of Router Advertisements | unicast solicited RAs (BIRD) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol radv`: prefixes, RDNSS/DNSSL, RFC 4191 routes from a table, trigger route, custom options, router discovery |
| FRR 10.9-dev | yes | `zebra` (`ipv6 nd ...` per interface): prefixes, RDNSS/DNSSL, NAT64, home agent; no Route Information option |
| GoBGP 4.11 | no | no RA code; BGP unnumbered expects the neighbour already in the kernel neighbour table |
| bgpfc | not planned | not BGP; AGENTS.md §9 does not list it |

## BIRD

`protocol radv` implements RFC 4861 router behaviour, RFC 4191 router
preference and specific routes, and RFC 6106 DNS options
(`bird proto/radv/radv.c`). By default it advertises the interface's own
prefixes; `prefix` blocks (global or per interface, first match) change
`onlink`, `autonomous`, `pd preferred`, lifetimes or `skip` them. Interface
options cover `max/min ra interval` (default 600 s max), `managed`, `other
config`, `link mtu`, `default lifetime`, `default preference`, `solicited ra
unicast` (RFC 7772) and linger times for withdrawn prefixes and routes.
`rdnss`/`dnssl` blocks and `custom option type N value ...` (for example
PREF64, RFC 8781) can be global or per interface. Routing integration: the
IPv6 channel takes routes; `trigger PREFIX` keeps the RA "suppressed"
(router lifetime 0 by default, other fields if marked `sensitive`) until that
route is exported to the protocol, and `propagate routes` sends the other
exported routes as RFC 4191 Route Information options with `ra_preference` /
`ra_lifetime` attributes. `router discovery` listens to other routers' RAs
and exports them to a `neighbors` table that BGP uses for unnumbered dynamic
peering. Sources: `bird doc/bird.sgml` (§ "RAdv", § "BGP" example for BGP
unnumbered).

```bird
protocol radv {
	ipv6 { export all; };
	trigger ::/0;			# advertise as default router only with a default route
	interface "eth1" {
		max ra interval 30;
		other config yes;
		prefix 2001:db8:1::/64 { preferred lifetime 3600; };
	};
	rdnss 2001:db8:1::53;
	dnssl "example.net";
}
```

## FRR

RAs are sent by `zebra`, configured per interface with `ipv6 nd` commands;
`ipv6 nd suppress-ra` is the default state and `no ipv6 nd suppress-ra`
turns them on. Prefixes from the interface's addresses are advertised, with
`ipv6 nd prefix` adding or tuning entries (`valid`/`preferred` lifetimes,
defaults 2592000 / 604800, `off-link`, `no-autoconfig`, `router-address`)
and `ipv6 nd prefix-lifetime` for all of them. Other knobs:
`ra-interval` (s or ms, default 600 s), `ra-fast-retrans`,
`ra-retrans-interval`, `ra-hop-limit`, `ra-lifetime`, `reachable-time`,
`managed-config-flag`, `other-config-flag`, `router-preference`, `mtu`,
`adv-interval-option`, `rdnss`, `dnssl`, `nat64` (RFC 8781), and the RFC 6275
home-agent flag, preference and lifetime. `clear ipv6 nd prefix` withdraws a
prefix by advertising lower lifetimes. RFC 4191 support is the router
preference only: `zebra/rtadv.c` builds no Route Information option. Other
daemons ask zebra to send RAs even while suppressed: bgpd does so for
interface (unnumbered) peers so the peer learns its link-local address, and
vrrpd does so for virtual routers. Sources: `frr doc/user/ipv6.rst`,
`frr zebra/rtadv.c`, `frr bgpd/bgp_zebra.c`.

```frr
interface eth1
 no ipv6 nd suppress-ra
 ipv6 nd ra-interval 30
 ipv6 nd prefix 2001:db8:1::/64 3600 1800
 ipv6 nd other-config-flag
 ipv6 nd rdnss 2001:db8:1::53
 ipv6 nd dnssl example.net
 ipv6 nd router-preference high
```

## GoBGP

No RA support: GoBGP has no ICMPv6 code. Its unnumbered BGP needs the
neighbour's link-local address in the kernel neighbour table already (the
docs suggest `ping6 ff02::1%eth0`) or RAs sent by another program. Sources:
`gobgp docs/sources/unnumbered-bgp.md`.

## bgpfc

Not planned. Router Advertisements are ICMPv6, not BGP, and bgpfc does not
do unnumbered peering; neither is on the AGENTS.md §9 roadmap.

## Differences that matter

- RFC 4191 more-specific routes: BIRD sends them (`propagate routes`); FRR
  sends only the router preference.
- BIRD can make RAs depend on a route (`trigger`); FRR has no such tie, but
  vrrpd drives RAs for virtual router addresses.
- Default state: FRR suppresses RAs until `no ipv6 nd suppress-ra`; BIRD
  sends them on every interface the `radv` protocol matches.
- BGP unnumbered: FRR's bgpd turns on RAs itself; BIRD needs `radv` with
  `router discovery` plus a `neighbors` channel; GoBGP relies on the kernel
  neighbour table.
