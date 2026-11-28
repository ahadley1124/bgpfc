# IPv6 unicast over BGP

IPv6 unicast routes (AFI 2, SAFI 1) are carried in `MP_REACH_NLRI` and
`MP_UNREACH_NLRI`. The next hop field holds either a global IPv6 address (16
octets) or a global address followed by a link-local one (32 octets); the
link-local address lets a router on the shared link forward to its neighbor
directly. The session itself may run over IPv4 or IPv6, including over a
link-local address only ("unnumbered").

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2545 | Use of BGP-4 Multiprotocol Extensions for IPv6 Inter-Domain Routing | §3: global next hop, link-local added only when the subnet is shared |
| RFC 4760 | Multiprotocol Extensions for BGP-4 | MP_REACH/MP_UNREACH encoding |
| RFC 4291 | IP Version 6 Addressing Architecture | which addresses are global or link-local |
| draft-white-linklocal-capability | Link-Local Next Hop Capability | FRR only (capability 77); a single 16-octet link-local next hop |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `ipv6` channel; link-local handling knobs (`next hop prefer`, `link local next hop format`) |
| FRR 10.9-dev | yes | `bgpd`, `address-family ipv6 unicast`; installs the link-local next hop by default |
| GoBGP 4.11 | yes | `ipv6-unicast`; sends only a global (16-octet) next hop of its own |
| bgpfc | partial | COMPLIANCE.md "RFC 7607 / 9072 / 9687 / 9774 ..." table, row 2545 §3 |

## BIRD

IPv6 routes use the `ipv6` channel. On single-hop sessions BIRD sends its own
next hop as [global, link-local] (`bird proto/bgp/bgp.c` fills `link_addr`
from the interface's link-local address), and on multihop
sessions the global address only. On receipt, which of the two becomes the
immediate gateway is set by `next hop prefer global|local` (default: global in
direct mode, link-local in recursive mode when the IGP route is direct).
`link local next hop format native|single|double` chooses how a next hop with
no global address is encoded when the session runs over link-local addresses
(BIRD's default `native` sends [zero, link-local]); all three forms are
accepted on receipt. Sources: `bird doc/bird.sgml` (§ "BGP" › "Channel
configuration": `next hop prefer`, `link local next hop format`),
`bird proto/bgp/packets.c`.

```bird
protocol bgp transit6 {
	local 2001:db8:1::1 as 65000;
	neighbor 2001:db8:1::2 as 65001;
	ipv6 {
		import all;
		export where source = RTS_STATIC;
		next hop prefer global;
	};
}

protocol bgp unnumbered {
	local as 65000;
	neighbor fe80::2 as 65002;
	interface "eth1";
	ipv6 { import all; export all; link local next hop format single; };
}
```

## FRR

IPv6 is a separate address family that each neighbor must `activate` (unless
`bgp default ipv6-unicast`). When an UPDATE carries both global and link-local
next hops, both are kept in the BGP RIB, and the link-local one is installed in
zebra unless `nexthop prefer-global` (address family) or the route-map action
`set ipv6 next-hop prefer-global` says otherwise. Interface (unnumbered)
neighbors, `neighbor IFNAME interface [v6only] remote-as ...`, peer over the
IPv6 link-local address. `neighbor PEER capability link-local` sends the
Link-Local Next Hop capability and then a single 16-octet link-local next hop.
Sources: `frr doc/user/bgp.rst` (§ "IPv6 Support", § "Defining Peers",
`capability link-local`), `frr doc/user/routemap.rst`, `frr bgpd/bgp_updgrp_packet.c`.

```frr
router bgp 65000
 neighbor 2001:db8:1::2 remote-as 65001
 neighbor eth1 interface v6only remote-as external
 !
 address-family ipv6 unicast
  network 2001:db8:5009::/64
  neighbor 2001:db8:1::2 activate
  neighbor eth1 activate
  nexthop prefer-global
 exit-address-family
```

## GoBGP

`ipv6-unicast` in `afi-safis`; a neighbor with an IPv6 address gets it by
default. GoBGP's own next hop is its local session address, a single
16-octet value: when the session runs over a link-local address (unnumbered,
`neighbor-interface`), that link-local address is sent as the only next hop.
A received link-local second address is kept with the route and passed on only
when the route is sent back onto the link it was learned on
(`gobgp internal/pkg/table/path.go`, `updateLinkLocalNexthop`). Sources:
`gobgp docs/sources/configuration.md`, `gobgp docs/sources/unnumbered-bgp.md`,
`gobgp internal/pkg/table/path.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "2001:db8:1::2"
    peer-as = 65001
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-unicast"

[[neighbors]]
  [neighbors.config]
    neighbor-interface = "eth1"
```

```sh
gobgp global rib -a ipv6 add 2001:db8:5009::/64 nexthop 2001:db8:1::1
```

## bgpfc

`partial`. IPv6 unicast is one of the two v1 families (`families ipv6-unicast`
in `docs/config.md`). The codec is complete: 16- and 32-octet next hops, the
first address must be global, a second address that is not link-local is
dropped (`NOTE(interop)`, as BIRD and FRR do). bgpfc tracks no interfaces, so
it never sends a link-local next hop, even on a one-hop external session where
RFC 2545 §3 asks for one; a link-local address it receives is not passed on.
That is the one row left (COMPLIANCE.md, row "2545 §3", status partial;
`docs/bgp-rfcs.md` lists RFC 2545 as partial). Code:
`crates/bgpfc-wire/src/mp.rs` (`NextHop`, `is_global_ipv6`),
`crates/bgpfc-rib/src/export.rs` (`global_only`).

## Differences that matter

- Own link-local next hop: BIRD sends [global, link-local] on single-hop
  sessions; FRR sends both on a shared link; GoBGP and bgpfc send only one
  16-octet address.
- What gets installed: FRR installs the link-local next hop by default, BIRD
  prefers the global one on direct (eBGP) sessions; both have a knob to flip it.
- Link-local-only next hops (unnumbered peering) are encoded three ways in the
  wild; BIRD accepts all three and lets you pick the one it sends, FRR has the
  draft capability for a single link-local address.
- bgpfc cannot peer unnumbered: a neighbor is an IP address, never an
  interface.
