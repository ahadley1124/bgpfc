# Extended next hop (IPv4 NLRI with an IPv6 next hop)

The Extended Next Hop Encoding capability lets a speaker send IPv4 routes
(and VPN-IPv4 routes) whose next hop is an IPv6 address. It is what makes
"BGP unnumbered" work in data centres: one IPv6 link-local session per link
carries both IPv4 and IPv6, and no IPv4 addresses are needed on the links. It
also lets an IPv6-only core carry IPv4 reachability.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8950 | Advertising IPv4 NLRI with an IPv6 Next Hop | obsoletes RFC 5549; capability code 5, `<NLRI AFI, NLRI SAFI, Nexthop AFI>` triples |
| RFC 5549 | (same title) | obsoleted; FRR code still names it |
| RFC 4798 / RFC 4659 | 6PE / IPv6 VPN | the opposite direction (IPv6 NLRI, IPv4-mapped next hop); no capability |
| RFC 7606 §7.11 | Revised Error Handling | a next hop length the session did not negotiate disables the family |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `extended next hop on` per `ipv4`/`vpn4` channel; `require extended next hop` |
| FRR 10.9-dev | yes | `bgpd`; automatic on link-local (interface) peers, `capability extended-nexthop` otherwise |
| GoBGP 4.11 | yes | always advertised for every configured IPv4 family; no knob |
| bgpfc | done | COMPLIANCE.md rows "8950 §3/§4/§5"; `extended-next-hop yes` |

## BIRD

Per channel, `extended next hop on` (default off). On `ipv4` and `vpn4`
channels it advertises the RFC 8950 capability; on `ipv6`/`vpn6` channels the
same option means IPv4-mapped IPv6 next hops (RFC 4798, RFC 4659), which no
capability signals. `require extended next hop on` refuses the session if the
neighbor does not advertise the capability. Next hops are then resolved like
any other (`gateway direct|recursive`, `igp table` may be an `ipv6` table for
an `ipv4` channel, per the channel table). Sources: `bird doc/bird.sgml`
(§ "BGP" › "Channel configuration": `extended next hop`, `require extended next hop`).

```bird
protocol bgp leaf1 {
	local as 65000;
	neighbor fe80::2 as 65001;
	interface "swp1";
	ipv4 {
		import all;
		export all;
		extended next hop on;
		require extended next hop on;
	};
	ipv6 { import all; export all; };
}
```

## FRR

The capability is sent automatically when the session runs over an IPv6
link-local address (interface peers: `neighbor IFNAME interface ...`) and with
`neighbor PEER capability extended-nexthop` for a peer on a global IPv6
address. `bgpd` asks zebra to send IPv6 router advertisements on such
interfaces (to learn the peer's link-local address) unless `no bgp
ipv6-auto-ra`. Sources: `frr doc/user/bgp.rst` (§ "Configuring Peers":
`capability extended-nexthop`, `neighbor PEER interface`; § "IPv6 Support":
`bgp ipv6-auto-ra`), `frr bgpd/bgp_open.c`, `frr bgpd/bgp_nht.c`.

```frr
router bgp 65000
 neighbor swp1 interface remote-as external
 neighbor 2001:db8::2 remote-as 65002
 neighbor 2001:db8::2 capability extended-nexthop
 !
 address-family ipv4 unicast
  neighbor swp1 activate
  neighbor 2001:db8::2 activate
 exit-address-family
```

## GoBGP

GoBGP adds a `<1, SAFI, 2>` triple for every IPv4 family the neighbor has
configured (unicast, multicast, labelled unicast, VPN, VPN multicast); there
is no option to turn it off (`gobgp pkg/server/fsm.go`). A route with an IPv6
next hop in one of those families is sent only to a peer that advertised the
capability for that family; to any other it is withdrawn
(`gobgp pkg/server/server.go`, `needsExtendedNexthop`). Unnumbered sessions
(`neighbor-interface`) get IPv4 and IPv6 unicast by default and so use it
right away. Sources: `gobgp docs/sources/unnumbered-bgp.md`,
`gobgp pkg/server/fsm.go`, `gobgp pkg/server/peer.go`.

```toml
[global.config]
  as = 64512
  router-id = "192.168.255.1"

[[neighbors]]
  [neighbors.config]
    neighbor-interface = "eth0"
```

## bgpfc

`done` (COMPLIANCE.md rows "8950 §3", "8950 §4", "8950 §5"; `docs/bgp-rfcs.md`
lists RFC 8950 as done). `extended-next-hop yes;` in a neighbor advertises
`<1, 1, 2>` and requires `ipv4-unicast` in `families` (`docs/config.md`). The
capability is treated as one-way: IPv4 routes from the peer may carry IPv6 next
hops once we advertised it, and routes to the peer only once it advertised it
too. Without it a 16- or 32-octet next hop for IPv4 disables IPv4 unicast for
the session (RFC 7606 §7.11). VPN-IPv4 (SAFI 128/129) is out of scope
(AGENTS.md §9). Interop is tested against BIRD (`interop`,
`extended_next_hop_with_bird`). Code: `crates/bgpfc-wire/src/capability.rs`,
`crates/bgpfc-wire/src/mp.rs`, `crates/bgpfc-fsm/src/machine.rs` (`accept_open`),
`crates/bgpfc-rib/src/export.rs`.

## Differences that matter

- Default: off in BIRD and bgpfc, automatic in FRR for link-local peers,
  always on in GoBGP for every IPv4 family.
- Only BIRD can make the capability mandatory for the session.
- BIRD's `extended next hop` on an IPv6 channel is a different mechanism
  (IPv4-mapped next hops for 6PE/6VPE); do not confuse it with RFC 8950.
- bgpfc has no unnumbered peering (a neighbor is always an IP address), so the
  data-centre use, IPv4 over link-local sessions, is not available; next-hop
  self for IPv4 routes uses its global IPv6 session address.
