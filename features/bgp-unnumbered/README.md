# BGP unnumbered (interface peering)

In data-center fabrics each link is point-to-point, and numbering every
link is tedious. BGP unnumbered peers over the IPv6 link-local addresses
of an interface: the operator names the interface instead of an address,
the daemon finds the neighbor's link-local address (from the neighbor
table or IPv6 router advertisements), and IPv4 routes are carried with an
IPv6 next hop (RFC 8950, formerly RFC 5549), so no IPv4 address is needed
on the link. The remote AS is often left open as well.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8950 | Advertising IPv4 NLRI with an IPv6 Next Hop | obsoletes RFC 5549 |
| RFC 2545 §3 | Use of BGP-4 Multiprotocol Extensions for IPv6 Inter-Domain Routing | global plus link-local next hop |
| RFC 4861 | Neighbor Discovery for IPv6 | router advertisements used to find the peer |
| draft-white-linklocal-capability | Link-Local Next Hop Capability for BGP | capability 77, FRR only |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | link-local `neighbor fe80::1%eth0`, `interface`, `onlink`; automatic peering from RAdv router discovery into a dynamic BGP `neighbors` channel |
| FRR 10.9-dev | yes | `bgpd`; `neighbor IFNAME interface [v6only] remote-as external`; RAs through `zebra` |
| GoBGP 4.11 | yes | `neighbor-interface`; Linux only, peer taken from the kernel neighbor table |
| bgpfc | not planned | neighbors are addresses only; RFC 8950 done, RFC 2545 link-local next hop partial |

## BIRD

A session can run between link-local addresses when the interface is
given (`neighbor fe80::1234%eth0 as 65000;` or `interface "eth0"`).
`onlink` starts a direct session without waiting for the neighbor's
address to appear on an interface. For fully automatic peering, BIRD 3.4
combines a `neighbor table`, the RAdv protocol with `router discovery
yes` (which turns received RAs into neighbor objects) and a dynamic BGP
instance (`neighbor range fe80::/64`) with a `neighbors` channel: every
exported neighbor object spawns a session, and the session is retired
when the object expires. IPv4 over IPv6 next hops needs `extended next
hop` in the `ipv4` channel; `link local next hop format
native|single|double` chooses how a link-local-only next hop is encoded.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration":
`interface`, `interface range`, `onlink`; "Channel configuration":
`extended next hop`, `link local next hop format`; § "BGP" › "Example";
§ "RAdv": `router discovery`; § "Neighbor entries"),
`bird proto/bgp/bgp.c`, `bird proto/radv/radv.c`.

```bird
neighbor table peers;

protocol radv {
	neighbors { table peers; };
	interface "swp*" { router discovery yes; };
}

protocol bgp fabric {
	local as 64500;
	neighbor range fe80::/64 external;
	dynamic name "leaf";
	ipv4 { import all; export all; extended next hop; };
	ipv6 { import all; export all; };
	neighbors { table peers; export all; };
}
```

## FRR

`neighbor IFNAME interface [v6only] remote-as <internal|external|auto|ASN>`
peers on an interface. `bgpd` first tries to derive an IPv4 neighbor from
a /30 or /31 on the interface, then uses the peer's IPv6 link-local
address; `v6only` skips the IPv4 attempt. The link-local address is
learned from router advertisements, which `bgpd` asks `zebra` to send
(`bgp ipv6-auto-ra`, on by default). Peering over a link-local address
turns the extended-nexthop capability on automatically. `neighbor PEER
capability link-local` (capability 77) sends a 16-octet link-local next
hop instead of global plus link-local. The docs note one such neighbor
per segment: on a shared Ethernet only one comes up.
Sources: `frr doc/user/bgp.rst` ("Configuring Peers": `interface`,
`capability extended-nexthop`, `capability link-local`; `bgp
ipv6-auto-ra`), `frr bgpd/bgp_open.h`.

```frr
router bgp 64500
 bgp router-id 192.0.2.1
 neighbor swp1 interface v6only remote-as external
 neighbor swp2 interface v6only remote-as external
 address-family ipv4 unicast
  redistribute connected
 exit-address-family
```

## GoBGP

`neighbor-interface = "eth0"` in `[neighbors.config]` (or `gobgp neighbor
add interface eth0`) peers on the interface. On Linux,
`GetIPv6LinkLocalNeighborAddress` reads the kernel's IPv6 neighbor table
through netlink and requires exactly one non-failed link-local neighbor
("only support p2p link"); the docs suggest `ping6 ff02::1%eth0` or an RA
daemon to fill the table. The peer's AS is taken from its OPEN, and IPv4
and IPv6 unicast are enabled by default; the Extended Next Hop capability
is sent for IPv4 families on every GoBGP session (`capabilitiesFromConfig`
in `pkg/server/fsm.go`). A route
server client cannot be unnumbered; other platforms return "unnumbered
peering is not supported".
Sources: `gobgp docs/sources/unnumbered-bgp.md`,
`gobgp pkg/config/oc/default.go`, `gobgp pkg/config/oc/default_linux.go`.

```toml
[global.config]
  as = 64512
  router-id = "192.168.255.1"

[[neighbors]]
  [neighbors.config]
    neighbor-interface = "eth0"
```

## bgpfc

`not planned`: AGENTS.md puts IPv6 link-local next hops (RFC 2545) and
RFC 8950 in v1, but not interface-based peering. A `neighbor` takes an IP
address only (docs/config.md), with no interface or scope, so a
link-local session cannot be configured, and bgpfc tracks no interfaces.
RFC 8950 is `done` (`extended-next-hop yes`); RFC 2545 §3 is `partial`
in COMPLIANCE.md because bgpfc never sends a link-local next hop.

## Differences that matter

- Peer discovery: BIRD from received RAs (RAdv `router discovery`), FRR
  from RAs that `zebra` sends and receives, GoBGP from the kernel
  neighbor table at configuration time.
- GoBGP and FRR's interface mode allow only one peer per link; BIRD's
  dynamic mode spawns one session per discovered router.
- Link-local-only next hop encoding differs: BIRD `native` sends
  [zero, link-local] by default; FRR with `capability link-local` sends
  [link-local]. BIRD accepts all forms.
- GoBGP resolves the neighbor once, when the configuration is applied.
