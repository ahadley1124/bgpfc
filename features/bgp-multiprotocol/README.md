# Multiprotocol BGP (AFI/SAFI)

Multiprotocol extensions let one BGP session carry routes for more than IPv4
unicast. Each kind of route is an address family, named by an AFI (address
family: IPv4, IPv6, L2VPN, BGP-LS, ...) and a SAFI (sub-family: unicast,
multicast, labeled, VPN, flowspec, ...). Speakers announce the families they
want in the Multiprotocol capability, and routes of a family travel in the
`MP_REACH_NLRI` and `MP_UNREACH_NLRI` attributes. Every other feature in this
catalogue that is not IPv4 unicast rides on it.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4760 | Multiprotocol Extensions for BGP-4 | obsoletes RFC 2858; §6 defines SAFI 1 (unicast) and 2 (multicast) |
| RFC 5492 | Capabilities Advertisement with BGP-4 | carries the Multiprotocol capability (code 1) |
| RFC 7606 §7.11 | Revised Error Handling for BGP UPDATE Messages | malformed MP attributes: AFI/SAFI disable |
| IANA "Subsequent Address Family Identifiers" registry | | the SAFI numbers used below |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | one *channel* per AFI/SAFI inside `protocol bgp` |
| FRR 10.9-dev | yes | `bgpd`, `address-family <afi> <safi>` blocks with `neighbor X activate` |
| GoBGP 4.11 | yes | `[[neighbors.afi-safis]]` with `afi-safi-name`; widest family list of the three |
| bgpfc | done | COMPLIANCE.md "RFC 4760"; IPv4 and IPv6 unicast only (AGENTS.md §4) |

## BIRD

Each AFI/SAFI is a channel of the BGP protocol, connected to a routing table of
the matching nettype; channels must be listed explicitly, and the session
negotiates the common subset. `mandatory on` in a channel makes the session
fail with "Required capability missing" if the neighbor does not announce that
family. Sources: `bird doc/bird.sgml` (§ "BGP" › "Channel configuration",
§ "Protocol options" › channel), `bird proto/bgp/bgp.c`, `bird proto/bgp/packets.c`.

Families (channel name → AFI/SAFI), from the channel table in the user guide:

- `ipv4`, `ipv6` → 1/1, 2/1
- `ipv4 multicast`, `ipv6 multicast` → 1/2, 2/2
- `ipv4 mpls`, `ipv6 mpls` → 1/4, 2/4 (labeled unicast)
- `vpn4 mpls`, `vpn6 mpls` → 1/128, 2/128
- `vpn4 multicast`, `vpn6 multicast` → 1/129, 2/129
- `flow4`, `flow6` → 1/133, 2/133
- `evpn` → 25/70
- `neighbors` (not an AFI/SAFI: a pseudo-channel for automatic peering in dynamic BGP)

The multicast SAFI uses an ordinary `ipv4`/`ipv6` table, so the usual
practice is to give it its own table, separate from the unicast one.

```bird
ipv4 table mcast4;

protocol bgp upstream {
	local 192.0.2.1 as 65000;
	neighbor 192.0.2.2 as 65001;
	ipv4 { import all; export none; };
	ipv4 multicast { table mcast4; import all; export none; };
	ipv6 { import all; export none; mandatory on; };
}
```

## FRR

`bgpd` keeps a RIB per AFI/SAFI and per VRF. Families are entered with
`address-family` and enabled per neighbor with `activate`. IPv4 unicast is
active for every neighbor by default; `no bgp default ipv4-unicast` turns that
off and `bgp default ipv6-unicast` turns IPv6 on by default. Multicast SAFI
routes are handed to `zebra` with their SAFI (`frr bgpd/bgp_zebra.c`); zebra
keeps a separate multicast RIB used for PIM RPF (`frr doc/user/pim.rst`,
§ "Multicast RIB Commands"). Sources: `frr doc/user/bgp.rst` (§ "Address
Families", § "IPv6 Support"), `frr bgpd/bgp_vty.c`, `frr lib/iana_afi.h`.

Families, from `address-family` commands in `frr bgpd/bgp_vty.c` and the IANA
values in `frr lib/iana_afi.h`:

- `ipv4|ipv6 unicast` → 1/1, 2/1
- `ipv4|ipv6 multicast` → 1/2, 2/2
- `ipv4|ipv6 labeled-unicast` → 1/4, 2/4
- `ipv4|ipv6 vpn` (also `vpnv4`, `vpnv6`) → 1/128, 2/128
- `ipv4|ipv6 flowspec` → 1/133, 2/133
- `ipv4|ipv6 unreachability` → SAFI 81 (draft-ietf-idr-upa)
- `l2vpn evpn` → 25/70
- `link-state` → 16388/71
- ENCAP (SAFI 7) exists in code for VNC/RFAPI only; there is no `address-family` command for it

```frr
router bgp 65000
 no bgp default ipv4-unicast
 neighbor 192.0.2.2 remote-as 65001
 !
 address-family ipv4 unicast
  neighbor 192.0.2.2 activate
 exit-address-family
 address-family ipv4 multicast
  neighbor 192.0.2.2 activate
 exit-address-family
 address-family ipv6 unicast
  neighbor 192.0.2.2 activate
 exit-address-family
```

## GoBGP

Families are listed per neighbor (or peer group) as `afi-safis`. With none
listed, a neighbor gets IPv4 or IPv6 unicast by the address family of its
address, and an interface (unnumbered) neighbor gets both
(`gobgp pkg/config/oc/default.go`). Sources: `gobgp docs/sources/configuration.md`,
`gobgp pkg/config/oc/bgp_configs.go` (`AfiSafiType`), `gobgp pkg/packet/bgp/bgp.go`
(`RF_*`).

Families (`afi-safi-name` → AFI/SAFI):

- `ipv4-unicast`, `ipv6-unicast` → 1/1, 2/1
- `ipv4-multicast`, `ipv6-multicast` → 1/2, 2/2 (configurable; the `gobgp` CLI's `-a` option does not accept them)
- `ipv4-labelled-unicast`, `ipv6-labelled-unicast` → 1/4, 2/4
- `l3vpn-ipv4-unicast`, `l3vpn-ipv6-unicast` → 1/128, 2/128
- `l3vpn-ipv4-multicast`, `l3vpn-ipv6-multicast` → 1/129, 2/129
- `l2vpn-vpls` → 25/65
- `l2vpn-evpn` → 25/70
- `rtc` → 1/132 (route target constraint)
- `ipv4-encap`, `ipv6-encap` → 1/7, 2/7
- `ipv4-flowspec`, `ipv6-flowspec` → 1/133, 2/133
- `l3vpn-ipv4-flowspec`, `l3vpn-ipv6-flowspec`, `l2vpn-flowspec` → 1/134, 2/134, 25/134
- `ipv4-srpolicy`, `ipv6-srpolicy` → 1/73, 2/73
- `ls` → 16388/71
- `ipv4-mup`, `ipv6-mup` → 1/85, 2/85
- `opaque` → 16397/241 (key/value)

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-as = 65001
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-multicast"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-unicast"
```

## bgpfc

`done` for RFC 4760 itself: every row in COMPLIANCE.md "RFC 4760" is done,
including the §7 AFI/SAFI disable on a malformed MP attribute. The only
families are IPv4 unicast and IPv6 unicast (AGENTS.md §4, "Address families in
v1"), chosen per neighbor with `families ipv4-unicast ipv6-unicast;`
(`docs/config.md`). The SAFI 2 row reads "done (unicast only is parsed)":
multicast is not planned, and the VPN families are out of scope (AGENTS.md §9).
Code: `crates/bgpfc-wire/src/mp.rs`, `crates/bgpfc-wire/src/capability.rs`,
`crates/bgpfc-fsm/src/machine.rs` (`negotiate_families`).

## Differences that matter

- Defaults differ: FRR activates IPv4 unicast for every neighbor unless told
  not to; GoBGP picks the family from the neighbor's address; BIRD has no
  implicit channel; bgpfc defaults to both unicast families.
- Only BIRD has a per-family "must negotiate" knob (`mandatory`); the others
  bring the session up with whatever subset both sides share.
- Multicast SAFI: BIRD and GoBGP only carry it as routes in a table; FRR feeds
  it to zebra's multicast RIB for PIM RPF.
- Family breadth: GoBGP negotiates the most families (VPLS, RTC, SR Policy,
  MUP, VPN flowspec, opaque), but several of them are carry-only and can only be
  originated through the gRPC API; FRR alone has BGP-LS production from an IGP
  and the UPA SAFI.
