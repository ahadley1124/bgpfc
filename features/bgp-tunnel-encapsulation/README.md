# BGP Tunnel Encapsulation attribute

The Tunnel Encapsulation attribute (type 23) tells the receiver how to reach a
route's next hop through a tunnel: one TLV per tunnel type (VXLAN, NVGRE,
GRE, MPLS-in-GRE, MPLS-in-UDP, GENEVE, SR Policy, ...) with sub-TLVs for the
remote endpoint, encapsulation details (VNI, key), protocol type, colour and
UDP port. RFC 9012 made it usable on any SAFI and deprecated RFC 5512's
dedicated Encapsulation SAFI (7). The lighter Encapsulation extended community
names only a tunnel type; EVPN over VXLAN uses it to signal the encapsulation,
and the Color extended community steers routes into SR policies.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 9012 | The BGP Tunnel Encapsulation Attribute | obsoletes RFC 5512 and RFC 5566; updated by RFC 9830 |
| RFC 5512 | The BGP Encapsulation SAFI and the BGP Tunnel Encapsulation Attribute | obsoleted; SAFI 7; still cited by FRR's VNC docs and GoBGP code |
| RFC 8365 | A Network Virtualization Overlay Solution Using EVPN | the Encapsulation extended community in EVPN |
| RFC 9830 | Advertising Segment Routing Policies in BGP | tunnel type 15 (SR Policy) sub-TLVs |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | attribute 23 not in `proto/bgp/bgp.h`; passed on as an unknown optional transitive attribute |
| FRR 10.9-dev | partial | `bgpd` parses and keeps attribute 23 and its sub-TLVs; Encapsulation ext-community used by EVPN; ENCAP SAFI only inside VNC/RFAPI; no user knob to originate the attribute |
| GoBGP 4.11 | partial | attribute and sub-TLVs encoded/decoded (incl. Color, SR Policy); `ipv4-encap`/`ipv6-encap` SAFI 7 negotiable; originated through gRPC; encap ext-community from the CLI |
| bgpfc | not planned | `docs/bgp-rfcs.md` marks RFC 9012 `no` |

## BIRD

Not supported as a feature. The attribute table in `bird proto/bgp/bgp.h`
has no type 23, so BIRD treats the attribute as unknown optional transitive
and passes it on. There is no Encapsulation SAFI channel. BIRD's EVPN
implementation encodes VXLAN through its own `encapsulation vxlan { ... }`
protocol option rather than this attribute (`bird doc/bird.sgml`, § "EVPN").

## FRR

`bgpd` validates and stores attribute 23 (`frr bgpd/bgp_attr.c`, flag and
length checks, a limit on sub-TLVs, RFC 9012 cited in `frr bgpd/bgp_attr.h`),
with tunnel types in `frr bgpd/bgp_encap_types.h` (L2TPv3, GRE, IP-in-IP,
VXLAN, NVGRE, MPLS, MPLS-in-GRE, VXLAN-GPE, MPLS-in-UDP). The Encapsulation
extended community is attached to EVPN routes (VXLAN) and the Color extended
community (`ECOMMUNITY_COLOR`, RFC 9012) is settable with `set extcommunity
color` for SR-TE steering. The ENCAP SAFI (7) exists in the code but is used
only by the VNC/RFAPI subsystem, whose docs still cite RFC 5512
(`frr doc/user/vnc.rst`); there is no `address-family` command for it and no
documented way to originate the attribute on ordinary routes. RFC 9012 is in
the supported-RFC list of `frr doc/user/about.rst`. Sources: those files and
`frr bgpd/bgp_encap_tlv.c`.

```frr
! Colour for SR-TE steering (RFC 9012 Color extended community)
route-map SET-COLOR permit 10
 set extcommunity color 00:100
!
router bgp 65000
 neighbor 192.0.2.2 remote-as 65000
 address-family ipv4 unicast
  neighbor 192.0.2.2 route-map SET-COLOR out
 exit-address-family
```

## GoBGP

The Tunnel Encapsulation attribute is fully modelled: tunnel types L2TPv3,
GRE, IP-in-IP, VXLAN, NVGRE, MPLS, MPLS-in-GRE, VXLAN-GRE, MPLS-in-UDP,
SR Policy (15) and GENEVE, and sub-TLVs Encapsulation, Protocol, Color,
Egress Endpoint, UDP Destination Port and the SR Policy set
(`gobgp pkg/packet/bgp/bgp.go`, `gobgp proto/api/attribute.proto`,
`TunnelEncapAttribute`). The RFC 5512 Encapsulation SAFI is available as
`ipv4-encap` / `ipv6-encap`; the CLI can list those RIBs (`-a encap`) but its
`rib add` has no case for them, so routes and the attribute are originated
through gRPC. The Encapsulation extended community is set from the CLI with
`encap <type>`, documented for EVPN routes.
Received attributes are carried, not acted on. Sources:
`gobgp docs/sources/cli-command-syntax.md`, `gobgp docs/sources/evpn.md`,
`gobgp cmd/gobgp/global.go` (`encapParser`).

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.2"
    peer-as = 65000
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-encap"
```

```sh
gobgp global rib -a evpn add multicast 10.0.0.1 etag 0 rd 10.0.0.1:100 rt 65000:100 encap vxlan
```

## bgpfc

`not planned`. `docs/bgp-rfcs.md` marks RFC 9012 `no`. Attribute 23 is not
decoded: on IPv4/IPv6 unicast routes it is kept as an unrecognised optional
transitive attribute and passed on with the Partial bit set (COMPLIANCE.md
"RFC 4271", §5 row). bgpfc negotiates no SAFI 7.

## Differences that matter

- Origination: only GoBGP can originate the attribute (through gRPC); FRR
  parses and keeps it but has no knob; BIRD only passes it along.
- SAFI 7: GoBGP negotiates it for any neighbor; FRR only inside VNC; BIRD not
  at all. RFC 9012 deprecates it anyway.
- EVPN encapsulation signalling: FRR and GoBGP use the Encapsulation
  extended community; BIRD's EVPN is VXLAN-only by configuration.
- Colour-based steering into SR policies exists only in FRR.
