# BGP services over SRv6 (and the SRv6 MUP SAFI)

With SRv6, the service label of an L3VPN, EVPN or global-table route is
replaced by an SRv6 SID: an IPv6 address on the egress PE whose function
(End.DT4, End.DT6, End.DT46, ...) decapsulates the packet into the right
table. BGP carries the SID in the Prefix-SID attribute (type 40) as SRv6 L3
or L2 Service TLVs, so an IPv6-only core needs no MPLS and no LDP. The Mobile
User Plane (MUP) SAFI applies the same idea to 5G user-plane traffic, mapping
GTP-U sessions to SRv6 segments.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 9252 | BGP Overlay Services Based on Segment Routing over IPv6 (SRv6) | SRv6 L3/L2 Service TLVs in the Prefix-SID attribute, SID structure, transposition |
| RFC 8669 | Segment Routing Prefix Segment Identifier Extensions for BGP | the Prefix-SID attribute itself |
| RFC 8986 | SRv6 Network Programming | endpoint behaviours (End.DT4/DT6/DT46, ...) |
| draft-ietf-bess-mup-safi-01 | BGP Extensions for the Mobile User Plane (MUP) SAFI | SAFI 85; what GoBGP implements. Successor of the individual draft-mpmz-bess-mup-safi |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no Prefix-SID attribute (type 40) and no SRv6 in docs or code |
| FRR 10.9-dev | yes | `bgpd` + `zebra` SRv6 locators; L3VPN and global IPv4/IPv6 over SRv6 with SID allocation and data plane; no MUP |
| GoBGP 4.11 | partial | Prefix-SID SRv6 TLVs encoded/decoded; MUP SAFI (`ipv4-mup`, `ipv6-mup`) originated from CLI/gRPC; no SID allocation, no data plane |
| bgpfc | partial | IPv4 and IPv6 VPNs (`vrf NAME { sid ...; }`, End.DT46), transposed SIDs taken; no services for the default VRF, no MUP |

## BIRD

Not supported. The BGP attribute list (`bird proto/bgp/bgp.h`) has no
Prefix-SID attribute, and neither the user guide nor the code mentions SRv6
or MUP; a received Prefix-SID is an unknown optional transitive attribute.

## FRR

zebra owns SRv6 locators (`segment-routing / srv6 / locators / locator NAME /
prefix ... block-len ... node-len ... func-bits ...`) and the SID manager.
In `bgpd`, `segment-routing srv6` plus `locator NAME` in an instance enables
the SRv6 backend. A VRF exports with `sid vpn export auto|N|explicit X:X::X:X`
per address family, or `sid vpn per-vrf export ...` for one End.DT46 SID for
both families, next to the usual `rd vpn export`, `rt vpn`, `import/export vpn`.
The global table can be carried too: `sid export auto [behavior dt46]` under
`address-family ipv4|ipv6 unicast` of the default VRF, with
`neighbor ... encapsulation-srv6` to send the Prefix-SID. Received routes are
installed with H.Encaps or, with `encap-behavior H_Encaps_Red`, the reduced
form; a route is used only when its SID is reachable (`show bgp nexthop
detail`). `srv6-only` (default) rejects VPN updates without an SRv6 SID;
`no srv6-only` allows MPLS and SRv6 together, and per-neighbor
`encapsulation-srv6|encapsulation-mpls` filters each kind. The code also
parses the SRv6 L2 Service TLV, and a topotest exists for EVPN type-5 over
SRv6 (`frr tests/topotests/bgp_srv6_evpn_rt5`), but the user guide documents
only the L3 services. No MUP SAFI. Sources: `frr doc/user/bgp.rst`
(§ "BGP-Based L3 Service over SRv6" and subsections, § "Segment-Routing IPv6"),
`frr doc/user/zebra.rst` (§ "Segment-Routing IPv6"), `frr bgpd/bgp_srv6.c`,
`frr bgpd/bgp_attr.c`.

```frr
segment-routing
 srv6
  locators
   locator loc1
    prefix 2001:db8:1:1::/64 block-len 40 node-len 24 func-bits 16
!
router bgp 1
 no bgp default ipv4-unicast
 neighbor 2001::2 remote-as 2
 neighbor 2001::2 capability extended-nexthop
 address-family ipv4 vpn
  neighbor 2001::2 activate
 exit-address-family
 segment-routing srv6
  locator loc1
!
router bgp 1 vrf vrf10
 address-family ipv4 unicast
  network 192.168.1.0/24
  sid vpn export auto
  rd vpn export 11:10
  rt vpn both 77:77
  import vpn
  export vpn
 exit-address-family
```

## GoBGP

The Prefix-SID attribute with SRv6 L3 and L2 Service TLVs and the SID
structure sub-sub-TLV is decoded, encoded and exposed in gRPC
(`gobgp pkg/packet/bgp/prefix_sid.go`, `gobgp proto/api/attribute.proto`,
`PrefixSID`), so a program can attach SRv6 SIDs to VPN routes and read them
from received ones. GoBGP allocates no SIDs and programs no SRv6 routes. The
MUP SAFI (85) is implemented after draft-ietf-bess-mup-safi-01: Interwork
Segment Discovery, Direct Segment Discovery, and Type 1 and Type 2 Session
Transformed routes, originated with `gobgp global rib add -a ipv4-mup|ipv6-mup`
(the discovery routes carry an SRv6 SID, behaviour and SID structure in a
Prefix-SID attribute) and the BGP MUP extended community; VRFs with RD/RT
apply to MUP routes. Sources: `gobgp docs/sources/srv6_mup.md`,
`gobgp pkg/packet/bgp/mup.go`, `gobgp cmd/gobgp/global.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "2001::1"
    peer-as = 65000
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-mup"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-mup"
```

```sh
gobgp global rib add -a ipv4-mup dsd 10.0.0.1 rd 100:100 prefix 2001:db8:1:1::/64 locator-node-length 24 function-length 16 behavior END_DT4 rt 10:10 mup 10:10 nexthop 2001::2
```

## bgpfc

`not planned`. `docs/bgp-rfcs.md` marks RFC 9252 `no` (Segment Routing is
"outside what bgpfc is for"). A received Prefix-SID attribute is not decoded;
on IPv4/IPv6 unicast routes it is kept as an unrecognised optional transitive
attribute and passed on with the Partial bit set (COMPLIANCE.md "RFC 4271",
§5 row). RFC 8669 is marked `no` as well.

## Differences that matter

- Only FRR is an SRv6 PE: it allocates SIDs from zebra locators, installs
  encapsulation routes and checks SID reachability.
- GoBGP is the only one with the MUP SAFI, and treats SRv6 as data to carry
  and originate through its API.
- FRR rejects VPN routes without a SID while an SRv6 locator is configured,
  unless `no srv6-only`; mixed MPLS/SRv6 needs that and per-neighbor
  `encapsulation-*`.
- BIRD has no SRv6.
