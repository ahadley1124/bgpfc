# SR Policy SAFI (Segment Routing Traffic Engineering policies in BGP)

A controller uses the SR Policy SAFI (73) to push Segment Routing policies to
headend routers. The NLRI names a policy by distinguisher, colour and
endpoint; the Tunnel Encapsulation attribute (tunnel type 15, "SR Policy")
carries candidate paths with preference, binding SID and weighted segment
lists of MPLS labels or SRv6 SIDs. Service routes that carry the same colour
(Color extended community) and next hop are then steered into the policy.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 9830 | Advertising Segment Routing Policies in BGP | the published version of draft-ietf-idr-segment-routing-te-policy; `docs/bgp-rfcs.md` lists it |
| draft-ietf-idr-segment-routing-te-policy-11 | Advertising Segment Routing Policies in BGP | the revision GoBGP's docs say it implements |
| RFC 9256 | Segment Routing Policy Architecture | colour, endpoint, candidate paths, steering |
| RFC 9012 | The BGP Tunnel Encapsulation Attribute | carries the SR Policy sub-TLVs (see `bgp-tunnel-encapsulation`) |
| RFC 5440 | Path Computation Element Communication Protocol (PCEP) | FRR's alternative way to receive SR policies (`pathd`) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no SAFI 73, no Tunnel Encapsulation attribute |
| FRR 10.9-dev | no | no SAFI 73 in `bgpd`; SR-TE policies come from `pathd` (local config or PCEP), and BGP routes are steered by colour |
| GoBGP 4.11 | partial | `ipv4-srpolicy` / `ipv6-srpolicy` negotiated, encoded and decoded; originated through the Go library / gRPC only; not installed |
| bgpfc | partial | IPv4 and IPv6; checked and passed on within the domain; not installed |

## BIRD

Not supported. No SR Policy channel in the BGP channel table, and no Tunnel
Encapsulation attribute (type 23) in `bird proto/bgp/bgp.h`; the user guide
does not mention segment routing for BGP.

## FRR

`bgpd` does not implement the SR Policy SAFI: `frr lib/iana_afi.h` defines no
SAFI 73 and there is no `address-family` for it. SR-TE in FRR is the `pathd`
daemon, which holds SR-MPLS policies (`segment-routing / traffic-eng /
policy color C endpoint E`, candidate paths, segment lists, or dynamic paths
from a PCE over PCEP) and installs them through zebra. BGP steers routes into
them by colour and BGP next hop: the route-map action `set sr-te color N`, or
the Color extended community (`set extcommunity color`, with the colour-only
`CO` bits of RFC 9256 §8.8). FRR's BGP-LS also has an "SR Policy" prefix code
for reporting policies (`frr bgpd/bgp_route.h`). Sources: `frr doc/user/pathd.rst`
(§ "Configuration", § "Usage with BGP route-maps"), `frr doc/user/routemap.rst`
(`set sr-te color`), `frr doc/user/bgp.rst` (`set extcommunity color`).

```frr
segment-routing
 traffic-eng
  segment-list SL1
   index 10 mpls label 16001
   index 20 mpls label 16002
  !
  policy color 1 endpoint 192.0.2.4
   name example1
   binding-sid 1111
   candidate-path preference 100 name CP1 explicit segment-list SL1
!
route-map SET_SR_POLICY permit 10
 set sr-te color 1
!
router bgp 1
 neighbor 192.0.2.4 remote-as 1
 neighbor 192.0.2.4 update-source lo
 address-family ipv4 unicast
  neighbor 192.0.2.4 route-map SET_SR_POLICY in
 exit-address-family
```

## GoBGP

`ipv4-srpolicy` and `ipv6-srpolicy` (SAFI 73) are `afi-safi-name` values;
the NLRI (distinguisher, colour, endpoint) and the Tunnel Encapsulation type
15 sub-TLVs (preference, binding SID as an MPLS label or SRv6 SID, segment
lists, priority, candidate path name, ENLP) are encoded and decoded
(`gobgp pkg/packet/bgp/sr_policy.go`, `gobgp pkg/packet/bgp/bgp.go`). The
`gobgp` CLI's `-a` option has no SR Policy family, so policies are injected
through the Go library or gRPC (`AddPath` with an `SRPolicyNLRI` and a
`TunnelEncapAttribute`); `lib-srpolicy.md` says revision 11 of the draft is
implemented, while newer code comments cite RFC 9830. GoBGP does not install
or act on received policies. Sources: `gobgp docs/sources/lib-srpolicy.md`,
`gobgp proto/api/attribute.proto`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.168.20.2"
    peer-as = 65000
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-srpolicy"
```

## bgpfc

Partial. `families ipv4-sr-policy ipv6-sr-policy`: policies are checked (RFC 9830 §4.2.1,
`crates/bgpfc-wire/src/tunnel.rs`) and handed on within the segment routing
domain (`segment-routing`). None is installed.

## Differences that matter

- None of the three is an SR Policy headend over BGP: GoBGP is a controller-side
  speaker that can originate and relay SAFI 73, FRR uses PCEP or local config
  instead, BIRD has nothing.
- FRR steers BGP routes into policies by colour; GoBGP only carries the Color
  extended community.
- GoBGP's docs pin draft revision 11; check interop with RFC 9830 speakers on
  details the RFC changed (code comments show some RFC 9830 encodings, such as
  the binding SID label shift).
