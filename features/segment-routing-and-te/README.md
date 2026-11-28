# Segment routing and traffic engineering

Segment routing (SR) steers a packet by putting an ordered list of segments
in its header: MPLS labels (SR-MPLS) or IPv6 addresses in a Segment Routing
Header (SRv6). The IGP floods node, prefix and adjacency SIDs, so no LDP or
RSVP is needed. SR policies (SR-TE) pick a segment list per (color,
endpoint), configured locally or computed by a PCE over PCEP; BGP routes are
steered into a policy by a color extended community. Flexible algorithms and
link affinities (administrative groups) let the IGP compute constrained
paths.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8402 | Segment Routing Architecture | |
| RFC 8660 | Segment Routing with the MPLS Data Plane | |
| RFC 8986 | SRv6 Network Programming | SID format, End/End.X/End.DT4/... behaviours |
| RFC 8667 / RFC 8665 | IS-IS / OSPF Extensions for Segment Routing | SR-MPLS in the IGP |
| RFC 9352 | IS-IS Extensions to Support SRv6 | |
| RFC 9350 | IGP Flexible Algorithm | |
| RFC 9256 | Segment Routing Policy Architecture | colors, candidate paths, binding SID |
| RFC 5440 | Path Computation Element Communication Protocol (PCEP) | |
| RFC 8231 / RFC 8281 | PCEP Extensions for Stateful PCE / for PCE-Initiated LSP Setup | |
| RFC 8664 | PCEP Extensions for Segment Routing | |
| RFC 3630 / 5305 / 5329 / 7308 | TE extensions to OSPF / IS-IS / OSPFv3; Extended Administrative Groups | affinity bits |
| RFC 8669 | Segment Routing Prefix Segment Identifier Extensions for BGP | BGP Prefix-SID attribute |
| RFC 9252 | BGP Overlay Services Based on SRv6 | SRv6 L3VPN/EVPN |
| draft-ietf-idr-segment-routing-te-policy-11 | Advertising Segment Routing Policies in BGP | revision GoBGP implements |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no SR, SRv6, PCEP or TE in docs or code |
| FRR 10.9-dev | yes (parts experimental) | `isisd`/`ospfd` SR-MPLS, `isisd` SRv6 and flex-algo, `zebra` SRv6 locators, `pathd` SR-TE + PCEP, `bgpd` SRv6 L3VPN and color steering, affinity maps |
| GoBGP 4.11 | partial | wire formats only: SR Policy SAFI, Prefix-SID, SRv6 service TLVs, BGP-LS SR TLVs, SRv6 MUP draft; no dataplane |
| bgpfc | not planned | no SR families or attributes; AGENTS.md §9 does not list SR |

## BIRD

Not supported. `bird doc/bird.sgml` and `bird proto/` have no segment
routing, SRv6, PCEP or TE; BIRD's MPLS support covers BGP labels, static and
L3VPN only.

## FRR

SR-MPLS: `isisd` (RFC 8667) and `ospfd` (RFC 8665), both marked
experimental, with `segment-routing on`, `global-block`/`local-block`,
`node-msd` and per-prefix SIDs; labels come from zebra's label manager. IS-IS
also does flex-algo (RFC 9350, up to 128 algorithms, affinity constraints;
new metric types not yet implemented) and SRv6 (RFC 9352). `zebra` manages
SRv6 locators (`segment-routing / srv6 / locators`, classic or uSID
`behavior usid`), the encapsulation source address and SID allocation
(RFC 8986 format). bgpd uses a locator for SRv6 L3VPN and global tables
(RFC 9252; `segment-routing srv6 / locator`), and steers routes into SR-TE
policies by color (`set extcommunity color`, `set sr-te color`, RFC 9256
Color-Only bits). `pathd` installs SR policies: explicit segment lists of
labels or of NAIs resolved from the TED (`mpls-te import ospfv2|isis`),
binding SIDs, candidate paths by preference, and dynamic paths from a PCE
over PCEP (module `-M pathd_pcep`; RFC 5440, 8231, 8281, 8664; `sr-draft07`
for old PCEs). `staticd` can configure SRv6 SIDs and routes over SRv6
segment lists. Affinity names are mapped to bits with `affinity-map NAME
bit-position N` and applied under `link-params`. Sources:
`frr doc/user/pathd.rst`, `frr doc/user/isisd.rst` (§ "Segment Routing",
"Flex-Algos", "SRv6"), `frr doc/user/ospfd.rst` (§ "Segment Routing"),
`frr doc/user/zebra.rst` (§ "Segment-Routing IPv6"), `frr doc/user/bgp.rst`
(§ "BGP-Based L3 Service over SRv6"), `frr doc/user/affinitymap.rst`,
`frr doc/user/static.rst`.

```frr
router isis CORE
 net 49.0001.0000.0000.0001.00
 segment-routing on
 segment-routing global-block 16000 23999
 segment-routing prefix 10.0.0.1/32 index 1
!
segment-routing
 traffic-eng
  segment-list SL1
   index 10 mpls label 16002
   index 20 mpls label 16004
  !
  policy color 1 endpoint 10.0.0.4
   name to-pe4
   binding-sid 1111
   candidate-path preference 100 name CP1 explicit segment-list SL1
```

## GoBGP

GoBGP encodes and decodes SR-related BGP data but installs nothing:
the SR Policy SAFI (`ipv4-srpolicy`, `ipv6-srpolicy`; draft revision 11, used
from the Go library API, `gobgp docs/sources/lib-srpolicy.md`), the
Prefix-SID attribute (RFC 8669) with SRv6 L3 service TLVs (RFC 9252,
`gobgp pkg/packet/bgp/prefix_sid.go`), BGP-LS SR and SR-policy TLVs, and the
SRv6 Mobile User Plane SAFI (draft-ietf-bess-mup-safi-01,
`gobgp docs/sources/srv6_mup.md`). There is no PCEP and no IGP. SR policies
are injected through gRPC (`AddPath` with an SR Policy NLRI), not
`gobgpd.conf`; the neighbour only needs the family enabled.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.10"
    peer-as = 64512
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-srpolicy"
```

## bgpfc

Not planned. bgpfc handles IPv4/IPv6 unicast only (AGENTS.md §4). It does
not decode the Prefix-SID attribute; as an unrecognised optional transitive
attribute it is kept and passed on with Partial set (COMPLIANCE.md, RFC 4271
§5 rows). SR, PCEP and TE are not on the AGENTS.md §9 roadmap.

## Differences that matter

- FRR is the only one that computes or installs SR paths; GoBGP is useful as
  a controller-side BGP speaker that injects SR policies; BIRD has nothing.
- FRR does not implement the BGP SR Policy SAFI in bgpd (no such SAFI in
  `frr lib/zebra.h`); it takes policies
  from local config or PCEP and steers BGP routes by color. GoBGP carries
  the SAFI. A GoBGP controller cannot program an FRR head-end over BGP SR
  Policy.
- FRR's IS-IS SR lacks binding SID, SRMS, SRLB and multiple SRGBs
  (documented limits), and only `isisd` documents flex-algo; `ospfd.rst`
  has none.
- GoBGP's SR Policy follows draft revision 11, not a published RFC.
