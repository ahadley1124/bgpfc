# BGP Link-State (BGP-LS)

BGP-LS exports a network's link-state topology (nodes, links, prefixes, and
their TE, segment routing and SRv6 attributes) out of the IGP into BGP, under
AFI 16388 / SAFI 71, with the details in the BGP-LS attribute (type 29). Its
consumers are controllers and PCEs that compute paths across one or more IGP
domains; routers rarely use the routes themselves.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 9552 | Distribution of Link-State and Traffic Engineering Information Using BGP | obsoletes RFC 7752 |
| RFC 7752 | North-Bound Distribution of Link-State and TE Information Using BGP | obsoleted; GoBGP code still cites it |
| RFC 9085 | BGP-LS Extensions for Segment Routing | SR-MPLS SIDs, SRGB, adjacency SIDs |
| RFC 9086 | BGP-LS Extensions for Segment Routing BGP Egress Peer Engineering | peer node/adjacency/set SIDs |
| RFC 9514 | BGP-LS Extensions for SRv6 | SRv6 SID NLRI and locators |
| RFC 9857 | (BGP-LS for SR Policy state; title not checked) | GoBGP cites it for its "SR Policy Candidate Path NLRI" |
| draft-ietf-idr-bgp-ls-bgp-only-fabric | BGP-LS for BGP-only fabrics | FRR `distribute bgp-fabric-link-state` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no BGP-LS family or attribute in docs or `proto/bgp` |
| FRR 10.9-dev | yes | `bgpd` `address-family link-state`; produces from IS-IS/OSPF via zebra's TED, or from BGP-only fabrics; also consumes |
| GoBGP 4.11 | partial | `ls` family carried; node/link/prefix/SRv6 SID/SR Policy NLRI originated from CLI/gRPC; no IGP source |
| bgpfc | partial | `families link-state`: takes, reflects and shows the topology; does not produce one. The TLVs of RFC 9085, 9086 and 9514 are passed on and shown as octets |

## BIRD

Not supported. The BGP channel table has no link-state family, the BGP
attribute list in `bird proto/bgp/bgp.h` has no type 29, and the user guide
mentions "link-state" only for OSPF's database. Sources: `bird doc/bird.sgml`
(§ "BGP" › "Channel configuration"), `bird proto/bgp/bgp.h`.

## FRR

`address-family link-state` (AFI 16388, SAFI 71) activated on a neighbor
makes `bgpd` negotiate BGP-LS, take the IS-IS/OSPF topology from zebra's
Traffic Engineering Database, turn it into Node, Link and Prefix NLRI and
advertise it. The same config on the other side consumes it. With
`distribute bgp-fabric-link-state [instance-id WORD]` it instead builds the
topology from BGP sessions and the BGP RIB (BGP-only fabrics); per-neighbor
`local-link-id` / `remote-link-id` override link identifiers. The code cites
RFC 9552, 9085, 9086 and 9514 (`frr bgpd/bgp_ls_nlri.c`). Sources:
`frr doc/user/bgp-linkstate.rst`, `frr bgpd/bgp_ls.c`, `frr bgpd/bgp_ls_ted.c`.

```frr
router isis 1
 net 49.0001.0300.0000.0001.00
 is-type level-2-only
!
interface eth0
 ip router isis 1
 isis network point-to-point
!
router bgp 65001
 bgp router-id 192.0.2.1
 neighbor 192.0.2.100 remote-as 65002
 neighbor 192.0.2.100 description SDN-Controller
 address-family link-state
  neighbor 192.0.2.100 activate
 exit-address-family
```

## GoBGP

The `ls` family is negotiated and its NLRI and BGP-LS attribute decoded and
encoded; the codec cites RFC 7752, 9552, 9085, 9086, 9514 and 9857
(`gobgp pkg/packet/bgp/`). GoBGP runs no IGP, so it is a collector or a
relay: it receives BGP-LS from routers and serves it over gRPC, and it can
originate Node, Link, IPv6 Prefix, SRv6 SID and SR Policy candidate path NLRI
with `gobgp global rib add -a ls ...` or the API. Sources:
`gobgp docs/sources/bgp-ls.md`, `gobgp pkg/packet/bgp/bgp.go`,
`gobgp pkg/packet/bgp/ls_sr_policy.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "172.100.100.101"
    peer-as = 65001
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ls"
```

```sh
gobgp global rib -a ls
gobgp global rib add -a ls node bgp protocol 2 identifier 7 local-asn 65001 local-bgp-ls-id 0 local-igp-router-id 0000.0000.0001 node-name r1
```

## bgpfc

`families link-state` for a neighbor: bgpfcd takes the topology, reflects or
passes it on octet for octet, sends it to monitoring stations and shows it
(`show routes link-state`, `GET /v1/routes?family=link-state`). It produces
none. What it does not know, the segment routing and SRv6 TLVs among it, is
kept and shown as octets.

## Differences that matter

- Only FRR produces BGP-LS from a running IGP (or from a BGP-only fabric);
  GoBGP originates only what an operator or program feeds it.
- GoBGP covers more NLRI types (SRv6 SID, SR Policy candidate paths); FRR
  documents Node, Link and Prefix NLRI.
- BIRD has no BGP-LS at all.
