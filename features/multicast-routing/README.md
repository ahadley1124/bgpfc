# Multicast routing (PIM, IGMP/MLD, MSDP)

IP multicast delivers one stream to many receivers. Hosts signal interest
with IGMP (IPv4) or MLD (IPv6); routers build distribution trees with PIM:
sparse mode (PIM-SM) joins toward a Rendezvous Point and then switches to the
source tree, source-specific multicast (SSM) joins straight to a known
source, dense mode floods and prunes. RP addresses are configured statically
or learned through the Bootstrap Router mechanism (BSR) or Cisco AutoRP;
MSDP shares active sources between PIM-SM domains. RPF checks use the
unicast RIB or a separate multicast RIB, which BGP can feed with SAFI 2
routes.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7761 | Protocol Independent Multicast - Sparse Mode (PIM-SM) | obsoletes RFC 4601, still cited in FRR code |
| RFC 4607 | Source-Specific Multicast for IP | SSM range 232.0.0.0/8 |
| RFC 4604 | Using IGMPv3 and MLDv2 for Source-Specific Multicast | |
| RFC 3973 | PIM - Dense Mode (PIM-DM) | FRR `ip pim dm` |
| RFC 5059 | Bootstrap Router (BSR) Mechanism for PIM | |
| RFC 3618 | Multicast Source Discovery Protocol (MSDP) | |
| RFC 2236 / RFC 3376 | IGMPv2 / IGMPv3 | |
| RFC 2710 / RFC 3810 | MLD / MLDv2 for IPv6 | |
| RFC 3956 | Embedding the RP Address in an IPv6 Multicast Address | FRR `embedded-rp` |
| RFC 4760 | Multiprotocol Extensions for BGP-4 | SAFI 2 (multicast) for RPF routes |
| — | Cisco AutoRP | vendor protocol, no RFC |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no PIM/IGMP/MLD; BGP can carry `ipv4 multicast`/`ipv6 multicast` SAFI only |
| FRR 10.9-dev | yes | `pimd` (PIM-SM/SSM/DM, IGMPv2/v3, BSR, AutoRP, MSDP), `pim6d` (PIM-SM/SSM, MLDv1/v2, BSR, embedded RP); VRF-aware |
| GoBGP 4.11 | no | no PIM; encodes the `ipv4-multicast`/`ipv6-multicast` and VPN multicast families |
| bgpfc | not planned | not BGP unicast; AGENTS.md §9 does not list it |

## BIRD

No multicast routing. BIRD has no PIM, IGMP or MLD and its Kernel protocol
installs no multicast forwarding entries. Its BGP supports the multicast
SAFI as channels (`ipv4 multicast`, `ipv6 multicast`, and VPN multicast),
which stores routes in ordinary tables for a third party to use. Sources:
`bird doc/bird.sgml` (§ "BGP" › "Channel configuration").

## FRR

`pimd` implements PIM-SM with IGMPv2 and v3 (default 3), SSM (range from
`ip pim ssm prefix-list`, default 232.0.0.0/8) and, per interface, dense or
sparse-dense mode (`ip pim sm|dm|sm-dm`). RPs are static (`rp ADDR GROUPS`
under `router pim`), from BSR (`bsr candidate-bsr`, `bsr candidate-rp`,
`ip pim bsm`), or from AutoRP (discovery on by default; `autorp announce`,
`autorp send-rp-discovery` for a mapping agent). MSDP peers and mesh groups
are configured under `router pim` (`msdp peer`, `msdp mesh-group`; default
peer is not implemented). RPF uses the unicast or multicast RIB according to
`rpf-lookup-mode` (default `mrib-then-urib`); the MRIB is filled by `ip
mroute` or `ip import-table ... mrib`. PIM also serves as underlay for EVPN
BUM traffic. `pim6d` does PIM-SM/SSM for IPv6 with MLDv1/v2 (default v2),
BSR and embedded RP. Both are VRF-aware (`router pim vrf NAME`). On Linux
4.19 or later is recommended for PIM-SM. Sources: `frr doc/user/pim.rst`,
`frr doc/user/pimv6.rst`, `frr doc/user/zebra.rst` (§ "zebra Table Import"),
`frr pimd/` (RFC citations).

```frr
router pim
 rp 192.0.2.1 239.0.0.0/8
 ssm prefix-list SSM-RANGE
 msdp peer 198.51.100.2 source 192.0.2.1
!
ip prefix-list SSM-RANGE seq 5 permit 232.0.0.0/8 ge 32
!
interface eth0
 ip pim
!
interface eth1
 ip pim
 ip igmp
 ip igmp version 3
```

## GoBGP

No multicast routing. GoBGP can negotiate and carry the multicast SAFI
(`ipv4-multicast`, `ipv6-multicast`, `l3vpn-ipv4-multicast`,
`l3vpn-ipv6-multicast`; `gobgp pkg/packet/bgp/bgp.go`) but has no PIM, IGMP
or MLD, and its zebra client sends unicast routes only.

## bgpfc

Not planned. bgpfc negotiates IPv4 and IPv6 unicast only (AGENTS.md §4,
"Address families in v1") and has no multicast protocols; none are on the
AGENTS.md §9 roadmap.

## Differences that matter

- FRR is the only one of the three that routes multicast; BIRD and GoBGP can
  only exchange SAFI 2 routes for someone else's RPF.
- FRR's IPv4 side has dense mode, AutoRP and MSDP; its IPv6 side (`pim6d`)
  has no MSDP or AutoRP in its docs.
- FRR's `router pim` is only a container; PIM runs where `ip pim` is set on
  an interface, and IGMP only with `ip igmp`.
