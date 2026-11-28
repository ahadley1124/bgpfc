# Bridge FDB and EVPN-VXLAN MAC handling

A Linux bridge forwards Ethernet frames using its forwarding database (FDB):
MAC address (and VLAN) to port. In an EVPN-VXLAN overlay the routing daemon
becomes part of that: it learns local MACs from the kernel FDB and
advertises them in BGP EVPN, and it installs remote MACs as FDB entries
pointing at a VXLAN device with the remote VTEP as destination, plus
"flood" entries (all-zero MAC) for broadcast and unknown traffic. Neighbour
(ARP/ND) entries may be synced the same way for ARP suppression and IRB.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7432 | BGP MPLS-Based Ethernet VPN | MAC/IP (type 2), IMET (type 3) routes, MAC mobility |
| RFC 8365 | A Network Virtualization Overlay Solution Using Ethernet VPN (EVPN) | VXLAN encapsulation |
| RFC 7348 | Virtual eXtensible Local Area Network (VXLAN) | data plane |
| RFC 9135 / RFC 9136 | Integrated Routing and Bridging in EVPN / IP Prefix Advertisement in EVPN | IRB, type-5 (FRR) |
| RFC 8584 | Framework for EVPN Designated Forwarder Election Extensibility | multihoming (FRR) |
| — | Linux bridge FDB (`bridge(8)`, `RTM_NEWNEIGH` with `AF_BRIDGE`) | no RFC; implementation feature |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial (preliminary) | `protocol bridge` syncs an `eth` table with a bridge FDB (and VXLAN FDB); `protocol evpn` translates MAC and IMET routes only |
| FRR 10.9-dev | yes | `zebra` reads and programs bridge/VXLAN FDB, flood lists and neighbours; `bgpd` EVPN with IRB, type-5, multihoming |
| GoBGP 4.11 | no | EVPN NLRI only ("very experimental"); no FDB programming, zebra client sends IP routes only |
| bgpfc | not planned | not BGP unicast; EVPN not on the AGENTS.md §9 roadmap |

## BIRD

BIRD 3 adds an `eth` net type (MAC + VLAN ID, with an interface and an
optional next hop for VXLAN). `protocol bridge` keeps an `eth` table in sync
with one Linux bridge (`bridge device`, mandatory): it exports entries to the
bridge FDB and to the FDB of the VXLAN device on that bridge, listens to
kernel notifications and rescans (`scan time`, default 60 s); `vlan filtering`
must match the bridge's `vlan_filtering`. Linux only. Static `route eth MAC
via "eth0"` or `via IP dev "vxlan0" mpls VNI` builds entries by hand.
`protocol evpn` (a "preliminary release limited to basic handling of MAC and
IMET EVPN routes") maps between an `evpn` table and an `eth` table by RD and
route targets, with `encapsulation vxlan { tunnel device }`, a VNI for
untagged traffic and VLAN-to-VNI ranges; it manages the VXLAN interface's
VLAN membership. The operator creates the bridge and VXLAN devices with
learning off. Sources: `bird doc/bird.sgml` (§ "Ethernet forwarding
entries", "Bridge", "EVPN").

```bird
eth table ethtab0;
evpn table evpntab;

protocol bridge bridge0 {
	eth { table ethtab0; export all; };
	bridge device "br0";
	vlan filtering;
}

protocol evpn evpn0 {
	eth { table ethtab0; };
	evpn { table evpntab; };
	rd 10:12;
	route target (rt, 10, 10);
	encapsulation vxlan { tunnel device "vxlan0"; };
	vni 100;
}
```

## FRR

`zebra` learns interfaces, bridges, VXLAN devices (traditional per-VNI
devices or a Single VXLAN Device with `external`/`vnifilter`, the
recommended form) and VLAN-to-VNI maps from the kernel, reads local MACs from
the bridge FDB and neighbours from ARP/ND, and hands them to bgpd. Remote
MACs from EVPN type-2 routes are written back as FDB entries on the VXLAN
device toward the remote VTEP, remote VTEPs from type-3 routes are added to
the VXLAN flood list (head-end replication), and remote neighbours go into
the neighbour table (`frr zebra/rt_netlink.c`). bgpd's `address-family l2vpn
evpn` with `advertise-all-vni` turns this on; `vrf NAME / vni N` makes an L3
VNI for symmetric IRB. Multihoming (`evpn mh es-id`, `es-sys-mac`, DF
election) uses L2 nexthop groups. Duplicate MACs (mobility) are detected and
shown with `show evpn mac vni ... duplicate`. FRR never creates the
interfaces and needs dynamic learning off on VXLAN ports. Sources:
`frr doc/user/evpn.rst`, `frr doc/user/zebra.rst` (§ "Single Vxlan Device
Support"), `frr doc/user/bgp.rst` (§ EVPN).

```frr
vrf vrf1
 vni 100
exit-vrf
!
router bgp 65000
 neighbor 192.0.2.2 remote-as internal
 address-family l2vpn evpn
  neighbor 192.0.2.2 activate
  advertise-all-vni
  advertise-svi-ip
 exit-address-family
```

## GoBGP

GoBGP carries the `l2vpn-evpn` family and lets an operator or controller add
EVPN routes (MAC/IP, IMET, Ethernet Segment, ...) with `gobgp global rib -a
evpn add ...`; the docs call the feature "still very experimental". It does
not read or write any FDB, and its zebra client only sends IPv4/IPv6 unicast
and VPN routes (`gobgp pkg/server/zclient.go` `newIPRouteBody`). Sources:
`gobgp docs/sources/evpn.md`.

```shell
gobgp global rib -a evpn add macadv aa:bb:cc:dd:ee:ff 10.0.0.1 etag 0 label 100 rd 64512:10 rt 64512:10 encap vxlan
gobgp global rib -a evpn add multicast 10.0.0.1 etag 0 rd 64512:10 rt 64512:10 encap vxlan pmsi ingress-repl 100 10.0.0.1
```

## bgpfc

Not planned. bgpfc negotiates IPv4/IPv6 unicast only (AGENTS.md §4) and has
no Ethernet tables or FDB code; EVPN is not on the AGENTS.md §9 roadmap.

## Differences that matter

- BIRD's EVPN is explicitly preliminary (MAC and IMET routes only); FRR's
  covers IRB, type-5 prefixes and multihoming.
- BIRD models FDB entries as routes in an `eth` table that filters and
  static routes can touch; FRR keeps them inside zebra with no filter hook.
- Neither creates bridges or VXLAN devices; both expect kernel learning off
  on the VXLAN port.
- GoBGP is a control-plane-only EVPN speaker; something else must program
  the switch.
