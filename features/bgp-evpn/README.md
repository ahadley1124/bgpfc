# EVPN (Ethernet VPN)

EVPN uses BGP (AFI 25 L2VPN, SAFI 70) as the control plane for Ethernet and
IP overlays: PEs or VTEPs advertise MAC/IP bindings, flooding endpoints,
Ethernet segments for multihoming, and IP prefixes, instead of learning MACs by
flooding. In data centres it runs over VXLAN (RFC 8365); in provider networks
over MPLS (RFC 7432). Route targets select which MAC-VRFs and IP-VRFs import
each route.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7432 | BGP MPLS-Based Ethernet VPN | route types 1-4, ESI, MAC mobility |
| RFC 8365 | A Network Virtualization Overlay Solution Using EVPN | VXLAN/NVGRE/GENEVE encapsulation, auto-derived RTs |
| RFC 9135 | Integrated Routing and Bridging in EVPN | symmetric/asymmetric IRB (type 2 with IP) |
| RFC 9136 | IP Prefix Advertisement in EVPN | route type 5 |
| RFC 8584 | Framework for EVPN Designated Forwarder Election Extensibility | FRR multihoming |
| RFC 9572 | Updates to EVPN BUM Procedures | route type 9 (I-PMSI); GoBGP has a deprecated encoder only |
| RFC 6514 | BGP Encodings and Procedures for Multicast in MPLS/BGP IP VPNs | PMSI Tunnel attribute (type 22) for IMET routes |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | `evpn` BGP channel; `protocol evpn` + `protocol bridge` for VXLAN; types 2 and 3 used, 1 and 4 decoded only; "preliminary release" |
| FRR 10.9-dev | yes | `bgpd` + `zebra`, `address-family l2vpn evpn`; types 1-5, IRB, multihoming, VXLAN data plane |
| GoBGP 4.11 | partial | `l2vpn-evpn` carried; types 1-5 originated from CLI/gRPC; no data plane; docs call it "very experimental" |
| bgpfc | out of scope | AGENTS.md §9 ("VPN families"); `docs/bgp-rfcs.md` marks RFC 7432 `later` |

## BIRD

BGP exchanges EVPN routes over the `evpn` channel into an `evpn` table. The
`evpn` protocol translates between that table and an `eth` table (Ethernet
forwarding entries), and the `bridge` protocol syncs the `eth` table with a
Linux bridge FDB, so remote MACs point at a VXLAN device. Each EVPN instance
needs `rd`, `import target`/`export target` (or `route target`), a `vni`
(or per-VLAN `vlan N { vni ...; }` blocks) and `encapsulation vxlan {
tunnel device ...; }`; VXLAN is the only encapsulation. Route types: the
codec decodes EAD (1), MAC/IP (2), IMET (3) and ES (4) and keeps any other
type as raw data (`bird proto/bgp/packets.c`, `bgp_decode_nlri_evpn`); the
user guide says EAD and ES are "currently not used by BIRD" and that the
implementation is "limited to basic handling of MAC and IMET EVPN routes".
No type 5 and no multihoming. Sources: `bird doc/bird.sgml` (§ "EVPN",
§ "EVPN routes", § "Bridge", § "BGP" › "Channel configuration"),
`bird proto/evpn/`.

```bird
evpn table evpntab;
eth table ethtab0;

protocol bgp spine1 {
	evpn { table evpntab; import all; export all; };
	local 10.0.0.1 as 10;
	neighbor 10.0.0.2 as 10;
}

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
	vlan 20 { range 10; vni 120; };
}
```

## FRR

`zebra` learns VNIs, bridges and SVIs from the kernel; `bgpd` advertises and
installs EVPN routes for them. `advertise-all-vni` under `address-family
l2vpn evpn` in one instance marks the underlay VRF and enables EVPN. Route
types 1 (EAD), 2 (MAC/IP), 3 (IMET), 4 (ES) and 5 (IP prefix) are implemented
(`frr lib/prefix.h`, `bgp_evpn_route_type`). Features documented: RD/RT per
VNI with auto-derivation (`auto-route-target ... rfc8365-compatible`),
symmetric and asymmetric IRB, type-5 export from a tenant VRF
(`advertise ipv4|ipv6 unicast` in that VRF), `advertise-svi-ip`,
`advertise-pip`, gateway-IP overlay index, MAC-VRF Site-of-Origin, downstream
VNI, all-active multihoming over LACP Ethernet segments, and head-end
replication or no flooding for BUM. Encapsulation in practice is VXLAN; the
doc mentions MPLS and GENEVE only as EVPN encapsulations in general. Sources:
`frr doc/user/evpn.rst`, `frr doc/user/bgp.rst` (§ "Ethernet Virtual Network
- EVPN" and its subsections), `frr bgpd/bgp_evpn.c`, `frr bgpd/bgp_evpn_mh.c`.

```frr
router bgp 4200000000
 neighbor 192.168.122.12 remote-as internal
 address-family l2vpn evpn
  neighbor 192.168.122.12 activate
  advertise-all-vni
  advertise-svi-ip
 exit-address-family
!
router bgp 4200000000 vrf vrf1
 address-family ipv4 unicast
  redistribute static
 exit-address-family
 address-family l2vpn evpn
  advertise ipv4 unicast
 exit-address-family
```

## GoBGP

`l2vpn-evpn` is negotiated and carried. Routes of types 1 (`a-d`),
2 (`macadv`), 3 (`multicast`), 4 (`esi`) and 5 (`prefix`) are added with
`gobgp global rib -a evpn add ...` or through gRPC, with ESI, labels/VNIs,
RD, RTs, the encapsulation extended community, router MAC and PMSI. Type 9
(I-PMSI, RFC 9572) has an encoder that is deprecated and not accepted on
receipt (`gobgp pkg/packet/bgp/bgp.go`). VRFs with RD/RT apply to EVPN
routes too (`gobgp internal/pkg/table/path.go`, `ToGlobalPath`). GoBGP
programs no bridge or VXLAN state; its docs show interop with FRR,
BaGPipe and YABGP and call the feature "still very experimental". Sources:
`gobgp docs/sources/evpn.md`, `gobgp cmd/gobgp/global.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.2"
    peer-as = 65000
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "l2vpn-evpn"
```

```sh
gobgp global rib -a evpn add macadv aa:bb:cc:dd:ee:ff 10.0.0.1 etag 0 label 100 rd 10.0.0.1:100 rt 65000:100 encap vxlan
gobgp global rib -a evpn add prefix 10.1.0.0/24 etag 0 label 5000 rd 10.0.0.1:200 rt 65000:200 encap vxlan router-mac bb:bb:bb:bb:bb:bb
```

## bgpfc

`out of scope`. AGENTS.md §9 lists "VPN families"; `docs/bgp-rfcs.md` marks
RFC 7432 `later`. bgpfc negotiates no L2VPN family, and an EVPN
`MP_REACH_NLRI` would be an unparsable family, disabled for the session
(RFC 4760 §7, `crates/bgpfc-wire/src/mp.rs`).

## Differences that matter

- Route types: FRR uses 1-5; GoBGP encodes 1-5 but does nothing with them;
  BIRD uses only 2 and 3.
- Only FRR does symmetric/asymmetric IRB, type-5 routing and multihoming.
- BIRD and FRR program the Linux bridge/VXLAN data plane (BIRD through its
  `bridge` protocol, FRR through zebra); GoBGP does not.
- RT auto-derivation (RFC 8365) exists only in FRR; BIRD and GoBGP need RTs
  configured.
