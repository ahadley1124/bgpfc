# BGP/MPLS IP VPNs (L3VPN, 6VPE, 6PE)

BGP/MPLS IP VPNs let a provider carry many customers' routing tables over one
core. A PE keeps a VRF per customer; routes exported from a VRF get a Route
Distinguisher (RD) prepended, so overlapping customer prefixes stay distinct
(VPN-IPv4/VPN-IPv6 NLRI, SAFI 128), one or more Route Target (RT) extended
communities that say which VRFs import them, and an MPLS service label. 6VPE
carries IPv6 VPN routes over an IPv4 core; 6PE does the same for global IPv6
with labeled unicast.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4364 | BGP/MPLS IP Virtual Private Networks (VPNs) | VPN-IPv4, RD, RT, label per route |
| RFC 4659 | BGP-MPLS IP VPN Extension for IPv6 VPN | VPN-IPv6 (6VPE), IPv4-mapped next hop over an IPv4 core |
| RFC 4798 | Connecting IPv6 Islands over IPv4 MPLS Using IPv6 Provider Edge Routers (6PE) | IPv6 labeled unicast, IPv4-mapped next hop |
| RFC 4360 | BGP Extended Communities Attribute | Route Target encoding |
| RFC 8277 | Using BGP to Bind MPLS Labels to Address Prefixes | label encoding in VPN NLRI (FRR cites it for SAFI 128) |
| RFC 6368 | Internal BGP as the PE-CE Protocol | ATTR_SET (attribute 128); none of the three implements it |
| RFC 4684 | Constrained Route Distribution (RT-Constrain) | SAFI 132; GoBGP only (`rtc`) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `vpn4`/`vpn6` channels, `protocol l3vpn` maps VRF tables to VPN tables; MPLS marked experimental |
| FRR 10.9-dev | yes | `bgpd` `ipv4 vpn`/`ipv6 vpn`, per-VRF `rd vpn export`, `rt vpn`, `label vpn export`; also SRv6 backend |
| GoBGP 4.11 | partial | `l3vpn-ipv4-unicast`; `[[vrfs]]` with RD/RTs; VPN routes into kernel VRFs only through zebra |
| bgpfc | out of scope | AGENTS.md §9 ("VPN families"); `docs/bgp-rfcs.md` marks 4364/4659 `later`, 4798 `no` |

## BIRD

VPN routes live in `vpn4`/`vpn6` tables, exchanged over BGP channels
`vpn4 mpls`/`vpn6 mpls` (SAFI 128) and `vpn4 multicast`/`vpn6 multicast`
(SAFI 129). The `l3vpn` protocol is the PE function: it links per-VRF
`ipv4`/`ipv6` tables to the VPN tables, adding `rd`, `export target` and a
label on export and importing VPN routes whose RTs intersect `import target`
(stripping RD and label). An `mpls` channel is mandatory in `l3vpn`; label
policy `vrf` gives one label per VRF. Only the best route per network is
translated. The `vrf` option binds kernel and other protocols to a Linux VRF
device. `extended next hop` on a `vpn6` channel enables 6VPE IPv4-mapped next
hops (RFC 4659); on an `ipv6 mpls` channel, 6PE (RFC 4798). No ATTR_SET
(RFC 6368) support: `bird proto/bgp/bgp.h` has no attribute 128. Sources:
`bird doc/bird.sgml` (§ "L3VPN", § "VPN IPv4 and IPv6 routes", § "MPLS",
§ "BGP" › "Channel configuration"), `bird proto/l3vpn/`.

```bird
mpls domain mdom;
mpls table mtab;
vpn4 table vpntab4;
ipv4 table vrf0v4;

protocol kernel krt_mpls { mpls { table mtab; export all; }; }
protocol kernel kernel0v4 {
	vrf "vrf0";
	ipv4 { table vrf0v4; export all; };
	kernel table 100;
}

protocol bgp pe2 {
	local 10.0.0.1 as 10;
	neighbor 10.0.0.2 as 10;
	vpn4 mpls { table vpntab4; import all; export all; };
	mpls { label policy aggregate; };
}

protocol l3vpn l3vpn0 {
	vrf "vrf0";
	ipv4 { table vrf0v4; };
	vpn4 { table vpntab4; };
	mpls { label policy vrf; };
	rd 10:12;
	import target [(rt, 10, 32..40)];
	export target [(rt, 10, 30)];
}
```

## FRR

Each customer VRF is a `router bgp ASN vrf NAME` instance; its routes are
leaked to the VPN RIB of the default instance with `export vpn` (needs
`rd vpn export`, `rt vpn export|both`, and a label: `label vpn export auto`
from zebra, `per-vrf` by default or `per-nexthop`) and back with
`import vpn` against `rt vpn import`. VPN routes are exchanged in
`address-family ipv4 vpn` / `ipv6 vpn`. `bgp retain route-target all` (on by
default) keeps VPN routes no local VRF imports. Inter-AS option B is
`mpls bgp l3vpn-multi-domain-switching` on an interface; `mpls bgp
forwarding` allows VPN routes without a transport label on directly connected
eBGP. The same VRF can use SRv6 instead of MPLS (see `bgp-srv6`). 6VPE/6PE
and ATTR_SET are not documented; no attribute 128 in `frr bgpd/bgpd.h`.
Sources: `frr doc/user/bgp.rst` (§ "L3VPN VRFs", § "VRF Route Leaking",
§ "L3VPN over GRE interfaces"), `frr bgpd/bgp_mplsvpn.c`.

```frr
router bgp 65001
 neighbor 10.0.0.2 remote-as 65001
 neighbor 10.0.0.2 update-source lo
 address-family ipv4 vpn
  neighbor 10.0.0.2 activate
 exit-address-family
!
router bgp 65001 vrf vrf1
 address-family ipv4 unicast
  redistribute connected
  rd vpn export 65001:1
  rt vpn both 65001:1
  label vpn export auto
  export vpn
  import vpn
 exit-address-family
```

## GoBGP

`l3vpn-ipv4-unicast`, `l3vpn-ipv6-unicast` (SAFI 128) and the multicast
variants (SAFI 129) are negotiated. A `[[vrfs]]` entry is an RD plus import
and export RT lists; routes added to a VRF (`gobgp vrf NAME rib add`) or
learned from a neighbor with `neighbors.config.vrf` become VPN routes in the
global RIB, and VPN routes whose RTs match a VRF's import list are sent to
that VRF's neighbors as plain unicast (`gobgp pkg/server/server.go`,
`gobgp internal/pkg/table/policy.go`, `CanImportToVrf`). Labels are given
by the operator or, with zebra and `mpls-label-range-size`, requested from
zebra; VPN routes go into kernel VRFs only through zebra
(`gobgp pkg/server/zclient.go`). `rtc` (RFC 4684) is negotiable. 6VPE/6PE and
ATTR_SET: not found in docs or code. Sources: `gobgp docs/sources/configuration.md`
(`[[vrfs]]`), `gobgp docs/sources/cli-command-syntax.md` (§ "vrf subcommand").

```toml
[[vrfs]]
  [vrfs.config]
    name = "vrf1"
    rd = "65000:100"
    both-rt-list = ["65000:100"]

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.2"
    peer-as = 65000
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "l3vpn-ipv4-unicast"
```

```sh
gobgp vrf vrf1 rib add 192.0.2.0/24
gobgp global rib -a vpnv4 add 198.51.100.0/24 label 100 rd 65000:100 rt 65000:100
```

## bgpfc

`out of scope`: AGENTS.md §9 lists "VPN families" among the things
not to build until the maintainer says otherwise; `docs/bgp-rfcs.md` puts RFC
4364, 4659 and 4684 under `later` and RFC 4798 under `no`. COMPLIANCE.md row
"8950 §3" (VPN-IPv4 with a VPN-IPv6 next hop) is `n/a` for the same reason:
a VPN `MP_REACH_NLRI` disables that family for the session (RFC 4760 §7).

## Differences that matter

- Model: BIRD translates between separate VRF and VPN tables with an explicit
  `l3vpn` protocol; FRR leaks between per-VRF BGP instances and the default
  instance's VPN RIB; GoBGP keeps VRF routes as VPN routes in one global RIB.
- Labels: BIRD and FRR allocate them (label policy / zebra label manager);
  GoBGP needs the operator or zebra.
- 6VPE/6PE: only BIRD documents it (`extended next hop` on `vpn6` /
  `ipv6 mpls` channels).
- FRR alone can run the same VRF over SRv6 instead of MPLS; GoBGP alone
  negotiates RT-Constrain.
- ATTR_SET (RFC 6368) is in none of them.
