# MPLS forwarding and label management

MPLS forwards packets on a short label instead of the IP destination. A
routing daemon that supports it allocates local labels from a label space,
installs label-switching entries (push at the ingress, swap in transit, pop
at the egress) into the kernel's MPLS table (Linux `AF_MPLS`, needs the
`mpls_router` module and `net.mpls.platform_labels`), and attaches labels to
IP routes. BGP carries labels for labeled unicast and VPNs; LDP and segment
routing distribute them inside a network.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 3031 | Multiprotocol Label Switching Architecture | FEC, LSP, push/swap/pop |
| RFC 3032 | MPLS Label Stack Encoding | label values 0–15 reserved |
| RFC 8277 | Using BGP to Bind MPLS Labels to Address Prefixes | obsoletes RFC 3107 (BGP labeled unicast) |
| RFC 4364 / RFC 4659 | BGP/MPLS IP VPNs (IPv4 / IPv6) | VPN labels |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes (experimental) | MPLS domains, label ranges, MPLS tables and channels; label policies; Kernel protocol exports MPLS routes |
| FRR 10.9-dev | yes | `zebra` LSP table, static `mpls lsp`, label manager with chunks, labeled unicast, L3VPN, LDP, SR |
| GoBGP 4.11 | partial | carries labeled unicast and VPN NLRI; requests a label chunk from zebra for VRF labels; programs no LSPs itself |
| bgpfc | partial | the kernel's `AF_MPLS` routes for its own labels, of BGP routes and VRFs, and labels on routes; no LDP, no static labels |

## BIRD

BIRD calls the subsystem experimental. An `mpls domain` is a label space
with ranges (`static` 16–1000 and `dynamic` 1000–10000 by default; more with
`label range NAME { start; length; }`). An `mpls table` holds MPLS routes
keyed by local label. A protocol becomes MPLS-aware by adding an `mpls`
channel, which allocates labels by `label policy`: `prefix` (one per prefix,
default, for IGPs), `aggregate` (one per next hop set, for BGP), `static`
(set `mpls_label` in a filter) or `vrf` (one per VRF, L3VPN only). Labeled IP
routes carry the local label in `mpls_label`, and the protocol announces the
matching MPLS route by itself. MPLS-aware protocols are BGP (labeled unicast
and VPN channels such as `ipv6 mpls`, `vpn4 mpls`), Static, L3VPN and EVPN;
the Kernel protocol (Linux) exports the MPLS table. Next hops carry a label
stack of up to 8 labels. Labels cannot be shared between protocols. Sources:
`bird doc/bird.sgml` (§ "MPLS", "MPLS options", "MPLS switching rules",
§ "Static"), `bird proto/bgp/bgp.c`.

```bird
mpls domain mdom {
	label range bgprange { start 2000; length 1000; };
}
mpls table mtab;

protocol kernel krt_mpls {
	mpls { table mtab; export all; };
}

protocol bgp pe2 {
	local 10.0.0.1 as 64512;
	neighbor 10.0.0.2 as 64512;
	ipv4 mpls { import all; export all; };
	mpls { label range bgprange; label policy aggregate; };
}
```

## FRR

`zebra` keeps the MPLS LSP table and programs it over netlink. Static LSPs
are `mpls lsp IN-LABEL GATEWAY OUT-LABEL|explicit-null|implicit-null`, and
static routes can push labels (`ip route ... label 777`). `mpls
<enable|disable>` under an interface sets the kernel's per-interface MPLS
input. The label manager hands out label chunks to daemons (LDP, IS-IS/OSPF
SR, BGP `label vpn export auto`, pathd) from 16–1048575; `mpls label
dynamic-block` restricts dynamic requests so static labels outside it never
collide. `mpls fec nexthop-resolution` lets BGP labeled-unicast LSPs resolve
recursively. bgpd supports labeled unicast (RFC 3107/8277) and L3VPN with
per-VRF or per-next-hop VPN labels. Sources: `frr doc/user/zebra.rst`
(§ "MPLS Commands", "MPLS label chunks", "FEC nexthop entry resolution over
MPLS networks"), `frr doc/user/bgp.rst` (§ "Labeled unicast", "VRF Route
Leaking").

```frr
mpls label dynamic-block 100000 199999
mpls lsp 18 10.125.0.2 implicit-null
mpls lsp 19 10.125.0.2 20
ip route 192.0.2.1/32 10.125.0.2 label 777
!
interface eth0
 mpls enable
!
router bgp 64512
 neighbor 10.0.0.2 remote-as 64512
 address-family ipv4 labeled-unicast
  neighbor 10.0.0.2 activate
 exit-address-family
```

## GoBGP

GoBGP encodes and decodes labeled families (`ipv4-labelled-unicast`, `ipv6-labelled-unicast`,
`l3vpn-ipv4-unicast`, ...), and routes with labels can be injected from the
CLI (`gobgp global rib add -a ipv4-mpls 10.0.0.0/24 100/200`). It has no MPLS
dataplane code. With zebra, `mpls-label-range-size` asks zebra's label
manager for a chunk (FRR 5.0 and later), from which GoBGP assigns one label
per VRF and registers it with zebra; VPN routes sent to zebra carry their
labels in the next hop. Sources: `gobgp docs/sources/zebra.md`,
`gobgp docs/sources/cli-command-syntax.md`, `gobgp pkg/server/zclient.go`,
`gobgp pkg/packet/bgp/bgp.go` (RFC 3107 / RFC 8277 label encoding).

```toml
[zebra.config]
  enabled = true
  url = "unix:/var/run/frr/zserv.api"
  version = 6
  mpls-label-range-size = 1000

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.2"
    peer-as = 64512
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-labelled-unicast"
```

## bgpfc

Not planned. bgpfc negotiates IPv4 and IPv6 unicast only (AGENTS.md §4,
"Address families in v1"), installs plain unicast routes
(`crates/bgpfc-fib/src/route.rs`), and VPN families are on the AGENTS.md §9
out-of-scope list. Labeled NLRI is not decoded.

## Differences that matter

- Default label ranges differ: BIRD static 16–1000 and dynamic 1000–10000;
  FRR's label manager uses 16–1048575 unless `dynamic-block` is set.
- BIRD allocates labels per protocol and cannot share one between
  protocols; FRR's label manager arbitrates chunks between daemons.
- BIRD's BGP `aggregate` policy gives one label per next-hop group; FRR's
  VPN export uses per-VRF labels by default (`allocation-mode per-vrf|per-nexthop`).
- GoBGP only signals labels; forwarding needs FRR zebra or another dataplane.
