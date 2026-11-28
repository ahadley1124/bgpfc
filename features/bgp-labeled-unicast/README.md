# BGP labeled unicast (BGP-LU)

BGP labeled unicast binds an MPLS label to a unicast prefix: the NLRI carries
the label (stack) in front of the prefix, under SAFI 4. It distributes
transport labels for router loopbacks between IGP domains or ASes (Seamless
MPLS, inter-AS option C), and in data centres it replaces LDP. Each hop that
rewrites the next hop allocates its own label and installs a label swap.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8277 | Using BGP to Bind MPLS Labels to Address Prefixes | obsoletes RFC 3107; defines the Multiple Labels capability |
| RFC 3107 | Carrying Label Information in BGP-4 | obsoleted; still what BIRD and FRR docs cite |
| RFC 4760 | Multiprotocol Extensions for BGP-4 | SAFI 4 is carried in MP_REACH/MP_UNREACH |
| RFC 4798 | Connecting IPv6 Islands over IPv4 MPLS (6PE) | IPv6 labeled unicast with an IPv4-mapped next hop |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `ipv4 mpls` / `ipv6 mpls` channels plus an `mpls` channel for local labels; MPLS subsystem marked experimental |
| FRR 10.9-dev | yes | `bgpd` `address-family ipv4 labeled-unicast` (and `ipv6`); labels from zebra's label manager |
| GoBGP 4.11 | partial | `ipv4-labelled-unicast` negotiated and carried; labels set by the operator; no forwarding entries |
| bgpfc | not planned | not in AGENTS.md; `docs/bgp-rfcs.md` marks RFC 8277 `no` (MPLS) |

## BIRD

Labeled routes are stored in ordinary `ipv4`/`ipv6` tables with the label in
the next hop. A BGP instance becomes MPLS-aware when it has both an
`ipv4 mpls`/`ipv6 mpls` channel and an `mpls` channel: it then allocates
local labels for routes it imports (label policy `aggregate` is suggested
for BGP, one label per next hop) and announces the matching MPLS swap
routes into an MPLS table, which a `kernel` protocol exports to the Linux
MPLS FIB. Without an `mpls` channel BIRD still passes third-party labels on
(route reflector use). Up to 8 labels per next hop. `extended next hop` on
an `ipv6 mpls` channel gives 6PE-style IPv4-mapped next hops (RFC 4798).
The MPLS subsystem is documented as experimental. Sources: `bird doc/bird.sgml`
(§ "MPLS", § "MPLS options", § "BGP" › "Channel configuration"),
`bird proto/bgp/packets.c`.

```bird
mpls domain mdom;
mpls table mtab;

protocol kernel krt_mpls {
	mpls { table mtab; export all; };
}

protocol bgp lu_core {
	local 10.0.0.1 as 65000;
	neighbor 10.0.0.2 as 65001;
	ipv4 mpls { import all; export all; };
	mpls { label policy aggregate; };
}
```

## FRR

`bgpd` supports SAFI 4 for both AFIs; the labeled-unicast family shares the
unicast RIB. Labels for local routes come from zebra's label manager (label
pool, `frr bgpd/bgp_labelpool.c`) and zebra installs the LSPs. Locally
originated prefixes use implicit-null by default; `bgp labeled-unicast
explicit-null` (or the per-AFI `ipv4-explicit-null`/`ipv6-explicit-null`)
changes that. The Multiple Labels capability of RFC 8277 is not in
`frr bgpd/bgp_open.h`; the topotest `bgp_lu_multiple_labels` checks that label
stacks of up to five labels from ExaBGP are received and passed on. IPv6 families over an IPv4 session get an IPv4-mapped next hop
(`frr bgpd/bgp_updgrp_packet.c`), which is the 6PE encoding, but 6PE is not
documented. Sources: `frr doc/user/bgp.rst` (§ "Address Families",
§ "Labeled unicast", § "LABEL MANAGER"), `frr bgpd/bgp_label.c`.

```frr
router bgp 65500
 bgp router-id 192.0.2.1
 bgp labeled-unicast explicit-null
 neighbor 192.0.2.2 remote-as 65501
 !
 address-family ipv4 unicast
  no neighbor 192.0.2.2 activate
  network 192.168.2.1/32
 exit-address-family
 !
 address-family ipv4 labeled-unicast
  neighbor 192.0.2.2 activate
 exit-address-family
```

## GoBGP

`ipv4-labelled-unicast` and `ipv6-labelled-unicast` are negotiated and their
NLRI decoded and encoded (the codec cites RFC 3107 and RFC 8277,
`gobgp pkg/packet/bgp/bgp.go`). Routes are originated from the CLI or gRPC
with an explicit label; GoBGP allocates no labels and its zebra client
installs only unicast and VPN routes, so labeled unicast is not programmed
into a FIB (`gobgp pkg/server/zclient.go`). Sources:
`gobgp docs/sources/configuration.md`, `gobgp cmd/gobgp/global.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.2"
    peer-as = 65001
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-labelled-unicast"
```

```sh
gobgp global rib -a ipv4-mpls add 10.255.0.1/32 100 nexthop 10.0.0.1
```

## bgpfc

`not planned`. AGENTS.md §4 limits v1 to IPv4 and IPv6 unicast, and
`docs/bgp-rfcs.md` marks RFC 8277 `no` ("MPLS"). bgpfc has no MPLS data
plane, and it never advertises SAFI 4. An `MP_REACH_NLRI` for SAFI 4 is a
family bgpfc cannot parse: it is treated as an incorrect MP attribute, which
disables that family for the session and keeps the session up (RFC 4760 §7;
COMPLIANCE.md "RFC 4760" and row "8950 §3" for the VPN case;
`crates/bgpfc-wire/src/mp.rs`, `supported`).

## Differences that matter

- Only BIRD and FRR allocate local labels and install MPLS forwarding; GoBGP
  is a label carrier and origination tool.
- BIRD needs an explicit `mpls` channel and a kernel MPLS table; FRR uses
  zebra's label manager with no extra BGP config.
- Default label for local routes: FRR implicit-null unless configured; BIRD
  label policy per `mpls` channel (`prefix` by default, `aggregate` advised).
- None of the three advertises the RFC 8277 Multiple Labels capability;
  6PE is documented only by BIRD.
