# LDP and pseudowires

The Label Distribution Protocol (LDP) builds MPLS label-switched paths along
the IGP's shortest paths: each router binds a label to each FEC (usually the
IGP prefixes) and tells its neighbours. Targeted LDP sessions also signal
pseudowires, point-to-point Layer 2 circuits over MPLS, and LDP-signalled
VPLS builds multipoint Ethernet services from a mesh of them. Operators use
LDP for a BGP-free core and for L2VPN services.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5036 | LDP Specification | base protocol, UDP/TCP 646 |
| RFC 5561 | LDP Capabilities | |
| RFC 5918 | LDP 'Typed Wildcard' FEC | |
| RFC 5919 | Signaling LDP Label Advertisement Completion | end-of-LIB |
| RFC 6720 | The Generalized TTL Security Mechanism (GTSM) for LDP | |
| RFC 7552 | Updates to LDP for IPv6 | LDPv6, dual stack |
| RFC 5443 | LDP IGP Synchronization | |
| RFC 4447 | Pseudowire Setup and Maintenance Using LDP | obsoleted by RFC 8077 |
| RFC 8077 | Pseudowire Setup and Maintenance Using LDP | current text of 4447 |
| RFC 6667 | LDP 'Typed Wildcard' FEC for PWid and Generalized PWid FEC Elements | |
| RFC 4762 | VPLS Using LDP Signaling | |
| RFC 4761 | VPLS Using BGP for Auto-Discovery and Signaling | the BGP alternative (GoBGP NLRI only) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no LDP, pseudowire or VPLS in docs or code |
| FRR 10.9-dev | yes | `ldpd` (from OpenBSD ldpd): LDP v4/v6, targeted sessions, PWid pseudowires, LDP VPLS; no pseudowire dataplane on Linux |
| GoBGP 4.11 | no | no LDP; encodes RFC 4761 BGP VPLS NLRI (`l2vpn-vpls`) only |
| bgpfc | not planned | not BGP; AGENTS.md §9 does not list it |

## BIRD

Not supported. `bird doc/bird.sgml` and `bird proto/` have no LDP,
pseudowire or VPLS; BIRD's MPLS labels come from BGP, static routes and
L3VPN (see `features/mpls-forwarding`).

## FRR

`ldpd` implements LDP with Liberal Label Retention, Downstream Unsolicited
and Independent Control by default (`ordered-control` switches to Ordered
Control). It cites RFC 5036, 6720, 6667, 5919, 5561, 7552 and 4447 in its
docs, and RFC 5918 and 5443 in code (`frr ldpd/ldp.h`, `frr ldpd/*.c`).
Labels go into zebra's LSP table and onto IGP routes (shown as `label N` on
OSPF/IS-IS routes). Knobs: per-family `discovery transport-address`, hello
and targeted-hello timers, `neighbor ... targeted`, TCP-MD5 `neighbor ...
password`, GTSM (`ttl-security`), `session holdtime`, label filters (`label
local advertise|allocate`, `label remote accept`), explicit null,
`dual-stack transport-connection prefer ipv4` / `cisco-interop`, and IGP
sync (`wait-for-sync`). L2VPN: `l2vpn NAME type vpls` with `bridge`, `member
interface` and `member pseudowire` (with `neighbor lsr-id`, `pw-id`,
`control-word`, `pw-status disable`, `vc type ethernet|ethernet-tagged`);
only PWid (FEC 128) is signalled. Pseudowires go to zebra, but on Linux
zebra's netlink dataplane does nothing with them (`netlink_put_pw_update_msg`
returns success, `frr zebra/zebra_mpls_netlink.c`); only OpenBSD's kernel is
programmed (`frr zebra/zebra_mpls_openbsd.c`), or a dataplane plugin using
the `pw_install` hook. Sources: `frr doc/user/ldpd.rst`, `frr ldpd/`,
`frr zebra/zebra_pw.c`.

```frr
mpls ldp
 router-id 10.0.0.2
 neighbor 10.0.0.1 password s3cret
 !
 address-family ipv4
  discovery transport-address 10.0.0.2
  label local advertise explicit-null
  interface eth1
  !
 exit-address-family
!
l2vpn CUST1 type vpls
 bridge br0
 member interface eth2
 member pseudowire mpw0
  neighbor lsr-id 10.0.0.1
  pw-id 100
```

## GoBGP

No LDP. GoBGP can carry the `l2vpn-vpls` family, the RFC 4761 BGP VPLS NLRI
and its extended community (`gobgp pkg/packet/bgp/vpls.go`), but builds no
pseudowires or forwarding state from it.

## bgpfc

Not planned. LDP is not BGP, and BGP VPLS (RFC 4761) is a family bgpfc does
not negotiate (AGENTS.md §4 lists IPv4 and IPv6 unicast).

## Differences that matter

- Only FRR speaks LDP; BIRD and GoBGP need FRR (or another LDP speaker) next
  to them for an LDP core.
- FRR ldpd signals pseudowires on Linux but cannot forward them there
  without an external dataplane; on OpenBSD it programs `mpw(4)`.
- FRR's VPLS is LDP-signalled (RFC 4762 style, PWid FEC); GoBGP only carries
  the BGP-signalled VPLS NLRI (RFC 4761). The two do not interoperate.
- FRR defaults to Independent Control; Juniper-style Ordered Control needs
  `ordered-control`.
