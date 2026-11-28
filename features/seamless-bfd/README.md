# Seamless BFD (S-BFD)

S-BFD is a simplified BFD for checking a path to a remote node without a
handshake. The remote node runs a stateless "reflector" that answers any
S-BFD packet addressed to one of its pre-published discriminators; the
local "initiator" knows that discriminator in advance (by configuration, or
learned through an IGP or BGP-LS), sends packets, and declares the path up
or down from the replies. With no per-session state on the reflector, it
scales to many initiators and suits checking segment-routing paths and
tunnels end to end.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7880 | Seamless Bidirectional Forwarding Detection (S-BFD) | initiator and reflector, discriminators |
| RFC 7881 | Seamless BFD (S-BFD) for IPv4, IPv6, and MPLS | UDP port 7784 |
| RFC 9247 | BGP - Link State (BGP-LS) Extensions for S-BFD | discriminator distribution; BIRD's roadmap names it |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | not in `proto/bfd`; `doc/roadmap.md` lists "Seamless BFD" as an expected feature |
| FRR 10.9-dev | partial | `bfdd`: initiator, reflector and SRv6-encapsulated echo; IPv6 only, no IPv4, MPLS or ADMIN DOWN handling |
| GoBGP 4.11 | no | no S-BFD in code or docs |
| bgpfc | not planned | no BFD of any kind (`docs/bgp-rfcs.md`: RFC 9247 `no`) |

## BIRD

Not implemented. `doc/roadmap.md` lists "Seamless BFD" (RFC 7880-7886)
under expected features and notes BGP-LS (RFC 9247) is also needed for it
on BGP.

## FRR

`bfdd` implements S-BFD as extra session modes of `peer`. An initiator is
`peer ADDR bfd-mode sbfd-init bfd-name NAME [multihop] local-address ADDR
remote-discr N`; it can also carry the packets through an SRv6 segment list
(`srv6-source-ipv6`, `srv6-encap-data`) to test a specific path. `bfd-mode
sbfd-echo` sends packets that loop back to the initiator through SRv6 and
needs no configuration on the far end. A reflector is `sbfd reflector
source-address ADDR discriminator N|N-M ...` in the `bfd` node
(`bfdd/bfdd_cli.c`). The user guide lists what is
missing: S-BFD over IPv4-only packets, the ADMIN DOWN logic, echo inside an
initiator session, and MPLS. `show bfd peers`, `show bfd peers counters`
and `show bfd bfd-name NAME` cover S-BFD sessions. No client daemon
(`bgpd`, `staticd`, `pathd`) references S-BFD sessions in the source, so
the state is for monitoring only. Sources: `frr doc/user/sbfd.rst`,
`frr bfdd/bfd.c`, `frr bfdd/bfd_packet.c`, `frr bfdd/bfdd_cli.c`.

```frr
! initiator on A (200::A), checking reflector D (200::D) directly
bfd
 peer 200::D bfd-mode sbfd-init bfd-name a-d multihop local-address 200::A remote-discr 456
 exit
exit
!
! reflector on D
bfd
 sbfd reflector source-address 200::D discriminator 456
exit
```

## GoBGP

Not supported. GoBGP's BFD (`docs/sources/bfd.md`) is RFC 5880/5881/5883
asynchronous BFD for BGP neighbors only.

## bgpfc

Not planned. bgpfc has no BFD; AGENTS.md does not mention S-BFD, and
`docs/bgp-rfcs.md` marks RFC 9247 `no`.

## Differences that matter

- Only FRR implements S-BFD, and only over IPv6 (plain or SRv6-encapsulated).
- FRR's S-BFD sessions are not wired to routing clients, unlike its classic
  BFD sessions; use them for monitoring and alarms, not to pull routes.
- Discriminators are configured by hand in FRR; none of the projects learns
  them from IS-IS, OSPF or BGP-LS (RFC 9247).
