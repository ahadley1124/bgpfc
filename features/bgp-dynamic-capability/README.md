# Dynamic capability

Capabilities are normally fixed when the session comes up, so enabling a
new address family or changing graceful-restart timers means resetting
the session. The dynamic capability (code 67) adds a CAPABILITY message
(type 6) with which a speaker can advertise or withdraw capabilities on an
established session, without a reset.

## Standards

| Document | Title | Notes |
|---|---|---|
| draft-ietf-idr-dynamic-cap | Dynamic Capability for BGP-4 | capability 67, CAPABILITY message type 6; still a draft |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | not in docs or code |
| FRR 10.9-dev | yes | `bgpd`; `neighbor PEER capability dynamic`, `bgp default dynamic-capability` |
| GoBGP 4.11 | no | no capability 67; only an OpenConfig message counter named `dynamic-cap` |
| bgpfc | not planned | not sent; a received one is ignored as unknown |

## BIRD

Not supported: neither `doc/bird.sgml` nor `proto/bgp` mentions it, and
the capability parser has no case 67.
Sources: `bird proto/bgp/packets.c` (capability parser).

## FRR

`neighbor PEER capability dynamic` negotiates it; `bgp default
dynamic-capability` turns it on for all neighbors, and the `datacenter`
profile does so by default. Over an established session `bgpd` can then
set or unset Multiprotocol (activating an address family), graceful
restart and LLGR (timers), ORF, FQDN, software version, paths
limit, extended next hop, the link-local next hop capability and the BGP
role; route refresh, AS4, dynamic, add-path, enhanced route refresh and
extended message are skipped when sending and receiving. The user guide
also lists "enabling/disabling add-path", but `bgp_packet.c` ignores
add-path in CAPABILITY messages, so that claim could not be confirmed.
`clear bgp PEER capabilities` re-sends capabilities such as FQDN
through it.
Sources: `frr doc/user/bgp.rst` ("Configuring Peers", `bgp default
dynamic-capability`, `clear bgp ... capabilities`), `frr doc/user/basic.rst`
(profile table), `frr bgpd/bgp_packet.c` (`bgp_capability_send`),
`frr bgpd/bgp_open.h` (`CAPABILITY_CODE_DYNAMIC 67`), `frr bgpd/bgpd.h`
(`BGP_MSG_CAPABILITY 6`).

```frr
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 capability dynamic
 address-family ipv6 unicast
  neighbor 198.51.100.2 activate
 exit-address-family
```

## GoBGP

Not supported. `pkg/packet/bgp/bgp.go` defines no capability 67 and no
CAPABILITY message; the `dynamic-cap` field in `bgp_configs.go` is a
message counter from the OpenConfig model.
Sources: `gobgp pkg/packet/bgp/bgp.go` (`BGP_CAP_*`),
`gobgp pkg/config/oc/bgp_configs.go`.

## bgpfc

`not planned`: not mentioned in AGENTS.md, README.md or docs/bgp-rfcs.md.
bgpfcd never sends capability 67 and keeps a received one as
`Capability::Unknown` (RFC 5492 §5), so FRR peers fall back to static
capabilities. A change of `families` or `extended-next-hop` resets the
session at reload (docs/config.md, "Reload").

## Differences that matter

- Only FRR implements it; with any other peer, FRR resets the session to
  change capabilities like everyone else.
- In FRR it is off by default in the `traditional` profile and on in
  `datacenter`.
