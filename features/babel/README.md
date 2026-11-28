# Babel

Babel is a loop-avoiding distance-vector protocol designed to work well on
both wired networks and lossy wireless meshes. It uses feasibility conditions
and sequence numbers instead of counting to infinity, estimates link quality
(ETX on wireless, optionally RTT), and carries IPv4 and IPv6 routes in one
instance over IPv6 link-local transport (UDP port 6696). It is common in
community mesh networks and overlay/VPN meshes.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8966 | The Babel Routing Protocol | BIRD; FRR source (its user guide still cites RFC 6126) |
| RFC 6126 | The Babel Routing Protocol (obsoleted by 8966) | cited by FRR's `babeld.rst` |
| RFC 8967 | MAC Authentication for the Babel Routing Protocol | BIRD only |
| RFC 8968 | Babel Routing Protocol over DTLS | neither project cites or implements it |
| RFC 9079 | Source-Specific Routing for the Babel Routing Protocol | BIRD only (IPv6 SADR channel) |
| RFC 9229 | IPv4 Routes with an IPv6 Next Hop in Babel | BIRD only (`extended next hop`) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol babel`; RFC 8966, 8967, 9079, 9229 |
| FRR 10.9-dev | partial | `babeld`; base protocol only, default VRF only, no MAC auth |
| GoBGP 4.11 | no | BGP only; can take Babel routes from FRR's zebra |
| bgpfc | not planned | BGP-only daemon (AGENTS.md §1) |

## BIRD

`protocol babel` with `ipv4`, `ipv6` or `ipv6 sadr` channels; both address
families can run in one instance. Everything else is per interface.

- `type wired|wireless|tunnel` (tunnel turns on RTT cost 96), `rxcost`
  (96 wired, 256 wireless), `limit`, `hello interval` (4 s), `update
  interval` (4 × hello).
- RTT-based metric: `rtt cost/min/max/decay`, `send timestamps`.
- Next hops: `next hop ipv4|ipv6`, `next hop prefer native|ipv6`,
  `extended next hop` (RFC 9229, default on).
- MAC authentication (RFC 8967): `authentication mac [permissive]` with
  HMAC-SHA-1/256/384/512 or BLAKE2 keys and lifetimes; default algorithm
  HMAC-SHA-256.
- Source-specific routing (RFC 9079) through an `ipv6 sadr` channel.
- `randomize router id` to avoid sequence-number problems after restart.
- No BFD option and no DTLS. VRF through the common protocol `vrf` option.

Sources: `bird doc/bird.sgml` (§ "Babel"), `bird proto/babel/babel.c`,
`bird proto/babel/packets.c`.

```bird
protocol babel {
	ipv4 { export where (source = RTS_DEVICE) || (source = RTS_BABEL); };
	ipv6 { export where (source = RTS_DEVICE) || (source = RTS_BABEL); };
	interface "eth*" { type wired; };
	interface "wlan0" {
		type wireless;
		hello interval 1;
		authentication mac;
		password "s3cret" { id 1; algorithm hmac sha256; };
	};
}
```

## FRR

`babeld`, a port of the reference babeld, configured with `router babel` and
`network IFNAME`. The command has no VRF argument and the code looks up
interfaces in the default VRF only.

- Interface: `babel wired|wireless`, `babel split-horizon`,
  `babel hello-interval`, `babel update-interval`, `babel rxcost`,
  `babel channel`, RTT options (`babel enable-timestamps`, `rtt-min`,
  `rtt-max`, `max-rtt-penalty`, `rtt-decay`).
- Router: `babel diversity`, `babel resend-delay`,
  `babel smoothing-half-life`, `redistribute ipv4|ipv6 KIND`, distribute
  lists.
- Not implemented: MAC authentication (no MAC/HMAC TLVs in
  `babeld/message.h`), source-specific routing, IPv4-via-IPv6 next hops
  (`known_ae()` accepts AE 0–3 only), DTLS, BFD.

Sources: `frr doc/user/babeld.rst`, `frr babeld/message.c`,
`frr babeld/babel_interface.c`.

```frr
interface wlan0
 babel wireless
 babel hello-interval 1000
 babel enable-timestamps
!
interface eth0
 babel wired
 babel split-horizon
!
router babel
 network wlan0
 network eth0
 redistribute ipv4 connected
 redistribute ipv6 connected
!
```

## GoBGP

No Babel. The zebra integration accepts `babel` as a route type to
redistribute into BGP. Sources: `gobgp docs/sources/zebra.md`,
`gobgp pkg/zebra/zapi.go`.

```toml
[zebra]
    [zebra.config]
        enabled = true
        url = "unix:/var/run/frr/zserv.api"
        redistribute-route-type-list = ["babel"]
        version = 6
```

## bgpfc

Not planned. bgpfc runs no IGP (AGENTS.md §1).

## Differences that matter

- Security: BIRD has RFC 8967 MAC authentication; FRR `babeld` has none, so
  an authenticated BIRD interface will not talk to FRR unless set to
  `permissive`.
- IPv4 via IPv6 next hop (RFC 9229) is on by default in BIRD; FRR ignores
  those updates (unknown AE 4). Set `extended next hop no` in BIRD when
  meshing with FRR if IPv4 routes must reach it.
- Units: BIRD's `hello interval` takes `s|ms`; FRR's `babel hello-interval`
  is in milliseconds.
- Source-specific (SADR) routing exists only in BIRD.
