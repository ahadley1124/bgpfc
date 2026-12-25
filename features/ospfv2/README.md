# OSPFv2

OSPF version 2 is the IPv4 link-state interior gateway protocol. Routers flood
link-state advertisements (LSAs) within areas, each runs SPF over the shared
database, and area border routers summarise between areas. Operators use it to
carry loopbacks and infrastructure prefixes inside an AS, which BGP then uses to
resolve next hops.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2328 | OSPF Version 2 | base protocol; BIRD and FRR |
| RFC 1583 | OSPF Version 2 (older) | route-calculation compatibility switch in both |
| RFC 3101 | The OSPF Not-So-Stubby Area (NSSA) Option | BIRD and FRR |
| RFC 5250 | The OSPF Opaque LSA Option | BIRD (Grace and RI LSAs), FRR (full, plus TE/SR) |
| RFC 3623 | Graceful OSPF Restart | BIRD and FRR (restarting and helper) |
| RFC 5709 | OSPFv2 HMAC-SHA Cryptographic Authentication | BIRD; FRR through key chains |
| RFC 7474 | Security Extension for OSPFv2 When Using Manual Key Management | FRR (`compatible rfc7474`) |
| RFC 6549 | OSPFv2 Multi-Instance Extensions | BIRD (`instance id`) |
| RFC 6987 | OSPF Stub Router Advertisement | BIRD; FRR cites the older RFC 3137 for `max-metric router-lsa` |
| RFC 7770 | Extensions to OSPF for Advertising Optional Router Capabilities (RI LSA) | BIRD; FRR cites the older RFC 4970 (`router-info`) |
| RFC 4576 / RFC 4577 | DN bit for loop prevention / OSPF as the PE/CE protocol for BGP/MPLS IP VPNs | BIRD (code only, undocumented `vpn pe` option) |
| RFC 3630 | Traffic Engineering (TE) Extensions to OSPF Version 2 | FRR (`mpls-te`) |
| RFC 4222 | Prioritized Treatment of Specific OSPFv2 Packets and Congestion Avoidance | FRR |
| RFC 7684 | OSPFv2 Prefix/Link Attribute Advertisement | FRR (used by SR) |
| RFC 8665 | OSPF Extensions for Segment Routing | FRR, marked experimental |
| RFC 7471, RFC 5392, RFC 6827 | TE metric extensions, inter-AS TE, ASON | FRR (TE code) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol ospf v2`; no TE or SR |
| FRR 10.9-dev | yes | `ospfd`; TE, SR, TI-LFA, LDP sync |
| GoBGP 4.11 | no | BGP only; can take OSPF routes from FRR's zebra |
| bgpfc | partial | `bgpfc-igpd`, a daemon of its own: areas, stub and NSSA, HMAC-SHA, ECMP, costs by link speed; no virtual links, NBMA or graceful restart |

## BIRD

OSPF is one protocol type, `protocol ospf v2` (the default) or `ospf v3`, with
one IPv4 channel for v2. Areas, interfaces and virtual links nest inside the
protocol block. Supported standards are listed at the top of
`bird proto/ospf/ospf.c`.

- Areas: backbone, `stub`, `nssa` (with `translator`, `default nssa`),
  `summary` for totally stubby areas, `networks`/`external` blocks for area
  range summarisation, `stubnet` for extra stub networks.
- Authentication per interface or virtual link: `none`, `simple`,
  `cryptographic` with keyed MD5/SHA-1 or HMAC-SHA-1/256/384/512 and key
  lifetimes (`generate from/to`, `accept from/to`). Default algorithm for
  OSPFv2 is keyed MD5.
- Graceful restart (RFC 3623): `graceful restart yes|no|aware`, default
  `aware` (helper only); `graceful restart time` default 120 s.
- Multi-instance: `instance id` per protocol or per interface (RFC 6549).
- `stub router` (RFC 6987), `ecmp` (default on, limit 16), `merge external`,
  `bfd` per interface, `ttl security`, NBMA/PtMP `neighbors`.
- VRF through the common protocol option `vrf "<name>"`.
- Route attributes `ospf_metric1`, `ospf_metric2`, `ospf_tag`,
  `ospf_router_id` are usable in filters.
- No TE or SR. The "Future work" chapter still lists "Opaque LSA's"; the code
  handles opaque LSAs only for Grace-LSA and Router Information.

Sources: `bird doc/bird.sgml` (§ "OSPF"), `bird proto/ospf/ospf.c`,
`bird proto/ospf/config.Y`, `bird proto/ospf/rt.c` (RFC 4576 DN bit).

```bird
protocol ospf v2 core {
	ipv4 {
		import all;
		export where source = RTS_STATIC;
	};
	graceful restart yes;
	area 0 {
		interface "eth0" {
			cost 10;
			bfd yes;
			authentication cryptographic;
			password "s3cret" { id 1; algorithm hmac sha256; };
		};
		interface "lo" { stub yes; };
	};
	area 10 {
		nssa;
		interface "eth1";
	};
}
```

## FRR

`ospfd`, one daemon per instance (`ospfd_instances=` in `/etc/frr/daemons`,
then `router ospf N`), or `router ospf vrf NAME` for VRFs. This is a
process-level multi-instance feature, not RFC 6549 packet instance IDs.

- Areas: `stub`, `stub no-summary`, `nssa` (with `suppress-fa`,
  `default-information-originate`, `nssa range`), `range`, `virtual-link`.
- Authentication: area or interface `authentication` (simple),
  `message-digest` with `ip ospf message-digest-key KEYID md5`, or
  `ip ospf authentication key-chain` for HMAC-SHA-1/256/384/512 (RFC 5709).
  RFC 7474 strict sequence-number checking via `compatible rfc7474`.
- Graceful restart: `graceful-restart [grace-period]` for the restarting
  side, `graceful-restart helper enable|planned-only|strict-lsa-checking`;
  planned restarts need `graceful-restart prepare ip ospf`.
- Opaque LSAs (`capability opaque`), MPLS-TE (`mpls-te on`,
  `mpls-te inter-as`), Router Information (`router-info as|area`, PCE fields),
  Segment Routing (`segment-routing on`, experimental, MPLS data plane), TI-LFA
  (`fast-reroute ti-lfa`, experimental, P2P only), LDP-IGP sync
  (`mpls ldp-sync`).
- `ip ospf bfd [profile]`, `max-metric router-lsa`, external summarisation
  (`summary-address`).

Sources: `frr doc/user/ospfd.rst`, `frr ospfd/ospf_auth.c`,
`frr ospfd/ospf_gr.c`, `frr ospfd/ospf_sr.c`, `frr ospfd/ospf_te.c`.

```frr
key chain ospf-keys
 key 1
  key-string s3cret
  cryptographic-algorithm hmac-sha-256
!
interface eth0
 ip ospf area 0
 ip ospf authentication key-chain ospf-keys
 ip ospf bfd
!
interface eth1
 ip ospf area 10
!
router ospf
 ospf router-id 192.0.2.1
 area 10 nssa
 graceful-restart grace-period 120
 redistribute static
!
```

## GoBGP

GoBGP does not implement OSPF. With the zebra integration it can receive
routes from FRR's zebra and redistribute them into BGP, and `ospf` is one of
the accepted route types. BGP-LS NLRI can describe OSPF topology, but GoBGP
only carries them; it does not originate them from an IGP.
Sources: `gobgp docs/sources/zebra.md`, `gobgp pkg/zebra/zapi.go`
(`routeTypeValueMap`), `gobgp docs/sources/bgp-ls.md`.

```toml
[zebra]
    [zebra.config]
        enabled = true
        url = "unix:/var/run/frr/zserv.api"
        redistribute-route-type-list = ["ospf"]
        version = 6
```

## bgpfc

Partial. `bgpfc-igpd` ([`docs/igp.md`](../../docs/igp.md)) runs OSPF beside bgpfcd; the protocol
is in `crates/bgpfc-ospf`. Broadcast and point-to-point links, areas with ranges, stub
and not-so-stubby areas, routes from the kernel and a default route, HMAC-SHA and MD5
authentication, equal-cost paths, and being gone around (RFC 6987). Without `cost` an
interface has one by the speed of its link. Opaque LSAs are passed on. There are no
virtual links, NBMA networks, graceful restart or BFD.

## Differences that matter

- Graceful restart: BIRD defaults to helper-only (`aware`); FRR's helper and
  restarting roles are separate commands and both are off unless configured.
- HMAC-SHA authentication: BIRD configures it inline per password; FRR
  requires a key chain. Default cryptographic algorithm in BIRD is keyed MD5.
- Multi-instance: BIRD uses RFC 6549 instance IDs on the wire; FRR runs
  separate `ospfd` processes and uses no packet instance ID.
- TE, Segment Routing and LFA exist only in FRR; BIRD has none of them.
- BIRD can act as an RFC 4577 PE (DN bit) through an undocumented `vpn pe`
  option; FRR does not cite RFC 4576/4577.
