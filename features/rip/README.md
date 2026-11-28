# RIP (RIPv1 / RIPv2)

RIP is the classic distance-vector IGP: each router periodically sends its
routing table to its neighbours over UDP port 520, metrics are hop counts, and
16 means unreachable. RIPv2 adds subnet masks, next hops, route tags,
multicast (224.0.0.9) and authentication. It survives in small networks,
CPE and lab setups.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 1058 | Routing Information Protocol (RIPv1) | BIRD and FRR |
| RFC 2453 | RIP Version 2 | BIRD and FRR |
| RFC 2082 | RIP-2 MD5 Authentication | FRR (keyed MD5) |
| RFC 4822 | RIPv2 Cryptographic Authentication | BIRD (HMAC-SHA family) |
| RFC 2091 | Triggered Extensions to RIP to Support Demand Circuits | BIRD (`demand circuit`) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol rip`; RIPv1/v2, RFC 4822, RFC 2091 |
| FRR 10.9-dev | yes | `ripd`; RIPv1/v2, MD5 auth, BFD, VRF |
| GoBGP 4.11 | no | BGP only; can take RIP routes from FRR's zebra |
| bgpfc | not planned | BGP-only daemon (AGENTS.md §1) |

## BIRD

`protocol rip` with one IPv4 channel (`protocol rip ng` is RIPng, see
`../ripng/`). Almost everything is per interface.

- `version 1|2` (default 2) and `version only` to reject other versions;
  RIPv1 sends classful and host routes only, no subnet aggregation.
- `mode multicast|broadcast`, `split horizon` and `poison reverse` (both on
  by default), `infinity` (default 16), `update/timeout/garbage time`
  (30/180/120 s defaults), `ecmp`.
- Authentication: `none`, `plaintext`, or `cryptographic` with keyed MD5,
  keyed SHA-1 or HMAC-SHA-1/256/384/512 (RFC 4822), with key lifetimes.
  Default algorithm is keyed MD5 for compatibility.
- `demand circuit` (RFC 2091): no periodic updates, acknowledged triggered
  updates, for point-to-point links.
- `bfd <switch>` exists in the grammar (`proto/rip/config.Y`) but is not
  described in the RIP chapter of the user guide.
- Attributes `rip_metric` and `rip_tag` in filters.

Sources: `bird doc/bird.sgml` (§ "RIP"), `bird proto/rip/rip.c`,
`bird proto/rip/packets.c`, `bird proto/rip/config.Y`.

```bird
protocol rip {
	ipv4 {
		import all;
		export where source = RTS_DEVICE;
	};
	interface "eth*" {
		version 2;
		metric 1;
		update time 30;
		authentication cryptographic;
		password "s3cret" { id 1; algorithm hmac sha256; };
	};
}
```

## FRR

`ripd`, `router rip [vrf NAME]`; interfaces are enabled with `network
PREFIX|IFNAME`.

- Version: default sends v2 and accepts v1 and v2; `version 2` globally or
  `ip rip send|receive version` per interface. `ip rip v2-broadcast`.
- Authentication: `ip rip authentication mode text|md5` with a string or a
  key chain (keyed MD5, RFC 2082). No HMAC-SHA (RFC 4822 not implemented).
  RIPv1 updates are dropped when authentication is on, but v1 REQUESTs are
  still answered unless v1 is disabled.
- `ip rip bfd [profile]`, split horizon / poisoned reverse, `offset-list`,
  `distribute-list`, route-maps, `distance`, `timers basic`, `allow-ecmp`.
- Redistribution from any zebra source.

Sources: `frr doc/user/ripd.rst`, `frr ripd/rip_cli.c`, `frr ripd/ripd.c`.

```frr
key chain rip-keys
 key 1
  key-string s3cret
!
interface eth0
 ip rip authentication mode md5
 ip rip authentication key-chain rip-keys
 ip rip bfd
!
router rip
 version 2
 network eth0
 redistribute connected
!
```

## GoBGP

No RIP. The zebra integration accepts `rip` as a route type to redistribute
into BGP. Sources: `gobgp docs/sources/zebra.md`, `gobgp pkg/zebra/zapi.go`.

```toml
[zebra]
    [zebra.config]
        enabled = true
        url = "unix:/var/run/frr/zserv.api"
        redistribute-route-type-list = ["rip"]
        version = 6
```

## bgpfc

Not planned. bgpfc runs no IGP (AGENTS.md §1).

## Differences that matter

- Cryptographic strength: BIRD supports RFC 4822 HMAC-SHA; FRR only keyed
  MD5 (RFC 2082). The two interoperate only with keyed MD5.
- Version handling: both send v2 and accept v1 and v2 by default. BIRD
  narrows acceptance with `version only`; FRR with `version 2` or
  `ip rip receive version`. FRR answers v1 REQUESTs even with authentication
  on, unless v1 is disabled.
- Triggered RIP for demand circuits (RFC 2091) exists only in BIRD.
- BFD for RIP is documented in FRR; in BIRD it is in the grammar only.
- VRF: `router rip vrf NAME` in FRR; BIRD uses the common protocol `vrf`
  option.
