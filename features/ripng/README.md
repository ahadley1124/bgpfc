# RIPng

RIPng is RIP for IPv6: the same distance-vector algorithm and hop-count
metric, carried over UDP port 521 to the link-local multicast group ff02::9.
It has no authentication of its own and relies on IPsec. It is used where a
very simple IPv6 IGP is enough.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2080 | RIPng for IPv6 | base protocol; BIRD and FRR |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol rip ng` |
| FRR 10.9-dev | yes | `ripngd` |
| GoBGP 4.11 | no | BGP only; can take RIPng routes from FRR's zebra |
| bgpfc | not planned | BGP-only daemon (AGENTS.md §1) |

## BIRD

Same code as RIP (`bird proto/rip/`), selected with `protocol rip ng` and one
IPv6 channel. Interface options are those of RIP (metric, split horizon,
poison reverse, timers, `ecmp`, `demand circuit`), except that RIPng always
uses multicast, has no `version` option and rejects `authentication`
("Authentication not supported in RIPng" in `bird proto/rip/config.Y`).
Sources: `bird doc/bird.sgml` (§ "RIP"), `bird proto/rip/rip.c`.

```bird
protocol rip ng {
	ipv6 {
		import all;
		export where source = RTS_DEVICE;
	};
	interface "eth*" {
		metric 1;
		update time 30;
	};
}
```

## FRR

`ripngd`, `router ripng [vrf NAME]`, interfaces enabled with
`network PREFIX|IFNAME`. Knobs: `allow-ecmp`, `default-information
originate`, `default-metric`, `offset-list`, `passive-interface`,
`redistribute`, `aggregate-address`, `timers basic`, `ipv6 distribute-list`,
and per interface `ipv6 ripng split-horizon [poisoned-reverse]`. No
authentication and no BFD commands.
Sources: `frr doc/user/ripngd.rst`, `frr ripngd/ripng_cli.c`.

```frr
interface eth0
 ipv6 ripng split-horizon poisoned-reverse
!
router ripng
 network eth0
 redistribute connected
 aggregate-address 2001:db8:100::/48
 timers basic 30 180 120
!
```

## GoBGP

No RIPng. The zebra integration accepts `ripng` as a route type to
redistribute into BGP. Sources: `gobgp docs/sources/zebra.md`,
`gobgp pkg/zebra/zapi.go`.

```toml
[zebra]
    [zebra.config]
        enabled = true
        url = "unix:/var/run/frr/zserv.api"
        redistribute-route-type-list = ["ripng"]
        version = 6
```

## bgpfc

Not planned. bgpfc runs no IGP (AGENTS.md §1).

## Differences that matter

- Neither implementation authenticates RIPng; protect it with IPsec or keep
  it on trusted links.
- BIRD's grammar accepts RFC 2091 `demand circuit` on RIPng interfaces too
  (RFC 2091 itself is written for RIPv2); FRR has no demand-circuit mode.
- FRR has `aggregate-address` for RIPng; BIRD aggregates only through its
  separate `aggregator` protocol, not inside RIP.
