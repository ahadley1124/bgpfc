# EIGRP

EIGRP is Cisco's advanced distance-vector IGP, published as an informational
RFC in 2016. It uses the DUAL algorithm to keep loop-free feasible successors
and a composite metric built from bandwidth, delay, load and reliability. It
matters mainly for interoperating with existing Cisco networks.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7868 | Cisco's Enhanced Interior Gateway Routing Protocol (EIGRP) | Informational; FRR `eigrpd` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | not in docs or source |
| FRR 10.9-dev | partial | `eigrpd`; IPv4 only, several commands unimplemented |
| GoBGP 4.11 | no | BGP only; can take EIGRP routes from FRR's zebra |
| bgpfc | not planned | BGP-only daemon (AGENTS.md §1) |

## BIRD

No EIGRP. Neither `bird doc/bird.sgml` nor the source mentions it.

## FRR

`eigrpd`, `router eigrp (1-65535) [vrf NAME]`, interfaces enabled with
`network PREFIX`. The user guide states support for RFC 7868; the code
carries no further RFC citations.

- What works: neighbour discovery and DUAL, `eigrp router-id`,
  `passive-interface`, `metric weights` (K1–K6), `variance`,
  `maximum-paths`, `redistribute ... [metric ...]`, VRFs.
- Authentication per interface: `ip authentication mode eigrp AS
  md5|hmac-sha-256` with `ip authentication key-chain eigrp AS NAME`.
- IPv4 only: there is no IPv6 address family in `eigrpd`.
- Not implemented, per the northbound handlers in
  `eigrpd/eigrp_northbound.c`: static `neighbor`, `summary` / `ip
  summary-address`, `split-horizon`, `active-time`, and `redistribute ...
  route-map`. No command configures stub routing (stub packets appear only
  in debug output), and there is no graceful restart or BFD.

Sources: `frr doc/user/eigrpd.rst`, `frr eigrpd/eigrp_cli.c`,
`frr eigrpd/eigrp_northbound.c`, `frr eigrpd/eigrp_packet.c`.

```frr
key chain eigrp-keys
 key 1
  key-string s3cret
!
interface eth0
 ip authentication mode eigrp 100 hmac-sha-256
 ip authentication key-chain eigrp 100 eigrp-keys
!
router eigrp 100
 eigrp router-id 192.0.2.1
 network 10.0.0.0/8
 variance 2
 redistribute static
!
```

## GoBGP

No EIGRP. The zebra integration accepts `eigrp` as a route type to
redistribute into BGP (FRR 4 / ZAPI 5 and later). Sources:
`gobgp pkg/zebra/zapi.go`, `gobgp docs/sources/zebra.md`.

```toml
[zebra]
    [zebra.config]
        enabled = true
        url = "unix:/var/run/frr/zserv.api"
        redistribute-route-type-list = ["eigrp"]
        version = 6
```

## bgpfc

Not planned. bgpfc runs no IGP (AGENTS.md §1).

## Differences that matter

- FRR is the only one of the three with EIGRP, and its `eigrpd` is
  incomplete: no IPv6, no stub configuration, no summarisation, no static
  neighbours. Check these gaps before planning interop with Cisco networks
  that rely on them.
- Route-map filtering on redistribution is rejected by `eigrpd`; filter in
  zebra or at the source protocol instead.
