# OpenFabric

OpenFabric is a link-state routing protocol derived from IS-IS for spine-leaf
data-centre fabrics. It keeps IS-IS's packet formats and SPF but adds tier
discovery and an optimised flooding scheme so that a dense Clos fabric does
not flood every LSP over every link. Operators use it as an underlay IGP in
place of eBGP-per-link designs.

## Standards

| Document | Title | Notes |
|---|---|---|
| draft-white-openfabric-06 | OpenFabric | individual Internet-Draft, never an RFC; cited by FRR |
| ISO/IEC 10589, RFC 1195, RFC 5308 | IS-IS base and IP/IPv6 extensions | inherited from `isisd` |
| RFC 6232 | Purge Originator Identification TLV | FRR `purge-originator` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | not in docs or source |
| FRR 10.9-dev | yes | `fabricd`, built from the `isisd` sources |
| GoBGP 4.11 | no | BGP only; can take OpenFabric routes from FRR's zebra |
| bgpfc | not planned | BGP-only daemon (AGENTS.md §1) |

## BIRD

No OpenFabric. Neither `bird doc/bird.sgml` nor the source mentions it.

## FRR

`fabricd` is a separate binary built from `isisd/` (`isisd/fabricd.c`,
`isisd/subdir.am`), with its own `router openfabric WORD` and
`ip|ipv6 router openfabric WORD` commands.

- One flat domain: `net`, optional static `fabric-tier (0-14)`, otherwise
  tiers are discovered.
- Authentication: `domain-password` and per-interface
  `openfabric password`, clear text or MD5 only (no key chains).
- Interface knobs: hello interval and multiplier, metric, passive, CSNP/PSNP
  intervals; `openfabric bfd` for fast failure detection.
- Overload bit, attached bit, purge originator. `--dummy_as_loopback` treats
  dummy interfaces as loopbacks.
- No VRF option on `router openfabric`, no TE, SR or graceful restart in the
  user docs.

Sources: `frr doc/user/fabricd.rst`, `frr isisd/fabricd.c`.

```frr
interface lo
 ip address 192.0.2.1/32
 ip router openfabric 1
 ipv6 address 2001:db8::1/128
 ipv6 router openfabric 1
 openfabric passive
!
interface eth0
 ip router openfabric 1
 ipv6 router openfabric 1
 openfabric bfd
!
router openfabric 1
 net 49.0000.0000.0001.00
 fabric-tier 0
!
```

## GoBGP

No OpenFabric. The zebra integration accepts `openfabric` as a route type to
redistribute into BGP (FRR 7.0 / ZAPI 6 and later). Sources:
`gobgp pkg/zebra/zapi.go`, `gobgp docs/sources/zebra.md`.

```toml
[zebra]
    [zebra.config]
        enabled = true
        url = "unix:/var/run/frr/zserv.api"
        redistribute-route-type-list = ["openfabric"]
        version = 6
```

## bgpfc

Not planned. bgpfc runs no IGP (AGENTS.md §1).

## Differences that matter

- FRR is the only implementation among the three, and the protocol is
  specified only by an expired individual draft; interop with other vendors
  is not something to assume.
- Authentication is limited to clear text and MD5, weaker than `isisd`'s
  RFC 5310 key chains.
