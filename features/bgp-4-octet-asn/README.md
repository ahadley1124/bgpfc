# 4-octet AS numbers

RFC 6793 widens AS numbers from 16 to 32 bits. A speaker announces its
real ASN in capability 65 and puts AS_TRANS (23456) in the two-octet OPEN
field when the ASN does not fit. Toward a peer that lacks the capability
("OLD speaker") it sends a two-octet AS_PATH with AS_TRANS plus an
AS4_PATH/AS4_AGGREGATOR carrying the real numbers, and it rebuilds the
real path from those when receiving from such a peer. RFC 5396 defines
how 4-octet ASNs are written: "asplain" (65536) and "asdot" (1.0).

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 6793 | BGP Support for Four-Octet Autonomous System (AS) Number Space | obsoletes RFC 4893 |
| RFC 5396 | Textual Representation of Autonomous System (AS) Numbers | asplain, asdot+, asdot |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `enable as4` (default on), `require as4`; asplain only as far as the docs show |
| FRR 10.9-dev | yes | `bgpd`; AS4 always on; `as-notation dot|dot+|plain` |
| GoBGP 4.11 | yes | AS4 always advertised; asplain in neighbor config, asdot accepted in some policy values |
| bgpfc | done | COMPLIANCE.md "RFC 6793"; asplain only (RFC 5396, docs/bgp-rfcs.md) |

## BIRD

BIRD is AS4-aware internally. `enable as4` (default on) controls whether
it advertises the capability, so it can keep an old-style session to work
around a neighbor's bugs; `require as4` refuses a neighbor without it. With
`enable as4 off` or `capabilities off`, a neighbor AS above 65535 is a
configuration error. On receipt, AS4_PATH and AS4_AGGREGATOR from an
AS4-aware neighbor are discarded with a log line. ASNs in the
configuration are plain numbers; no asdot syntax appears in the user
guide.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration":
`enable as4`, `require as4`), `bird proto/bgp/bgp.c` (config check
"Neighbor AS number out of range (AS4 not available)"),
`bird proto/bgp/attrs.c` (`NEW_BGP` discards).

```bird
protocol bgp old_peer {
	local as 4200000001;
	neighbor 203.0.113.9 as 64501;
	enable as4 on;
	ipv4 { import all; export none; };
}
```

## FRR

`bgpd` always advertises capability 65 (`bgp_open.c` writes it; under
`neighbor PEER local-as` the local-as value is sent). AS4_PATH
reconstruction follows RFC 6793 §4.2.3 (`bgp_aspath.c`). `router bgp ASN`
accepts asplain or asdot ("two numbers separated by a period"); output
follows the configured form unless `router bgp ASN as-notation
dot|dot+|plain` forces one. The supported-RFC list names RFC 4893 and
RFC 5396; RFC 6793 is cited in the code.
Sources: `frr doc/user/bgp.rst` ("AS-notation support", "Starting BGP"),
`frr doc/user/about.rst`, `frr bgpd/bgp_open.c`, `frr bgpd/bgp_aspath.c`.

```frr
router bgp 64086.59904 as-notation dot
 neighbor 203.0.113.9 remote-as 64501
 neighbor 198.51.100.7 remote-as 1.10
```

## GoBGP

The 4-octet capability is always sent (`capabilitiesFromConfig`); the OPEN
carries `AS_TRANS` when the local AS does not fit (`fsm.go`). For a
two-octet peer, `UpdatePathAttrs2ByteAs` builds the AS4_PATH on send and
`UpdatePathAttrs4ByteAs` merges it on receipt
(`internal/pkg/table/message.go`). `as` and `peer-as` in TOML are plain
integers. asdot is accepted for route-target and `rtc-prefix` values in
policy ("RT:1.0:100").
Sources: `gobgp pkg/server/fsm.go`, `gobgp internal/pkg/table/message.go`,
`gobgp pkg/packet/bgp/constant.go` (`AS_TRANS`),
`gobgp docs/sources/policy.md`.

```toml
[global.config]
  as = 4200000001
  router-id = "192.0.2.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "203.0.113.9"
    peer-as = 64501
```

## bgpfc

`done`: every MUST row of COMPLIANCE.md "RFC 6793" is done, in
`crates/bgpfc-wire` (`capability.rs`, `open.rs` `OpenMessage::new` puts
AS_TRANS in My AS, `as_path.rs` `merge_as4`, `update.rs` `as4_companion`
and `apply_as4`). The capability is always sent and cannot be turned off.
Configuration takes asplain only, 1–4294967295 (docs/config.md, "Value
syntax"); docs/bgp-rfcs.md lists RFC 5396 as done for asplain. Interop
with a 2-octet peer is in the interop suite (AGENTS.md §5).

```
local-as 4200000001;
neighbor 203.0.113.9 {
    remote-as 64501;
    import all;
    export all;
}
```

## Differences that matter

- Only BIRD can stop advertising the capability (`enable as4 off`) for a
  broken peer; FRR, GoBGP and bgpfc always send it.
- Only BIRD can require it (`require as4`).
- asdot input: FRR in `router bgp` and `remote-as`; GoBGP only in some
  policy values; BIRD and bgpfc not at all.
