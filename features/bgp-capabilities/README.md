# BGP capability negotiation

Capabilities Advertisement lets two speakers agree on optional features
(address families, route refresh, 4-octet ASNs, extended messages and so
on) through the Capabilities optional parameter of the OPEN message. A
speaker ignores capabilities it does not understand, and may refuse a
session with Unsupported Capability when a capability it needs is missing.
RFC 9072 extends the one-octet Optional Parameters Length so that an OPEN
with many capabilities still fits. Operators mostly care about which
capabilities are sent, which are required, and how to talk to an old or
buggy peer.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5492 | Capabilities Advertisement with BGP-4 | parameter type 2; ignore unknown capabilities (§5); Unsupported Capability subcode 7 |
| RFC 9072 | Extended Optional Parameters Length for BGP OPEN Message | Non-Ext OP Type 255 and a two-octet length |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `enable ...`/`require ...` per capability, `capabilities off` with automatic fallback; RFC 9072 automatic |
| FRR 10.9-dev | yes | `bgpd`; `dont-capability-negotiate`, `strict-capability-match`, `override-capability`, per-capability `capability ...`, `extended-optional-parameters` |
| GoBGP 4.11 | partial | capabilities follow feature config, no per-capability toggles; no RFC 9072 in the OPEN decoder |
| bgpfc | done | COMPLIANCE.md "RFC 5492" and "RFC 7607 / 9072 / 9687 / 9774" (9072 rows) |

## BIRD

Every optional capability has an `enable`/`require` pair: `enable route
refresh`, `enable enhanced route refresh`, `enable as4`, `enable extended
messages`, `graceful restart`, `long lived graceful restart`, `advertise
hostname`, and the matching `require ...` options, which refuse the
session when the neighbor does not announce it. Per channel, `mandatory`
requires the AFI/SAFI to be negotiated, and `extended next hop` / `add
paths` have `require` variants. `capabilities off` sends no capabilities
at all; the default is on, "with automatic fallback to off when received
capability-related error". RFC 5492 §5 is checked in the OPEN parser
(`bgp_check_capabilities`, subcode 7). The OPEN writer switches to the RFC
9072 extended length on its own when the parameters exceed 255 octets.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration",
"Channel configuration"), `bird proto/bgp/packets.c`.

```bird
protocol bgp peer1 {
	local as 64500;
	neighbor 198.51.100.2 as 64501;
	enable extended messages on;
	require as4 on;
	require route refresh on;
	ipv4 { import all; export none; mandatory on; };
	ipv6 { import all; export none; };
}
```

## FRR

`bgpd` sends its capabilities by default and adds optional ones per
neighbor: `neighbor PEER capability dynamic`, `capability
extended-nexthop`, `capability fqdn` (on by default), `capability
software-version`, `capability link-local`, `capability orf prefix-list`.
`neighbor PEER strict-capability-match` sends Unsupported Capability when
the two sets differ. `dont-capability-negotiate` sends no Capabilities
parameter (the docs warn this disables AS4, add-path, route refresh,
unnumbered and more), and `override-capability` ignores the peer's
capabilities in favour of local configuration. `neighbor PEER
extended-optional-parameters` forces the RFC 9072 format, which is
otherwise used only when the parameters exceed 255 octets. `clear bgp PEER
capabilities` re-sends capabilities such as FQDN without a session reset
(through the dynamic capability).
Sources: `frr doc/user/bgp.rst` ("Capability Negotiation", "Configuring
Peers"), `frr bgpd/bgp_open.c`.

```frr
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 strict-capability-match
 neighbor 198.51.100.2 extended-optional-parameters
 neighbor 198.51.100.3 remote-as 64502
 neighbor 198.51.100.3 dont-capability-negotiate
 neighbor 198.51.100.4 remote-as 64503
 no neighbor 198.51.100.4 capability fqdn
```

## GoBGP

`capabilitiesFromConfig` builds the list: route refresh, FQDN (the local
hostname) and extended message always, software version when
`send-software-version` is set or the peer is internal, multiprotocol for
each `afi-safis` entry, 4-octet AS always, graceful restart and LLGR when
configured, and Extended Next Hop for every IPv4 family configured. There is no knob to
withhold or require a single capability. The OPEN decoder reads a one-octet
Optional Parameters Length and has no RFC 9072 handling.
Sources: `gobgp pkg/server/fsm.go` (`capabilitiesFromConfig`),
`gobgp pkg/packet/bgp/bgp.go` (`BGPOpen.DecodeFromBytes`, `BGP_CAP_*`),
`gobgp docs/sources/configuration.md`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-as = 64501
    send-software-version = true
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-unicast"
```

## bgpfc

`done`. COMPLIANCE.md "RFC 5492": several Capabilities parameters are
merged, duplicates accepted, unknown capabilities kept as `Unknown` and
ignored, and Unsupported Capability (subcode 7) sent when no address
family is shared. RFC 9072 is done in `crates/bgpfc-wire/src/open.rs`
(accepted always, used above 255 octets); forcing it is a codec flag with
no config knob yet (COMPLIANCE.md 9072 §2 MAY row). bgpfcd always sends
Multiprotocol for each `families` entry, Route Refresh, Extended Message
and 4-octet AS, plus Extended Next Hop with `extended-next-hop yes`
(`crates/bgpfcd/src/wiring.rs`). There is no way to suppress or require
one capability.

```
neighbor 198.51.100.2 {
    remote-as 64501;
    import all;
    export all;
    families ipv4-unicast ipv6-unicast;
    extended-next-hop yes;
}
```

## Differences that matter

- BIRD and FRR can refuse a session when a capability is missing (`require
  ...`, `strict-capability-match`); GoBGP and bgpfc cannot.
- Only BIRD (`capabilities off`, automatic fallback) and FRR
  (`dont-capability-negotiate`) can talk to a peer that rejects
  capabilities altogether.
- GoBGP sends FQDN always and software version to internal peers without
  being asked; FRR sends FQDN by default; BIRD and bgpfc send neither
  unless (BIRD) `advertise hostname` is set.
- GoBGP cannot decode an RFC 9072 OPEN; BIRD, FRR and bgpfc can. Only FRR
  has a knob to force the extended format.
