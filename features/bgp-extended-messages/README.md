# Extended messages

RFC 8654 raises the BGP message size limit from 4096 to 65535 octets for
every message type except OPEN and KEEPALIVE, once both sides advertise
capability 6. Larger UPDATEs matter for routes with big attribute sets
(long community lists, BGPsec, large flowspec rules) that would not fit in
4096 octets. A speaker must still split or withhold UPDATEs for a peer that
did not advertise it.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8654 | Extended Message Support for BGP | capability code 6, length 0; requires RFC 7606 error handling |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | off by default: `enable extended messages`, `require extended messages` |
| FRR 10.9-dev | yes | `bgpd`; always advertised, no knob found |
| GoBGP 4.11 | yes | always advertised |
| bgpfc | done | COMPLIANCE.md "RFC 8654"; always advertised |

## BIRD

`enable extended messages` advertises the capability; the default is off.
`require extended messages` refuses a neighbor that does not announce it.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration"),
`bird proto/bgp/config.Y`.

```bird
protocol bgp peer1 {
	local as 64500;
	neighbor 198.51.100.2 as 64501;
	enable extended messages on;
	ipv4 { import all; export all; };
}
```

## FRR

`bgpd` sets `PEER_CAP_EXTENDED_MESSAGE_ADV` for every OPEN it sends and
raises the size limit when both sides have it; the maximum packet size is
65535. No configuration command or user-guide section covers it; RFC 8654
is in the supported-RFC list.
Sources: `frr bgpd/bgp_open.c` ("Extended Message Support"),
`frr bgpd/bgpd.h` (`BGP_EXTENDED_MESSAGE_MAX_PACKET_SIZE`),
`frr doc/user/about.rst`.

```frr
! nothing to configure: the capability is always sent
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
```

## GoBGP

The capability is added "unconditionally, mirroring how the 4-byte ASN
capability is handled"; a message over 4096 octets is sent only after both
sides advertised it. An UPDATE that is still too big is not sent, and the
NLRI is withdrawn instead (comment citing RFC 4271 §9.2 in
`sendMessageloop`).
Sources: `gobgp pkg/server/fsm.go` (`capabilitiesFromConfig`,
`sendMessageloop`), `gobgp pkg/packet/bgp/bgp.go`
(`BGP_CAP_EXTENDED_MESSAGE`).

```toml
# nothing to configure: the capability is always sent
[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-as = 64501
```

## bgpfc

`done`: every row of COMPLIANCE.md "RFC 8654" is done. The capability is
always offered (`crates/bgpfcd/src/wiring.rs`); `Header::decode` accepts up
to 65535 octets only after we advertised it and never for OPEN or
KEEPALIVE (`crates/bgpfc-wire/src/header.rs`); a NOTIFICATION to a
non-extended peer stays within 4096; `Batch::encode` splits prefixes
across UPDATEs to fit the peer's limit and reports an attribute set that
fits in no message instead of sending it (`crates/bgpfc-rib/src/export.rs`).
There is no knob to turn it off.

## Differences that matter

- BIRD is the only one that does not advertise it by default; a BIRD
  neighbor needs `enable extended messages` before any of the others can
  send large messages to it.
- Only BIRD can require it.
- An UPDATE that cannot fit: GoBGP withdraws the NLRI, bgpfc reports and
  skips the attribute set.
