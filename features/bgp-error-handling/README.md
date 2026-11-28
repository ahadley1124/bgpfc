# Revised UPDATE error handling and AS 0

Under RFC 4271 any malformed UPDATE resets the session, dropping every
route from that peer. RFC 7606 replaces that with graded reactions: most
attribute errors make the speaker treat the UPDATE's routes as withdrawn
("treat-as-withdraw"), some attributes are simply dropped ("attribute
discard"), a malformed MP_REACH/MP_UNREACH may disable only that address
family ("AFI/SAFI disable"), and a session reset is kept for errors that
leave the NLRI unparseable. RFC 7607 makes AS 0 in OPEN or in AS paths an
error.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7606 | Revised Error Handling for BGP UPDATE Messages | per-attribute classification, §7 |
| RFC 7607 | Codification of AS 0 Processing | Bad Peer AS for AS 0 in OPEN; malformed AS_PATH / AGGREGATOR |
| RFC 4760 §7 | Multiprotocol Extensions for BGP-4 | AFI/SAFI disable option |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | treat-as-withdraw and attribute discard; no AFI/SAFI disable path found; no RFC 7607 AS_PATH check found |
| FRR 10.9-dev | yes | `bgpd`; treat-as-withdraw; MP attribute errors reset; per-neighbor `path-attribute discard|treat-as-withdraw` |
| GoBGP 4.11 | yes | `treat-as-withdraw` on by default; AFI/SAFI disable mapped to session reset; RFC 7607 checks |
| bgpfc | done | COMPLIANCE.md "RFC 7606", "RFC 7607 / 9072 / 9687 / 9774" |

## BIRD

Each attribute decoder ends in `DISCARD()` (log and drop the attribute),
`WITHDRAW()` (log and treat the UPDATE as a withdrawal) or
`bgp_parse_error()` (session error). Comments cite RFC 7606 §3 (c), (d),
(g), §4 (framing) and §5.2 (withdraw with no NLRI escalates to a session
error). Received AS4_PATH/AS4_AGGREGATOR from an AS4-aware neighbor, and
LOCAL_PREF/ORIGINATOR_ID/CLUSTER_LIST from an eBGP neighbor, are
discarded. `enforce first as` and AS_SET (unless `allow as sets`) are
treat-as-withdraw. No AFI/SAFI disable path was found, and AS paths are
not checked for AS 0 (`lib/a-path.c` `as_path_valid`); RFC 7607 is not in
BIRD's standards list. `disable after error` keeps the protocol down after
any error until an operator acts.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Supported standards",
"Protocol configuration"), `bird proto/bgp/attrs.c`,
`bird lib/a-path.c`.

```bird
protocol bgp peer1 {
	local as 64500;
	neighbor 198.51.100.2 as 64501;
	enforce first as on;     # mismatching first AS -> treat-as-withdraw
	allow as sets off;       # AS_SET -> treat-as-withdraw (default)
	disable after error off;
	ipv4 { import all; export none; };
}
```

## FRR

`bgp_attr.c` returns `BGP_ATTR_PARSE_WITHDRAW` for most attribute errors,
including unknown attributes it cannot classify ("to prevent one more CVE
from being introduced"). A malformed MP_REACH_NLRI or MP_UNREACH_NLRI
sends a NOTIFICATION and resets the session; FRR does not use AFI/SAFI
disable. Operators can go further than the RFC per neighbor: `neighbor
PEER path-attribute discard (1-255)...` drops chosen attributes and
`neighbor PEER path-attribute treat-as-withdraw (1-255)...` withdraws
routes carrying them. AS 0 in the OPEN gives Bad Peer AS; AS 0 in the
AS_PATH from an eBGP peer is treat-as-withdraw. RFC 7606 and 7607 are in
the supported-RFC list.
Sources: `frr doc/user/bgp.rst` ("Configuring Peers"),
`frr doc/user/about.rst`, `frr bgpd/bgp_attr.c`, `frr bgpd/bgp_packet.c`.

```frr
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 path-attribute discard 26
 neighbor 198.51.100.2 path-attribute treat-as-withdraw 29
```

## GoBGP

The decoder tags each `MessageError` with `ERROR_HANDLING_ATTRIBUTE_DISCARD`,
`TREAT_AS_WITHDRAW`, `AFISAFI_DISABLE` or `SESSION_RESET`. With
`[neighbors.error-handling.config] treat-as-withdraw = true` (the default
when unset) the first two are applied; AFI/SAFI disable is turned into a
session reset. With it false every UPDATE error resets the session.
`validate.go` implements RFC 7607: AS 0 as the OPEN's My AS is Bad Peer
AS, AS 0 in AS_PATH or AGGREGATOR follows that attribute's handling, and
AS 0 in AS4_PATH/AS4_AGGREGATOR is attribute discard.
Sources: `gobgp pkg/server/fsm.go` (`handlingError`),
`gobgp pkg/packet/bgp/validate.go`, `gobgp pkg/packet/bgp/bgp.go`
(`ErrorHandling`), `gobgp pkg/config/oc/default.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-as = 64501
  [neighbors.error-handling.config]
    treat-as-withdraw = true
```

## bgpfc

`done`: every MUST row of COMPLIANCE.md "RFC 7606" and the RFC 7607 rows
are done. `crates/bgpfc-wire/src/update.rs` classifies every attribute
error as session reset, treat-as-withdraw, attribute discard or AFI/SAFI
disable (AGENTS.md §4); AFI/SAFI disable is implemented (RFC 4760 §7 rows:
the RIB drops the family's routes from that peer and ignores the family
for the session). The strongest approach wins when several errors occur
(§3 h). AS 0 is refused in configuration, in OPEN (Bad Peer AS) and in
AS_PATH (treat-as-withdraw). There is no knob to fall back to session
reset, and no per-attribute override like FRR's.

## Differences that matter

- AFI/SAFI disable: bgpfc does it; FRR and GoBGP reset the session
  instead; BIRD has no such path.
- AS 0 in AS_PATH: FRR checks only on eBGP sessions; GoBGP and bgpfc on
  every session; no check was found in BIRD.
- GoBGP can be told to reset on every error (`treat-as-withdraw = false`);
  FRR can widen the rules per attribute code; BIRD and bgpfc have no knob.
