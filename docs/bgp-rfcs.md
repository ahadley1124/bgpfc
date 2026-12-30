# BGP RFCs

The RFCs where BGP is the subject or a core mechanism, with their IETF
status and how far bgpfc implements each. [`RESOURCES.md`](../RESOURCES.md)
is the short list of what bgpfc builds on;
[`COMPLIANCE.md`](../COMPLIANCE.md) tracks every MUST, SHOULD and MAY of
the RFCs in scope and stays the authority on them. This page is the wider
map.

The list covers the 116 RFCs the IETF datatracker files under the
Inter-Domain Routing (IDR) working group, plus BGP RFCs from other
working groups. Titles, status, and the obsoleted-by and updated-by
relations were checked against the RFC Editor's metadata on 2026-10-25, and those
published since then were added on 2026-12-25. PS is Proposed Standard and
DS is Draft Standard. `scripts/new-rfcs.sh` looks for newer ones.

## Reading the bgpfc column

| Mark | Meaning |
|---|---|
| `done` | Implemented. For an RFC in COMPLIANCE.md, every MUST row is `done`; open SHOULD and MAY rows are named in the notes. |
| `partial` | Some of it is implemented; the notes say what is missing. |
| `later` | On the roadmap (AGENTS.md §9, steps 26 to 31), not built yet; the notes name the step. |
| `no` | Not planned. |
| `n/a` | Nothing to implement: obsoleted, historic, informational, an IANA procedure or operator practice. |

## Where bgpfc stands

Of the 177 BGP RFCs below, 58 are `done`, 15 `partial`,
0 `later`, 32 `no` and 72 `n/a`. The table of neighbouring
protocols near the end is not counted.

**Done:** 1997, 2385, 2439, 2545, 2918, 4360, 4456, 4486, 4684, 4760, 4798,
5065, 5291, 5292, 5396, 5492, 5668, 6286, 6608, 6793, 6811, 6996, 7196, 7300,
7311, 7606, 7607, 7705, 7854, 7911, 7947, 7999, 8092, 8212, 8277, 8326, 8538,
8642, 8654, 8669, 8671, 8893, 8950, 9003, 9069, 9072, 9117, 9319, 9324, 9384,
9494, 9552, 9687, 9736, 9774, 9830, 10005, 10093.

**Partial, with what is left:**

- RFC 4271: §6.3 a) is the one MUST row still `partial`: a received
  `NEXT_HOP` is compared with our address on the session only, as bgpfc
  does not know the host's other addresses. Four rows deviate (§4.5, §6.3 b,
  §8.2.2, §9.2.1.1); its row below says how.
- RFC 4724: Graceful Restart, as a Receiving Speaker and as a Restarting
  Speaker with forwarding state kept in the kernel (AGENTS.md §9 step 18).
  The one MUST row not `done` is §4.1's Restart State bit: it is set after
  a restart that kept forwarding state, and a restart that kept none is not
  told from a first start. Open SHOULD rows: the Restart Time default is
  120 s, not at most the Hold Time (§4), and the End-of-RIB marker goes only
  to neighbors with `graceful-restart yes` (§2).
- RFC 8481: §5 (MUST) asks for no policy on the validation state without
  the operator's configuration; bgpfc drops Invalid routes once `mode
  external` is written, unless `enforcement` says otherwise (issue #61),
  and records the row as `deviates`.
- RFC 7313: Enhanced Route Refresh is done as a sender and receiver on a
  session where both sides advertised the capability and the peer advertised
  Route Refresh (AGENTS.md §9 step 19). Four MUST rows deviate. RFC 7313 §4
  and §5 make the procedures follow from the capability received from the
  peer alone; bgpfc also needs ours (`enhanced-refresh no;` turns it off) and
  the peer's Route Refresh (RFC 2918 §4 allows a ROUTE-REFRESH only to a peer
  that advertised it), so a peer that advertised the capability gets RFC
  2918's refresh, with no BoRR or EoRR, on those two kinds of session. And a
  ROUTE-REFRESH too long for the Data field of any NOTIFICATION (over 4075
  octets, or 65514 with Extended Message) is echoed cut to what fits (§5).
- RFC 9234: the Role capability and the Only to Customer procedures are
  done (§4, §5). The one MUST row left is §3.1: a Customer, RS-Client or
  Peer must send only routes learned from a customer, and bgpfc enforces
  that through the attribute, so a route learned over a session with no
  Role is the operator's policy to keep from a provider.

- RFC 8955, RFC 8956, RFC 10085: rules are taken, validated, handed on, and
  enforced through nftables but for redirection and samples. The route target of an IPv6 address (RFC 8956 §6.1) and redirection to
  an IPv6 address are not known, nor are rules for VPNs.
- RFC 4364, RFC 4659: a label for each VRF, and no LDP. RFC 9252: L3 services of
  VRFs alone.
- RFC 7432: what a route reflector does; no MAC addresses.
- RFC 9012: the address of a tunnel's endpoint is not looked up in the registry
  of special-purpose addresses (§3.1).
- RFC 2328, RFC 5340: virtual links, and networks on which not everybody hears
  everybody, are not there. RFC 3101: each route of a not-so-stubby area is
  translated by itself. RFC 1195: IP alone, with the metrics of RFC 5305. RFC 5120:
  topologies 0 and 2. RFC 5838: an IPv4 MTU that is not IPv6's is not told of.
- RFC 8205: not in a confederation (§4.3), and no change of AS (RFC 8206).
- RFC 7454: operator practice. [`hardening.md`](hardening.md) goes through it;
  what it asks of a tool other than the router, as generating prefix lists from
  a registry, bgpfc has none of.

Also used by bgpfc: the Internet-Drafts draft-ietf-sidrops-8210bis-32 and
draft-ietf-sidrops-aspa-verification-29 (RTR version 2 and ASPA, tracked in
COMPLIANCE.md), and for the control plane RFC 8259 (JSON), RFC 9112
(HTTP/1.1) and RFC 6750 (bearer tokens).

## Core protocol and history

RFC 4271 is the current BGP-4 specification; a revision (rfc4271bis) is a working group draft in IDR.

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [1105](https://datatracker.ietf.org/doc/html/rfc1105) | Border Gateway Protocol (BGP) | Experimental; obsoleted by 1163 | `n/a` |  |
| [1163](https://datatracker.ietf.org/doc/html/rfc1163) | Border Gateway Protocol (BGP) | Historic; obsoleted by 1267 | `n/a` |  |
| [1267](https://datatracker.ietf.org/doc/html/rfc1267) | Border Gateway Protocol 3 (BGP-3) | Historic | `n/a` |  |
| [1654](https://datatracker.ietf.org/doc/html/rfc1654) | A Border Gateway Protocol 4 (BGP-4) | PS; obsoleted by 1771 | `n/a` |  |
| [1771](https://datatracker.ietf.org/doc/html/rfc1771) | A Border Gateway Protocol 4 (BGP-4) | DS; obsoleted by 4271 | `n/a` |  |
| [4271](https://datatracker.ietf.org/doc/html/rfc4271) | A Border Gateway Protocol 4 (BGP-4) | DS; updated by 4724, 6286, 6608, 6793, 7606, 7607, 7705, 8212, 8654, 9072, 9687, 9774 | `partial` | Deviates by choice: a NOTIFICATION in OpenSent goes to Idle as in BIRD and FRR (§8.2.2); the MinRouteAdvertisementInterval paces announcements but never holds back a withdrawal (§9.2.1.1, issue #66). |
| [4264](https://datatracker.ietf.org/doc/html/rfc4264) | BGP Wedgies | Informational | `n/a` | Policy interactions between networks; nothing a speaker can do alone. |
| [4451](https://datatracker.ietf.org/doc/html/rfc4451) | BGP MULTI_EXIT_DISC (MED) Considerations | Informational | `n/a` | Advice on MED: `set med none` removes one (§3), and a received one is not passed on to other ASes. |
| [1164](https://datatracker.ietf.org/doc/html/rfc1164) | Application of the Border Gateway Protocol in the Internet | Historic; obsoleted by 1268 | `n/a` |  |
| [1268](https://datatracker.ietf.org/doc/html/rfc1268) | Application of the Border Gateway Protocol in the Internet | Historic; obsoleted by 1655 | `n/a` |  |
| [1655](https://datatracker.ietf.org/doc/html/rfc1655) | Application of the Border Gateway Protocol in the Internet | PS; obsoleted by 1772 | `n/a` |  |
| [1772](https://datatracker.ietf.org/doc/html/rfc1772) | Application of the Border Gateway Protocol in the Internet | DS | `n/a` |  |
| [1265](https://datatracker.ietf.org/doc/html/rfc1265) | BGP Protocol Analysis | Informational | `n/a` |  |
| [1266](https://datatracker.ietf.org/doc/html/rfc1266) | Experience with the BGP Protocol | Informational | `n/a` |  |
| [1656](https://datatracker.ietf.org/doc/html/rfc1656) | BGP-4 Protocol Document Roadmap and Implementation Experience | Informational; obsoleted by 1773 | `n/a` |  |
| [1773](https://datatracker.ietf.org/doc/html/rfc1773) | Experience with the BGP-4 protocol | Informational | `n/a` |  |
| [1774](https://datatracker.ietf.org/doc/html/rfc1774) | BGP-4 Protocol Analysis | Informational | `n/a` |  |
| [4274](https://datatracker.ietf.org/doc/html/rfc4274) | BGP-4 Protocol Analysis | Informational | `n/a` |  |
| [4275](https://datatracker.ietf.org/doc/html/rfc4275) | BGP-4 MIB Implementation Survey | Informational | `n/a` |  |
| [4276](https://datatracker.ietf.org/doc/html/rfc4276) | BGP-4 Implementation Report | Informational | `n/a` |  |
| [4277](https://datatracker.ietf.org/doc/html/rfc4277) | Experience with the BGP-4 Protocol | Informational | `n/a` |  |
| [4272](https://datatracker.ietf.org/doc/html/rfc4272) | BGP Security Vulnerabilities Analysis | Informational | `n/a` | Background for TCP-MD5/AO, which is later work. |
| [1269](https://datatracker.ietf.org/doc/html/rfc1269) | Definitions of Managed Objects for the Border Gateway Protocol: Version 3 | PS; obsoleted by 4273 | `n/a` |  |
| [1657](https://datatracker.ietf.org/doc/html/rfc1657) | Definitions of Managed Objects for the Fourth Version of the Border Gateway Protocol (BGP-4) using SMIv2 | DS; obsoleted by 4273 | `n/a` |  |
| [4273](https://datatracker.ietf.org/doc/html/rfc4273) | Definitions of Managed Objects for BGP-4 | PS | `no` | No SNMP; state is read through `bgpfcctl` and the HTTP/JSON API. |
| [1364](https://datatracker.ietf.org/doc/html/rfc1364) | BGP OSPF Interaction | PS; obsoleted by 1403 | `n/a` |  |
| [1403](https://datatracker.ietf.org/doc/html/rfc1403) | BGP OSPF Interaction | Historic | `n/a` |  |
| [1745](https://datatracker.ietf.org/doc/html/rfc1745) | BGP4/IDRP for IP---OSPF Interaction | Historic | `n/a` |  |
| [1397](https://datatracker.ietf.org/doc/html/rfc1397) | Default Route Advertisement In BGP2 and BGP3 Version of The Border Gateway Protocol | Historic | `n/a` |  |

## Capabilities, sessions and message handling

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [5492](https://datatracker.ietf.org/doc/html/rfc5492) | Capabilities Advertisement with BGP-4 | DS; updated by 8810 | `done` |  |
| [3392](https://datatracker.ietf.org/doc/html/rfc3392) | Capabilities Advertisement with BGP-4 | DS; obsoleted by 5492 | `n/a` |  |
| [2842](https://datatracker.ietf.org/doc/html/rfc2842) | Capabilities Advertisement with BGP-4 | PS; obsoleted by 3392 | `n/a` |  |
| [8810](https://datatracker.ietf.org/doc/html/rfc8810) | Revision to Capability Codes Registration Procedures | PS | `n/a` | IANA procedure. |
| [2918](https://datatracker.ietf.org/doc/html/rfc2918) | Route Refresh Capability for BGP-4 | PS; updated by 7313 | `done` |  |
| [7313](https://datatracker.ietf.org/doc/html/rfc7313) | Enhanced Route Refresh Capability for BGP-4 | PS | `partial` | AGENTS.md §9 step 19. Four MUST rows deviate (see above). The stale routes of a refresh wait for the EoRR for `refresh-stale-time`, 360 s (a MAY in §4). |
| [4486](https://datatracker.ietf.org/doc/html/rfc4486) | Subcodes for BGP Cease Notification Message | PS; updated by 8203, 9003 | `done` |  |
| [8203](https://datatracker.ietf.org/doc/html/rfc8203) | BGP Administrative Shutdown Communication | PS; obsoleted by 9003 | `n/a` |  |
| [9003](https://datatracker.ietf.org/doc/html/rfc9003) | Extended BGP Administrative Shutdown Communication | PS | `done` |  |
| [9384](https://datatracker.ietf.org/doc/html/rfc9384) | A BGP Cease NOTIFICATION Subcode for Bidirectional Forwarding Detection (BFD) | PS | `done` | AGENTS.md §9 step 24, with RFC 5880 to 5883. |
| [6608](https://datatracker.ietf.org/doc/html/rfc6608) | Subcodes for BGP Finite State Machine Error | PS | `done` |  |
| [9687](https://datatracker.ietf.org/doc/html/rfc9687) | Border Gateway Protocol 4 (BGP-4) Send Hold Timer | PS | `done` |  |
| [9072](https://datatracker.ietf.org/doc/html/rfc9072) | Extended Optional Parameters Length for BGP OPEN Message | PS | `done` |  |
| [8654](https://datatracker.ietf.org/doc/html/rfc8654) | Extended Message Support for BGP | PS | `done` |  |
| [7606](https://datatracker.ietf.org/doc/html/rfc7606) | Revised Error Handling for BGP UPDATE Messages | PS | `done` |  |
| [6286](https://datatracker.ietf.org/doc/html/rfc6286) | Autonomous-System-Wide Unique BGP Identifier for BGP-4 | PS | `done` | §2.1 any non-zero identifier; §2.2 our own from an internal peer is refused; §2.3 a collision between equal identifiers keeps the connection of the larger AS. |
| [4893](https://datatracker.ietf.org/doc/html/rfc4893) | BGP Support for Four-octet AS Number Space | PS; obsoleted by 6793 | `n/a` |  |
| [6793](https://datatracker.ietf.org/doc/html/rfc6793) | BGP Support for Four-Octet Autonomous System (AS) Number Space | PS | `done` |  |
| [7607](https://datatracker.ietf.org/doc/html/rfc7607) | Codification of AS 0 Processing | PS | `done` |  |
| [7705](https://datatracker.ietf.org/doc/html/rfc7705) | Autonomous System Migration Mechanisms and Their Effects on the BGP AS_PATH Attribute | PS | `done` | `local-as` per neighbor, with `no-prepend` and `replace-as` (§3), and between internal neighbors in two ASes (§4) |
| [6472](https://datatracker.ietf.org/doc/html/rfc6472) | Recommendation for Not Using AS_SET and AS_CONFED_SET in BGP | BCP 172; obsoleted by 9774 | `n/a` |  |
| [9774](https://datatracker.ietf.org/doc/html/rfc9774) | Deprecation of AS_SET and AS_CONFED_SET in BGP | PS | `done` | `allow-as-set yes` per neighbor accepts `AS_SET` against §3. |
| [6938](https://datatracker.ietf.org/doc/html/rfc6938) | Deprecation of BGP Path Attributes: DPA, ADVERTISER, and RCID_PATH / CLUSTER_ID | PS | `n/a` | IANA only. Received ones are unrecognised optional attributes (RFC 4271 §5). |
| [8093](https://datatracker.ietf.org/doc/html/rfc8093) | Deprecation of BGP Path Attribute Values 30, 31, 129, 241, 242, and 243 | PS | `n/a` | IANA only. Received ones are unrecognised optional attributes (RFC 4271 §5). |
| [9234](https://datatracker.ietf.org/doc/html/rfc9234) | Route Leak Prevention and Detection Using Roles in UPDATE and OPEN Messages | PS | `partial` | `role` and `role-strict` per neighbor: the Role capability, the Role Mismatch NOTIFICATION, and the OTC attribute set and checked on ingress and egress (§4, §5), tested against BIRD. Open in [COMPLIANCE.md](../COMPLIANCE.md): routes learned over a session with no Role are not marked and are the operator's policy to keep from a provider (§3.1, MUST NOT, partial). |

## Attributes, communities and AS numbers

RFC 4360 is being replaced by rfc4360-bis, which is in the RFC Editor queue.

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [1997](https://datatracker.ietf.org/doc/html/rfc1997) | BGP Communities Attribute | PS; updated by 7606, 8642 | `done` | `set community replace` also drops well-known communities, which [`docs/config.md`](config.md) documents as RFC 8642 §6 asks. |
| [8642](https://datatracker.ietf.org/doc/html/rfc8642) | Policy Behavior for Well-Known BGP Communities | PS | `done` | `replace` removes every community, the well-known ones too, which [`docs/config.md`](config.md) documents (§6). |
| [3765](https://datatracker.ietf.org/doc/html/rfc3765) | NOPEER Community for Border Gateway Protocol (BGP) Route Scope Control | Informational | `n/a` | Policy's to act on: `match community no-peer` ([`docs/config.md`](config.md), "Community sets"). |
| [1998](https://datatracker.ietf.org/doc/html/rfc1998) | An Application of the BGP Community Attribute in Multi-home Routing | Informational | `n/a` | Expressible as import policy (`match community`, `set local-pref`). |
| [4360](https://datatracker.ietf.org/doc/html/rfc4360) | BGP Extended Communities Attribute | PS; updated by 7153, 7606 | `done` |  |
| [7153](https://datatracker.ietf.org/doc/html/rfc7153) | IANA Registries for BGP Extended Communities | PS; updated by 9184 | `n/a` | Registries. Policy has typed forms for the two-octet AS, IPv4 and four-octet AS types; any other value is written in hex. |
| [9184](https://datatracker.ietf.org/doc/html/rfc9184) | BGP Extended Community Registries Update | PS | `n/a` |  |
| [8092](https://datatracker.ietf.org/doc/html/rfc8092) | BGP Large Communities Attribute | PS | `done` |  |
| [8195](https://datatracker.ietf.org/doc/html/rfc8195) | Use of BGP Large Communities | Informational | `n/a` | How to structure large communities; expressible in policy. |
| [10005](https://datatracker.ietf.org/doc/html/rfc10005) | BGP Link Bandwidth Extended Community | PS | `done` | Weights for `maximum-paths`; set by policy as any extended community. |
| [10093](https://datatracker.ietf.org/doc/html/rfc10093) | BGP Next Hop-Dependent Characteristics Attribute | PS | `done` | Passed on with the next hop it is about and dropped with any other; bgpfc has no characteristic of its own to send. |
| [5543](https://datatracker.ietf.org/doc/html/rfc5543) | BGP Traffic Engineering Attribute | PS; updated by 7606 | `no` | Dropped, as an unrecognised optional non-transitive attribute. |
| [7311](https://datatracker.ietf.org/doc/html/rfc7311) | The Accumulated IGP Metric Attribute for BGP | PS | `done` | `aigp` per neighbor, `set aigp`; next hops are never resolved through BGP routes, so §3.4.3's recursion does not arise. |
| [1930](https://datatracker.ietf.org/doc/html/rfc1930) | Guidelines for creation, selection, and registration of an Autonomous System (AS) | BCP 6; updated by 6996, 7300 | `n/a` |  |
| [6996](https://datatracker.ietf.org/doc/html/rfc6996) | Autonomous System (AS) Reservation for Private Use | BCP 6 | `done` | `set as-path remove-private` (§4); `<private>` in `match as-path`. |
| [7300](https://datatracker.ietf.org/doc/html/rfc7300) | Reservation of Last Autonomous System (AS) Numbers | BCP 6 | `done` | bgpfcd warns of 65535 and 4294967295 in `local-as` and `remote-as` (§5). `set as-path remove-private` takes them off (§4). |
| [5396](https://datatracker.ietf.org/doc/html/rfc5396) | Textual Representation of Autonomous System (AS) Numbers | PS | `done` | asplain in the configuration ([`docs/config.md`](config.md)) and in all output. |
| [5398](https://datatracker.ietf.org/doc/html/rfc5398) | Autonomous System (AS) Number Reservation for Documentation Use | Informational | `n/a` |  |
| [6382](https://datatracker.ietf.org/doc/html/rfc6382) | Unique Origin Autonomous System Numbers (ASNs) per Node for Globally Anycasted Services | BCP 169 | `n/a` | Operator practice. |
| [2270](https://datatracker.ietf.org/doc/html/rfc2270) | Using a Dedicated AS for Sites Homed to a Single Provider | Informational | `n/a` |  |
| [2519](https://datatracker.ietf.org/doc/html/rfc2519) | A Framework for Inter-Domain Route Aggregation | Informational | `n/a` | No aggregation in v1. |

## Multiprotocol extensions and tunnels

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [2283](https://datatracker.ietf.org/doc/html/rfc2283) | Multiprotocol Extensions for BGP-4 | PS; obsoleted by 2858 | `n/a` |  |
| [2858](https://datatracker.ietf.org/doc/html/rfc2858) | Multiprotocol Extensions for BGP-4 | PS; obsoleted by 4760 | `n/a` |  |
| [4760](https://datatracker.ietf.org/doc/html/rfc4760) | Multiprotocol Extensions for BGP-4 | DS; updated by 7606 | `done` |  |
| [2545](https://datatracker.ietf.org/doc/html/rfc2545) | Use of BGP-4 Multiprotocol Extensions for IPv6 Inter-Domain Routing | PS | `done` | Our link-local address goes with our own next hop to a peer on the same network (§3). A received one is used on a session between link-local addresses alone. |
| [4798](https://datatracker.ietf.org/doc/html/rfc4798) | Connecting IPv6 Islands over IPv4 MPLS Using IPv6 Provider Edge Routers (6PE) | PS | `done` | `families ipv6-labeled` over IPv4, with `mpls` for labels of our own. |
| [9012](https://datatracker.ietf.org/doc/html/rfc9012) | The BGP Tunnel Encapsulation Attribute | PS; updated by 9830 | `partial` | Checked, and filtered on external sessions unless `segment-routing yes`. An endpoint's address is not judged. |

## Scaling and convergence

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [1966](https://datatracker.ietf.org/doc/html/rfc1966) | BGP Route Reflection An alternative to full mesh IBGP | Experimental; obsoleted by 4456; updated by 2796 | `n/a` |  |
| [2796](https://datatracker.ietf.org/doc/html/rfc2796) | BGP Route Reflection - An Alternative to Full Mesh IBGP | PS; obsoleted by 4456 | `n/a` |  |
| [4456](https://datatracker.ietf.org/doc/html/rfc4456) | BGP Route Reflection: An Alternative to Full Mesh Internal BGP (IBGP) | DS; updated by 7606 | `done` | `route-reflector-client`, `cluster-id`; AGENTS.md §9 step 22. |
| [9107](https://datatracker.ietf.org/doc/html/rfc9107) | BGP Optimal Route Reflection (BGP ORR) | PS | `no` | Builds on route reflection. |
| [1965](https://datatracker.ietf.org/doc/html/rfc1965) | Autonomous System Confederations for BGP | Experimental; obsoleted by 3065 | `n/a` |  |
| [3065](https://datatracker.ietf.org/doc/html/rfc3065) | Autonomous System Confederations for BGP | PS; obsoleted by 5065 | `n/a` |  |
| [5065](https://datatracker.ietf.org/doc/html/rfc5065) | Autonomous System Confederations for BGP | DS; updated by 9774 | `done` | `confederation`; AGENTS.md §9 step 28. |
| [5291](https://datatracker.ietf.org/doc/html/rfc5291) | Outbound Route Filtering Capability for BGP-4 | PS | `done` | `orf-prefix`; AGENTS.md §9 step 28. |
| [5292](https://datatracker.ietf.org/doc/html/rfc5292) | Address-Prefix-Based Outbound Route Filter for BGP-4 | PS | `done` | `orf-prefix`; AGENTS.md §9 step 28. |
| [10101](https://datatracker.ietf.org/doc/html/rfc10101) | Virtual Private Network (VPN) Prefix Outbound Route Filter (ORF) for BGP-4 | Experimental | `no` | VPN prefixes only. |
| [7911](https://datatracker.ietf.org/doc/html/rfc7911) | Advertisement of Multiple Paths in BGP | PS | `done` | COMPLIANCE.md "RFC 7911". Path Identifiers need not be stable across a restart: stale paths are replaced by prefix and identifier and the rest go at the End-of-RIB (§5, with graceful restart). |
| [5004](https://datatracker.ietf.org/doc/html/rfc5004) | Avoid BGP Best Path Transitions from One External to Another | PS | `done` | `prefer-older yes` for a neighbor, off by default, as the Loc-RIB depends on arrival order with it. |
| [7947](https://datatracker.ietf.org/doc/html/rfc7947) | Internet Exchange BGP Route Server | PS | `done` | `route-server-client`; AGENTS.md §9 step 28. As the client of a route server, `role rs-client` where `enforce-first-as yes` is set. |
| [7948](https://datatracker.ietf.org/doc/html/rfc7948) | Internet Exchange BGP Route Server Operations | Informational | `n/a` | Operational advice for exchanges. |
| [1863](https://datatracker.ietf.org/doc/html/rfc1863) | A BGP/IDRP Route Server alternative to a full mesh routing | Historic; obsoleted by 4223 | `n/a` |  |
| [4223](https://datatracker.ietf.org/doc/html/rfc4223) | Reclassification of RFC 1863 to Historic | Informational | `n/a` |  |
| [2439](https://datatracker.ietf.org/doc/html/rfc2439) | BGP Route Flap Damping | PS | `done` | `damping`; AGENTS.md §9 step 28. |
| [7196](https://datatracker.ietf.org/doc/html/rfc7196) | Making Route Flap Damping Usable | PS | `done` | `damping`; AGENTS.md §9 step 28. |
| [4724](https://datatracker.ietf.org/doc/html/rfc4724) | Graceful Restart Mechanism for BGP | PS; updated by 8538 | `partial` | Per neighbor with `graceful-restart yes` (AGENTS.md §9 step 16): the Receiving Speaker procedures (§4.2) and, in install mode with routes of our protocol number left in the kernel, the Restarting Speaker's (§4.1). Open in [COMPLIANCE.md](../COMPLIANCE.md): the Restart State bit after a restart that kept no forwarding state (§4.1, MUST, partial); the default Restart Time (§4) and the End-of-RIB marker for neighbors without the option (§2) deviate (SHOULD). |
| [8538](https://datatracker.ietf.org/doc/html/rfc8538) | Notification Message Support for BGP Graceful Restart | PS | `done` | The N bit, graceful NOTIFICATIONs, the Hard Reset (Cease subcode 9) sent by `bgpfcctl clear neighbor ADDR hard-reset` and as RFC 8538 §5.1 suggests, and the stale timer (`stale-time`). Open SHOULD: the Forwarding State bit is clear in dry-run mode, where nothing is installed (§4). |
| [9494](https://datatracker.ietf.org/doc/html/rfc9494) | Long-Lived Graceful Restart for BGP | PS | `done` | `long-lived-graceful-restart` per neighbor and family. Not the partial deployment of §4.6 nor the VPN procedures of §4.7, both optional. |
| [3345](https://datatracker.ietf.org/doc/html/rfc3345) | Border Gateway Protocol (BGP) Persistent Route Oscillation Condition | Informational | `n/a` |  |
| [7964](https://datatracker.ietf.org/doc/html/rfc7964) | Solutions for BGP Persistent Route Oscillation | PS | `no` | The fixes rely on ADD-PATH or route reflection. |

## Flowspec

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [5575](https://datatracker.ietf.org/doc/html/rfc5575) | Dissemination of Flow Specification Rules | PS; obsoleted by 8955; updated by 7674 | `n/a` |  |
| [7674](https://datatracker.ietf.org/doc/html/rfc7674) | Clarification of the Flowspec Redirect Extended Community | PS; obsoleted by 8955 | `n/a` |  |
| [8955](https://datatracker.ietf.org/doc/html/rfc8955) | Dissemination of Flow Specification Rules | PS; updated by 8956, 9117, 9184 | `partial` | `families ipv4-flowspec`; AGENTS.md §9 step 29. |
| [8956](https://datatracker.ietf.org/doc/html/rfc8956) | Dissemination of Flow Specification Rules for IPv6 | PS | `partial` | `families ipv6-flowspec`; AGENTS.md §9 step 29. |
| [9117](https://datatracker.ietf.org/doc/html/rfc9117) | Revised Validation Procedure for BGP Flow Specifications | PS | `done` | `flowspec-validation`; AGENTS.md §9 step 29. |
| [10085](https://datatracker.ietf.org/doc/html/rfc10085) | BGP Flow Specification Redirect-to-IP Action | PS | `partial` | AGENTS.md §9 step 29. |

## BGP-LS

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [7752](https://datatracker.ietf.org/doc/html/rfc7752) | North-Bound Distribution of Link-State and Traffic Engineering (TE) Information Using BGP | PS; obsoleted by 9552; updated by 9029 | `n/a` |  |
| [9029](https://datatracker.ietf.org/doc/html/rfc9029) | Updates to the Allocation Policy for the Border Gateway Protocol - Link State (BGP-LS) Parameters Registries | PS; obsoleted by 9552 | `n/a` |  |
| [9552](https://datatracker.ietf.org/doc/html/rfc9552) | Distribution of Link-State and Traffic Engineering Information Using BGP | PS | `done` | `families link-state`: passed on and shown, not produced; AGENTS.md §9 step 29. |
| [8571](https://datatracker.ietf.org/doc/html/rfc8571) | BGP - Link State (BGP-LS) Advertisement of IGP Traffic Engineering Performance Metric Extensions | PS | `no` |  |
| [8814](https://datatracker.ietf.org/doc/html/rfc8814) | Signaling Maximum SID Depth (MSD) Using the Border Gateway Protocol - Link State | PS | `no` |  |
| [9085](https://datatracker.ietf.org/doc/html/rfc9085) | Border Gateway Protocol - Link State (BGP-LS) Extensions for Segment Routing | PS; updated by 9356 | `no` |  |
| [9086](https://datatracker.ietf.org/doc/html/rfc9086) | Border Gateway Protocol - Link State (BGP-LS) Extensions for Segment Routing BGP Egress Peer Engineering | PS | `no` |  |
| [9104](https://datatracker.ietf.org/doc/html/rfc9104) | Distribution of Traffic Engineering Extended Administrative Groups Using the Border Gateway Protocol - Link State (BGP-LS) | PS | `no` |  |
| [9247](https://datatracker.ietf.org/doc/html/rfc9247) | BGP - Link State (BGP-LS) Extensions for Seamless Bidirectional Forwarding Detection (S-BFD) | PS | `no` |  |
| [9294](https://datatracker.ietf.org/doc/html/rfc9294) | Application-Specific Link Attributes Advertisement Using the Border Gateway Protocol - Link State (BGP-LS) | PS | `no` |  |
| [9351](https://datatracker.ietf.org/doc/html/rfc9351) | Border Gateway Protocol - Link State (BGP-LS) Extensions for Flexible Algorithm Advertisement | PS | `no` |  |
| [9514](https://datatracker.ietf.org/doc/html/rfc9514) | Border Gateway Protocol - Link State (BGP-LS) Extensions for Segment Routing over IPv6 (SRv6) | PS | `no` |  |
| [9857](https://datatracker.ietf.org/doc/html/rfc9857) | Advertisement of Segment Routing Policies Using BGP - Link State | PS | `no` |  |
| [9815](https://datatracker.ietf.org/doc/html/rfc9815) | BGP Link State (BGP-LS) Shortest Path First (SPF) Routing | PS | `no` |  |

## Segment Routing, color and transport planes

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [8669](https://datatracker.ietf.org/doc/html/rfc8669) | Segment Routing Prefix Segment Identifier Extensions for BGP | PS | `done` | The label of an index in our block; passed on within the domain (`segment-routing`); none originated. |
| [9830](https://datatracker.ietf.org/doc/html/rfc9830) | Advertising Segment Routing Policies in BGP | PS | `done` | Checked and passed on, not installed. `families ipv4-sr-policy`, `ipv6-sr-policy`. |
| [9831](https://datatracker.ietf.org/doc/html/rfc9831) | Segment Type Extensions for BGP Segment Routing (SR) Policy | Experimental | `no` |  |
| [9723](https://datatracker.ietf.org/doc/html/rfc9723) | BGP Colored Prefix Routing (CPR) for Services Based on Segment Routing over IPv6 (SRv6) | Informational | `no` |  |
| [9832](https://datatracker.ietf.org/doc/html/rfc9832) | BGP Classful Transport Planes | Experimental | `no` |  |
| [9871](https://datatracker.ietf.org/doc/html/rfc9871) | BGP Color-Aware Routing (CAR) | Experimental | `no` |  |

## Other working groups

These come from GROW, SIDR/SIDROPS, L3VPN/BESS, IDR-adjacent work and BCPs. This part is a curated set, not exhaustive.

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [2385](https://datatracker.ietf.org/doc/html/rfc2385) | Protection of BGP Sessions via the TCP MD5 Signature Option | PS; obsoleted by 5925; updated by 6691 | `done` | `password-file` per neighbor; TCP-AO (RFC 5925, RFC 5926) with `tcp-ao`. |
| [3562](https://datatracker.ietf.org/doc/html/rfc3562) | Key Management Considerations for the TCP MD5 Signature Option | Informational | `n/a` |  |
| [7854](https://datatracker.ietf.org/doc/html/rfc7854) | BGP Monitoring Protocol (BMP) | PS; updated by 8671, 9069, 9515, 9736 | `done` | `bmp-station`: Peer Up and Down, the Adj-RIBs-In before and after policy, statistics. Open: Route Mirroring (NOT RECOMMENDED, §6), the passive side of the connection (§3.2). |
| [8671](https://datatracker.ietf.org/doc/html/rfc8671) | Support for Adj-RIB-Out in the BGP Monitoring Protocol (BMP) | PS; updated by 9736 | `done` | `monitor adj-rib-out`, after policy. Open: before policy (§5.2), which the RIB does not keep. |
| [9069](https://datatracker.ietf.org/doc/html/rfc9069) | Support for Local RIB in the BGP Monitoring Protocol (BMP) | PS; updated by 9736 | `done` | `monitor loc-rib`. Open: throttling (§5.4.2, SHOULD). |
| [9515](https://datatracker.ietf.org/doc/html/rfc9515) | Revision to Registration Procedures for Multiple BMP Registries | PS | `n/a` | An IANA procedure. |
| [9736](https://datatracker.ietf.org/doc/html/rfc9736) | The BGP Monitoring Protocol (BMP) Peer Up Message Namespace | PS | `done` | The one Peer Up TLV sent is the table name (RFC 9069 §5.2.1). |
| [9972](https://datatracker.ietf.org/doc/html/rfc9972) | Advanced BGP Monitoring Protocol (BMP) Statistics Types | PS | `no` |  |
| [6397](https://datatracker.ietf.org/doc/html/rfc6397) | Multi-Threaded Routing Toolkit (MRT) Border Gateway Protocol (BGP) Routing Information Export Format with Geo-Location Extensions | PS | `no` | `bgpfc-bench` reads RFC 6396 `TABLE_DUMP_V2` dumps for benchmarks; the daemon writes RFC 6396 files without geo-location. |
| [6811](https://datatracker.ietf.org/doc/html/rfc6811) | BGP Prefix Origin Validation | PS; updated by 8481, 8893 | `done` | Every route is validated on arrival and again when the VRPs change (§2, §4), against VRPs fetched over RTR (RFC 8210); policy matches and sets the state (§3); `enforcement drop-invalid` (the default), `prefer-valid` or `off` acts on it, and `startup hold` holds every route until the first full set, only where configured (§2). A route not validated reads `disabled` rather than NotFound (§2 SHOULD, deviates, issue #52). |
| [8097](https://datatracker.ietf.org/doc/html/rfc8097) | BGP Prefix Origin Validation State Extended Community | PS | `no` | RFC 10102 §6 forbids signalling the state over EBGP between networks; within one AS it can be matched and set as a hex extended community. |
| [8481](https://datatracker.ietf.org/doc/html/rfc8481) | Clarifications to BGP Origin Validation Based on Resource Public Key Infrastructure (RPKI) | PS; updated by 9324 | `partial` | Every route is validated whatever its source (§4). §5 (MUST) deviates: `mode external` drops Invalid routes unless `enforcement` says otherwise (issue #61). |
| [8893](https://datatracker.ietf.org/doc/html/rfc8893) | Resource Public Key Infrastructure (RPKI) Origin Validation for BGP Export | PS | `done` | `match rpki` in an export policy looks up the origin the route leaves with (§3); `show routes refused-to` lists what was not sent (§4). |
| [10102](https://datatracker.ietf.org/doc/html/rfc10102) | Guidance to Avoid Carrying Resource Public Key Infrastructure (RPKI) Validation States in BGP Path Attributes | BCP | `n/a` | Operator practice: no validation state in communities over EBGP (§6). bgpfc adds none by itself, and `docs/config.md` warns against it. |
| [7115](https://datatracker.ietf.org/doc/html/rfc7115) | Origin Validation Operation Based on the Resource Public Key Infrastructure (RPKI) | BCP 185 | `n/a` | Operator practice. |
| [9319](https://datatracker.ietf.org/doc/html/rfc9319) | The Use of maxLength in the Resource Public Key Infrastructure (RPKI) | BCP 185 | `done` | A route longer than a maxLength is Invalid (§3). |
| [9324](https://datatracker.ietf.org/doc/html/rfc9324) | Policy Based on the Resource Public Key Infrastructure (RPKI) without Route Refresh | PS | `done` | Routes held for their validation state stay in the Adj-RIB-In and are judged again without a route refresh (§4). |
| [5123](https://datatracker.ietf.org/doc/html/rfc5123) | Considerations in Validating the Path in BGP | Informational | `n/a` |  |
| [8205](https://datatracker.ietf.org/doc/html/rfc8205) | BGPsec Protocol Specification | PS; updated by 8206 | `partial` | `bgpsec` per neighbor; not in a confederation (§4.3). |
| [8206](https://datatracker.ietf.org/doc/html/rfc8206) | BGPsec Considerations for Autonomous System (AS) Migration | PS | `no` |  |
| [8207](https://datatracker.ietf.org/doc/html/rfc8207) | BGPsec Operational Considerations | BCP 211 | `no` |  |
| [8208](https://datatracker.ietf.org/doc/html/rfc8208) | BGPsec Algorithms, Key Formats, and Signature Formats | PS; obsoleted by 8608 | `no` | bgpfc has 8608. |
| [8209](https://datatracker.ietf.org/doc/html/rfc8209) | A Profile for BGPsec Router Certificates, Certificate Revocation Lists, and Certification Requests | PS | `no` |  |
| [7454](https://datatracker.ietf.org/doc/html/rfc7454) | BGP Operations and Security | BCP 194 | `partial` | Prefix and AS-path filtering are in the policy language, `maximum-prefix` sets per-neighbor limits (RFC 4271 §6.7), and `ttl-security` is GTSM (RFC 5082). `password-file` and `tcp-ao` sign the sessions (§5.1). [`hardening.md`](hardening.md) goes through all of it, and `contrib/examples/` has filters for it. |
| [7908](https://datatracker.ietf.org/doc/html/rfc7908) | Problem Definition and Classification of BGP Route Leaks | Informational | `n/a` | The leaks that roles (RFC 9234) and ASPA stop or find. |
| [7938](https://datatracker.ietf.org/doc/html/rfc7938) | Use of BGP for Routing in Large-Scale Data Centers | Informational | `n/a` | External sessions with private ASes and `maximum-paths`; nothing beyond them is needed. |
| [4384](https://datatracker.ietf.org/doc/html/rfc4384) | BGP Communities for Data Collection | BCP 114 | `n/a` |  |
| [7999](https://datatracker.ietf.org/doc/html/rfc7999) | BLACKHOLE Community | Informational | `done` | `set next-hop blackhole` in an import policy installs a discard route (§3.3); nothing is dropped without it (§4). |
| [3882](https://datatracker.ietf.org/doc/html/rfc3882) | Configuring BGP to Block Denial-of-Service Attacks | Informational | `n/a` | The design RFC 7999 replaced. |
| [8326](https://datatracker.ietf.org/doc/html/rfc8326) | Graceful BGP Session Shutdown | PS | `done` | Initiator: `bgpfcctl graceful-shutdown` marks and demotes the routes of a session, then closes it, and `graceful-shutdown yes` only marks (§4.2, §4.3). Receiver: policy, `match community graceful-shutdown; set local-pref 0;` (§4.1). |
| [8327](https://datatracker.ietf.org/doc/html/rfc8327) | Mitigating the Negative Impact of Maintenance through BGP Session Culling | BCP 214 | `n/a` | Operator practice. |
| [8212](https://datatracker.ietf.org/doc/html/rfc8212) | Default External BGP (EBGP) Route Propagation Behavior without Policies | PS | `done` | By design: every neighbor must name an import and an export policy, and a policy that decides nothing rejects. |
| [5668](https://datatracker.ietf.org/doc/html/rfc5668) | 4-Octet AS Specific BGP Extended Community | PS | `done` | `as4:` extended communities in policy and output. |
| [5701](https://datatracker.ietf.org/doc/html/rfc5701) | IPv6 Address Specific BGP Extended Community Attribute | PS; updated by 7153, 7606 | `no` | Passed on as an unrecognised optional transitive attribute. |
| [3107](https://datatracker.ietf.org/doc/html/rfc3107) | Carrying Label Information in BGP-4 | PS; obsoleted by 8277; updated by 6790 | `n/a` |  |
| [8277](https://datatracker.ietf.org/doc/html/rfc8277) | Using BGP to Bind MPLS Labels to Address Prefixes | PS | `done` | `mpls { labels }` gives labels of our own; without it passed on as they came. One label a prefix. |
| [4364](https://datatracker.ietf.org/doc/html/rfc4364) | BGP/MPLS IP Virtual Private Networks (VPNs) | PS; updated by 4577, 4684, 5462 | `partial` | Route reflector (`families ipv4-vpn`) and PE (`vrf`, one bgpfcd each); no LDP. |
| [6368](https://datatracker.ietf.org/doc/html/rfc6368) | Internal BGP as the Provider/Customer Edge Protocol for BGP/MPLS IP Virtual Private Networks (VPNs) | PS; updated by 7606, 9494 | `no` |  |
| [4659](https://datatracker.ietf.org/doc/html/rfc4659) | BGP-MPLS IP Virtual Private Network (VPN) Extension for IPv6 VPN | PS | `partial` | Route reflector (`families ipv6-vpn`) and PE (`vrf`, one bgpfcd each). |
| [4684](https://datatracker.ietf.org/doc/html/rfc4684) | Constrained Route Distribution for Border Gateway Protocol/MultiProtocol Label Switching (BGP/MPLS) Internet Protocol (IP) Virtual Private Networks (VPNs) | PS | `done` | `families route-target`. |
| [7611](https://datatracker.ietf.org/doc/html/rfc7611) | BGP ACCEPT_OWN Community Attribute | PS | `no` |  |
| [6514](https://datatracker.ietf.org/doc/html/rfc6514) | BGP Encodings and Procedures for Multicast in MPLS/BGP IP VPNs | PS; updated by 13 RFCs | `no` | Multicast VPNs. The PMSI Tunnel attribute (§5), which EVPN has too, is checked and passed on. |
| [7432](https://datatracker.ietf.org/doc/html/rfc7432) | BGP MPLS-Based Ethernet VPN | PS; updated by 8584, 9161, 9572, 9573, 9746 | `partial` | For a route reflector (`families evpn`): types 1 to 4. |
| [10090](https://datatracker.ietf.org/doc/html/rfc10090) | BGP Usage for Software-Defined WAN (SD-WAN) Overlay Networks | Informational | `n/a` |  |
| [5549](https://datatracker.ietf.org/doc/html/rfc5549) | Advertising IPv4 Network Layer Reachability Information with an IPv6 Next Hop | PS; obsoleted by 8950 | `n/a` |  |
| [8950](https://datatracker.ietf.org/doc/html/rfc8950) | Advertising IPv4 Network Layer Reachability Information (NLRI) with an IPv6 Next Hop | PS | `done` | `extended-next-hop yes` advertises the capability for IPv4 unicast (§4). VPN-IPv4 with a VPN-IPv6 next hop (§3) is n/a: VPN families are out of scope. |
| [9252](https://datatracker.ietf.org/doc/html/rfc9252) | BGP Overlay Services Based on Segment Routing over IPv6 (SRv6) | PS; updated by 9819 | `partial` | L3 services of VRFs (`vrf { sid }`) and of the default VRF (`srv6`); no L2 services, and no SID of ours for IPv4 in the default VRF, which the kernel has no behavior for. |

## Neighbouring protocols

What BGP works with, listed so that what is not planned is written down too.

| RFC | Title | IETF status | bgpfc | Notes |
|---|---|---|---|---|
| [5082](https://datatracker.ietf.org/doc/html/rfc5082) | The Generalized TTL Security Mechanism (GTSM) | PS | `partial` | GTSM: `ttl-security`. Two MUST rows are partial in [COMPLIANCE.md](../COMPLIANCE.md), for what the kernel sends and drops by itself. |
| [5925](https://datatracker.ietf.org/doc/html/rfc5925) | The TCP Authentication Option | PS | `partial` | `tcp-ao`, on a kernel that has it, which does not report the KeyIDs of each connection (§7.1). |
| [5926](https://datatracker.ietf.org/doc/html/rfc5926) | Cryptographic Algorithms for the TCP Authentication Option (TCP-AO) | PS | `done` | The kernel's. |
| [5880](https://datatracker.ietf.org/doc/html/rfc5880) | Bidirectional Forwarding Detection (BFD) | PS; updated by 7419, 7880, 8562, 9747 | `partial` | `bfd` per neighbor. No Demand mode and no Echo function; three MUST rows are open in [COMPLIANCE.md](../COMPLIANCE.md) (§6.7.4, §7). |
| [5881](https://datatracker.ietf.org/doc/html/rfc5881) | Bidirectional Forwarding Detection (BFD) for IPv4 and IPv6 (Single Hop) | PS | `partial` | A first packet must come from a configured neighbor's address (§5). |
| [5882](https://datatracker.ietf.org/doc/html/rfc5882) | Generic Application of Bidirectional Forwarding Detection (BFD) | PS | `done` |  |
| [5883](https://datatracker.ietf.org/doc/html/rfc5883) | Bidirectional Forwarding Detection (BFD) for Multihop Paths | PS | `done` |  |
| [6396](https://datatracker.ietf.org/doc/html/rfc6396) | Multi-Threaded Routing Toolkit (MRT) Routing Information Export Format | PS | `done` | `mrt`: updates and `TABLE_DUMP_V2`. |
| [8050](https://datatracker.ietf.org/doc/html/rfc8050) | Multi-Threaded Routing Toolkit (MRT) Routing Information Export Format with BGP Additional Path Extensions | PS | `done` |  |
| [6810](https://datatracker.ietf.org/doc/html/rfc6810) | The Resource Public Key Infrastructure (RPKI) to Router Protocol | PS; updated by 8210 | `done` | The version the RTR client falls back to. |
| [8210](https://datatracker.ietf.org/doc/html/rfc8210) | The Resource Public Key Infrastructure (RPKI) to Router Protocol, Version 1 | PS | `done` | The transport is plain TCP (§9). |
| [6483](https://datatracker.ietf.org/doc/html/rfc6483) | Validation of Route Origination Using the Resource Certificate Public Key Infrastructure (PKI) and Route Origin Authorizations (ROAs) | Informational | `done` | Its outcomes, as RFC 6811 has them. |
| [8416](https://datatracker.ietf.org/doc/html/rfc8416) | Simplified Local Internet Number Resource Management with the RPKI (SLURM) | PS | `no` | Routinator can read such files itself. |
| [8608](https://datatracker.ietf.org/doc/html/rfc8608) | BGPsec Algorithms, Key Formats, and Signature Formats | PS | `done` | Signatures as RFC 6979 makes them. |
| [2328](https://datatracker.ietf.org/doc/html/rfc2328) | OSPF Version 2 | Internet Standard; updated by 5709, 6549, 6845, 6860, 7474, 8042, 9355, 9454 | `partial` | The IGP daemon, [`igp.md`](igp.md): virtual links, NBMA and Point-to-MultiPoint networks in BIRD's language alone. |
| [3101](https://datatracker.ietf.org/doc/html/rfc3101) | The OSPF Not-So-Stubby Area (NSSA) Option | PS | `partial` | `nssa`; ranges of translated routes in BIRD's language. |
| [5709](https://datatracker.ietf.org/doc/html/rfc5709) | OSPFv2 HMAC-SHA Cryptographic Authentication | PS; updated by 7474 | `done` | `key`. |
| [7474](https://datatracker.ietf.org/doc/html/rfc7474) | Security Extension for OSPFv2 When Using Manual Key Management | PS | `later` | AGENTS.md §9 step 30. |
| [3623](https://datatracker.ietf.org/doc/html/rfc3623) | Graceful OSPF Restart | PS | `partial` | As a helper, with a file in BIRD's language. |
| [6987](https://datatracker.ietf.org/doc/html/rfc6987) | OSPF Stub Router Advertisement | Informational; updated by 8770, 10041 | `done` | `stub-router`; with `convergence` of bgpfcd until BGP has converged. |
| [5340](https://datatracker.ietf.org/doc/html/rfc5340) | OSPF for IPv6 | PS; updated by 6845, 6860, 7503, 8362, 9454 | `partial` | `ospf v3`; virtual links in BIRD's language alone, one interface to a link. |
| [5838](https://datatracker.ietf.org/doc/html/rfc5838) | Support of Address Families in OSPFv3 | PS; updated by 6969, 7949, 8362, 9454 | `partial` | `family ipv4`; one MTU for both families. |
| [7166](https://datatracker.ietf.org/doc/html/rfc7166) | Supporting Authentication Trailer for OSPFv3 | PS | `done` | `key`. |
| [2453](https://datatracker.ietf.org/doc/html/rfc2453) | RIP Version 2 | Internet Standard; updated by 4822 | `done` | `protocol rip` of a file in BIRD's language ([`bird.md`](bird.md)). |
| [1058](https://datatracker.ietf.org/doc/html/rfc1058) | Routing Information Protocol | Historic; updated by 1388, 1723 | `partial` | `version 1`: networks by their class and hosts alone, as BIRD. |
| [2080](https://datatracker.ietf.org/doc/html/rfc2080) | RIPng for IPv6 | PS | `done` | `protocol rip ng`; queries of neighbors alone are answered. |
| [2091](https://datatracker.ietf.org/doc/html/rfc2091) | Triggered Extensions to RIP to Support Demand Circuits | PS | `done` | `demand circuit`; farther routes are not kept, as in BIRD. |
| [4822](https://datatracker.ietf.org/doc/html/rfc4822) | RIPv2 Cryptographic Authentication | PS | `done` | `authentication cryptographic`. |
| [4861](https://datatracker.ietf.org/doc/html/rfc4861) | Neighbor Discovery for IP version 6 | DS | `partial` | `protocol radv`: what a router tells hosts (§6.2). The rest is the kernel's. |
| [4191](https://datatracker.ietf.org/doc/html/rfc4191) | Default Router Preferences and More-Specific Routes | PS | `done` | `protocol radv`, `propagate routes`: the router's side. |
| [8106](https://datatracker.ietf.org/doc/html/rfc8106) | IPv6 Router Advertisement Options for DNS Configuration | PS | `done` | `rdnss` and `dnssl`: the router's side. |
| [1195](https://datatracker.ietf.org/doc/html/rfc1195) | Use of OSI IS-IS for routing in TCP/IP and dual environments | PS; updated by 1349, 5302, 5304 | `partial` | The IGP daemon, [`igp.md`](igp.md): no OSI routing, no narrow metrics. |
| [5305](https://datatracker.ietf.org/doc/html/rfc5305) | IS-IS Extensions for Traffic Engineering | PS; updated by 5307, 8918 | `done` | Wide metrics; what else is said of links is kept and passed on. |
| [5308](https://datatracker.ietf.org/doc/html/rfc5308) | Routing IPv6 with IS-IS | PS; updated by 7775 | `done` | `family`. |
| [7775](https://datatracker.ietf.org/doc/html/rfc7775) | IS-IS Route Preference for Extended IP and IPv6 Reachability | PS | `done` | Which of several routes is taken. |
| [5303](https://datatracker.ietf.org/doc/html/rfc5303) | Three-Way Handshake for IS-IS Point-to-Point Adjacencies | PS | `done` | `type point-to-point`. |
| [5302](https://datatracker.ietf.org/doc/html/rfc5302) | Domain-Wide Prefix Distribution with Two-Level IS-IS | PS | `done` | `leak`; with wide metrics. |
| [5310](https://datatracker.ietf.org/doc/html/rfc5310) | IS-IS Generic Cryptographic Authentication | PS; updated by 6232, 6233 | `done` | `key`. |
| [5301](https://datatracker.ietf.org/doc/html/rfc5301) | Dynamic Hostname Exchange Mechanism for IS-IS | PS; updated by 6232 | `done` | `hostname`. |
| [5120](https://datatracker.ietf.org/doc/html/rfc5120) | M-ISIS: Multi Topology (MT) Routing in Intermediate System to Intermediate Systems (IS-ISs) | PS | `partial` | `multi-topology yes;`: the standard topology and that of IPv6. |
| [3277](https://datatracker.ietf.org/doc/html/rfc3277) | Intermediate System to Intermediate System (IS-IS) Transient Blackhole Avoidance | Informational | `done` | `stub-router`, as RFC 6987. |
| [2827](https://datatracker.ietf.org/doc/html/rfc2827) | Network Ingress Filtering: Defeating Denial of Service Attacks which employ IP Source Address Spoofing | BCP; updated by 3704 | `n/a` | Source address validation is the packet filter's. |
| [3704](https://datatracker.ietf.org/doc/html/rfc3704) | Ingress Filtering for Multihomed Networks | BCP; updated by 8704 | `n/a` |  |
| [8704](https://datatracker.ietf.org/doc/html/rfc8704) | Enhanced Feasible-Path Unicast Reverse Path Forwarding | BCP | `n/a` |  |
| [5635](https://datatracker.ietf.org/doc/html/rfc5635) | Remote Triggered Black Hole Filtering with Unicast Reverse Path Forwarding (uRPF) | Informational | `n/a` |  |

## Still in the pipeline

Drafts expected to become RFCs, as of the IDR documents page on 2026-10-25.

| Draft | Title | Stage |
|---|---|---|
| [draft-ietf-idr-rfc4360-bis](https://datatracker.ietf.org/doc/draft-ietf-idr-rfc4360-bis/) | BGP Extended Communities Attribute | RFC Editor queue; replaces RFC 4360 |
| [draft-ietf-idr-bgpls-inter-as-topology-ext](https://datatracker.ietf.org/doc/draft-ietf-idr-bgpls-inter-as-topology-ext/) | BGP-LS Extensions for Inter-AS Topology Retrieval | RFC Editor queue |
| [draft-ietf-idr-bgp-ls-sr-epe-over-l2bundle](https://datatracker.ietf.org/doc/draft-ietf-idr-bgp-ls-sr-epe-over-l2bundle/) | Segment Routing BGP Egress Peer Engineering over Layer 2 Bundle Members | RFC Editor queue |
| [draft-ietf-idr-bgpls-sr-vtn-mt](https://datatracker.ietf.org/doc/draft-ietf-idr-bgpls-sr-vtn-mt/) | BGP-LS with Multi-Topology for SR-based Network Resource Partitions | RFC Editor queue (Informational) |
| [draft-ietf-idr-sr-policy-nrp](https://datatracker.ietf.org/doc/draft-ietf-idr-sr-policy-nrp/) | BGP SR Policy Extensions for Network Resource Partition | RFC Editor queue |
| [draft-ietf-idr-sr-policy-seglist-id](https://datatracker.ietf.org/doc/draft-ietf-idr-sr-policy-seglist-id/) | BGP SR Policy Extensions for Segment List Identifier | RFC Editor queue |
| [draft-ietf-idr-rt-derived-community](https://datatracker.ietf.org/doc/draft-ietf-idr-rt-derived-community/) | Extended Communities Derived from Route Targets | IETF last call, ends 28 Oct 2026 |
| [draft-ietf-idr-ts-flowspec-srv6-policy](https://datatracker.ietf.org/doc/draft-ietf-idr-ts-flowspec-srv6-policy/) | Traffic Steering using BGP FlowSpec with SR Policy | IETF last call, ends 28 Oct 2026 |
| [draft-ietf-idr-bgp4-rfc4271bis](https://datatracker.ietf.org/doc/draft-ietf-idr-bgp4-rfc4271bis/) | A Border Gateway Protocol 4 (BGP-4) | Working group draft, revision 03 |
| [draft-ietf-idr-bgp-model](https://datatracker.ietf.org/doc/draft-ietf-idr-bgp-model/) | YANG Model for Border Gateway Protocol (BGP-4) | Working group last call |

## Sources

- [IDR working group documents](https://datatracker.ietf.org/group/idr/documents/),
  IETF datatracker: the 116 IDR RFCs, their status and the pipeline.
- [Concluded BGP working group](https://datatracker.ietf.org/wg/bgp/documents/):
  RFC 1772.
- [ICIR BGP RFC index](https://www.icir.org/netdb/protocols/BGP.html) and
  IETF proceedings: RFCs 1105, 1403 and 1771.
- [BCP index](https://datatracker.ietf.org/doc/bcp): BCP numbers.
- The [RFC Editor](https://www.rfc-editor.org/) metadata for every RFC
  (`https://www.rfc-editor.org/rfc/rfcNNNN.json`): titles, status and
  the obsoleted-by and updated-by relations.
