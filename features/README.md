# Feature catalogue: BIRD, FRR and GoBGP

One folder per routing feature that at least one of BIRD, FRR or GoBGP
implements, across every protocol they run, not only BGP. Each folder's
`README.md` says what the feature is and which RFCs and drafts define it.
It covers how each project implements and configures the feature, and
where bgpfc stands on it.

This is reference material for planning and interop work. It is not a
roadmap: AGENTS.md §9 decides what bgpfc builds, and COMPLIANCE.md records
what it implements.

## Versions read

Every claim was checked against the projects' own documentation and
source, not taken from memory:

| Project | Version | Main sources |
|---|---|---|
| BIRD | 3.4.0 (tag `v3.4.0`, 2026-10-12) | `doc/bird.sgml`, `proto/`, `nest/`, `filter/` |
| FRR | 10.9.0-dev (master, 2026-11-27) | `doc/user/*.rst`, `bgpd/`, `zebra/` and the other daemons |
| GoBGP | 4.11.0 (master, 2026-11) | `docs/sources/*.md`, `pkg/config/oc/bgp_configs.go`, `pkg/server/`, `internal/pkg/table/` |
| bgpfc | this tree | `COMPLIANCE.md`, `AGENTS.md` §9, `docs/bgp-rfcs.md`, `crates/` |

Where a project's docs and code disagree, the feature file says so and
reports what the code does. RFC titles the projects do not cite were
written from memory and are worth a second look before anyone relies on
them.

## Legend

- **BIRD / FRR / GoBGP**: `yes` (implemented and usable), `partial` (part
  of the feature, or parsed but not acted on; the file says which part),
  `no`.
- **bgpfc**: `done`, `partial` and `todo` as in COMPLIANCE.md. `out of
  scope` means the feature is on AGENTS.md §9's out-of-scope list. `not
  planned` means it is mentioned nowhere as planned work (bgpfc is
  BGP-only, so every non-BGP protocol is `not planned`).

## Layout of a feature file

Each `<folder>/README.md` has the same sections: a short description,
**Standards** (RFCs and drafts), **Support at a glance**, then **BIRD**,
**FRR** and **GoBGP** (implementation notes, upstream source paths and a
config example in that project's syntax), **bgpfc**, and **Differences
that matter**. To add a feature, copy an existing file and keep the
sections.

## BGP sessions and transport

| Feature | BIRD | FRR | GoBGP | bgpfc | Key standards |
|---|---|---|---|---|---|
| [Core sessions](bgp-core-sessions/) | yes | yes | yes | partial | RFC 4271, 6286, 4486 |
| [Capability negotiation](bgp-capabilities/) | yes | yes | partial | done | RFC 5492, 9072 |
| [4-octet AS numbers](bgp-4-octet-asn/) | yes | yes | yes | done | RFC 6793, 5396 |
| [Extended messages](bgp-extended-messages/) | yes | yes | yes | done | RFC 8654 |
| [Revised UPDATE error handling and AS 0](bgp-error-handling/) | partial | yes | yes | done | RFC 7606, 7607, 4760 §7 |
| [NOTIFICATION subcodes and shutdown communication](bgp-notification-and-shutdown-communication/) | yes | yes | partial | done | RFC 4486, 6608, 9003 |
| [Send hold timer](bgp-send-hold-timer/) | yes | partial | no | done | RFC 9687 |
| [TCP MD5 signatures](bgp-tcp-md5/) | yes | yes | yes | out of scope | RFC 2385, 3562 |
| [TCP Authentication Option](bgp-tcp-ao/) | yes | no | yes | out of scope | RFC 5925, 5926 |
| [GTSM / TTL security](bgp-gtsm-ttl-security/) | yes | yes | yes | todo | RFC 5082, 7454 |
| [eBGP multihop and session source address](bgp-ebgp-multihop/) | yes | yes | yes | partial | RFC 4271 §5.1.3, §6.3 |
| [Dynamic neighbors (listen ranges)](bgp-dynamic-neighbors/) | yes | yes | yes | not planned | RFC 4271 §8.1.1 |
| [Peer groups and templates](bgp-peer-groups-and-templates/) | yes | yes | yes | not planned | none |
| [BGP unnumbered (interface peering)](bgp-unnumbered/) | yes | yes | yes | not planned | RFC 8950, 2545, 4861 |
| [Hostname and software version capabilities](bgp-fqdn-and-software-version-capabilities/) | partial | yes | yes | not planned | draft-walton-bgp-hostname-capability, draft-abraitis-bgp-version-capability |
| [Dynamic capability](bgp-dynamic-capability/) | no | yes | no | not planned | draft-ietf-idr-dynamic-cap |

## BGP address families and next hops

| Feature | BIRD | FRR | GoBGP | bgpfc | Key standards |
|---|---|---|---|---|---|
| [Multiprotocol BGP (AFI/SAFI)](bgp-multiprotocol/) | yes | yes | yes | done | RFC 4760, 5492, 7606 §7.11 |
| [IPv6 unicast over BGP](bgp-ipv6/) | yes | yes | yes | partial | RFC 2545, 4760, 4291 |
| [Extended next hop (IPv4 NLRI, IPv6 next hop)](bgp-extended-nexthop/) | yes | yes | yes | done | RFC 8950 (obsoletes 5549) |
| [Next hop handling](bgp-next-hop-handling/) | yes | yes | partial | partial | RFC 4271 §5.1.3, §6.3, §9.1.2; RFC 4760 §3; RFC 7947 |
| [BGP labeled unicast (BGP-LU)](bgp-labeled-unicast/) | yes | yes | partial | not planned | RFC 8277 (obsoletes 3107), 4798 |
| [BGP/MPLS IP VPNs (L3VPN, 6VPE, 6PE)](bgp-l3vpn/) | yes | yes | partial | out of scope | RFC 4364, 4659, 4798, 4360, 8277, 6368, 4684 |
| [VRF-lite and route leaking between VRFs](bgp-vrf-route-leaking/) | yes | yes | partial | not planned | RFC 4364 §4.3, 4360 |
| [EVPN (Ethernet VPN)](bgp-evpn/) | partial | yes | partial | out of scope | RFC 7432, 8365, 9135, 9136, 8584, 9572 |
| [BGP Flow Specification](bgp-flowspec/) | partial | partial | partial | not planned | RFC 8955, 8956, 9117 |
| [BGP Link-State (BGP-LS)](bgp-link-state/) | no | yes | partial | not planned | RFC 9552, 9085, 9086, 9514 |
| [BGP services over SRv6 (and SRv6 MUP SAFI)](bgp-srv6/) | no | yes | partial | not planned | RFC 9252, 8669, 8986; draft-ietf-bess-mup-safi |
| [SR Policy SAFI](bgp-sr-policy/) | no | no | partial | not planned | RFC 9830, 9256, 9012 |
| [BGP Tunnel Encapsulation attribute](bgp-tunnel-encapsulation/) | no | partial | partial | not planned | RFC 9012 (obsoletes 5512) |

## BGP route handling

| Feature | BIRD | FRR | GoBGP | bgpfc | Key standards |
|---|---|---|---|---|---|
| [Route refresh and soft reconfiguration](bgp-route-refresh/) | yes | yes | partial | partial | RFC 2918, RFC 7313, RFC 4271 §3 |
| [Outbound Route Filtering (ORF)](bgp-outbound-route-filtering/) | no | yes | no | not planned | RFC 5291, RFC 5292 |
| [BGP graceful restart](bgp-graceful-restart/) | yes | yes | yes | out of scope | RFC 4724, RFC 8538 |
| [Long-lived graceful restart (LLGR)](bgp-long-lived-graceful-restart/) | yes | yes | yes | not planned | RFC 9494 |
| [ADD-PATH](bgp-add-path/) | yes | yes | yes | out of scope | RFC 7911 |
| [BGP best path selection](bgp-best-path-selection/) | yes | yes | partial | partial | RFC 4271 §9.1, RFC 5004, RFC 4456 §9 |
| [BGP multipath (ECMP / weighted ECMP)](bgp-multipath-ecmp/) | yes | yes | partial | out of scope | RFC 4271 §9.1.2.2, draft-ietf-idr-link-bandwidth |
| [BGP route aggregation](bgp-aggregation/) | partial | yes | no | not planned | RFC 4271 §9.2.2.2, RFC 9774, RFC 6472 |
| [MRAI, update packing and update groups](bgp-mrai-and-update-groups/) | partial | yes | partial | partial | RFC 4271 §9.2.1.1, §10 |
| [Maximum prefix limits](bgp-prefix-limits/) | yes | yes | partial | partial | RFC 4271 §6.7, RFC 4486 §4, RFC 8538 |
| [Route flap damping](bgp-route-flap-damping/) | no | yes | no | not planned | RFC 2439, RFC 7196 |
| [Conditional advertisement](bgp-conditional-advertisement/) | no | yes | no | not planned | none (vendor feature) |
| [Default route origination](bgp-default-originate/) | partial | yes | partial | not planned | RFC 4271 §9.1.3 |
| [AIGP (Accumulated IGP Metric)](bgp-aigp/) | yes | yes | partial | not planned | RFC 7311 |
| [ACCEPT_OWN community](bgp-accept-own/) | no | yes | no | not planned | RFC 7611 |

## BGP topology, communities and policy

| Feature | BIRD | FRR | GoBGP | bgpfc | Key standards |
|---|---|---|---|---|---|
| [BGP route reflection](bgp-route-reflection/) | yes | yes | yes | out of scope | RFC 4456 |
| [BGP confederations](bgp-confederations/) | yes | yes | yes | out of scope | RFC 5065, 9774 |
| [BGP route server](bgp-route-server/) | yes | partial | yes | todo | RFC 7947, 7948 |
| [Local AS and AS_PATH overrides](bgp-local-as-and-as-path-overrides/) | partial | yes | partial | todo | RFC 7705, 6996, 7300 |
| [BGP roles and Only-to-Customer (OTC)](bgp-roles-and-otc/) | yes | yes | no | out of scope | RFC 9234 |
| [Default eBGP policy](bgp-default-ebgp-policy/) | yes | yes | no | done | RFC 8212 |
| [Communities and well-known communities](bgp-communities/) | yes | yes | yes | done | RFC 1997, 1998, 3765, 8642 |
| [Extended communities](bgp-extended-communities/) | partial | yes | yes | partial | RFC 4360, 5668, 5701, 7153 |
| [Large communities](bgp-large-communities/) | yes | yes | yes | done | RFC 8092, 8195 |
| [Graceful BGP session shutdown](bgp-graceful-shutdown/) | partial | yes | partial | partial | RFC 8326 |
| [BLACKHOLE community](bgp-blackhole-community/) | partial | partial | partial | not planned | RFC 7999 |
| [Routing policy language](policy-language/) | yes | yes | yes | done | RFC 4271 §9.1 (no RFC defines one) |
| [Prefix lists and prefix sets](policy-prefix-lists/) | yes | yes | yes | done | none (RFC 7454 practice) |
| [AS-path filtering](policy-as-path-filtering/) | yes | yes | yes | done | none (RFC 4271 §4.3, RFC 7454) |
| [Community matching and manipulation](policy-community-matching/) | yes | yes | yes | partial | RFC 1997, 4360, 8092, 8642 |

## RPKI, monitoring and management

| Feature | BIRD | FRR | GoBGP | bgpfc | Key standards |
|---|---|---|---|---|---|
| [RPKI route origin validation](rpki-origin-validation/) | yes | yes | yes | done | RFC 6811, 6483, 8481, 9319, 8097 |
| [RPKI-to-Router (RTR) client](rpki-rtr-client/) | yes | yes | partial | partial | RFC 8210, 6810, draft-ietf-sidrops-8210bis |
| [ASPA AS_PATH verification](aspa-path-verification/) | yes | yes | no | out of scope | draft-ietf-sidrops-aspa-verification, draft-ietf-sidrops-aspa-profile |
| [BGP Monitoring Protocol (BMP)](bmp/) | partial | yes | yes | not planned | RFC 7854, 8671, 9069, 9972 |
| [MRT dumps](mrt-dump/) | yes | yes | yes | not planned | RFC 6396, 8050 |
| [Bidirectional Forwarding Detection](bfd/) | yes | yes | partial | not planned | RFC 5880, 5881, 5882, 5883, 9384 |
| [Seamless BFD (S-BFD)](seamless-bfd/) | no | partial | no | not planned | RFC 7880, 7881 |
| [Operator CLI](mgmt-cli/) | yes | yes | yes | done | none |
| [Management API and embedding](mgmt-api-and-embedding/) | partial | partial | yes | partial | RFC 7950, 6241, 8040 |
| [SNMP (MIBs and traps)](mgmt-snmp/) | no | yes | no | not planned | RFC 2741, 4273, 4382, 1850 |
| [Metrics, logging and debug tracing](mgmt-metrics-and-logging/) | partial | partial | yes | partial | RFC 5424, 3164 |
| [Configuration reload](mgmt-config-reload/) | yes | yes | partial | done | RFC 2918, 7313, 4271 §3 |
| [Process supervision and privileges](mgmt-process-supervision-and-privileges/) | yes | yes | partial | done | none |
| [Testing and diagnostic tools](testing-and-diagnostic-tools/) | partial | yes | yes | partial | RFC 6396 |

## Forwarding, tables and other protocols

| Feature | BIRD | FRR | GoBGP | bgpfc | Key standards |
|---|---|---|---|---|---|
| [Kernel FIB synchronisation](kernel-fib-sync/) | yes | yes | partial | done | RFC 4271 §3.2/§9.1.2, RFC 3549 |
| [Static routes](static-routes/) | yes | yes | partial | not planned | no RFC; RFC 5880/5881 for BFD |
| [Connected and interface routes](connected-and-interface-routes/) | yes | yes | partial | not planned | implementation feature |
| [Routing tables and redistribution](routing-tables-and-redistribution/) | yes | yes | partial | not planned | RFC 4271 §3.2, §9.4 |
| [VRF](vrf/) | yes | yes | partial | not planned | RFC 4364, 4659 |
| [MPLS forwarding and label management](mpls-forwarding/) | yes (experimental) | yes | partial | not planned | RFC 3031, 3032, 8277 |
| [LDP and pseudowires](ldp-and-pseudowires/) | no | yes | no | not planned | RFC 5036, 5561, 7552, 4447/8077, 4762 |
| [Segment routing and traffic engineering](segment-routing-and-te/) | no | yes | partial | not planned | RFC 8402, 8660, 8986, 9256, 5440, 8231, 8281 |
| [Nexthop groups](nexthop-groups/) | no | yes | no | not planned | implementation feature |
| [Policy-based routing](policy-based-routing/) | partial | yes | no | not planned | RFC 8955/8956, 8043 |
| [Bridge FDB and EVPN-VXLAN MAC handling](bridge-and-fdb/) | partial | yes | no | not planned | RFC 7432, 8365, 7348 |
| [IPv6 Router Advertisements](ipv6-router-advertisements/) | yes | yes | no | not planned | RFC 4861, 4191, 8106 |
| [VRRP](vrrp/) | no | yes | no | not planned | RFC 5798, 3768 |
| [NHRP and DMVPN](nhrp-dmvpn/) | no | yes | no | not planned | RFC 2332 |
| [Multicast routing (PIM, IGMP/MLD, MSDP)](multicast-routing/) | no | yes | no | not planned | RFC 7761, 4607, 3376, 3810, 3618, 5059 |
| [VNC and RFAPI](vnc-rfapi/) | no | yes | no | not planned | RFC 4364, 5512/9012, 7432 |

## Interior gateway protocols

| Feature | BIRD | FRR | GoBGP | bgpfc | Key standards |
|---|---|---|---|---|---|
| [OSPFv2](ospfv2/) | yes | yes | no | not planned | RFC 2328, 3101, 5250, 3623, 5709, 7474, 6549, 6987, 7770, 4576/4577, 3630, 7684, 8665 |
| [OSPFv3](ospfv3/) | yes | yes | no | not planned | RFC 5340, 5838, 7166, 5187, 3101 |
| [IS-IS](isis/) | no | yes | no | not planned | ISO 10589, RFC 1195, 5305, 5308, 5120, 5304, 5310, 7602, 8667, 9352, 9350 |
| [OpenFabric](openfabric/) | no | yes | no | not planned | draft-white-openfabric-06 |
| [RIP (RIPv1/RIPv2)](rip/) | yes | yes | no | not planned | RFC 1058, 2453, 2082, 4822, 2091 |
| [RIPng](ripng/) | yes | yes | no | not planned | RFC 2080 |
| [Babel](babel/) | yes | partial | no | not planned | RFC 8966, 8967, 9079, 9229 |
| [EIGRP](eigrp/) | no | partial | no | not planned | RFC 7868 |

## Totals

97 features. Support counts per project:

| Project | yes | partial | no |
|---|---|---|---|
| BIRD 3.4 | 59 | 17 | 21 |
| FRR 10.9-dev | 85 | 10 | 2 |
| GoBGP 4.11 | 35 | 33 | 29 |

bgpfc: 19 done, 15 partial, 3 todo, 11 out of scope, 49 not planned.
