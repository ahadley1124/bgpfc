# Resources

RFCs relevant to bgpfc, grouped by when we need them. The titles were checked
against the RFC Editor index. Offline copies of some RFCs are in
[`resources/`](resources/). [`docs/bgp-rfcs.md`](docs/bgp-rfcs.md) is the
wider list of BGP RFCs, with how far bgpfc implements each.

## v1: core protocol

- [RFC 4271 - A Border Gateway Protocol 4 (BGP-4)](https://datatracker.ietf.org/doc/html/rfc4271)
- [RFC 4486 - Subcodes for BGP Cease Notification Message](https://datatracker.ietf.org/doc/html/rfc4486)
- [RFC 6608 - Subcodes for BGP Finite State Machine Error](https://datatracker.ietf.org/doc/html/rfc6608)
- [RFC 7607 - Codification of AS 0 Processing](https://datatracker.ietf.org/doc/html/rfc7607)
- [RFC 9003 - Extended BGP Administrative Shutdown Communication](https://datatracker.ietf.org/doc/html/rfc9003)
- [RFC 9072 - Extended Optional Parameters Length for BGP OPEN Message](https://datatracker.ietf.org/doc/html/rfc9072)
- [RFC 9687 - Border Gateway Protocol 4 (BGP-4) Send Hold Timer](https://datatracker.ietf.org/doc/html/rfc9687)
- [RFC 9774 - Deprecation of AS_SET and AS_CONFED_SET in BGP](https://datatracker.ietf.org/doc/html/rfc9774)

## v1: capabilities, address families, robustness

- [RFC 5492 - Capabilities Advertisement with BGP-4](https://datatracker.ietf.org/doc/html/rfc5492)
- [RFC 6793 - BGP Support for Four-Octet Autonomous System (AS) Number Space](https://datatracker.ietf.org/doc/html/rfc6793)
- [RFC 4760 - Multiprotocol Extensions for BGP-4](https://datatracker.ietf.org/doc/html/rfc4760)
- [RFC 2545 - Use of BGP-4 Multiprotocol Extensions for IPv6 Inter-Domain Routing](https://datatracker.ietf.org/doc/html/rfc2545)
- [RFC 8950 - Advertising IPv4 Network Layer Reachability Information (NLRI) with an IPv6 Next Hop](https://datatracker.ietf.org/doc/html/rfc8950)
- [RFC 2918 - Route Refresh Capability for BGP-4](https://datatracker.ietf.org/doc/html/rfc2918)
- [RFC 7606 - Revised Error Handling for BGP UPDATE Messages](https://datatracker.ietf.org/doc/html/rfc7606)
- [RFC 8654 - Extended Message Support for BGP](https://datatracker.ietf.org/doc/html/rfc8654)

## v1: communities

- [RFC 1997 - BGP Communities Attribute](https://datatracker.ietf.org/doc/html/rfc1997)
- [RFC 4360 - BGP Extended Communities Attribute](https://datatracker.ietf.org/doc/html/rfc4360)
- [RFC 8092 - BGP Large Communities Attribute](https://datatracker.ietf.org/doc/html/rfc8092)

## v1: operations and hardening

- [RFC 5082 - The Generalized TTL Security Mechanism (GTSM)](https://datatracker.ietf.org/doc/html/rfc5082)
- [RFC 6286 - Autonomous-System-Wide Unique BGP Identifier for BGP-4](https://datatracker.ietf.org/doc/html/rfc6286)
- [RFC 8212 - Default External BGP (EBGP) Route Propagation Behavior without Policies](https://datatracker.ietf.org/doc/html/rfc8212)
- [RFC 8326 - Graceful BGP Session Shutdown](https://datatracker.ietf.org/doc/html/rfc8326)
- [RFC 8642 - Policy Behavior for Well-Known BGP Communities](https://datatracker.ietf.org/doc/html/rfc8642)

## Since v1: routing security

- [RFC 9234 - Route Leak Prevention and Detection Using Roles in UPDATE and OPEN Messages](https://datatracker.ietf.org/doc/html/rfc9234)
- [RFC 6811 - BGP Prefix Origin Validation](https://datatracker.ietf.org/doc/html/rfc6811)
- [RFC 8481 - Clarifications to BGP Origin Validation Based on RPKI](https://datatracker.ietf.org/doc/html/rfc8481)
- [RFC 8893 - Resource Public Key Infrastructure (RPKI) Origin Validation for BGP Export](https://datatracker.ietf.org/doc/html/rfc8893)
- [RFC 9319 - The Use of maxLength in the Resource Public Key Infrastructure (RPKI)](https://datatracker.ietf.org/doc/html/rfc9319)
- [RFC 9324 - Policy Based on the Resource Public Key Infrastructure (RPKI) without Route Refresh](https://datatracker.ietf.org/doc/html/rfc9324)
- [RFC 10102 - Guidance to Avoid Carrying Resource Public Key Infrastructure (RPKI) Validation States in BGP Path Attributes](https://datatracker.ietf.org/doc/html/rfc10102)
- [draft-ietf-sidrops-aspa-verification-29 - BGP AS_PATH Verification Based on ASPA Objects](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-verification-29)
- [draft-ietf-sidrops-8210bis-32 - The RPKI to Router Protocol, Version 2](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-8210bis-32)
- [draft-ietf-sidrops-aspa-profile-24 - A Profile for ASPA](https://datatracker.ietf.org/doc/html/draft-ietf-sidrops-aspa-profile-24)
- [RFC 8210 - The Resource Public Key Infrastructure (RPKI) to Router Protocol, Version 1](https://datatracker.ietf.org/doc/html/rfc8210)

## Since v1 and later: features

- [RFC 4724 - Graceful Restart Mechanism for BGP](https://datatracker.ietf.org/doc/html/rfc4724)
- [RFC 9494 - Long-Lived Graceful Restart for BGP](https://datatracker.ietf.org/doc/html/rfc9494)
- [RFC 7313 - Enhanced Route Refresh Capability for BGP-4](https://datatracker.ietf.org/doc/html/rfc7313)
- [RFC 8955 - Dissemination of Flow Specification Rules](https://datatracker.ietf.org/doc/html/rfc8955)
- [RFC 8956 - Dissemination of Flow Specification Rules for IPv6](https://datatracker.ietf.org/doc/html/rfc8956)
- [RFC 9117 - Revised Validation Procedure for BGP Flow Specifications](https://datatracker.ietf.org/doc/html/rfc9117)
- [RFC 10085 - BGP Flow Specification Redirect-to-IP Action](https://datatracker.ietf.org/doc/html/rfc10085)
- [RFC 8277 - Using BGP to Bind MPLS Labels to Address Prefixes](https://datatracker.ietf.org/doc/html/rfc8277)
- [RFC 4798 - Connecting IPv6 Islands over IPv4 MPLS Using IPv6 Provider Edge Routers (6PE)](https://datatracker.ietf.org/doc/html/rfc4798)
- [RFC 4364 - BGP/MPLS IP Virtual Private Networks (VPNs)](https://datatracker.ietf.org/doc/html/rfc4364)
- [RFC 4659 - BGP-MPLS IP VPN Extension for IPv6 VPN](https://datatracker.ietf.org/doc/html/rfc4659)
- [RFC 9252 - BGP Overlay Services Based on Segment Routing over IPv6 (SRv6)](https://datatracker.ietf.org/doc/html/rfc9252)
- [RFC 4684 - Constrained Route Distribution for BGP/MPLS IP VPNs](https://datatracker.ietf.org/doc/html/rfc4684)
- [RFC 7432 - BGP MPLS-Based Ethernet VPN](https://datatracker.ietf.org/doc/html/rfc7432)
- [RFC 9136 - IP Prefix Advertisement in EVPN](https://datatracker.ietf.org/doc/html/rfc9136)
- [RFC 9830 - Advertising Segment Routing Policies in BGP](https://datatracker.ietf.org/doc/html/rfc9830)
- [RFC 9012 - The BGP Tunnel Encapsulation Attribute](https://datatracker.ietf.org/doc/html/rfc9012)
- [RFC 8669 - Segment Routing Prefix Segment Identifier Extensions for BGP](https://datatracker.ietf.org/doc/html/rfc8669)
- [RFC 9552 - Distribution of Link-State and Traffic Engineering Information Using BGP](https://datatracker.ietf.org/doc/html/rfc9552)
- [RFC 2439 - BGP Route Flap Damping](https://datatracker.ietf.org/doc/html/rfc2439)
- [RFC 7196 - Making Route Flap Damping Usable](https://datatracker.ietf.org/doc/html/rfc7196)
- [RFC 5291 - Outbound Route Filtering Capability for BGP-4](https://datatracker.ietf.org/doc/html/rfc5291)
- [RFC 5292 - Address-Prefix-Based Outbound Route Filter for BGP-4](https://datatracker.ietf.org/doc/html/rfc5292)
- [RFC 7911 - Advertisement of Multiple Paths in BGP](https://datatracker.ietf.org/doc/html/rfc7911)
- [RFC 4456 - BGP Route Reflection: An Alternative to Full Mesh Internal BGP (IBGP)](https://datatracker.ietf.org/doc/html/rfc4456) (obsoletes RFC 2796)
- [RFC 5065 - Autonomous System Confederations for BGP](https://datatracker.ietf.org/doc/html/rfc5065)
- [RFC 7705 - Autonomous System Migration Mechanisms and Their Effects on the BGP AS_PATH Attribute](https://datatracker.ietf.org/doc/html/rfc7705)
- [RFC 7947 - Internet Exchange BGP Route Server](https://datatracker.ietf.org/doc/html/rfc7947)
- [RFC 10093 - BGP Next Hop-Dependent Characteristics Attribute](https://datatracker.ietf.org/doc/html/rfc10093)
- [RFC 4364 - BGP/MPLS IP Virtual Private Networks (VPNs)](https://datatracker.ietf.org/doc/html/rfc4364)

## The IGP daemon

- [RFC 2328 - OSPF Version 2](https://datatracker.ietf.org/doc/html/rfc2328)
- [RFC 5340 - OSPF for IPv6](https://datatracker.ietf.org/doc/html/rfc5340)
- [RFC 3101 - The OSPF Not-So-Stubby Area (NSSA) Option](https://datatracker.ietf.org/doc/html/rfc3101)
- [RFC 5838 - Support of Address Families in OSPFv3](https://datatracker.ietf.org/doc/html/rfc5838)
- [RFC 5709 - OSPFv2 HMAC-SHA Cryptographic Authentication](https://datatracker.ietf.org/doc/html/rfc5709)
- [RFC 7166 - Supporting Authentication Trailer for OSPFv3](https://datatracker.ietf.org/doc/html/rfc7166)
- [RFC 5250 - The OSPF Opaque LSA Option](https://datatracker.ietf.org/doc/html/rfc5250)
- [RFC 3509 - Alternative Implementations of OSPF Area Border Routers](https://datatracker.ietf.org/doc/html/rfc3509)
- [RFC 6987 - OSPF Stub Router Advertisement](https://datatracker.ietf.org/doc/html/rfc6987)
- [RFC 8405 - Shortest Path First (SPF) Back-Off Delay Algorithm for Link-State IGPs](https://datatracker.ietf.org/doc/html/rfc8405)
- [RFC 7474 - Security Extension for OSPFv2 When Using Manual Key Management](https://datatracker.ietf.org/doc/html/rfc7474)
- [RFC 1058 - Routing Information Protocol](https://datatracker.ietf.org/doc/html/rfc1058)
- [RFC 2453 - RIP Version 2](https://datatracker.ietf.org/doc/html/rfc2453)
- [RFC 2080 - RIPng for IPv6](https://datatracker.ietf.org/doc/html/rfc2080)
- [RFC 2091 - Triggered Extensions to RIP to Support Demand Circuits](https://datatracker.ietf.org/doc/html/rfc2091)
- [RFC 4822 - RIPv2 Cryptographic Authentication](https://datatracker.ietf.org/doc/html/rfc4822)
- [RFC 4861 - Neighbor Discovery for IP version 6 (IPv6)](https://datatracker.ietf.org/doc/html/rfc4861)
- [RFC 4191 - Default Router Preferences and More-Specific Routes](https://datatracker.ietf.org/doc/html/rfc4191)
- [RFC 8106 - IPv6 Router Advertisement Options for DNS Configuration](https://datatracker.ietf.org/doc/html/rfc8106)
- [RFC 9762 - Using Router Advertisements to Signal the Availability of DHCPv6 Prefix Delegation to Clients](https://datatracker.ietf.org/doc/html/rfc9762)
- [RFC 1142 - OSI IS-IS Intra-domain Routing Protocol](https://datatracker.ietf.org/doc/html/rfc1142), the text of ISO 10589
- [RFC 1195 - Use of OSI IS-IS for Routing in TCP/IP and Dual Environments](https://datatracker.ietf.org/doc/html/rfc1195)
- [RFC 3719 - Recommendations for Interoperable Networks using IS-IS](https://datatracker.ietf.org/doc/html/rfc3719)
- [RFC 3277 - IS-IS Transient Blackhole Avoidance](https://datatracker.ietf.org/doc/html/rfc3277)
- [RFC 5120 - M-ISIS: Multi Topology Routing in IS-ISs](https://datatracker.ietf.org/doc/html/rfc5120)
- [RFC 5130 - A Policy Control Mechanism in IS-IS Using Administrative Tags](https://datatracker.ietf.org/doc/html/rfc5130)
- [RFC 5301 - Dynamic Hostname Exchange Mechanism for IS-IS](https://datatracker.ietf.org/doc/html/rfc5301)
- [RFC 5302 - Domain-Wide Prefix Distribution with Two-Level IS-IS](https://datatracker.ietf.org/doc/html/rfc5302)
- [RFC 5303 - Three-Way Handshake for IS-IS Point-to-Point Adjacencies](https://datatracker.ietf.org/doc/html/rfc5303)
- [RFC 5304 - IS-IS Cryptographic Authentication](https://datatracker.ietf.org/doc/html/rfc5304)
- [RFC 5305 - IS-IS Extensions for Traffic Engineering](https://datatracker.ietf.org/doc/html/rfc5305)
- [RFC 5308 - Routing IPv6 with IS-IS](https://datatracker.ietf.org/doc/html/rfc5308)
- [RFC 5309 - Point-to-Point Operation over LAN in Link State Routing Protocols](https://datatracker.ietf.org/doc/html/rfc5309)
- [RFC 5310 - IS-IS Generic Cryptographic Authentication](https://datatracker.ietf.org/doc/html/rfc5310)
- [RFC 7775 - IS-IS Route Preference for Extended IP and IPv6 Reachability](https://datatracker.ietf.org/doc/html/rfc7775)
- [RFC 6232 - Purge Originator Identification TLV for IS-IS](https://datatracker.ietf.org/doc/html/rfc6232)
- [RFC 6233 - IS-IS Registry Extension for Purges](https://datatracker.ietf.org/doc/html/rfc6233)
- [RFC 8966 - The Babel Routing Protocol](https://datatracker.ietf.org/doc/html/rfc8966)
- [RFC 8967 - MAC Authentication for the Babel Routing Protocol](https://datatracker.ietf.org/doc/html/rfc8967)
- [RFC 9229 - IPv4 Routes with an IPv6 Next Hop in the Babel Routing Protocol](https://datatracker.ietf.org/doc/html/rfc9229)
- [RFC 9616 - Delay-Based Metric Extension for the Babel Routing Protocol](https://datatracker.ietf.org/doc/html/rfc9616)

## Sessions: authentication and failure detection

- [RFC 2385 - Protection of BGP Sessions via the TCP MD5 Signature Option](https://datatracker.ietf.org/doc/html/rfc2385)
- [RFC 5925 - The TCP Authentication Option](https://datatracker.ietf.org/doc/html/rfc5925)
- [RFC 5926 - Cryptographic Algorithms for the TCP Authentication Option (TCP-AO)](https://datatracker.ietf.org/doc/html/rfc5926)
- [RFC 5880 - Bidirectional Forwarding Detection (BFD)](https://datatracker.ietf.org/doc/html/rfc5880)
- [RFC 5881 - Bidirectional Forwarding Detection (BFD) for IPv4 and IPv6 (Single Hop)](https://datatracker.ietf.org/doc/html/rfc5881)
- [RFC 5882 - Generic Application of Bidirectional Forwarding Detection (BFD)](https://datatracker.ietf.org/doc/html/rfc5882)
- [RFC 5883 - Bidirectional Forwarding Detection (BFD) for Multihop Paths](https://datatracker.ietf.org/doc/html/rfc5883)

## RPKI infrastructure (background for an RTR client)

- [RFC 6480 - An Infrastructure to Support Secure Internet Routing](https://datatracker.ietf.org/doc/html/rfc6480)
- [RFC 6481 - A Profile for Resource Certificate Repository Structure](https://datatracker.ietf.org/doc/html/rfc6481)
- [RFC 6483 - Validation of Route Origination Using the Resource Certificate PKI and ROAs](https://datatracker.ietf.org/doc/html/rfc6483)
- [RFC 6484 - Certificate Policy (CP) for the Resource Public Key Infrastructure (RPKI)](https://datatracker.ietf.org/doc/html/rfc6484)
- [RFC 7935 - The Profile for Algorithms and Key Sizes for Use in the RPKI](https://datatracker.ietf.org/doc/html/rfc7935) (obsoletes RFC 6485)
- [RFC 6487 - A Profile for X.509 PKIX Resource Certificates](https://datatracker.ietf.org/doc/html/rfc6487)
- [RFC 6488 - Signed Object Template for the Resource Public Key Infrastructure (RPKI)](https://datatracker.ietf.org/doc/html/rfc6488)
- [RFC 6489 - Certification Authority (CA) Key Rollover in the RPKI](https://datatracker.ietf.org/doc/html/rfc6489)
- [RFC 7730 - Resource Public Key Infrastructure (RPKI) Trust Anchor Locator](https://datatracker.ietf.org/doc/html/rfc7730) (obsoletes RFC 6490)
- [RFC 6491 - Resource Public Key Infrastructure (RPKI) Objects Issued by IANA](https://datatracker.ietf.org/doc/html/rfc6491)
- [RFC 6492 - A Protocol for Provisioning Resource Certificates](https://datatracker.ietf.org/doc/html/rfc6492)
- [RFC 8182 - The RPKI Repository Delta Protocol (RRDP)](https://datatracker.ietf.org/doc/html/rfc8182)
- [RFC 8205 - BGPsec Protocol Specification](https://datatracker.ietf.org/doc/html/rfc8205)
- [RFC 8608 - BGPsec Algorithms, Key Formats, and Signature Formats](https://datatracker.ietf.org/doc/html/rfc8608) (obsoletes RFC 8208)
- [RFC 6979 - Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA)](https://datatracker.ietf.org/doc/html/rfc6979)
- [RFC 8209 - A Profile for BGPsec Router Certificates, CRLs, and Certification Requests](https://datatracker.ietf.org/doc/html/rfc8209)
- [RFC 8360 - Resource Public Key Infrastructure (RPKI) Validation Reconsidered](https://datatracker.ietf.org/doc/html/rfc8360)
- [RFC 9286 - Manifests for the Resource Public Key Infrastructure (RPKI)](https://datatracker.ietf.org/doc/html/rfc9286)
- [RFC 9582 - A Profile for Route Origin Authorizations (ROAs)](https://datatracker.ietf.org/doc/html/rfc9582)

## Monitoring

- [RFC 6396 - Multi-Threaded Routing Toolkit (MRT) Routing Information Export Format](https://datatracker.ietf.org/doc/html/rfc6396)
- [RFC 8050 - Multi-Threaded Routing Toolkit (MRT) Routing Information Export Format with BGP Additional Path Extensions](https://datatracker.ietf.org/doc/html/rfc8050)
- [RFC 7854 - BGP Monitoring Protocol (BMP)](https://datatracker.ietf.org/doc/html/rfc7854)
- [RFC 8671 - Support for Adj-RIB-Out in the BGP Monitoring Protocol (BMP)](https://datatracker.ietf.org/doc/html/rfc8671)
- [RFC 9069 - Support for Local RIB in the BGP Monitoring Protocol (BMP)](https://datatracker.ietf.org/doc/html/rfc9069)
- [RFC 9736 - The BGP Monitoring Protocol (BMP) Peer Up Message Namespace](https://datatracker.ietf.org/doc/html/rfc9736)

## Linux kernel interfaces (for `bgpfc-sys` / `bgpfc-fib`)

- [netlink(7)](https://man7.org/linux/man-pages/man7/netlink.7.html), [rtnetlink(7)](https://man7.org/linux/man-pages/man7/rtnetlink.7.html)
- [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html), [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
- `include/uapi/linux/rtnetlink.h`, `include/uapi/linux/netlink.h` in the kernel source tree
