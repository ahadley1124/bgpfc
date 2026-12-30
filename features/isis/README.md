# IS-IS

IS-IS is a link-state IGP from the OSI world, carried directly over the data
link layer and extended with TLVs for IPv4 and IPv6. It splits a domain into
level-1 areas and a level-2 backbone. Service providers use it as their core
IGP because it is address-family neutral and extends easily (TE, Segment
Routing, SRv6, Flex-Algo).

## Standards

| Document | Title | Notes |
|---|---|---|
| ISO/IEC 10589 | IS-IS intra-domain routeing protocol | base protocol; FRR |
| RFC 1195 | Use of OSI IS-IS for Routing in TCP/IP and Dual Environments | FRR |
| RFC 5305 | IS-IS Extensions for Traffic Engineering (wide metrics) | FRR (`metric-style wide`, default) |
| RFC 5308 | Routing IPv6 with IS-IS | FRR |
| RFC 7775 | IS-IS Route Preference for Extended IP and IPv6 Reachability | updates RFC 5308 |
| RFC 5120 | M-ISIS: Multi Topology Routing in IS-IS | FRR implements (`topology ipv6-unicast`, `isisd/isis_mt.c`) but does not cite the RFC number |
| RFC 5304 | IS-IS Cryptographic Authentication (HMAC-MD5) | FRR |
| RFC 5310 | IS-IS Generic Cryptographic Authentication | FRR, key chains, `strict-rfc5310` |
| RFC 7602 | IS-IS Extended Sequence Number TLV | FRR |
| RFC 6232 | Purge Originator Identification TLV | FRR |
| RFC 3277 | IS-IS Transient Blackhole Avoidance | FRR (overload on startup, high metrics) |
| RFC 5302, RFC 5303 | Domain-wide prefix distribution; three-way handshake | FRR |
| RFC 5307, RFC 8570, RFC 7810 | GMPLS and TE metric extensions | FRR |
| RFC 8667 | IS-IS Extensions for Segment Routing | FRR, marked experimental |
| RFC 9352 | IS-IS Extensions to Support SRv6 | FRR |
| RFC 9350 | IGP Flexible Algorithm | FRR |
| RFC 8950 | IPv4 NLRI with an IPv6 next hop | FRR (`isis ipv4-over-ipv6-nexthop`) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no IS-IS protocol in docs or source |
| FRR 10.9-dev | yes | `isisd` |
| GoBGP 4.11 | no | BGP only; can take IS-IS routes from FRR's zebra |
| bgpfc | partial | `bgpfc-igpd`: both levels, wide metrics, two topologies, HMAC-SHA; no graceful restart, segment routing or traffic engineering |

## BIRD

No IS-IS. `bird doc/bird.sgml` has no IS-IS chapter, `bird proto/` has no
IS-IS directory, and a case-insensitive search for "isis"/"is-is" across the
3.4.0 tree finds nothing.

## FRR

`isisd`, configured with `router isis WORD [vrf NAME]` and `ip router isis
WORD` / `ipv6 router isis WORD` on interfaces. The docs say isisd does not
support several IS-IS processes (one per VRF).

- Levels: `is-type level-1|level-1-2|level-2-only`, per-interface
  `isis circuit-type`, attached-bit handling, `metric-style
  narrow|transition|wide` (wide is the default).
- Multi-topology: `topology ipv6-unicast` and other MT IDs.
- Authentication: `isis password`, `area-password`, `domain-password` as
  clear text, HMAC-MD5 (RFC 5304), or key chains (RFC 5310, HMAC-SHA-256
  built in, other SHA variants with OpenSSL). SNP authentication and RFC 7602
  extended sequence numbers against replay.
- No graceful restart: no RFC 5306/8706 restart TLV in the code or docs.
- TE (`mpls-te on`), Segment Routing (MPLS, experimental), SRv6, Flex-Algo,
  LFA / remote LFA / TI-LFA, LDP-IGP sync (`mpls ldp-sync`).
- BFD per interface (`isis bfd [profile]`), overload bit, purge originator.

Sources: `frr doc/user/isisd.rst`, `frr isisd/isis_tlvs.c`,
`frr isisd/isis_mt.c`, `frr isisd/isis_sr.c`, `frr isisd/isis_srv6.c`.

```frr
key chain isis
 key 1
  key-string a-secret
  cryptographic-algorithm hmac-sha-256
!
interface eth0
 ip router isis CORE
 ipv6 router isis CORE
 isis network point-to-point
 isis password key-chain isis
 isis bfd
!
router isis CORE
 net 49.0001.0000.0000.0001.00
 is-type level-2-only
 metric-style wide
 topology ipv6-unicast
 area-password key-chain isis authenticate snp validate
!
```

## GoBGP

No IS-IS. The zebra integration accepts `isis` as a route type to redistribute
into BGP, and BGP-LS NLRI can describe IS-IS nodes (`isis-area-id` in the CLI),
but GoBGP does not run the IGP. Sources: `gobgp docs/sources/zebra.md`,
`gobgp pkg/zebra/zapi.go`, `gobgp docs/sources/bgp-ls.md`.

```toml
[zebra]
    [zebra.config]
        enabled = true
        url = "unix:/var/run/frr/zserv.api"
        redistribute-route-type-list = ["isis"]
        version = 6
```

## bgpfc

Partial. `isis { ... }` in `bgpfc-igpd` ([`docs/igp.md`](../../docs/igp.md)), a daemon
beside bgpfcd; the protocol is in `crates/bgpfc-isis`. IPv4 and IPv6 in one topology or two,
levels 1 and 2 with leaking, LANs and links of two with the three-way handshake, wide
metrics, host names, HMAC-SHA and HMAC-MD5, purges that say who made them, equal-cost paths,
routes from the kernel, and costs by the speed of a link. What it does not know of an LSP,
such as segment routing, is passed on.

## Differences that matter

- Only FRR implements IS-IS; operators who need it with BIRD run FRR
  alongside.
- FRR has no IS-IS graceful restart, unlike its OSPF daemons.
- HMAC-SHA variants other than SHA-256 need FRR built with OpenSSL.
