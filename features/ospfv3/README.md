# OSPFv3

OSPF version 3 is OSPF rebuilt for IPv6: it runs over link-local addresses,
moves addressing out of the router and network LSAs into separate prefix LSAs,
and drops the in-packet authentication of OSPFv2. Operators use it as the IPv6
IGP, and with the RFC 5838 address-family extension it can also carry IPv4.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5340 | OSPF for IPv6 | base protocol; BIRD and FRR |
| RFC 2740 | OSPF for IPv6 (obsoleted by 5340) | still cited in FRR `ospf6d` |
| RFC 5838 | Support of Address Families in OSPFv3 | BIRD only (`rfc5838`, IPv4 channel) |
| RFC 7166 | Supporting Authentication Trailer for OSPFv3 | BIRD and FRR |
| RFC 4552 | Authentication/Confidentiality for OSPFv3 (IPsec) | not cited by either project |
| RFC 5187 | OSPFv3 Graceful Restart | BIRD and FRR |
| RFC 3623 | Graceful OSPF Restart | procedures reused by FRR `ospf6d` |
| RFC 3101 | The OSPF NSSA Option | NSSA in both |
| RFC 6987 | OSPF Stub Router Advertisement | BIRD (clears the R-bit) |
| RFC 8362 | OSPFv3 Link State Advertisement (LSA) Extensibility | not cited by either project |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol ospf v3`; IPv6, or IPv4 via RFC 5838 |
| FRR 10.9-dev | yes | `ospf6d`; IPv6 only, no virtual links |
| GoBGP 4.11 | no | BGP only; can take OSPFv3 routes from FRR's zebra |
| bgpfc | partial | `bgpfc-igpd`: IPv6, and IPv4 (RFC 5838); authentication trailer; no virtual links or graceful restart |

## BIRD

Same protocol code as OSPFv2, selected with `protocol ospf v3`. It needs one
IPv6 channel, or one IPv4 channel for an RFC 5838 IPv4 instance; dual-stack
therefore means two protocol instances. `rfc5838` is on by default and
restricts the usable instance IDs.

- Areas (stub, NSSA, totally stubby), virtual links, NBMA/PtMP neighbours
  (link-local addresses recommended).
- Authentication trailer (RFC 7166): `authentication cryptographic`,
  default algorithm HMAC-SHA-256; `simple` is not available in v3.
- Graceful restart (RFC 5187) with the same `graceful restart` switch as v2,
  default `aware`.
- `instance id` per protocol or interface, `stub router` (R-bit), `ecmp`,
  `bfd`, `link lsa suppression`, VRF through the common `vrf` option.
- No TE, SR or extended LSAs.

Sources: `bird doc/bird.sgml` (§ "OSPF"), `bird proto/ospf/ospf.c`,
`bird proto/ospf/hello.c` (RFC 7166 trailer flag).

```bird
protocol ospf v3 ospf6 {
	ipv6 { import all; export none; };
	area 0 {
		interface "eth0" {
			authentication cryptographic;
			password "s3cret" { id 1; algorithm hmac sha256; };
		};
	};
}

protocol ospf v3 ospf6_v4 {
	ipv4 { import all; export none; };
	area 0 { interface "eth0"; };
}
```

## FRR

`ospf6d`, `router ospf6 [vrf NAME]`; interfaces join an area with
`ipv6 ospf6 area`. It carries IPv6 unicast only (no RFC 5838 address
families) and has no virtual-link support (no command or code for it).

- Areas: `stub [no-summary]`, `nssa [no-summary]
  [default-information-originate]`, `range`, `nssa range`; ASBR external
  summarisation.
- Authentication trailer (RFC 7166) with
  `ipv6 ospf6 authentication key-id N hash-algo ... key ...` or
  `ipv6 ospf6 authentication keychain NAME`. MD5 and HMAC-SHA-256 are built
  in; HMAC-SHA-1/384/512 need OpenSSL. IPsec is discussed but not
  implemented.
- Graceful restart (RFC 5187) restarting and helper roles, as in `ospfd`.
- `ipv6 ospf6 bfd [profile]`, `ipv6 ospf6 instance-id`, `stub-router
  administrative`, point-to-multipoint.

Sources: `frr doc/user/ospf6d.rst`, `frr ospf6d/ospf6_auth_trailer.c`,
`frr ospf6d/ospf6_gr.c`, `frr ospf6d/ospf6_bfd.c`.

```frr
key chain ospf6-keys
 key 1
  key-string s3cret
  cryptographic-algorithm hmac-sha-256
!
interface eth0
 ipv6 ospf6 area 0.0.0.0
 ipv6 ospf6 authentication keychain ospf6-keys
 ipv6 ospf6 bfd
!
router ospf6
 ospf6 router-id 192.0.2.1
 area 0.0.0.1 nssa
 graceful-restart grace-period 120
 redistribute static
!
```

## GoBGP

No OSPFv3. The zebra integration accepts `ospf3` as a route type to
redistribute into BGP. Sources: `gobgp docs/sources/zebra.md`,
`gobgp pkg/zebra/zapi.go`.

```toml
[zebra]
    [zebra.config]
        enabled = true
        url = "unix:/var/run/frr/zserv.api"
        redistribute-route-type-list = ["ospf3"]
        version = 6
```

## bgpfc

Partial. `ospf v3 { ... }` in `bgpfc-igpd` ([`docs/igp.md`](../../docs/igp.md)), with all that
version 2 has there. `family ipv4` in a second block routes for IPv4 (RFC 5838). `key`
adds the Authentication Trailer (RFC 7166), with HMAC-SHA-256 unless told otherwise.

## Differences that matter

- IPv4 over OSPFv3 (RFC 5838) works only in BIRD; FRR needs `ospfd` for IPv4.
- FRR `ospf6d` has no virtual links; BIRD supports them in v3 for IPv6
  unicast instances only (RFC 5838 §2.8, `bird proto/ospf/config.Y`).
- Default trailer algorithm: HMAC-SHA-256 in BIRD; FRR has no default and
  needs OpenSSL for anything but MD5 and HMAC-SHA-256.
- Neither project implements RFC 8362 extended LSAs or IPsec (RFC 4552).
