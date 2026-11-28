# TCP MD5 signatures

RFC 2385 adds a TCP option carrying an MD5 digest of each segment and a
shared password, so the kernel drops segments that were not signed with
the neighbor's key. Operators use it to stop spoofed RSTs and SYNs against
BGP sessions; many IXPs and transit providers still require it. On Linux
the key is set per peer address (or prefix) with the `TCP_MD5SIG` socket
option, on both the listening and the connecting socket. RFC 5925 (TCP-AO)
obsoletes it but MD5 remains the common deployed option.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2385 | Protection of BGP Sessions via the TCP MD5 Signature Option | obsoleted by RFC 5925, updated by RFC 6691 |
| RFC 3562 | Key Management Considerations for the TCP MD5 Signature Option | informational |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `authentication md5; password "...";` |
| FRR 10.9-dev | yes | `bgpd`; `neighbor PEER password`, also on listen ranges (prefix keys) |
| GoBGP 4.11 | yes | `auth-password`, also for dynamic neighbors |
| bgpfc | out of scope | AGENTS.md §9 "TCP-MD5/AO" |

## BIRD

`authentication md5` with `password "<text>"` signs the session; both
options must be used together. On BSD, keys live in the SA/SP database and
`setkey` controls whether BIRD updates it (FreeBSD only). `authentication
none` is the default.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration":
`authentication`, `password`, `setkey`), `bird proto/bgp/bgp.c` (config
check "MD5 authentication and password option should be used together").

```bird
protocol bgp ixp_rs1 {
	local as 64500;
	neighbor 203.0.113.1 as 64501;
	authentication md5;
	password "s3cr3t";
	ipv4 { import all; export none; };
}
```

## FRR

`neighbor PEER password PASSWORD` sets the MD5 key on the TCP socket. On a
peer-group used by `bgp listen range`, the key is installed for the whole
prefix (`TCP_MD5SIG_EXT` with `TCP_MD5SIG_FLAG_PREFIX`, Linux 4.14+). The
docs suggest raising `net.core.optmem_max` with many peers, and warn when
a listen range of `0.0.0.0/0` or `::/0` has no password.
Sources: `frr doc/user/bgp.rst` ("Configuring Peers", "Defining Peers"
note on listen ranges), `frr lib/sockopt.c` (`sockopt_tcp_signature`).

```frr
router bgp 64500
 neighbor 203.0.113.1 remote-as 64501
 neighbor 203.0.113.1 password s3cr3t
```

## GoBGP

`auth-password` in `[neighbors.config]` (or a peer group) sets
`TCP_MD5SIG` on the listener for the peer address, or for the prefix of a
dynamic neighbor range, and on the outgoing socket. It cannot be combined
with TCP-AO on the same neighbor.
Sources: `gobgp docs/sources/configuration.md`,
`gobgp pkg/server/server.go` (`SetTCPMD5SigSockopt` calls; "TCP-AO and
TCP-MD5 authentication are mutually exclusive"),
`gobgp internal/pkg/netutils/sockopt_linux.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "203.0.113.1"
    peer-as = 64501
    auth-password = "s3cr3t"
```

## bgpfc

`out of scope`: AGENTS.md §9 lists "TCP-MD5/AO" among the features out of
scope until the maintainer says otherwise, and README.md lists TCP-MD5 as
later work; docs/bgp-rfcs.md marks RFC 2385 `later`. bgpfc sets no
`TCP_MD5SIG` option, so it cannot peer with a neighbor that requires MD5.

## Differences that matter

- All three tie the key to the address; FRR and GoBGP also install it for
  a dynamic-neighbor prefix, so ranges can be signed.
- BIRD needs both `authentication md5` and `password`; FRR and GoBGP need
  only the password.
- GoBGP refuses MD5 and TCP-AO together on one neighbor; BIRD selects one
  with `authentication`.
