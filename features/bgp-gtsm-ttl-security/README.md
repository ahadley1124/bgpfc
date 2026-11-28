# GTSM / TTL security

The Generalized TTL Security Mechanism sends BGP packets with TTL (or IPv6
hop limit) 255 and has the receiver drop any packet whose TTL is below
255 minus the expected hop count. A remote attacker cannot forge a packet
that arrives with TTL 255, so spoofed SYNs and RSTs from beyond the
neighbor are dropped in the kernel (`IP_MINTTL`, `IPV6_MINHOPCOUNT` on
Linux). Both sides must enable it, or the session never comes up.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5082 | The Generalized TTL Security Mechanism (GTSM) | obsoletes RFC 3682 |
| RFC 7454 | BGP Operations and Security (BCP 194) | recommends GTSM for eBGP |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `ttl security on`; expected hops from `multihop` |
| FRR 10.9-dev | yes | `bgpd`; `neighbor PEER ttl-security hops N`, exclusive with `ebgp-multihop` |
| GoBGP 4.11 | yes | `[neighbors.ttl-security.config] ttl-min`, exclusive with eBGP multihop |
| bgpfc | todo | docs/bgp-rfcs.md names GTSM as missing (RFC 7454 row); no TTL is set |

## BIRD

`ttl security on` enables GTSM; with `multihop N` the hop count gives the
expected TTL. The guide notes the kernel requirements (Linux 2.6.34 for
IPv4, 2.6.35 for IPv6) and that full RFC 5082 support (ICMP protection,
for example) is Linux only. Default off.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration":
`ttl security`), `bird proto/bgp/bgp.c`.

```bird
protocol bgp peer1 {
	local as 64500;
	neighbor 198.51.100.2 as 64501;
	ttl security on;
	ipv4 { import all; export none; };
}
```

## FRR

`neighbor PEER ttl-security hops N` (1–254) accepts only neighbors at
most N hops away: `bgpd` sends with TTL 255 and sets the minimum received
TTL to 256 − N. It cannot be combined with `ebgp-multihop`.
Sources: `frr doc/user/bgp.rst` ("Configuring Peers"),
`frr bgpd/bgp_network.c` (`MAXTTL + 1 - peer->gtsm_hops`),
`frr lib/sockopt.c` (`IP_MINTTL`).

```frr
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 ttl-security hops 1
```

## GoBGP

`[neighbors.ttl-security.config]` with `enabled = true` sends with TTL 255
and sets the minimum accepted TTL to `ttl-min` directly: 255 allows only a
directly connected neighbor, 254 one hop more. It is mutually exclusive
with `[neighbors.ebgp-multihop.config]`. The page cites RFC 3682, which
RFC 5082 obsoletes.
Sources: `gobgp docs/sources/ttl-security.md`,
`gobgp docs/sources/configuration.md`,
`gobgp internal/pkg/netutils/sockopt_linux.go` (`SetTCPMinTTLSockopt`).

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-as = 64501
  [neighbors.ttl-security.config]
    enabled = true
    ttl-min = 255
```

## bgpfc

`todo`. docs/bgp-rfcs.md marks RFC 7454 (BCP 194) `partial` and names
"GTSM (RFC 5082)" as what is missing; it is not in AGENTS.md §9's
out-of-scope list. `bgpfc-sys` declares no `IP_TTL`, `IP_MINTTL` or
`IPV6_MINHOPCOUNT` socket option, so sessions use the kernel's default
TTL and accept any TTL.

## Differences that matter

- The knob means different things: BIRD derives the minimum TTL from
  `multihop`, FRR takes a hop count, GoBGP takes the minimum TTL itself.
  `hops 1` (FRR) equals `ttl-min = 255` (GoBGP).
- FRR and GoBGP refuse GTSM together with eBGP multihop on one neighbor;
  BIRD combines them.
- A bgpfc neighbor cannot use GTSM; the other side must leave it off.
