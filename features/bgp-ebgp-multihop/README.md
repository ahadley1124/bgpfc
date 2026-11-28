# eBGP multihop and session source address

An eBGP session is normally between directly connected routers: the
speaker sends with TTL 1 and expects the neighbor's address on a connected
subnet. Multihop eBGP (loopback-to-loopback peering, route servers or
collectors several hops away) raises the TTL and drops the connected
check. It usually goes with a fixed source address ("update-source"), so
the session does not depend on which interface the packets leave by.
iBGP sessions are multihop by default in all three projects.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §5.1.3, §6.3 | A Border Gateway Protocol 4 (BGP-4) | NEXT_HOP rules for one-hop eBGP; multihop is vendor practice, not a protocol element |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `multihop [N]`, `direct`, `source address`, `local <ip>`, `check link` |
| FRR 10.9-dev | yes | `bgpd`; `ebgp-multihop [N]`, `disable-connected-check`, `update-source` |
| GoBGP 4.11 | yes | `[neighbors.ebgp-multihop.config]`, `transport.local-address` |
| bgpfc | partial | no TTL is set, so non-adjacent eBGP connects; no source-address or TTL knob |

## BIRD

`direct` (default for eBGP) waits until the neighbor address is on a
directly reachable range; `multihop` (default for iBGP, TTL 64) or
`multihop N` (1–255, hop count used for the TTL) lets the neighbor be
anywhere reachable through the routing table. `source address <ip>`, or
`local <ip> as N`, fixes the local end, and the guide recommends it for
multihop. With `strict bind` the listening socket binds to that address.
`check link` (default on for direct sessions, refused with multihop)
drops the session when the interface loses carrier. Received next hops on
multihop sessions are resolved recursively (`gateway recursive`).
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration":
`direct`, `multihop`, `source address`, `strict bind`, `check link`;
"Channel configuration": `gateway`), `bird proto/bgp/config.Y`,
`bird proto/bgp/bgp.c`.

```bird
protocol bgp collector {
	local 192.0.2.1 as 64500;        # also sets the source address
	neighbor 203.0.113.50 as 64510;
	multihop 4;
	ipv4 { import none; export all; };
}
```

## FRR

eBGP peers default to TTL 1 (`BGP_DEFAULT_TTL`). `neighbor PEER
ebgp-multihop [1-255]` raises it; without it a non-connected neighbor
never comes up. `neighbor PEER disable-connected-check` (alias
`enforce-multihop`) keeps TTL 1 but allows a directly connected peer
addressed by loopback. `neighbor PEER update-source <IFNAME|ADDRESS>` sets
the source; with an interface name, `zebra` must run and the address
closest to the peer is used. If the peer is reachable only by the default
route, `ip nht resolve-via-default` is needed.
Sources: `frr doc/user/bgp.rst` ("Configuring Peers"),
`frr bgpd/bgp_vty.c`, `frr bgpd/bgpd.h`, `frr bgpd/bgp_network.c`.

```frr
router bgp 64500
 neighbor 203.0.113.50 remote-as 64510
 neighbor 203.0.113.50 ebgp-multihop 4
 neighbor 203.0.113.50 update-source lo
 neighbor 198.51.100.9 remote-as 64511
 neighbor 198.51.100.9 disable-connected-check
 neighbor 198.51.100.9 update-source 192.0.2.1
```

## GoBGP

Without configuration an eBGP session is sent with TTL 1.
`[neighbors.ebgp-multihop.config]` with `enabled = true` and
`multihop-ttl` sets the TTL (the docs ask for `multihop-ttl >= 3` for a
neighbor two hops away). `[neighbors.transport.config] local-address`
fixes the source; `bind-interface` binds to a device. eBGP multihop and
TTL security are mutually exclusive. There is no connected check.
Sources: `gobgp docs/sources/ebgp-multihop.md`,
`gobgp docs/sources/configuration.md`,
`gobgp pkg/config/oc/bgp_configs.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "203.0.113.50"
    peer-as = 64510
  [neighbors.transport.config]
    local-address = "192.0.2.1"
  [neighbors.ebgp-multihop.config]
    enabled = true
    multihop-ttl = 4
```

## bgpfc

`partial`, by omission rather than design. bgpfcd connects with
`TcpStream::connect_timeout` and never sets `IP_TTL` (`crates/bgpfcd/src/peer.rs`;
`bgpfc-sys` declares no TTL option), so every session uses the kernel's
default TTL and a non-adjacent eBGP neighbor connects with no
configuration. There is no way to force TTL 1, no `update-source`: the
kernel picks the source address, and `listen { address ...; }` only binds
the listener. bgpfc tracks no interfaces, so it cannot tell a one-hop
session: COMPLIANCE.md "RFC 4271" marks §6.3 b) (next hop on a shared
subnet for one-hop eBGP) `deviates`, and README.md says the kernel's
verdict on next hops is logged instead.

## Differences that matter

- Default eBGP TTL: 1 in BIRD (`direct`), FRR and GoBGP; the kernel
  default in bgpfc. A bgpfc eBGP session will come up over several hops
  where the others would not.
- FRR's `disable-connected-check` keeps TTL 1 for loopback peering on a
  shared link; in BIRD, `multihop 1` gives TTL 1 without the `direct`
  range check, which should have the same effect.
- Source address: BIRD `source address`/`local`, FRR `update-source`
  (address or interface), GoBGP `local-address`; bgpfc has none.
- BIRD's `check link` drops a direct session on carrier loss; the others
  rely on the hold timer or BFD.
