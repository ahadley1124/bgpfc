# Dynamic neighbors (listen ranges)

Instead of listing every neighbor, the speaker accepts incoming
connections from any address in a configured prefix and creates a session
on the fly, taking its settings from a peer group or parent protocol. It
is used for route servers, data-center leaves and hub-and-spoke designs
where peers come and go. The speaker only listens for such peers; it does
not know whom to connect to.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §8.1.1, §8.2.1 | A Border Gateway Protocol 4 (BGP-4) | optional attribute `AcceptConnectionsUnconfiguredPeers`; no standard defines ranges |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `neighbor range <prefix>` spawns instances named `dynamic name` + index |
| FRR 10.9-dev | yes | `bgpd`; `bgp listen range PREFIX peer-group NAME`, `bgp listen limit` (default 100) |
| GoBGP 4.11 | yes | `[[dynamic-neighbors]]` prefix + peer group; passive toward members |
| bgpfc | not planned | connections from unconfigured addresses are refused |

## BIRD

`neighbor range <prefix> [as N | internal | external]` makes the protocol
listen on the BGP port and spawn a new instance for each incoming
connection from that prefix. Spawned instances share the parent's
configuration, so reconfiguring the parent reconfigures them; changing the
range shuts them all down. `dynamic name` (default "dynbgp") and `dynamic
name digits` set their names. `interface range` with `strict bind` keeps
link-local or `onlink` sessions on the interface they arrived on. TCP-AO
is not supported on dynamic sessions. A dynamic instance can also be
driven by router discovery (see `bgp-unnumbered`).
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration":
`neighbor`, `dynamic name`, `interface range`, `authentication`),
`bird proto/bgp/bgp.c`.

```bird
protocol bgp customers {
	local 192.0.2.1 as 64500;
	neighbor range 198.51.100.0/24 external;
	dynamic name "cust";
	dynamic name digits 3;
	ipv4 { import filter customer_in; export filter customer_out; };
}
```

## FRR

`bgp listen range <A.B.C.D/M|X:X::X:X/M> peer-group PGNAME` accepts
connections from the prefix and configures the peer from the peer group.
`bgp listen limit` caps the number of dynamic peers (default 100). FRR
warns when `0.0.0.0/0` or `::/0` is used without a password. With MD5 on
the peer group the key is installed for the prefix (Linux 4.14+); many
peers may need a larger `net.core.optmem_max`. `show bgp peer-group`
lists the ranges.
Sources: `frr doc/user/bgp.rst` ("Defining Peers", "Peer Groups").

```frr
router bgp 64500
 neighbor CUSTOMERS peer-group
 neighbor CUSTOMERS remote-as external
 bgp listen range 198.51.100.0/24 peer-group CUSTOMERS
 bgp listen limit 200
 address-family ipv4 unicast
  neighbor CUSTOMERS route-map CUST-IN in
 exit-address-family
```

## GoBGP

`[[dynamic-neighbors]]` maps a `prefix` to a `peer-group`; every setting
comes from the group. GoBGP is passive toward dynamic members, so two
GoBGP speakers that both treat each other as dynamic never connect.
Members appear in `gobgp neighbor` only once established. MD5 from the
peer group is installed for the prefix; TCP-AO on dynamic neighbors is
refused.
Sources: `gobgp docs/sources/dynamic-neighbor.md`,
`gobgp docs/sources/peer-group.md`, `gobgp pkg/server/server.go`.

```toml
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "customers"
    peer-as = 64510
  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"

[[dynamic-neighbors]]
  [dynamic-neighbors.config]
    prefix = "198.51.100.0/24"
    peer-group = "customers"
```

## bgpfc

`not planned`: nothing in AGENTS.md or the roadmap mentions it. The
coordinator refuses connections from unconfigured addresses and logs them
at debug ("unconfigured peers are refused since
`AcceptConnectionsUnconfiguredPeers` is not supported",
`crates/bgpfcd/src/coordinator.rs`). Every neighbor needs its own
`neighbor ADDR { ... }` block with `remote-as`, `import` and `export`
(docs/config.md).

## Differences that matter

- FRR and GoBGP hang ranges off a peer group; BIRD hangs them off a
  protocol, and spawned instances are separate protocols with their own
  names.
- FRR caps dynamic peers (`bgp listen limit`, 100 by default); no cap
  option was found for BIRD or GoBGP.
- TCP-AO does not work on dynamic peers in BIRD or GoBGP; MD5 does in FRR
  and GoBGP.
