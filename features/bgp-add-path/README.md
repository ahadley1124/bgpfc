# ADD-PATH (advertisement of multiple paths)

Plain BGP sends one path per prefix to a neighbor; a new path implicitly
replaces the old one. ADD-PATH adds a 4-octet Path Identifier to each NLRI
so several paths for the same prefix can coexist on one session. Route
reflectors and route servers use it to give clients more than the best
path, for faster failover, multipath across a reflector, or to avoid MED
oscillation.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7911 | Advertisement of Multiple Paths in BGP | capability 69, send/receive per AFI/SAFI |
| draft-ietf-idr-add-paths-guidelines | Best Practices for Advertisement of Multiple Paths in IBGP | "Advertise N paths" and similar selection modes; GoBGP cites it |
| draft-abraitis-idr-addpath-paths-limit | Paths-Limit Capability for BGP Advertisement of Multiple Paths | FRR's capability 76; draft name taken from the capability, not FRR's docs |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | channel `add paths rx|tx|on`; TX sends every path the export filter accepts |
| FRR 10.9-dev | yes | `bgpd`: all paths, best per AS, best N (1-6), receive limit |
| GoBGP 4.11 | yes | `send-max` N paths and `receive` per neighbor or per family |
| bgpfc | out of scope | AGENTS.md §9 out-of-scope list ("ADD-PATH") |

## BIRD

Channel option `add paths on|off|rx|tx` (default off); `require add paths`
refuses a neighbor whose capability is missing or incompatible. With TX
active, all routes for the network that pass the export filter are sent,
not just the best; there is no N-path limit or per-AS mode, so selection is
done in the export filter. Changing `add paths` restarts the session.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Channel configuration" › `add
paths`, `require add paths`), `bird proto/bgp/packets.c`.

```bird
protocol bgp client1 {
	local 192.0.2.1 as 65001;
	neighbor 192.0.2.21 as 65001;
	rr client;
	ipv4 {
		add paths tx;
		import all;
		export all;
	};
}
```

## FRR

Receive is advertised by default; `neighbor PEER disable-addpath-rx` turns
it off. Send modes per neighbor and address family:
`addpath-tx-all-paths`, `addpath-tx-bestpath-per-AS`, and
`addpath-tx-best-selected (1-6)` (N best paths). `addpath-rx-paths-limit
(1-65535)` advertises the Paths-Limit capability so a sender that also
supports it sends no more than that many paths. With `neighbor PEER capability
dynamic` negotiated, add-path can be turned on or off without a session
reset. Sources: `frr doc/user/bgp.rst`
(neighbor `addpath-*` commands), `frr bgpd/bgp_addpath.c`,
`frr bgpd/bgp_open.c`.

```frr
router bgp 65001
 neighbor 192.0.2.21 remote-as 65001
 address-family ipv4 unicast
  neighbor 192.0.2.21 route-reflector-client
  neighbor 192.0.2.21 addpath-tx-best-selected 3
 exit-address-family
```

## GoBGP

`[neighbors.add-paths.config]` with `receive` (bool) and `send-max` (number
of paths per prefix, 0 means off); the same block under an AFI-SAFI
overrides the neighbor value. Send uses the "Advertise N Paths" mode.
`gobgp global rib --show-path-id` shows received and local path IDs.
Sources: `gobgp docs/sources/add-paths.md`, `gobgp pkg/server/fsm.go`,
`gobgp internal/pkg/table/message.go` (packer path IDs).

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.21"
    peer-as = 65001
  [neighbors.add-paths.config]
    receive = true
    send-max = 4
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
```

## bgpfc

`out of scope`: ADD-PATH is on AGENTS.md §9's out-of-scope list and in
README.md "Later". bgpfcd does not advertise capability 69, so peers never
send path identifiers to it, and the RIB keeps one route per peer and
destination.

## Differences that matter

- Selection modes: BIRD sends every exported path; FRR offers all, best
  per neighbor AS, or best N up to 6; GoBGP best N with no fixed upper
  bound in the docs.
- FRR accepts additional paths by default (`disable-addpath-rx` to stop);
  BIRD and GoBGP need RX configured.
- FRR alone implements the Paths-Limit capability.
