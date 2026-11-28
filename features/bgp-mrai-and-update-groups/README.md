# MRAI, update packing and update groups

The MinRouteAdvertisementInterval (MRAI, RFC 4271 §9.2.1.1) bounds how
often a speaker re-advertises a destination to a peer, so a flapping route
costs one UPDATE per interval instead of one per change. Separately,
implementations pack many prefixes with identical attributes into one
UPDATE, and some build an UPDATE once for a group of peers with the same
outbound policy ("update groups") instead of once per peer. Together these
decide CPU cost and convergence speed on large tables.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §9.2.1.1 | A Border Gateway Protocol 4 (BGP-4) | MRAI, per destination and peer |
| RFC 4271 §10 | A Border Gateway Protocol 4 (BGP-4) | suggested 30 s eBGP / 5 s iBGP, jitter |
| RFC 4271 §9.2 | A Border Gateway Protocol 4 (BGP-4) | routes with the same attributes may share an UPDATE |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | no MRAI; per-channel attribute buckets and table export settle times batch changes |
| FRR 10.9-dev | yes | `bgpd`: `advertisement-interval` (default 0) per peer; dynamic update groups, `coalesce-time` |
| GoBGP 4.11 | partial | no MRAI (`minimum-advertisement-interval` key unused); per-peer packing by attributes |
| bgpfc | partial | MRAI per peer and destination, 30/5 s defaults; withdrawals unpaced ("deviates"); per-peer packing, no update groups |

## BIRD

There is no MRAI option. Outgoing routes for each BGP channel are kept in
attribute buckets (`bucket_hash` in `proto/bgp/bgp.h`), so prefixes sharing
attributes go out in one UPDATE, and withdrawals have their own bucket.
Batching in time comes from the routing table: `export settle time`
(default 1 ms / 100 ms) waits for changes to settle before waking exports,
and `route refresh export settle time` (default 100 ms / 3 s) applies
during a refresh; `cork threshold` pauses imports when export queues grow.
Each BGP protocol generates its own UPDATEs; there are no update groups.
Sources: `bird doc/bird.sgml` (§ "Routing table options"),
`bird proto/bgp/attrs.c`, `bird proto/bgp/bgp.h`.

```bird
ipv4 table master4 {
	export settle time 10 ms 1 s;
	route refresh export settle time 500 ms 5 s;
};
```

## FRR

`neighbor PEER advertisement-interval (0-600)`; the default is 0 for both
eBGP and iBGP (`BGP_DEFAULT_EBGP_ROUTEADV`, `BGP_DEFAULT_IBGP_ROUTEADV`).
The timer is per peer, not per destination: when it runs, update
generation for the peer's update group waits, then everything queued goes
out (`bgp_adjust_routeadv`, `bgp_routeadv_timer`). Peers with the same
outbound policy and capabilities are placed in update groups and
subgroups, and one set of UPDATEs is formatted per subgroup; `coalesce-time`
(default 1000 ms) is how long bgpd waits before grouping peers.
`maximum-prefix-out` forces a separate update group. `bgp update-delay` and
`advertisement-delay` hold advertisements after startup. `show bgp
update-groups` shows the groups. Sources: `frr doc/user/bgp.rst`
(`advertisement-interval`, `coalesce-time`, `update-delay`, `show bgp
update-groups`), `frr bgpd/bgp_fsm.c`, `frr bgpd/bgp_updgrp.c`,
`frr bgpd/bgpd.h`.

```frr
router bgp 65001
 coalesce-time 2000
 neighbor 192.0.2.2 remote-as 64500
 neighbor 192.0.2.2 advertisement-interval 30
 neighbor 10.0.0.2 remote-as 65001
 neighbor 10.0.0.2 advertisement-interval 5
```

## GoBGP

No MRAI. `timers.config.minimum-advertisement-interval` is accepted in the
config and gRPC API but no server code reads it. Outgoing paths are packed
per peer and family: the last action for each prefix and path ID in a batch
wins, withdrawals go first, and paths with identical attributes share an
UPDATE (`createUpdateMsgFromPaths`, `packer`). There are no update groups;
each peer's UPDATEs are built separately. Sources:
`gobgp internal/pkg/table/message.go`, `gobgp pkg/config/oc/bgp_configs.go`,
`gobgp pkg/server/grpc_server.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-as = 64500
  # accepted, but has no effect in GoBGP 4.11:
  [neighbors.timers.config]
    minimum-advertisement-interval = 30
```

## bgpfc

`partial`. MRAI is kept per peer and destination
(`crates/bgpfc-rib/src/pacing.rs`), with `advertisement-interval N` per
neighbor (default 30 s eBGP, 5 s iBGP, `0` turns it off; jitter
0.75-1.0), as docs/config.md describes. The first advertisement of a
destination is not held, and when the interval ends the latest route goes
out once. COMPLIANCE.md "RFC 4271" §9.2.1.1 is `deviates`: withdrawals are
sent at once and do not restart the interval (issue #66, NOTE(interop)).
Routes with identical attributes share an UPDATE, withdrawals and
announcements go in separate UPDATEs (`crates/bgpfc-rib/src/export.rs`
`Batch`). Export runs per peer (`export.rs` takes the target `PeerInfo`); there
are no update groups.

```
neighbor 192.0.2.2 {
    remote-as 64500;
    import upstream-in;
    export upstream-out;
    advertisement-interval 30;
}
```

## Differences that matter

- Only bgpfc applies MRAI per destination by default; FRR defaults to 0
  and paces per peer; BIRD and GoBGP have none.
- FRR's timer gates the whole UPDATE stream to a peer; bgpfc times each
  destination separately and never holds a withdrawal.
- FRR's update groups save CPU with many peers sharing a policy; BIRD,
  GoBGP and bgpfc format UPDATEs per peer.
- A GoBGP config carrying `minimum-advertisement-interval` gives no error
  and no pacing.
