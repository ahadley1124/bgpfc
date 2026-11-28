# Maximum prefix limits

A prefix limit caps how many routes a neighbor may send. When a peer leaks
a full table or a misconfiguration floods routes, the limit protects memory
and the FIB: the speaker either drops the excess or closes the session with
Cease / Maximum Number of Prefixes Reached. Implementations differ in what
they count (all received or only accepted routes), what they do at the
limit (warn, block, reset), whether and when they reconnect, and whether
they also limit what they send.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §6.7, §8.1.1 | A Border Gateway Protocol 4 (BGP-4) | optional limit; discard or Cease; DampPeerOscillations |
| RFC 4486 §4 | Subcodes for BGP Cease Notification Message | subcode 1, data AFI/SAFI/upper bound; bound automatic restarts |
| RFC 8538 §5.1 | Notification Message Support for BGP Graceful Restart | prefix-limit Cease may be sent as Hard Reset |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | channel `import limit`, `receive limit`, `export limit` with warn/block/restart/disable |
| FRR 10.9-dev | yes | `bgpd` `maximum-prefix N [threshold] [warning-only|restart MIN] [force]`, `maximum-prefix-out` |
| GoBGP 4.11 | partial | `prefix-limit` per family with warning threshold; peer stays down until re-enabled; no outbound limit |
| bgpfc | partial | inbound `maximum-prefix FAMILY N` with Cease data and damped restarts (COMPLIANCE.md RFC 4271 §6.7, RFC 4486 §4); no outbound limit or warning-only |

## BIRD

Limits are channel options. `import limit N action warn|block|restart|disable`
counts routes accepted by the import filter; `receive limit` counts all
received routes, filtered ones too when `import keep filtered` is on;
`export limit` counts exported routes and is marked experimental. The
default action is `disable`: the protocol stays down until enabled by hand.
`restart` reconnects with the protocol's `error wait time` back-off
(default 60, 300 s). Import and receive limits send Cease subcode 1; an
export limit sends Administrative Reset or Shutdown. `disable after cease {
prefix limit hit }` makes BIRD stay down when the peer reports its limit.
Limits are reset on reconfigure, reload or restart. Sources: `bird
doc/bird.sgml` (§ "Channel options" › `import limit`, `receive limit`,
`export limit`; § "BGP" › `error wait time`, `disable after cease`),
`bird proto/bgp/bgp.c`.

```bird
protocol bgp customer1 {
	local 192.0.2.1 as 65001;
	neighbor 192.0.2.9 as 64511;
	error wait time 60, 600;
	ipv4 {
		import filter customer_in;
		export filter customer_out;
		import limit 1000 action restart;
		receive limit 5000 action disable;
	};
}
```

## FRR

`neighbor PEER maximum-prefix NUMBER` per address family, with an optional
warning percentage `(1-100)`, then `warning-only` (log only) or `restart
(1-65535)` (minutes), and `force`. By default accepted (post-policy) routes
are counted; `force` counts all received routes and needs
`soft-reconfiguration inbound`. Over the limit, bgpd sends Cease subcode 1
with AFI, SAFI and the limit as data (`bgp_route.c`). Without `restart` the
peer stays down until `clear bgp`. `neighbor PEER maximum-prefix-out
NUMBER` caps what is sent and puts the peer in its own update group. The
guide recommends prefix lists over session resets. Sources: `frr
doc/user/bgp.rst` (`maximum-prefix`, `maximum-prefix-out`), `frr
bgpd/bgp_vty.c`, `frr bgpd/bgp_route.c`.

```frr
router bgp 65001
 neighbor 192.0.2.9 remote-as 64511
 address-family ipv4 unicast
  neighbor 192.0.2.9 maximum-prefix 1000 80 restart 15
  neighbor 192.0.2.9 maximum-prefix-out 50
 exit-address-family
 address-family ipv6 unicast
  neighbor 192.0.2.9 activate
  neighbor 192.0.2.9 maximum-prefix 200 warning-only
 exit-address-family
```

## GoBGP

`[neighbors.afi-safis.prefix-limit.config]` with `max-prefixes` and
`shutdown-threshold-pct` (a warning at that percentage). GoBGP counts the
peer's Adj-RIB-In, which holds routes before import policy. Over the limit
it sends Cease subcode 1 with no data (as a Hard Reset when the RFC 8538 N
bit is exchanged) and sets the peer administratively down; it stays down
until `gobgp neighbor ADDR enable`. There is no automatic restart and no
outbound limit; the restart-timer key in the OpenConfig model is not used
for this. Sources: `gobgp docs/sources/configuration.md`,
`gobgp docs/sources/graceful-restart.md` (§ "Hard Reset"),
`gobgp pkg/server/peer.go` (`isPrefixLimit`), `gobgp pkg/server/fsm.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.9"
    peer-as = 64511
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [neighbors.afi-safis.prefix-limit.config]
      max-prefixes = 1000
      shutdown-threshold-pct = 80
# after the limit: gobgp neighbor 192.0.2.9 enable
```

## bgpfc

`partial`. `maximum-prefix FAMILY N;` per neighbor, once per family
(docs/config.md). The RIB counts routes it holds after loop checks and
import policy, RPKI-held routes included; one route over the limit drops
all the peer's routes, logs an error and ends the session with Cease /
Maximum Number of Prefixes Reached carrying AFI, SAFI and the limit
(COMPLIANCE.md "RFC 4271" §6.7, "RFC 4486 / 6608 / 9003" §4;
`crates/bgpfc-rib/src/lib.rs` `prefix_limit_exceeded`,
`crates/bgpfcd/src/peer.rs` `prefix_limit`). The peer then restarts as
after any damped failure (Idle for 10 s, doubling up to 120 s), and after
`restart-limit` restarts in a row (default 10) it stays Idle until
`bgpfcctl clear neighbor`. A reload applies a new limit to the running
session. There is no warning threshold, warning-only mode, count of
pre-policy routes, or outbound limit.

```
neighbor 192.0.2.9 {
    remote-as 64511;
    import customer-in;
    export customer-out;
    maximum-prefix ipv4-unicast 1000;
    maximum-prefix ipv6-unicast 200;
    restart-limit 5;
}
```

## Differences that matter

- What counts: FRR, BIRD `import limit` and bgpfc count accepted routes;
  GoBGP, BIRD `receive limit` and FRR `force` count received routes.
- After the limit: BIRD's default and GoBGP stay down until an operator
  acts; FRR stays down unless `restart`; bgpfc retries with back-off up to
  `restart-limit`.
- Cease data: FRR and bgpfc send AFI/SAFI/limit; GoBGP sends none.
- Outbound limits exist only in BIRD (`export limit`, experimental) and
  FRR (`maximum-prefix-out`).
