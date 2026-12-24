# Route refresh and soft reconfiguration

After an import policy changes, a speaker needs the neighbor's routes again
to re-evaluate them. It can either ask the neighbor to resend them
(ROUTE-REFRESH, RFC 2918) or keep an unfiltered copy of everything received
(an Adj-RIB-In, often called "soft reconfiguration inbound") and run the new
policy over it. Enhanced route refresh (RFC 7313) brackets the resent routes
with Beginning- and End-of-Route-Refresh markers so the receiver can drop
routes the neighbor did not resend.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2918 | Route Refresh Capability for BGP-4 | capability code 2, message type 5 |
| RFC 7313 | Enhanced Route Refresh Capability for BGP-4 | capability 70, BoRR/EoRR, ROUTE-REFRESH Message Error code 7 |
| RFC 4271 §3, §3.2 | A Border Gateway Protocol 4 (BGP-4) | Adj-RIB-In; policy changes without a session reset |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | RFC 2918 and 7313 on by default; `import table` keeps the Adj-RIB-In |
| FRR 10.9-dev | yes | `bgpd`: both capabilities always advertised; `soft-reconfiguration inbound` per neighbor |
| GoBGP 4.11 | partial | answers ROUTE-REFRESH and always keeps the Adj-RIB-In, but never sends ROUTE-REFRESH and does not advertise RFC 7313 |
| bgpfc | yes | RFC 2918; RFC 7313 on by default; Adj-RIB-In kept except routes import policy rejected |

## BIRD

Per BGP protocol: `enable route refresh` (default on) and `enable enhanced
route refresh` (default on) control the capabilities; `require route
refresh` / `require enhanced route refresh` refuse a neighbor that does not
advertise them. With enhanced refresh, BIRD removes stale routes that were
not re-advertised between BoRR and EoRR. By default BIRD keeps no
Adj-RIB-In: rejected routes are forgotten. The channel option `import table`
stores the unfiltered routes, so an import filter change is re-applied from
that table instead of asking the neighbor. On `configure`, a changed import
filter causes an import reload, which needs the route refresh capability or
an import table, otherwise the session restarts. `reload bgp in|out NAME`
triggers a refresh manually; `configure soft` only logs filter changes.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration",
"Channel configuration", "Reconfiguration"; § "Remote control" › `reload
bgp`), `bird proto/bgp/packets.c`.

```bird
protocol bgp upstream {
	local 192.0.2.1 as 65001;
	neighbor 192.0.2.2 as 65002;
	enable route refresh on;
	enable enhanced route refresh on;
	ipv4 {
		import table on;	# Adj-RIB-In: filter changes need no refresh
		import filter upstream_in;
		export none;
	};
}
```

## FRR

`bgpd` always advertises both Route Refresh and Enhanced Route Refresh in its
OPEN (`bgp_open.c`), sends BoRR/EoRR around a refresh it answers, and uses
`bgp graceful-restart stalepath-time` as the timer for stale routes after a
received BoRR. Without extra configuration FRR does not keep rejected
routes; `clear bgp PEER in` (or `soft in`) asks the neighbor with
ROUTE-REFRESH. `neighbor PEER soft-reconfiguration inbound` keeps an
unmodified Adj-RIB-In (more memory) so `clear bgp PEER soft in` works
without the neighbor, and is required by `maximum-prefix ... force`.
Sources: `frr doc/user/bgp.rst` (`soft-reconfiguration inbound`, `clear
bgp`, `stalepath-time`), `frr bgpd/bgp_open.c`, `frr bgpd/bgp_packet.c`.

```frr
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 address-family ipv4 unicast
  neighbor 192.0.2.2 soft-reconfiguration inbound
  neighbor 192.0.2.2 route-map UPSTREAM-IN in
 exit-address-family
!
! after editing UPSTREAM-IN:
! clear bgp ipv4 unicast 192.0.2.2 soft in
```

## GoBGP

GoBGP always advertises the Route Refresh capability and answers a received
ROUTE-REFRESH by resending the family followed by an End-of-RIB
(`handleRouteRefresh`). It decodes the Enhanced Route Refresh capability but
does not advertise it, and nothing in the server builds a ROUTE-REFRESH
message (`NewBGPRouteRefreshMessage` is used only in tests). Instead every
peer has a pre-policy Adj-RIB-In: `gobgp neighbor ADDR softresetin` re-runs
import policy over it, and `softresetout` re-sends to the peer. There is no
configuration knob. Sources: `gobgp pkg/server/server.go` (`softResetIn`,
`handleRouteRefresh`), `gobgp pkg/server/fsm.go` (`capabilitiesFromConfig`),
`gobgp docs/sources/cli-command-syntax.md`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-as = 65002
  [neighbors.apply-policy.config]
    import-policy-list = ["upstream-in"]
    default-import-policy = "reject-route"
# after changing the policy:  gobgp neighbor 192.0.2.2 softresetin -a ipv4
```

## bgpfc

The Route Refresh capability (RFC 2918) is advertised, a received
ROUTE-REFRESH resends the family's Adj-RIB-Out
(`crates/bgpfc-rib/src/lib.rs` `refresh`), and `bgpfcctl clear neighbor ADDR
soft` sends ROUTE-REFRESH for every negotiated family (`docs/control.md`).
The RIB keeps every route it accepted, held ones included, so a reload that
changes import policy re-imports them with no ROUTE-REFRESH (RFC 4271 §3 row,
`crates/bgpfc-rib/src/reimport.rs`); routes import policy rejected are not
kept, so for each family where policy dropped one bgpfcd sends a
ROUTE-REFRESH. There is no option to keep rejected routes.

Enhanced Route Refresh (RFC 7313) is advertised unless the neighbor has
`enhanced-refresh no;`, and used where both sides advertised it: a table
bgpfcd sends again goes between BoRR and EoRR, and the routes a neighbor's
refresh does not send again are removed at its EoRR, or after
`refresh-stale-time` (360 s) if none comes
(`crates/bgpfc-rib/src/refresh.rs`, `docs/config.md`, "Enhanced Route
Refresh"). Towards a neighbor without the capability a refresh is RFC 2918's.

## Differences that matter

- BIRD, FRR and bgpfc advertise RFC 7313 by default; GoBGP does not, so
  against it a refresh cannot flush stale routes with EoRR.
- GoBGP never asks a neighbor to resend; it relies on its always-on
  Adj-RIB-In. FRR and BIRD keep no Adj-RIB-In unless configured
  (`soft-reconfiguration inbound`, `import table`).
- bgpfc sits in between: accepted routes are kept and re-imported, rejected
  ones trigger a ROUTE-REFRESH automatically at reload.
- FRR's `maximum-prefix ... force` only works with
  `soft-reconfiguration inbound`, since it must count filtered routes.
