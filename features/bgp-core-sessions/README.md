# BGP core sessions

A BGP session is a TCP connection to a configured neighbor on port 179,
driven by the RFC 4271 finite state machine (Idle, Connect, Active, OpenSent,
OpenConfirm, Established). Operators configure who the neighbor is (address,
AS), the router ID sent in OPEN, the hold, keepalive and connect-retry
timers, whether the speaker initiates connections or only accepts them
(passive), and whether a neighbor is administratively down while its
configuration is kept.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §4.2, §6.2, §8, §10 | A Border Gateway Protocol 4 (BGP-4) | OPEN, FSM, timers; passive is the `PassiveTcpEstablishment` attribute (§8.1.1) |
| RFC 6286 | Autonomous-System-Wide Unique BGP Identifier for BGP-4 | any non-zero identifier (§2.1); own identifier from an internal peer is Bad BGP Identifier (§2.2); collision tie-break (§2.3) |
| RFC 4486 §4 | Subcodes for BGP Cease Notification Message | Cease / Administrative Shutdown when a neighbor is shut down |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | one `protocol bgp` per neighbor; `passive`, `disabled`, CLI `disable`/`enable`; RFC 6286 checks in the OPEN parser |
| FRR 10.9-dev | yes | `bgpd`; `neighbor PEER passive`, `neighbor PEER shutdown`, profile-dependent timer defaults |
| GoBGP 4.11 | yes | `[[neighbors]]`; `passive-mode`, `admin-down`, `gobgp neighbor ADDR disable` |
| bgpfc | partial | FSM and timers done (COMPLIANCE.md "RFC 4271"); RFC 6286 only §2.1; no persistent admin-down, only `clear neighbor` |

## BIRD

Each neighbor is its own `protocol bgp` instance. `local ... as` and
`neighbor ... as` are mandatory; `neighbor ... internal|external` accepts
any AS of that kind. Defaults: `hold time 240`, `keepalive time` one third
of the hold time, `connect retry time 120`, `connect delay time 5`,
`startup hold time 240`; `min hold time` and `min keepalive time` reject a
peer that proposes less. `error wait time 60, 300` backs off restarts
exponentially. `passive on` stops outgoing connections. A protocol can be
`disabled` in the file or with the CLI `disable <name> ["message"]`, which
keeps the configuration. The router ID is global (`router id`, default the
lowest IPv4 address, or `router id from <pattern>`) and can be overridden
per protocol. The OPEN parser rejects a zero identifier, and the local one
from an internal peer, with Bad BGP Identifier (RFC 6286 2.2 comment).
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration";
§ "Global options" `router id`; § "Protocol options" `disabled`;
§ "Remote control" `enable|disable|restart`), `bird proto/bgp/packets.c`
(`bgp_rx_open`).

```bird
router id 192.0.2.1;

protocol bgp upstream1 {
	local 192.0.2.1 as 64500;
	neighbor 198.51.100.2 as 64501;
	hold time 90;
	keepalive time 30;
	connect retry time 60;
	passive off;
	ipv4 { import all; export none; };
}
# birdc: disable upstream1 "planned maintenance"
```

## FRR

`bgpd` holds every neighbor under `router bgp ASN`. `bgp router-id`
overrides the ID learned from zebra (the largest interface address).
Timers come from `timers bgp KEEPALIVE HOLD` globally or `neighbor PEER
timers KEEPALIVE HOLD` and `neighbor PEER timers connect N`; defaults
depend on the profile: 60/180 s and connect 30 s for `traditional`, 3/9 s
and connect 10 s for `datacenter`. `neighbor PEER timers delayopen`
enables the RFC 4271 DelayOpenTimer, and `bgp minimum-holdtime` rejects
peers with a lower hold time. `neighbor PEER passive` stops outgoing
connections. `neighbor PEER shutdown [message MSG]` keeps the
configuration and sends Cease / Administrative Shutdown; `bgp shutdown`
does it for the whole instance. `remote-as internal|external|auto` relax
the AS check.
Sources: `frr doc/user/bgp.rst` ("Defining Peers", "Configuring Peers",
"Administrative Shutdown"), `frr doc/user/basic.rst` (profile defaults
table), `frr bgpd/bgp_vty.c`.

```frr
router bgp 64500
 bgp router-id 192.0.2.1
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 timers 30 90
 neighbor 198.51.100.2 timers connect 60
 neighbor 198.51.100.3 remote-as 64502
 neighbor 198.51.100.3 passive
 neighbor 198.51.100.3 shutdown message planned maintenance
```

## GoBGP

`[global.config]` sets `as` and `router-id` (must be IPv4). Each
`[[neighbors]]` has `neighbor-address` and `peer-as`; a neighbor with no
`peer-as` accepts any AS in the OPEN. Timer defaults: `hold-time 90`,
`keepalive-interval` hold/3, `connect-retry 120`, and
`idle-hold-time-after-reset 30`. `[neighbors.transport.config]
passive-mode = true` only listens. `admin-down = true` in
`[neighbors.config]` keeps a neighbor down; at run time `gobgp neighbor
ADDR disable|enable|reset`. The OPEN check rejects a zero identifier, and
our own identifier from a peer in our AS (RFC 6286 comment).
Sources: `gobgp docs/sources/configuration.md`,
`gobgp docs/sources/cli-command-syntax.md` (§ 2.2),
`gobgp pkg/config/oc/default.go`, `gobgp pkg/packet/bgp/validate.go`.

```toml
[global.config]
  as = 64500
  router-id = "192.0.2.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-as = 64501
    admin-down = false
  [neighbors.timers.config]
    connect-retry = 60
    hold-time = 90
    keepalive-interval = 30
  [neighbors.transport.config]
    passive-mode = false
# gobgp neighbor 198.51.100.2 disable
```

## bgpfc

`done` for the RFC 4271 FSM and timers (COMPLIANCE.md "RFC 4271", rows
§4.2, §8, §10): `router-id` and `local-as` are required globals; each
`neighbor` has `remote-as`, `hold-time` (90), `keepalive-time` (hold/3),
`connect-retry-time` (120), `passive`, `port` and
`collision-detect-established` (docs/config.md, "Grammar"). One peer thread
runs one `bgpfc-fsm` machine per neighbor. RFC 6286 is `partial`
(docs/bgp-rfcs.md): §2.1 (non-zero identifier) is done, §2.2 and §2.3 are
not. There is no persistent per-neighbor shutdown: `bgpfcctl clear
neighbor ADDR [MESSAGE]` sends Cease / Administrative Reset and reconnects
(docs/control.md); removing the neighbor and reloading sends Peer
De-configured. Unconfigured peers are refused
(`crates/bgpfcd/src/coordinator.rs`).

```
router-id 192.0.2.1;
local-as 64500;
policy all { term t { action accept; } }
neighbor 198.51.100.2 {
    remote-as 64501;
    import all;
    export all;
    hold-time 90;
    connect-retry-time 60;
    passive no;
}
```

## Differences that matter

- Default hold time: BIRD 240 s, FRR 180 s (`traditional`) or 9 s
  (`datacenter`), GoBGP 90 s, bgpfc 90 s. The negotiated value is the
  minimum of both sides, so the lower one wins.
- Connect retry: BIRD 120 s, FRR 30 s / 10 s, GoBGP 120 s, bgpfc 120 s.
- BIRD and FRR keep a shut-down neighbor down across restarts only if the
  config says so (`disabled`, `neighbor shutdown`); GoBGP has `admin-down`;
  bgpfc has no equivalent.
- BIRD's router ID can differ per protocol; FRR, GoBGP and bgpfc use one
  per instance.
- BIRD and GoBGP accept any AS when it is left open (`external`, no
  `peer-as`); FRR has `remote-as auto`; bgpfc requires `remote-as`.
