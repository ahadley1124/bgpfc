# NOTIFICATION subcodes and shutdown communication

A NOTIFICATION tells the peer why a session is closing. RFC 4486 gives
Cease (code 6) subcodes for the operational reasons (prefix limit,
administrative shutdown or reset, peer de-configured, connection rejected,
configuration change, collision, out of resources), and RFC 6608 gives
FSM Error (code 5) subcodes naming the state in which an unexpected
message arrived. RFC 9003 (which obsoletes RFC 8203) lets an operator put
a free-text UTF-8 message, up to 255 octets, into a Cease /
Administrative Shutdown or Administrative Reset, so the other side's
operators can read why the session went down.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4486 | Subcodes for BGP Cease Notification Message | subcodes 1–8 |
| RFC 6608 | Subcodes for BGP Finite State Machine Error | subcodes 0–3 |
| RFC 9003 | Extended BGP Administrative Shutdown Communication | obsoletes RFC 8203 (128 octets); 255 octets, UTF-8 |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | message from `disable`/`restart`/`enable` CLI; `disable after cease` per subcode |
| FRR 10.9-dev | yes | `bgpd`; `neighbor PEER shutdown message MSG`, `bgp shutdown message MSG` |
| GoBGP 4.11 | partial | Cease subcodes and communication (capped at 128 octets); RFC 6608 only for OpenSent |
| bgpfc | done | COMPLIANCE.md "RFC 4486 / 6608 / 9003" |

## BIRD

RFC 4486, 6608 and 9003 are in BIRD's standards list. FSM errors use a
state-to-subcode table (`fsm_err_subcode`) and carry no data. The CLI
commands `disable`, `enable` and `restart` take an optional message,
which becomes the RFC 9003 communication, truncated to 255 octets
(`bgp_shutdown` in `bgp.c`). A route limit hit sends Cease / Maximum
Number of Prefixes Reached. `disable after cease` keeps the protocol down
after a received Cease, optionally only for chosen subcodes (`{ prefix
limit hit, administrative shutdown, peer deconfigured, ... }`).
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration":
`disable after cease`; § "Remote control"), `bird nest/config.Y`
(`CF_CLI(DISABLE, proto_patt opttext, ...)`), `bird proto/bgp/bgp.c`,
`bird proto/bgp/packets.c`.

```bird
protocol bgp peer1 {
	local as 64500;
	neighbor 198.51.100.2 as 64501;
	disable after cease { administrative shutdown, peer deconfigured };
	ipv4 { import all; export none; };
}
# birdc: disable peer1 "Upgrading to new hardware, back at 14:00 UTC"
```

## FRR

`bgpd` defines all RFC 4486 subcodes plus Hard Reset (9) and BFD Down
(10), and picks the RFC 6608 subcode from the FSM state. `neighbor PEER
shutdown message MSG...` and `bgp shutdown message MSG...` (instance-wide)
send Cease / Administrative Shutdown with the message; the docs cite
RFC 8203, and RFC 9003 is in the supported-RFC list. `neighbor PEER
shutdown rtt N` shuts a peer down automatically when its keepalive RTT
exceeds N ms. `bgp shutdown no-notify` drops all peers without
NOTIFICATIONs (for graceful-restart HA setups).
Sources: `frr doc/user/bgp.rst` ("Administrative Shutdown", "Configuring
Peers"), `frr doc/user/about.rst`, `frr bgpd/bgpd.h`
(`BGP_NOTIFY_CEASE_*`), `frr bgpd/bgp_fsm.c`.

```frr
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 shutdown message Upgrading to new hardware, back at 14:00 UTC
```

## GoBGP

Cease subcodes are sent for administrative shutdown, peer de-configured,
prefix limit, configuration change and Hard Reset. A communication string
can go with an administrative reset (`gobgp neighbor ADDR reset --reason
"..."`) or shutdown (the deprecated `shutdown --reason`, or the gRPC
`DisablePeer` call's `communication` field); `gobgp neighbor ADDR disable`
itself sends none. The CLI and `newAdministrativeCommunication` cap it at
128 octets (`BGP_ERROR_ADMINISTRATIVE_COMMUNICATION_MAX`), the RFC 8203
limit. For RFC 6608 only subcode 1 (unexpected message in OpenSent) is
used; the OpenConfirm and Established subcodes are defined but not sent.
Sources: `gobgp docs/sources/cli-command-syntax.md` (§ 2.2),
`gobgp cmd/gobgp/neighbor.go`, `gobgp pkg/server/util.go`,
`gobgp pkg/server/fsm.go`, `gobgp pkg/packet/bgp/bgp.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-as = 64501
# gobgp neighbor 198.51.100.2 reset --reason "Upgrading to new hardware"
```

## bgpfc

`done`: every row of COMPLIANCE.md "RFC 4486 / 6608 / 9003" is done.
`crates/bgpfc-wire/src/error.rs` and `notification.rs` encode every
subcode; the FSM sends the RFC 6608 subcode with the message type as
data. `bgpfcctl clear neighbor ADDR MESSAGE` (and `POST
/v1/neighbors/{addr}/clear?message=TEXT`) resets the session with a
Shutdown Communication; the control plane refuses more than 128 octets
because it cannot tell which peers support RFC 9003, while the codec
accepts 255 on receipt. Received communications are logged at warn;
invalid UTF-8 is logged, never interpreted. Damping after Shutdown,
De-configured, Rejected and Out of Resources bounds restarts
(`restart-limit`). There is no persistent shutdown command
(docs/control.md).

## Differences that matter

- Maximum outgoing communication: BIRD 255 octets, GoBGP 128, bgpfc 128
  (by choice); FRR's limit was not checked.
- GoBGP's `disable` sends no communication; use `reset --reason` or the
  API. bgpfc only sends it with a reset (the session comes back).
- RFC 6608: BIRD sends the subcode without data, bgpfc with the message
  type as data, GoBGP only in OpenSent.
- Only BIRD can stay down automatically after receiving selected Cease
  subcodes (`disable after cease`).
