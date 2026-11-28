# Send hold timer

The hold timer detects a peer that stops sending; it does not detect a
peer that keeps sending KEEPALIVEs but stops reading. Then the TCP window
closes, our UPDATEs and KEEPALIVEs queue forever and the session stays
Established while carrying nothing. RFC 9687 adds a SendHoldTimer: if no
message could be written for SendHoldTime, the speaker closes the session
(optionally with NOTIFICATION code 8, "Send Hold Timer Expired").

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 9687 | Border Gateway Protocol 4 (BGP-4) Send Hold Timer | default: greater of 8 minutes and twice the Hold Time (§6); error code 8 |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `send hold time`, default 2 × hold time; no NOTIFICATION on expiry |
| FRR 10.9-dev | partial | `bgpd`; fixed 2 × hold time, checked when queueing; not configurable or documented |
| GoBGP 4.11 | no | no send-side timer in Established |
| bgpfc | done | COMPLIANCE.md "RFC 7607 / 9072 / 9687 / 9774" (9687 rows) |

## BIRD

`send hold time N` sets the limit; the effective value scales with the
negotiated hold time like `keepalive time` does; `0` disables it; the
default is twice the hold time. A configured value below `hold time` is
rejected. On expiry BIRD logs error 8/0, stores it as the last error and
closes without sending a NOTIFICATION ("Like bgp_error() but without
NOTIFICATION"). `disable rx` exists only for testing the feature.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration"),
`bird proto/bgp/bgp.c` (`bgp_send_hold_timeout`, config check "Send hold
time must be zero or at least hold time"), `bird proto/bgp/packets.c`.

```bird
protocol bgp peer1 {
	local as 64500;
	neighbor 198.51.100.2 as 64501;
	hold time 90;
	send hold time 480;
	ipv4 { import all; export none; };
}
```

## FRR

There is no timer object: each time `bgp_packet_add` queues a message, it
compares the time since the output queue last made progress with twice
the hold time. Past one hold time it warns ("peer overloaded?"); past two
it sends NOTIFICATION code 8 and stops the session through the FSM. With
hold time 0 the check is off. The value is not configurable and the user
guide does not describe it; the VRF summary output (`print_bgp_vrfs`)
prints it as "Send-Hold (2x hold, SendQ)". RFC 9687 is in the supported-RFC list.
Sources: `frr bgpd/bgp_packet.c` (`bgp_packet_add`),
`frr bgpd/bgp_fsm.c` (`bgp_event_stop_with_notify`),
`frr bgpd/bgp_vty.c`, `frr doc/user/about.rst`.

```frr
! controlled only through the hold time
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 timers 30 90
```

## GoBGP

No send hold timer was found: no configuration key, no error code 8
constant, and Established writes in `sendMessageloop` carry no write
deadline (one-second deadlines exist only while the session is being
set up). A peer that stops reading blocks the writer until TCP gives up.
Sources: `gobgp pkg/server/fsm.go`, `gobgp pkg/config/oc/bgp_configs.go`.

## bgpfc

`done`: every 9687 row in COMPLIANCE.md is done. `send-hold-time N | off`
per neighbor (docs/config.md); the default is the greater of 480 s and
twice the hold time, as RFC 9687 §6 suggests; a non-zero value must exceed
the hold time. The timer starts on entering Established, restarts on every
message sent and stops when the hold time is zero; on expiry the FSM sends
NOTIFICATION 8/0, logs an error and goes to Idle
(`crates/bgpfc-fsm/src/machine.rs`, event 29). AGENTS.md §4 makes it a
requirement ("A peer that stops reading must not wedge us").

```
neighbor 198.51.100.2 {
    remote-as 64501;
    import all;
    export all;
    hold-time 90;
    send-hold-time 480;
}
```

## Differences that matter

- Default: bgpfc max(480 s, 2 × hold), the RFC's suggestion; BIRD and FRR
  2 × hold, which is shorter (180 s for a 90 s hold).
- On expiry FRR and bgpfc send NOTIFICATION code 8; BIRD only logs it.
- Only BIRD and bgpfc can configure or disable it independently of the hold
  time.
- A GoBGP speaker can be wedged by a peer that stops reading.
