# BGP graceful restart

Graceful restart (GR) lets a router restart its BGP process while its
forwarding plane keeps forwarding. The restarting speaker announces in its
OPEN that it can preserve forwarding state; the helper (receiving speaker)
keeps that speaker's routes as stale for the restart time instead of
withdrawing them, and drops the ones not re-advertised by End-of-RIB.
RFC 8538 extends this to sessions that end with a NOTIFICATION (N bit), and
adds a Hard Reset Cease subcode that opts out.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4724 | Graceful Restart Mechanism for BGP | capability 64, End-of-RIB, restarting and receiving speaker |
| RFC 8538 | Notification Message Support for BGP Graceful Restart | N bit, Cease / Hard Reset (subcode 9) |
| RFC 9494 | Long-Lived Graceful Restart for BGP | see `bgp-long-lived-graceful-restart` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | helper ("aware") by default; full GR with `graceful restart on` and `bird -R`; no RFC 8538 |
| FRR 10.9-dev | yes | `bgpd`: helper by default; restarting mode, per-peer modes, RFC 8538 on by default |
| GoBGP 4.11 | yes | helper and restarting (`gobgpd -r`), RFC 8538 opt-in with Hard Reset |
| bgpfc | yes | `graceful-restart yes` per neighbor, off by default; helper and restarting speaker, RFC 8538 with Hard Reset |

## BIRD

The protocol option `graceful restart on|off|aware` sets the role: `aware`
(default) advertises the capability and acts as helper only; `on` also
allows local restart, which can be narrowed per channel. `graceful restart
time` (default 120 s) is announced; `min/max graceful restart time` clamp
the neighbor's value; `require graceful restart` refuses peers without the
capability. Local restart is a daemon-wide procedure: BIRD is stopped with
the CLI command `graceful restart`, which keeps kernel routes, and started
with `-R`; protocols then refill tables and route propagation waits for
convergence, bounded by the global `graceful restart wait` (default 240 s).
The kernel protocol takes part via its own `graceful restart` option. BIRD
sets the Restart and Forwarding flags but never the N bit
(`proto/bgp/bgp.h` defines no flag for it), so RFC 8538 is not supported.
`bfd graceful` makes a BFD failure trigger GR instead of a hard down.
Sources: `bird doc/bird.sgml` (§ "Graceful restart"; § "BGP" ›
"Protocol configuration" › `graceful restart`), `bird proto/bgp/bgp.c`,
`bird proto/bgp/packets.c`.

```bird
graceful restart wait 240;

protocol kernel {
	ipv4 { export all; };
	graceful restart on;
}

protocol bgp core1 {
	local 192.0.2.1 as 65001;
	neighbor 192.0.2.2 as 65001;
	graceful restart on;
	graceful restart time 120;
	ipv4 { import all; export all; };
}
```

## FRR

GR has a global mode and a per-peer mode; the global default is helper.
`bgp graceful-restart` enables restarting mode, `neighbor PEER
graceful-restart | graceful-restart-helper | graceful-restart-disable`
overrides it per peer. Timers: `restart-time` (default 120),
`stalepath-time`, `select-defer-time` (route selection deferral on the
restarting side, RFC 4724 §4.1), `rib-stale-time`. `bgp graceful-restart
preserve-fw-state` sets the F bit for all families. `bgp graceful-restart
notification` (default on since 8.3) advertises the N bit; with it, a
NOTIFICATION or hold timer expiry starts GR, and `bgp
hard-administrative-reset` decides whether `clear bgp` sends a Hard Reset.
Dynamic capability can change GR parameters without a reset. `bgpd -K`
marks a planned restart. Sources: `frr doc/user/bgp.rst` (§ "Graceful
Restart", "BGP Per Peer Graceful Restart"), `frr bgpd/bgp_fsm.c`,
`frr bgpd/bgp_vty.c` (`BGP_GRACEFUL_NOTIFICATION` default).

```frr
router bgp 65001
 bgp graceful-restart
 bgp graceful-restart restart-time 120
 bgp graceful-restart stalepath-time 360
 bgp graceful-restart select-defer-time 240
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.3 remote-as 65003
 neighbor 192.0.2.3 graceful-restart-helper
```

## GoBGP

Per neighbor, `[neighbors.graceful-restart.config] enabled = true` makes
GoBGP a helper; adding `mp-graceful-restart` per AFI-SAFI and starting
`gobgpd -r` makes it a restarting speaker that defers advertisement of each
family until End-of-RIB from every peer or `deferral-time` (default 360 s).
`restart-time` defaults to the hold time. `notification-enabled = true`
advertises the N bit (RFC 8538); when both sides set it, GoBGP sends
prefix-limit, shutdown, de-configure, reset and BFD-down Ceases as Hard
Reset and keeps routes as stale on any other NOTIFICATION. Sending SIGTERM
makes gobgpd send NOTIFICATIONs, so helpers do not start GR. Sources:
`gobgp docs/sources/graceful-restart.md`, `gobgp internal/pkg/gr/`,
`gobgp pkg/server/fsm.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-as = 65002
  [neighbors.graceful-restart.config]
    enabled = true
    restart-time = 120
    deferral-time = 60
    notification-enabled = true
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"
    [neighbors.afi-safis.mp-graceful-restart.config]
      enabled = true
# restart with: gobgpd -f gobgpd.conf -r
```

## bgpfc

`graceful-restart yes;` per neighbor, off by default, with `restart-time`
(120 s) and `stale-time` (360 s). bgpfcd then advertises capability 64 with
the N bit, ends each initial update with End-of-RIB, and keeps the routes of a
session that ended as stale ones. The stale routes are still judged by origin
validation, import policy and next-hop resolution. After a crash in install
mode the kernel keeps the routes, and bgpfcd defers route selection until its
neighbors' End-of-RIB or the longest `restart-time`, then reconciles.
`bgpfcctl clear neighbor ADDR hard-reset` sends a Hard Reset, and so do a
shutdown and an exceeded prefix limit. `SIGTERM` is an administrative
shutdown that removes the routes, not a planned restart. Sources:
`docs/config.md` ("Graceful Restart"), `docs/control.md`,
`crates/bgpfc-rib/src/restart.rs`, `crates/bgpfcd/src/restart.rs`.

```
neighbor 192.0.2.2 {
  remote-as 65002;
  import ALL;
  export ALL;
  graceful-restart yes;
  restart-time 120;
  stale-time 360;
}
```

## Differences that matter

- Default role: BIRD (`aware`) and FRR (global helper) help neighbors out
  of the box; GoBGP does nothing until `graceful-restart.enabled` is set, and
  bgpfc nothing without `graceful-restart yes`.
- RFC 8538: on by default in FRR, with graceful restart in bgpfc, opt-in in
  GoBGP, absent in BIRD. Against
  BIRD, a NOTIFICATION always flushes routes.
- Restart signalling: BIRD uses the `graceful restart` CLI command plus
  `-R`, GoBGP `-r`, FRR `-K` plus `bgp graceful-restart`.
- GoBGP's default `restart-time` follows the hold time; BIRD and FRR use
  120 s.
