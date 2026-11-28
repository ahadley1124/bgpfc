# Configuration reload

Applying a changed configuration to a running daemon without restarting it.
The hard part is deciding, per change, whether it can be applied in place,
needs routes re-evaluated (soft reconfiguration: re-run import policy on a
stored Adj-RIB-In, or ask the peer with route refresh), or forces a BGP
session reset because it changes something negotiated in OPEN. Safe
mechanisms (dry runs, commit/rollback, confirm timers) matter because a bad
reload can cut off the operator's own access.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2918 | Route Refresh Capability for BGP-4 | re-import without a stored Adj-RIB-In |
| RFC 7313 | Enhanced Route Refresh Capability for BGP-4 | BIRD lists it; marks refresh start and end |
| RFC 4486 | Subcodes for BGP Cease Notification Message | §4 "Peer De-configured", "Other Configuration Change" for resets a reload causes |
| RFC 4271 §3 | A Border Gateway Protocol 4 (BGP-4) | policy changes should be applied from the Adj-RIB-In |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `configure [soft] [timeout]`, `confirm`, `undo`, `check`; SIGHUP; documented per-option reload vs restart |
| FRR 10.9-dev | yes | CLI changes apply live; `frr-reload.py` diffs a file into vtysh commands; `mgmtd` candidate/commit/rollback for its backends only |
| GoBGP 4.11 | partial | SIGHUP or `--config-auto-reload`; neighbors, peer groups, policies, keychains; global, RPKI, BMP, MRT and zebra settings are not reloaded |
| bgpfc | done | SIGHUP, `bgpfcctl reload`, `POST /v1/reload`; diff applied, sessions reset only for session parameters (`docs/control.md`, "Reload") |

## BIRD

`configure ["FILE"]` (or SIGHUP) parses the new file and switches to it;
protocols are reconfigured in place where possible and restarted
otherwise. For BGP, the user guide lists which channel options cause a
re-import (`import`, `preference`, `gateway`, ...: needs route refresh or
`import table`, else a restart), which cause a re-export (`export`, `next
hop self`, ...), and which protocol and channel options force a restart
(router id, most BGP options, `add paths`, `import table`, ...).
`configure soft` applies the file but does not reload filters, leaving
`reload filters [in|out] NAME [partial PREFIX]` to the operator.
`configure timeout [N]` arms a timer (default 300 s) after which BIRD reverts unless
`configure confirm` arrives; `configure undo` reverts once; `configure
check` and `bird -p` only parse. Sources: `bird doc/bird.sgml` (§ "Remote
control" › `configure`, `reload`; § "BGP" › "Reconfiguration").

```
$ birdc configure check
$ birdc configure timeout 120
$ birdc configure confirm
$ birdc reload filters in transit
```

## FRR

Configuration is a stream of CLI commands applied as they are entered; the
running config lives in the daemons and `write memory` saves it. For files,
`frr-reload.py --test|--reload FILE` reads `show running-config`, computes
the commands that turn it into FILE, and runs them through vtysh
(`frrinit.sh reload` / `systemctl reload frr` call it). For BGP, route-map
edits are applied after `bgp route-map delay-timer` (5 s by default,
`bgpd/bgp_vty.c`); a new inbound policy needs `clear bgp PEER soft in`
(route refresh) or `soft-reconfiguration inbound`; changes to OPEN
parameters reset the session. `mgmtd` adds candidate and running
datastores with `mgmt commit check|apply|abort` and rollback over the last
10 commits, but only for its backend daemons (staticd, ripd, ripngd,
zebra), not bgpd. `--tcli` enables a transactional CLI mode. Sources:
`frr doc/user/frr-reload.rst`, `frr doc/user/mgmtd.rst`,
`frr doc/user/bgp.rst` (`soft-reconfiguration inbound`),
`frr tools/frrinit.sh.in`, `frr bgpd/bgp_vty.c`.

```
$ /usr/lib/frr/frr-reload.py --test /etc/frr/frr.conf
$ /usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf
$ vtysh -c "clear bgp 203.0.113.1 soft in"
```

## GoBGP

`gobgpd -f FILE` re-reads the file on SIGHUP, or on every change with
`--config-auto-reload` (rate-limited to one reload per 100 ms); `gobgpd
-d` only checks it. `config.UpdateConfig` applies: policy definitions and
the global policy assignment, TCP-AO keychains, peer groups, dynamic
neighbors, and neighbors added, deleted or updated. An update that changes
what goes into OPEN (or `peer-as`, or admin state) deletes and re-adds the
neighbor, resetting it with a Cease; a policy or AS-path option change
triggers a soft reset in across all peers, from the stored Adj-RIB-In.
`[global]`, `[[rpki-servers]]`, `[[bmp-servers]]`, `[[mrt-dump]]` and
`[zebra]` are read only at start (`InitialConfig`), so changing them needs
a restart or the gRPC API. A file that fails to parse is logged and
ignored. Sources: `gobgp cmd/gobgpd/main.go`, `gobgp pkg/config/config.go`,
`gobgp pkg/server/server.go` (`updateNeighbor`),
`gobgp tools/contrib/centos/gobgpd.service`.

```
$ gobgpd -f /etc/gobgpd/gobgpd.conf -d          # syntax check
$ kill -HUP $(pidof gobgpd)
$ gobgpd -f /etc/gobgpd/gobgpd.conf --config-auto-reload
```

## bgpfc

Done. SIGHUP, `bgpfcctl reload` and `POST /v1/reload` re-read the `-c`
file; one that fails to parse, validate or compile leaves the running
configuration alone (`bgpfcd --check` is the dry run). Otherwise the diff
is applied: new neighbors start, removed ones get Cease / Peer
De-configured, ones with changed session parameters get Cease / Other
Configuration Change and restart (RFC 4486). A changed import policy is
applied at once to the routes kept in the Adj-RIBs-In (`Rib::reimport`,
RFC 4271 §3), and a ROUTE-REFRESH goes only for families where import
policy dropped a route since the session came up or the family was last
asked for; a changed export policy sends the difference without a refresh.
`advertisement-interval`, `maximum-prefix`, `fib { mode }`, `log { level
}`, `rpki` enforcement, startup and keep-alive settings apply in place; a
changed cache list restarts the RTR client, keeping its VRPs until a new
cache sends a full set. `router-id` and `local-as` changes are refused;
`listen`, `control`, `fib { table|protocol }` wait for a restart. There is
no confirm/rollback timer. Sources: `docs/control.md` ("Reload"),
`docs/config.md`, AGENTS.md §3 ("Config"), `crates/bgpfc-config/`.

```
$ bgpfcd -c /etc/bgpfc/bgpfc.conf --check && bgpfcctl reload
```

```
2026-10-22T12:34:56.789Z INFO  msg="rib: re-import" peers=198.51.100.1 routes=950000 changed=950000 held=0 released=0 dropped=12 best_changed=930000 refresh=none
```

## Differences that matter

- Rollback: BIRD has `configure timeout` + `confirm`/`undo`; FRR has commit
  rollback only for mgmtd backends (not bgpd); GoBGP and bgpfc have none.
- Import policy change: BIRD re-imports via route refresh or `import table`;
  FRR needs a manual `clear bgp ... soft in` unless soft-reconfiguration
  is on; GoBGP soft-resets all peers from its Adj-RIB-In; bgpfc re-imports
  from kept routes and refreshes only where routes were dropped.
- Scope: GoBGP ignores changes to global, RPKI, BMP, MRT and zebra
  sections on reload; bgpfc refuses `router-id`/`local-as` changes and
  defers listeners and control sockets; BIRD and FRR can change almost
  anything, with restarts where needed.
- Diffing: BIRD, GoBGP and bgpfc diff inside the daemon; FRR's file reload
  is an external Python script that replays CLI commands, so its result
  depends on the script's understanding of each command.
