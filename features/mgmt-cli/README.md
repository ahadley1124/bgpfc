# Operator CLI

The command-line client an operator uses to look at a running routing
daemon and act on it: show sessions and routes, reset neighbors, reload
configuration, toggle debugging. The three projects differ in style (a
thin client over a control socket, an IOS-like shell, a gRPC client), in
whether the CLI also configures the daemon, and in how access is limited.

## Standards

| Document | Title | Notes |
|---|---|---|
| (none) | | CLIs are not standardised; the commands call protocol actions such as RFC 2918 route refresh or RFC 9003 shutdown communication |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `birdc` / `birdcl` over a Unix socket; show/control only, config stays in the file |
| FRR 10.9-dev | yes | `vtysh` (all daemons) and per-daemon telnet VTYs; IOS-style modes; CLI is also the config language |
| GoBGP 4.11 | yes | `gobgp` over gRPC; can add neighbors, routes and policies at runtime |
| bgpfc | done | `bgpfcctl` over a Unix socket (`docs/control.md`); show and a few actions |

## BIRD

`birdc` connects to the control socket (`bird.ctl`, or `-s PATH`; more
sockets with `cli "PATH" { restrict; }`) and offers readline editing and
`?` help; `birdcl` is the same without readline. Commands: `show status`,
`show protocols [all]`, `show route [for|in PREFIX] [table T] [filter
F|where C] [export|preexport|noexport P] [protocol P] [all|count|stats]`,
`show bfd sessions`, `show ospf ...`, `show symbols`, `show memory`;
actions `enable|disable|restart NAME|"PATTERN"|all`, `reload filters [in|out]`,
`configure [soft] [timeout]`, `configure confirm|undo|check`, `debug`,
`mrt dump table`, `dump ...`, `eval`, `down`. Configuration is never typed
at the CLI: it is the file, re-read by `configure`. Output is text with
numeric reply codes (`-v` shows them, `doc/reply_codes`); there is no
JSON. Access: anyone who can open the socket (by default the group given
with `bird -g`) gets full control; `birdc -r` or a `restrict` socket allow
only read-only commands. Sources: `bird doc/bird.sgml` (§ "Remote control",
§ "Privileges"), `bird client/client.c`, `bird doc/reply_codes`.

```
$ birdc -r show route for 192.0.2.0/24 all
$ birdc show protocols all transit
$ birdc configure timeout 120
$ birdc configure confirm
```

## FRR

`vtysh` talks to every daemon's Unix VTY socket and merges them into one
IOS-like shell with view, enable and config modes; `vtysh -c "CMD"` runs
one command, `-b` loads `frr.conf`, `-w` writes it. Each daemon can also
serve a telnet VTY (bgpd on port 2605, `-A` address, `-P 0` disables it),
which needs a `password`, with `enable password` guarding enable mode.
Most `show` commands take `json`. BGP examples: `show bgp summary`, `show
bgp ipv4 unicast PREFIX`, `show bgp neighbors PEER advertised-routes`,
`clear bgp PEER soft in`, `debug bgp updates`. Access to `vtysh` is
membership of the VTY group (`--enable-vty-group`, usually `frrvty`);
`vtysh -u` and PAM exist but the docs say they give no security
guarantees. `terminal monitor` streams logs, `exec-timeout` limits idle
sessions. Sources: `frr doc/user/vtysh.rst`, `frr doc/user/basic.rst`
(§ "VTY Overview"), `frr doc/manpages/common-options.rst`.

```
$ vtysh -c "show bgp ipv4 unicast summary json"
$ vtysh
router# show bgp neighbors 203.0.113.1 received-routes
router# clear bgp 203.0.113.1 soft in
router# configure terminal
router(config)# router bgp 65000
router(config-router)# neighbor 203.0.113.1 shutdown message maintenance window
```

## GoBGP

`gobgp` is a gRPC client of `gobgpd` (default `127.0.0.1:50051`, `-u`/`-p`,
`--target unix:///path` for a Unix socket, `--tls` with a CA). Its pattern
is `gobgp SUBCOMMAND OBJECT OPTS`: `global` (RIB add/del/show), `neighbor`
(show, `add`/`update`/`del`, `reset`, `softresetin`, `softresetout`,
`enable`/`disable`, `adj-in`/`adj-out`/`local`), `policy`, `vrf`,
`monitor` (stream RIB or neighbor changes), `mrt`, `rpki`, `bmp`,
`log-level`, `keychain`. `-j` gives JSON. Unlike the others, the CLI can
change the running configuration (add neighbors, policies, routes), but
those changes are not written back to the config file. Access control is
the gRPC listener's: `--api-hosts` (default `:50051`, every address) and
optional mutual TLS (`--tls`, `--tls-client-ca-file`); there is no
read-only mode. Sources: `gobgp docs/sources/cli-command-syntax.md`,
`gobgp docs/sources/cli-operations.md`, `gobgp cmd/gobgp/root.go`,
`gobgp cmd/gobgpd/main.go`.

```
$ gobgp neighbor
$ gobgp -j neighbor 203.0.113.1 adj-in 192.0.2.0/24
$ gobgp neighbor 203.0.113.1 softresetin -a ipv6
$ gobgp global rib add 198.51.100.0/24 -a ipv4
$ gobgp monitor global rib
```

## bgpfc

Done. `bgpfcctl [-s SOCKET] COMMAND` speaks a one-request-per-connection
line protocol (`+ok` / `-error:` then a body ending in `.`) over the Unix
socket set by `control { socket PATH; }`. Commands: `show status`, `show
neighbors`, `show neighbor ADDR`, `show routes [ipv4|ipv6] [PREFIX]
[held]`, `show fib`, `show rpki`, `show rpki transitions`, `show rpki
validate PREFIX ASN`, `clear neighbor ADDR [soft|MESSAGE]` (RFC 4486
Administrative Reset, RFC 2918 route refresh, RFC 9003 shutdown
communication), `reload`, `fib mode dry-run|install`, and `stats` in
profiling builds. Output is text; the same data is JSON over the HTTP API
(`mgmt-api-and-embedding`). Configuration is the file only. The socket has
no access levels of its own: whoever the file system lets open it has full
control; the HTTP side has `writes yes|no` and a bearer token. Sources:
`docs/control.md`, `crates/bgpfcctl/`, `crates/bgpfcd/src/control.rs`.

```
$ bgpfcctl show neighbors
$ bgpfcctl show routes ipv4 192.0.2.0/24
$ bgpfcctl clear neighbor 198.51.100.1 "maintenance until 14:00"
$ bgpfcctl reload
```

## Differences that matter

- Configuration from the CLI: FRR (CLI is the config language, saved with
  `write`) and GoBGP (runtime-only, lost on restart unless also in the
  file); BIRD and bgpfc only re-read the file.
- Read-only access: BIRD has `birdc -r` and `restrict` sockets; FRR's
  `vtysh -u` is explicitly not a security boundary; GoBGP and bgpfc's
  socket have none (bgpfc's HTTP API is read-only unless `writes yes`).
- Network exposure: FRR telnet VTYs and GoBGP gRPC listen on TCP by default
  (gRPC on all addresses); BIRD and bgpfc use only Unix sockets for the CLI.
- Machine-readable output: FRR `json`, GoBGP `-j`, bgpfc through HTTP/JSON;
  BIRD only text with reply codes.
- Safe reconfiguration: only BIRD has `configure timeout` with automatic
  undo (`mgmt-config-reload`).
