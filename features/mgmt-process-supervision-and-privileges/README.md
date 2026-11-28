# Process supervision and privileges

A routing daemon needs a few privileged operations (bind TCP 179, write
the kernel routing table, raw sockets for some IGPs) but should not run as
root, since it parses untrusted input from neighbors all day. It also has
to be restarted when it crashes or hangs, without flapping. This page
covers how each project drops privileges, which Linux capabilities it keeps,
and what supervises it.

## Standards

| Document | Title | Notes |
|---|---|---|
| (none) | | Linux `capabilities(7)`, systemd `sd_notify` and service units; no IETF document applies |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `-u`/`-g` drop to a user keeping `CAP_NET_*`; internal I/O-loop watchdog; external supervision (systemd unit in `distro/`) |
| FRR 10.9-dev | yes | each daemon drops to `frr` with libcap and raises capabilities briefly; `watchfrr` supervises all daemons; systemd watchdog |
| GoBGP 4.11 | partial | no privilege handling in code; the contrib systemd unit runs it as `gobgpd` with `CAP_NET_BIND_SERVICE`; `--sdnotify`; no supervisor of its own |
| bgpfc | done | capability check from `/proc/self/status` or root-then-drop with `--user`; `contrib/bgpfcd.service`; supervises its Routinator sidecar |

## BIRD

Started as root with `-u USER -g GROUP`, BIRD switches to that user and
keeps only `CAP_NET_BIND_SERVICE`, `CAP_NET_BROADCAST`, `CAP_NET_ADMIN` and
`CAP_NET_RAW` (`PR_SET_KEEPCAPS`, then `setresuid`). The control socket is
created before the drop, the config file is read after it; members of the
group can use `birdc`. Alternatively it can be started unprivileged by an
external tool that grants the `CAP_NET_*` capabilities. There is no
process supervisor: the distribution units restart it on failure
(`Restart=on-failure`) and run `bird -p` first to check the config. Inside
the process, `watchdog warning` (default 5 s) logs a slow I/O loop
iteration and `watchdog timeout` aborts BIRD when one exceeds it (off by
default), so the service manager can restart it. Sources:
`bird doc/bird.sgml` (§ "Privileges", § "Running BIRD", § "Global options"
› `watchdog`), `bird sysdep/linux/syspriv.h`,
`bird distro/pkg/deb/bird3.bird.service`.

```
[Service]
Type=simple
ExecStartPre=/usr/sbin/bird -p
ExecStart=/usr/sbin/bird -f -u bird -g bird
ExecReload=/usr/sbin/birdc configure
Restart=on-failure
```

## FRR

Each daemon switches to the build-time user and group (`--enable-user`,
`--enable-group`, default `frr`; `-u` at run time) shortly after start,
and with libcap keeps only the capabilities it declares, raised only around
the calls that need them: bgpd declares `CAP_NET_BIND_SERVICE`,
`CAP_NET_RAW`, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`; zebra `CAP_NET_ADMIN`,
`CAP_SYS_ADMIN`, `CAP_NET_RAW` (plus three more in DPDK builds). VTY sockets belong to the
`--enable-vty-group` group. `watchfrr` supervises the daemons: it connects
to each daemon's VTY socket, sends echo commands every `-i` (5 s), treats
no answer within `-t` (10 s) or EOF as failure, and restarts the daemon
with a back-off between `--min-restart-interval` (60 s) and
`--max-restart-interval` (600 s); `--dry` only monitors, `watchfrr ignore
DAEMON` pauses it. `watchfrr` reports status to systemd (`frr.service`
uses `WatchdogSec=60s`, `Restart=always`) and writes the integrated config
on behalf of `vtysh`. Sources: `frr doc/user/watchfrr.rst`,
`frr doc/manpages/frr-watchfrr.rst`, `frr doc/user/installation.rst`,
`frr bgpd/bgp_main.c`, `frr zebra/main.c`, `frr tools/frr.service.in`.

```
# /etc/frr/daemons
bgpd=yes
bfdd=yes
watchfrr_options="--min-restart-interval 30 --max-restart-interval 300"
```

```
$ vtysh -c "show watchfrr"
```

## GoBGP

`gobgpd` has no user switching or capability code
(`cmd/gobgpd/main.go`, `pkg/`); the getting-started guide runs it with
`sudo`. The contributed systemd unit runs it as user `gobgpd` with
`AmbientCapabilities=CAP_NET_BIND_SERVICE` (enough to listen on 179; FIB
programming is delegated to zebra, so no `CAP_NET_ADMIN`), `Type=notify`
with `--sdnotify`, `ExecStartPre=gobgpd -d` as a config check and
`ExecReload` sending SIGHUP. It has no watchdog or supervisor of its own and
sets no `Restart=` in that unit. SIGUSR1 forces a garbage collection and
frees memory to the OS. Sources: `gobgp docs/sources/getting-started.md`,
`gobgp tools/contrib/centos/gobgpd.service`,
`gobgp tools/contrib/centos/README.md`, `gobgp cmd/gobgpd/main.go`,
`gobgp cmd/gobgpd/util.go`.

```
[Service]
Type=notify
ExecStartPre=/usr/bin/gobgpd -f /etc/gobgpd/gobgpd.conf -d
ExecStart=/usr/bin/gobgpd -f /etc/gobgpd/gobgpd.conf --sdnotify
ExecReload=/usr/bin/kill -HUP $MAINPID
User=gobgpd
Group=gobgpd
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## bgpfc

Done (AGENTS.md §3, "Privileges"). Two modes: (A) start unprivileged with
ambient capabilities; bgpfcd parses `CapEff` from `/proc/self/status` and
names what is missing (`CAP_NET_BIND_SERVICE` for a port below 1024,
`CAP_NET_ADMIN` for `fib { mode install; }`); (B) start as root with
`--user USER [--group GROUP]`: listeners and the netlink socket are opened
first, then `setgroups`, `setgid`, `setuid`, and bgpfcd checks that
`setuid(0)` now fails. All syscalls go through `bgpfc-sys`.
`contrib/bgpfcd.service` uses mode A with `CapabilityBoundingSet`,
`NoNewPrivileges`, `ProtectSystem=strict` and related hardening,
`ExecStartPre=bgpfcd --check`, `Restart=on-failure` and `KillMode=mixed`.
bgpfcd does not supervise itself, but with `rpki { mode sidecar; }` it
supervises Routinator: spawned after the privilege drop with no
capabilities, `PR_SET_PDEATHSIG`, its own process group, restart back-off
(`restart-backoff`, `stable-after`, `failure-threshold` raising an alarm),
and an ordered stop at SIGTERM. Sources: `README.md`, `docs/config.md`
("Command line", "RPKI"), `contrib/bgpfcd.service`, `crates/bgpfc-sys/`,
`crates/bgpfc-sidecar/`.

```
[Service]
User=bgpfc
Group=bgpfc
ExecStartPre=/usr/local/bin/bgpfcd -c /etc/bgpfc/bgpfc.conf --check
ExecStart=/usr/local/bin/bgpfcd -c /etc/bgpfc/bgpfc.conf
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
Restart=on-failure
AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN
NoNewPrivileges=yes
```

## Differences that matter

- Capability sets: BIRD keeps four `CAP_NET_*`; FRR's bgpd also declares
  `CAP_SYS_ADMIN` (VRF/namespace work) but raises them only briefly; GoBGP
  needs only `CAP_NET_BIND_SERVICE` because zebra owns the FIB; bgpfc
  needs `CAP_NET_BIND_SERVICE` and `CAP_NET_ADMIN`.
- Who drops privileges: BIRD, FRR and bgpfc (mode B) do it in-process;
  GoBGP relies entirely on the service manager.
- Supervision: only FRR ships a supervisor (`watchfrr`) that also detects
  hung daemons; BIRD can abort itself on a stuck loop; GoBGP and bgpfc rely
  on systemd. bgpfc supervises its own Routinator child.
- Liveness to systemd: FRR (through watchfrr, with a watchdog) and GoBGP
  (`--sdnotify`, readiness only) speak `sd_notify`; BIRD and bgpfc run as
  `Type=simple`.
