# Metrics, logging and debug tracing

How a daemon reports what it is doing: log lines (destinations, formats,
levels), on-demand debug tracing per protocol or per neighbor, and numeric
metrics that monitoring systems scrape (Prometheus) or error trackers
collect (Sentry). Operators need logs for incident review, debug flags to
troubleshoot one session without flooding the log, and metrics for
dashboards and alerting.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5424 | The Syslog Protocol | FRR extended log targets |
| RFC 3164 | The BSD syslog Protocol | BIRD `log udp`, FRR `rfc3164` / `local-syslog` formats |
| RFC 9003 | Extended BGP Administrative Shutdown Communication | §2 asks that a received shutdown communication be logged |
| (none) | Prometheus exposition format, systemd journal protocol | not IETF documents |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | `log` to file (with rotation), syslog, stderr, UDP syslog; `debug` flags per protocol, channel, table; no metrics endpoint |
| FRR 10.9-dev | partial | `log` file/syslog/stdout/monitor plus extended targets (RFC 5424, journald, Unix sockets); hundreds of `debug` commands; no metrics endpoint |
| GoBGP 4.11 | yes | slog JSON or text to stdout, runtime `log-level`; Prometheus `/metrics`; Sentry; no per-protocol debug flags |
| bgpfc | partial | `bgpfc-log`: one line per event to stderr, five levels, runtime change by reload; no syslog, no per-neighbor debug, no metrics endpoint (`stats` only in profiling builds) |

## BIRD

`log` lines pick a destination and message classes: `log "FILE" [LIMIT
"BACKUP"]` (size-based rotation), `log fixed "FILE" SIZE` (ring buffer),
`log syslog [name NAME]`, `log stderr`, `log udp ADDR [port N]` (RFC 3164),
each with `all` or a set of `info, warning, error, fatal, debug, trace,
remote, auth, bug`. Tracing is `debug` with `states, routes, filters,
interfaces, events, packets`, set globally (`debug protocols|channels|tables`)
or per protocol, channel or table, and changed at runtime with `birdc debug
NAME ...`; `debug commands` logs CLI use, `debug latency` and `watchdog
warning` report scheduler stalls. `birdc echo` copies log classes to the
CLI session. Counters are only in the CLI (`show protocols all`, `show
route count`, `show memory`): no Prometheus or SNMP. Sources:
`bird doc/bird.sgml` (§ "Global options" › `log`, `debug ...`, `watchdog`;
§ "Protocol options" › `debug`; § "Remote control" › `debug`, `echo`).

```bird
log "/var/log/bird/bird.log" 100000000 "/var/log/bird/bird.log.1" all;
log syslog { warning, error, fatal, auth, remote };
debug protocols { states };

protocol bgp transit {
	local as 65000;
	neighbor 203.0.113.1 as 64511;
	debug { states, events, packets };
	ipv4 { import all; export none; };
}
```

## FRR

Classic targets are `log file [FILE [LEVEL]]`, `log syslog [LEVEL]`, `log
stdout`, `log monitor` (vty sessions with `terminal monitor`), with
`log facility`, `log record-priority`, `log timestamp precision`, `log
daemon DAEMON file` for per-daemon files, `log filtered-file` with `log
filter-text` for grepping, and `log commands` to log CLI input. Messages
carry stable unique IDs (`log unique-id`). `log extended NAME` adds targets
with a `destination` (syslog `/dev/log`, journald, stdout/stderr/fd, file,
Unix socket) and a `format` (`rfc5424`, `rfc3164`, `local-syslog`,
`journald`). Debugging is per subsystem and often per neighbor or prefix:
`debug bgp neighbor-events`, `debug bgp updates [in|out] [PEER]`, `debug
bgp keepalives`, `debug rpki`, `debug bfd peer`, and so on; `show
debugging` lists what is on. No Prometheus endpoint exists in the tree;
metrics come from `show ... json`, SNMP (`mgmt-snmp`) or BMP. Sources:
`frr doc/user/basic.rst` (§ logging commands), `frr doc/user/extlog.rst`,
`frr doc/user/bgp.rst` (§ "Debugging").

```frr
log file /var/log/frr/frr.log informational
log syslog warnings
log timestamp precision 3
log extended journal
 destination journald
exit
!
debug bgp neighbor-events
debug bgp updates in 203.0.113.1
```

## GoBGP

`gobgpd` logs with Go's `log/slog` to stdout, JSON by default
(`--log-plain` for text), `--disable-stdlog` to silence it; there is no
syslog or file target, so systemd's journal or a log shipper collects
stdout. `--log-level` sets the start level and `gobgp log-level
LEVEL` (gRPC `SetLogLevel`) changes it at runtime; log records carry a
`Topic` and `Key` (e.g. the peer) but there are no per-protocol debug
switches. Metrics: a Prometheus endpoint on `--pprof-host` (default
`localhost:6060`) at `--metrics-path` (`/metrics`), with per-peer session
state, message counters by type, and routes received, accepted and
advertised per family, labelled with peer, peer group and description.
`--sentry-dsn` (with environment, sample rate, debug) reports errors to
Sentry. A library user passes its own `slog.Logger`. Sources:
`gobgp docs/sources/metrics.md`, `gobgp docs/sources/sentry.md`,
`gobgp cmd/gobgpd/main.go`, `gobgp cmd/gobgp/loglevel.go`.

```
$ gobgpd -f /etc/gobgpd/gobgpd.conf --log-level info --pprof-host 127.0.0.1:6060
$ gobgp log-level debug
$ curl -s 127.0.0.1:6060/metrics | grep bgp_peer_session_state
```

## bgpfc

Partial. `bgpfc-log` writes one line per event to stderr, `TIMESTAMP LEVEL
msg="..." key=value ...`, with UTC timestamps formatted by hand (AGENTS.md
§3, "Logging"). Levels are `error`, `warn`, `info`, `debug`, `trace`, set
by `log { level ...; }` or `--log-level`, and changed by a reload. Trace
adds FSM events and one line per announced or withdrawn prefix; the FIB
thread folds its work into a `fib: changes` line at most once a second;
RFC 9003 shutdown communications are logged at warn (COMPLIANCE.md RFC 9003
§2). There is no file or syslog target (systemd's journal takes stderr), no
per-neighbor or per-subsystem debug switch, and no metrics endpoint: counts
are in `bgpfcctl show neighbor` / the HTTP API, and profiling builds add
counters, histograms and memory figures to `bgpfcctl stats` and to
`msg="profile"` log lines, never over HTTP (`docs/PROFILING.md`).

```
log { level info; }
```

```
2026-10-03T12:34:56.789Z INFO  msg="session established" peer=198.51.100.1 hold=90
```

## Differences that matter

- Destinations: BIRD and FRR write files and syslog themselves (FRR also
  journald and RFC 5424); GoBGP and bgpfc write only to stdout/stderr.
- Debug granularity: FRR has per-subsystem and often per-peer debug
  commands; BIRD per protocol/channel with a few classes; GoBGP and bgpfc
  only a global level.
- Metrics: only GoBGP exposes Prometheus metrics; the others need an
  exporter that scrapes CLI JSON (FRR), CLI text (BIRD) or the HTTP API
  (bgpfc).
- Format: GoBGP logs JSON by default; bgpfc a fixed `key=value` line;
  BIRD and FRR free text (FRR with unique message IDs).
- Runtime changes: BIRD `birdc debug`, FRR `debug ...` in vtysh, GoBGP
  `gobgp log-level`; bgpfc needs a config edit and reload.
