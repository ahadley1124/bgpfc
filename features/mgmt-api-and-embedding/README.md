# Management API and embedding

How other programs, rather than people, drive a routing daemon: a
structured API (gRPC, NETCONF/RESTCONF on YANG models, HTTP/JSON), a stable
control-socket protocol, or linking the daemon in as a library. Operators
and controllers use it to provision neighbors and routes from automation,
inject routes for DDoS mitigation or SDN, and read state without scraping
CLI text.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 7950 | The YANG 1.1 Data Modeling Language | FRR's northbound models |
| RFC 6241 | Network Configuration Protocol (NETCONF) | FRR only through the Sysrepo plugin and an external NETCONF server |
| RFC 8040 | RESTCONF Protocol | same as NETCONF |
| draft-ietf-idr-bgp-model | YANG Model for Border Gateway Protocol (BGP-4) | none of the three uses it; GoBGP's config follows OpenConfig, FRR has its own `frr-bgp.yang` |
| (none) | gRPC / protobuf | GoBGP's API and FRR's northbound gRPC are project-defined |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | text protocol on the control socket with numeric reply codes; no structured API, no library |
| FRR 10.9-dev | partial | northbound gRPC (`-M grpc`, experimental, localhost, no TLS) and Sysrepo plugin over YANG; `mgmtd`; bgpd's core BGP config is not YANG-backed |
| GoBGP 4.11 | yes | full gRPC API (`proto/api/gobgp.proto`, 59 RPCs) and the Go package `pkg/server` as an embeddable library |
| bgpfc | partial | loopback HTTP/1.1 JSON API (`docs/control.md`), read-only unless `writes yes`; no gRPC, no YANG, not a library |

## BIRD

Programs talk to `bird.ctl` exactly as `birdc` does: send a command line,
read lines prefixed with a four-digit reply code (`0xxx` success, `1xxx`
table entry, `2xxx` heading, `8xxx`/`9xxx` errors, `+` spontaneous output).
The user guide says this format "is stable (see the programmer's
documentation)" so own applications can use it. The payload of `show`
commands is the human text, so clients parse it (BIRD 3 offers `cli ...
{ v2 attributes; }` to keep BIRD 2's attribute layout for such parsers).
There is no JSON, no YANG, no way to add routes except through
configuration (e.g. `static`) and `configure`. Sources: `bird doc/bird.sgml`
(§ "Remote control"), `bird doc/reply_codes`, `bird client/`.

```bird
cli "/run/bird/bird-ro.ctl" { restrict; };
cli "/run/bird/bird-v2.ctl" { v2 attributes; };
```

## FRR

FRR's "northbound" layer maps YANG models (`yang/frr-*.yang`) to daemon
callbacks. Frontends: the CLI itself, the gRPC plugin (`--enable-grpc` at
build, `-M grpc[:PORT]` per daemon, default port 50051; get/set config as
JSON/XML/XPath, candidate/commit/lock, YANG RPCs, no notifications; "only
localhost connections with no SSL/TLS"), and the Sysrepo plugin
(`--enable-sysrepo`), through which an external NETCONF/RESTCONF server can
reach FRR. `mgmtd` centralises candidate/running datastores, commits and
rollback for its backends, which in this tree are `staticd`, `ripd`,
`ripngd` and `zebra` (`mgmt_be_client_create` callers). `bgpd` registers
only the filter, interface, route-map, VRF and BGP route-map models
(`bgpd/bgp_main.c`): `frr-bgp.yang` ships in `yang/` but core BGP
configuration (neighbors, address families) is not served through the
northbound by bgpd, so for BGP automation the practical API is `vtysh -c`
with `json` output. Sources: `frr doc/user/grpc.rst`,
`frr doc/user/mgmtd.rst`, `frr doc/user/installation.rst`,
`frr lib/northbound_grpc.cpp`, `frr bgpd/bgp_main.c`.

```
# /etc/frr/daemons
staticd_options="-A 127.0.0.1 -M grpc:50052"
bgpd_options="   -A 127.0.0.1 -M grpc:50051"
```

## GoBGP

The gRPC API is GoBGP's primary interface: the `gobgp` CLI is just a
client. `proto/api/gobgp.proto` defines peers and peer groups (add, update,
delete, reset, enable/disable), dynamic neighbors, paths (`AddPath`,
`AddPathStream`, `DeletePath`, `ListPath`), VRFs, policies and defined
sets, RPKI, BMP, MRT, zebra, TCP-AO keychains, `SetLogLevel`, and
`WatchEvent` for streaming peer and table changes. `gobgpd` serves it on
`--api-hosts` (default `:50051`, or `unix://PATH`) with optional TLS and
client-CA checking. Bindings are generated from the protos for any
language (`docs/sources/grpc-client.md` shows Python and C++). The same
operations are Go methods on `server.BgpServer` (`pkg/server`), so a Go
program can embed the whole BGP speaker, with `ListenPort: -1` for no TCP
listener (`docs/sources/lib.md`). Sources: `gobgp docs/sources/lib.md`,
`gobgp docs/sources/grpc-client.md`, `gobgp proto/api/gobgp.proto`,
`gobgp pkg/server/grpc_server.go`, `gobgp cmd/gobgpd/main.go`.

```toml
# gobgpd --api-hosts 127.0.0.1:50051 --tls --tls-cert-file /etc/gobgp/api.crt \
#   --tls-key-file /etc/gobgp/api.key --tls-client-ca-file /etc/gobgp/clients-ca.crt
[global.config]
  as = 65000
  router-id = "192.0.2.1"
```

```
$ gobgp -u 127.0.0.1 -p 50051 global rib add -a ipv4 198.51.100.0/24 community 65000:666
```

## bgpfc

Partial: an HTTP/1.1 JSON API in `bgpfc-control`, hand-written, that
mirrors `bgpfcctl` (`GET /v1/status`, `/v1/neighbors[/{addr}]`,
`/v1/routes?family=...&prefix=...&held=1`, `/v1/fib`, `/v1/rpki`,
`/v1/rpki/transitions`, `/v1/rpki/validate`; `POST /v1/reload`,
`/v1/neighbors/{addr}/clear`, `/v1/fib/mode/{install|dry-run}`). It binds
to loopback only (validation rejects anything else), answers writes with
403 unless `writes yes;`, can require `Authorization: Bearer` from a
`token-file`, caps request size, headers and connections, and has no TLS
(AGENTS.md §3, "Control plane"). Large listings stream without
`Content-Length`. There is no API to add neighbors, policies or routes:
configuration is the file plus `reload`. bgpfc is a daemon, not a library;
its crates are not published for embedding. Sources: `docs/control.md`
("HTTP API"), `docs/config.md` (`control`), `crates/bgpfc-control/`.

```
control {
    socket /run/bgpfc/bgpfc.sock;
    http {
        listen 127.0.0.1:8179;
        writes yes;
        token-file /etc/bgpfc/api-token;
    }
}
```

## Differences that matter

- Write coverage: GoBGP can do everything over gRPC (and lose it on
  restart unless also in the file); FRR's northbound covers some daemons
  well but not bgpd's core BGP config; BIRD and bgpfc have no write API
  beyond reload and per-neighbor actions.
- Route injection: only GoBGP has an API to add arbitrary paths
  (`AddPath`); the others need configuration changes.
- Security defaults: GoBGP listens on every address without
  authentication unless `--api-hosts`/`--tls` say otherwise; FRR gRPC is
  localhost without TLS; bgpfc is loopback with optional bearer token and
  writes off by default; BIRD is a Unix socket.
- Embedding: only GoBGP is designed as a library (`pkg/server`).
- Event streams: GoBGP `WatchEvent` and `gobgp monitor`; FRR gRPC has no
  notifications; BIRD and bgpfc have none.
