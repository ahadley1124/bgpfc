# Kernel FIB synchronisation

A routing daemon chooses routes, but the operating system forwards packets.
FIB synchronisation writes the daemon's selected routes into the kernel
forwarding table (on Linux over rtnetlink), removes them when they are
withdrawn, and optionally reads routes other programs installed. Operators
care about which kernel table is used, which `rtm_protocol` number the routes
carry (so `ip route show proto ...` and other daemons can tell them apart),
the kernel metric, and what happens to the routes when the daemon stops.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4271 §3.2, §9.1.2 | A Border Gateway Protocol 4 (BGP-4) | Loc-RIB routes go into the Routing Table; installing them is local policy |
| RFC 3549 | Linux Netlink as an IP Services Protocol | informational description of netlink |
| `rtnetlink(7)`, `<linux/rtnetlink.h>` | Linux route messages and `RTPROT_*` numbers | no RFC; implementation feature |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol kernel`; one instance per kernel table; tags routes `RTPROT_BIRD` (12) |
| FRR 10.9-dev | yes | `zebra` owns the FIB; per-protocol `rtm_protocol` numbers (BGP 186); FPM / dplane plugins for other forwarding planes |
| GoBGP 4.11 | partial | no FIB code of its own; sends best (or multipath) routes to an FRR/Quagga `zebra` over ZAPI |
| bgpfc | done | `bgpfc-fib` + `bgpfc-sys`; COMPLIANCE.md "RFC 4271" row "Loc-RIB routes are installed in the forwarding table" |

## BIRD

The Kernel protocol exports a BIRD table into one kernel table and
periodically scans the kernel table to repair drift. Every route BIRD writes
carries `rtm_protocol = RTPROT_BIRD`; there is no option to change it
(`bird sysdep/linux/netlink.c`). Routes from other sources are imported only
with `learn`; routes the kernel itself created (`proto kernel`) only with
`learn all`. Options: `persist` (leave routes at exit; default off),
`scan time` (default 60 s, `bird sysdep/unix/krt.c`), `kernel table`,
`metric` (default 32; 0 means "unset, use `krt_metric`"), `graceful restart`,
`merge paths` (ECMP from equal non-best routes, limit 16 by default) and
`netlink rx buffer`. Per-route attributes `krt_metric`, `krt_prefsrc`,
`krt_realm`, `krt_scope` and the TCP metrics (`krt_mtu`, `krt_congctl`, ...)
are set in the export filter; `krt_source` (the kernel protocol number) is
read-only. Only one kernel protocol per BIRD table, and an export filter
cannot change the gateway; both are worked around with another table and a
pipe. On Linux the protocol also takes IPv6 SADR and MPLS channels.
Sources: `bird doc/bird.sgml` (§ "Kernel"), `bird sysdep/unix/krt.c`,
`bird sysdep/linux/netlink.c`.

```bird
protocol kernel {
	learn;			# import alien routes
	persist;		# keep routes on exit
	scan time 10;
	metric 64;
	ipv4 {
		import all;
		export filter {
			krt_prefsrc = 192.0.2.1;
			accept;
		};
	};
}
```

## FRR

`zebra` holds the RIB of all daemons, selects across protocols by
administrative distance and programs the kernel through its dataplane
thread. Each source gets its own protocol number (`frr zebra/rt_netlink.h`:
BGP 186, IS-IS 187, OSPF 188, RIP 189, static 196, ...; tables and nexthop
groups use `RTPROT_ZEBRA`). Routes are installed with kernel metric 20
(`ROUTE_INSTALLATION_METRIC`, `frr zebra/rt.h`) so that route-replace
semantics work. Kernel routes from other programs appear as `K` routes and
can be redistributed; for them the top byte of the kernel metric is read as
administrative distance. Startup options: `-r/--retain` (keep routes at
exit), `-K TIME` (graceful-restart sweep of routes left from a previous run),
`--routing-table`, `-s` netlink buffer size, `--asic-offload`. Install
filtering uses `ip protocol PROTO route-map MAP` (with `set src` for the
preferred source). The FIB push interface (`-M fpm` or `-M dplane_fpm_nl`)
streams the FIB to an external Forwarding Plane Manager (default
127.0.0.1:2620, netlink or protobuf encoding), and `-M dplane_dpdk` programs
DPDK. Sources: `frr doc/user/zebra.rst` (§ "Administrative Distance",
"Route Replace Semantics", "zebra Route Filtering", "zebra FIB push
interface", "Dataplane Commands"), `frr doc/user/kernel.rst`,
`frr zebra/rt_netlink.c`.

```frr
ip prefix-list ANY seq 5 permit 0.0.0.0/0 le 32
route-map SETSRC permit 10
 match ip address prefix-list ANY
 set src 192.0.2.1
!
ip protocol bgp route-map SETSRC
!
fpm address 127.0.0.1 port 2620
fpm use-next-hop-groups
```

## GoBGP

GoBGP has no netlink route code. With `[zebra.config] enabled = true` it
connects to an FRR (or Quagga) `zebra` over ZAPI (versions 2–6, default
clamped to 2, `gobgp pkg/config/oc/default.go`) and sends its best path per
prefix as a `ZEBRA_ROUTE_BGP` route; zebra then installs it with FRR's
protocol number and metric. With `use-multiple-paths` it sends the multipath
set instead (`gobgp docs/sources/zebra-multipath.md`). Paths that came from
zebra are never sent back, and paths zebra's next-hop tracking marked
unreachable are not sent (`filterOutExternalPath`; next-hop tracking is on by
default for ZAPI 3+). VPN paths
imported into a GoBGP VRF are sent to the zebra VRF with the same numeric id.
Sources: `gobgp docs/sources/zebra.md`, `gobgp pkg/server/zclient.go`,
`gobgp pkg/zebra/zapi.go`.

```toml
[global.config]
  as = 65000
  router-id = "192.0.2.1"

[global.use-multiple-paths.config]
  enabled = true

[zebra.config]
  enabled = true
  url = "unix:/var/run/frr/zserv.api"
  version = 6
  nexthop-trigger-enable = true
```

## bgpfc

Done for the v1 scope. The FIB thread (`crates/bgpfcd/src/fib.rs`) owns an
rtnetlink socket from `bgpfc-sys` and reconciles the RIB's best paths against
the routes it finds in the kernel with its own protocol number
(`crates/bgpfc-fib/src/reconcile.rs`, pure and property-tested). `fib { mode
dry-run | install; table main|local|default|N; protocol N; }` in
`docs/config.md`: dry-run is the default, `protocol` defaults to 186
(`RTPROT_BGP`), routes go in with metric 20
(`crates/bgpfc-fib/src/route.rs`). At startup it removes stale routes with
its protocol number and at shutdown all of them; it never touches routes
with another protocol number and does not learn kernel routes. Single best
path only (AGENTS.md §3 "FIB"; ECMP is out of scope, §9). The mode can be
changed at runtime with `bgpfcctl fib mode`. COMPLIANCE.md, "RFC 4271"
section.

## Differences that matter

- Protocol number: BIRD always uses 12 (`bird`), FRR uses one number per
  source daemon (BGP 186), bgpfc uses a configurable number (default 186).
  bgpfc and FRR's bgpd on one host would share 186 by default, and bgpfc's
  startup flush would delete FRR's BGP routes; change `fib { protocol }`.
- Kernel metric: BIRD 32, FRR 20, bgpfc 20. Same prefix from FRR and bgpfc
  with the same metric collide in the kernel.
- On exit BIRD removes its routes unless `persist`; FRR removes them unless
  `-r`; bgpfc always removes them.
- Learning foreign kernel routes: BIRD only with `learn`, FRR always (as `K`
  routes), bgpfc and GoBGP (by itself) never.
- GoBGP needs a running zebra to touch the FIB at all; it then inherits FRR's
  behaviour.
