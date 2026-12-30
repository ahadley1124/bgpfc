# The IGP daemon

`bgpfc-igpd` finds the shortest ways inside a network with OSPF or IS-IS, and puts its
routes into the kernel. bgpfcd, beside it, resolves its next hops through them. It is a daemon of
its own with a file of its own: nothing that happens in it can take BGP down, and either
runs without the other.

- OSPF version 2 for IPv4 (RFC 2328), and version 3 for IPv6 (RFC 5340) and, in an
  instance of its own, for IPv4 (RFC 5838).
- IS-IS for both at once (ISO 10589, RFC 1195, RFC 5308, RFC 7775), of level 1,
  level 2 or both, with wide metrics alone (RFC 5305), and one topology or two (RFC 5120).
- Networks with a Designated Router, links of two, passive interfaces.
- Areas, address ranges, stub and not-so-stubby areas (RFC 3101); in IS-IS the way out by
  the nearest router of both levels, and prefixes leaked down (RFC 5302).
- Routes from outside, taken from the kernel or a default route, with metrics of either
  type.
- Up to 64 ways of the same cost to one destination.
- The cost of an interface from the speed of its link.
- Authentication with HMAC-SHA (RFC 5709, RFC 7166, RFC 5310), MD5, or a password.
- Being gone around until BGP has converged (RFC 6987, RFC 3787).

OSPF is tested with BIRD and FRR, and IS-IS with FRR, as BIRD has none. There are no
virtual links, no NBMA or point-to-multipoint networks, no narrow metrics of IS-IS, no
graceful restart and no BFD. `COMPLIANCE.md` has the whole list.

The OSPF of a configuration in BIRD's language needs no file for this daemon: bgpfcd starts it
with `--under` by itself ([`bird.md`](bird.md)). So it does for RIP, RIPng, Babel
and router advertisements, which this daemon has for such a configuration alone, and not in a file
of its own.

## Run

```sh
cargo build --release
sudo install -m 755 target/release/bgpfc-igpd /usr/local/bin/
sudo install -m 644 contrib/bgpfc-igpd.service /etc/systemd/system/
bgpfc-igpd -c /etc/bgpfc/igpd.conf --check
```

`--check` reads the file and the secrets that it names, and exits. The daemon needs
`CAP_NET_RAW`, for `mode install` `CAP_NET_ADMIN` as well, and `CAP_SYS_ADMIN` for `netns`
alone, which it drops at once. The unit in `contrib/` gives an unprivileged user the first
two. `SIGHUP` reads the configuration again, and `SIGTERM` tells the neighbors that the
router is gone, removes its routes and exits.

Let the packets in: OSPF is IP protocol 89, to 224.0.0.5, 224.0.0.6, `ff02::5`, `ff02::6`
and the addresses of the interfaces. IPv6 needs no more than link-local addresses. IS-IS
is not in IP: it goes in Ethernet frames, which a firewall for IP does not see.

## Configure

`contrib/igpd.conf` is an example. The language is that of bgpfcd's file
(`docs/config.md`): the same words, comments and `include`.

```
router-id 192.0.2.1;
control { socket "/run/bgpfc-igpd/igpd.sock"; }
fib { mode install; }

ospf {
    area 0 {
        interface lo;
        interface eth0;
        interface eth1 { type point-to-point; cost 20;
                         key 1 { secret-file "/etc/bgpfc/ospf.key"; } }
    }
}
ospf v3 { area 0 { interface lo; interface eth0; interface eth1; } }
```

or, for both families in one,

```
isis {
    area 49.0001;
    interface lo;
    interface eth0;
    interface eth1 { type point-to-point; cost 20; }
}
```

```ebnf
file       = { statement } ;
statement  = "router-id" ipv4-address ";"           (* required; not 0.0.0.0 *)
           | "log" "{" "level" level ";" "}"         (* default info *)
           | "netns" name-or-path ";"                (* as in docs/config.md *)
           | "control" "{" { "socket" path ";"       (* default none *)
                           | "bird-socket" path ";" } "}"   (* likewise; for BIRD's birdc *)
           | "fib" "{" { fib-item } "}"
           | "prefix-list" name "{" { prefix-entry } "}"   (* as in docs/config.md *)
           | "ospf" [ "v2" | "v3" ] "{" { ospf-item } "}"
           | "isis" "{" { isis-item } "}" ;           (* once *)
fib-item   = "mode" ( "dry-run" | "install" ) ";"    (* default dry-run *)
           | "table" ( "main" | u32 ) ";"            (* default main *)
           | "metric" u31 [ "plus-cost" ] ";" ;      (* default 110 *)
ospf-item  = "area" ( u32 | ipv4-address ) "{" { area-item } "}"
           | "reference-bandwidth" u32 ";"           (* Mbit/s; default 100000 *)
           | "maximum-paths" 1..64 ";"               (* default 16 *)
           | "stub-router" yes-no ";"                (* default no *)
           | "redistribute" protocol { protocol } ( ";" | "{" { external-item
                                      | "prefix-list" name ";"
                                      | "maximum" u32 ";" } "}" )   (* default 10000 *)
           | "default-route" ( ";" | "{" { external-item } "}" )
           | "family" ( "ipv4" | "ipv6" ) ";"        (* v3; default ipv6 *)
           | "instance" u8 ";" ;                     (* v3; 0-31 for IPv6, 64-95 for IPv4;
                                                        default the first *)
external-item = "metric" u24 ";"                     (* default 20 *)
           | "type" ( "1" | "2" ) ";"                (* default 2 *)
           | "tag" u32 ";" ;                         (* default 0 *)
protocol   = "connected" | "static" | "boot" | "dhcp" | "ra" | "bgp" | "isis" | "rip"
           | "eigrp" | "babel" | "bird" | "ospf" | u8 ;   (* rtm_protocol; OSPF not its own,
                                                        188, and IS-IS not 187 *)
area-item  = "interface" pattern ( ";" | "{" { interface-item } "}" )
           | "range" prefix [ "not-advertise" ] ";"
           | ( "stub" | "nssa" ) ( ";" | "{" { "no-summary" ";"
                                             | "default-cost" u24 ";" } "}" ) ;
interface-item = "cost" 1..65534 ";"
           | "type" ( "broadcast" | "point-to-point" | "passive" ) ";"
           | "hello-interval" u16 ";"                (* seconds; default 10 *)
           | "dead-interval" u16 ";"                 (* default four times that *)
           | "retransmit-interval" u16 ";"           (* default 5 *)
           | "transmit-delay" u16 ";"                (* default 1 *)
           | "priority" u8 ";"                       (* default 1; 0 for never *)
           | "ignore-mtu" yes-no ";"                 (* default no *)
           | "key" u16 "{" { key-item } "}"          (* the first signs, all are taken *)
           | "password-file" path ";" ;              (* v2 alone; at most 8 octets *)
isis-item  = "area" area { area } ";"                (* required; 49.0001; at most three *)
           | "system-id" system-id ";"               (* 1920.0000.2001; default the digits of
                                                        the router ID *)
           | "level" level ";"                       (* default 2 *)
           | "family" ( "ipv4" | "ipv6" ) { "ipv4" | "ipv6" } ";"      (* default both *)
           | "multi-topology" yes-no ";"             (* default no *)
           | "hostname" name ";"                     (* default the host's *)
           | "leak" [ "prefix-list" name ] ";"       (* level 1-2 *)
           | "reference-bandwidth" u32 ";" | "maximum-paths" 1..64 ";"
           | "stub-router" yes-no ";" | "redistribute" ... | "default-route" ...
                                                     (* as of ospf, without "type" *)
           | "key" u16 "{" { key-item } "}" | "password-file" path ";"
                                                     (* of LSPs and the lists of them *)
           | "interface" pattern ( ";" | "{" { isis-interface-item } "}" ) ;
level      = "1" | "2" | "1-2" ;
isis-interface-item = "cost" 1..16777214 ";"
           | "type" ( "broadcast" | "point-to-point" | "passive" ) ";"
           | "level" level ";"                       (* of those of the router; default both *)
           | "hello-interval" 1..600 ";"             (* seconds; default 3 *)
           | "hold-multiplier" 2..100 ";"            (* default 10 *)
           | "priority" 0..127 ";"                   (* default 64 *)
           | "key" u16 "{" { key-item } "}" | "password-file" path ";" ;     (* of hellos *)
key-item   = "secret-file" path ";"                  (* required *)
           | "secret-format" ( "text" | "hex" ) ";"  (* default text *)
           | "algorithm" ( "hmac-sha-256" | "hmac-sha-1" | "hmac-sha-384"
                         | "hmac-sha-512" | "md5" ) ";" ;   (* default the first; md5 not
                                                                in v3 *)
```

**Interfaces.** One is used when it is up with a carrier, and has an address: for version 2
of IPv4, whose first one packets come from, and for version 3 a link-local one. The other
addresses are told of as networks without routers. A pattern ends in `*` to match all that
begin so; a whole name goes before a pattern, and a longer one before a shorter. A loopback
interface has its addresses told of, one by one; `type passive` has the networks of any
interface told of without a word spoken on it.

Without `type` a link has two ends if the kernel says so, as a tunnel's, and several
otherwise. Say `point-to-point` on both ends where an Ethernet has only two routers: they
are adjacent in milliseconds, where a network waits for `dead-interval` to learn who is
there. Hello and dead interval, area, kind of area and mask have to be the same on both
sides; the log says what is not.

**Costs.** Without `cost`, an interface costs `reference-bandwidth` divided by the speed that
its driver has for it, 1 at least: with the default of 100 Gbit/s, a link of 10 Gbit/s
costs 10, and one of 1 Gbit/s 100. The speed is looked at every ten seconds. One that is not
known, as a tunnel's or bridge's, costs 10. Have the same reference on every router; BIRD
uses no speed, and FRR's reference is 100 Mbit/s unless told otherwise.

**Areas.** A router is a border router if it is in several areas with the backbone, area 0,
among them (RFC 3509). `range` has a border router tell the other areas of one prefix in
place of all that it covers, or of nothing with `not-advertise`. A `stub` area gets a
default route in place of routes from outside, and with `no-summary` in place of those of
other areas as well. A `nssa` has routes from outside of its own, which the border router
with the highest `router-id` tells the others of.

**Routes from outside.** `redistribute` tells of the kernel's routes that these protocols
installed: `connected`, `static`, `bgp` and so on, all or those in a `prefix-list`. An IGP
is not made for the routes of the Internet: past `maximum` no more are taken, and the log
says so. `default-route` tells everybody that this router leads everywhere, whether or not
it does.

**IS-IS.** One block routes both families. `area` is where the router is, as `49.0001`, and
the system ID tells it from all others; both have to be there, but the latter is made of
the router ID. `level 2`, the default, is right for a network that is one area: all routers
have to be of level 2 then. With areas, routers of `level 1` know their own area, and leave
it by the nearest router of `level 1-2` that reaches another; `leak` has such a router tell
level 1 of what level 2 has, all of it or a prefix list. Of several routes to a prefix, one of
level 1 goes before one of level 2, and that before one that was leaked down to level 1,
whatever they cost (RFC 7775).

Routers on a link are neighbors if they share a level, and at level 1 an area. Without `type
point-to-point` a link waits for twice the hello interval to learn who is there. A neighbor
is gone after `hold-multiplier` hello intervals without a word; the two sides need not have
the same. Interfaces that are no Ethernet are passive.

With one topology, every router has to route every family that any of them does, and every
link too, or packets are lost. Where IPv6 is not everywhere, use `multi-topology yes;` on all
routers. Metrics are wide: a router that speaks narrow ones alone is a neighbor without
prefixes. The LSPs of routers with an interface MTU below 1495 are smaller, but not those of
others: have the same MTU, 1500 at least, everywhere.

Of the prefixes that `redistribute` takes, routers of level 2 tell level 2, and others level
1. `tag` goes with them (RFC 5130). With FRR, have `authenticate snp validate` after
`domain-password md5`: without it FRR does not sign what bgpfc-igpd wants signed.

**In the kernel.** Routes have protocol 188 (`proto ospf`) or 187 (`proto isis`), and metric 110: a route of bgpfcd
to the same prefix, with metric 20, goes before. With `mode dry-run`, the default, the log
says what would be done. Routes of ours that a run before left behind are removed at the
start, and no route of another program is ever touched. Several blocks
share a table: for a prefix that two have, the route of the first `ospf` that has it goes
in, and that of `isis` last.

**Secrets** are in files of their own, for nobody else to read. A changed key takes a reload.
To change one with no session lost, add the new one after the old on every router, then put
it first on every router, then remove the old.

A reload keeps what did not change: costs, keys, timers of retransmission, ranges and
redistribution change with every session up; a change of an interface's Hello or dead
interval, priority or type starts the sessions on it again, and one of the kind of an area
or of `router-id` all of them. `netns`, `control`, the table and the metric take a restart.

## With BGP

Next hops of internal BGP sessions resolve through the routes in the kernel, with no
configuration. For the nearest exit to be used, have the cost in the metric:

```
# igpd.conf                              # bgpfc.conf
fib { mode install;                      igp-cost kernel-metric;
      metric 110 plus-cost; }
```

For a router that starts, have others go around it until its BGP routes are there (RFC
6987, RFC 3277): `stub-router yes;` in `igpd.conf`, and in `bgpfc.conf`

```
convergence { on-converged "/usr/local/bin/bgpfcctl" "-s"
              "/run/bgpfc-igpd/igpd.sock" "stub-router" "no"; }
```

## Look

`bgpfcctl` speaks to it with `-s /run/bgpfc-igpd/igpd.sock`:

| Command | |
|---|---|
| `show ospf` | each process, with its counts |
| `show ospf interfaces` | state, cost and Designated Router of each |
| `show ospf neighbors` | state of each, with what is still to be sent or fetched |
| `show ospf database` | the header of every LSA, with the link, area or `as` that it is of |
| `show ospf routes [PREFIX]` | kind, cost and next hops of each |
| `show isis` | the process, with its counts |
| `show isis interfaces` | type, cost, and who speaks for each LAN |
| `show isis neighbors` | state, areas and addresses of each |
| `show isis database` | every LSP, with the name of its router |
| `show isis routes [PREFIX]` | level, cost and next hops of each |
| `show fib` | the mode, how many routes there are, and how many changes failed |
| `fib mode dry-run\|install` | until a reload says otherwise |
| `stub-router yes\|no` | likewise |
| `reload` | read the file again |

What is none of these is taken for one of BIRD's commands (`docs/control.md`, "BIRD's
commands"), and `bgpfcctl -s SOCKET bird COMMAND` always is: `show ospf`, `show ospf
interface`, `neighbors`, `state`, `topology` and `lsadb` with their options, `show route`
without filters, `show protocols`, `show status`, `configure` and `down`. BIRD's own
`birdc` connects to the `bird-socket`. The processes are `ospf1` and so on there, in the
order of the configuration; the time of a route is that of the start.

A line begins with its process: `v2`, `v3`, `v3-ipv4` or `isis`.

```
v2 eth0 192.0.2.2 state full address 10.0.0.2 priority 1 since 5120s dead-in 36s unacknowledged 0 wanted 0
v2 192.0.2.2/32 intra-area cost 10 area 0.0.0.0 from 192.0.2.2 via 10.0.0.2 dev eth0
isis 192.0.2.3/32 level-2 cost 30 from 1920.0000.2003(core-3) via 10.0.1.2 dev eth1
```

The log has a line for every adjacency that comes or goes with the reason, and for packets
that are dropped, at most one a minute for each reason and sender.
