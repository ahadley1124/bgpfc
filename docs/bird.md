# In the place of BIRD

bgpfcd runs a configuration that is written for BIRD 3 as it stands, and answers BIRD's
commands. What it cannot do as BIRD does it refuses, with the line and the reason: it never
passes over anything without a word. This page says how to use that, what is there and what
is not. It was written against BIRD 3.4.1, and the comparisons it speaks of are with that.

BIRD's source and its help texts were read to find out how it behaves; none of either is in
bgpfc.

## Use

```
ln -s /usr/local/bin/bgpfcd   /usr/local/sbin/bird
ln -s /usr/local/bin/bgpfcctl /usr/local/sbin/birdc
bird -p -c /etc/bird/bird.conf          # can it run? says what not, or nothing
bird -f -u bird -g bird                 # as the unit of the distribution starts it
birdc show protocols
```

By the name `bird` bgpfcd takes the arguments that BIRD has (`bird --help`), with
`/etc/bird/bird.conf` for the file without `-c`. By the name `birdc` or `birdcl`, bgpfcctl is
BIRD's client, with `-s`, `-r`, `-v` and `-l`. Both look for the socket at `/run/bird/bird.ctl`,
where Debian and Ubuntu have it.

By its own name bgpfcd does the same with `-c FILE`: a file is taken to be in BIRD's language
or in bgpfcd's own ([`config.md`](config.md)) by the first statement that only one of the two
has. `birdc` of BIRD itself works with it as well.

What `bird -p` says of a file is the way to find out whether bgpfcd can take the place of BIRD
on a router. A line that begins with the file and a place is an error. `warning:` stands before
what the file asks for that makes no difference here, such as `scan time`.

## The configuration

| Statement | |
|---|---|
| `include`, `define`, `function`, `filter`, `attribute`, `template`, `protocol ... from` | yes, `include` with patterns |
| `router id`, also `from` interfaces, or none | yes: without one the lowest address |
| `log` to `stderr`, `syslog` or a file, with a limit and classes | yes, in the form that bgpfcd's log has. Not `udp`, nor `fixed` |
| `hostname`, `cli`, `graceful restart wait`, `timeformat` | yes; bgpfcd listens at every `cli`, and, started by the name `bird`, at BIRD's usual socket or that of `-s` too; `timeformat log` changes nothing, as bgpfcd's log has a form of its own |
| `threads`, also in a `thread group` | over how many cores the route table is ([`config.md`](config.md), "Several cores"); without it over all there are, where BIRD has one. There is one group |
| `debug`, `watchdog`, the options of tables | nothing that they would change |
| `ipv4 table`, `ipv6 table`, `vpn4 table`, `mpls table`, `roa4 table`, ... | as many as there are for IPv4 and IPv6 (see "Tables"), and one of each other kind |
| `mpls domain`, `mpls` channels, `label range`, `label policy` | yes: see "Labels and VPNs" |
| `vrf` | for `bgp`, `static`, `direct`, `kernel` and `l3vpn` |
| `protocol bgp` | yes: see below |
| `protocol static` | `via` a router or an interface, `recursive`, `blackhole`, `unreachable`, `prohibit`, with attributes in braces, several next hops with `weight`, `dev`, `onlink` and `bfd`, and `check link`. `onlink` is for an address with `dev`, and a router with `dev` is on one interface for all routes. Not two routes to one prefix in one protocol |
| `protocol kernel` | `export`, `metric`, `kernel table`, `learn`, also `learn all`, `persist`, `merge paths`; of its attributes `krt_prefsrc`, and `krt_metric` with `metric 0`, as in BIRD. A route that is learned has `krt_source` and `krt_metric`, and of several to one prefix the one that the kernel uses is there |
| `protocol direct`, `protocol device` | yes, with patterns of interfaces, and `check link`: next hops are not found on a network without a carrier either. Not `host`, nor `prefix no` |
| `protocol rpki` | over TCP, also with `authentication md5`, with `roa4`, `roa6` and `aspa` tables. Of several caches the first that answers is asked, not all, and `ignore max length` is the same for all |
| `protocol static` with `roa4`, `roa6` or `aspa` | yes: its ROAs and ASPAs count beside those of a cache |
| `protocol bfd` | `interface` and `multihop` options for the sessions that other protocols ask for, and sessions of its own with each `neighbor` |
| `protocol mrt`, `protocol bmp` | yes |
| `mrtdump`, `mrtdump protocols` | yes, also for a protocol: the messages of its neighbor, its states, or both. The records say nothing of the interface |
| `protocol ospf` | both versions: see below |
| `protocol rip`, `rip ng` | yes: see below |
| `protocol radv` | yes: see below |
| `protocol babel` | with authentication, costs by delay, and IPv4 through IPv6: see below |
| `protocol pipe` | yes: see "Tables" |
| `protocol l3vpn` | yes: see "Labels and VPNs" |
| `evpn table`, `flow4 table`, `flow6 table`, and channels and static routes for them | yes: see "Ethernet VPNs and flow specifications" |
| `protocol evpn`, `bridge`, `aggregator` | no |

Routes to the kernel have the protocol number and the metric that BIRD gives them (12 and
32), so that whichever of the two is started finds what the other left.

**BGP.** Every option of the manual is read. These are refused: `capabilities off`, `enable
as4 off`, `default bgp_med` other than 0, `interface range`, `onlink`, and the
limits of restart and stale times. `path metric`, `med metric` and `igp metric` have to be the
same for all neighbors, as has the confederation. Clients may each have an `rr cluster id`: a route
goes through the cluster of the client it is from, and then through that of the client it is for. `cost`
is the same for all channels of a neighbor, and another one has the session begin anew. `secondary`, for the clients
of a route server, is for all channels of one or for none. A session that is `direct` ends when our address on the
network of the neighbor goes, or the carrier with `check link`, which it has by itself. The first
connection does not wait for the `connect delay time`; every other does. With `prefer older` the
route that is used stays; which one is used once that goes depends in BIRD on the order in which the
others came, and is here the one that is preferred without it. `free bind` is for the address that
`strict bind` listens at, and for the one that a session runs from; where to listen changes at the next
start, which the log says, and not at once as in BIRD.

**Tables.** A file may have many tables for IPv4 and for IPv6, with neighbors, static routes and a
`kernel` protocol for each, and `pipe` protocols between them, which hand on every route of a
table that their filters let through, as the route of the protocol that it is from. Each table
beside the first of its kind has threads of its own and holds its routes itself, so that a full
table that goes on to another takes its memory twice. A file that has its second table of a kind
from a reload on takes a restart, unless `threads` was 1 all along: `configure` says so, and
the file before it stays in force. These are refused:

- two ways from one table to another through pipes, which BIRD calls a collision of routes when it
  comes to one;
- two tables for IPv4, or for IPv6, whose routes go to one table of the kernel's, for which BIRD
  logs an error;
- `import limit` and `export limit` of a `pipe`, and `action block` for a neighbor whose routes go
  on through one;
- `ospf`, `rip`, `radv`, `babel` and `learn` for another table than the first, `mrt` for any but the first ones, and `bmp`
  if neighbors have others.

A reload may add tables and pipes, take them away and change their filters: sessions go on, and
the routes come from the table before the pipe, with nobody asked for them again. A neighbor that
gets another table starts its session anew, as in BIRD.

Of two routes of `static` protocols to one network with the same preference, the one that BIRD uses
as it starts is used, whatever was changed since: BIRD goes on with the one that it had first.

**Labels and VPNs.** Routes get labels as in BIRD, once the import filter of a protocol with an
`mpls` channel has had its say: by the `label policy` of the channel, or the `mpls_policy`,
`mpls_label` and `mpls_class` that the filter sets, out of the `label range`, the lowest that is free.
The routes to these labels are in the `mpls table`, and in the kernel with `protocol kernel { mpls {
export all; }; }`. Static routes may have a label of their own (`route 10.0.0.0/8 mpls 100 via ...`),
labels for the next hop (`via ... mpls 100/200`), and lead to labels (`route mpls 100 via ...`) and to
prefixes of VPNs. `ipv4 mpls`, `ipv6 mpls`, `vpn4 mpls` and `vpn6 mpls` are the channels of `bgp` for
routes with labels.

`protocol l3vpn` takes routes between the table of a VRF and that of the VPNs, with `rd`, `import
target`, `export target`, a filter for each channel, and any number of VRFs in one file, whose
neighbors are reached and listened for within them. A VRF has to be there when bgpfcd starts. Only
the best route of a destination goes to the other table.

What is different, or refused:

- Labels are for the first table of a kind for IPv4 and for IPv6, those of `l3vpn` apart. All
  protocols use one `mpls domain`; an `mpls` channel has `import all` or `import none`, and `kernel table`,
  `metric`, `learn` and `merge paths` are not for the kernel's routes to labels.
- A stack has six labels at the most. A neighbor is told of one label, as RFC 8277 §2.3 has it without the Multiple Labels Capability: BIRD sends more.
- A label whose route goes several ways leads to the first of them.
- A table is of one VRF, or of none, and two neighbors cannot have the same address in two VRFs.
  `ospf`, `rpki`, `bmp` and `bfd` are in the default VRF alone.
- Routes of an `l3vpn` protocol do not go on through a `pipe`.
- IPv6 routes with labels, or of a VPN, go to a neighbor over IPv4 with its IPv4 address as an IPv4-mapped one
  for the next hop (RFC 4798 §2, RFC 4659 §3.2.1.2), where BIRD needs a `next hop address`.
- A reload may add VRFs, change their targets, filters and ranges, and leaves the other labels as they are. That of a
  neighbor whose `mpls` channel changes starts its session anew. A table that is of another VRF
  than before takes a restart, as do other places to listen at.

**Ethernet VPNs and flow specifications** are read, shown, filtered, passed on and made by `static`
protocols (`route evpn mac 65000:1 0 00:11:22:33:44:55 * via 192.0.2.1 mpls 500;`, `route flow4 { dst
10.0.0.0/8; proto = 17; };`). The next hop of a route of an Ethernet VPN and its label, or the number
of its virtual network, go together: with an address of ours for the next hop it has the label 3,
as in BIRD. bgpfcd puts no route of either kind to use: `protocol evpn` and `protocol bridge` are
refused, and the kernel filters nothing. Different is:

- The Encapsulation extended community, which has packets of an Ethernet VPN go through VXLAN, does
  not come from or go to neighbors of other ASes, as RFC 9012 §11 has it ("MUST be enabled by
  default"): BIRD keeps it. An import filter can add it to what they send.
- Routes to prefixes in an Ethernet VPN (RFC 9136), which BIRD drops, are kept and passed on,
  and are shown as `evpn prefix`.
- A flow specification has each component once and at least one, as RFC 8955 §4.2 has it, and the
  `offset` of a prefix is less than its length: what else BIRD takes, and alters, is an error.
- A `pipe` is for IPv4 and IPv6 alone.

**Filters.** The language is whole: variables, functions, `case`, `for`, sets, path masks, all
types and their methods, custom attributes. The outcomes of its expressions and those of
BIRD's own test file agree with BIRD, but for the flow specifications named above. `gw` and
`ifname` are those of the route when the filter is asked, which it is not again when only they
change; it cannot set them. It cannot read or set what bgpfcd does not tell filters of a route:
`ifindex`, `weight`, `onlink`, `igp_metric`, `local_metric` and `gw_mpls`.
`roa_check()` takes the route's own prefix, and any AS. New ROAs and ASPAs have
the routes that they are about go through the filters again, those for the kernel, an IGP or another table
too, and whatever the session: BIRD does that with `import
table` or a neighbor with enhanced route refresh alone, and logs that it does not otherwise.

**BFD.** Every interval is its own, with BIRD's defaults: 100 ms to send, 10 ms to receive, a second
while the session is down (`idle tx interval` cannot make it less, RFC 5880 §6.8.3), and five packets.
`passive` waits for the first packet of a neighbor over several hops. On a link both sides have to
begin (RFC 5881 §3), and it does nothing there, with a warning. `authentication` is each of BIRD's,
with several passwords and their times, which are in UTC; SHA1 is the best of them. A password that is
longer than the field for it ends there, as with BIRD, which is warned about. When none is for the
time at hand that is logged, and the session fails, as the neighbor takes nothing without one.
A static route `via` a router with `bfd` is used while the session with that is up, as in BIRD, and so not
before the first one is. BIRD 3.4.1 does not follow the interfaces of its static routes any more once
there was a `configure`.

**OSPF** is spoken by a process of its own, `bgpfc-igpd`, which bgpfcd starts for it, and starts
again should it end: it has to lie beside bgpfcd or on the `PATH`. With `-u` it is that user as
well, and keeps the right to raw sockets and low ports alone; bgpfcd cannot start it a second time then, and
has to be started again itself. `bfd` is that of bgpfcd, with what `protocol bfd` has for the
interface. Its routes are in the first table
of their kind with all others, go through the filters and to the kernel, and lead to the next hops of BGP, whose
cost they are. The options of the manual are there but for these, which are refused:
`graceful restart yes`, and the algorithms
`blake2s128`, `blake2s256`, `blake2b256` and `blake2b512`. A neighbor that starts again is helped, as
in BIRD, unless `graceful restart no` is there; BIRD 3.4.1 with `yes` does not tell its neighbors
that it starts again, and they lose it all the same. Times are in UTC. Where BIRD does not do what an RFC asks for,
bgpfc does:

- a password whose time is over is logged, and the last one is used on (RFC 2328 §D.3), where BIRD
  sends packets without a digest and says nothing;
- a virtual link comes up also where the way through the area is a link of two, over which that of
  BIRD does not (RFC 2328 §15). One through a stub area is never up (§3.6), and is warned about;
- on a link of `type nonbroadcast` those that may be Designated Router are greeted at once, and not
  after the first `poll` interval alone (RFC 2328 §9.3);
- with `authentication simple` every password is taken whose `accept` times it is, as BIRD's manual
  has it; BIRD takes the one that it sends itself alone;
- a key for HMAC that is longer than the digest is hashed first (RFC 5709 §3.3). What a BIRD with
  such a key signs is taken, but that BIRD does not take ours: use one that is no longer than the
  digest.

**RIP** is spoken by the same process, in versions 1 and 2 and as RIPng, and its routes go the same
way: as with BIRD it tells others of what `export` lets out, its own routes among them. Every
option of the manual is there, passwords with times and demand circuits too. Times are in UTC. A
`vrf` is refused.
Where BIRD does not do what an RFC asks for, bgpfc does:

- a request for some routes is answered with their metrics, also to another port than RIP's (RFC
  2453 §3.9.1);
- over a demand circuit a request is answered with an empty table too, which BIRD leaves without
  an answer, so that it is asked for ever; an entry never has a next hop (RFC 2091 §4.2, §5.3); and
  a route that is gone is not forgotten before the other side has heard it (§6.2);
- a next hop of RIPng is a link-local address or none (RFC 2080 §2.1.1);
- a password whose time is over is logged, and the last one is used on (RFC 4822 §5.1); a key for
  HMAC that is longer than the digest is hashed first (§3.3). What a BIRD with such a key signs is
  taken, but that BIRD does not take ours: use one that is no longer than the digest.

`ecmp yes limit 1` leaves BIRD 3.4.1 without next hops, and here a route with one. An interface that
has to begin anew at a `configure`, as for another `port` or `ttl security`, does so here; BIRD
3.4.1 often crashes.

**Router advertisements** (`radv`) come from the same process, with every option of the manual but
`router discovery` and its `neighbors` channel, for which bgpfc has no table, and `vrf`: those are
refused. An `import` filter does nothing, as no route comes in, and is warned about. Where BIRD does
not do what RFC 4861 asks for, bgpfc does:

- a host that does not forward IPv6 (`net.ipv6.conf.all.forwarding`) says so, whatever `default
  lifetime` is: the lifetimes of the router and of its routes are 0 (§6.2.5), and the log has it;
- a solicitation is answered after up to half a second, also with `solicited ra unicast` (§6.2.6);
- another router on the link that tells hosts something else is logged (§6.2.7).

The table of routes that hosts are told of is not one to have many in: there is a warning over 17
(RFC 4191 §4), and what there is no room for in 1024 octets is left out, which is logged.
A `configure` with a `trigger` in the new file is taken as any other; BIRD 3.4.1 crashes at it.
Without one what was the trigger is told of as any other route, by BIRD only from its next start.

**Babel** (RFC 8966) is spoken by the same process. Every option of the manual is read, with BIRD's
defaults: the types of links, `rxcost`, `limit`, the intervals, `check link`, the next hops and
`extended next hop` (RFC 9229), what a delay costs (RFC 9616), `randomize router id`, and
`authentication mac` with every algorithm that BIRD has (RFC 8967) and passwords with times, which are
in UTC. When none is for the time at hand, which is logged, no neighbor takes what is sent. Refused are
`ipv6 sadr`, as bgpfcd has no tables of routes by the source of packets, and a `vrf`. It needs a
kernel with IPv6, for IPv4 as well. What its neighbors are told of is what is in the table and its
export filter lets through, its own routes among them, so that `export none` makes a router
that others do not go through. A prefix that is lost is unreachable for a while, with a preference of 1, as in
BIRD. A change of the file leaves the neighbors and their routes alone, whatever option it is. As in
BIRD another port, `tx dscp` or `tx priority` has the interface begin anew, and `randomize
router id` counts from the next start.

RFC 8966 decides where BIRD 3.4.1 does otherwise, which its neighbors notice only when something is
wrong or changes at the wrong moment:

- Whether a route may be used is judged by what others have been told since it came (§3.5.1), and
  not only by what they had been told then, which can make a loop until the next update.
- An update that carries our own router ID ends the route that this neighbor had told of before.
- Who asks for a route that is known, and that nobody is told of, hears that there is none
  (§3.8.1.1). BIRD is silent.
- A malformed part of a packet is passed over, and the rest is taken, where BIRD drops the rest.
- No packet is longer than the link takes, whatever `tx length` says (§4).
- The answer to a challenge counts once (RFC 8967 §4.3.1.3).

**What goes on the wire** is the same: the attributes of every route, the next hop among them,
which a neighbor on the same link is told as it is, and which routes are kept back. Two things
nobody acts on differ: the order of the capabilities in an OPEN, and the Partial bit (RFC 4271
§4.3) of an attribute that came with it and that a filter changed, which BIRD clears and which §5
says "MUST NOT be set back to 0". On communities that a filter adds to a route that had none both
set it.
A link-local address goes with an IPv6 next hop only where RFC 2545 §3 has it, on the link that the
next hop and the neighbor are both on; BIRD sends it to every internal neighbor, but its own to none.
A route of our own goes to an `rs client` with our AS in its path, as RFC 4271 §5.1.2 has it, where
BIRD sends an empty path, which many routers refuse from a neighbor of another AS.

**Routes that BIRD takes and bgpfcd does not** are those with AS 0 in their path, which RFC 7607 §2 has
treated as withdrawn.

**`roa_check`** never finds a route without an origin AS valid, whatever ROAs there are (RFC 6811
§2), as in BIRD 2. BIRD 3.4.1 does if there is a ROA for AS 0.

**Next hops** resolve in the kernel's routing table, in which bgpfcd sees all routes but its
own, and through the static routes of the file and those of OSPF. In BIRD they resolve in a table
of its own, in which the kernel's routes are only with `learn`, and routes of BGP as well.
A default route of the kernel's counts here with `learn` alone, as in BIRD, and one of the file or
of OSPF always. Routes of BGP do not count: one that is only good because of another would have to be
looked at again with every change of that, and the two could lead to each other. So a next hop that
only a route of BGP covers is not used here, or found through the default route, where BIRD goes by the
route of BGP if that leads to a neighbor by itself (`gateway direct`), and calls it unreachable if not. (A static route with
several next hops is not always used by BIRD 3.4.1, depending on their order; here it is. Nor does
`merge paths` put a route to an interface alone together with others here: BIRD tries, the kernel
refuses it, and the network is left without a route.) A route of BGP whose
next hop leads nowhere is not used here (RFC 4271 §9.1.2), and `show route filtered` has it. BIRD
uses one if there is no other, tells its neighbors of it, and has the kernel answer that the
network is unreachable.

**`merge paths`** shares traffic among the routes that BIRD does, but for one case: a filter to the
kernel that changes the attributes which routes are compared by, such as `bgp_origin` or
`bgp_local_pref`. BIRD compares the best route as the filter has made it with the others as they
came, so that they are not alike any more, and uses it alone.

## The commands

[`control.md`](control.md), "BIRD's commands", lists them. `eval`, `where` and `filter` know the
functions, filters, constants and attributes of the file. The answers have BIRD's lines, words and
numbers. What differs:

- The time of a route is when it last changed, as in BIRD, to 63 ms.
- The networks of `show route` are in order, where BIRD has them as they lie in its table.
- `show route noexport` has the routes that an export filter rejects as they are in the table, where BIRD
  has them as the filter had made them until then.
- `show symbols` has the names of the file, and not those that BIRD's language comes with.
- `show route table all` has no line for the tables `NAME!aux` that BIRD keeps beside those with ROAs.
- `show route export table` has what a neighbor is sent without `export table on` too.
- `mrtdump` as a command is refused; the statement of the file is not.
- A route has a new time in `show route` when something of it changed. BIRD
  3.4.1 gives it one as well the first time that the neighbor sends it again as it was, and never
  after that; BIRD 2.20.1 does not.
- A filter that puts more than about 20,000 ASes or communities together in one value fails, and
  the route is rejected: no message has room for as many. BIRD goes on with a route it cannot send.
- So does one that does too much for one route: ten million statements and turns of loops, or as much
  in long lists. BIRD has no such limit.
- A list of communities that a filter has left empty is not among the attributes of `show route all`,
  where BIRD has its name with nothing after it. Neither sends one.
- The communities of a route are in order, where BIRD has them as they came and were added.
- A string of the user's own with more than 500 characters is cut in `show route all`, where BIRD 3.4.1
  has the value of another attribute in its place. Longer paths, and lists of clusters and of the
  providers of an ASPA record, end with `...` in both, and lists of communities go on in the next line.
- `eval` answers what BIRD 3.4.1 finds too long, and says nothing for.
- A `bgp_cluster_list` or `bgp_originator_id` that a filter gives a route of our own is not kept: a
  route reflector makes them (RFC 4456 §8).
- `Internal route handling values` are BIRD's numbers for its routes, of which there are none here: they
  are 0.
- `Route change stats` have `---` for what bgpfcd does not count: what was exported, and what a
  limit that blocks has left out. Those of a `pipe` are the routes that are there now.
- `exported` leaves out the routes that a neighbor is not told of since their next hop is that
  neighbor (RFC 4271 §5.1.3), which BIRD does not tell of either, but counts.
- `Created` of `show protocols all` is when bgpfcd first had the protocol. BIRD makes one anew when a
  changed file has it start again, with a new time and, for one that is disabled, a line `Last
  autorestart`.
- `show memory` says what the process has, all together (`bgpfcctl show memory` what it is for), and `show status` that it is bgpfc
  that answers for BIRD 3.4.1.
