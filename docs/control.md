# Control plane

`bgpfcd` answers operators three ways (AGENTS.md §3, "Control plane"): a
line protocol on a Unix socket, spoken by `bgpfcctl`, BIRD's commands on
another for `birdc` ([BIRD's commands](#birds-commands)), and an HTTP/1.1 JSON
API on a loopback address. The data comes from
the daemon's threads over request/response channels. Configuration:

```
control {
    socket /run/bgpfc/bgpfc.sock;
    bird-socket /run/bgpfc/bird.ctl;    # for BIRD's birdc
    http {
        listen 127.0.0.1:8179;    # loopback only; validation rejects anything else
        writes no;                # yes enables the write endpoints
        # token-file /etc/bgpfc/api-token;
    }
}
```

## bgpfcctl

```
bgpfcctl [-s SOCKET] COMMAND...
```

The socket defaults to `/run/bgpfc/bgpfc.sock` or `$BGPFC_SOCKET`. Exit
status is 0 on `+ok`, 1 on an error from the daemon or a connection
failure, 2 on a usage error.

A socket has at most 511 clients at once, `birdc` that nobody types into included. Any more are
closed without an answer, with a warning in the log.

| Command | Effect |
|---|---|
| `show status` | version, local AS, router ID, neighbor counts, FIB mode, the families whose route selection waits for End-of-RIB markers after a restart (see [Graceful Restart](#graceful-restart)), the `rpki` mode with whether validation is off, waiting or active, and the alarms (see [Alarms](#alarms)) |
| `show neighbors` | one line per configured neighbor: AS, FSM state, time in state, routes received and advertised. No neighbor's thread is waited for. In JSON there is all that `show neighbor` has, which its thread is asked for: `"state":"busy"`, with the `address` alone, for one that did not answer within 10 seconds |
| `show neighbor ADDR` | the same in detail: the session's `local address` (the connection's, else the configured `local-address`, else `-`), the `ttl` bgpfcd sends the neighbor with (`1` for an external neighbor without `multihop`, the `multihop` value, `255` with `ttl-security`, and then the least TTL taken from it, or `system default`), how its segments are signed (`authentication tcp-md5`, or `tcp-ao CHAIN` with the `send-id` bgpfcd signs with, the `recv-id` it asks the neighbor to use, and how many segments the kernel found signed right and wrong; no line for a session that is not signed), with `bfd` how the BFD session does (`bfd Up`, `Down`, `Init`, and for how long; how often bgpfcd sends, how long a silence fails the session and how often one has; why it last changed its state, here and at the neighbor; and `error` if a socket cannot be opened), where its [graceful shutdown](#graceful-shutdown) stands, and until a session comes up the `last error` of a connection, with how long ago it was (a failed connect, or a socket error a connection closed with, such as the `No route to host` of a neighbor TTL 1 does not reach: `docs/config.md`, "Neighbors"); routes received, held and advertised per family next to the family's `maximum-prefix`, `maximum-prefix-received` and `maximum-prefix-out`, with `(over)` where the first is reached and the session goes on, and `(more not sent)` where the last is (received is what the RFC 4271 §6.7 limit counts; held is how many of those are held for their validation state or an unresolvable next hop, see [Validation state](#validation-state) and [Next hops](#next-hops)), the negotiated session (router ID, timers, capabilities (Route Refresh, and Enhanced Route Refresh where both sides advertised it, RFC 7313), families, our BGP Role and the one the neighbor sent (RFC 9234), and the families whose routes may carry an IPv6 next hop under RFC 8950, from the neighbor and to it, and the ADD-PATH families of RFC 7911 negotiated: those the neighbor sends several paths for, and those we send it several for, with how many paths of a prefix each gets), and whether the `restart-limit` left the neighbor Idle (RFC 4486 §4), and, for a neighbor with `graceful-restart yes`, what it advertised and the stale routes kept from it (see [Graceful Restart](#graceful-restart)), and the route refresh the neighbor has begun and not ended (see [Enhanced Route Refresh](#enhanced-route-refresh)) |
| `show routes [FAMILY] [PREFIX] [held]` | the Loc-RIB of a family: `ipv4`, the default, `ipv6`, or another by its name in `docs/config.md` (see [Link-state](#link-state)); with a prefix, every route the Adj-RIBs-In hold for it: the candidates, the chosen one marked `*`, then the held routes, marked `!`: those held for their validation state followed by `held by enforcement`, `held by startup` or `held by policy`, those whose next hop does not resolve by `next hop unresolvable` (see [Next hops](#next-hops)), and rules that do not pass by `not the neighbor's traffic` (see [Flow specifications](#flow-specifications)); with `held`, only the held routes, of the family or of the prefix. A route that came with a label or an SRv6 SID has it at the end of its line (`"label"` in JSON), and in `show fib` too (`"encap"`). Each route has its origin validation state (`rov`), and after `>` the state import policy set (see [Validation state](#validation-state)). `id N` after the neighbor is the Path Identifier it sent the route under (RFC 7911 §3), which tells apart the several paths one neighbor has to a prefix, and `otc ASN` the AS in its Only to Customer attribute (see [Only to Customer](#only-to-customer)); `originator ID` and `clusters ID,ID` are what route reflection says of it (see [Route reflection](#route-reflection)); a route kept from a session that ended, or one a route refresh of the neighbor has not sent again yet, ends in `stale` (see [Graceful Restart](#graceful-restart), [Enhanced Route Refresh](#enhanced-route-refresh)) With a prefix, a line that ends in `multipath` is a route traffic is shared among (`maximum-paths`), the best included; `GET /v1/routes` has `"multipath":true` |
| `show routes [FAMILY] refused-to NEIGHBOR` | the best routes that export policy keeps from the neighbor, whose session is up, with the validation state each would leave with (RFC 8893 §4) after the one it has here |
| `show fib` | FIB mode and every desired route, with its gateway (followed by `onlink` for a gateway on the interface's link that no route covers) and the index of its interface (`oif`, `-` when unknown), `installed` when the FIB has it through that gateway and interface or `pending`, and every installed route not desired as `stale`, in prefix order. A route shared among several gateways (`maximum-paths`) has a line for each, which ends in `weight N`, its share relative to the others'; it is `installed` when all are. In JSON it has `hops`, a list of `gateway`, `oif`, `onlink` and `weight`, in place of its own `gateway` and `oif` |
| `show nexthops` | every next hop the routes use, whether it resolves in the kernel's routing table, the gateway and interface the routes through it are installed with, the kernel route it resolves through, and how many routes use it; then how many routes the copy of the kernel's table holds (see [Next hops](#next-hops)) |
| `show convergence` | whether BGP has converged since the start, how long it took, and the neighbors waited for (`docs/config.md`, "Convergence") |
| `show rpki` | the `rpki` mode and enforcement, whether validation is off, waiting for its first data or active, Routinator's state with `mode sidecar`, the cache list with the cache in use, and where the RTR client stands with it (see [RPKI](#rpki)) |
| `show rpki transitions` | the latest routes whose origin validation state changed, oldest first, each with its time (see [Changes of state](#changes-of-state)) |
| `show rpki validate PREFIX ASN` | the origin validation state of a route to PREFIX originated by ASN (`64496` or `AS64496`) against the VRPs in use, with every VRP that covers it, marked `matches` where it matches (RFC 6811 §2) |
| `show rpki aspa ASN` | the providers ASN attests in the ASPA records in use, or that it has no ASPA, or that no records are in use (see [Path verification](#path-verification)) |
| `show memory` | what bgpfcd's memory goes to, about: a line for each kind of thing with how many there are and what they take, then what is not counted (`other`) and what the kernel says the process has (see [Memory](#memory)) |
| `show mrt` | the files of the `mrt` block (`docs/config.md`, "MRT files"): the file updates go to, how many records were written to it and its forerunners and how many were lost, what keeps them from being written if something does, and what became of the last table |
| `show flowspec` | the flow specifications the kernel enforces, in their order, with the packets and octets that matched, and those that are not enforced and why (`flowspec { install yes; }`) |
| `show bmp` | each `bmp-station` (`docs/config.md`, "Monitoring stations"): whether it is connected and since when, what it monitors, the messages and octets it was sent since bgpfcd started or its block changed, the octets that wait for it, how many sessions it lost for being too slow, and why it is not connected or why the last session ended |
| `dump mrt FILE` | write the Adj-RIBs-In to FILE, an absolute path, in the format of RFC 6396, as the user bgpfcd runs as; a file that is there is replaced once the new one is whole. The answer comes when it is written; after 25 seconds it says that the writing goes on. Not served over HTTP |
| `show damping [ADDR]` | the routes that flapped lately (`docs/config.md`, "Route flap damping"), of one neighbor or of all: the penalty of each now, and for a held one the time until it is used again if it stays at rest, else `in use` |
| `clear damping [ADDR]` | forgets what the routes of a neighbor, or of all, did; the held ones are used again at once |
| `clear neighbor ADDR [soft\|hard-reset]` | without a keyword, a session reset: Cease / Administrative Reset (RFC 4486 §4), then reconnect; this is the manual start that brings back a neighbor the `restart-limit` left Idle. Where the neighbor and bgpfcd exchanged the Graceful Notification bit, it is a graceful reset: both keep the other's routes as stale ones (RFC 8538 §4). `soft`: ROUTE-REFRESH for every family (RFC 2918 §4) and a full resend of our Adj-RIB-Out, which with Enhanced Route Refresh negotiated is bracketed by a BoRR and an EoRR per family (RFC 7313 §4); refused if the peer did not advertise the capability. `hard-reset`: the Administrative Reset inside a Cease / Hard Reset (RFC 8538 §3, §5.2), so that both sides delete the other's routes at once; to a neighbor that did not send the Graceful Notification bit it is the plain reset, which ends the session the same way (RFC 8538 §4) |
| `clear neighbor ADDR [hard-reset] MESSAGE` | a reset carrying a Shutdown Communication (RFC 9003; with `hard-reset`, inside the Hard Reset, RFC 8538 §5.2); at most 128 octets (RFC 9003 §3) |
| `graceful-shutdown ADDR\|all [wait SECONDS] [message TEXT]` | mark the routes of an external neighbor, or of all of them, for others to move off, and close the session SECONDS later (300 by default), with TEXT as the Shutdown Communication (see [Graceful shutdown](#graceful-shutdown)) |
| `graceful-shutdown ADDR\|all cancel` | take that back: stop marking, or bring the closed session up again |
| `reload` | re-read the configuration file and apply the difference (`docs/config.md`, "Reload") |
| `fib mode dry-run\|install` | switch the FIB mode at runtime; switching to install performs a full reconcile |
| `stats` | profiling builds only (`docs/PROFILING.md`): the report line of counters, histograms and memory. Not served over HTTP. |

### What a command costs

The words of a command are matched against a fixed list, and what it asks for is
looked up in hash tables. A question about one thing takes as long with a
thousand routes as with millions:

| Command | Work |
|---|---|
| `show routes PREFIX`, with `held` too | O(1): one lookup, and the routes that the neighbors have to that prefix |
| `show neighbor ADDR` | O(1): that neighbor's thread and what the RIB counts of it |
| `show rpki validate PREFIX ASN` | O(1): a lookup for each length up to the prefix's, at most 33 or 129, however many VRPs there are |
| `show rpki aspa ASN`, `show rpki`, `show convergence`, `show mrt`, `show bmp` | O(1) |
| `clear neighbor ADDR`, `fib mode dry-run` | O(1) for the command; what follows of it, such as routes that go, is O(those routes) |

A listing cannot be O(1), as it has a line for each thing it lists:

| Command | Work |
|---|---|
| `show routes [FAMILY]`, with `held` or `refused-to`, `show fib`, `dump mrt FILE` | O(n), n the routes of the family, 4096 at a time so that the RIB goes on in between; where a page begins is found in O(log n). The next one is fetched while one is written |
| `show neighbors`, `show status`, `graceful-shutdown` | O(p), p the neighbors, whatever routes they have |
| `show nexthops` | O(h), h the next hops in use |
| `show memory` | O(p + h + w), p the neighbors, h the next hops and w the destinations that wait for an advertisement interval, and O(v), v the VRPs; of routes and attributes 4096 of each kind are looked at in each part of the table, whatever there are |
| `show damping`, `clear damping`, with `ADDR` too | O(f), f the routes that flapped lately, and sorting them |
| `show flowspec` | O(r), r the flow specifications |
| `show rpki transitions` | O(t), t the changes kept, a fixed number at the most |
| `reload` | O(c), c the configuration, and O(n) for the routes that a changed policy is about |
| `fib mode install` | O(n): the whole table goes to the kernel |

A command waits its turn behind what the RIB thread has to do when it comes, so
that it may take longer while a full table is loaded.

### Memory

`show memory` says where the memory of a router goes:

| What | Count | Memory |
|---|---|---|
| `destinations` | destinations of all families | the table, with the first route of each |
| `destination order` | destinations that are sorted | what listings and lookups of covered prefixes go by |
| `routes` | routes from all neighbors, held ones too | the pages that those of destinations with several are in, with the room between them |
| `attribute sets` | distinct sets of path attributes | the sets, but for what the next line has |
| `community lists` | distinct lists of communities, and of attributes that few routes have | the lists |
| `attribute index` | numbers that routes have for their attributes | those, and how a set is found again |
| `policy changes` | distinct changes that import policies made | what gives a route back as it was received |
| `next hops` | next hops in use | they, and which destinations have a route through each |
| `delayed updates` | destinations that a neighbor is told of later | those, for `advertisement-interval` and for slow neighbors |
| `vrps` | VRPs in use | the set |

A kind that there is nothing of has no line. The counts are exact, but for sets of attributes that several
parts of the table (`threads`) have in common, which count once in each part; their memory is shared out among the
parts. The memory is worked out from a sample where there is much of a kind, so take it as
right to a few percent. `other` is all else the process has: sessions and what waits to be sent, the FIB's and the kernel's
routes, further tables of a file in BIRD's language, ASPA records, the program itself, and what the C library keeps of
freed memory.

### Wire format

```
request  = word { " " word } "\n" ;            words may be "double quoted"
response = ( "+ok" | "-error: " message ) "\n" { line "\n" } ".\n" ;
```

A body line that starts with `.` is sent as `..`. One request per
connection; the daemon closes after the response. Requests over 4096
bytes are refused.

`show routes` of a whole family, held routes or not, and `show fib` can
list millions of routes. The daemon takes them from the RIB and the FIB
about 4096 at a time (all the held routes of a destination in one go) and
writes each part as it comes, so the listing is not one snapshot: a
route that changes meanwhile may show either way. If the daemon cannot
finish a listing, the response ends without its `.` line, which the client
reports as an error.

## BIRD's commands

Who knows BIRD can go on with what they know. bgpfcd takes the commands of BIRD
3.4.1, with their options, and answers in the lines that BIRD has for them, with
their numbers. There are three ways to them:

```
birdc -s /run/bgpfc/bird.ctl show protocols    # BIRD's own client: `bird-socket` in the configuration
bgpfcctl show protocols                        # what is no command of bgpfcctl's own is taken for one of BIRD's
bgpfcctl bird show status                      # always BIRD's; `bgpfcctl bird` alone reads one after the other
```

`birdc` and `bgpfcctl` take short forms, such as `sh ro for 192.0.2.1`, and list with `?`
what may come next. Programs that read `birdc`'s output or talk to BIRD's socket themselves
can do so with bgpfcd's. Whoever may open the socket may do everything, as with BIRD:
`restrict` leaves a client only what changes nothing, for the rest of its session, and so does
a `cli` with `restrict` in a file of BIRD's for all who come by that socket.

A neighbor is a protocol, by the `name` in its block, or else `bgp1`, `bgp2` and so on in
the order of the configuration; its address is taken for a name too. Beside them there are
`device1`, `kernel1` and `kernel2` (the FIB, `down` in dry-run mode), `static1` with `originate`, `rpki1`
and `bfd1`, which only the configuration turns on and off. The tables are `master4` and `master6`, and
for the other families `vpn4tab`, `flow4tab` and so on.

| Command | In bgpfcd |
|---|---|
| `show status`, `show protocols [all] [NAME\|"PATTERN"]`, `show interfaces [summary]`, `show threads`, `show symbols`, `show static`, `show bfd sessions`, `show mpls ranges` | as in BIRD |
| `show route [[for\|in] NET\|IP] [table T\|all] [filter { ... }\|where EXPRESSION] [all] [primary] [filtered] [export\|preexport\|noexport\|exported P] [import\|export table P] [protocol P] [stats\|count]` | as in BIRD. The networks are in order. The time of a route is when it last changed with a configuration in BIRD's language, `route-times yes` or `bgpfcd --route-times`, and otherwise when the session it came in came up: to keep it for each route takes four octets more. `filtered` lists the held routes: those an import policy rejects are kept with `import keep filtered` alone |
| `disable`, `enable`, `restart`, `reload filters [in\|out]`, `reload bgp [in\|out]` `NAME\|"PATTERN"\|all ["MESSAGE"]` | as in BIRD, MESSAGE for the neighbor (RFC 9003). `reload filters ... partial [PREFIXES]` reloads all. `reload filters in` has the neighbor send its routes again, as `reload bgp in` does. `disable` lasts until `enable` or the next start, and over reloads. With a file in BIRD's language they switch every protocol, `static`, `pipe`, `kernel`, `ospf`, `rip`, `radv` and the others too, and a `configure` has all as the file has them |
| `configure [soft] ["FILE"] [timeout [N]]`, `configure check\|confirm\|undo\|status` | as in BIRD. FILE is in either language. `soft` leaves the routes that are there as they are where only policies changed |
| `down`, `graceful restart` | as in BIRD. The second leaves without a word to the neighbors, and the kernel's routes in place, for a start with `graceful-restart yes` to go on from |
| `eval EXPRESSION` | as in BIRD, with the functions, constants and so on of a configuration in BIRD's language ([`docs/bird.md`](bird.md)) |
| `show memory` | what the process has, all together; what it is for is told by `bgpfcctl show memory` |
| `mrt dump table T to "FILE"` | the Adj-RIBs-In of all families, as `dump mrt`; no `where` |
| `dump routes\|protocols\|interfaces\|resources "FILE"` | what `show` says of them, in a file that must not be there yet |
| `debug NAME all\|off` | bgpfcd has one log for all, whose level this raises to `debug` and puts back |
| `timeformat`, `restrict`, `echo off`, `mrtdump off` | as in BIRD; there is nothing to echo |
| `show ospf ...` | with a file in BIRD's language what OSPF knows; else that there is none running: `bgpfc-igpd` answers over its own sockets (`docs/igp.md`) |
| `show rip interfaces\|neighbors [NAME] ["INTERFACE"]` | with a file in BIRD's language what RIP knows |
| `show radv interfaces [NAME] ["INTERFACE"]` | the same of router advertisements |
| `show babel interfaces\|neighbors [NAME] ["INTERFACE"]`, `show babel entries\|routes [NAME]` | with a file in BIRD's language what Babel knows; else that there is none running |

In a filter there is the whole language, and `filter NAME` is one of a configuration in BIRD's
language ([`docs/bird.md`](bird.md)); the names of bgpfcd's own policies are no filters of BIRD's. `gw`, `ifname`,
`local_metric` and `roa_check()` of any prefix and AS work here too, where nothing depends on the
outcome but what is shown. A filter changes nothing of a route in the table, and the route is shown as
it has made it. The ROAs and ASPA records of a table are asked as routes are.

With a configuration in BIRD's language the protocols are those of the file, by their names and in
the order that BIRD has.

`Route change stats` count what came since the session came up, in all families together, and have
`---` for what bgpfcd does not count. The errors for commands that are wrong have the same number, and the
same words where there is one way to be wrong.

`show route count` is O(p), p the neighbors, and `show route NET` and `show route for IP` are O(1). A
listing is O(n), 4096 routes at a time.

## HTTP API

Every response is JSON with `Connection: close`. `GET /v1/routes` without
a prefix and `GET /v1/fib` are written as they are produced, as above,
without `Content-Length`: the body ends when the connection closes (RFC
9112 §6.3), and a body cut short is not valid JSON. Errors are
`{"error": "..."}` with the status below. When a `token-file` is
configured, every request must carry `Authorization: Bearer TOKEN` (the
file's content, trimmed), else `401` with `WWW-Authenticate: Bearer`.
Write endpoints answer `403` unless `writes yes;` is set. Requests are
capped at 16 KiB, 64 header lines and a 4 KiB body (`413`); at most 16
connections are served at once (`503`); reads and writes time out after
5 seconds. There is no TLS: put a reverse proxy in front for remote use.

| Method and path | Equivalent command |
|---|---|
| `GET /v1/status` | `show status` |
| `GET /v1/neighbors` | `show neighbors` |
| `GET /v1/neighbors/{addr}` | `show neighbor ADDR` (`404` if unknown) |
| `GET /v1/routes?family=FAMILY[&prefix=P][&held=1][&refused_to=ADDR]` | `show routes`; `refused_to` without `prefix` |
| `GET /v1/fib` | `show fib` |
| `GET /v1/nexthops` | `show nexthops` |
| `GET /v1/mrt` | `show mrt` |
| `GET /v1/bmp` | `show bmp` |
| `GET /v1/flowspec` | `show flowspec`: `mode`, `error` and `rules`, each with `family`, `rule`, `actions`, `installed`, `packets`, `octets` and `refused` |
| `GET /v1/convergence` | `show convergence`: `stage` is `learning`, `installing` or `converged` |
| `GET /v1/rpki` | `show rpki` |
| `GET /v1/rpki/transitions` | `show rpki transitions` |
| `GET /v1/rpki/validate?prefix=P&origin=ASN` | `show rpki validate` (`400` without both) |
| `GET /v1/rpki/aspa?asn=ASN` | `show rpki aspa` (`400` without `asn`) |
| `GET /v1/memory` | `show memory`: `uses`, each with `what`, `count` and `octets`, and `other`, `resident`, `peak` and `swapped` in octets |
| `GET /v1/damping` | `show damping`: per route `prefix`, `peer`, `path_id` if it has one, `penalty` and `reuse_in_seconds`, `null` for one in use |
| `POST /v1/damping/clear` | `clear damping` |
| `POST /v1/reload` | `reload` |
| `POST /v1/neighbors/{addr}/clear[?soft=1\|hard=1][&message=TEXT]` | `clear neighbor` (`400` for `soft` with `hard`, or with a message) |
| `POST /v1/neighbors/{addr\|all}/graceful-shutdown[?wait=N][&message=TEXT]`, `POST /v1/neighbors/{addr\|all}/graceful-shutdown?cancel=1` | `graceful-shutdown` (`400` for `cancel` with `wait` or `message`) |
| `POST /v1/fib/mode/install`, `POST /v1/fib/mode/dry-run` | `fib mode` |

Example objects:

```json
{"version":"1.2.1","local_as":65000,"router_id":"192.0.2.1","neighbors":2,"established":2,"fib_mode":"dry-run",
 "graceful_restart":{"deferred":[]},
 "rpki":{"mode":"sidecar","validation":"active"},"alarms":["rpki-sidecar-failed"]}

[{"address":"198.51.100.1","remote_as":64511,"local_as":65000,"state":"Established","since_seconds":120,
  "local_address":"198.51.100.2","ttl":1,"min_ttl":null,"dynamic":null,"route_reflector":null,
  "authentication":{"type":"tcp-ao","chain":"CORE","send_id":1,"asked_recv_id":1,
                    "segments_good":412,"segments_bad":0},
  "bfd":{"multihop":false,"authenticated":false,"state":"Up","since_seconds":119,
         "diagnostic":"none","neighbor_state":"Up","neighbor_diagnostic":"none",
         "interval_ms":300,"detection_time_ms":900,"failures":0,"error":null},
  "graceful_shutdown":null,"closes_in_seconds":null,
  "last_error":null,"last_error_seconds_ago":null,
  "admin_down":false,"restart_limit_reached":false,"updates_in":4,"updates_out":2,
  "malformed":{"count":0,"last":null},
  "received":2,"held":1,"advertised":1,
  "prefixes":[{"family":"ipv4-unicast","received":2,"held":1,"advertised":1,"limit":1000,
               "limit_received":null,"limit_out":100,"over_limit":false,"over_limit_out":false},
              {"family":"ipv6-unicast","received":0,"held":0,"advertised":0,"limit":null,
               "limit_received":null,"limit_out":null,"over_limit":false,"over_limit_out":false}],
  "session":{"router_id":"198.51.100.1","hold_time":90,"keepalive_time":30,
             "four_octet_as":true,"extended_messages":false,"route_refresh":true,
             "enhanced_route_refresh":true,
             "role":{"local":"customer","remote":"provider"},
             "families":["ipv4-unicast","ipv6-unicast"],
             "extended_next_hop":{"receive":["ipv4-unicast"],"send":[]},
             "add_path":{"receive":["ipv4-unicast"],
                         "send":[{"family":"ipv4-unicast","paths":"all"}]}},
  "graceful_restart":null,"refreshing":[]}]

[{"prefix":"192.0.2.0/24","next_hop":"198.51.100.1","origin":"igp","local_pref":100,"med":null,
  "otc":64511,"aigp":null,"peer":"198.51.100.1","path_id":7,"best":true,"multipath":false,"rov":"valid","rov_set":null,"aspa":"unknown","held":null,
  "stale":false,"as_path":[64511],"communities":[],"ext_communities":[],"large_communities":[],
  "originator_id":null,"cluster_list":[]},
 {"prefix":"192.0.2.0/24","next_hop":"198.51.100.2","origin":"igp","local_pref":null,"med":null,
  "otc":null,"aigp":null,"peer":"198.51.100.2","best":false,"multipath":false,"rov":"invalid","rov_set":null,"aspa":"disabled","held":"enforcement",
  "stale":false,"as_path":[64497],"communities":[],"ext_communities":[],"large_communities":[],
  "originator_id":"198.51.100.9","cluster_list":["198.51.100.2"]}]

{"mode":"install","routes":[{"prefix":"192.0.2.0/24","gateway":"198.51.100.1","oif":3,"installed":true},
 {"prefix":"198.51.100.0/24","hops":[{"gateway":"198.51.100.1","oif":3,"weight":1},
  {"gateway":"198.51.100.5","oif":4,"weight":4}],"installed":true}]}

{"kernel_routes":12,"next_hops":[{"next_hop":"10.255.7.30","resolved":true,"gateway":"10.99.7.1",
 "oif":3,"interface":"v12b","through":"10.255.7.30/32","routes":1},
 {"next_hop":"198.51.100.9","resolved":false,"gateway":null,"oif":null,"interface":null,
 "through":null,"routes":3}]}

{"mode":"external","enforcement":"drop-invalid","startup":"accept","aspa":"off","validation":"active","waiting_seconds":null,
 "sidecar":null,"caches":[{"host":"127.0.0.1","port":3323,
 "preference":0,"in_use":true,"current":true}],"running":true,"state":"idle","connected":true,"version":1,"session_id":4242,
 "serial":17,"synced_seconds_ago":12,"expires_in_seconds":7188,
 "vrps":{"ipv4":512340,"ipv6":121877,"from":{"host":"127.0.0.1","port":3323}},"aspas":null,"router_keys":0,
 "failures":0,"last_error":null,"last_error_seconds_ago":null}

{"mode":"sidecar","enforcement":"drop-invalid","startup":"accept","aspa":"monitor","validation":"active","waiting_seconds":null,
 "sidecar":{"state":"failed","alarm":true,"pid":null,"running_seconds":null,"retry_in_seconds":280,
            "restarts":6,"consecutive_failures":7,"last_exit":"exited with status 1",
            "last_validation_seconds_ago":1302,"validating_seconds":null,
            "rtr":"127.0.0.1:41234","binary":"/usr/bin/routinator","version":"0.15.3"},
 "caches":[{"host":"127.0.0.1","port":41234,"preference":0,"in_use":true,"current":true}],
 "running":true,"state":"connecting","connected":false,"version":1,"session_id":4242,
 "serial":17,"synced_seconds_ago":1250,"expires_in_seconds":5950,
 "vrps":{"ipv4":512340,"ipv6":121877,"from":{"host":"127.0.0.1","port":41234}},"aspas":1420,"router_keys":0,
 "failures":3,"last_error":"rtr cache connection failed cache=127.0.0.1:41234 error=\"Connection refused (os error 111)\" serving_vrps=634217 expires_in=5954s retry_in=19s",
 "last_error_seconds_ago":4}

{"prefix":"192.0.2.0/24","origin":64496,"rov":"valid",
 "vrps":[{"prefix":"192.0.2.0/24","max_length":24,"asn":64496,"matches":true}]}

{"customer":64496,"records":true,"providers":[64500,64511]}

{"capacity":1024,"unrecorded":0,"transitions":[{"time":"2026-10-22T12:34:56.789Z",
 "seconds_ago":12,"family":"ipv4-unicast","prefix":"192.0.2.0/24","peer":"198.51.100.1",
 "origin":65001,"from":"valid","to":"invalid","route":"held","held_by":"enforcement"}]}
```

## Path identifiers

With ADD-PATH (RFC 7911, `add-path` in `docs/config.md`) a neighbor can
have several routes to one prefix. Each route that came with a Path
Identifier shows it: `show routes PREFIX` has `id N` after the neighbor
(before any `otc N`), and `GET /v1/routes` has a `path_id` member, a
number that is absent for a route from a neighbor, or of a family,
without ADD-PATH. Zero is an
identifier like any other (RFC 7911 §3), so `"path_id":0` and `id 0`
name a path. The identifier is the neighbor's own: it is what the
neighbor numbered its path with, and means nothing to another neighbor.
The routes bgpfcd sends are numbered by bgpfcd (RFC 7911 §5); they are
not listed here, which shows the Loc-RIB and its candidates. Without a
prefix, `show routes` lists the best route of each prefix, with the
identifier of that path.

`show neighbor` and `GET /v1/neighbors/{addr}` have the ADD-PATH families
the session negotiated. In the text, `add-path receive FAMILIES send
FAMILY=PATHS ...` where `PATHS` is `all` or a number; in JSON,
`add_path.receive`, a list of families, and `add_path.send`, a list of
`{"family": ..., "paths": "all" | N}`. A session without ADD-PATH has no
such line, and empty lists. The `advertised` counts of a neighbor that is
sent several paths count paths, not prefixes.

## Graceful shutdown

`bgpfcctl graceful-shutdown ADDR` takes a session with an external neighbor
down without the loss of traffic that a plain reset causes (RFC 8326 §4.2):

1. At once, every route sent to the neighbor is sent again with the
   `graceful-shutdown` community (65535:0), and every route it sent is used
   with the community and `LOCAL_PREF` 0. Nothing is withdrawn, so traffic
   keeps flowing both ways while bgpfcd, the neighbor if its policy honors
   the community, and everyone behind them choose other paths where there
   are any. `show neighbor` says `graceful shutdown: draining, closing in
   Ns`.
2. After the `wait`, 300 seconds unless given, the session closes with
   Cease / Administrative Shutdown, carrying the `message` if there is one
   (RFC 9003; at most 128 octets), and as a Hard Reset where both sides
   exchanged the Graceful Notification bit, since the routes are not to be
   kept (RFC 8538 §4). `wait 0` skips step 1.
3. The neighbor stays down, its connections refused, until `bgpfcctl
   graceful-shutdown ADDR cancel`. `clear neighbor` answers an error
   meanwhile. `cancel` before the session closed removes the marks and
   leaves it up.

`all` is every external neighbor; an internal one is an error, as RFC 8326
§4 is about external sessions. Giving the command again for a neighbor that
is still draining starts its wait anew, with the new message.

An order outlives a reload, for as long as the neighbor is configured, and
ends when bgpfcd does: after a restart the neighbor comes up as usual. To
drain a neighbor for longer, or over a restart, write `graceful-shutdown
yes;` in its block (`docs/config.md`, "Graceful shutdown"); that marks the
routes and never closes the session, and `cancel` does not undo it.

`GET /v1/neighbors` has `graceful_shutdown`, `"draining"`, `"down"` or
`null`, and `closes_in_seconds`, a number only while a session is to close.

## Graceful Restart

A neighbor with `graceful-restart yes` (`docs/config.md`) has its routes
kept when its session ends in the ways RFC 4724 §4.2 and RFC 8538 §4 name:
a TCP failure, a Hold Timer or Send Hold Timer expiry, and, where both sides
sent the Graceful Notification bit, any NOTIFICATION but a Hard Reset. Such a
route is **stale**: it is in the Loc-RIB, the FIB and what other neighbors
were told, and nothing differs for forwarding (RFC 4724 §4.2); `show routes`
ends its line in `stale` and `GET /v1/routes` has `"stale":true`, and `show
neighbor` has these lines (`GET /v1/neighbors/{addr}` has them as
`graceful_restart`, `null` without `graceful-restart yes`):

```
  graceful-restart restart-time 120s, advertised with the Graceful Notification bit
  graceful-restart neighbor restart-time 90s notification yes restarting no forwarding ipv4-unicast without ipv6-unicast
  stale routes ipv4-unicast=1200; awaiting end-of-rib ipv4-unicast; session due back in 98s
```

The first is our Restart Time. The second is what the neighbor's
capability said, while its session is up: its Restart Time, whether it
sent the Graceful Notification bit and the Restart State bit, and the
families it set the Forwarding State bit for and those it did not. The
third is there while routes are stale: how many per family, the families
whose End-of-RIB marker is still awaited, and the timers. `session due
back in` runs while the session is down: when it ends the routes go (the
Restart Time the neighbor advertised, RFC 4724 §4.2). `stale timer` runs
from the first session that is back until all End-of-RIB markers are in
(`stale-time`, RFC 8538 §4.1). Where the neighbor has Long-Lived Graceful
Restart (RFC 9494), a line `graceful-restart long-lived ipv4-unicast 86400s`
has the time each family's routes may be kept after the Restart Time, and
`ipv4-unicast long-lived for 86390s` what is left of it. In JSON:

```json
"graceful_restart":{"restart_time":120,
  "neighbor":{"restart_time":90,"restarting":false,"notification":true,
              "families":[{"family":"ipv4-unicast","forwarding":true},
                          {"family":"ipv6-unicast","forwarding":false}]},
  "stale":{"session_down":false,"restart_timer_seconds":null,"stale_timer_seconds":340,
           "long_lived":[],
           "awaiting_end_of_rib":["ipv4-unicast"],
           "routes":[{"family":"ipv4-unicast","routes":1200}]}}
```

`long_lived` lists the families whose routes have outlived the Restart Time,
as `{"family":"ipv4-unicast","seconds":86390}`.
`neighbor` is `null` while the session is down or the neighbor sent no
capability, and `stale` is `null` when no route of the neighbor is stale.

A stale route is still in the Adj-RIB-In, so it is judged again like any
other when the VRPs, the `enforcement`, the import policy or the kernel's
routes change: one that turns `invalid` under `drop-invalid`, or whose next
hop no longer resolves, is held, out of the Loc-RIB, the kernel's table and
what other neighbors were told, and `show routes PREFIX` ends its line in
`stale` after the reason. The End-of-RIB marker and the timers end it as they
end the other stale routes.

After a restart of bgpfcd itself with forwarding state kept (`docs/config.md`,
"Graceful Restart"), route selection waits for the End-of-RIB markers of the
neighbors that can send the routes again (RFC 4724 §4.1), and `show status`
says so, one line for each family, and `GET /v1/status` in
`graceful_restart.deferred`:

```
graceful restart: route selection for ipv4-unicast waits for 2 neighbors to send End-of-RIB, at most 95s more
```

```json
"graceful_restart":{"deferred":[{"family":"ipv4-unicast","waiting_for":2,"seconds_left":95}]}
```

Nothing is installed in the FIB for that family or advertised for it until
the wait is over; the routes the kernel kept from before the restart
forward meanwhile. Then the FIB is brought in line with the Loc-RIB for
the family, which removes the kernel routes that were not learned again.

When bgpfcd ends the session of a neighbor with `graceful-restart yes`, as
`clear neighbor`, a shutdown or a reload does, it sends the NOTIFICATION and
leaves the TCP connection open until the neighbor has closed it, at most 3
seconds, and connects to the neighbor again after that. A neighbor that reads
the end of the connection along with the NOTIFICATION may take the pair for a
failure of the transport and keep our routes (RFC 4724 §4.2), which a Hard
Reset (RFC 8538 §3.2) is there to prevent. The session is over for bgpfcd,
its state and its routes, at once; only the socket stays.

## Enhanced Route Refresh

On a session where both sides advertised Enhanced Route Refresh (RFC 7313,
`docs/config.md`), `show neighbor` has `enhanced-route-refresh=true` among
its capabilities (`session.enhanced_route_refresh` in JSON; `route_refresh`
is whether the neighbor advertised plain Route Refresh). While the neighbor
has begun a route refresh with a BoRR and not yet ended it with an EoRR,
its routes of the family that it has not sent again are stale: `show
routes` ends their lines in `stale`, as with Graceful Restart, and `show
neighbor` has a line for each refresh under way (`GET
/v1/neighbors/{addr}` has them as `refreshing`, an empty list when there
are none):

```
  route refresh under way for ipv4-unicast: 1200 stale routes, stale timer 340s
```

```json
"refreshing":[{"family":"ipv4-unicast","stale_routes":1200,"stale_timer_seconds":340}]
```

`stale timer` is what is left of `refresh-stale-time`; the routes still
stale go at the EoRR, or when it has run out. `stale_timer_seconds` is
`null` for a refresh that began with none of the neighbor's routes of the
family to mark. The daemon logs the routes removed, at the `info` level (a
line `msg="rib: stale routes removed"` with `why` `end-of-refresh` or
`refresh timer`), and logs a BoRR it ignores because the neighbor, which
advertised Graceful Restart, has not sent its End-of-RIB for the family
(an error, as RFC 7313 §4 asks), and an EoRR with no BoRR (a warning).

## Malformed UPDATEs

An UPDATE with an error in it is handled as RFC 7606 says, and what came is
kept so that the cause can be found (RFC 7606 §6). The daemon logs one line
at the `error` level with the routes involved and the whole message, header
included, in hexadecimal:

```
2026-10-03T12:34:56.789Z ERROR msg="malformed update" peer=198.51.100.1 action=treat-as-withdraw error="Invalid ORIGIN Attribute (3/6)" prefixes=1 nlri=192.0.2.0/24 unlogged=0 update=ffffffffffffffffffffffffffffffff002f0200000014...
```

| `action` | What was done (RFC 7606 §2) |
|---|---|
| `session-reset` | The session ended with a NOTIFICATION. `nlri` is `-`: the routes could not be read |
| `afi-safi-disable` | The family named in `error` is ignored for the rest of the session: for a next hop of the other IP version, and for families other than those of IP prefixes |
| `treat-as-withdraw` | The routes in `nlri` were withdrawn |
| `attribute-discard` | The attribute was dropped, and the routes in `nlri` used without it |

With several errors in one message, `action` is the strongest and `error`
has them all. An attribute that is well formed and only not for this
session, such as a `LOCAL_PREF` from an external neighbor, is not an error;
it is dropped with a line at `debug`.

A message can be 65535 octets, so the lines are bounded: the first
malformed UPDATE of a neighbor is logged, and after it at most one a
minute. `unlogged` counts those that came since the line before without one
of their own. `show neighbor ADDR` always has the total and the last
message, over all the neighbor's sessions since the daemon started or the
neighbor was added:

```
  malformed updates 3, the last 12s ago: treat-as-withdraw (Invalid ORIGIN Attribute (3/6))
    nlri 192.0.2.0/24
    update ffffffffffffffffffffffffffffffff002f0200000014...
```

`GET /v1/neighbors/{addr}` has the same as `malformed`, with `last` `null`
while there was none:

```json
"malformed":{"count":3,"last":{"seconds_ago":12,"action":"treat-as-withdraw",
 "error":"Invalid ORIGIN Attribute (3/6)","nlri":["192.0.2.0/24"],"update":"ffffffff..."}}
```

## Validation state

Every route carries its RFC 6811 origin validation state, which `show
routes` prints in the `rov` column and `GET /v1/routes` as the `rov`
member:

| `rov` | Meaning |
|---|---|
| `valid` | a VRP matches the route: it covers the prefix, allows its length, and names its origin AS (RFC 6811 §2) |
| `invalid` | at least one VRP covers the prefix, but none matches the route |
| `not-found` | no VRP covers the prefix |
| `disabled` | origin validation is not performed |

`disabled` is kept apart from `not-found`, which RFC 6811 §2 suggests for
a route that was not validated, so that a route nobody checked can be told
from one that no VRP covers (issue #52). Every route is `disabled` until
the `rpki` block (`docs/config.md`, "RPKI") gives bgpfcd the VRPs of an
RPKI cache, external (`mode external`) or Routinator run by bgpfcd (`mode
sidecar`), and that cache has sent its first full set (`show rpki` says
`validation waiting` meanwhile, and whether the routes are used or held
until then, as `startup` says); from then on the states follow the
cache's data.

The state is judged on the route as the neighbor sent it, before import
policy, and follows the validation source when it changes (RFC 6811 §4).
What acts on it is the `rpki` block's `enforcement`, which `show rpki`
prints, and the import policy (`docs/config.md`, "RPKI"): under
`drop-invalid`, the default, an Invalid route is held; under
`prefer-valid` route selection ranks Valid routes first; under `off`
nothing acts on the state but policy. Before the first full set, the
block's `startup` decides: `accept`, the default, uses the `disabled`
routes, and `hold` holds them until that set gives them a state.

When import policy sets the state a route is used with (`set rpki`, RFC
6811 §3), `show routes` prints it after the looked-up one, as in
`invalid>valid`, and the JSON has it as `rov_set` (`null` otherwise);
enforcement, route selection and export policy use the state set.

A route of our own (`docs/config.md`, "Our own routes") has `originated`,
`redistributed` or `aggregated` where others have their neighbor (`via`, and `peer` in the
JSON), and `-` for the next hop. `blackhole` for a next hop says that the
traffic to the route is dropped here.

A route the Adj-RIB-In holds for its state stays there, counted as
received, but is no candidate for route selection, so it is neither
installed nor advertised (RFC 6811 §2: kept in the Adj-RIB-In, and out
of the decision process only as configured). It is used again, with no
UPDATE from its neighbor, once its state allows. `show routes PREFIX`
lists it after the candidates, marked `!`, followed by `held by
enforcement` (the `enforcement` rules out the state it is used with),
`held by startup` (`startup hold`: it is `disabled`, waiting for the first
full set to give it a state) or `held by policy` (the import policy
rejects it in its state and would accept it in another); the JSON has
`held` (`enforcement`, `startup`, `policy` or `null`, and `next-hop` or
`off-link` for a route held for its next hop, see [Next hops](#next-hops), and
`damped` for one that flaps, see `docs/config.md`, "Route flap damping"). A held route keeps the attributes its neighbor sent, and is shown
with them: the import policy runs on them again when the route is used
again, so what the policy sets, such as a `set local-pref`, shows only
then. `show routes held` lists every held route of a family, and `show
neighbor` counts them per family.

```
prefix                                       next-hop                                 origin   lpref     med rov       path
*192.0.2.0/24                                198.51.100.2                             igp          -       - valid     64496 via 198.51.100.2
!192.0.2.0/24                                198.51.100.1                             igp          -       - invalid   65001 via 198.51.100.1 held by enforcement
```

`show rpki validate` answers the question for any route, held or not,
from the same VRPs the RIB validates with.

### Path verification

With `rpki { aspa ...; }` on, each route also has an ASPA verdict on its
AS_PATH: `valid`, `invalid`, `unknown` or `disabled` (`docs/config.md`,
"Path verification"). `show routes` prints it after the neighbor as `aspa
VERDICT`, and leaves out `disabled`, which means that the path was not
verified; the JSON always has it as `aspa`. A route that `aspa
drop-invalid` holds ends in `held by aspa` (`"held":"aspa"`):

```
!192.0.2.0/24                                198.51.100.1                             igp          -       - valid     64511 64500 64496 via 198.51.100.1 aspa invalid held by aspa
```

`show rpki aspa ASN` shows the record behind a verdict. Its three answers
are different things: `AS64496: providers AS64500 AS64511`; `AS64496: no
ASPA`, which denies nothing (`"providers":null`); and `AS64496: no ASPA
records in use` (`"records":false`), as with `aspa off` or a cache without
RTR version 2.

### Signed paths

A route that came with signatures (`docs/config.md`, "Signed paths") ends in `bgpsec
VERDICT`: `valid`, `not-valid` or `unverified`; in JSON it has the member `bgpsec`,
which other routes have not. One that `bgpsec-not-valid drop` holds has `held` before
it (`"held":"bgpsec"`):

```
!192.0.2.0/24                                198.51.100.1                             igp          -       - not-found 64511 64500 via 198.51.100.1 held bgpsec not-valid
```

`show neighbor` has a line `bgpsec receive FAMILIES send FAMILIES` where both sides
said so in the OPEN, and `show rpki` one `router-keys N` where the cache has any.

### Changes of state

Issue #59: "An operator needs to see that a prefix went Valid → Invalid
at a specific time." Each change of the validation source (an RTR End of
Data that changes the VRPs, a move to another cache, VRPs that expire,
validation switched on or off) is logged at info as one line that counts
what it did:

```
2026-10-22T12:34:56.789Z INFO  msg="rib: validation states changed" routes=3 changed=2 changes=valid->invalid:1,invalid->valid:1 destinations=2 prefixes=192.0.2.0/24,203.0.113.0/24 best_changed=2 held=1 released=1 logged=2 unlogged=0
```

`routes` were validated again, `changed` of them changed state, as
`changes` details per pair of states; `destinations` is the number of
prefixes they are for, the first eight of which `prefixes` names, and
`best_changed` those whose best route changed. If ASPA verdicts changed,
the line ends in `aspa=unknown->valid:2,unknown->invalid:1` or the like;
they have no lines of their own. `held` routes the change
took out of use, and `released` it put back into use. Of the routes it
moved among `valid`, `invalid` and `not-found`, `logged` have a line of
their own at info, which follows, and `unlogged` do not:

```
2026-10-22T12:34:56.789Z INFO  msg="rib: route validation state changed" prefix=192.0.2.0/24 peer=198.51.100.1 origin=AS65001 from=valid to=invalid route=held by=enforcement
2026-10-22T12:34:56.789Z INFO  msg="rib: route validation state changed" prefix=203.0.113.0/24 peer=198.51.100.1 origin=AS65001 from=invalid to=valid route=best
```

`origin` is the route's origin AS (`none` when it has none, RFC 6811 §2);
`route` is what the route is after route selection: `best`, `candidate`,
or `held` with `by` the reason. Moves to and from `disabled`, which mean
validation being switched on or off, are counted on the first line and
never listed. A change of `enforcement` on reload is logged as one line
too:

```
2026-10-22T12:34:56.789Z INFO  msg="rib: rpki enforcement changed" from=off to=drop-invalid routes=1250000 held=5000 released=0 best_changed=4800
```

So is a change of the startup setting the RIB applies (`rib: rpki
startup changed`), which judges again only the routes not validated yet,
`disabled`: a reload that changes `startup` while the routes wait for the
first full set, one that turns validation on with `startup hold`, which
holds them all, or one that turns it off, before which the hold goes.
`routes` counts those routes, `held` and `released` what the change did
to them. When the first full set arrives, the routes `startup hold` held
are released, or held by `enforcement`, on the `rib: validation states
changed` line, as `released` and `held`:

```
2026-10-22T12:34:56.789Z INFO  msg="rib: rpki startup changed" from=accept to=hold routes=1250000 held=1250000 released=0 best_changed=1100000
```

`show rpki transitions` and `GET /v1/rpki/transitions` give the latest
routes that moved among `valid`, `invalid` and `not-found`, oldest first,
each with the time of its log line, then how many are kept and how many
were never kept:

```
2026-10-22T12:34:56.789Z 192.0.2.0/24 peer 198.51.100.1 origin AS65001 valid->invalid held by enforcement
2026-10-22T12:34:56.789Z 203.0.113.0/24 peer 198.51.100.1 origin AS65001 invalid->valid best
2 kept (most recent 1024); 0 not recorded
```

In the JSON (see the example above), `seconds_ago` is how long ago the
change was, `origin` is `null` for none, and `held_by` is `null` unless
`route` is `held`. The memory is the RIB thread's and starts empty with
the daemon. Three bounds keep a change that moves a whole table, such as
VRPs that expire or validation switched on with a full table, from
holding the RIB thread or flooding the log with the RIB's lines, and none
is configurable:

| Bound | Value | Why |
|---|---|---|
| per-route lines at info per change | 100 | Ordinary RTR deltas move few routes, since most VRP churn re-issues ROAs that are already Valid, so a hundred logs a typical change whole. A change that moves many routes (expiry, a move to a cache with other data, a bulk ROA operation) then costs about 15 KB of log rather than a line per route of a table of a million. |
| routes listed per change | 1024 | The RIB names at most this many routes per change (`Revalidation::LISTED`): those after the first hundred go out at `debug`, and routes beyond the 1024 are only counted (`unlogged`, `not recorded`). It bounds the report (about 55 KB) and the debug output, which would otherwise be a line per route of the table. |
| changes kept for `show rpki transitions` | 1024 | The latest, about 90 KB: as many as one change lists, so that the last large one shows whole. |

Nothing is uncounted: the first line counts every move per pair of
states, and `show routes` gives every route's current state. A knob
would change no outcome, only how much is written.

The FIB thread folds its lines too, by time. It writes a line at info
(`fib: changes`) at most once a second while the routes keep changing,
each counting what was done since the line before: the `mode` it ran in
(`dry-run`, only reported, or `install`, sent to the kernel), the routes
installed or replaced (`install`) and removed (`delete`), the operations
that failed (`failed`), and the first eight prefixes, `...` marking the
rest. A change of state or of `enforcement` takes at most one operation
for each destination it counts in `best_changed`: a removal for one whose
only route it held, an install for one whose best route has another next
hop. The `enforcement` change above, `best_changed=4800`, comes with

```
2026-10-22T12:34:56.789Z INFO  msg="fib: changes" mode=install install=1300 delete=3500 failed=0 prefixes=192.0.2.0/24,192.0.2.128/25,198.51.100.0/24,198.51.100.0/25,203.0.113.0/24,203.0.113.0/25,203.0.113.128/25,2001:db8::/32,...
```

For the FIB thread a change is what the RIB made of one of its inputs (an
UPDATE, a session that went down, a change of the VRPs or of
`enforcement`, a reload, a change of the kernel's routing table that
changed what a next hop resolves to), a switch to install mode with its
reconcile, the removal of stale routes at startup, or that of every route
at shutdown.
A change that comes a second or more after the last line gets
its line at once, as soon as it is applied. Those that follow within the
second are added up and written a second after that line: a table that
loads from a peer, an UPDATE at a time, or a burst of VRP changes, costs
one line a second however many changes it makes, never one per route or
per UPDATE. A change that takes more than a second to apply, such as one
that moves a whole table, has a line a second with the counts so far. The
thread writes what it counted within a second of the last change even if
nothing else happens, at once before a switch of mode, so that no line
mixes the modes, and at shutdown, so that every operation is counted on
some line. The lines' counts add up to every operation done.

Each route has a line of its own at `debug` (`fib: dry-run` or `fib:
applied`, with `op`, `prefix`, `gateway` and `oif`, and `onlink=yes` for
a gateway on the interface's link that no route covers; for a route shared
among several, `hops` with each gateway, interface and weight instead),
written as it is done. A route goes through the hop its next hop resolves to (see [Next
hops](#next-hops)): `gateway` is the next hop itself on a connected
network, else the gateway of the kernel route that resolves it, and `oif`
the index of the interface it is reached on. A delete the kernel answers
`ESRCH`, having removed the route itself, as IPv4 does with the routes
through an interface that goes down, is done all the same: its line says
`fib: already gone`, and it counts as a `delete`, not a failure. A route
bgpfcd installs for the first time goes in only where the kernel has no
route with its destination and metric (20, as FRR's zebra gives its own):
where another program's route is there, the kernel keeps that one and
answers `EEXIST`, and the route's line is a failure, `error="another route
has this destination and metric (File exists): left in place, as bgpfcd
replaces no route of another program"`; `show fib` lists the route
`pending`. When that route leaves the kernel's table, the RIB offers the
route again, and it goes in. A
failed operation has one at error (`fib: failed`, with the kernel's
`error`), at once, the first three of a change, and three at most between
two `fib: changes` lines, whatever the number of changes; the others at
`debug`. The `fib: changes` line that counts them is then at error too,
with every failure in `failed`. A kernel that refuses one route, for want
of `CAP_NET_ADMIN` for instance, often refuses the whole table, and the
first already names the reason; a table that loads from a peer, a change
an UPDATE, so costs at most three error
lines and one `fib: changes` line a second, not a line a route. At
`log { level warn; }` the FIB thread writes only its failures.

## Next hops

A route is used only if its next hop resolves in the kernel's main
routing table (RFC 4271 §9.1.2; `docs/config.md`, "Route selection"):
`show nexthops` and `GET /v1/nexthops` list every next hop the routes
use, in address order, held routes included:

```
next-hop                                state      gateway                                 interface       through                                       routes
10.255.7.30                             resolved   10.99.7.1                               v12b            10.255.7.30/32                                     1
198.51.100.9                            unresolved -                                       -               -                                                  3
kernel routes 12
```

A next hop that wants packets with a label, or to an SRv6 SID, is listed with it, as
`192.0.2.3 label 100`, once for each; `"encap"` in JSON is all that packets are put
into, the labels of the way there included. With `mpls` in `docs/config.md`, `our
label N` and `"our_label"` are the label that others send with to go there.

A resolved next hop gives the hop its routes are installed through: the
next hop itself on a connected network, else the gateway of the kernel
route that resolves it (`through`), with the interface it is reached on
(its name, or its index when the name is unknown). A gateway that the
kernel route has `onlink`, on the interface's link though no route covers
it, as an IGP's route over an unnumbered link has, shows as `GATEWAY
onlink`, and its JSON has `"onlink":true`: routes go to the kernel
through it `onlink` too, as the kernel requires. A route whose next hop
does not resolve stays in the Adj-RIB-In, counted as received and held,
but is no candidate for route selection, so it is neither installed nor
advertised; it is used again, with no UPDATE from its neighbor, once its
next hop resolves. `show routes PREFIX` lists it after the candidates,
marked `!`, followed by `next hop unresolvable`, and its JSON has
`"held":"next-hop"`. An address of this host has the state `ours` (`"ours":true` in the
JSON) and holds its routes the same way. A route of a neighbor a hop away whose next hop is
behind a router (`docs/config.md`, "Next hops") is marked `next hop not on a
shared network`, `"held":"off-link"`, though the next hop resolves. A route held for its validation state shows that
reason, whatever its next hop: the RPKI rules come first. In the JSON,
`gateway`, `oif`, `interface` and `through` are `null` where the text
has `-`; `cost` is the interior cost: by default 0 on a network of ours, else 2147483648, which stands for one that nobody says; `kernel_routes` counts the routes the copy below holds.

A kernel thread follows that table: it reads it whole at startup, before
the RIB judges any route, and then the kernel's notifications of the
routes of both families, of the interfaces and of the IPv4 addresses
removed. It keeps the routes a next hop may resolve through, all but
bgpfcd's own, each route where the kernel holds
several with one prefix and metric, and hands the RIB the one the kernel
uses there. It reads the table whole again when the kernel drops
notifications, when an interface goes down or away or an IPv4 address is
removed, since IPv4 then removes the routes through it without a
notification of their own, and when a change comes that it cannot place
for sure, as where a route of bgpfcd's sits beside another program's at
one prefix and metric; the RIB keeps its copy until the new one arrives.
Such a reading comes 100 ms after what asked for it, with what else
changed meanwhile, and a second after the start of the one before at the
earliest. One that lost notifications on the way, or met a change it could
not place, is not the whole table: its line says `complete=no`, the RIB
takes it all the same, and the thread reads again (`incomplete`) after a
pause that doubles from a second to a minute while that goes on.
Notifications that come within 10 ms of the first of a batch reach the RIB
together, by their net effect, so that a route deleted and added again at
once changes nothing. The thread never writes to the kernel, in dry-run
and install mode alike. After a whole reading that an interface, an
address, lost notifications or a change it could not place asked for,
the FIB thread checks the routes it installed (below), since the kernel
may have removed some of them without a word, and the interface be back
up before the reading, so that the RIB sees nothing change.

```
2026-10-27T12:34:56.789Z INFO  msg="kernel: table read" routes=12 links=4 reason=startup
```

`routes` is the routes kept, `links` the interfaces. The line is at info
at startup and after the thread opened a new socket (`reopened`, after an
error of the old one, which is logged at error); at `debug` for the reads
an interface going down (`link-down`) or away (`link-gone`), an IPv4
address removed (`address-removed`), lost notifications (`lost-events`), a
change it cannot place (`unclear`) or a reading before that was not whole
(`incomplete`) ask for. Lost notifications also have a line at warn, at
once and then at most one a minute, `times` counting those since the line
before:

```
2026-10-27T12:34:56.789Z WARN  msg="kernel: route events lost, reading the table again" times=1
```

The FIB thread's check reads the kernel's routes with bgpfcd's protocol
number in its table, in install mode only. Where they differ from those
it installed, it installs again each route the kernel lost, sets again
one the kernel has through another hop, and removes one of bgpfcd's
protocol it did not install, and says so in one line at info, its
operations then counted in a `fib: changes` line as any others:

```
2026-10-27T12:34:56.789Z INFO  msg="fib: kernel routes differ, repairing" missing=2 wrong=0 unknown=0 prefixes=192.0.2.0/24,198.51.100.0/24
```

A check that finds nothing writes nothing; one that cannot read the
kernel's routes writes `fib: cannot check the kernel's routes` at error
with the `error`, and the next whole reading checks again.

A change of the table that changes what a next hop in use resolves to is
one line at info, however many routes it moves:

```
2026-10-27T12:34:56.789Z INFO  msg="rib: next hops changed" resolved=0 unresolved=1 moved=1 held=3 released=0 best_changed=3 next_hops="10.0.0.9 via 10.99.7.1 dev v12b,198.51.100.9 unresolved"
```

`resolved` next hops resolve now and did not, `unresolved` no longer do,
and `moved` resolve through another gateway or interface. `held` routes
the change took out of use, `released` it put back into use, and
`best_changed` destinations then have another best route, or none. A
route whose next hop moved stays the best and goes to the kernel again
through the new hop, with no UPDATE to any neighbor. `next_hops` names
the first eight next hops it changed as they are now, `...` marking the
rest; at `debug` each has a line of its own (`rib: next hop changed`,
with its `gateway`, `oif`, `interface`, the kernel route it resolves
`through`, and its `routes`). The routes it moves show in the FIB
thread's `fib: changes` lines, never a line a route at info.
## Route reflection

A route's `originator_id` member (an `originator ID` suffix on its line) is
its ORIGINATOR_ID (RFC 4456 §8), the BGP Identifier of the router that
brought it into the AS, or `null`; its `cluster_list` member (`clusters
ID,ID`) is its CLUSTER_LIST, the last cluster first, or empty. They are as
the RIB holds the route: as received, and on a route reflector with the
neighbor's own identifier where a route from an internal neighbor came
without one. The cluster of this router, which a reflected route is sent
with, is not shown. A route ignored because it has been here before (§8) is
not in the RIB and in no list.

A neighbor's `dynamic` member (`dynamic, from PREFIX` in `show neighbor`) is
the range of the `dynamic-neighbors` block it comes from (`docs/config.md`,
"Dynamic neighbors"), or `null` (no line) for one with a `neighbor` block.

In a confederation (RFC 5065), a route's Member-ASes come first in the path that
`show routes` prints, in parentheses, as in `(65002) 64510`. In JSON they are in
`member_path`, which only a route that has some has, and not in `as_path`.

A neighbor with outbound route filters (RFC 5291) has a line for each family in
`show neighbor`, `outbound route filter sent for ipv4-unicast` or `outbound route
filter received for ipv4-unicast, 12 entries`, and in JSON a `filters` member,
which no other neighbor has: `{"sent":[{"family":"ipv4-unicast"}],
"received":[{"family":"ipv4-unicast","entries":12}]}`.

A neighbor's `route_reflector` member (`route-reflector client` or
`route-reflector non-client` in `show neighbor`) is what the neighbor is to
this router as a reflector, or `null` (no line) for an external neighbor
and where this router is none (`docs/config.md`, "Route reflection").

## Only to Customer

A route's `aigp` member (an `aigp N` suffix on its line) is its accumulated IGP
metric (RFC 7311), as received or as import policy set it.

A neighbor with a `role` (`docs/config.md`, "BGP Roles") takes part in the
RFC 9234 §5 procedures, which `show routes` and `GET /v1/routes` make
visible. A route's `otc` member (an `otc N` suffix on its line) is the AS in
its Only to Customer attribute, or `null` (no suffix) if it has none. It is
the attribute as the RIB holds the route: as received, or with the
neighbor's AS where the ingress procedure added it. The attribute that goes
out may differ: the egress procedure adds our AS to a route without one
that is sent to a customer, a peer or an RS-Client, when the UPDATE is
built, and `show routes` does not show that.

A neighbor's `session.role` is `null` without a `role`; otherwise `local` is
our Role and `remote` the Role the neighbor sent, or `null` if it sent none
(permitted unless the neighbor has `role-strict yes`). Both are named as
in the configuration: `provider`, `rs`, `rs-client`, `customer`, `peer`.

A route that is a route leak by RFC 9234 §5 never reaches the Loc-RIB or
the neighbor's received count: it came with the attribute from a customer
or an RS-Client, or from a peer with an AS other than the peer's in it.
bgpfcd logs it once per UPDATE as a warning (`msg="rib: route leak, routes
ignored"` with `peer`, `family`, `otc`, the number of `routes` and the
`first` prefix) and keeps the session up. A route the neighbor sent before
for the same prefix is withdrawn, as for an AS loop; with ADD-PATH, the one
it sent under the same Path Identifier (RFC 7911 §5). A session that is
refused for its Roles is logged with the NOTIFICATION it sent, OPEN Message
Error / Role Mismatch (subcode 11).

## Flow specifications

`show routes ipv4-flowspec` and `ipv6-flowspec` list rules where other families
have prefixes, and end in what is to be done:

```
*dst 192.0.2.0/24 proto 17 dport >=137&<=139,8080 -  IGP - - disabled 65010 via 198.51.100.7 discard
!dst 203.0.113.0/24 proto 6 -  IGP - - disabled 65010 via 198.51.100.7 not the neighbor's traffic rate 1000000
```

All components have to match: `dst`, `src` (as `ADDRESS/OFFSET-LENGTH` where the
first bits do not count), `proto`, `port` (either one), `dport`, `sport`,
`icmp-type`, `icmp-code`, `tcp-flags`, `length`, `dscp`, `fragment` and
`flow-label`. Of a list, `,` is "or" and `&` is "and". Flags match if any that is
named is set, after `=` if all are, and after `!` if not.

The actions are `discard`, `rate N` (octets a second), `rate-packets N`, `mark
DSCP`, `redirect ADDRESS`, `copy ADDRESS`, `redirect TARGET` (to the VRF of a
route target), `sample`, `continue` (later rules are asked as well) and `stop`
(they are not, as without either). JSON has them in `actions`.

`show flowspec` is about the kernel: `mode install` or `mode dry-run`, then the
rules as packets meet them.

```
mode install
dst 192.0.2.0/24 proto 17 dport 53 discard; 8120 packets, 9744000 octets
dst 192.0.2.7/32 redirect 198.51.100.1; not enforced: no way to redirect 198.51.100.1
```

## Labels, VPNs and EVPN

A route of these families is shown by what makes it one destination: a prefix
(`198.51.100.0/24`), one of a VPN after its Route Distinguisher
(`65000:1:198.51.100.0/24`), a route target membership (`origin-as 65000 target
65000:100`), an SR Policy (`color 100 endpoint 192.0.2.9 distinguisher 1`), or
for EVPN the Route Distinguisher, the kind and what it is about:

```
*65000:1 ad esi 00:01:02:03:04:05:06:07:08:09 tag 0
*65000:1 mac 02:00:00:00:00:0a ip 192.0.2.7 192.0.2.9 IGP - - disabled - via 192.0.2.1 label 6 vni 100 target 65000:100
*65000:1 multicast 192.0.2.9
*65000:1 segment 00:01:02:03:04:05:06:07:08:09 192.0.2.9
*65000:1 prefix 198.51.100.0/24
```

What else a route says ends its line: `label N`, for EVPN with the same 24 bits
as a VNI, `esi`, `gateway`, and the route targets as `target T`. JSON has the
first of these in `label`, and every extended community of a route, of any
family, in `ext_communities`.

## Link-state

`show routes link-state` lists the objects of the topology (RFC 9552) where
other families have prefixes: `node PROTOCOL ROUTER`, `link PROTOCOL FROM > TO
ADDRESS` and `prefix PROTOCOL ROUTER PREFIX`, with `#N` after the protocol for
a BGP-LS Instance Identifier but 0. A line ends in what the BGP-LS Attribute
says, such as `igp-metric 10`:

```
*link ospfv2 10.0.0.1 > 10.0.0.2 192.0.2.1  192.0.2.9 IGP - - disabled - via 192.0.2.10 max-bandwidth 1250000000 igp-metric 10
```

In JSON a route has all of it, each value with its name. A bandwidth is in
octets a second, and what bgpfcd does not know by name is `tlv-N` with its
octets in hexadecimal. An attribute may have a name more than once.

```json
{"prefix":"link ospfv2 10.0.0.1 > 10.0.0.2 192.0.2.1", ...,
 "link_state":{"type":"link","protocol":"ospfv2","instance":0,
   "local_node":[{"name":"as","value":65000},{"name":"igp-router-id","value":"10.0.0.1"}],
   "remote_node":[{"name":"as","value":65000},{"name":"igp-router-id","value":"10.0.0.2"}],
   "descriptors":[{"name":"interface-address","value":"192.0.2.1"}],
   "attributes":[{"name":"max-bandwidth","value":1250000000},{"name":"igp-metric","value":10}]}}
```

## RPKI

`show rpki` and `GET /v1/rpki` report the `rpki` block (`docs/config.md`,
"RPKI"), Routinator when bgpfcd runs it (`mode sidecar`), and the RTR
client. bgpfcd validates with the VRPs of one cache at a time (RFC 8210
§10), which `in_use` (`in use`) marks, and its client talks to one cache
at a time, which `current` marks: the one it is connected to, or the one
it tries next. Once that cache has sent its VRPs, both mark the same
cache. After a move to another cache they differ: the last VRPs stay in
use until the new cache has sent a full set, which replaces them, or until
they expire (§10, §6). With `mode sidecar` the client's one cache is
Routinator's RTR address on loopback, listed as `cache ADDRESS (sidecar)`
at preference 0.

```
mode sidecar
enforcement drop-invalid
startup accept
aspa monitor
validation active
sidecar running pid 4242 for 312s, routinator 0.15.3 (/usr/bin/routinator)
sidecar rtr 127.0.0.1:41234, restarts 1, failures 0, last exit: killed by signal 9 (SIGKILL)
sidecar last validation 142s ago
cache 127.0.0.1:41234 (sidecar) preference 0, in use, current
state idle, connected, version 2
session-id 4242 serial 17
last sync 12s ago
vrps ipv4 512340 ipv6 121877 from 127.0.0.1:41234, expire in 7188s
aspas 1420
failures 0
```

| Member | Line | Meaning |
|---|---|---|
| `mode` | `mode` | `disabled`, `external` or `sidecar` |
| `enforcement` | `enforcement` | what acts on the validation state: `drop-invalid`, `prefer-valid` or `off` (see [Validation state](#validation-state)); written or the default, and shown in every mode |
| `startup` | `startup` | what becomes of the routes while validation waits for the first full set: `accept` or `hold` (`docs/config.md`, "Startup window"); written or the default, and shown in every mode, although with `mode disabled` it holds nothing |
| `aspa` | `aspa` | what is done with ASPA records: `off`, `monitor`, `deprefer-invalid` or `drop-invalid` (see [Path verification](#path-verification)) |
| `validation` | `validation` | `off`: no RTR client runs, so every route is `disabled` and used, as with `mode disabled` or after a reload that could not start the client or Routinator; `waiting` (`waiting Ns for the first full set: ...`): the client has had no full set yet, so every route is `disabled`, and used as received (`every route is disabled and used unvalidated`) or, under `startup hold`, held (`every route is disabled and held (startup hold)`); `enforcement` acts once the set arrives (`docs/config.md`, "Startup window"); `active`: the RIB validates with a cache's VRPs, or with VRPs held from one until they expire |
| `waiting_seconds` | `waiting Ns` | while `validation` is `waiting`, for how long; `null` otherwise |
| `sidecar` | `sidecar` | Routinator, while bgpfcd runs it: see below. `null` without; with `mode sidecar` that means a reload could not start it, and the text says `sidecar not running` |
| `caches` | `cache` | the configured caches, and with a sidecar the client's cache at Routinator's address, marked `(sidecar)` in the text: `host`, `port`, `preference`, `in_use` (`in use`: its VRPs are in use) and `current` (`current`: the client talks to it) |
| `running` | `state stopped` | whether the client runs; it stops only when the RIB is gone |
| `state` | `state` | the session with the current cache: `disconnected`, `connecting` (a connection attempt is under way), `querying` (a query is out), `receiving` (an answer is coming in) or `idle` (in sync, waiting to poll) |
| `connected` | `connected` | whether a TCP connection to it is open |
| `version` | `version` | the RTR protocol version spoken: 2 (draft-ietf-sidrops-8210bis-32) with `aspa` on, 1 (RFC 8210), or 0 (RFC 6810) after a fallback (RFC 8210 §7) or with `version 0` |
| `session_id`, `serial` | `session-id`, `serial` | the cache's Session ID and the Serial Number of the data, while the client can ask for changes since then (RFC 8210 §5.1) |
| `synced_seconds_ago` | `last sync` | since the cache's last End of Data |
| `vrps` | `vrps` | the VRPs in use, per family, and `from` (`from`) the cache they came from, `host` and `port`: the one `in_use` marks, or after a reload maybe a cache the list no longer has; `null` once VRPs held from a cache bgpfcd moved away from expired. `vrps` is `null` (`none yet`) before any cache sent data, when every route is `disabled` |
| `aspas` | `aspas` | how many ASPA records are in use, one an AS. `null` while there is no data, with `aspa off`, and when the cache speaks no RTR version that carries them; in the last case the text says `aspas none: ...` |
| `router_keys` | `router-keys` | how many keys of routers are in use, with which signed paths are checked; the line is there if there is one. `null` without a client |
| `expires_in_seconds` | `expire in` | until those VRPs expire unless a cache refreshes them (RFC 8210 §6); then every route becomes `not-found` |
| `failures` | `failures` | failed attempts, connections lost before the cache was in sync, and No Data Available answers in a row; 0 again once a cache brings bgpfcd in sync |
| `last_error`, `last_error_seconds_ago` | `last error` | the last warning or error the client logged, with its fields as the log line has them, and how long ago; the text line escapes any control character (`\n`, `\u{001b}`), so that what a cache wrote stays on its line |

Without a client, in `mode disabled`, every member but `mode`,
`enforcement`, `startup`, `aspa`, `validation` (`off`) and `caches` is `null`,
`false` or 0, and the text lists only those six. The members are the same in every
mode.

The `sidecar` object and its lines, `sidecar STATE, routinator VERSION
(BINARY)`, `sidecar rtr ADDRESS, restarts N, failures N, last exit:
REASON` and, once Routinator has said when it validates, `sidecar last
validation Ns ago, validating for Ns`, come from the sidecar at each request:

| Member | Line | Meaning |
|---|---|---|
| `state` | `sidecar STATE` | `starting` (a start is under way), `running` (`running pid N for Ns`), `backing-off` (`backing-off after N failures, next attempt in Ns`: it failed, and is started again after a delay that doubles with each failure in a row up to the `restart-backoff` cap), `failed` (`FAILED after N failures in a row, next attempt in Ns`, the alarm below), `shutting-down` (bgpfcd is stopping it) or `stopped` |
| `alarm` | `FAILED` | whether `state` is `failed` |
| `pid` | `pid` | Routinator's process id, while one runs or is being stopped |
| `running_seconds` | `for Ns` | how long it has run, while `running` |
| `retry_in_seconds` | `next attempt in Ns` | until it is started again, while `backing-off` or `failed` |
| `restarts` | `restarts` | how often it was started again after it failed, since bgpfcd started it; a reload that changes the `sidecar` block starts it afresh |
| `consecutive_failures` | `failures` | its failures in a row: those since it last ran for `stable-after` seconds |
| `last_exit` | `last exit` | how it last ended: `exited with status N`, `killed by signal N (NAME)`, or `could not be started: REASON`, as when a replaced binary is of another release; `null`, and no text, before it first ended. The text escapes any control character |
| `last_validation_seconds_ago` | `last validation` | how long ago a validation run last ended, over all its restarts; `null`, and no text, before one did or while its log does not say (`docs/config.md`, `global-args`) |
| `validating_seconds` | `validating for` | how long the run under way has taken; `null`, and no text, between runs |
| `rtr` | `sidecar rtr` | where it serves RTR: the `rtr-listen` address, with the port bgpfcd picked when that is 0 |
| `binary`, `version` | `routinator VERSION (BINARY)` | the binary the `sidecar` block names, and the version it reported when last checked: at start, and before a restart once the binary was replaced |

A Routinator that has failed `failure-threshold` times in a row, or once
in a way another start cannot mend (`docs/config.md`,
`failure-threshold`), is `failed`: `FAILED` in upper case, and `alarm` true (issue #70: repeated
failures surface as an operational error, not only as log lines);
`show status` lists it among the [alarms](#alarms). bgpfcd also logs each of these failures at error (`RPKI sidecar keeps failing;
the validator is not running, retrying at the backoff cap`, or `RPKI
sidecar cannot run as it is installed or configured; retrying at the
backoff cap`), and keeps
starting it at the `restart-backoff` cap. While such a retry runs, the
state is `running` and `failures` keeps its count; once Routinator has run
`stable-after` seconds, the count is 0 again and bgpfcd logs `RPKI sidecar
is stable again`. Routing goes on meanwhile: the VRPs Routinator last sent
stay in use until they expire (`expire in`; by default the Expire Interval
of 7200 seconds that Routinator announces), and then every route is
`not-found`, so that `drop-invalid` holds nothing (RFC 8210 §6). A failing
Routinator is not restarted by a reload that leaves its block alone.

## Alarms

`show status` and `GET /v1/status` end with what needs an operator now:
a line `alarm ...` for each alarm, and their names in `alarms`, an empty
array when there is none. They are the one reply a monitoring system
needs to poll. These are the alarms:

| Name | Line | Raised while |
|---|---|---|
| `rpki-sidecar-failed` | `alarm rpki sidecar failed: N failures in a row` | Routinator has failed `failure-threshold` times in a row, or once in a way another start cannot mend, and waits for its next start: the `failed` state of `show rpki` (see [RPKI](#rpki)) |
| `rpki-sidecar-not-running` | `alarm rpki sidecar not running: validation is off` | the `rpki` block has `mode sidecar`, but a reload could not start Routinator: `sidecar not running` in `show rpki`, and every route `disabled` while enforcement is expected (issue #71). The next reload starts it again, also from an unchanged file (`docs/config.md`, "Reload") |
| `rpki-client-not-running` | `alarm rpki client not running: validation is off` | the same for an RTR client that a reload could not start, with `mode external` |
| `rpki-sidecar-not-validating` | `alarm rpki sidecar not validating: no validation run has ended for Ns` | Routinator runs, but no validation run has ended for three times `refresh`, and an hour at least: it goes on serving the VRPs of the last one, older with each refresh (issue #73) |
| `rpki-data-stale` | `alarm rpki data stale: no refresh, due Ns ago, and it expires in Ns` | no cache has refreshed the data in use, and more than half of the time between the refresh it was due and its end has passed (RFC 8210 §6) |
| `rpki-data-expired` | `alarm rpki data expired: every route is not-found` | the data in use has expired, and no cache has sent any since |
| `rpki-aspa-no-records` | `alarm rpki aspa has no records: no path is verified` | `aspa` is on, but the cache in use speaks no RTR version that carries ASPA records (see [Path verification](#path-verification)) |

Before the alarms, `show status` says `rpki MODE, validation STATE`, with
the mode of the `rpki` block and `off`, `waiting` or `active` as `show
rpki` has them; the JSON has `"rpki": {"mode": ..., "validation": ...}`.
Both come from the thread that also applies a reload. If it does not
answer within 10 seconds, as during a reload that waits for a slow
Routinator to stop, the line is `rpki unknown`, and `rpki` and `alarms`
are `null` in the JSON: not known, which an empty list would hide. A
question that got no answer stays queued for that thread until it is
free; once 16 are queued, `show status` says `rpki unknown` at once,
rather than wait for room, and `show rpki` fails with `coordinator busy`,
so that polling through a long reload neither hangs nor holds the HTTP
API's connections.

```
bgpfcd 1.2.1
local-as AS65000 router-id 192.0.2.1
neighbors 2 established 2
fib mode dry-run
rpki sidecar, validation active
alarm rpki sidecar failed: 7 failures in a row
```

## Reload

`SIGHUP`, `bgpfcctl reload` and `POST /v1/reload` all re-read the file
named with `-c`. A file that fails to parse, validate or compile leaves the
running configuration untouched and reports the errors. Otherwise, per
`docs/config.md`: new neighbors start; removed ones stop with Cease / Peer
De-configured; neighbors whose session parameters changed (a `role` and
`role-strict` among them) stop with Cease /
Other Configuration Change and start again; neighbors whose import policy
changed have the routes they sent imported again under it at once, from
the routes bgpfcd kept, with no ROUTE-REFRESH (the log says `rib:
re-import`, below), and those whose export policy changed are sent the
difference (`rib: re-export`), with no ROUTE-REFRESH either; a changed
`advertisement-interval` applies to the running session without a reset, a
changed `graceful-shutdown` marks or unmarks its routes (the summary says
`graceful-shutdown changed for N`), and so does a changed `maximum-prefix` (a session
already over its new limit ends with Cease / Maximum Number of Prefixes
Reached); a changed `fib { mode }` is applied; a changed
`log { level }` takes effect at once; a changed `rpki` block restarts the
RTR client, which keeps the VRPs it had until a cache of the new list has
sent a full set, or stops it with `mode disabled`, every route `disabled`
again, and restarts Routinator only when its `sidecar` block changes; a changed `enforcement` alone leaves the client alone and judges
every route again under the new mode at once (the summary says `rpki
enforcement MODE`, the log `rib: rpki enforcement changed`), and so does a
changed `startup`, which judges again the routes not validated yet (the
summary says `rpki startup SETTING`, the log `rib: rpki startup changed`),
and a changed `aspa`, which verifies every path again (`rpki aspa MODE`,
`rib: rpki aspa changed`);
a changed `tcp-keepalive` leaves the client alone too, and reaches the
connection in use at once as well as every later one (the summary says
`rpki tcp-keepalive idle N interval N count N`, the log `rpki: tcp
keep-alive changed`).
`router-id` and `local-as` changes are refused, and `listen`,
`control`, `fib { table }`, `fib { protocol }` and `netns` changes are
noted for the next restart (`netns changed: takes effect at the next
restart; bgpfcd stays in PATH`).

A route an import policy rejects whatever its validation state is not
kept, so importing again cannot bring it back: when import policy has
dropped a route of a neighbor since its session came up, or since it was
last asked, a reload that changes the neighbor's import policy also sends
it a ROUTE-REFRESH for the family (RFC 2918), if it advertised the
capability and the family, and the routes it
sends again meet the new policy as they come (`route refresh sent` in the
log). A ROUTE-REFRESH names a family and nothing finer (RFC 2918 §3), so
the neighbor sends every route of the family again, not only those
dropped, and bgpfcd asks whether or not the new policy would take any of
them, which only the routes could tell. So under an import policy that
rejects any route at all, as one that filters bogons or too-specific
prefixes usually does, every reload that changes that neighbor's import
policy, even only a `set local-pref`, has it send the family again: as
much work for both sides as before re-import existed, though the change
itself applies at once, from the routes kept. Not keeping the routes
import policy rejects is what bounds a filtered neighbor's memory by its
`maximum-prefix`, which counts only the routes kept. A neighbor without
the capability gets them back only when it sends them again or after
`clear neighbor` (a warning, `rib: re-import cannot ask the peer for the
routes import policy dropped`, names the neighbor and family). One line
counts what importing again did, whatever the number of
routes: the neighbors, the routes put through the new policy, those it
made something else of (`changed`: other attributes, another `set rpki`,
held or used, or not kept), took out of use (`held`), put back into use
(`released`) or no longer keeps (`dropped`), the destinations whose best
route changed, and the families each neighbor is asked for again
(`refresh`, `FAMILY@NEIGHBOR`, or `none`):

```
2026-10-22T12:34:56.789Z INFO  msg="rib: re-import" peers=198.51.100.1 routes=950000 changed=950000 held=0 released=0 dropped=12 best_changed=930000 refresh=none
```

On a full table this takes about a second of the RIB thread, as long as
the neighbor sending the table again would (`benches/rib.rs`,
`reimport_*`, in `bgpfc-rib`).
