# Configuration language

This is the authoritative grammar for `bgpfcd` configuration files
(AGENTS.md §3, "Config"). `contrib/bgpfc.conf` is a complete example, and
`contrib/examples/` has one for each kind of network, which
[`docs/hardening.md`](hardening.md) explains. Parsing
and validation live in `crates/bgpfc-config`; every change to that crate
updates this file in the same commit.

A file that is written for BIRD 3 is run as well, whole: bgpfcd tells the two languages apart by
itself. [`docs/bird.md`](bird.md) has what is there of it.

## Lexical structure

- A file is UTF-8 text. `#` starts a comment that runs to the end of the line.
- Words are runs of characters other than whitespace, `{`, `}`, `;`, `"`
  and `#`. Addresses, prefixes, communities, numbers and keywords are all
  words; the parser gives them meaning by position.
- Strings are double-quoted. Escapes: `\"`, `\\`, `\n`, `\t`. Strings may
  span lines. Only the as-path regex and the description need quoting;
  everywhere else a string and a word are interchangeable.
- Every statement ends with `;` or with a `{ ... }` block.

Errors are reported as `file:line:col: message` with the source line and a
caret, and the parser recovers at the next `;` or `}` so one run reports
several problems. Lexical and syntax errors are reported first; once the file
parses, value and cross-reference errors are reported together.

## Grammar

```ebnf
file        = { statement } ;
statement   = word { argument } ( ";" | block ) ;
block       = "{" { statement } "}" ;
argument    = word | string ;
```

The statements that have meaning are listed below. `yes-no` is one of
`yes`, `no`, `on`, `off`, `true`, `false`. Any other keyword, any
statement repeated where it may appear only once, and any wrong number of
arguments is an error. So are blocks nested more than 32 deep.

```ebnf
config       = { global | prefix-list | policy | tcp-ao | template | neighbor
                 | dynamic-neighbors } ;

global       = "include" argument ";"            (* repeatable; see "Files" *)
             | "router-id" ipv4 ";"              (* required; not 0.0.0.0 *)
             | "local-as" asn ";"                (* required; never 0 *)
             | "confederation" "{" "identifier" asn ";" { "members" asn { asn } ";" } "}"
                                                 (* see "Confederations" *)
             | "cluster-id" ipv4 ";"             (* default the router-id; not 0.0.0.0 *)
             | "client-to-client-reflection" yes-no ";"   (* default yes *)
             | "maximum-paths" [ "external" paths ] [ "internal" paths ] ";"
                                                 (* at least one of them, in
                                                    either order; each 1 by default *)
             | "multipath-relax" yes-no ";"      (* default no *)
             | "igp-cost" ( "connected" | "kernel-metric" | "off" ) ";"
                                                     (* default connected; see "Working with an IGP" *)
             | "resolve-via-default" yes-no ";"      (* default yes; see "Next hops" *)
             | "threads" threads ";"             (* default: as many as there are cores;
                                                    see "Several cores" *)
             | "route-times" yes-no ";"          (* default no; see "Command line" *)
             | "originate" "{" { "policy" name ";" | prefix network } "}"   (* see "Our own routes" *)
             | "aggregate" prefix ( ";" | "{" { aggregate-item } "}" )   (* repeatable; see "Aggregates" *)
             | "redistribute" "kernel" "{" "protocol" protocol { protocol } ";" "policy" name ";" "}"
             | "log" "{" [ "level" level ";" ] "}"
             | "listen" "{" "address" ip ";" [ "port" u16 ";" ] "}"   (* repeatable *)
             | "fib" "{" { fib-item } "}"
             | "control" "{" { control-item } "}"
             | "rpki" "{" { rpki-item } "}"      (* none: validation disabled *)
             | "flowspec" "{" { flowspec-item } "}"         (* once; see "Flow specifications" *)
             | "convergence" "{" { convergence-item } "}"   (* once; see "Convergence" *)
             | "mrt" "{" { mrt-item } "}"        (* once; none: nothing is written *)
             | "bmp-station" name "{" { bmp-item } "}"   (* repeatable; each name once *)
             | "mpls" "{" "labels" u20 u20 ";" [ "srgb" u20 u20 ";" ] "}"
                                                 (* once; see "Labels" and "Prefix-SIDs" *)
             | "srv6" "{" [ "sid" ipv6 "interface" name ";" ] "}"   (* once; see "SRv6" *)
             | "bgpsec" "{" "key-file" path ";" "}"         (* once; see "Signed paths" *)
             | "netns" netns ";"                 (* once; default: the namespace
                                                    bgpfcd is started in *)
             | "vrf" name ( ";" | "{" { vrf-item } "}" ) ;   (* once; default: the
                                                                default VRF *)

vrf-item     = "rd" rd ";"                       (* once, required *)
             | "import-target" rd { rd } ";"     (* repeatable; at least one of *)
             | "export-target" rd { rd } ";"     (* repeatable; the two *)
             | "label" u20 ";" | "sid" ipv6 ";"  (* one of them, required *)
             | "next-hop" ip ";" ;               (* once; default: the address of
                                                    the session *)

paths        = u8 ;                              (* 1 to 64 *)
threads      = u16 ;                             (* 1 to 1024 *)

flowspec-item = "install" yes-no ";"                  (* default no *)
             | "maximum-rules" u32 ";" ;             (* 1 to 10000; default 1000 *)
convergence-item = "startup-wait" seconds ";"           (* 0 to 3600; default 180 *)
             | "on-converged" argument ";"           (* a program: an absolute path *)
             | "ready" ( "started" | "converged" ) ";"   (* default started *)
             | "on-stopping" argument ";"            (* a program: an absolute path *)
             | "stop-wait" seconds ";"               (* 0 to 3600; default 10; needs on-stopping *)
             | "drain" seconds ";" ;                 (* 0 to 3600; default 0 *)
seconds      = u32 ;
mrt-item     = "updates" mrt-file [ "rotate" mrt-period ] ";"     (* once; default 900 *)
             | "table" mrt-file "interval" mrt-period ";" ;       (* once *)
mrt-file     = argument ;                        (* an absolute path; `%Y`, `%m`, `%d`,
                                                    `%H`, `%M`, `%S` and `%%` *)
mrt-period   = u32 ;                             (* seconds, 60 to 86400 *)

bmp-item     = "address" ip ";"                  (* required *)
             | "port" u16 ";"                    (* required; 1 to 65535 *)
             | "monitor" bmp-view { bmp-view } ";"    (* default post-policy loc-rib *)
             | "statistics-interval" u32 ";" ;   (* seconds, 0 to 86400; default 300;
                                                    0: no reports *)
bmp-view     = "pre-policy" | "post-policy" | "adj-rib-out" | "loc-rib" ;

level        = "error" | "warn" | "info" | "debug" | "trace" ;    (* default info *)

fib-item     = "mode" ( "dry-run" | "install" ) ";"   (* default dry-run *)
             | "table" ( "main" | "local" | "default" | u32 ) ";"   (* default main *)
             | "protocol" u8 ";" ;                    (* default 186, RTPROT_BGP *)

control-item = "socket" path ";"
             | "bird-socket" path ";"                 (* for `birdc`; see docs/control.md, "BIRD's commands" *)
             | "http" "{" "listen" ip ":" u16 ";"     (* loopback only *)
                       [ "writes" yes-no ";" ]        (* default no *)
                       [ "token-file" path ";" ] "}" ;

damping-item = ( "suppress" | "reuse" | "half-life" | "max-suppress" ) u32 ";" ;   (* each once *)

rpki-item    = "mode" ( "disabled" | "external" | "sidecar" ) ";"   (* required *)
             | "enforcement" ( "drop-invalid" | "prefer-valid" | "off" ) ";"   (* default drop-invalid *)
             | "startup" ( "accept" | "hold" ) ";"     (* default accept *)
             | "aspa" ( "off" | "monitor" | "deprefer-invalid" | "drop-invalid" ) ";"   (* default off *)
             | "cache" host { cache-option } ";"       (* repeatable; options once each; not with mode sidecar *)
             | "sidecar" "{" { sidecar-item } "}"      (* once; not with mode external *)
             | "version" ( "0" | "1" | "2" ) ";"       (* default 1, with aspa 2; must be 2 with aspa *)
             | "connect-timeout" u32 ";"              (* default 10 *)
             | "response-timeout" u32 ";"             (* default 60 *)
             | "reply-timeout" u32 ";"                (* default 1800 *)
             | "max-expire" u32 ";"                   (* 600-172800; default 172800 *)
             | "max-vrps" u32 ";"                     (* at least 1; default 4000000 *)
             | "backoff" u32 u32 ";"                  (* MIN MAX: 1-7200 each, MIN <= MAX;
                                                         default 1 600, with mode sidecar 1 30 *)
             | "tcp-keepalive" keepalive-option { keepalive-option } ";" ;
                                                      (* options once each; default
                                                         idle 60 interval 10 count 6 *)
cache-option = "port" u16                              (* default 323; not 0 *)
             | "preference" u32 ;                      (* default 0 *)
keepalive-option
             = "idle" u32                              (* 1-32767; default 60 *)
             | "interval" u32                          (* 1-32767; default 10 *)
             | "count" u32 ;                           (* 1-127; default 6 *)

sidecar-item = "binary" path ";"                       (* absolute; default /usr/bin/routinator *)
             | "repository-dir" path ";"               (* absolute; default /var/lib/bgpfc/rpki *)
             | "rtr-listen" ip [ "port" u16 ] ";"      (* loopback; port 0 or 1024-65535;
                                                         default 127.0.0.1 port 0: picked at start *)
             | "rir-tals" yes-no ";"                   (* default yes *)
             | "tals" tal { tal } ";"                  (* further bundled TALs; default none *)
             | "extra-tals-dir" path ";"               (* absolute; default none *)
             | "accept-arin-rpa" yes-no ";"            (* default no *)
             | "refresh" u32 ";"                       (* 1-7199; default 600 *)
             | "config-file" path ";"                  (* absolute; default none *)
             | "global-args" argument { argument } ";" (* escape hatch, before `server` *)
             | "server-args" argument { argument } ";" (* escape hatch, after `server` *)
             | "restart-backoff" u32 u32 ";"           (* INITIAL CAP: 1-3600 each, INITIAL <= CAP;
                                                         default 1 300 *)
             | "stable-after" u32 ";"                  (* 1-86400; default 300 *)
             | "stop-timeout" u32 ";"                  (* 1-3600; default 10 *)
             | "failure-threshold" u32 ";" ;           (* at least 1; default 5 *)
tal          = word ;   (* a TAL Routinator 0.15 bundles: afrinic apnic arin lacnic ripe
                           apnic-testbed arin-ote ripe-pilot nlnetlabs-testbed *)

prefix-list  = "prefix-list" name "{" { prefix-entry ";" } "}" ;
prefix-entry = prefix [ "ge" u8 ] [ "le" u8 ] ;

community-set
             = ( "community-set" | "ext-community-set" | "large-community-set" ) name
                   "{" { community-pattern ";" } "}" ;       (* see "Community sets" *)

policy       = "policy" name "{" { term } "}" ;
term         = "term" name "{" { "match" match ";" } { "set" set ";" } "action" action ";" "}" ;
match        = "prefix" prefix-entry
             | "prefix-list" name
             | "as-path" string
             | "as-path-length" ( u16 | "ge" u16 | "le" u16 | "ge" u16 "le" u16 )
             | "community" ( community | u16 ":peer-as" )
             | "ext-community" ext-community
             | "large-community" ( large-community | u32 ":" u32 ":peer-as" )
             | ( "community-set" | "ext-community-set" | "large-community-set" ) name
             | "origin" ( "igp" | "egp" | "incomplete" )
             | "neighbor" ip
             | "attribute" u8                               (* a type code; see "Policies" *)
             | "rpki" rov-state
             | "bgpsec" ( "valid" | "not-valid" | "unverified" | "unsigned" )
                                                     (* see "Signed paths" *)
             | "family" family ;
rov-state    = "valid" | "invalid" | "not-found" | "disabled" ;
set          = "local-pref" u32
             | "med" ( u32 | "none" )
             | "aigp" ( u64 | "kernel-metric" | "none" )
             | "community" op community { community }
             | "ext-community" op ext-community { ext-community }
             | "large-community" op large-community { large-community }
             | ( "community" | "ext-community" | "large-community" )
                   ( "remove" | "keep" ) "set" name
             | "attribute" "remove" u8 { u8 }
             | "as-path" "prepend" asn { asn }
             | "as-path" "remove-private" ( "leading" | "all" ) [ "replace" ]   (* export policies only *)
             | "next-hop" "self" [ "all" ]                  (* all: also on reflected routes *)
             | "next-hop" "blackhole"                       (* import policies only; see "Blackhole" *)
             | "damping" "off"                  (* import policies only *)
             | "rpki" ( "valid" | "invalid" | "not-found" ) ;   (* import policies only *)
op           = "add" | "remove" | "replace" ;
action       = "accept" | "reject" | "next" ;

bfd-option   = "interval" u32 ";"                    (* milliseconds, 50-60000; default 300 *)
             | "multiplier" u8 ";"                   (* 1-255; default 3 *)
             | "multihop" yes-no ";"                 (* default: see "BFD" *)
             | "password-file" path ";"              (* keyed SHA1; default no authentication *)
             | "password-id" u8 ";"                  (* 0-255; default 1; needs password-file *)
             | "meticulous" yes-no ";" ;             (* default yes; needs password-file *)
tcp-ao       = "tcp-ao" name "{" ao-key { ao-key } "}" ;     (* a key chain; see "Signed sessions" *)
ao-key       = "key" u8 "{" { ao-item } "}" ;                (* the number is both IDs by default *)
ao-item      = "secret-file" path ";"                (* required *)
             | "secret-format" ( "text" | "hex" ) ";"        (* default text *)
             | "algorithm" ( "sha1" | "aes128" ) ";"         (* default sha1 *)
             | "send-id" u8 ";"
             | "recv-id" u8 ";"
             | "include-tcp-options" yes-no ";" ;    (* default yes *)

template     = "template" name "{" { neighbor-item } "}" ;     (* see "Templates" *)
neighbor     = "neighbor" ( ip | link-local ) "{" [ "template" name ";" ] { neighbor-item } "}" ;
link-local   = argument ;                        (* `fe80::1%eth0`: an address in fe80::/64 and its interface *)
                                                     (* template: once, anywhere in the block *)
dynamic-neighbors
             = "dynamic-neighbors" prefix "{" [ "template" name ";" ]
                   { "limit" u32 ";" | neighbor-item } "}" ;
                                                     (* limit: once, 1-5000, default 100; not port or
                                                        passive; see "Dynamic neighbors" *)
neighbor-item
             = "remote-as" asn ";"                   (* required, here or in the template *)
             | "import" name ";"                     (* the same *)
             | "export" name ";"                     (* the same *)
             | "name" name ";"                       (* for BIRD's commands; not in a template; default bgp1, bgp2, ... *)
             | "description" string ";"
             | "port" u16 ";"                        (* default 179 *)
             | "hold-time" u16 ";"                   (* 0 or >= 3; default 90 *)
             | "keepalive-time" u32 ";"              (* default hold-time / 3 *)
             | "connect-retry-time" u32 ";"          (* default 120 *)
             | "send-hold-time" ( u16 | "off" ) ";"  (* default max(480, 2 * hold-time) *)
             | "advertisement-interval" u16 ";"      (* default 30 external, 5 internal; 0 off *)
             | "families" family { family } ";"      (* default the unicast ones *)
             | "extended-next-hop" yes-no ";"        (* default no *)
             | "restart-limit" ( u32 | "off" ) ";"  (* default 10 *)
             | "local-as" asn [ "no-prepend" ] [ "replace-as" ] ";"
                                                     (* another AS of ours that the neighbor knows;
                                                        default the global one; see "Local AS" *)
             | "aigp" yes-no ";"                     (* default yes for internal neighbors, no for external ones *)
             | "bgpsec" ( yes-no | "required" ) ";"  (* default no; see "Signed paths" *)
             | "bgpsec-not-valid" ( "accept" | "drop" ) ";"
                                                     (* default accept; external neighbors with `bgpsec` *)
             | "enforce-first-as" yes-no ";"         (* default no; external neighbors only *)
             | "prefer-older" yes-no ";"             (* default no; see "Route selection" *)
             | "flowspec-validation" yes-no ";"      (* default yes; see "Flow specifications" *)
             | "segment-routing" yes-no ";"          (* default: yes for a neighbor of our AS or
                                                        confederation; see "Segment routing" *)
             | "route-server-client" yes-no ";"      (* default no; external neighbors only; see "Route server" *)
             | "next-hop-self" ( yes-no | "ebgp" | "ibgp" ) ";"
                                                     (* default no; see "Next hops sent" *)
             | "next-hop-check" yes-no ";"           (* default yes; external neighbors a hop away *)
             | "maximum-prefix" family u32 { limit-option } ";"
                                                     (* once per family, options once each; default none;
                                                        see "Prefix limits" *)
             | "maximum-prefix-received" family u32 ";"     (* the same *)
             | "maximum-prefix-out" family u32 ";"   (* the same *)
             | "multihop" [ u8 ] ";"                 (* 1-255, bare 255; default 1 external, the system's internal *)
             | "ttl-security" [ u8 ] ";"             (* hops to the neighbor, 1-254, bare 1; default off; not with multihop *)
             | "local-address" ip ";"                (* the neighbor's family; default the kernel's choice *)
             | "password-file" path ";"              (* TCP MD5; not with tcp-ao *)
             | "tcp-ao" name ";"                     (* a tcp-ao block; not with password-file *)
             | "bfd" yes-no ";"                      (* default no *)
             | "bfd" "{" { bfd-option } "}"          (* on, with these *)
             | "add-path" "receive" family yes-no ";"                  (* once per family; default no *)
             | "add-path" "send" family ( u32 | "all" | "off" ) ";"    (* once per family; u32 is 1-4294967295; default off *)
             | "graceful-restart" ( "yes" | "aware" | "no" ) ";"   (* default aware *)
             | "restart-time" u16 ";"                (* 0-4095; default 120; needs graceful-restart yes *)
             | "stale-time" u16 ";"                  (* 1-65535; default 360; needs graceful-restart yes *)
             | "long-lived-graceful-restart" family u32 ";"   (* once per family; 0-16777215 seconds;
                                                        needs graceful-restart yes *)
             | "damping" ( yes-no ";" | "{" { damping-item } "}" )
                                                     (* default no; external neighbors only;
                                                        see "Route flap damping" *)
             | "orf-prefix" ( "send" name | "receive" [ u32 ] ) ";"
                                                     (* each once; default neither; `receive`
                                                        takes 1000 entries; see "Route filters" *)
             | "enhanced-refresh" yes-no ";"         (* default yes *)
             | "refresh-stale-time" u16 ";"          (* 1-65535; default 360; not with enhanced-refresh no *)
             | "graceful-shutdown" yes-no ";"        (* default no; external sessions only *)
             | "route-reflector-client" yes-no ";"   (* default no; internal sessions only *)
             | "role" role ";"                       (* default none; external sessions only *)
             | "role-strict" yes-no ";"              (* default no; needs a role *)
             | "passive" yes-no ";"                  (* default no *)
             | "allow-as-set" yes-no ";"             (* default no *)
             | "collision-detect-established" yes-no ";" ;   (* default no *)
network      = ";" | "{" { network-item } "}" ;
network-item = "if-route" yes-no ";"                 (* default no *)
             | "discard" yes-no ";"                  (* default no *)
             | "label-index" u32 ";"                 (* see "Prefix-SIDs" *)
             | "community" community { community } ";"
             | "large-community" large-community { large-community } ";" ;
aggregate-item = "contributors" name ";"             (* a prefix-list; default every more specific route *)
             | "origin-as" asn ";"                   (* default ours *)
             | "summary-only" yes-no ";"             (* default no *)
             | "community" community { community } ";"
             | "large-community" large-community { large-community } ";" ;
protocol     = "connected" | "static" | "boot" | "dhcp" | "ra" | "ospf" | "isis" | "rip"
             | "eigrp" | "babel" | "bird" | u8 ;     (* rtm_protocol; not 186, nor fib's *)

limit-option = "warn" ( u8 | "off" )                 (* percent, 1-100; default 80 *)
             | "action" ( "shutdown" | "restart" u32 | "disable" | "discard" | "log" ) ;
                                                     (* default shutdown; restart: 1-86400 seconds *)
family       = "ipv4-unicast" | "ipv6-unicast" | "link-state"
             | "ipv4-flowspec" | "ipv6-flowspec"
             | "ipv4-labeled" | "ipv6-labeled" | "ipv4-vpn" | "ipv6-vpn"
             | "route-target" | "evpn" | "ipv4-sr-policy" | "ipv6-sr-policy" ;
role         = "provider" | "rs" | "rs-client" | "customer" | "peer" ;
```

Value syntax:

| Token | Form |
|---|---|
| `asn` | decimal, 1–4294967295 (the "asplain" of RFC 5396 §2, four octets, RFC 6793; AS 0 is rejected, RFC 7607) |
| `ipv4`, `ip` | dotted quad; `ip` also accepts an IPv6 address |
| `host` | an `ip` (IPv6 without brackets), or a host name: dot-separated labels of letters, digits and hyphens, none starting or ending with a hyphen, the last not all digits (RFC 1123 §2.1), optionally ending in `.` |
| `prefix` | `address/length`; host bits are zeroed |
| `community` | `asn:value` with 16-bit halves, or a well-known one by name: `no-export`, `no-advertise`, `no-export-subconfed` (RFC 1997), `no-peer` (RFC 3765), `accept-own` (RFC 7611), `blackhole` (RFC 7999), `graceful-shutdown` (RFC 8326), `llgr-stale`, `no-llgr` (RFC 9494). Output uses the names too; bgpfcd acts by itself on the first three and on `llgr-stale` (see **Long-Lived Graceful Restart**) |
| `ext-community` | `as2:SUB:ASN:LOCAL`, `as4:SUB:ASN:LOCAL`, `ipv4:SUB:ADDR:LOCAL` (prefix the kind with `nt-` for non-transitive), or `0x` and 16 hex digits |
| `large-community` | `global:local1:local2`, each 32-bit |
| `community-pattern` | a `community`, `ext-community` or `large-community`, whichever the set is of, in which `*` (any) or `A-B` (from A to B) may stand for a number; not for the form of an extended community (`as2`), nor `A-B` for its address |
| `name` | any word |
| `path` | any word or string |
| `rd` | a Route Distinguisher or Route Target: `AS:NUMBER`, or `ADDRESS:NUMBER` |
| `u20` | a label, 16 to 1048575 |
| `netns` | a name in `/run/netns`: one path component, not empty, without `/`, not `.` or `..`, at most 255 octets (iproute2's rule); or an absolute path, starting with `/` |

## Semantics

**Prefix entries.** `10.0.0.0/8` alone matches exactly that prefix.
`le 24` matches every prefix inside `10.0.0.0/8` with a length up to 24.
`ge 16 le 24` restricts the length to 16–24. Both bounds must lie between
the entry's own length and the address size, and `ge` must not exceed `le`.

**Policies.** A policy is an ordered list of terms. For each route, terms run
in order; a term applies when all of its `match` clauses hold (a term without
clauses always applies). An applying term runs its `set` actions in order and
then its action: `accept` and `reject` decide the route, `next` continues
with the following term keeping the modifications. If no term decides, the
route is rejected (AGENTS.md §3, "Policy").

An import policy does not see routes to what is no network of hosts: they are ignored,
with a warning, whatever it says (RFC 4271 §6.3), as BIRD does. Those are `127.0.0.0/8`,
`224.0.0.0/4`, `255.255.255.255/32` and `0.0.0.0/8` (but not `0.0.0.0/0`, nor any other
prefix at that address), `::1`, `fe80::/10` and `ff00::/8`, and what is within them or
holds such an IPv4 address in an IPv6 one. Private networks and others that should not be
seen on the internet are for the policy to reject.

`set community add` adds the values the route does not carry, `remove`
takes the named values away, each as often as it is there (a neighbor may
have sent a community or an extended community several times, and it goes on
as often), and `replace` leaves the route with the
values it names and no others (RFC 8642 §6 asks that this be documented).
`replace` treats no community specially: it takes away the well-known ones
as well, `no-export`, `no-advertise`, `no-export-subconfed` and
`graceful-shutdown` among them, and one that becomes well-known later will
be taken away just the same. To keep one, name it in the list, or use
`remove` and `add`, or `keep` with a community set. Each of the three kinds is a list of its own: `set
community replace` leaves extended and large communities as they are, and
`set ext-community replace` and `set large-community replace` the other
two.

`match community 0:peer-as` and `match large-community 64500:0:peer-as` compare
the last part with the AS of the neighbor that the route comes from or goes to,
so that one export policy does for every member of an exchange (see **Route
server**). A neighbor whose AS does not fit in two octets matches no `community`
of this kind: it needs the large one.

**Community sets.** `community-set`, `ext-community-set` and
`large-community-set` name a set of communities of their kind. Each kind has
names of its own. `match community-set NAME` holds when the route carries
any community of the set. `set community remove set NAME` takes the members
of the set away, and `set community keep set NAME` all the others; the other
two kinds have the same. To begin the import policy of an external neighbor,
take away what only our own routers may say (RFC 7454 §11), and nothing
else:

```
community-set OURS { 65000:*; }
large-community-set OURS { 65000:*:*; }

term scrub {
    set community remove set OURS;
    set large-community remove set OURS;
    action next;
}
```

A route with `no-peer` (RFC 3765) need not go to neighbors that are only
peers, which is for the export policy towards one to say; bgpfcd does not
act on it by itself:

```
term no-peer { match community no-peer; action reject; }
```

Match clauses: `prefix` and `prefix-list` compare the route's NLRI;
`as-path` is a regular expression over AS numbers (below); the three
community clauses hold when the route carries the value; `origin` compares
the ORIGIN attribute; `neighbor` compares the peer the route was received
from (import) or is being sent to (export); `rpki` compares the route's
origin validation state (RFC 6811 §3: "the ability to match and set the
validation state of routes"; see **RPKI** below).

`match as-path-length N` holds when the AS_PATH is N ASes long, `ge N` when it
is as long or longer, `le N` when it is no longer, and `ge N le M` for what is
between. It is counted as route selection counts it (RFC 4271 §9.1.2.2 a)): an AS
that is there several times counts as often, an AS_SET as one, and Member-ASes of a
confederation (RFC 5065 §5.3) not at all. RFC 7454 §9 has operators "discourage excessive prepending":

```
term too-long { match as-path-length ge 65; action reject; }
```

`match family NAME` holds for the routes of one address family (see "Address
families"), for a policy that a neighbor's several families share.

`match attribute CODE` holds when the route carries a path attribute with
that type code, and `set attribute remove CODE...` leaves such attributes
out. Both are for attributes bgpfcd has no use for itself and only passes
on, as RFC 4271 §5 asks for one that is optional and transitive; naming one
it uses, such as 8 (COMMUNITIES), is an error. The Tunnel Encapsulation
attribute (23) and the Prefix-SID attribute (40) need none: they stay inside the
network (see "Segment routing"). It serves for an attribute that some router on the way cannot take.
The Next Hop-Dependent Characteristics attribute (39, RFC 10093) needs no
term: it names the next hop it is about, and bgpfcd drops it where the
route's next hop is another, on routes received and on routes sent.

`match rpki not-found` also holds for a route that is not validated
(`disabled`): RFC 6811 §2 says such a route SHOULD read as NotFound, so a
policy written for validation does the same with or without it. `match
rpki disabled` holds only when validation is off, so a term with it,
placed first, treats unvalidated routes apart. That matters for a policy
that rejects on `not-found` and accepts some other state, such as one
that takes Valid routes only: while validation is off it holds every
route, `held by policy` (see **RPKI** below), and uses none, until
validation gives them a state it accepts. A term `match rpki disabled;
action accept;` placed before it takes unvalidated routes as they are.
On import the clause sees
the state the lookup gave the route, or the one an earlier term of the
same run set (`action next`), as later terms see an earlier `set
local-pref`; on export it sees the state the route is used with.

`set rpki valid|invalid|not-found` sets the state the route is used with
from then on: `enforcement` acts on it, route selection ranks by it under
`prefer-valid`, and export policies match it. The route keeps the state
the lookup gave it too, which is what is shown and logged (RFC 6811 §2:
"The validation state of the Route MUST be set to reflect the result of
the lookup"). When the VRPs change the route's looked-up state, the import
policy runs again, and may set a state again or not. `set rpki disabled`
is an error, since `disabled` says that no lookup was made, and so is `set
rpki` in a policy that is some neighbor's `export` policy: the state goes
no further than this router (bgpfcd does not implement RFC 8097, the
extended community that would carry it), so there it would do nothing. A
typical use is a customer prefix whose ROA is known to be wrong:
`match prefix 198.51.100.0/24; match rpki invalid; set rpki valid;`. Another
is the receiving side of RFC 6811 §5, a state that an internal neighbor
which validates puts in a community: `match community 65000:666; set rpki
invalid;`.

In an export policy, `match rpki` is about the route as it leaves: where the
terms before, or the neighbor's `local-as`, gave it another origin AS than it
came with, that origin is looked up (RFC 8893 §3: "validation state MUST be
determined using the effective origin AS of the route as it will (or would)
be announced to the peer"). So put the check after the terms that change the
path:

```
policy TO-PEERS {
    term no-private { set as-path remove-private all; action next; }
    term no-invalid { match rpki invalid; action reject; }
    term rest { action accept; }
}
```

A changed VRP withdraws or announces again what such a policy says about the
routes it concerns, neighbor by neighbor. `bgpfcctl show routes refused-to
NEIGHBOR` lists what export policy keeps from a neighbor, with the state it
would have left with.

> **Do not tell other networks the state.** RFC 10102 §6: "Operators MUST NOT
> signal RPKI-derived validation states using BGP Path Attributes carried over
> EBGP sessions across administrative boundaries." A term such as `match rpki
> valid; set community add 65000:1;` on import does that, unless every export
> policy to an external neighbor has a term that takes the community off again:
> `set community remove 65000:1; action next;`. Better not to use one at all:
> every router that validates has the state itself.

Set actions change the route's attributes before the decision process
(import) or before sending (export). On export they run before the
session rewriting of RFC 4271 §5.1 (our AS is prepended after a policy's
`as-path prepend`; see **Next hops sent** for the next hop of a route, and
`extended-next-hop` below for IPv4 routes on an IPv6 session). `next-hop
self` in an export policy has it be our address on the session, but not on a
route a route reflector reflects, unless it says `set next-hop self all` (see
**Route reflection**). `set med N` in an export policy is sent to
internal and external peers alike; a MED that was received, or that an
import policy set, goes to internal peers only (RFC 4271 §5.1.4: a received
MED "MUST NOT be propagated to other neighboring ASes"). `set med none`
removes the MED. In an import policy that comes before the decision process,
as §5.1.4 asks, and is the form to prefer: every router of the AS then
compares the route alike, while a MED taken off on export to an internal
peer leaves that peer to compare the route as one with MED 0 (§9.1.2.2 c).
A policy cannot advertise a route to the
peer it came from, nor an internal route to another internal peer.

`set as-path remove-private` takes the AS numbers for private use off the
path, as RFC 6996 §4 requires before a route goes to the Internet, and with
them 0, 65535 and 4294967295, which are no network's (RFC 7300 §4). `all`
takes off every one; `leading` only those before the first public one, the
ones a customer's private AS leaves there. With `replace`, our own AS takes
the place of each, so that the path looks no shorter than it is. It runs
before our AS is prepended for an external neighbor. The neighbor's own AS
stays if it is a private one, since the neighbor finds a loop by it (as with
FRR). It is an error in an import policy: a path without them would no
longer show a loop. The AS numbers for documentation are left alone: a
route with one is better rejected, with `match as-path "<reserved>"`. For
neighbors on the Internet:

```
term leaks { match as-path "<reserved>"; action reject; }
term own { match community 65000:1; set as-path remove-private all; action accept; }
```

Removing an AS from the end of the path changes the origin that the
receiver validates against the RPKI.

**AS-path regular expressions.** The pattern is matched against the
route's `AS_PATH` as a sequence of AS numbers; every operator acts on
whole AS numbers, never on digits:

| Syntax | Meaning |
|---|---|
| `65001` | that AS |
| `.` | any one AS |
| `[64512-65534 1 2]` | any AS in the set; `[^...]` any AS not in it |
| `<private>` | any AS for private use: 64512–65534 and 4200000000–4294967294 (RFC 6996) |
| `<reserved>` | any other AS that belongs in no path on the Internet: 0, 23456 (`AS_TRANS`), 64496–64511 (documentation, RFC 5398), 65535–131071, and 4294967295 (RFC 7300) |
| `^`, `$` | the start and the end of the path |
| `X*`, `X+`, `X?` | zero or more, one or more, zero or one `X` |
| `(X Y)`, `X\|Y` | grouping and alternation |
| space, `_` | separate tokens; no meaning of their own |

A pattern without `^` matches anywhere in the path. `AS_SET` members are
matched as if they were a sequence. The engine is a state-set simulation
of a Thompson NFA, so matching time is bounded by pattern size times path
length whatever the pattern; a pattern compiling to more than 4096 NFA
instructions is rejected at load time. Pattern errors are reported with
the term's position and the offset in the pattern.

**Neighbors.** Each neighbor is identified by its address; defining one twice
is an error. `import` and `export` must name policies defined in the same
file. Timers are in seconds. `hold-time 0` disables keepalives and the hold
timer (RFC 4271 §4.4). `keepalive-time` must be below `hold-time`.
`send-hold-time` must exceed `hold-time` (RFC 9687 §4.4); `off` disables
the send hold timer. It ends the session of a neighbor that reads nothing at
all. One that is only slow keeps its session: once 16 MiB of UPDATEs wait for
it, which the log says, it is sent no more of them until it has read those,
and then the latest of each route that has changed meanwhile, once however
often it did. `advertisement-interval` is the
MinRouteAdvertisementIntervalTimer of RFC 4271 §9.2.1.1: the least time
between two advertisements of the same prefix to this neighbor. Changes
inside the interval are held, and when it ends only the latest route goes
out, so a flapping route is advertised at most once per interval. The
first advertisement of a prefix is never held, and withdrawals are always
sent at once (RFC 4271 applies the interval to withdrawals too; bgpfc does
not, because holding a withdrawal back prolongs a blackhole). So that
memory follows the routes rather than their churn, at most as many prefixes
may be held at once as the neighbor was ever sent routes, but 1024 at the least
and 4096 at the most, for each address family and RIB thread (`threads`); past
that, a change goes out at once. So a few routes that flap are held back, and
a table that changes whole, as when a transit goes, is told without a wait. Without the
statement the interval is the RFC 4271 §10 default for the session: 30
seconds for an external neighbor, 5 for an internal one. `0` sends every
change at once. `allow-as-set yes` accepts `AS_SET` in received
UPDATEs against RFC 9774 §3. `collision-detect-established yes` lets a new
connection replace an Established session per RFC 4271 §6.8.

`multihop` sets the TTL (IPv4) or hop limit (IPv6) of every segment
bgpfcd sends the neighbor, the SYN of its own connections included:

| Neighbor | `multihop` | TTL sent |
|---|---|---|
| external (`remote-as` is not `local-as`) | none | 1 |
| external | `multihop;` | 255 |
| external | `multihop N;` | N, from 1 to 255 |
| internal | none | the system's (`net.ipv4.ip_default_ttl`, 64 by default; IPv6 `hop_limit`) |
| internal | `multihop;` or `multihop N;` | 255 or N |

As with FRR and BIRD, an external neighbor is taken to be directly
connected: TTL 1 reaches the next router and no further. One more than a
hop away, such as one peered over loopback addresses, needs `multihop N`
with N at least the number of hops to it, or a bare `multihop` for 255. An internal
neighbor needs no `multihop`, since it keeps the system's TTL, as BIRD's
and FRR's internal sessions do; `multihop N` there sets N all the same.
`multihop` sets only what bgpfcd sends and checks nothing of what it
receives; `ttl-security`, below, does.

A connection the neighbor opens gets the neighbor's TTL as soon as bgpfcd
accepts it, so from bgpfcd's first segment on it, its OPEN. The SYN-ACK
that answered the neighbor's SYN has left by then with the listener's TTL,
the system's, or 255 once a neighbor has `ttl-security`: one listener
serves every neighbor.

`ttl-security;` or `ttl-security N;` protects the session with the
Generalized TTL Security Mechanism (GTSM, RFC 5082): bgpfcd sends the
neighbor everything with TTL (IPv6 hop limit) 255, and takes nothing that
arrives with less than 256 - N, N being how many hops away the neighbor
is, 1 without a number. Every router lowers the TTL by one, so a packet
from further away cannot arrive with that much, whatever it was sent with.
It is off by default (RFC 5082 §3), and **the neighbor must send with 255
as well**, which it does when it has the same configured: `neighbor X
ttl-security hops N` in FRR, `ttl security on` in BIRD (with `multihop N`
for more than one hop). The two sides need not both check, but both must
send 255. It goes with external and internal neighbors alike, and not with
`multihop`, which it replaces: for a neighbor two hops away write
`ttl-security 2`.

- The kernel drops the segments with too low a TTL (`IP_MINTTL`,
  `IPV6_MINHOPCOUNT`), so they reach neither the session nor bgpfcd.
- A connection the neighbor opens is judged by the TTL its SYN came with,
  before bgpfcd reads anything from it, and closed if it is too low:
  `msg="connection from further away than ttl-security allows, closing"
  peer=P ttl=T least=M`. A SYN the kernel answered with a SYN cookie, as
  it does when the listener's queue overflows, leaves no TTL to judge, and
  that connection is closed too; the neighbor tries again.
- What the kernel sends for itself, a reset for a connection it does not
  know or an ICMP error, has the system's TTL, not 255.
- `show neighbor` says `ttl 255, ttl-security takes M or more`.

`name` is what the commands of BIRD (`docs/control.md`, "BIRD's commands") know a
neighbor by; bgpfc's own know it by its address. Without one they are called
`bgp1`, `bgp2` and so on, in the order they stand in the file, and one that a
`dynamic-neighbors` let in after its address, such as `dyn_192_0_2_1`. A change
of it resets nothing.

**Templates.** Neighbors that have much in common can share it:

```
template transit {
    import UPSTREAM-IN;
    export UPSTREAM-OUT;
    maximum-prefix ipv4-unicast 1200000;
    graceful-restart yes;
}
neighbor 198.51.100.1 { template transit; remote-as 64511; }
neighbor 203.0.113.1 {
    template transit;
    remote-as 64512;
    maximum-prefix ipv4-unicast 1500000;
}
```

A neighbor is what its own block says, and for what that leaves out, what
its template says. The order of the statements does not matter, and nor
does whether the template stands before or after the neighbor. `bfd { ...
}` of the neighbor replaces the template's as a whole, `maximum-prefix`
and `add-path` replace it for the family (and direction) they name,
`password-file` and `tcp-ao` replace each other, and so do `multihop` and
`ttl-security`. Of what the neighbor turns off, the template's fine tuning
is ignored as well: its `restart-time` and `stale-time` with
`graceful-restart no`, its `refresh-stale-time` with `enhanced-refresh no`,
and what it says about a family that the neighbor's own `families` leaves
out.

A statement that has no value for "none", such as `maximum-prefix`, `role`,
`password-file` or `local-address`, cannot be taken back: leave it out of
the template. A template cannot use another one. An error in it is reported
once, where it stands; what does not fit together is checked for each
neighbor (see **Validation**). A reload compares the neighbors as they are
with their templates, so a changed template acts on those for which it
changes something, and moving a statement into a template on none.
`show neighbor` does not name the template.

**Dynamic neighbors.** Where many neighbors are alike, such as the servers
of a rack, the range their addresses are in can stand for them:

```
dynamic-neighbors 10.1.0.0/24 {
    remote-as 65010;
    import SERVERS-IN;
    export DEFAULT-ONLY;
    maximum-prefix ipv4-unicast 16;
    password-file /etc/bgpfc/rack1.key;
    limit 40;
}
```

An address in the range that connects to bgpfcd is a neighbor from then on,
as if it had a `neighbor` block that says what this one does, a `template`
included; `show neighbor` says `dynamic, from 10.1.0.0/24`. bgpfcd never
connects to such an address, so `passive` and `port` are errors in the
block, and ignored in its template. All of them have the one `remote-as`.
Of several ranges an address is in, the longest prefix counts, and a
`neighbor` block of its own comes before any range.

- **Coming and going.** A dynamic neighbor whose session has ended, or has
  not come up, is gone after a minute, and later while the routes of its
  last session are kept for it (`graceful-restart`). It is no more in `show
  neighbors`, and its next connection makes it anew. One that is Idle, in
  the pause after a failure or for good at its `restart-limit`, stays, and
  so does one that was shut down with `bgpfcctl graceful-shutdown`, until
  that is cancelled.
- **`limit`** is how many neighbors a range has at a time, 100 if it is not
  given. Each takes a thread and its share of the memory. Connections from
  further addresses are closed, and the log says so once a minute at most:
  `msg="dynamic-neighbors at its limit, closing" from=A range=P limit=N`. A
  reload with a lower limit ends no session. All ranges at their limits and
  the `neighbor` blocks may come to 60000 neighbors.
- **Who may connect.** Any host in the range that has the `remote-as`
  right gets a session, and one that has not can still take a place under
  the `limit`: for a minute or two at a time, or until `bgpfcctl clear
  neighbor` once it is at its `restart-limit`. Keep the range narrow, and sign it
  with `password-file`: the kernel then holds every address in the range to
  that key, without which no connection is made at all. So a `neighbor` or
  a narrower `dynamic-neighbors` inside such a range needs a
  `password-file` as well, its own or the same. `tcp-ao` is not offered for
  a range. bgpfcd warns of a range of length 0 without a key.
- **A reload** compares the dynamic neighbors there are with their block as
  it is then: they are reset, follow a new policy or are left alone as any
  other neighbor would be, and go when their range does.
- **After a restart of bgpfcd** the neighbors connect again by themselves.
  Route selection does not wait for them (`graceful-restart`), as bgpfcd
  does not know them then: only `neighbor` blocks have the kernel's routes
  kept at a start.

**Signed sessions.** The kernel signs every segment of a session with a key
both sides know, and drops what arrives unsigned or signed wrongly, so
that nobody without the key can open the session, reset it or put anything
into it. Nothing is encrypted. There are two ways, both off by default,
and a neighbor has one of them (RFC 5925 §2.2):

```
neighbor 192.0.2.2 {
  remote-as 65001; import ANY; export ANY;
  password-file "/etc/bgpfc/as65001.key";      # TCP MD5
}

tcp-ao CORE {
  key 1 { secret-file "/etc/bgpfc/core-1.key"; }
}
neighbor 192.0.2.3 {
  remote-as 65002; import ANY; export ANY;
  tcp-ao CORE;                                 # TCP-AO
}
```

- `password-file` is the TCP MD5 signature option (RFC 2385), which every
  BGP implementation has (RFC 4271, Appendix E): `password "..."` in BIRD,
  `neighbor X password ...` in FRR. It has one key, and changing it resets
  the session. MD5 is weak: prefer TCP-AO where the neighbor has it.
- `tcp-ao` is the TCP Authentication Option (RFC 5925). It needs Linux 6.7
  or later built with `CONFIG_TCP_AO`, on both sides if both are Linux, and
  its keys can change with the session up.

The secrets are in files of their own, so that the configuration can be
shown and copied. A file has one line of 1 to 80 octets; the end of the
line does not count, and everything else does, spaces included. With
`secret-format hex` the line is the key in hexadecimal, two digits an
octet (RFC 5926 §3.1.1). Several neighbors and keys may name one file.
bgpfcd reads the files at the start, before it drops root, and at every
reload, when the user it runs as must be able to read them. It warns about
a file every user of the host has access to: `msg="every user of this host
can reach a key file"`. The secrets are in no log, reply or error.

A file that cannot be read, or a kernel without the option, **stops the
start, or the reload**, which then changes nothing. bgpfcd never runs a
session unsigned that should be signed. `--check` does not read the files,
since it may run as another user.

If the two sides do not have the same key, or one has none, both drop what
the other sends without a word, so connections time out: `msg="connect
failed" ... hint="signed session: also what a different key at the
neighbor, or none, looks like"`. The kernel counts them
(`TCPMD5Failure`, `TCPAOBad` and others in `nstat -a`). Keys go by the
neighbor's address, so a neighbor behind NAT cannot use either.

In a `tcp-ao` block each `key` is a master key tuple (RFC 5925 §3.1). The
number after `key` is the ID the segments name the key by, in both
directions; `send-id` and `recv-id` set them one by one, where the
neighbor's `recv-id` must be our `send-id` and the other way round. No two
keys of a chain have the same `send-id` or the same `recv-id`. `algorithm`
is `sha1` (HMAC-SHA-1-96) or `aes128` (AES-128-CMAC-96), the two RFC 5926
makes mandatory. `include-tcp-options no` leaves the other TCP options out
of the signature, for a path that rewrites them; the neighbor must do the
same.

Each side asks to be sent **the first key** of its chain, with every
segment, and the neighbor changes to it if it has it (RFC 5925 §7.5). To
change a key with the session up:

1. Add the new key after the old one, on both sides, and reload both.
2. Put the new one first, on both sides, and reload both. `show neighbor`
   then has its `send-id` as the one in use, on both.
3. Remove the old one, on both sides, and reload both.

A reload that adds, removes or reorders keys changes them on the running
session. One that gives an ID another secret, algorithm or
`include-tcp-options` resets the session, as does one that turns signing
on or off or changes the key in a `password-file`, with Cease / Other
Configuration Change.

RFC 5925 §7.7 recommends graceful restart with TCP-AO: a restarted router
has lost the keys of the old connection and cannot reset it, so the
neighbor waits for its hold time.

**BFD.**

```
neighbor 198.51.100.1 {
  remote-as 65001; import IN; export OUT;
  bfd yes;                                     # 300 ms, fails after 3 lost
}
neighbor 203.0.113.9 {
  remote-as 65002; import IN; export OUT;
  multihop 4;
  bfd {
    interval 500; multiplier 5;
    password-file "/etc/bgpfc/bfd.key"; password-id 7;
  }
}
```

With `bfd`, bgpfcd and the neighbor exchange small packets several times a
second (Bidirectional Forwarding Detection, RFC 5880), so that a path that
fails without a link going down, behind a switch say, ends the BGP session
in under a second and not after the hold time. The neighbor needs BFD for
its session with bgpfcd as well: `neighbor A bfd` in FRR, `bfd on` and a
`protocol bfd` in BIRD.

- `interval` is how often bgpfcd sends, and the most often it wants to
  receive; the two ends use the slower of what either asks for. The
  session has failed after `multiplier` intervals with no packet: 900 ms
  with the defaults. Below about 100 ms a busy host may miss its turn, and
  the failure is then of the host and not of the path.
- `multihop` says which kind of session it is (RFC 5883, on UDP port 4784;
  a single hop, RFC 5881, is on 3784 and takes only packets with a TTL of
  255). Both ends must agree. By default it is multihop for an internal
  neighbor, one with `multihop`, and one with `ttl-security` of more than
  1, as in FRR and BIRD.
- `password-file` has the key, one line of 1 to 20 octets, to sign the
  packets with: Meticulous Keyed SHA1, or Keyed SHA1 with `meticulous no`.
  Anyone who can send bgpfcd a packet with the neighbor's address can
  otherwise end a multihop session, so RFC 5883 §5 recommends it there.
  BIRD has it (`authentication meticulous keyed sha1; password "..." { id
  7; };`); FRR does not. The file is read as those of **Signed sessions**
  are.

BFD starts once the BGP session is up, from the address that session runs
from, and never keeps one from coming up: a neighbor without BFD, or with
another key, has its BGP session as before, and `show neighbor` says `bfd
Down`. The strict mode of draft-ietf-idr-bgp-bfd-strict-mode, which holds
BGP back until BFD is up, is not there.
Once both ends are up and the path then fails, bgpfcd ends the BGP session
with Cease / BFD Down (RFC 9384), deletes the neighbor's routes, whether it
has `graceful-restart` or not, and connects again as after any other
failure: later each time, and not at all once `restart-limit` is reached. A
path that comes and goes is therefore not used again every time it comes.

BFD that is turned off is no failed path: `bfd no` and a reload leave the
BGP session up, and so does a neighbor that says it is turning BFD off (RFC
5882 §4.2). FRR 8.4 does not say so when `no neighbor A bfd` is entered,
and ends the BGP session when bgpfcd does. A reload that changes the
timers or the key changes them on the running session, and like every
reload reads the key file again; change a key at both ends within a
detection time, or the session fails.

bgpfcd runs BFD in a thread of its own and not in the kernel, so a host
that stops for longer than the detection time fails its sessions. Demand
mode and the Echo function are not offered.

An external neighbor more than one hop away without `multihop` never
comes up, and it shows:

- bgpfcd's own connections fail at once, as the first router answers the
  SYN with an ICMP Time Exceeded: a warning `msg="connect failed"
  peer=P error="No route to host (os error 113)" ttl=1 hint="external
  neighbor: more than one hop away needs multihop"`, again at debug while
  the same error repeats. The hint comes with that error, with `Network
  is unreachable` and with a timeout. bgpfcd retries every
  `connect-retry-time`, as after any failed connection.
- A connection the neighbor opens is accepted only while bgpfcd is not
  Idle (RFC 4271 §8.2.2: Idle refuses connections). As its own
  connections fail at once and each failure puts it in Idle, in practice
  that takes `passive yes`; without it bgpfcd closes the neighbor's
  connections, with a line at debug, `msg="connection while idle,
  closing"`. An accepted connection brings the neighbor's OPEN, which the
  neighbor sends with its own TTL, and bgpfcd moves to OpenConfirm; but
  its OPEN and KEEPALIVE die at the first router, so the session ends
  when the negotiated hold time expires (`hold-time`, 90 seconds by
  default, or the neighbor's if lower), with a warning `msg="connection
  closed with a socket error"` that has the same error as
  `socket_error=`, and the same hint.
- `bgpfcctl show neighbor` says `ttl 1`, and the error as `last error`
  with how long ago it was.
- The neighbor sees connections that never bring an OPEN, which its own
  timers end (BIRD logs them as `Connection lost` or a hold timer
  expiry).

`local-address 192.0.2.1;` runs the session from that address. bgpfcd
binds its own connections to it before connecting, and closes a
connection the neighbor opens to any other of its addresses, with an info
line `msg="connection to another local address, closing"` that names
both. Either way it is the session's local address, which bgpfcd
advertises as the next hop to an external neighbor and for `set next-hop
self` (RFC 4271 §5.1.3). Its use is peering from a loopback address, so
that the session survives the loss of an interface. Refusing the other
addresses keeps it there, as BIRD's `local` address does: a session
accepted on an interface address would end with that interface, and
advertise that address as its next hop, with nothing to tell the
operator why. The neighbor must then reach the address, through a route
to it, and bgpfcd must listen on it (`listen`), or on the wildcard
address, its default (`::`, or `0.0.0.0` where the kernel has no IPv6), to accept the neighbor's connections.
With a `listen` for an IPv4 address on the same port, `::` is for IPv6 alone. Its family
is the neighbor's, and it is not unspecified (`0.0.0.0`, `::`),
multicast, the neighbor's own address or an IPv6 link-local address,
which a socket can only be bound to with an interface that bgpfcd has
no way to be given. An address the host does not have fails every
connect with `Cannot assign requested address`. Without
`local-address` the kernel picks the source address by route, and a
connection the neighbor opens is accepted on any local address.

**Link-local neighbors.** A link between two routers needs no addresses of
its own: `neighbor fe80::1%eth0 { ... }` is the router with that link-local
address on `eth0` (RFC 4007 §11.2). The same address on another interface is
another neighbor.

```
neighbor fe80::1%eth0 {
    remote-as 65001;
    families ipv4-unicast ipv6-unicast;
    extended-next-hop yes;      # IPv4 routes too (RFC 8950)
    import ANY; export ANY;
}
```

- The interface may come later: it is looked for at each connection.
- The next hop of the neighbor's routes is its link-local address, whatever
  global address it sends beside it. They are installed through it on that
  interface, IPv4 routes too, and withdrawn when the interface goes. What we
  send has our link-local address. The neighbor's is of use on that link alone:
  a route from it goes to an internal neighbor with our address on that session,
  if we have one there of the family.
- Everything shows the address as it is written here, as do requests to
  `bgpfcctl` and the HTTP API (`%25` in a URL). MRT files and BMP have no
  place for the interface, and have the address without it.
- There is no BFD and no `multihop` with one, and `dynamic-neighbors` has no
  link-local range. bgpfcd does not find the neighbor by itself, as FRR's
  `neighbor eth0 interface` does from router advertisements: give each router
  a fixed address, with `ip -6 addr add fe80::1/64 dev eth0`. In FRR the
  other end is `neighbor fe80::2 interface eth0`, in BIRD `neighbor
  fe80::2%'eth0' as 65000;`.

**Address families.** `families` lists what is exchanged with a neighbor: IPv4
and IPv6 unicast without it, and any other family only where it is listed. What
follows is about those that have no routes to forward packets by.

- They are chosen and handed on by the same rules as unicast routes, and all
  that is set for a neighbor holds for them as well: its policies, limits per
  family, graceful restart, `add-path`, route reflection. What is about IP
  prefixes does not: origin validation, ASPA and `role`. `match prefix` and
  `match prefix-list` hold for a route with an IP prefix in it: a flow
  specification with a destination, and routes with labels, of VPNs and of EVPN
  type 5 (and the addresses of type 2).
- `match family NAME` tells them apart in a policy.
- Nothing of them goes to the kernel, and their next hop need not resolve.

`link-state` is BGP Link-State (RFC 9552): the nodes, links and prefixes of an
IGP, for a controller or anyone else who wants to see the topology. bgpfcd
takes it from the routers that have it, passes it on, and shows it (`show
routes link-state`, and in full over HTTP). It has no topology of its own to
announce. Types and TLVs it does not know are kept, passed on and shown as
octets. The topology says a lot about a network: send it to nobody outside.

```
policy TOPOLOGY { term t { match family link-state; action accept; } }
neighbor 192.0.2.10 {                 # a router that exports its IGP
    remote-as 65000; families ipv4-unicast link-state;
    route-reflector-client yes; import TOPOLOGY; export NONE;
}
neighbor 192.0.2.20 {                 # the controller
    remote-as 65000; families link-state;
    route-reflector-client yes; import NONE; export TOPOLOGY;
}
```

**Labels, VPNs and EVPN.** For these bgpfcd is a route reflector, or a router
between ASes that leaves the next hop alone, unless it is that of a VRF (**VPNs**) or has labels of its own
(**Labels**):

| Family | Routes |
|---|---|
| `ipv4-labeled`, `ipv6-labeled` | prefixes with MPLS labels (RFC 8277), 6PE among them (RFC 4798) |
| `ipv4-vpn`, `ipv6-vpn` | prefixes of MPLS VPNs (RFC 4364, RFC 4659) |
| `evpn` | Ethernet VPNs, types 1 to 5 (RFC 7432, RFC 9136); other types are passed over |
| `route-target` | which VPNs a neighbor has (RFC 4684) |

- A route keeps the next hop and the label that it came with, also towards
  external neighbors: a label means something only to the router that gave it.
  Policy can set no other next hop.
- One label a prefix, as the Multiple Labels Capability is not offered.
- With `route-target`, routes of the VPN families and `evpn` go to a neighbor
  only if it has asked for one of their route targets, or for all, with a prefix
  of length 0. It is waited for until its End-of-RIB marker, a minute at the
  most. A neighbor that has not the family gets them all.

```
policy VPN { term t { action accept; } }
template pe {
    remote-as 65000; route-reflector-client yes;
    families ipv4-vpn ipv6-vpn evpn route-target;
    import VPN; export VPN;
}
neighbor 192.0.2.1 { template pe; }
neighbor 192.0.2.2 { template pe; }
```

**Labels.** With `mpls { labels 16000 23999; }` bgpfcd uses the routes that come
with labels, and gives labels of its own from that range (RFC 8277 §3.2.2):

```
mpls { labels 16000 23999; }
neighbor 192.0.2.2 {
    remote-as 65001; families ipv4-labeled ipv6-labeled;
    import PEER; export PEER;
}
```

- Routes of `ipv4-labeled` and `ipv6-labeled` are then routes to IPv4 and IPv6
  prefixes like those that come without a label: one table, chosen among by the
  same rules, with labels or without, and installed in the kernel with the label
  (`encap mpls`). A neighbor has `ipv4-unicast` or `ipv4-labeled`, not both, and
  likewise for IPv6; and no `add-path` for the labeled one. Other daemons keep the
  two apart, or prefer one: do not count on what others choose.
- A route goes on with the label that it came with where its next hop is left
  alone, as to internal neighbors. Where bgpfcd is the next hop, as to external
  ones or with `set next-hop self`, it has a label of ours; so has one that came
  without a label, for which bgpfcd is always the next hop. The kernel puts the
  label that belongs there in place of ours, or takes ours off.
- One label is for one next hop with one label of its: as many are used as there
  are such pairs. A label that is no longer used leads nowhere, and is given again
  after two minutes at the earliest. With none left, a route that would need one
  does not go to such neighbors, and the log says so.
- Our own routes go with implicit null, no label at all. IPv6 routes go over IPv4
  sessions too (6PE, RFC 4798), with our IPv4 address in the next hop, and those
  of our own with explicit null.
- The range is this bgpfcd's alone on this router: at its start it removes what an
  earlier run left there. MPLS needs what it needs for **VPNs**; the log has a
  warning if `net.mpls.platform_labels` is too low. A change of the range waits
  for the next restart.

Without the block bgpfcd only passes such routes on, as said above.

**Prefix-SIDs.** A label is each router's own matter, so a path through a network of
labels reads differently at each hop. With an index for a prefix (RFC 8669) every
router gives it the label at that place in a block of its own, and where the blocks are
the same, so is the label:

```
mpls { labels 24000 24999; srgb 16000 23999; }
originate { 192.0.2.1/32 { label-index 1; } }
neighbor 198.51.100.1 { remote-as 65001; families ipv4-labeled; segment-routing yes;
    import ANY; export ANY; }
```

- `srgb` is that block, the Segment Routing Global Block, apart from `labels`. The
  best route to a prefix brings the index, in its Prefix-SID attribute, and where
  bgpfcd is the next hop the prefix goes on with the label for it: 16001 here.
- `label-index` gives one to a prefix of our own. The attribute says where our block
  is, too. That no two prefixes in the network have the same one is for you to see to.
- An index that is not in our block, or that several prefixes have, counts for nothing:
  each of them gets a label of `labels`, as one without an index, until there is one
  prefix left. The attribute goes on all the same.
- The attribute is taken from neighbors with `segment-routing`, and sent to them, where
  the routes have labels.

**SRv6.** Over a network of IPv6, a router can say with a route which address packets for
it are to be sent to, inside another IPv6 header (RFC 9252 §5.3, §5.4). The routers in
between then need no route of BGP's:

```
srv6 { sid 2001:db8:1:200:: interface dum0; }
neighbor 2001:db8:2::1 { remote-as 65000; local-address 2001:db8:1::1;
    families ipv4-unicast ipv6-unicast; extended-next-hop yes; import ANY; export ANY; }
```

- With the block, a route that comes with an SRv6 L3 service from a neighbor in our
  segment routing domain (`segment-routing`, below) is installed with an IPv6 header to
  its SID around the packets. The kernel must have a route to the SID, and the route
  waits while it has none. One whose service cannot be used is withdrawn, and the log
  says so. Without the block bgpfcd passes the attribute on and forwards as if it were
  not there.
- `sid` is our own (End.DT6): it goes with every `ipv6-unicast` route that has us as the
  next hop, to neighbors in the domain, and the kernel takes the header off what comes
  to it and looks the packet up in the table of `fib`, in `install` mode: for hosts
  behind this router, and not for its own addresses, which are in another table. A
  route that goes on with the next hop it had keeps the SID it had. The other routers need a route
  to the SID, and the interfaces that such packets come in on
  `net.ipv6.conf.IF.seg6_enabled=1`.
- The kernel ties the SID to `interface`, which may be any that is always up but `lo`,
  such as one of type `dummy`. bgpfcd does not start without it.
- There is no SID for IPv4 routes: the kernel looks IPv4 packets up in no table but a
  VRF's. Those of other routers are used. For IPv4 both ways there is `vrf` with a `sid`.
- Not with `vrf` or `mpls`. A changed block takes effect at the next restart.

**Segment routing.** `ipv4-sr-policy` and `ipv6-sr-policy` carry SR Policies
(RFC 9830) from a controller to the routers that they are for. bgpfcd checks
that a policy says whom it is for, by a route target with an address or the
community `no-advertise`, and passes it on. It uses none itself.

`segment-routing` says whether a neighbor is in the same domain, "a set of ASes
that belong to a single administrative entity" (RFC 9012 §11). Those of our AS
and confederation are, unless it says `no`. Others are not, unless it says
`yes`: then neither the Tunnel Encapsulation attribute (23), the Encapsulation
extended community nor the Prefix-SID attribute (40) is taken from the neighbor
or sent to it, and no SR Policy is sent.

**Flow specifications.** `ipv4-flowspec` and `ipv6-flowspec` (RFC 8955, RFC 8956)
are rules for traffic: which packets, by addresses, protocol, ports and more,
and what to do with them, such as `discard` or no more than a rate. Neighbors
send them to have an attack stopped before it reaches them. `show routes
ipv4-flowspec` lists them.

A rule can do harm, so one is used, and handed on, only if the traffic is its
sender's (RFC 8955 §6, RFC 9117 §4):

- it has a destination prefix,
- the best route to that prefix is from the same neighbor (or, from a route
  reflector, the same originator), and
- no other AS has a route to a part of it.

A rule from within our own AS or confederation, whose `AS_PATH` is empty, needs the first of
these alone, so that a controller can have anything filtered. One with an empty `AS_PATH` from
an external neighbor never passes. Rules are looked
at again whenever the unicast routes change. One that does not pass is kept,
as `held` and `not the neighbor's traffic`, and so is one that no packet can
match. `flowspec-validation no;` takes a neighbor's rules as they come: for a
controller in another AS of yours, not for anyone else.

In a policy, `match prefix` and `match prefix-list` are about the destination
prefix of a rule; a rule without one matches neither. Limit how many rules a
neighbor may have in force with `maximum-prefix`:

```
policy MITIGATE {
    term own { match family ipv4-flowspec; match prefix-list CUSTOMER; action accept; }
}
neighbor 198.51.100.7 {
    remote-as 65010; families ipv4-unicast ipv4-flowspec;
    maximum-prefix ipv4-flowspec 50;
    import CUSTOMER-IN; export DEFAULT;
}
```

With `flowspec { install yes; }` the kernel does what the rules say, to packets
that come in on any interface. Without it bgpfcd logs what it would do, and
rules are chosen and handed on all the same.

- They are nftables rules in a table of our own for IPv4 and one for IPv6,
  `bgpfc_flowspec`, before those of any other (priority -450). `nft list table ip
  bgpfc_flowspec` shows them. Nothing else is touched, and both go when bgpfcd
  stops, or starts again after a crash. It needs `CAP_NET_ADMIN`, as routes do; with
  `--user`, turning it on takes a restart.
- Packets meet the rules in the order of RFC 8955 §5.1, and the first that
  matches ends it, unless it says `continue`. `bgpfcctl show flowspec` counts
  what matched each.
- BGP and BFD of our neighbors are let through whatever the rules say, so that no
  rule cuts off the session that could take it back, and so is what this host
  sends to itself.
- `discard`, `rate`, `rate-packets` and `mark` are done. Of several rates the
  lowest holds. A `sample` is not taken. A rule that redirects or copies is not
  enforced at all, and the log says so.
- `maximum-rules` is how many there are in the kernel at most: the first in
  order. Every packet is compared with them one after the other, so a thousand
  cost some of the throughput of a busy router.

`extended-next-hop yes` advertises the Extended Next Hop Encoding
capability of RFC 8950 for IPv4 unicast, and for `ipv4-labeled` and `ipv4-vpn`,
as far as they are in `families`, which must have one of them.
The capability tells the neighbor that we take IPv4 routes with an IPv6
next hop, so such routes from it are accepted whether or not it advertises
the capability too. When it does, IPv4 routes sent to it may carry an IPv6
next hop as well: on a session over IPv6 the IPv4 routes sent to an
external neighbor, or through `set next-hop self`, carry our IPv6 address
on the session (RFC 8950 §5), and a route whose IPv6 next hop is passed on
unchanged, as to an internal neighbor, keeps it (its global address alone).
Our own next hop goes with our link-local address as well to a neighbor on
a network that we are on too (RFC 2545 §3). A neighbor that
did not advertise the capability is never sent an IPv4 route with an IPv6
next hop (RFC 8950 §4). Without `extended-next-hop yes`, which is the
default, the extension is used neither way: an IPv4 route received with an
IPv6 next hop is malformed, and IPv4 unicast is disabled for the session
(RFC 7606 §7.11); IPv4 routes that an IPv6 session has go with our IPv4 address
(**Next hops sent**). In the FIB, an IPv4 route via an IPv6 next hop is
installed with `RTA_VIA`.

**Next hops sent.** A route goes on with the next hop that suits whom it is sent
to (RFC 4271 §5.1.3), as in BIRD:

| The route is from | to an internal neighbor | to an external one |
|---|---|---|
| an external neighbor one hop away | as received | as received if both are on one link of ours, else our address |
| another neighbor | as received | our address |
| `redistribute` | the router that the kernel's route goes to, if it is one, else our address | the same if that router is on the link to the neighbor, else our address |
| `originate`, `aggregate` | our address | our address |

Our address is that on the session, or for IPv6 routes over IPv4 and the other way
round the one of the kind wanted on the interface that has it; where there is none, the
route is not sent. A link-local address beside an IPv6 next hop
stays there only towards a neighbor on the link that the route came over (RFC 2545
§3). Some routers, BIRD among them, send a link-local address alone where they have no
other: from an external neighbor one hop away it is taken, for the link to that
neighbor, and everybody but the neighbors on that link is told of our address. A
neighbor is not sent a route whose next hop
would be itself. Where the routers on a link cannot all reach each other, as on an
imperfectly bridged network, `next-hop-self yes;` has a neighbor told of our address
for every route; with `ebgp` for those of external neighbors, which is what a border
router wants towards the others of its AS if they have no route to the networks
outside, and with `ibgp` for those of internal ones. On a route reflector `yes`
and `ibgp` put it into the path of what it reflects as well. A change of it resets the
session.

**Local AS.** Two networks that become one move their routers into one AS,
while their neighbors still have sessions with the other (RFC 7705).
`local-as 64510;` in the block of an external neighbor keeps such a session
as it was: the OPEN names 64510, not the global `local-as`. With the global
one 64500 and the neighbor 64496, the paths are:

| Statement | here and to internal neighbors | to the neighbor |
|---|---|---|
| `local-as 64510;` | `64510 64496` | `64510 64500 ...` |
| `local-as 64510 no-prepend;` | `64496` | `64510 64500 ...` |
| `local-as 64510 replace-as;` | `64510 64496` | `64510 ...` |
| `local-as 64510 no-prepend replace-as;` | `64496` | `64510 ...` |

The last makes no path longer than before the move, and is what one usually
wants. With `no-prepend`, routers that are still in the old AS cannot tell
that a route went through it, so filter between them and the others (RFC
7705 §3.1). The old AS is put in front of a path before the import policy
sees it, and validation and `show` of what was received go by the path as
received. A path of this neighbor with either AS in it is a loop. The Only to
Customer attribute (RFC 9234) that bgpfcd adds names the AS the neighbor
knows.

In the block of an internal neighbor, one whose `remote-as` is the global
`local-as`, `local-as 64510;` is the AS the neighbor may not have left yet
(RFC 7705 §4): bgpfcd takes an OPEN with either, sends its own with the
global one first and, if the neighbor refuses that as Bad Peer AS, with 64510
the next time. What the neighbor took last is tried first after that. The
session is internal like any other, and the statement goes once every router
has moved. It takes no options there.

A `local-as` that is the global one or the neighbor's `remote-as` is an
error, and a changed one resets the session. `show neighbor` has the AS in
use.

**Prefix limits.** `maximum-prefix ipv4-unicast 1000;` ends the session once
the neighbor has more than 1000 IPv4 unicast routes in the RIB (RFC 4271
§6.7): bgpfcd sends Cease / Maximum Number of Prefixes Reached with the
family and the limit in its data (RFC 4486 §4), drops every route the
neighbor sent (none of the UPDATE that crossed the limit is passed on), and
logs an error. Counted are the routes the RIB keeps: those that passed the
AS loop check and the import policy, which is what `show neighbor` reports
as received, and the routes it holds for their validation state (see
**RPKI** below), so that a change of state never moves the count. Routes
the import policy rejects whatever their state are not kept and not
counted, as with FRR's `maximum-prefix` and BIRD's `import limit`. The
limit must be at least 1 and its family one of the neighbor's `families`.

`warn` sets the share of the limit, 80 percent unless it says otherwise, at
which bgpfcd logs a warning: the time to raise the limit, or to ask the
neighbor (RFC 7454 §8). `action` says what happens past the limit:

| Action | |
|---|---|
| `shutdown` | the default, as above. The neighbor restarts as after any other damped failure, so one that keeps sending too many routes is retried `restart-limit` times and then left Idle; `restart-limit 0` leaves it Idle at once |
| `restart SECONDS` | the same, but the next try comes after that time. `restart-limit` counts it all the same |
| `disable` | the session is closed as with `shutdown`, and stays so until a command starts it: `enable` or `restart` of BIRD's, or `bgpfcctl clear neighbor` |
| `discard` | the session goes on, and new routes past the limit are not kept (RFC 4271 §6.7 (a)); those already there are still replaced and withdrawn. Which routes are kept is then an accident of the order they came in, so this bounds memory and is no filter. Once the count has fallen by a tenth, or a reload raised the limit, bgpfcd asks the neighbor for the family again with a route refresh |
| `log` | nothing but the line in the log |

FRR 8.4 answers no route refresh on a session with Enhanced Route Refresh
until it has sent an End-of-RIB marker, which it does only with graceful
restart configured; `enhanced-refresh no;` on the neighbor lets it answer.

Each limit is logged once when it is reached, and again only after the count
had fallen by a tenth.

`maximum-prefix-received ipv4-unicast 1000000;` counts the routes import
policy rejects as well, and ends the session as `shutdown` does: a bound on
a neighbor that sends far more than it should, whatever the policy makes of
it. Routes refused for an AS loop are not counted, and neither are routes
that a changed import policy drops at a reload, until the neighbor sends
them again.

`maximum-prefix-out ipv4-unicast 100;` is the limit on what the neighbor is
sent, so that a mistake in an export policy does not reach its
`maximum-prefix` and take the session down. New routes past it are not
sent, and an error is logged; routes it has are still replaced and
withdrawn. `show neighbor` says `more not sent`. When a tenth of the limit is
free again, or a reload changes it, the family is sent once more, which
fills it up. It is no part of any RFC. The count is of the routes that the
neighbor really has.

`add-path receive FAMILY yes` and `add-path send FAMILY N` or `all`
advertise the ADD-PATH capability of RFC 7911 for the family and use it
once the neighbor advertises the other half: bgpfcd sends the capability
with Receive for a family it takes several paths for and with Send for
one it sends several for, both in one capability. A family is exchanged
with Path Identifiers in a direction only when the two sides agree
(RFC 7911 §5): we receive them when we advertised Receive and the
neighbor Send, and send them when we advertised Send and the neighbor
Receive; otherwise the family is exchanged as without ADD-PATH in that
direction. Neither is on unless configured, and a session without it
costs nothing for it. The family must be one of the neighbor's
`families`; `no` and `off` say nothing and may be left out. `N` is a
number from 1 to 4294967295; `0` is refused, since sending no more than
the one best path is what `off` is for: it advertises no Send for the
family, where `1` still sends Path Identifiers to a neighbor that takes
them.

With `add-path receive`, each path the neighbor sends for a prefix is
kept under the Path Identifier it came with, and every one of them takes
part in the decision process (RFC 4271 §9.1) next to the paths of other
neighbors; import policy runs on each, and `maximum-prefix` counts each.
The kernel still gets the one best path per prefix, or several of them
with `maximum-paths` (see **Multipath**). A withdrawal names a
path, and one for a Path Identifier bgpfcd does not hold is ignored
(RFC 7911 §5). Several paths from one neighbor to one prefix tie-break
like paths from different neighbors, and then on the lowest Path
Identifier, so the choice does not depend on arrival order.

With `add-path send FAMILY N`, bgpfcd sends the neighbor the `N` best
paths for each prefix, in the order of the decision process, among those
its export policy accepts and that RFC 4271 §9.2 allows it to send to
that neighbor (a path is never sent back to the neighbor it came from).
`all` sends every such path. RFC 7911 §5 asks that the best path be
among them unless it came from that neighbor, which both do: the best
path that can be sent is always the first. A path keeps the Path
Identifier bgpfcd gave it while it is sent, through changes to its
attributes, and when it is withdrawn the withdrawal names that
identifier; a path that drops out of the `N` best and comes back may be
numbered anew. The identifiers are local to the neighbor and mean
nothing: a new path takes the smallest number from 1 that no other path
sent to the neighbor for that prefix has, counting those a withdrawal in
the same step frees, so that an identifier is not reused while its
withdrawal may still be on the way. The `advertisement-interval` paces
all the paths of a prefix as one destination: when it holds a prefix
back, the neighbor keeps what it was sent and gets the paths the prefix
has when the interval ends. A path that is gone is withdrawn at once, as
for any prefix; one that only dropped out of the `N` best is withdrawn
with the announcements that displace it, so the neighbor keeps it until
its replacement can go. `show routes` and the
HTTP API show a path's identifier where it has one (`docs/control.md`).
A reload that only changes `N`, or `N` to `all`, applies at once to the
running session, without a reset, sending or withdrawing the paths the
change adds or takes away.

`restart-limit` bounds the automatic restarts after failures, as RFC 4486
§4 asks. Some failures damp the restart (RFC 4271 §8.2.2): a NOTIFICATION
we send for an error, an expired timer or a local stop such as an output
queue overrun or a `maximum-prefix`; a NOTIFICATION received, or the
connection lost after the OPENs were exchanged, before the session is up;
and a Cease received while Established with Administrative Shutdown, Peer
De-configured, Connection Rejected or Out of Resources (RFC 4486 §4). Each
holds the neighbor Idle for 10 seconds, doubling with each such failure in
a row up to 120 seconds. After `restart-limit` restarts in a row, the next
such failure leaves the neighbor Idle, refusing connections, until
`bgpfcctl clear neighbor`, or a reload that resets it, starts it again; the
daemon logs an error when that happens. A manual start ends the run of
failures, and so does a session that stayed up for five minutes; a session
torn down soon after it comes up keeps counting. A refused or timed-out
connection does not damp: a neighbor that is simply down is retried without
bound. Nor do the operator's own stops and resets, or a connection that
loses a collision (RFC 4271 §6.8), after which the session goes on with the
other one; neither counts toward the limit or ends a run. `0` never
restarts after a damped failure; `off` always does.

**Graceful shutdown.** Before a session is taken down, its routes can be
marked so that both sides move their traffic to other paths while the
old one still works (RFC 8326). `bgpfcctl graceful-shutdown ADDR` does
that and then closes the session ([`control.md`](control.md), "Graceful
shutdown"). `graceful-shutdown yes;` on a neighbor does the first half and
leaves the session up for as long as it is in the file, over restarts too:

- every route sent to the neighbor, after `export` policy, has the
  `graceful-shutdown` community (65535:0) added;
- every route the neighbor sent, after `import` policy, has the community
  added and `LOCAL_PREF` set to 0, so that any other path is preferred.

It applies to a running session at a reload, without a reset, and undoes
itself the same way. It is for external neighbors only (RFC 8326 §4).

The other half is what the neighbors do with the community, and what
bgpfcd does with a neighbor's. bgpfcd does nothing with it unless policy
says so: RFC 8326 §4.1 wants a term like this first in the `import` policy
of every external neighbor,

```
term graceful-shutdown {
    match community graceful-shutdown;
    set local-pref 0;
    action accept;
}
```

after those that reject routes, since it accepts what it matches (with
`action next` later terms go on, and may set `local-pref` again). A
neighbor can use it to steer traffic away from a link at will (RFC 8326
§6).

**Blackhole.** A neighbor under attack can ask for the traffic to one of its
hosts to be dropped before it reaches it: it announces the host with the
`blackhole` community, 65535:666 (RFC 7999). bgpfcd does nothing of the sort
by itself (§4). `set next-hop blackhole;` in an import policy makes a route
one whose traffic is dropped, by a kernel route of the type `blackhole`, and
a neighbor is only to have that for its own addresses, on a session where it
was agreed (§3.3):

```
prefix-list customer-65010 { 192.0.2.0/24 le 32; }

policy FROM-65010 {
    term blackhole {
        match prefix-list customer-65010;
        match community blackhole;
        set community add no-export;
        set rpki not-found;
        set next-hop blackhole;
        action accept;
    }
    # ... the usual terms, which reject what is longer than /24
}
```

- Put the term before those that reject long prefixes, or it is never
  reached. `no-export` keeps the route inside the AS (RFC 7999 §3.2).
- A `/32` is Invalid by the ROA of its network unless that has a `maxLength`
  of 32, which it should not have (RFC 9319), and `enforcement drop-invalid`
  then holds the route. `set rpki not-found;` lets it through, and with it
  the origin validation of these routes: the prefix list is then all that
  says whose addresses they are.
- The next hop the route came with is not looked at, and the route is
  never shared with others by `maximum-paths`. Internal neighbors are sent it
  with our address as the next hop, so that what they have for the host is
  dropped here.
- `bgpfcd` warns of a term that does this and matches no prefix.

**Graceful Restart.** `graceful-restart yes;` makes the neighbor take part
in Graceful Restart (RFC 4724) with the Graceful Notification of RFC 8538:
bgpfcd advertises the capability with the N bit, a Restart Time and a
tuple for each of the neighbor's `families`, and follows the Receiving
Speaker procedures for a neighbor that advertised it too. `graceful-restart
aware;`, the default as in BIRD, is the second half alone: the capability names no
families, so that the neighbor does not keep our routes while we restart
(RFC 4724 §3), and bgpfcd keeps those of a neighbor that restarts. It says as
well that bgpfcd knows what long-lived stale routes are (RFC 9494 §3.1,
with no families), so that neighbors pass them on to it, which it ranks last.
With `graceful-restart no;` a neighbor is treated as RFC 4271 has it: no
capability, no End-of-RIB, and the routes of a session that ended are
deleted. `restart-time` is the Restart Time advertised, the time in
seconds the neighbor should allow our session to come back in after we
restart (RFC 4724 §3): 0 to 4095, the most its twelve bits hold, 120 by
default as BIRD and FRR have it. `stale-time` is how long the stale
routes of a neighbor that restarted are kept once its session is back,
waiting for its End-of-RIB (RFC 8538 §4.1): 1 to 65535 seconds, 360 by
default as FRR has it (`bgp graceful-restart stalepath-time`). Both need
`graceful-restart yes`; stating `graceful-restart aware` is the default.

As a Receiving Speaker bgpfcd keeps the routes of the neighbor as stale
ones when its session ends by a TCP failure (RFC 4724 §4.2), by a Hold
Timer or Send Hold Timer expiry (RFC 8538 §4; bgpfcd does so also when the
neighbor sent no N bit, as the text reads), and, where both sides sent
the N bit, after any NOTIFICATION but a Hard Reset (RFC 8538 §4). A stale
route is in the RIB, the kernel and what other neighbors were told like any
other. It is replaced when the neighbor sends the route again, and deleted
when the neighbor's End-of-RIB for the family comes, when the neighbor's
Restart Time from before has run out with the session still down, when the
`stale-time` has run out with the session back but the End-of-RIB not
there, and at once when the session comes back without the capability or
without the Forwarding State bit for the family. The `stale-time` starts
with the first session that is back, and a session that ends again does not
start it afresh (RFC 8538 §9). Routes still stale when a session ends again
are deleted, unless both sides sent the N bit (RFC 8538 §4.1). A neighbor
that a reload removes loses its stale routes at once. `bgpfcctl show
neighbor` and `show routes` show what is stale ([`docs/control.md`](control.md),
"Graceful Restart"). With ADD-PATH each path is kept and replaced under its
own Path Identifier, which need not be the same after the neighbor restarts
(RFC 7911 §5).

The End-of-RIB marker (RFC 4724 §2) follows the initial update of each
family sent to a neighbor with `graceful-restart yes` or `aware`; one received from any neighbor is recognised.

As a Restarting Speaker bgpfcd acts in install mode only. At the start, the
routes of the `fib` protocol number it finds in the kernel, for the families
of the neighbors with `graceful-restart yes`, are the forwarding state that
a restart kept (RFC 4724 §4.1), and are left where they are instead of being
removed as stale. Until every such neighbor has sent its End-of-RIB for a
family, or the longest `restart-time` among them has passed since the start
(the Selection_Deferral_Timer, which `restart-time` also configures; FRR
and BIRD have a setting of their own for it), bgpfcd selects no route of that
family: it installs and advertises nothing for it, and the kernel's routes
forward meanwhile. A neighbor whose capability has the Restart State bit is
not waited for, nor is one that advertised no capability (RFC 4724 §4.1);
FRR without zebra sets the bit for as long as its own startup lasts. Then
the kernel is brought in line with the RIB for the family, which removes
only the routes not learned again and replaces those with another next hop,
and every neighbor is sent its table and the End-of-RIB marker. While route
selection is deferred, and until it is done for every family, the OPENs set
the Restart State bit. The Forwarding State bit of a family is set while the
kernel holds routes of it in install mode, so never in dry-run mode, where
nothing is installed; a neighbor that gets it clear from a restarted bgpfcd
removes the routes it kept at once (RFC 4724 §4.2). A `SIGTERM` is an
administrative shutdown, not a restart: bgpfcd sends the neighbors a Hard
Reset, where they sent the N bit, and takes its routes out of the kernel.

bgpfcd sends a Hard Reset (RFC 8538 §3), a Cease whose data is another
NOTIFICATION, to a neighbor that sent the N bit when it shuts down, when a
reload removes the neighbor, when the neighbor exceeds its `maximum-prefix`,
and when `bgpfcctl clear neighbor ADDR hard-reset` asks for one; RFC 8538 §5.1
suggests a Hard Reset for those reasons. Other Ceases, such as the Other
Configuration Change of a reload that resets a session, and a plain `clear
neighbor`, are graceful ones: both sides keep the other's routes as stale
ones.

**Long-Lived Graceful Restart.** The routes of a neighbor that has been away
for longer than its Restart Time may still be better than none (RFC 9494):

```
neighbor 192.0.2.2 {
    remote-as 65000; import IN; export OUT;
    graceful-restart yes;
    long-lived-graceful-restart ipv4-unicast 86400;     # a day
}
```

The statement names a family, and has bgpfcd advertise the capability with
this Long-Lived Stale Time, in seconds. It is also the most that the
neighbor's routes are kept for: the lower of the two times counts (§4.2).
Once the neighbor's Restart Time is over, or at once if that is 0:

- its routes get the community `llgr-stale` (65535:6), and any other route to
  the same destination is preferred, whatever its attributes and its
  validation state;
- they are withdrawn from every neighbor that did not advertise the capability
  (§4.3). One that is to take them without keeping any itself says so with a
  time of 0;
- those with the community `no-llgr` (65535:7), from the neighbor or from
  `import` policy, are deleted instead;
- the rest go when the time is over, whether the neighbor is back by then or
  not, or before that as other stale routes do: at its End-of-RIB, or when it
  comes back without the capability or without the F bit in it.

A route that comes with `llgr-stale` is stale elsewhere and is treated the same,
from any neighbor, with this statement or without, as BIRD does: it is the last to
be used, and goes only to neighbors that advertised the capability. Policy sees the
community and cannot take it off.

It is off by default, and for routes that packets follow hop by hop think twice:
RFC 9494 §5 warns that "the use of a long-lived stale route could result in a
loss of connectivity for the covered prefix", since it goes on attracting the
traffic of a destination even where a less specific route would work, and §5.2
that routers of one AS that do not agree on which routes are stale can forward
in a loop. The deployment with neighbors that do not know the capability (§4.6)
is not built.

**Enhanced Route Refresh.** `enhanced-refresh yes;`, the default, has bgpfcd
advertise the Enhanced Route Refresh capability (RFC 7313 §3.1, code 70),
as RFC 7313 §4 has a speaker that supports it do; `enhanced-refresh no;`
turns it off. Its procedures apply to a session on which both sides
advertised it, and the Route Refresh capability of RFC 2918 as well.

When the neighbor asks for our routes with a ROUTE-REFRESH, or `bgpfcctl
clear neighbor ADDR soft` has us send them again, bgpfcd sends a BoRR, the
Adj-RIB-Out of the family, and an EoRR (§4). When the neighbor begins a
refresh with a BoRR, whether in answer to the ROUTE-REFRESH that a `soft`
reset or the reload of an import policy sends it, or on its own, bgpfcd
marks the neighbor's routes of the family as stale. Each route the
neighbor sends again replaces its stale one, and the routes still stale at
its EoRR are removed (§4). They are routes the neighbor no longer
advertises that it never withdrew, so a refresh also clears up a
disagreement between the two Adj-RIBs. Until then they are in the RIB,
the kernel and what other neighbors were told like any other route, as
the stale routes of Graceful Restart are, and `bgpfcctl show routes`
marks them. With ADD-PATH each path is replaced under its own Path
Identifier, and those not sent again go.

`refresh-stale-time` is how long the stale routes of a refresh wait for
the EoRR: 1 to 65535 seconds, 360 by default as FRR has it (its `bgp
graceful-restart stalepath-time` bounds the wait for an EoRR too; BIRD has
no setting for it). Past it the routes still stale are removed without the
EoRR (RFC 7313 §4 lets an implementation do that). It cannot be stated with
`enhanced-refresh no`.

A neighbor that did not advertise the capability gets RFC 2918's refresh,
which replaces routes but removes none, and the Message Subtype of its
ROUTE-REFRESH messages is ignored (RFC 2918 §3). So does one that advertised
the capability while `enhanced-refresh no;` is set, or without the Route
Refresh capability, though RFC 7313 §4 would have bgpfcd send it a BoRR and
an EoRR: a neighbor that was told nothing of our capability reads a BoRR as a
request and would send its table again, and RFC 2918 §4 allows a
ROUTE-REFRESH only to a neighbor that advertised Route Refresh.
COMPLIANCE.md lists these as deviations.

A BoRR from a neighbor that advertised Graceful Restart, for a family whose
End-of-RIB has not come, is ignored and logged (RFC 7313 §4); so is an EoRR
with no BoRR before it, a BoRR of a family that the neighbor has begun a refresh of 20
times within a minute already, and a message of a Message Subtype other than 0, 1
or 2 (§5). A BoRR or EoRR that is not four octets long is answered with a
NOTIFICATION, ROUTE-REFRESH Message Error / Invalid Message Length,
carrying the message, or as much of it as a NOTIFICATION can hold (§5).

**Route flap damping.** A route that comes and goes makes work for every router
that hears of it, and carries traffic badly. With `damping yes;` a route of an
external neighbor that flaps too much is held until it has been at rest for a
while (RFC 2439). It is off by default, and many networks do well without it:
it also takes a route away that may be the only one there, and the usual values
of the past did so to prefixes that were merely busy (RFC 7196 §1). The ones here
are those of RFC 7196.

Each withdrawal gives a route a penalty of 1000, and each announcement with other
attributes one of 500. A penalty halves every `half-life` seconds. From
`suppress` on the route is held; it is used again once the penalty has fallen
below `reuse`, which takes no longer than `max-suppress` seconds after it came to
rest: no penalty goes further than that allows, nor past 50,000.

| | default | |
|---|---|---|
| `suppress` | 6000 | RFC 7196 §6: 6000 or more, or 12000 to be careful; less is warned of |
| `reuse` | 750 | below `suppress` |
| `half-life` | 900 | 1 to 86400 seconds |
| `max-suppress` | 3600 | `half-life` to 86400 seconds; `suppress` must be within its reach |

```
neighbor 192.0.2.2 {
  remote-as 64511; import CUSTOMER; export FULL;
  damping { suppress 12000; }
}
```

`set damping off;` in an import policy has the routes of a term used however they
flap, such as those to the root name servers. A held route is in `show routes
held` with the reason `damped`. `bgpfcctl show damping` lists the routes that
flapped lately, with their penalties, and `clear damping` forgets them all.

Nothing is kept for a route that is at rest. A neighbor can have 65536 that are
not; any past that are used as without damping. What a neighbor's routes did is
forgotten with its session, and a change of `damping` resets the session.

**Route filters.** A neighbor that sends a full table to a router that wants a
few prefixes of it sends most of it in vain. With `orf-prefix send NAME;` bgpfcd
asks it to send no more than what the prefix list has (RFC 5291, RFC 5292), and
with `orf-prefix receive;` it does what the neighbor asks for. Both sides have to
be configured for it, in opposite directions, and a neighbor may do both. FRR has
`neighbor X capability orf prefix-list send|receive|both`; BIRD has none.

`send` saves work and is no policy: the neighbor "may or may not decide to
honor" it (RFC 5291 §6), so the import policy stays what decides. A family of
which the list has no entry is left alone. A reload that changes the list sends
the new one over the running session; one that adds the first entry of a family,
or removes the last, resets it, as the capability is per family.

What a neighbor asks for is applied after our export policy, and lasts as long as
its session. A neighbor that may ask gets no routes until it did, or for ten
seconds. It may have 1000 entries, or the number behind `receive`; with more, or
one that cannot be read, its whole list is dropped (§6) and it gets everything
that export policy lets through, with a line in the log. `bgpfcctl show neighbor`
has the number of entries.

FRR 8.4 takes no new list on a session with Enhanced Route Refresh until it has
sent an End-of-RIB marker, as with any route refresh: `enhanced-refresh no;` on
the neighbor makes it.

**Route reflection.** An internal neighbor with `route-reflector-client
yes;` is a client of ours, which makes bgpfcd a route reflector (RFC 4456):
every other internal neighbor is a non-client. A route learned from a
client goes to all internal neighbors but that client, one learned from a
non-client to the clients (§6); external neighbors, and the routes learned
from them, are as without it. The clients need no configuration for it. A
neighbor whose `remote-as` is not our own cannot be a client.

A reflected route carries two attributes that keep it from looping (§8):
ORIGINATOR_ID, the BGP Identifier of the router that brought it into the
AS, and CLUSTER_LIST, the clusters it was reflected through, to which
bgpfcd adds its own. That is `cluster-id`, by default the `router-id`. Two
reflectors of the same clients may share one: each then keeps what the
other reflected from its clients, which have it already, so one that loses
its session to a client can still send packets there itself, but the other
clients no longer hear of its routes from it (§7). With a `cluster-id` each,
the default, the paths of the other are a backup for the clients too. bgpfcd,
a reflector or not, ignores a route with its own
`router-id` as the ORIGINATOR_ID, and a reflector one from a client with its
cluster in the CLUSTER_LIST; from another reflector it is used, as BIRD does
(RFC 4456 §8 would have it ignored too). Neither is logged, as a network that works has them.

`client-to-client-reflection no;` keeps the routes of clients from other
clients, for clients that are fully meshed. It and `cluster-id` do nothing
while no neighbor is a client.

A reflector leaves the NEXT_HOP, AS_PATH, LOCAL_PREF and MED of what it
reflects as they are (§10: their modification "could potentially result in
routing loops"): what an export policy sets of them applies to the routes
learned from external neighbors only, while its `reject` and its
communities apply to all. The next hop is so the border router's, which
every client must be able to reach, usually through an IGP. Where it
cannot, and the traffic of all clients runs through this router anyway,
`set next-hop self all;` in the export policy sets it on reflected routes
too. Import policies are not restricted, as they act before the route
selection; the four values an import policy gives a route are what is
reflected. No policy reaches the ORIGINATOR_ID and the CLUSTER_LIST.

A reflector sends its one best path of a prefix, so that clients lose sight
of the others. `add-path send` towards the clients gives them back (see
**ADD-PATH**). A reflector that forwards no traffic itself wants `fib {
mode dry-run; }`, the default. A reload that makes bgpfcd a reflector, or
none, or changes the `cluster-id` or `client-to-client-reflection`, resets
the sessions of all internal neighbors, and one that only changes which
neighbors are clients resets those.

**Confederations.** A large AS can be split into Member-ASes, so that not every
router of it needs a session with every other (RFC 5065). `local-as` is then our
Member-AS, a private number as a rule, `identifier` the AS that the world knows
the whole confederation by, and `members` the other Member-ASes that we have
sessions with:

```
local-as 65001;
confederation { identifier 64500; members 65002 65003; }
```

A neighbor whose `remote-as` is one of `members` is in our confederation. It is
sent our Member-AS Number, and routes with the next hop, LOCAL_PREF and MED that
they have (§5.2), as within one AS: it needs a route to those next hops, or `set
next-hop self` in our export policy. What it sends counts as internal in route
selection, the Member-ASes in the path do not make the path longer (§5.3), and
`no-export` lets a route go to it while `no-export-subconfed` does not. Like an
external neighbor it is one hop away unless `multihop` says otherwise. It cannot
have a `role`, `local-as` or `route-reflector-client`.

Every other neighbor sees the one AS `identifier`, in the OPEN and in the paths,
from which the Member-ASes are taken (§4.1 c)). An `as-path` clause and
`as-path prepend` in a policy, `redistribute`, `aggregate` and origin validation
do as well. A route whose path has our `identifier`, or `local-as` among its
Member-ASes, has been here before and is ignored.

**Route server.** At an internet exchange, a route server spares the members a
session with each other: it passes the routes of its clients on to one another
and carries no traffic (RFC 7947). `route-server-client yes;` makes an external
neighbor a client of ours. It is sent the routes of the others as they came, with
their NEXT_HOP, AS_PATH, MED and communities (§2.2), `no-export` among them: that
is for the clients to act on (§2.2.4), not for the route server. Its own routes
do not come back to it. What export policy sets is sent as set.

A client that the best route is kept from, by export policy or because the route
is its own, is sent the best of the others, if there is one that export lets
through: no path is hidden from it (§2.3). This takes no table for each client.
All of them share one, and only what differs from it is kept (§2.3.2.1).

```
policy TO-MEMBER {
  term not-for-you { match community 0:peer-as; action reject; }
  term not-for-you-large { match large-community 64500:0:peer-as; action reject; }
  term rest { action accept; }
}
template MEMBER {
  import FROM-MEMBER; export TO-MEMBER;
  route-server-client yes; role rs; enforce-first-as yes;
  maximum-prefix ipv4-unicast 50000;
}
neighbor 192.0.2.11 { template MEMBER; remote-as 64511; }
```

A member that wants a route kept from AS 64512 gives it the community `0:64512`.
`role rs` adds the Only to Customer attribute, which RFC 9234 has a route server
do, and `rpki` drops Invalid routes for every member at once. A path must still
start with the member's own AS (RFC 7948 §4.5): `enforce-first-as yes` in the template.
With `next-hop-check`, on by default, a next hop outside the exchange's network
is refused; one that is another member's address is not, so an import policy that
minds next-hop hijacking (§4.8) has to look at it. A route server wants `fib {
mode dry-run; }`, the default; bgpfcd warns of `mode install`.

A change of `route-server-client` resets the session.

**BGP Roles.** `role customer;` says that our Role on the session is
Customer: the neighbor is our transit provider (RFC 9234 §4). The names
are those of RFC 9234 §4.1, and the Role is ours, the one the OPEN
carries in the BGP Role capability, not the neighbor's. `provider` makes
the neighbor our customer, `rs` and `rs-client` a route server and its
client, `peer` a lateral peer. With
`enforce-first-as yes;` a route whose AS_PATH does not start with the
neighbor's AS, or is empty, is taken for a withdrawal (RFC 4271 §6.3, RFC 7606
§7.2), but not from a route server (`role rs-client;`), which leaves its AS out
(RFC 7947 §2.2.2.1). It is `no` by default, as in BIRD: the RFC says that a
router "MAY check" it. Say `yes` for every neighbor that is no route server
([`hardening.md`](hardening.md)). Without it, ASPA verification finds such a path
Invalid by itself. A change of it resets the session. The neighbor must state the matching Role
(Provider with Customer, RS with RS-Client, Peer with Peer, RFC 9234
§4.2, Table 2); if it states another, or several that differ, the
session is refused with OPEN Message Error / Role Mismatch (subcode 11).
A neighbor that states none is accepted, with our Role, unless
`role-strict yes;` asks for the receipt of its capability (RFC 9234 §4.2,
"strict mode"), in which case the session is refused with Role Mismatch
too. Strict mode is off by default, as RFC 9234 §8 asks, and needs a
`role`.

With a `role` the neighbor takes part in the Only to Customer procedures
of RFC 9234 §5 (`docs/control.md`, "Only to Customer"): a route received
with the OTC attribute from a customer or an RS-Client, or from a peer
with an OTC other than the peer's AS, is a route leak and is dropped; a
route received from a provider, a peer or an RS without the attribute
gets it, set to the neighbor's AS; a route that carries the attribute is
not sent to a provider, a peer or an RS; and a route sent to a customer,
a peer or an RS-Client without it gets it, set to our AS. The procedures
cannot be changed by policy. A neighbor without a `role` is not subject to
them, and the attribute passes through it unchanged. With `add-path`, each
path is a route of its own (RFC 7911 §5): a leak takes the one path the
neighbor sent it under, by its Path Identifier, and leaves the others to
the prefix, and each path sent goes through the procedures on its own, so
a neighbor sent several may be sent some of a prefix's paths and not
others. The procedures apply to IPv4 unicast and IPv6 unicast alone
(RFC 9234 §5).

Roles are for external sessions: a `role` on a neighbor whose `remote-as`
is our own is an error (RFC 9234 §4).

**RPKI.** The `rpki` block says where the Validated ROA Payloads (VRPs)
come from that give every route its RFC 6811 origin validation state
(`docs/control.md`, "Validation state"), and what that state does.
Without the block, or with `mode disabled`, there are none and every route
is `disabled`. The block must state its `mode`; nothing else implies one.
`mode external` takes the VRPs over the RPKI-to-Router protocol (RTR) from
the caches listed with `cache`, of which there must be at least one. `mode
sidecar` takes them over RTR from Routinator, which bgpfcd runs and
supervises itself (see **The Routinator sidecar** below). `mode disabled`
keeps the cache list and the `sidecar` block but uses neither, so that
turning validation off is a one-word change (issue #60).

`mode external` and `mode sidecar` are the statements that turn origin
validation on, and each means: validate every route against the VRPs, and
act on the result as `enforcement` says, `drop-invalid` unless the block
says otherwise. `enforcement` is one of:

- `drop-invalid`, the default. A route whose state is Invalid is *held*:
  it stays in the Adj-RIB-In, counted as received, but it is no candidate
  for route selection, so it is neither installed nor advertised. As soon
  as its state is no longer Invalid it is used again, without an UPDATE or
  a route refresh. This is RFC 6811 §5's "rejecting all "invalid" routes",
  the default the project ships with (issue #61).
- `prefer-valid`. No route is held for its state. Route selection prefers
  Valid routes to `not-found` (and `disabled`) ones, and those to Invalid
  ones, before anything else, LOCAL_PREF included: RFC 6811 §5's
  "adjusting a route's degree of preference in the selection algorithm
  based on its validation state". An Invalid route is used only when the
  destination has no other.
- `off`. Nothing acts on the state: it is shown, but neither whether a
  route is used nor which route is chosen depends on it (RFC 8481 §5,
  "Set State, Don't Act").

RFC 6811 §2: "An implementation MUST NOT exclude a route from the
Adj-RIB-In or from consideration in the decision process as a side effect
of its validation state, unless explicitly configured to do so." bgpfcd
keeps every route in the Adj-RIB-In whatever its state, and takes one out
of route selection for its state only where the file says so: by `mode
external` or `mode sidecar`, whose meaning includes `enforcement
drop-invalid` as above, by an `enforcement` statement, by `startup hold`,
or by an import policy that matches or sets the state (`match rpki`, `set
rpki`). Without
an `rpki` block, or with `mode disabled`, no route is validated, and no
`enforcement` holds a `disabled` route; only an import policy that matches
or sets the state can, such as one that rejects on `match rpki not-found`
(see `match rpki` above).
`enforcement` is accepted with `mode disabled` too, and then applies only
to a state an import policy sets: `set rpki invalid` holds the route under
`drop-invalid`. RFC 8481 §5 is stricter: "Absent specific operator
configuration, policy MUST NOT be applied." bgpfcd's default departs from
it, as the project chose (issue #61); `enforcement off;` gives the RFC 8481
§5 behaviour.

`startup` says what becomes of the routes while validation waits for its
first data, in the startup window (see **Startup window** below), when
no route has a state yet and every one is `disabled`:

- `accept`, the default. They are used as received, and `enforcement`
  acts once the first full set of VRPs has given them a state.
- `hold`. They are held as `drop-invalid` holds an Invalid route: kept
  in the Adj-RIB-In, counted as received and held, and neither installed
  nor advertised, until the first full set gives them a state; then
  `enforcement` acts on it, and a route it admits is used without an
  UPDATE or a route refresh.

The names are bgpfc's own words for what becomes of a route: import
policy's `accept` lets it be used, and a *held* route is what `show
routes held` lists. `startup` applies with `mode external` and `mode
sidecar`; with `mode disabled` no data will come, and it holds nothing.

`aspa` verifies the AS_PATH of routes against ASPA records, which name the
providers of an AS, to find route leaks (**Path verification** below). It
is `off` unless stated.

Each route goes through these steps in order:

1. The checks that make a route unusable whatever the policy, such as an
   AS_PATH holding our own AS (RFC 4271 §9.1.2). A route that fails them is
   not kept.
2. The lookup gives the route its state from its AS_PATH as received (RFC
   6811 §2), and with `aspa` on, its ASPA verdict from the same path.
3. The import policy accepts the route, possibly with other attributes,
   or rejects it. It may match the state, and set the state the route is
   used with from then on (`set rpki`).
4. `startup hold` holds a route used with state `disabled` while
   validation waits for its first data; otherwise `enforcement` acts on
   the state the route is used with, the one import policy set or else the
   one the lookup gave: `drop-invalid` holds an Invalid route. So `set rpki valid` in an import policy wins over
   `drop-invalid`, and `match rpki invalid; action reject;` rejects in
   every mode. Then `aspa drop-invalid` holds a route whose path is
   Invalid, whatever its origin validation state.
5. The Adj-RIB-In keeps the routes the import policy accepted and the ones
   held for their state: by `startup`, `enforcement` or `aspa`, or because the
   import policy rejects them only in their current state, which it would
   accept in another. A route the import policy rejects whatever its state
   is not kept: a reload that changes the policy asks the neighbor for it
   again (see **Reload**).
6. Route selection among the routes not held, ranking by state first under
   `prefer-valid`, then by ASPA verdict under `aspa deprefer-invalid`.
7. The export policy of each neighbor, which sees the state the route is
   used with, the rewriting of RFC 4271 §5.1, and the neighbor's
   `advertisement-interval`.

A reload that changes a neighbor's import policy puts every route of the
neighbor the Adj-RIB-In keeps, held or not, through steps 3 to 7 again,
with the state it has (see **Reload**).

When the VRPs change, the routes whose state they change go through steps
3 to 7 again (RFC 6811 §4: "When a mapping is added or deleted, the
implementation MUST re-validate any affected prefixes and run the BGP
decision process if needed"). Under `drop-invalid`, a used route that
becomes Invalid is withdrawn from the neighbors and the kernel, and a held
route that is no longer Invalid is used again, installed and advertised
when it is the best route, with no UPDATE from its neighbor.

A change of state reaches the neighbors through the same pacing as a
change an UPDATE brings (`advertisement-interval` above), and no other
limit applies. A destination is advertised again to a neighbor at most
once per interval, a withdrawal goes out at once and does not end the
interval, and a first advertisement is never held. So VRPs that keep
changing, such as two caches with different data taking turns, send a
neighbor at most one announcement and one withdrawal of a destination per
interval. A route that becomes Invalid under `drop-invalid` is withdrawn
at once: holding the withdrawal back would keep propagating what
enforcement exists to stop. A large change, such as expiry releasing every
held route, goes out at once, many prefixes to an UPDATE; its size is that
of the change, and RFC 6811 §4 asks for it.

VRPs that expire (`max-expire` below) leave no data, so every route
becomes `not-found` and every route `drop-invalid` held is used again:
validation fails open. RFC 8210 §6 forbids keeping them ("The router MUST
NOT retain the data past the time indicated by this parameter"), and the
expiry is logged as an error.

**Path verification.** An ASPA (Autonomous System Provider Authorization)
is an RPKI record in which an AS names all its providers. With `aspa` on,
bgpfcd checks the AS_PATH of routes against these records as
draft-ietf-sidrops-aspa-verification-29 describes. A path must climb from
its origin through providers and come down through customers; one that goes
down and up again was leaked. `aspa` is one of:

- `off`, the default. No path is verified and no record is asked for. The
  drafts are not RFCs yet, and few ASes have a record (issue #28).
- `monitor`. Paths are verified and the verdict shown, but nothing acts on
  it.
- `deprefer-invalid`. An Invalid route is used only when the destination
  has no other: it ranks below the others before LOCAL_PREF and everything
  after it, and only the origin validation state under `enforcement
  prefer-valid` comes first.
- `drop-invalid`. An Invalid route is held, as `enforcement drop-invalid`
  holds one: kept in the Adj-RIB-In, neither installed nor advertised, and
  used again without an UPDATE once a change of the records clears it. This
  is what the draft recommends (§5.7).

Start with `monitor`, look at the Invalid routes, then use
`deprefer-invalid` (issue #28). A route gets one of four verdicts:

- `valid`: the records attest every hop that needs it.
- `invalid`: the records rule the path out.
- `unknown`: too few of the ASes in the path have a record to tell. This is
  the common case and no fault of the route. Every mode treats it as
  `valid` (§5.7). An AS without a record has not said that it has no
  provider.
- `disabled`: the path was not verified, because `aspa` is off, the cache
  sent no records, or the neighbor has no `role`.

Only the paths of neighbors with a `role` are verified, since the check
depends on what the neighbor is to us (§5.5, §5.6, §6.3). From a customer,
a peer, a route server or its client, the path may only climb. From a
provider (`role customer;`) it may also come down. bgpfcd warns when
`aspa` is on and no neighbor has a `role`. Internal sessions have none, and
their paths are not verified (§6.2). A neighbor that is a provider for some
prefixes and a peer for others takes `role customer;`, which never calls a
good path Invalid (§6.4).

```
rpki {
    mode sidecar;
    aspa monitor;
}
neighbor 198.51.100.1 {
    remote-as 64511;
    role customer;          # the neighbor is our provider
    import policy in;
    export policy out;
}
```

The records come over the same RTR session as the VRPs, which must speak
version 2. RTR was chosen over a JSON export that some validators serve
over HTTP: it carries changes as they happen, it swaps VRPs and records in
together, and its expiry applies to both. If the cache falls back to an
older version, VRPs work as before, every path is `disabled`, and `show
status` raises the alarm `rpki-aspa-no-records`. With `mode sidecar`,
bgpfcd starts Routinator with `--enable-aspa`. An external Routinator needs
that option too. StayRTR 0.5.1 speaks an older layout of version 2, so
bgpfcd cannot take ASPA records from it.

> **Keep the cache on the router or on a trusted network.** RTR runs over
> plain TCP to port 323: nothing authenticates the cache to bgpfcd or
> protects the VRPs on the way, so whoever can reach the session can change
> which routes are `invalid`. RFC 8210 §9: "If unprotected TCP is the
> transport, the cache and routers MUST be on the same trusted and
> controlled network." Run the cache on the router itself (`cache
> 127.0.0.1;`) or on a network only trusted hosts can reach, and filter
> port 323 there. The protected transports of RFC 8210 §9 (SSH, TLS,
> TCP-MD5, TCP-AO) are not supported.

`cache` names a cache by address or host name, with its TCP `port`, 323
(rpki-rtr, RFC 8210 §9) unless given, and its `preference`, lower values
first (RFC 8210 §10); caches of equal preference are tried in file order.
bgpfcd uses one cache at a time: the first in that order that answers.
After a failure it tries the next, wrapping round to the first; when a
cache it was in sync with goes away, it starts again from the first. In
sync with a cache while more preferred ones are listed, it tries those
again every Retry Interval the cache in use gives (600 seconds unless it
says otherwise), and moves to the first that accepts a connection, so
that a preferred cache that comes back after an outage takes its load
back (RFC 8210 §4). The VRPs from the last cache stay in use until another
cache has sent a full set, which replaces them, or until they expire (RFC
8210 §10, §6). A cache listed twice, by the same address or the same name
in any case, and the same port, is an error.

**Signed paths.** With BGPsec (RFC 8205) each AS on the way signs the path it
passes on, for the AS it passes it to, so that nobody can shorten a path, make one
up, or send one that was meant for another. It takes a key for each router whose
public half is in the RPKI (RFC 8209), and every AS on the way has to take part. Few
do, so it is off by default.

> The cryptography, ECDSA with P-256 and SHA-256 (RFC 8608), is bgpfc's own, as
> everything in it is. It agrees with OpenSSL and with the examples of the RFCs, and
> uses no branch or table look-up that depends on the private key, but nobody
> outside of the project has reviewed it.

```
bgpsec { key-file "/etc/bgpfc/router.pem"; }
rpki { mode external; cache 192.0.2.53; }
neighbor 198.51.100.1 { remote-as 64511; bgpsec yes; import IN; export OUT; }
```

- `key-file` is the private key, in PEM as `openssl ecparam -name prime256v1 -genkey`
  writes it. It is read as the files of **Signed sessions** are: before the privilege
  drop, and at each reload. The log says by which name (`ski`) the key goes, which is
  what its certificate has to have. A file that cannot be used stops the start or the
  reload.
- `bgpsec yes` has us say in the OPEN that we take signed paths and, with a key, that
  we send them, for `ipv4-unicast` and `ipv6-unicast`. What both sides said is in
  `show neighbor`. A neighbor without it gets and gives paths as ever, which the log
  says; with `bgpsec required` there is no session with it.
- A route of our own, and one from our own AS with an empty path, is signed for an
  external neighbor. One that came signed goes on with our signature added, and as it
  was to an internal neighbor. One that came unsigned stays unsigned, and so does a
  path that policy changed otherwise than by prepending our own AS. Each signed route
  takes an UPDATE of its own.
- The public keys come from the RPKI cache (RFC 8210 §5.10); any version of RTR but 0
  has them. The path of a route from an external neighbor is `valid`, `not-valid`, or
  `unverified` as long as no cache has said which keys there are. When keys come or
  go, the paths that they signed are checked again, with no UPDATE. A path from our
  own AS is not checked, as the router that had it first has done that: it is
  `unverified`.
- What comes of it is the operator's to say. `match bgpsec` asks in a policy, where
  `unsigned` is a route without signatures; `bgpsec-not-valid drop` holds the
  neighbor's routes that are `not-valid`, until they are not. A route that import
  policy rejects for its state, and would take with another, is held as well.
- Checking takes some 0.2 ms for each AS in a path, and signing less than 0.1 ms for
  each route and neighbor, on the threads of the neighbors. The key of `key-file` can
  be another after a reload: the routes sent are signed again, on the sessions there
  are. A `bgpsec` block that comes or goes starts the sessions concerned again.
- Not with `confederation` or `local-as`, where a path would have more than one AS of
  ours (RFC 8205 §4.3, RFC 8206). A client of a route server (`route-server-client`)
  gets our AS in the signed path with a count of 0, and only a neighbor with a
  `role` of `rs-client` may send us one.

**When caches disagree.** bgpfcd validates with the VRPs of exactly one
cache at a time: the most preferred cache it is in sync with (RFC 8210 §4:
the router "MUST choose the most preferred, by configuration, cache or set
of caches"). It never merges data from several caches and never weighs one
cache's data against another's: RFC 8210 §10 says a preference "merely
denotes proximity, not trust, preferred belief, et cetera". So two caches
that disagree about a ROA never make bgpfcd mix their answers. While the
preferred cache answers, its data decides. When it goes away, its last
VRPs stay in use until a less preferred cache has sent a full set (§10:
"it SHOULD retain the data from the previous cache until it has a full set
of data from one or more other caches") or until they expire (§6). Then
the other cache's set replaces them as a whole, and only the routes the two
sets judge differently are validated again. Those moves are VRP changes
like any other: they go through `enforcement` and route selection as
described above. When a more preferred cache comes back, bgpfcd moves to it
the same way once it has sent its full set. To have the caches agree, point
them at the same RPKI repositories with the same relying-party settings; a
difference between them then shows up only as routes that change state at
each move from one cache to the other.

A cache that restarts usually starts a new session, with a new Session ID
(RFC 8210 §5.1). bgpfcd resumes with a Serial Query from its last data
(§8.1), which such a cache should answer with an Error Report or a Cache
Reset, after which bgpfcd loads the cache's data afresh. StayRTR 0.5.1 sends
its Error Report but closes the connection at the same time, so the report
is sometimes lost; bgpfcd then sees only the close and, like BIRD, keeps its
VRPs and asks again until the report gets through, the VRPs expire, or
another cache answers. List a second cache to have bgpfcd move on to it.
An Error Report about the Session ID also drops the cache's VRPs, as RFC
8210 §5.1 asks whichever side finds the mismatch, so routes are `not-found`
until the new load, a connection later, is in. A Cache Reset drops nothing.

`version 1`, the default, offers RTR version 1 (RFC 8210) and falls back to
version 0 (RFC 6810) for a cache that answers in version 0 (RFC 8210 §7);
`version 0` starts with version 0, for a cache that mishandles version 1.
`version 2`, the default once `aspa` is on, offers version 2
(draft-ietf-sidrops-8210bis-32), the first that carries ASPA records, and
falls back the same way. With `aspa` on, an explicit lower version is an
error.
The timeouts are in seconds, each at least 1. `connect-timeout` bounds a
connection attempt, the name lookup included where the resolver allows;
a reload or a shutdown never waits for an attempt to end.
`response-timeout` bounds the wait for the cache to start answering a
query, and between two PDUs of an answer; it must be at least
`connect-timeout`. `reply-timeout` bounds a whole answer, from the query to
its End of Data, and must be at least `response-timeout`. A cache that
breaks one of them is dropped and the next one tried.

Between queries a connection in sync is idle, an hour by default (the
cache's Refresh Interval), so bgpfcd turns TCP keep-alive on for every
connection to a cache, in both modes (RFC 8210 §9: routers "SHOULD enable
keep-alives when available"). `tcp-keepalive` says how the kernel probes
it (`tcp(7)`): after `idle` seconds without a segment it sends a probe,
then one every `interval` seconds while none is answered, and drops the
connection after `count` unanswered probes. A cache that vanished without
closing the connection, by a crash or a network that drops its packets,
is then noticed within `idle` + `interval` × `count` seconds, and bgpfcd
moves to the next cache or reconnects, rather than at the next query an
hour on. Each option may be given once, in any order; one left out keeps
its default, and the defaults, `idle 60 interval 10 count 6`, notice a
dead cache within two minutes: the first probe comes after the same
minute as Routinator's on its end (`--rtr-tcp-keepalive`), and a minute of
unanswered probes rides out a short loss on the trusted network RTR needs.
`tcp-keepalive count 3;` gives up after half a minute of silence instead.
The bounds are the kernel's, which refuses anything else: `idle` and
`interval` from 1 to 32767 seconds, `count` from 1 to 127
(`MAX_TCP_KEEPIDLE`, `MAX_TCP_KEEPINTVL` and `MAX_TCP_KEEPCNT` in its
`include/net/tcp.h`). Keep-alive acts only on an idle connection: while a
query is unanswered, `response-timeout` finds a dead cache instead. Should
the kernel still refuse the options, the connection is used without
keep-alive, with a warning.

`max-expire` is the longest bgpfcd keeps using VRPs it cannot refresh.
The cache's Expire Interval applies when it is shorter (RFC 8210 §6: "The
router MUST NOT retain the data past the time indicated by this
parameter"), so the setting can only shorten it; it lies in 600–172800, the
range §6 gives the Expire Interval, and the default leaves the cache's
value. When the data expires, every route becomes `not-found`; with `mode
sidecar` that means Routinator has not answered for the Expire Interval
(7200 seconds, unless `server-args` or `max-expire` say otherwise), as
when it keeps failing (`docs/control.md`, "RPKI"). `max-vrps`,
at least 1, is the most VRPs an answer may leave bgpfcd holding; an answer
that would exceed it is refused with an Internal Error (RFC 8210 §12) and
the data before it stays in use. The default, four million, is several
times what the whole RPKI holds.

With `mode external`, bgpfcd looks every cache up as it starts and
refuses to start, naming the cache, if one has no address: a typo must not
leave every route unvalidated without a word (issue #60). `bgpfcd --check`
looks nothing up; it judges the file alone, wherever it runs. The client
looks a name up again at every connection attempt, so a cache whose address
changes is followed. It starts before the neighbors, and every route is
`disabled` until a cache has sent its VRPs; from then on the states follow
the cache's data. A route that arrives before then is therefore used, as
no `enforcement` holds a `disabled` route, and withdrawn once the VRPs
make it Invalid; under `startup hold` it is held until they give it a
state, and an import policy that rejects on `match rpki not-found` holds
it until they give it a state it accepts. A
cache on the router or near it answers well before a BGP session comes up,
so this window is normally empty (see **Startup window** below); BIRD
and FRR behave the same way. The
client logs with the rest of the daemon, at the `log` level: losing a cache
is a warning, its return an info line, and VRPs that expire before a cache
could refresh them an error.

`backoff MIN MAX` paces reconnects. After a connection attempt fails, a
connection ends before the cache has brought bgpfcd in sync, or a cache
answers No Data Available, bgpfcd waits MIN seconds, doubling with
each such failure in a row up to MAX, and then up to half as long again,
by a jitter seeded from the `router-id`, so that routers that lost a cache
together do not return together. Each bound lies in 1–7200, the range of
the Retry Interval it stands in for, and MAX must not be below MIN. RFC
8210 §6 says a router SHOULD NOT retry sooner than the cache's Retry
Interval, 600 seconds by default; bgpfcd's default, `backoff 1 600`, does,
so that a validator that restarts is picked up within seconds (issue #57),
and reaches 600 seconds by the eleventh failure in a row. While bgpfcd has
no VRPs at all, before the first set or once they have expired, it waits 30 seconds
at the most, or MIN if that is longer: a router that starts before its cache is there
would else find it only minutes after. `backoff 600
600` keeps to the RFC's default. With `mode sidecar` the default is
`backoff 1 30`: the cache is bgpfcd's own child on loopback, which starts
to listen only once its first validation run has ended, minutes after it
starts from a cold repository, and the client should not then wait
minutes more to try it. With `1 600`, a client that starts with a cold
Routinator has no VRPs and finds it within about 45 seconds too; `1 30` has
the same hold once there are some. Each attempt costs a SYN and a
RST on loopback and one warning line, about 25 lines over a ten-minute
cold start. This departs further from the Retry Interval of RFC 8210 §6,
for a cache that is the router's own child; write `backoff` to choose
otherwise.

**The Routinator sidecar.** With `mode sidecar`, bgpfcd runs Routinator,
the RPKI relying-party software of NLnet Labs, as a child process: it
derives Routinator's command line from the `sidecar` block, restarts it
with a back-off when it fails, and stops it when bgpfcd stops (issues
#26, #70). Its RTR client then has exactly one cache, the loopback address
Routinator serves RTR on (issue #71), so `cache` is an error with this
mode; and a `sidecar` block is an error with `mode external`, where it
would never run. The other statements of the `rpki` block apply to that
one session as they apply to an external cache: `enforcement`, `version`,
the timeouts, `max-expire`, `max-vrps`, `backoff` and `tcp-keepalive`. Routinator is a
separate program that bgpfc neither bundles nor links; bgpfcd needs
Routinator 0.15.x, and is tested with 0.15.3.

The smallest file that validates every route:

```
router-id 192.0.2.1;
local-as 65000;
policy ANY { term all { action accept; } }
neighbor 198.51.100.1 { remote-as 64511; import ANY; export ANY; }
rpki { mode sidecar; }
```

The host needs Routinator 0.15.x at `/usr/bin/routinator`, with `rsync`
on `PATH`, `/var/lib/bgpfc` writable by the user bgpfcd runs as (the
unit's `StateDirectory=bgpfc`), and outbound access to the RPKI
repositories. It validates with the trust anchors (TALs) of the Regional
Internet Registries except ARIN's; `sidecar { accept-arin-rpa yes; }`
adds ARIN's. The import and export policies are what every neighbor
needs, not RPKI configuration.

Routinator runs as the user bgpfcd runs as, with no capabilities: it
fetches and parses data from the internet. bgpfcd starts it only after it
has opened its privileged sockets and dropped root (README, "Run", Option
B), and clears the ambient capabilities it holds itself (Option A) from
Routinator's. A child of root would get every capability whatever bgpfcd
holds, so with `mode sidecar` bgpfcd refuses to start as root without
`--user` (`mode sidecar would run Routinator as root`). For the same reason
`rtr-listen` takes a port of 1024 or more, or 0, and the repository
directory must be writable by that user: bgpfcd creates it, with the
parents it lacks, mode 0750, before it starts Routinator.

At start, after the privilege drop and before any neighbor starts,
bgpfcd creates the repository directory, runs `routinator --version`,
which must name a 0.15 release within ten seconds, binds the `rtr-listen`
address with port 0 and closes it again, which picks the RTR port if
`rtr-listen` leaves it at 0, and starts Routinator; then its RTR client
connects to Routinator's address. If one of these steps fails (a binary
that is missing, does not run or is another release, an `rtr-listen`
address this host cannot bind, such as `::1` without IPv6, or a
repository directory that cannot be created), bgpfcd logs `cannot start
rpki` with the reason and exits with status 1 (issue #60: fail loudly and
early).
Each line Routinator writes is logged with `sidecar=routinator`, at the
level it names: its errors at error, its warnings at warn, and what it
tells for information, which says when it validates, at debug; a line that
names none, at info from standard output and at warn from standard error.
When bgpfcd stops, right after the Ceases, it
stops its RTR client, then Routinator: `SIGTERM`, and `SIGKILL` after
`stop-timeout`, while it removes its routes from the kernel. From then on
it starts no Routinator again, even one that exits meanwhile (issue #70).
If bgpfcd dies without stopping it, the kernel kills Routinator too
(`PR_SET_PDEATHSIG`), but not what Routinator started, such as an `rsync`
under way: the death signal is not passed on to a child's children, and
Routinator's process group, which bgpfcd kills when it reaps Routinator,
is never killed by a bgpfcd that was killed itself. Such a process runs
on, in the repository directory the next Routinator uses, until it ends or
times out. Under systemd, `KillMode=mixed` (`contrib/bgpfcd.service`) kills
it with the rest of the service once bgpfcd is gone; under another
supervisor, have it kill bgpfcd's whole process tree or control group when
bgpfcd dies. A Routinator that bgpfcd stops, or that exits by itself,
takes its process group along.
Nothing else in bgpfcd reaps child processes, which is what lets the
sidecar keep track of its own.

**Who serves the sidecar's port.** Loopback keeps other hosts away from
the RTR port, not other processes on this one. Routinator binds the port
only once its first validation run ends, minutes after a cold start and
again after each restart, and until then any local process may bind it,
picked or fixed alike: the port is on Routinator's command line for
anyone to read. So bgpfcd's RTR client uses a connection to the sidecar
only if the socket at its other end belongs to bgpfcd's own user, as
Routinator's does, by the kernel's socket tables (`/proc/net/tcp`,
`/proc/net/tcp6`). A process of another user that holds the port is
refused before a byte is exchanged, each attempt logged as `rtr cache
connection failed` with `error="127.0.0.1:PORT is served by uid N, not by
uid M as bgpfcd is: another process holds the port"`, the last of them in
`show rpki`; its VRPs never reach the RIB, and the routes keep the states
they had (`disabled`, while validation waits). Routinator, finding the
port taken, fails to start, and its failures raise the alarm (issue #70).
The check tells users apart and nothing finer, so it is only as strong
as the user bgpfcd runs as. A process that runs as bgpfcd's own user is
not told apart: it could change Routinator's repository and
configuration anyway. Root, which can make a socket as any user, can
pass it too. Run bgpfcd as a user of its own, not as one other daemons
share, such as `nobody`, and keep untrusted code off that user. In a user
namespace the kernel's socket tables show every user the namespace does
not map as the overflow user (`/proc/sys/kernel/overflowuid`, 65534,
`nobody`), so a bgpfcd that runs as that user there, or in a namespace
with no user map at all, where it is that user itself, takes every
process of an unmapped user, root's included, for its own: give it a
mapped user of its own there too. Without `/proc` no connection to the
sidecar is used. For these reasons COMPLIANCE.md marks the RFC 8210 §9,
§13 requirement (cache and router on a trusted, controlled network)
`partial` with `mode sidecar`.

bgpfcd says so where it applies. With `mode sidecar`, each time it starts
Routinator, at startup and at a reload that starts it, it logs a warning,
`rpki sidecar: the owner check of Routinator's port is weaker here;
starting anyway`, with its `uid` and the `reasons`, when

- it runs as the overflow user (`/proc/sys/kernel/overflowuid`, 65534
  unless the kernel says otherwise),
- it runs as the user called `nobody` in `/etc/passwd`, or
- it runs in a user namespace, one whose `/proc/self/uid_map` is not the
  identity map, `0 0 4294967295`.

It starts Routinator all the same: the check still refuses every user it
can tell apart from bgpfcd's own. `bgpfcd --check` prints the same
warning on standard error, at the `mode sidecar` statement or the
`sidecar` block, for the user `--user` names, or else the user it runs
as, and still reports the file ok.

**Startup window.** Until the RTR client's first full set arrives there
are no VRPs, and every route is `disabled`: shown so, not as `not-found`.
With an external cache on the router or near it, the window is normally
too short to matter. With the sidecar it is long: Routinator opens its
RTR listener only once its first validation run has ended, minutes after
it starts from a cold repository directory, less from a warm one. bgpfcd
does not wait for it to bring the neighbors up: they come up at once.
What becomes of their routes meanwhile is the block's `startup`:

- `startup accept`, the default: the routes are used as received,
  unvalidated, since no `enforcement` acts on `disabled`. When the first
  set arrives, every route is validated (RFC 6811 §4) and `enforcement`
  acts on the result, so that under `drop-invalid` the Invalid routes are
  then held and withdrawn from the neighbors and the kernel. Holding every
  route until then without being told to is what RFC 6811 §2 forbids
  ("MUST NOT exclude a route from the Adj-RIB-In or from consideration in
  the decision process as a side effect of its validation state, unless
  explicitly configured to do so"), and on a transit router it would
  black-hole the whole table for the minutes of a cold start after every
  reboot; BIRD and FRR converge the same way.
- `startup hold`: that explicit configuration. Every route is held until
  the first set arrives, kept in the Adj-RIB-In and counted, but neither
  installed nor advertised; `show routes held` lists each as `held by
  startup`. When the set arrives every route is validated and judged
  again, with no UPDATE or route refresh: under `drop-invalid` the Valid
  and `not-found` routes are used and the Invalid ones stay held, now by
  `enforcement`; under the other modes all of them are used. Routes that
  arrive later are validated on arrival and never held for the startup,
  and a route whose import policy sets a state with `set rpki` is used
  with that state and not held either. It suits a router that must never
  install or pass on a route that was not validated, and that can do
  without its BGP routes for as long as the cache takes; with the sidecar
  from a cold repository, that is minutes after every start.

VRPs that expire give `not-found`, not `disabled`, so `hold` holds routes
before the first set only, not after the data expires (see `max-expire`:
validation then fails open). With validation off, `mode disabled` or
after a reload that could not start Routinator or the client, no set will
come, and `startup` holds nothing: every route is `disabled` and used.

The window is not silent (issue #71). When a client starts with no data
to hold, bgpfcd logs `rpki: no validation data yet; routes are used
unvalidated until the first full set`, or under `startup hold` `rpki: no
validation data yet; routes are held until the first full set (startup
hold)`, with the mode, the `enforcement` and the `startup`: at warn with
`mode sidecar`, with a hint about Routinator's first run, or with `startup
hold`, and at info with `mode external` and `startup accept`, whose
window is normally a moment. When the first set arrives it logs `rpki:
validation data arrived; routes are validated from now on` with
`waited=`, the seconds the routes waited; the RIB's `rib: validation
states changed` line follows, with the routes held and released.
Meanwhile `show rpki` says `validation waiting Ns for the first full set`
with what becomes of the routes (`docs/control.md`, "RPKI"), and `show
status` `validation waiting`. A reload from `mode disabled` opens the
window again, and under `startup hold` holds every route until the first
set. A reload that restarts the client does not, since the data in use
stays in use until the new set arrives.

An import policy can hold the routes of some neighbors only, in the same
way, with a first term:

```
policy UPSTREAM-IN {
    term unvalidated { match rpki disabled; action reject; }   # held until the first full set
    ...
}
```

During the window each such route is then held by policy (`show routes
held`), and none is used. When the first set arrives they are judged
again, as under `startup hold`. Unlike `startup hold`, such a term also
holds every route for good with `mode disabled`.

The `sidecar` block takes these statements, each at most once:

- `binary`: the Routinator executable, an absolute path,
  `/usr/bin/routinator` unless given. bgpfcd never searches `PATH` for it
  (issue #70).
- `repository-dir`: where Routinator keeps the RPKI data it fetches, an
  absolute path, `/var/lib/bgpfc/rpki` unless given.
- `rtr-listen ADDRESS [port N]`: where Routinator serves RTR to bgpfcd. The
  address is a loopback address, `127.0.0.1` or `::1`, so that nothing off
  the host can reach the unprotected RTR socket (issue #71; RFC 8210 §9);
  `::ffff:127.0.0.1` is refused, write `127.0.0.1`. Port 0, the default,
  has bgpfcd pick a free port each time it starts the sidecar; any other
  port lies in 1024–65535, since Routinator runs without capabilities and
  could not bind a lower one. The default is `127.0.0.1 port 0`. See
  **Who serves the sidecar's port** below.
- `rir-tals yes|no`: whether the production TALs of the five RIRs are
  used, ARIN's only with `accept-arin-rpa yes`; `yes` unless given.
- `tals NAME...`: further TALs Routinator 0.15 bundles, by name:
  `afrinic`, `apnic`, `arin`, `lacnic`, `ripe`, `apnic-testbed`,
  `arin-ote`, `ripe-pilot` and `nlnetlabs-testbed`. With `rir-tals no`,
  naming RIR TALs here picks some of them. `arin` needs `accept-arin-rpa
  yes`.
- `extra-tals-dir PATH`: a directory whose `.tal` files (RFC 8630)
  Routinator uses as well, an absolute path. bgpfcd does not read it: what
  it holds is up to the operator, ARIN's TAL included.
- `accept-arin-rpa yes|no`: whether the operator accepts ARIN's Relying
  Party Agreement, the terms under which ARIN publishes its TAL; `no`
  unless given. Without it ARIN's TAL is left out, and routes in ARIN's
  address space are `not-found`. Accepting an agreement is the operator's
  decision, so bgpfcd does not make it by default.
- `refresh N`: the seconds between Routinator's validation runs, which it
  also announces as its Refresh Interval (RFC 8210 §6); 1–7199, below the
  Expire Interval of 7200 seconds Routinator announces; 600 unless given.
  Routinator announces a Retry Interval of 600 seconds and that Expire
  Interval, so the default `max-expire` leaves 7200 seconds; Routinator's
  own `--retry` and `--expire` can be set with `server-args`.
- `config-file PATH`: a Routinator config file, an absolute path, for
  settings the block does not model; passed as `--config`. See below for
  what it must not set.
- `global-args ARG...` and `server-args ARG...`: the escape hatch (issue
  #72). The arguments are passed to Routinator as written, after bgpfcd's
  own: `global-args` before Routinator's `server` command, `server-args`
  after it. Quote an argument that holds whitespace, `;`, `{`, `}`, `"` or
  `#`. bgpfcd refuses an option it sets itself or that would defeat
  supervision or the loopback rule: `--config`, `--repository-dir`,
  `--no-rir-tals`, `--tal`, `--extra-tals-dir`, `--rtr`, `--rtr-tls`,
  `--systemd-listen`, `--refresh`, `--detach`, `--user`, `--group`,
  `--help` and `--version`, and the short forms `-c`, `-r`, `-d`, `-h` and
  `-V`. bgpfcd passes `--verbose` unless `global-args` has it or `--quiet`:
  only then does Routinator say when it validated, which the alarm
  `rpki-sidecar-not-validating` goes by (`docs/control.md`, "Alarms").
- `restart-backoff INITIAL CAP`: after Routinator fails, bgpfcd waits
  INITIAL seconds before starting it again, doubling with each failure in
  a row up to CAP, and shortened by up to half by a jitter. Each lies in
  1–3600, and CAP must not be below INITIAL; `1 300` unless given.
- `stable-after N`: how many seconds Routinator must run for its next
  failure to count as a first failure again; 1–86400, 300 unless given.
- `stop-timeout N`: how many seconds Routinator gets to stop after
  `SIGTERM` before bgpfcd kills it; 1–3600, 10 unless given.
- `failure-threshold N`: after this many failures in a row the sidecar is
  reported as failed, an alarm (`sidecar FAILED` in `show rpki`, `alarm
  rpki sidecar failed` in `show status`; `docs/control.md`, "Alarms"),
  while bgpfcd keeps trying at the back-off's cap (issue #70); at least
  1, 5 unless given. A failure that another start cannot mend counts as
  that many at once (issue #73): a binary that is gone, may not be
  executed or is another release, or a command line Routinator refuses
  (exit status 2).

With `mode sidecar`, bgpfcd also checks the block as Routinator would take
it, and reports a problem at the block's position like any other error:
an unknown TAL name, `arin` without `accept-arin-rpa yes`, TAL settings
that leave no trust anchor, or a reserved option in `global-args` or
`server-args`. It does so with `--check` too, without running anything.
With `mode disabled` the block is only read.

A Routinator config file (`config-file`) is trusted operator input:
bgpfcd passes it on and does not read it. The command line bgpfcd builds
overrides the file's `repository-dir`, `rtr-listen`, `refresh` and, with
`--verbose` or `--quiet`, `log-level`, its
`tals` only when the block selects at least one bundled TAL (`rir-tals
yes`, the default, or a `tals` statement), and its `extra-tals-dir` only
when the block sets `extra-tals-dir`; whatever else the file sets applies.
So the file must not set:

- `rtr-tls-listen`, which would serve RTR over TLS on any address,
  outside the loopback rule;
- `systemd-listen`, since bgpfcd passes Routinator no sockets, so every
  start would fail;
- `user` or `group`, since Routinator would switch to them itself, which
  clears the signal that ends it when bgpfcd dies;
- `tals` while the block selects no bundled TAL (`rir-tals no` and no
  `tals`), or `extra-tals-dir` while the block sets none: those would add
  trust anchors the block does not show, ARIN's whatever
  `accept-arin-rpa` says;
- `log` or `log-file` away from standard error, unless Routinator's
  messages are wanted out of bgpfcd's log.

Routinator 0.15 also wants such a file to set `repository-dir`, although
the command line overrides it.

**Route selection.** Of the routes to a destination that the import
policy accepted and that are not held, for their validation state (see
**RPKI**) or for a next hop that does not resolve (see **Next hops**
below), bgpfcd uses one, chosen by removing routes from consideration in
this order until one is left (RFC 4271 §9.1.2.2: "The criteria MUST be
applied in the order specified"; issue #47):

A route of our own (see **Our own routes** below) wins over any other. Among
the rest:

1. Under `enforcement prefer-valid` only, the validation state the route is
   used with: Valid, then `not-found` and `disabled`, then Invalid (RFC
   6811 §5).
2. The highest degree of preference: LOCAL_PREF, 100 for a route without
   one (RFC 4271 §9.1.1).
3. §9.1.2.2 a): the shortest AS_PATH, an AS_SET counting as one AS.
4. b): the lowest ORIGIN, IGP before EGP before INCOMPLETE.
5. c): among the routes from the same neighboring AS, the lowest
   MULTI_EXIT_DISC, a route without one counting as 0. Only the routes
   still under consideration count: a route an earlier step removed takes
   no other out, however low its MULTI_EXIT_DISC.
6. d): routes from external neighbors over routes from internal ones.
7. e): the lowest interior cost to the next hop: a next hop on a network of
   ours goes before one behind a router, as with BIRD, or with `igp-cost
   kernel-metric` by what the IGP says (see **Working with an IGP** below).
   With `igp-cost off` every route ties here.
8. f): the lowest BGP Identifier of the neighbor, or the ORIGINATOR_ID of
   a route that a route reflector sent (RFC 4456 §9). With `prefer-older yes;`
   for either of two external neighbors, a route that is used stays instead of
   giving way to one that only this step prefers (RFC 5004): fewer changes for
   others to follow, while which route is used depends on what came first.
9. RFC 4456 §9: the shortest CLUSTER_LIST, a route without one counting as
   0.
10. g): the lowest neighbor address.

Steps 2 to 10 are the RFCs', unchanged. `prefer-valid` puts the state
first, as the most significant part of the degree of preference that RFC
4271 §9.1.1 lets local policy compute: below LOCAL_PREF, a forged origin
heard from a customer, whose routes usually have the highest LOCAL_PREF,
would still beat the Valid route from a transit provider, which is the
case the mode exists for. Cisco IOS XE and XR and Nokia SR OS place their
comparison of the state there too. The state travels to no other router,
though (bgpfcd does not implement RFC 8097, the extended community that
would carry it): RFC 4271 §9.1.1 wants an external route's degree of
preference sent to internal neighbors as its LOCAL_PREF, and RFC 6811 §5
notes that a preference no attribute carries may need the state propagated
for routing to stay correct. With internal neighbors, either run
`prefer-valid` on every router of the AS with the same caches, or fold the
state into LOCAL_PREF by policy, which does reach them.

The other common behaviours are policies:

- The state as a LOCAL_PREF, as Juniper, FRR and BIRD do it, which
  internal neighbors see and the operator weighs against their own tiers:
  `enforcement off;` and an import policy such as
  `term v { match rpki valid; set local-pref 110; action next; }
  term i { match rpki invalid; set local-pref 90; action next; }
  term rest { action accept; }`. To break ties within each commercial tier
  only, use offsets inside it, such as 200, 199 and 198 for customers and
  100, 99 and 98 for transit.
- Invalid routes held, and Valid ones preferred to `not-found` ones:
  `enforcement drop-invalid;` and `match rpki valid; set local-pref ...;`.
- Invalid routes rejected from some neighbors only: `enforcement off;` and
  `match rpki invalid; action reject;` in those neighbors' import policies.
  Such routes are held for their state too (see **RPKI** above), so they
  are used again once they are no longer Invalid.

**Multipath.** Route selection ends in one best route, and one alone is
advertised; `maximum-paths` lets the kernel share the traffic among it and
others as good (equal-cost multipath). `external N` is how many routes to
a destination are used when the best is from an external neighbor,
`internal N` when it is from an internal one; both are 1 by default, the
best alone. As good is a route level with the best through step e) of
RFC 4271 §9.1.2.2, beaten by nothing but a tie-break: the same validation
states where they rank, preference, AS path length, origin, MED, and
external or internal like the best. Of more than N, those the tie-breaks
prefer are used. The set does not depend on the order the routes came in.

The routes must also come from the same neighboring AS as the best, unless
`multipath-relax yes;`. With it, traffic also takes ways whose AS path is
not the one bgpfcd advertises, which only shows the best's. Path length
and MED are compared as ever: relaxing changes which routes share, not
which are level.

Two routes with the same next hop are one way there and count once.
Routes with different next hops that resolve through one gateway count
each, and the gateway gets the share of both (see **Next hops**). The
paths one neighbor sends with ADD-PATH may share like those of different
neighbors.

*Internal routes need care.* bgpfcd knows no interior cost (step e)) behind a
router without `igp-cost kernel-metric`, so it
takes border routers at different distances for level. Where the others in
the AS choose by distance, two routers can then send the same traffic to
each other. Use `internal` above 1 only where the paths are as far, as in a
leaf and spine network, or where the traffic is tunnelled to the next hop.

Each way gets the same share, unless every route in use says how much
bandwidth it has in a Link Bandwidth extended community (RFC 10005): the
shares then follow the bandwidths, as weights from 1 to 256. A route
without one, or with zero, makes all shares equal. Of several, the lowest
counts, whichever its type; a negative one is ignored. The bandwidth never
decides which routes are used. Import policy can give a route one, and
export policy can send or remove one, as any extended community:
`as2:4:ASN:VALUE`, or `nt-as2:4:ASN:VALUE` for one that stays in the AS.
VALUE is the bytes a second as an IEEE 754 single, read as a decimal
number: 1290693416 for 1 Gbit/s, 1318388473 for 10, 1329218487 for 25,
1335165689 for 40 and 1345995703 for 100. Unless policy says otherwise a
received one is passed on unchanged, also where bgpfcd sets the next hop
to itself, but for the non-transitive ones towards external neighbors.

The kernel gets such a route as one multipath route. How it spreads flows
over the ways is the kernel's setting (`net.ipv4.fib_multipath_hash_policy`
and its IPv6 counterpart): by addresses unless told otherwise, so that one
flow keeps to one way. A route that leaves the set is out of the kernel's
at once; when a link goes down, the routes whose next hops resolve through
it do. A reload applies both statements without a session reset.

**Next hops.** RFC 4271 §9.1.2 takes out of route selection a route
whose NEXT_HOP cannot be resolved ("the BGP route MUST be excluded from
the Phase 2 decision function"), and issue #47 makes routes with an
unreachable next hop ineligible. bgpfcd resolves every next hop in the
kernel's main routing table, the routes that connected networks, static
routes and an IGP daemon put there, which a thread of its own reads
whole at startup, before any route is judged, and then follows through
the kernel's notifications (`docs/control.md`, "Next hops"):

- The next hop resolved is the one the route is used with, after import
  policy, so that `set next-hop self` on import counts. Of an IPv6 next
  hop it is the global address; a link-local address the neighbor sends
  after it (RFC 2545 §3) is neither resolved nor installed, as with
  BIRD's `next hop prefer global`. An IPv4 route with an IPv6 next hop
  (RFC 8950) resolves in the IPv6 routes.
- It resolves through the longest matching route ("only the longest
  matching route SHOULD be considered", RFC 4271 §9.1.2.1), and among
  routes to the same prefix through the one of lowest metric, as the
  kernel does. Where the kernel holds several routes with one prefix and
  metric (`ip route append` and `prepend`, or the gateways of one metric
  that IPv6 makes the next hops of one route), bgpfcd keeps each in the
  kernel's order and resolves through the first that forwards, as the
  kernel does; one of them removed leaves the others.
- Through a default route (`0.0.0.0/0`, `::/0`) if no other route covers it,
  as in BIRD. `resolve-via-default no;`, FRR's default, has it not resolve
  then: better where an IGP has a route to every next hop, so that a router
  that is gone is not looked for along a default route. A reload applies a
  change of it with no session reset.
- Never through a route of bgpfcd's own, those that carry the `fib {
  protocol }` number, so never through another BGP route, a default route
  that a neighbor sent among them. A next hop only such a route covers
  does not resolve. So no route resolves through itself or through
  another that resolves through it (the mutual recursion of RFC 4271
  §9.1.2.1), and installing a route never changes what a next hop
  resolves to: bgpfcd installs a route only where no route of another
  program has its destination and metric (see `fib` in the README,
  "FIB dry-run"), so no route a next hop resolves through is replaced. A
  route that covers its own next hop, and is more specific than the route that
  leads there, is held as well: once installed, it would be the way to its own
  next hop (§9.1.2). Not one from an external neighbor one hop away, whose next
  hop is on a link of ours. A blackhole, unreachable, prohibit or throw route resolves
  nothing, and hides a less specific route as in the kernel.
- Only the main table counts, whatever `fib { table }` says: policy
  routing rules are not looked at, nor VRFs but that of a `vrf` statement. A route of another program
  with bgpfcd's protocol number is taken for bgpfcd's own.

Two more next hops are not used (RFC 4271 §6.3), whatever they resolve to:

- An address of this host, on any interface: `show nexthops` has `ours` for
  it. `set next-hop self` in an import policy makes one, so it belongs in
  export policies. A route whose next hop is our address on its own session
  is not even kept, and logged.
- From an external neighbor a hop away, without `multihop` and with no
  `ttl-security` above 1, one that is neither the neighbor's address nor on
  a network that an interface of ours has an address in. A route of the
  kernel's to the interface alone does not make it one, nor may it be the
  first or the last address of an IPv4 network, which no host has. A third
  party's address on the shared network of an exchange is fine. `show
  routes` says `next hop not on a shared network`, and the first such route
  of a session is logged. `next-hop-check no;` turns this off for a neighbor
  that sends such next hops on purpose; a change of it resets the session.

They are held like one that does not resolve, below, and come back when the
address or the network does.

A route whose next hop does not resolve stays in the Adj-RIB-In, counted
as received and held, but is no candidate, so it is neither installed nor
advertised: `show routes` marks it `next hop unresolvable`. A route held
for its validation state shows that reason whatever its next hop, since
the RPKI rules come first; once they admit it, its next hop is checked.
When its next hop resolves again, it is a candidate again at once, with
no UPDATE from the neighbor and no run of import policy.

With `fib { mode install; }` a route goes to the kernel through the hop
its next hop resolves to: the next hop itself, on the interface of the
connected route that covers it, or else the gateway and interface of the
kernel route that resolves it, the immediate next hop, as BIRD's
`gateway recursive` and FRR do. The interface is always given, so that a
next hop that comes back through another interface is installed again
through it. A gateway that kernel route has `onlink`, on the interface's
link though no route covers it, as an IGP's route over an unnumbered link
has, goes in `onlink` too: the kernel refuses such a gateway otherwise.
Dry-run mode resolves the same way and installs nothing.

**Our own routes.** bgpfcd passes on what it learned, and announces routes of
its own where it is told to (RFC 4271 §9.4):

```
originate {
    192.0.2.0/24 { discard yes; }
    2001:db8::/32 { community 65000:100; }
    198.51.100.0/24 { if-route yes; }
}

policy FROM-OSPF {
    term sites { match prefix 10.0.0.0/8 le 24; action accept; }
}
redistribute kernel { protocol ospf static; policy FROM-OSPF; }
```

`originate` announces each network, always, or with `if-route yes` while the
kernel's main table has a route to it or to a network that covers it (a
default route does not count). `discard yes` also installs a kernel route
that drops what no more specific route takes, as whoever announces a network
has to somewhere (RFC 4632 §5.1): without it, traffic to the parts not in use
goes back out by a default route, and comes in again. `policy` names a policy
the networks go through like the routes of a neighbor through its `import`;
without one they are taken as they are.

`redistribute kernel` announces the routes that others put in the kernel's
main table, by who put them there, the `proto` that `ip route` shows. A
policy is required, since what an IGP has is seldom all for others. Of
several routes to one prefix it is the one the kernel uses, with the lowest
metric, that counts. Never announced are the default route, link-local,
loopback and multicast prefixes, and the routes of BGP daemons (186) and of
bgpfcd itself, which would come back as our own. Some hints on names:

- `connected` is `proto kernel`, the networks of the interfaces' addresses.
  `boot` is `ip route add` without a `proto`.
- FRR has a number for each protocol: `ospf`, `isis`, `static` and so on.
- BIRD puts everything in as `bird`, BGP routes among it if its kernel
  protocol exports them: have it export the IGP's alone, or do without
  `bird`.

These routes have the ORIGIN IGP (`originate`) or INCOMPLETE, and an empty
AS_PATH, to which our AS is added towards external neighbors; an export
policy can tell them by `match as-path "^$"`. The next hop is our address on
each session, or for a redistributed route the router it goes to (**Next hops
sent**), so a neighbor gets the others of a family only where the session has an
address of it. A redistributed route has the metric as its MED, also for
external neighbors, unless the policy says otherwise (`set med none;`).

They win over any route a neighbor announces for the same prefix, before
every step of **Route selection**, and are not installed, since the kernel
knows better, but for `discard`. They are validated with our AS as the origin
(RFC 8481 §4), but `enforcement` and `startup hold` do not hold them: one that
is Invalid is announced, and logged as an error, for others will drop it. A
policy with `match rpki invalid` keeps it back.

A prefix that comes and goes is announced again at the earliest 15 s after
the last time (RFC 4271 §9.2.1.2, with the jitter of §10); a withdrawal goes
at once. A reload applies changes of both statements, and of their policies,
with no session reset. `show routes` says `via originated` and `via
redistributed`.

When two IGPs and BGP feed each other, a route can come back to where it
started under another name. bgpfcd takes no part in that for the routes it
installs, but an IGP that takes routes out of BGP on one router and brings
them here on another can. Let the policy of `redistribute` name the prefixes
that belong inside, not all but those that do not.

**Accumulated IGP metric.** Where one organisation runs several ASes, or
several IGP domains, a BGP route can carry what it has cost so far (AIGP, RFC
7311), so that the nearest exit is found across all of them as one IGP would
find it:

```
igp-cost kernel-metric;
redistribute kernel { protocol ospf; policy FROM-OSPF; }
policy FROM-OSPF { term all { set aigp kernel-metric; action accept; } }
neighbor 192.0.2.1 { remote-as 65010; aigp yes; import IN; export OUT; }
```

- A route gets the attribute from a policy alone: `set aigp kernel-metric` in
  that of `redistribute kernel`, or `set aigp N` anywhere. RFC 7311 §3.4.1
  allows it on routes to places inside these networks only, never on those of
  customers or the Internet, or changes of the IGP reach everybody.
- Each router that makes itself the next hop adds its cost to the old one:
  that of `igp-cost`, 1 on a network of ours, and the greatest there is behind a
  router that `igp-cost kernel-metric` is not set for, as in BIRD. A change of the cost is sent.
- In route selection the routes that have it come before those that have not,
  and of them the lowest sum of the metric and the cost to the next hop wins,
  before the length of the AS_PATH. As with BIRD a cost of 0 counts as 1 there, and
  one that is not known as more than any other.
- It is taken from and sent to internal neighbors, and external ones with
  `aigp yes`. From any other it is ignored, which the log says once a session.

**Aggregates.** `aggregate 192.0.2.0/23;` announces that prefix while the
Loc-RIB has a more specific route within it, a contributor (RFC 4271
§9.2.2.2):

```
prefix-list customers-24 { 192.0.2.0/23 ge 24 le 24; }

aggregate 192.0.2.0/23 {
    contributors customers-24;
    summary-only yes;
}
```

- It is a route of our own like the ones above: it wins over learned ones, is
  validated, is paced when it comes and goes, and shows as `aggregated`. It
  always has a kernel route that drops what no contributor takes (RFC 4632
  §5.1).
- Its AS_PATH is empty, so that we are its origin, whatever contributes. RFC
  9774 §5.2 asks for an origin that never changes, since a ROA has to name
  it. With `origin-as 65010;` that AS is: the path is then the part that the
  contributors' paths have in common, up to that AS. A route whose path does
  not have it does not contribute, and where the paths to it have nothing in
  common there is no aggregate. There is never an AS_SET.
- ORIGIN is the worst of the contributors'. ATOMIC_AGGREGATE says that ASes
  were left out, and AGGREGATOR has our AS and the `router-id`. Communities
  are those of the block: the contributors' are not merged, `no-export`
  among them, so give the aggregate its own.
- Routes with different MEDs are not to be merged (RFC 4271 §9.2.2.2): the
  attributes are those of the contributors without one, or with the lowest.
  The others keep the aggregate alive all the same.
- An external neighbor whose AS is in the path of a contributor gets the
  contributors, and never the aggregate (RFC 9774 §6.2). `summary-only yes`
  spares the other external neighbors the contributors. Internal neighbors
  get all of it, for theirs to do likewise.
- An aggregate does not contribute to a larger one.

**Several cores.** The route table is in as many parts as `threads` says, or as
there are cores for bgpfcd (`sched_getaffinity(2)`, and the limit of its control
group) without it. Each part has a thread of its own and all routes to some
blocks of addresses, a /16 of IPv4 or a /32 of IPv6 at a time, spread evenly.
So no route is ever locked, and what is chosen, sent and installed
is the same with any number of threads:

```text
threads 4;
```

- Every part keeps what is not of a destination for itself: the policies, the
  kernel's routes that next hops resolve through, and a number for each set of
  attributes of its routes. The set itself is there once, for all parts with
  routes that came with it in one UPDATE; one that came again, in another UPDATE
  with routes for another part, is there again. So each thread takes memory, the
  more the more sets of attributes there are:

  | `threads` | live heap | resident | numbers of sets |
  |---|---|---|---|
  | 1 | 43 MB | 84 MB | 100,000 |
  | 2 | 49 MB | 80 MB | about 200,000 |
  | 4 | 61 MB | 88 MB | 386,810 |
  | 8 | 82 MB | 101 MB | 672,790 |

  That is v1.2.1 with 10 neighbors that each send the same 200,000 prefixes,
  2 million routes with 100,000 different sets, one run each: the heap as the
  allocator of a profiling build counts it ([`PROFILING.md`](PROFILING.md)), and the
  anonymous resident memory after the free one was returned. It is about 64 octets for
  each set and each further thread that has routes with it; a number has since become 8
  octets smaller. The table was synthetic, with 20 routes to a set: one of the
  Internet has fewer routes to a set, and the same set in many UPDATEs, and probably takes
  more for each thread.
- Where memory matters more than how soon a table is loaded, set `threads 1;` or
  `threads 2;`. The default stays one for each core.
- What is said of the whole table is said once: `show` commands, the lines of
  the log, `maximum-prefix`, and what marks the end of a table for a neighbor
  (RFC 4724 §2, RFC 7313 §4).
- Each neighbor has a thread besides, and the kernel's routes one, whatever
  `threads` says.
- The table has one thread, and the log says at the start why, as long as the
  file has one of: `aggregate`, `bmp-station`, `mpls`, `srv6`, `vrf`, `bgpsec`,
  a family other than IPv4 and IPv6 unicast, `maximum-prefix-out` or a
  `maximum-prefix` with `discard`, or, in BIRD's language, a second table for
  IPv4 or IPv6, which has a thread of its own. A reload that adds one of them to
  a table in several parts is refused: it takes a restart, as a change of
  `threads` does.

**Working with an IGP.** An OSPF or IS-IS daemon beside bgpfcd, bgpfc's own
`bgpfc-igpd` ([`igp.md`](igp.md)) or another, puts its
routes in the kernel's main table, and that is all bgpfcd needs of it: next
hops resolve through them. For hot-potato routing, where each router sends
traffic out of the AS by the exit nearest to it, it also has to know how far
the exits are. By itself (`igp-cost connected;`) it only has a next hop on a
network of ours before one behind a router, all of which are as far.
`igp-cost kernel-metric;` takes the metric of the kernel
route that a next hop resolves through as the interior cost of step 7, and
0 for a next hop on a connected network. When a cost changes, bgpfcd
chooses again between the routes of the next hops concerned, with no UPDATE
from anyone (RFC 4271 §9.1.2). A changed `igp-cost` is applied by a reload
with no session reset.

It is not the default because a kernel metric is a preference between routes
to one prefix, and most daemons write a constant there, which makes all
exits as far:

- `bgpfc-igpd` adds the cost to its metric with `metric 110 plus-cost;`.
- BIRD writes its kernel protocol's `metric`, 32 by default. With 0 it
  writes the attribute `krt_metric`, which a filter can set to the cost:

  ```
  protocol kernel {
      metric 0;
      ipv4 {
          export filter {
              if source ~ [ RTS_OSPF, RTS_OSPF_IA ] then krt_metric = ospf_metric1;
              accept;
          };
      };
  }
  ```

  BIRD 2.14 has a flaw here: when the cost of a route rises, it adds the
  route with the new metric and leaves the old one, and the kernel, and so
  bgpfcd, goes on with the lower. A cost that falls works.
- FRR's zebra writes 20 for every route, whatever the protocol, so there is
  no cost to be had from it.

`show nexthops` has the cost of each next hop in its JSON (`cost`), and the
log lines of next hops that changed have it as well.

A change of the kernel's table decides again only the destinations with a
route through a next hop whose resolution it changed, however large the
table, and is one line at info, `rib: next hops changed`, never a line a
route (`docs/control.md`, "Next hops"). A next hop that no longer resolves
takes its routes out of use: each destination then uses its next best
route, or its route is withdrawn from the kernel and from the neighbors at
once. When the next hop resolves again they are installed again at once,
and announced again as any change is under `advertisement-interval` (see
**Neighbors**): within the interval since the prefix was last announced it
waits for the interval's end, so that a next hop that flaps costs a
neighbor at most one announcement an interval. A next hop that only moves
to another gateway or interface has its routes installed again through it
and sends no neighbor anything, since nothing a neighbor sees changed.
IPv4 removes the routes through an interface that goes down, or that loses
its address, without a notification each, so bgpfcd then reads the table
whole again: a route through an interface counts only while the interface
is up (RFC 4271 §9.1.2.1 2)). The kernel removes bgpfcd's own routes
through it the same way, and an interface that is up again before the
reading leaves the RIB nothing to see, so after such a reading the FIB
checks the routes it installed against the kernel's and installs again
those the kernel lost (`docs/control.md`, "Next hops"). So it does when a
change comes that it cannot place for sure: where a route of bgpfcd's sits
beside another program's at one prefix and metric, the kernel's
notification does not say whose route a replacement replaced. Such a
reading comes a tenth of a second after what asked for it, with whatever
else changed meanwhile, and a second after the one before at the earliest,
however often interfaces come and go. One that lost notifications on the
way is read again, after a pause that doubles from a second to a minute
while that goes on, as when a full table loads into the kernel. The RIB
keeps the reading it has until a new one arrives, so neither at startup
nor after lost notifications does a next hop look unresolvable, or
resolvable, for want of a table. The notifications that come within a
hundredth of a second of the first of a batch reach the RIB together, by
their net effect: a route deleted and added again at once, as
`ip route del` and `ip route add` in one `ip -batch`, or BIRD replacing an
IPv6 route, changes nothing.

**Convergence.** After a restart an IGP converges in seconds, and the other
routers send this one traffic that it has no BGP routes for yet. At a stop it
is the other way round. RFC 3277 and RFC 6987 have the IGP keep transit
traffic away meanwhile, and bgpfcd says when:

```
convergence {
    on-converged /etc/bgpfc/converged;
    on-stopping  /etc/bgpfc/stopping;
}
```

- **Converged** means that each neighbor we connect to has sent its routes,
  that no route selection is deferred (RFC 4724 §4.1), that there is
  validation data where `startup hold` waits for it, and that the kernel has
  the routes. A neighbor has sent its routes once its End-of-RIB is in for
  every family, or, if it did not advertise Graceful Restart and so promised
  none, once it has sent nothing for 10 seconds. One that is `passive`, or in a
  `dynamic-neighbors` range, is not waited for, and none for longer than
  `startup-wait`. It happens once a start; `bgpfcctl show convergence` and the
  log line `bgp converged` say how long it took and who was waited for in vain.
- **`on-converged`** is run then. **`on-stopping`** is run at `SIGTERM`, before
  anything is taken down; `stop-wait` after it has ended the sessions close
  and the routes go. OSPF may take 5 seconds to tell of a change after the
  one before (RFC 2328, `MinLSInterval`), so do not go far below the
  default. `drain` then marks the routes of the external sessions for a
  graceful shutdown (RFC 8326) for so long before the end. A second `SIGTERM`
  ends bgpfcd at once.
- A program gets no arguments; `BGPFC_EVENT` is `converged` or `stopping`,
  and `BGPFC_SECONDS` how long convergence took. It has no capability, an
  otherwise empty environment, and 30 seconds before it is killed; its
  standard error goes where the log does. It runs as the user bgpfcd runs as,
  so bgpfcd refuses to start with one as root without `--user`. That user has
  to be allowed to talk to the IGP daemon: in group `frrvty` for FRR, or
  `bird` for BIRD.
- **systemd** is told that bgpfcd is ready when it runs, or with `ready
  converged` once it has converged, for units ordered after it
  (`Type=notify`, `contrib/bgpfcd.service`).
- A reload changes all of it, but `startup-wait`, which counts at a start.

For FRR, `/etc/bgpfc/converged` and `/etc/bgpfc/stopping` are

```sh
#!/bin/sh
exec vtysh -c 'configure terminal' -c 'router ospf' \
    -c 'no max-metric router-lsa administrative'      # stopping: without `no`
```

and with IS-IS `-c 'router isis NAME' -c 'no set-overload-bit'`. FRR keeps the
setting while bgpfcd is away, so that a machine that boots needs it in
`frr.conf` too (or `max-metric router-lsa on-startup 300`, if bgpfcd may fail
to come up). For BIRD, keep a second file that differs in `stub router yes;` in
the `ospf` protocol, and have the programs run `birdc configure
'"/etc/bird/bird.conf"'` and `birdc configure '"/etc/bird/stopping.conf"'`.

**MRT files.** The `mrt` block has bgpfcd write what it receives to files
in the format of RFC 6396 (and RFC 8050, for routes with Path
Identifiers), which `bgpdump` and most collectors' tools read:

```
mrt {
    updates /var/lib/bgpfc/updates.%Y%m%d.%H%M rotate 900;
    table   /var/lib/bgpfc/rib.%Y%m%d.%H%M interval 7200;
}
```

At least one of the two is needed. Each file is for a period of
`rotate` or `interval` seconds, counted from midnight, and its name is
the statement's with the time the period began: `%Y` year, `%m` month,
`%d` day, `%H` hour, `%M` minute, `%S` second and `%%` a percent sign.
All times are UTC. A name that is the same for two periods is one file:
updates are added to it, and a table replaces the one before.

- `updates` has every message received from a neighbor, as it came, with
  the time in microseconds, and every change of a session's state. It
  does not have the messages bgpfcd sends. Records are written within a
  second or so. A file that is there already is added to, so a restart
  loses nothing that was written. While the disk is too slow or the file
  cannot be written, records are lost once 32 MiB of them wait; that is
  logged and counted (`bgpfcctl show mrt`), and no session waits for it.
- `table` has the Adj-RIBs-In: every route bgpfcd keeps, held and stale
  ones included, with the attributes the neighbor sent, before import
  policy. A route import policy rejected is not kept (see **Reload**) and
  so is not in it. bgpfcd does not remember when a route came: the
  Originated Time of every route is the time of the table. The first
  table is written when the next period begins, and each gets its name
  only when it is whole; until then `.partial` follows it. Updates go on
  meanwhile, so the table is not one instant. `bgpfcctl dump mrt FILE`
  writes one at any time, with or without this block.

The files are written as the user bgpfcd runs as, after the privilege
drop, into directories that must exist; `contrib/bgpfcd.service` has
`/var/lib/bgpfc`. bgpfcd never deletes one. A changed block applies at a
reload with no session reset.

**Monitoring stations.** Each `bmp-station` block has bgpfcd connect to a
BGP Monitoring Protocol (BMP, RFC 7854) station, such as pmacct's `pmbmpd`
or OpenBMP, and tell it of every session and route from then on:

```
bmp-station noc {
    address 192.0.2.50;
    port 11019;
    monitor pre-policy post-policy loc-rib;
    statistics-interval 60;
}
```

BMP has no port of its own, so `port` is required. `monitor` says which
routes the station gets, one or more of:

- `pre-policy`: what each neighbor sent, before import policy. While the
  session with the station is up that is every route a neighbor sends, one
  bgpfcd ignores included, such as one with our own AS in its path. The
  tables sent when the station connects have only what bgpfcd keeps: not
  the routes import policy rejected (see **Reload**), or that were ignored.
- `post-policy`: the routes of each neighbor that import policy accepted,
  with the attributes it gave them, held and stale ones included.
- `adj-rib-out`: what each neighbor was sent (RFC 8671).
- `loc-rib`: the routes chosen, one for each destination (RFC 9069), as a
  neighbor of its own of peer type 3, called `global`. With
  `maximum-paths` it is still the one best route.

A station is told of the sessions whatever it monitors. When it connects
it gets the Peer Up of each, then the tables a part at a time, each with an
End-of-RIB marker at its end, while what changes meanwhile goes out at once.
bgpfcd does not remember when a route came, so those of the tables have no
time; the changes have the time bgpfcd handled them. A Statistics Report on
each neighbor and the Loc-RIB goes out every `statistics-interval` seconds.
Route Mirroring, and the Adj-RIB-Out before policy, are not offered.

bgpfcd always makes the connection. If it fails or ends, bgpfcd tries
again after 30 seconds, then after twice as long each time, up to 12
minutes; a session that lasted longer than the wait before it starts that
over. A station that does not keep up never holds BGP up: once 64 MiB wait
for it, bgpfcd ends its session, logs it, and tells it everything anew on
the next. `bgpfcctl show bmp` has the state of each.

**The session is not protected.** BMP is plain TCP with no authentication
(RFC 7854 §11): whoever is on the way can read every route and pose as the
station. Keep the station on loopback or a network you trust, or put IPsec
or a tunnel between the two.

A changed block starts the session with that station over at a reload;
other stations and the BGP sessions are left alone.

**Network namespace.** `netns NAME;` makes bgpfcd join the network
namespace `/run/netns/NAME`, the file `ip netns add NAME` creates
(iproute2's convention); a value that starts with `/` is a path used as
it is, such as `/proc/PID/ns/net`, the namespace process PID is in, or
`/var/run/netns/NAME`. Any other value, such as `a/b`, `..` or an empty
string, is an error. `bgpfcd --netns` overrides the statement (see
**Command line**). Without either, bgpfcd runs in the namespace it is
started in.

bgpfcd joins the namespace itself, at startup, before it opens a socket
or starts a thread, so that everything it does happens there, as if it
had been started with `ip netns exec NAME`: the BGP listeners and
sessions, the routes it installs (`fib { table }` names a table of that
namespace), the HTTP API's listener, the connections to RTR caches, and
Routinator with `mode sidecar`. The control socket is a file, so
`bgpfcctl` reaches it from any namespace. The configuration file, the
`token-file` and every other file are read as before the join: the
namespace changes the network, not the file system.

Joining needs `CAP_SYS_ADMIN` (`setns(2)`): root has it, and a bgpfcd run
as an unprivileged user needs it besides the others (README, "Run").
bgpfcd checks for it before the join, and stops with `cannot join network
namespace` and `setns(2) needs CAP_SYS_ADMIN` without it. With the
capability effective, `setns(2)` still refuses a namespace that another
user namespace than bgpfcd's owns, such as one made by `unshare -U`, and
a seccomp filter can refuse the call, as systemd's
`RestrictNamespaces=yes` does; the error then says `setns(2) refused
although CAP_SYS_ADMIN is effective` and names both causes
(`RestrictNamespaces=net` lets bgpfcd join). It gives the
capability up right after the join, as root and as a user alike, so that
nothing it runs later holds it; the log says `network namespace joined`,
with the namespace's identity (`dev:inode` of its file), then
`capability dropped`. Started inside the namespace already, such as with
`ip netns exec`, bgpfcd does not join and needs no capability. Whatever
stops the join stops the start: bgpfcd never runs in another namespace
than the one it was told.

`ip netns exec` does more than join the namespace: it gives the program
a mount namespace of its own, in which `/sys` shows the namespace's
interfaces, and the files of `/etc/netns/NAME/`, typically `resolv.conf`
and `hosts`, stand in for those of `/etc`. bgpfcd does neither. It reads
nothing under `/sys`, and under `/proc/sys/net` only `mpls/platform_labels`, and the
socket tables it reads, `/proc/net/tcp` and `/proc/net/tcp6` for the
sidecar's port, are the namespace's. What differs is name resolution:
the host names of `rpki` caches, and Routinator's repository hosts, are
looked up from inside the namespace with the host's `/etc/resolv.conf`
and `/etc/hosts`, and a resolver on the host's loopback, such as
systemd-resolved's `127.0.0.53`, cannot be reached from there. Give the
caches by address, or use a resolver the namespace reaches.

**VRF.** `vrf NAME;` makes bgpfcd that of one VRF of the kernel's, by the name
of its interface (`ip link add NAME type vrf table N`): the neighbors are those
that its interfaces lead to, the routes are written to its table, and next hops
are looked up there. The listeners, the sessions and the BFD packets are bound to
its interface (`SO_BINDTODEVICE`), so that several bgpfcd, one for each VRF and
one for the default one, each with a file and a control socket of its own, can
have neighbors with the same addresses and listen on one port. RTR caches, BMP
stations and the HTTP API stay in the default VRF.

bgpfcd neither makes the VRF nor puts interfaces into it: without it, the start
stops with `there is no VRF called NAME`. Its table is read at the start, so `fib
{ table }` cannot be given too; nor can `flowspec { install yes; }`, as the
kernel's rules are for the traffic of every VRF. With `netns`, it is a VRF of that
namespace. Binding to an interface takes no capability.

**VPNs.** With a block, the VRF is part of a VPN of the provider that this router
is one of (RFC 4364, RFC 4659), over MPLS or SRv6 (RFC 9252):

```
vrf red {
    rd 65000:1;                      # makes our routes differ from others'
    import-target 65000:100;         # whose routes we take
    export-target 65000:100;         # what ours are marked with
    label 1000;                      # what packets for the VRF come with; or
    # sid 2001:db8:1:100::;          # the SRv6 SID they are sent to
    next-hop 192.0.2.1;              # this router, in the provider's network
}
neighbor 10.1.0.2 { remote-as 65001; import CUSTOMER; export CUSTOMER; }
neighbor 127.0.0.1 {                 # in the VPN
    remote-as 65000; local-address 127.0.0.11;
    families ipv4-vpn ipv6-vpn route-target; import VPN; export VPN;
}
```

- A neighbor with `ipv4-vpn` or `ipv6-vpn` is in the VPN: bgpfcd connects to it
  from the default VRF, and does not listen there. It has no `passive`, `bfd` or
  `add-path`, and families of a VPN alone. With `route-target` it is told which
  routes the VRF takes (RFC 4684), and sends no others.
- In the VRF there are routes to IP prefixes alone: those of the VPN that have an
  `import-target` come in, without their route targets, and those of the VRF go
  out with the `rd`, every `export-target`, the label or SID, and the `next-hop`,
  whatever their next hop in the VRF is. Policy sees the prefixes. Route targets
  that a customer puts on a route are taken off. What came from the VPN is not
  offered there again.
- The same prefix under several distinguishers is several routes, of which one is
  chosen, or more with `maximum-paths`. `show routes` has the label or SID, and a
  Path Identifier for each distinguisher.
- The next hop of a route of the VPN, or its SID, has to be reachable in the main
  table: `show nexthops`. If the kernel's route there puts labels on packets, as
  that of LDP or of an IGP with segment routing does, they go around the VPN's.
  bgpfcd has no LDP. Whether a path without a label is one of MPLS all the way it
  cannot see: that is so to a router on the same link, and to one behind another
  router only if there is a label.
- The kernel delivers packets with the label, or to the SID, into the VRF, while
  bgpfcd runs in `install` mode. The label is this VRF's alone on this router.
  MPLS needs the modules `mpls_router` and `mpls_iptunnel`,
  `net.mpls.platform_labels` above the label, and `net.mpls.conf.IF.input=1` for
  the provider's interfaces, and for them only: a customer's must not take
  packets with labels (RFC 4364 §6). A SID needs `net.vrf.strict_mode=1` and
  `net.ipv6.conf.IF.seg6_enabled=1`, and other routers a route to it. For IPv4 in
  the VPN it also needs `net.ipv4.conf.all.rp_filter=0` and the same of the VRF's
  interface: with 1 or 2, and 2 is what Debian and others start with, the kernel
  drops what comes to the SID. bgpfcd warns of that when it starts.

Each VRF has a bgpfcd, and each needs an address and a `router-id` of its own
towards the others. Rather than one session a VRF to every router, have a bgpfcd
in the default VRF reflect for them, with `route-reflector-client yes; passive
yes;` for 127.0.0.11, 127.0.0.12 and so on, and the provider's routers or
reflectors as its other neighbors. Two VRFs of one router do not see each other's
routes: their next hop is the router itself.

**Files.** `include FILE;`, outside every block, stands for the statements of
another file. A relative name starts at the directory of the file that has the
statement. A file may include others, eight deep, but not itself. An error in an
included file names it, and a warning says where it is in it after the line of
the `include`. A reload reads all of them again, as the user that bgpfcd runs as
then.

**Validation.** After parsing, these checks run and every failure is
reported with the position of the item at fault: every `prefix-list` and
`policy` reference resolves; no neighbor and no `dynamic-neighbors`
range is defined twice; a neighbor's
address is one a TCP session can go to, so not unspecified, multicast, the
IPv4 broadcast address or an IPv6 link-local one without its interface; one
with it has no `multihop`, `local-address` or `bfd`, and if signed an address
that no neighbor on another link has; and a range is neither multicast nor link-local nor
a single address; no `tcp-ao` for a range, and a `password-file` for every
block inside a range that has one; `local-as` and `remote-as` are not 23456, `AS_TRANS`
(RFC 6793 §9); every neighbor
and range has `remote-as`, `import` and `export`; no neighbor's `export` policy has
`set rpki`; the HTTP listen address is a loopback address; `netns` is a
name or an absolute path (above); timer
constraints above; `extended-next-hop` only with `ipv4-unicast` in
`families`; `maximum-prefix` and `add-path` only for a family in
`families`; a `role` only on an external session, and `role-strict yes`
only with a `role`; the prefix list of `orf-prefix send` is defined;
`damping` only on an external session, with values that can be reached;
`route-server-client yes` only on an external session, and
`route-reflector-client yes` only on an internal
session; none of these for a neighbor in our confederation, whose
`identifier` is no Member-AS and no neighbor's `remote-as`; `restart-time` and `stale-time` only with
`graceful-restart yes`; `refresh-stale-time` not with
`enhanced-refresh no`; `multihop` from 1 to 255; `ttl-security` from 1 to
254 and not with `multihop`; `graceful-shutdown yes` only on an external
session; `tcp-ao` names a `tcp-ao` block, each block has a name of its own,
and its keys have a `secret-file` and IDs of their own; not both `tcp-ao`
and `password-file`; a `local-address` of the neighbor's family that is not
unspecified, multicast, the neighbor's own address or IPv6 link-local, and
that is loopback if the neighbor's address is; an `rpki`
block has a `mode`, at least one `cache` with `mode external`, no cache
twice, `connect-timeout` ≤ `response-timeout` ≤ `reply-timeout`,
`max-vrps` at least 1, a `backoff` MAX no lower than its MIN, no `cache`
with `mode sidecar` and no `sidecar` block with `mode external`; in a
`sidecar` block, absolute paths, a loopback `rtr-listen` on port 0 or
1024–65535, `refresh` in 1–7199, `restart-backoff` bounds in 1–3600 with
CAP no lower than INITIAL, `stable-after` in 1–86400, `stop-timeout` in
1–3600, `failure-threshold` at least 1, and at least one word after `tals`,
`global-args` and `server-args`. With `mode sidecar`, bgpfcd adds the
checks of Routinator's settings described under **The Routinator
sidecar**.

Some things are allowed and probably not meant. Each gives a warning with
its position and stops nothing: `bgpfcd --check` prints `FILE:LINE:COL
warning: ...`, and bgpfcd logs `msg="configuration" line=... warning=...` at
the start and at each reload. They are a neighbor whose address is our
`router-id` or the `local-address` of a session, so probably this router
itself, and a `local-as` or `remote-as` of 65535 or 4294967295, the last AS
number of each range, which "MUST NOT be advertised to the global Internet"
(RFC 7300 §4, §5); and an external neighbor whose routes
are all accepted with no `maximum-prefix`, or that is announced every route
there is ([`docs/hardening.md`](hardening.md)).

**Reload.** On `SIGHUP` or `bgpfcctl reload` the file is parsed again. If
it fails, the running configuration stays and the errors are logged.
Otherwise the daemon applies the difference: new neighbors start, removed
ones stop with Cease / Peer De-configured, neighbors whose session
parameters changed (anything but `description`, `import`, `export`,
`advertisement-interval`, `maximum-prefix`, `graceful-shutdown` and `bfd`,
and the number of paths `add-path send` sends; `restart-limit`, `multihop`,
`ttl-security`, `local-address`,
`role`, `role-strict`, `route-reflector-client`, `graceful-restart`, `restart-time`, `stale-time`,
`enhanced-refresh` and `refresh-stale-time` included, and so are the families `add-path` is on for, since the
capability is in the OPEN) reset with
Cease / Other Configuration Change and start again (for the keys in
`password-file` and `tcp-ao` see **Signed sessions**, and for that of the `bgpsec`
block **Signed paths**), and
neighbors whose policies, or the prefix lists those policies use, changed
are re-evaluated without a reset. A changed `import` policy applies at
once to the routes the neighbor sent, from those bgpfcd kept (RFC 4271
§3), held ones included (see **RPKI**): each goes through the new policy
again, and what it changes is installed and advertised, or withdrawn,
with no UPDATE and no route refresh. A route an import policy rejected
whatever its validation state was not kept, so for a neighbor that had
such routes the reload also asks for them again with a route refresh
(RFC 2918), where the neighbor supports it, for the families concerned.
The neighbor then sends the whole family again, as a route refresh names
nothing finer, so with an import policy that rejects any route at all,
every change of it costs one (`docs/control.md`, "Reload"). Without the
capability they come back when the neighbor sends them again, or after
`bgpfcctl clear neighbor`. A changed `export` policy sends each neighbor
the difference, with no route refresh. A changed
`advertisement-interval` applies to the running session at once, also
without a reset. So do a changed `graceful-shutdown` (see **Graceful
shutdown**) and a changed `bfd` (see **BFD**), and a changed `maximum-prefix`:
a session that already holds more routes than its new limit ends as if it
had just exceeded it, and a raised limit does not start a neighbor the old
one stopped (`bgpfcctl clear neighbor` does). A changed `router-id`,
`local-as` or `confederation` resets every session, and a changed `cluster-id` or
`client-to-client-reflection`, or the first client, those of the internal
neighbors (see **Route reflection**). A changed `maximum-paths` or
`multipath-relax` resets none: the kernel gets the routes it changes.

A changed `netns`, added or removed, takes effect at the next restart,
as a changed `listen`, `control`, `mpls` or `srv6` block, `fib { table }` or `fib {
protocol }` does: the reload applies everything else and its summary
says `netns changed: takes effect at the next restart; bgpfcd stays in
PATH`, PATH being the namespace bgpfcd joined at startup, or `the
namespace it was started in`. Every reload says so while the file names
another namespace than that one, and none once it names that one again:
the reload compares the file with the namespace bgpfcd is in, not with
what an earlier reload read. With `--netns` the statement is overridden,
so a change of it is none. The running
daemon stays in the namespace it joined, where its sockets are: moving
would need every one of them opened again, and the `CAP_SYS_ADMIN` it
gave up. Refusing the whole reload, as for `router-id`, would hold back
the other changes for no gain. A changed `vrf` waits for the next restart
in the same way.

A changed `rpki` block restarts the RTR client with the new settings. The
VRPs the old client had stay in use until a cache of the new list has sent
a full set, which then validates again only the routes it judges
differently, or until they expire (RFC 8210 §10, §6). A change to `mode
disabled` stops the client and makes every route `disabled` again. A block
that differs only in spelling, such as a default written out or a cache
written another way that names the same cache (see `cache` above), leaves
the running client alone, and so does a change to `enforcement` alone,
which the client does not use. A changed `enforcement` instead judges every
route again at once under the new mode, with the new import policies: the
routes it rules out are held, those it admits again are used, and route
selection runs for every destination, so that what changes is installed
and advertised, or withdrawn, with no UPDATE or route refresh (RFC 6811
§5). The reload summary then says `rpki enforcement MODE`. A changed `aspa`
judges every route again in the same way (`rpki aspa MODE`). Turning it on
or off also changes the RTR version offered, unless `version` states it,
which restarts the client, and with `mode sidecar` restarts Routinator,
which has to be told to serve the records. A changed
`startup` leaves the client alone as well: it acts on the routes not
validated yet, so while they wait for the first full set it holds them, or
uses them, at once, and otherwise it changes nothing until validation
waits again (RFC 6811 §2); the summary says `rpki startup SETTING`. A
reload that turns validation on with `startup hold` holds every route
until the first set (see **Startup window**), and one that turns it off
lets the held routes go before every route becomes `disabled`, so that no
route in use is withdrawn on the way. A changed `tcp-keepalive` leaves the
client alone as well, and applies to the connection in use at once, not
only to the next: bgpfcd sets the new values on it, and the kernel
restarts its keep-alive timer with them, with no new connection and no
reload of the cache's data; every later connection gets them too. The
summary says `rpki tcp-keepalive idle N interval N count N`, with `(no rtr
client runs)` when there is no connection to set them on. A new cache
whose name does not resolve fails the reload as it fails the start.

With `mode sidecar`, a reload restarts only what changed, since every
start of Routinator costs a validation run before it listens again:

- A change to the client's settings (`version`, the timeouts,
  `max-expire`, `max-vrps`, `backoff`) restarts the RTR client at the
  same address and leaves Routinator running (`rpki: rtr client
  restarted`); `tcp-keepalive` restarts neither.
- A change to the `sidecar` block stops Routinator and starts it with
  the new settings, which with `rtr-listen` port 0 picks a new port
  (`rpki: sidecar restarted`). The VRPs in use stay in use until the new
  Routinator has sent a full set, or until they expire (RFC 8210 §10,
  §6), so the routes keep their states through its first validation run.
- From `mode external`, Routinator starts and the external cache's VRPs
  stay in use until its first full set (`rpki: sidecar started`); from
  `mode disabled` it starts with nothing to hold, so the startup window
  opens again (see **Startup window**).
- To `mode external`, Routinator stops after the client, and its VRPs stay
  in use until an external cache has sent a full set (`rpki: rtr client
  restarted; sidecar stopped`); to `mode disabled`, it stops and every
  route is `disabled` again (`rpki: validation disabled; sidecar
  stopped`).

Before anything changes, a reload that would start Routinator checks what
the start checks: bgpfcd must not be root (it is not, after `--user`),
the repository directory is created, `routinator --version` must name a
0.15 release (issue #72), and the `rtr-listen` address must bind with
port 0, so that the port the running Routinator holds is no obstacle. If
one fails, the reload fails, the running configuration is kept, and the
running Routinator goes on serving: a reload onto a binary that would not
start never stops the one that works. Should Routinator still fail to
start after that, as when the binary changes in between, the reload goes
ahead with validation off, every route `disabled`, and its summary and an
error line say so; `show status` raises the alarm
`rpki-sidecar-not-running` until it runs (`docs/control.md`, "Alarms").
The next reload starts it again, after the same checks, also when the
file has not changed: fix the cause, then reload. The same holds for an
RTR client that could not be started (`rpki-client-not-running`). A
Routinator that keeps failing is not restarted by a reload that leaves its
block alone: bgpfcd keeps retrying it at the back-off's cap.

## Command line

```
bgpfcd -c FILE [--check] [--log-level LEVEL] [--fib dry-run|install]
       [--netns NAME|PATH] [--route-times] [--user USER [--group GROUP]]
```

`--check` parses and validates the file (policies included), prints any
errors, and exits with status 0 or 1 without starting anything; it does not
look up the names of `rpki` caches or run Routinator. With a network
namespace, from `netns` or `--netns`, it also opens the namespace's file
and checks that it is one, which needs no privilege, and says `netns PATH`
after the counts; it does not join it.
`--log-level`, `--fib`, `--route-times` and `--netns` override the corresponding settings in
the file for this run, and at every reload. `--route-times` is `route-times
yes;`: bgpfcd keeps when each route last changed, for `show route` of BIRD's
commands, in four octets a route. Without it a route has the time at which the
session that it came in came up. With a file in BIRD's language they are kept
in any case. `--netns` takes what `netns`
takes: a name in `/run/netns` or an absolute path (see **Network
namespace**). `--user` is for a daemon started as root: the listeners and
the netlink socket are opened first, then the process drops to that user
(README, "Option B"). Without it, an unprivileged daemon must hold
`CAP_NET_BIND_SERVICE` for a listen port below 1024 and `CAP_NET_ADMIN`
for `fib { mode install; }`; the daemon checks and names what is missing.
To join a network namespace it needs `CAP_SYS_ADMIN` as well, root or
not, which it gives up right after the join (see **Network namespace**).

`SIGTERM` and `SIGINT` shut the daemon down: every session gets a Cease
(Administrative Shutdown) and every route it installed is removed.
