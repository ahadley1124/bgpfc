# Policy-based routing

Policy-based routing (PBR) forwards packets on fields other than the
destination address alone: source prefix, ports, protocol, DSCP, firewall
mark, or incoming interface. On Linux it is built from `ip rule` entries that
select an alternate routing table, plus netfilter for richer matches.
Operators use it for multihoming by source, for steering some traffic to a
scrubbing or VPN path, and to apply BGP flowspec rules received from a
provider. Source-specific (SADR) routes are a narrower form where the source
prefix is part of the route key.

## Standards

| Document | Title | Notes |
|---|---|---|
| — | no RFC for local PBR; implementation feature | Linux `ip-rule(8)`, `FRA_*` in `<linux/fib_rules.h>` |
| RFC 8955 | Dissemination of Flow Specification Rules | obsoletes RFC 5575, which FRR and GoBGP docs cite |
| RFC 8956 | Dissemination of Flow Specification Rules for IPv6 | FRR and GoBGP cite the earlier draft |
| RFC 7674 | Clarification of the Flowspec Redirect Extended Community | cited by GoBGP |
| draft-ietf-idr-flowspec-redirect-ip | BGP Flow-Spec Redirect to IP Action | cited by FRR |
| RFC 8043 | Source-Address-Dependent Routing and Source Address Selection for IPv6 Hosts | SADR, BIRD `ipv6 sadr` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | multiple tables synced to kernel tables (rules are the operator's job); IPv6 SADR routes to the kernel; flowspec carried but never installed |
| FRR 10.9-dev | yes | `pbrd` (pbr-maps → `ip rule` + tables); bgpd flowspec client installed through zebra as ipset/iptables + rules |
| GoBGP 4.11 | no | carries flowspec (IPv4/IPv6/L2VPN) but installs nothing |
| bgpfc | not planned | not on the AGENTS.md §9 roadmap; flowspec families not negotiated (§4) |

## BIRD

BIRD does not create `ip rule` entries: "Setting of these rules is outside
the scope of BIRD's work" (§ "Pipe"). The PBR building blocks are multiple
BIRD tables, each exported to its own kernel table by a Kernel protocol, and
pipes with filters to decide which routes appear where. For IPv6
source-specific routing, `ipv6 sadr` tables hold (destination, source)
routes; Babel, Direct and the Kernel protocol (Linux) document SADR
channels. Static takes them too (its channel accepts any net type and the
route grammar parses `PREFIX from PREFIX`, `bird proto/static/static.c`,
`bird nest/config.Y`), though § "Static" does not say so. Flowspec (`flow4`,
`flow6`) can be received, validated (RFC 9117) and sent by BGP and defined in
Static, but the Kernel protocol has no flow channel, so rules are never
applied to traffic. Sources: `bird doc/bird.sgml` (§ "IPv6 source-specific
routes", "Flowspec for IPv4 and IPv6", "Pipe", "Kernel", "Babel").

```bird
ipv6 sadr table sadr6;

protocol kernel {
	ipv6 sadr { table sadr6; export all; };
}

protocol static {
	ipv6 sadr { table sadr6; };
	route ::/0 from 2001:db8:a::/48 via 2001:db8:1::1;
	route ::/0 from 2001:db8:b::/48 via 2001:db8:2::1;
}
```

## FRR

`pbrd` (Linux only) applies `pbr-map NAME seq N` entries to interfaces with
`pbr-policy`. Matches: `src-ip`, `dst-ip`, `src-port`, `dst-port`,
`ip-protocol`, `mark`, `dscp`, `ecn`, `pcp`, `vlan`. Actions: `set
nexthop-group`, `set nexthop`, `set vrf`, `set queue-id`, VLAN actions and
packet rewrites (`set dscp`, `set src-ip`, ...); the default Linux dataplane
does not support the VLAN and mangling ones. Each map becomes an
`ip rule` pointing at a table whose default route is the chosen next hop or
group; table ids come from `pbr table range` (default 10000–11000,
`frr pbrd/pbr_nht.h`).
`pbr nexthop-resolve` in zebra resolves PBR next hops into MAC/interface for
dataplanes that need it. Separately, bgpd is a flowspec client (RFC 5575,
redirect-IP and IPv6 drafts): received rules are turned by zebra into ipset
and iptables entries plus `ip rule`s, using table ids from `ip table range`;
rules apply on all interfaces unless `local-install IFNAME` limits them. Sources:
`frr doc/user/pbr.rst`, `frr doc/user/flowspec.rst`, `frr doc/user/zebra.rst`
(§ "PBR dataplane programming", "Table Allocation").

```frr
nexthop-group SCRUB
 nexthop 198.51.100.9 eth2
!
pbr-map DDOS seq 10
 match dst-ip 203.0.113.0/24
 match ip-protocol udp
 match dst-port 53
 set nexthop-group SCRUB
!
interface eth0
 pbr-policy DDOS
```

## GoBGP

GoBGP implements flowspec as BGP families (`ipv4-flowspec`, `ipv6-flowspec`,
`l3vpn-ipv4-flowspec`, `l2vpn-flowspec`, ...) with RFC 5575, RFC 7674, the
IPv6 and L2VPN drafts, and actions such as `discard`, `rate-limit`,
`redirect` (to a VRF by route target) and `mark`. It has no dataplane: rules are exchanged
and kept in the RIB only (a controller or route-server role). There is no
local PBR. Sources: `gobgp docs/sources/flowspec.md`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-as = 64500
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-flowspec"
```

```shell
gobgp global rib -a ipv4-flowspec add match destination 203.0.113.0/24 protocol udp destination-port '==53' then discard
```

## bgpfc

Not planned. bgpfc installs destination routes into one table
(`docs/config.md`, `fib`) and negotiates IPv4/IPv6 unicast only (AGENTS.md
§4); flowspec, `ip rule` management and SADR are not on the AGENTS.md §9
roadmap.

## Differences that matter

- Only FRR programs PBR into Linux (rules, tables, ipset/iptables); BIRD
  and GoBGP leave rules to the operator.
- Flowspec: FRR is receive-and-install only (it cannot originate); BIRD and
  GoBGP send and receive but install nothing.
- BIRD's SADR routes are real kernel routes keyed by source; FRR expresses
  source routing as rules (`match src-ip`) or as `ipv6 route ... from`.
- FRR's PBR table ids (10000–11000 by default) and flowspec table ids (`ip table range`)
  must not collide with VRF tables or tables other daemons use.
