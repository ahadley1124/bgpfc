# Peer groups and templates

Routers with many similar neighbors share their settings through a named
group (FRR, GoBGP "peer-group") or a configuration template (BIRD
`template bgp`). A neighbor inherits everything from the group and
overrides what it sets itself. In FRR, peer groups were also a way to
build one UPDATE for many peers; modern FRR does that with automatic
update groups whatever the configuration. Peer groups are also the anchor
for dynamic neighbors.

## Standards

| Document | Title | Notes |
|---|---|---|
| none | | configuration convenience; no protocol element |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `template bgp NAME { ... }` and `protocol bgp NAME from TEMPLATE`; templates can inherit |
| FRR 10.9-dev | yes | `bgpd`; `neighbor NAME peer-group`, `neighbor PEER peer-group NAME`; update groups are automatic |
| GoBGP 4.11 | yes | `[[peer-groups]]` and `peer-group` on a neighbor; documented inheritance rules |
| bgpfc | not planned | every neighbor is configured in full |

## BIRD

`template bgp NAME [from OTHER] { ... }` holds any protocol options,
channels included; `protocol bgp NAME from TEMPLATE { ... }` starts from
it. Channels inherited from a template can be adjusted by redefining them
in the protocol. Templates are a configuration-time copy: BIRD keeps no
group object at run time. They are not implemented for OSPF.
Sources: `bird doc/bird.sgml` (§ "Global options" `template`, "Protocol
options", the template example in § "Protocol options").

```bird
template bgp transit {
	local 192.0.2.1 as 64500;
	hold time 90;
	ipv4 { import filter transit_in; export filter transit_out; };
}

protocol bgp transit_a from transit {
	neighbor 198.51.100.2 as 64501;
}

protocol bgp transit_b from transit {
	neighbor 203.0.113.2 as 64502;
	ipv4 { import filter transit_b_in; export filter transit_out; };
}
```

## FRR

`neighbor NAME peer-group` creates a group; `neighbor PEER peer-group
NAME` makes a peer a member, and the member takes the group's
`remote-as`, timers, address-family settings and policies unless it sets
its own. `bgp listen range ... peer-group NAME` creates members
dynamically. `neighbor PEER solo` stops routes from being reflected back
to the peer. `bgpd` builds updates per automatic update group (`show bgp
update-groups`, `coalesce-time`), so peer groups are no longer needed for
performance. `show bgp peer-group [json]` lists groups, members and
listen ranges.
Sources: `frr doc/user/bgp.rst` ("Peer Groups", "Defining Peers").

```frr
router bgp 64500
 neighbor TRANSIT peer-group
 neighbor TRANSIT remote-as external
 neighbor TRANSIT timers 30 90
 neighbor 198.51.100.2 peer-group TRANSIT
 neighbor 203.0.113.2 peer-group TRANSIT
 address-family ipv4 unicast
  neighbor TRANSIT route-map TRANSIT-IN in
  neighbor TRANSIT route-map TRANSIT-OUT out
 exit-address-family
```

## GoBGP

`[[peer-groups]]` holds neighbor settings, `afi-safis` included; a
neighbor joins with `peer-group = "NAME"` in `[neighbors.config]`, or
`gobgp neighbor update ADDR peer-group NAME`. A neighbor takes every
setting it does not have from its group. For neighbors from the file, a
key written there belongs to the neighbor even if it is the zero value;
for neighbors added through the API, any zero-valued field is taken from
the group, so an API-added neighbor cannot turn a group setting off.
`peer-as` follows the same rule; a neighbor with no `peer-as` anywhere
accepts any AS.
Sources: `gobgp docs/sources/peer-group.md`,
`gobgp docs/sources/configuration.md`,
`gobgp docs/sources/cli-command-syntax.md`.

```toml
[[peer-groups]]
  [peer-groups.config]
    peer-group-name = "transit"
    peer-as = 64501
  [peer-groups.timers.config]
    hold-time = 90
  [[peer-groups.afi-safis]]
    [peer-groups.afi-safis.config]
      afi-safi-name = "ipv4-unicast"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-group = "transit"
```

## bgpfc

`not planned`: not mentioned in AGENTS.md, README.md or the roadmap. The
grammar has no group or template statement; each `neighbor ADDR { ... }`
block must repeat `remote-as`, `import`, `export` and any timers
(docs/config.md, "Grammar"). Policies are named and shared, so the policy
part is written once. The RIB packs UPDATEs per peer; there are no update
groups.

## Differences that matter

- BIRD templates are copied at parse time; FRR and GoBGP groups exist at
  run time and can be joined or left from the CLI.
- GoBGP's API-added neighbors cannot override a group setting with a
  false/zero value; file-configured ones can.
- FRR shares UPDATE generation across peers with identical outbound
  policy whether or not they are in a peer group.
- Only FRR and GoBGP tie dynamic neighbors to a group; BIRD ties them to
  a protocol.
