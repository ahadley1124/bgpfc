# SNMP (MIBs and traps)

SNMP exposes routing state as MIB tables that a network management system
polls, and sends traps on events such as a BGP session going down. Routing
daemons usually do not run an SNMP agent themselves: they register as AgentX
subagents with the host's master agent (net-snmp `snmpd`), which handles
communities, SNMPv3 users and transport. Operators still use it to fit
software routers into existing NMS monitoring.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2741 | Agent Extensibility (AgentX) Protocol Version 1 | how FRR daemons attach to `snmpd` |
| RFC 4273 | Definitions of Managed Objects for BGP-4 | BGP4-MIB; FRR `bgpd` |
| draft-ietf-idr-bgp4-mibv2 | Definitions of Managed Objects for BGP-4 (version 2) | BGP4V2-MIB; FRR cites revision -11 |
| RFC 4382 | MPLS/BGP Layer 3 VPN MIB | FRR `bgpd` (`bgp_mplsvpn_snmp.c`) |
| RFC 1850 | OSPF Version 2 Management Information Base | FRR `ospfd` |
| RFC 5643 | Management Information Base for OSPFv3 | FRR `ospf6d` (OSPFv3-MIB) |
| RFC 1724 | RIP Version 2 MIB Extension | FRR `ripd` (RIPv2-MIB) |
| RFC 4444 | Management Information Base for IS-IS | FRR `isisd` (ISIS-MIB) |
| RFC 3815 | Definitions of Managed Objects for MPLS LDP | FRR `ldpd` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no SNMP or AgentX in the 3.4.0 docs or source |
| FRR 10.9-dev | yes | AgentX subagent per daemon (`--enable-snmp`, `-M snmp`, `agentx`); BGP4-MIB, BGP4V2-MIB, L3VPN, OSPF, OSPFv3, RIP, IS-IS, LDP, EIGRP, zebra |
| GoBGP 4.11 | no | none; state is exported over gRPC and Prometheus instead |
| bgpfc | not planned | `docs/bgp-rfcs.md`: RFC 4273 `no`, "state is read through `bgpfcctl` and the HTTP/JSON API" |

## BIRD

Not supported. Neither `doc/bird.sgml` nor the sources of BIRD 3.4.0 have
SNMP or AgentX. State is read through `birdc` (`mgmt-cli`).

## FRR

FRR must be built with `--enable-snmp`, each daemon started with the
`snmp` module (`-M snmp`), and `agentx` configured in it; `snmpd` needs
`master agentx`. Once enabled, `agentx` cannot be removed without a
restart. Modules per daemon: `bgpd` serves BGP4-MIB (RFC 4273), BGP4V2-MIB
(draft-ietf-idr-bgp4-mibv2-11) and the MPLS L3VPN MIB (RFC 4382), and sends
traps on peer up/down; `ospfd` OSPF-MIB (RFC 1850), `ospf6d` OSPFv3-MIB,
`ripd` RIPv2-MIB, `isisd` ISIS-MIB, `ldpd` MPLS-LDP-STD-MIB (RFC 3815),
`eigrpd` EIGRP-MIB, and `zebra` its own module (`zebra/zebra_snmp.c`). The
AgentX transport (Unix socket by default, or TCP/UDP) is set in
`/etc/snmp/frr.conf`. The docs warn that walking route tables of a full BGP
table can hang vtysh or crash daemons, and recommend excluding those OIDs
in `snmpd.conf`. `debug agentx` logs the subagent connection. Sources:
`frr doc/user/snmp.rst`, `frr doc/user/snmptrap.rst`,
`frr bgpd/bgp_snmp_bgp4.c`, `frr bgpd/bgp_snmp_bgp4v2.c`,
`frr ospfd/ospf_snmp.c`.

```frr
! bgpd started with -M snmp; /etc/snmp/snmpd.conf has "master agentx"
agentx
!
router bgp 65000
 neighbor 203.0.113.1 remote-as 64511
```

```
$ snmpwalk -c public -v2c -On localhost .1.3.6.1.2.1.15      # BGP4-MIB
$ snmpwalk -c public -v2c -On localhost .1.3.6.1.3.5.1.1.2   # BGP4V2-MIB peer table
```

## GoBGP

Not supported. No SNMP or AgentX code or documentation; the only "SNMP"
string in the tree is an Ethernet type constant for Flowspec. Monitoring is
done through gRPC, BMP or the Prometheus endpoint
(`mgmt-metrics-and-logging`).

## bgpfc

Not planned. `docs/bgp-rfcs.md` lists RFC 4273 as `no`: "No SNMP; state is
read through `bgpfcctl` and the HTTP/JSON API." An AgentX subagent would
also need a protocol implementation of its own under the std-only rule
(AGENTS.md §1).

## Differences that matter

- Only FRR has SNMP, and only as AgentX subagents; nothing in any project
  is a standalone SNMP agent.
- FRR serves both BGP4-MIB (IPv4-only peer table) and BGP4V2-MIB (IPv6
  peers, per-prefix NLRI table); NMS templates must pick one.
- Large tables: FRR's docs advise excluding route-table OIDs from the
  `snmpd` view on full-table routers.
- BIRD, GoBGP and bgpfc users get the same data from the CLI, gRPC/BMP or
  HTTP/JSON and need an exporter to feed an SNMP-based NMS.
