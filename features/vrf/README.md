# VRF (virtual routing and forwarding)

A VRF is a separate routing context on one router: its own interfaces,
routing table and sessions, so overlapping address space or separate
customers can share a box. On Linux a VRF is an `l3mdev` device (`ip link add
red type vrf table 100`) whose enslaved interfaces use that kernel table, and
sockets join it with `SO_BINDTODEVICE`; a network namespace is the heavier
alternative. BGP/MPLS IP VPNs (RFC 4364) use the same word for a per-customer
table fed by route targets, which may or may not map to a kernel VRF.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4364 | BGP/MPLS IP Virtual Private Networks (VPNs) | VRFs, RD and RT in BGP VPNs |
| RFC 4659 | BGP-MPLS IP VPN Extension for IPv6 VPN | IPv6 VRFs |
| Linux `Documentation/networking/vrf.txt` | Virtual Routing and Forwarding (VRF) | kernel VRF devices; no RFC, implementation feature |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | per-protocol `vrf "name"` option; tables mapped by hand; `protocol l3vpn` for RFC 4364 |
| FRR 10.9-dev | yes | Linux VRF (default) or netns backend (`-w`); `vrf NAME`, `router bgp ASN vrf NAME`, VPN and VRF route leaking |
| GoBGP 4.11 | partial | BGP VPN VRFs (`[[vrfs]]` with RD/RT) inside GoBGP; Linux VRF only through socket binding and zebra VRF ids |
| bgpfc | yes | one bgpfcd per Linux VRF: `vrf NAME;` binds its sockets to the VRF's device and uses its table (`docs/config.md`, "VRF") |

## BIRD

Any protocol can take `vrf "name"`: it then uses only interfaces in that VRF
and sockets bound to it; `vrf default` restricts it to interfaces in no VRF,
which differs from not setting `vrf` at all (any interface). Tables are not
implied: a Kernel protocol in a VRF still needs `kernel table` set to the
VRF's table, and the BIRD-side table is chosen with the channel's `table`.
Linux 4.14 or later is needed, and before 5.0 a socket in the default VRF
collides with ones in other VRFs (BGP `strict bind` avoids it). For RFC 4364
VPNs, `protocol l3vpn` translates between IP tables and `vpn4`/`vpn6` tables
using `rd`, `import target` and `export target`, with an MPLS channel
(`label policy vrf` for one label per VRF). Sources: `bird doc/bird.sgml`
(§ "Protocol options" `vrf`, § "L3VPN").

```bird
ipv4 table vrf0v4;

protocol kernel kvrf0 {
	vrf "vrf0";
	kernel table 100;
	ipv4 { table vrf0v4; export all; };
}

protocol bgp ce1 {
	vrf "vrf0";
	local as 64512;
	neighbor 10.1.0.2 as 64600;
	ipv4 { table vrf0v4; import all; export all; };
}
```

## FRR

FRR uses the kernel's VRFs and does not create them. By default a VRF is a
Linux VRF device and its RIB maps to that device's table; with the global
`-w/--vrfwnetns` option each named network namespace becomes a VRF instead
(`zebra -n` is deprecated in favour of `-w`). VRF tables should end with a
high-metric unreachable default, or lookups fall through to the next `ip
rule`. Configuration: `vrf NAME` blocks (statics, `ip nht`, `ip protocol`
filters per VRF), `interface IFNAME vrf VRF`, `router bgp ASN vrf NAME` (one
BGP instance per VRF), `router ospf vrf NAME`, and in bgpd `import vrf
NAME` / `import|export vpn` with `rd vpn export`, `rt vpn`, `label vpn
export` for leaking between VRFs and the VPN RIB. `ip table range` reserves
table ids for other users. Sources: `frr doc/user/zebra.rst` (§ "Virtual
Routing and Forwarding", "Table Allocation"), `frr doc/user/basic.rst`
(`-w`), `frr doc/user/bgp.rst` (§ "router bgp ASN vrf", "VRF Route
Leaking").

```frr
vrf red
 ip route 0.0.0.0/0 blackhole 250
exit-vrf
!
router bgp 64512 vrf red
 neighbor 10.1.0.2 remote-as 64600
 address-family ipv4 unicast
  rd vpn export 64512:1
  rt vpn both 64512:1
  export vpn
  import vpn
 exit-address-family
```

## GoBGP

A GoBGP VRF is a BGP-level table with a name, numeric `id`, `rd` and import
and export route targets (`[[vrfs]]` or `gobgp vrf add`). VPN routes whose
RTs match are imported into it; routes added to it (`gobgp vrf NAME rib
add`) or learned from a neighbor with `vrf = "NAME"` are exported as VPN
routes. There is no kernel VRF code: a neighbor's socket can be bound to a
Linux VRF device with `[neighbors.transport.config] bind-interface`, the
listener with `[global.config] bind-to-device`, and with zebra the VPN paths
imported into a VRF are sent to the zebra VRF with the same numeric id
(`gobgp pkg/server/server.go` `setPathVrfIdMap`). Sources: `gobgp
docs/sources/configuration.md`, `gobgp docs/sources/cli-command-syntax.md`
(§ "vrf subcommand"), `gobgp pkg/config/oc/bgp_configs.go`.

```toml
[[vrfs]]
  [vrfs.config]
    name = "red"
    id = 1
    rd = "64512:1"
    both-rt-list = ["64512:1"]

[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.1.0.2"
    peer-as = 64600
    vrf = "red"
  [neighbors.transport.config]
    bind-interface = "red"
```

## bgpfc

Not planned. bgpfcd's sockets are not bound to a VRF and it has one RIB.
`fib { table N; }` (`docs/config.md`) can point the FIB at a VRF's kernel
table, but the sessions and next hops still live in the default VRF. VPN
families (RFC 4364/4659) are on the AGENTS.md §9 out-of-scope list.

## Differences that matter

- None of the three creates kernel VRF devices; the operator does.
- FRR can run each VRF as a network namespace (`-w`); BIRD and GoBGP only
  bind sockets to VRF devices.
- BIRD's `vrf default` is not the same as omitting `vrf`; in FRR the default
  VRF is always the instance without `vrf`.
- GoBGP's VRF id must match zebra's VRF id for routes to land in the right
  kernel VRF; BIRD and FRR use names.
- FRR documents adding a high-distance blackhole default in each VRF so
  lookups do not leak into the next kernel rule; BIRD and GoBGP leave it to
  the operator.
