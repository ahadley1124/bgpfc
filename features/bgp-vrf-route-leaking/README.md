# VRF-lite and route leaking between VRFs

VRF-lite runs separate routing tables (VRFs) on one router without MPLS: each
VRF has its own BGP sessions and its own kernel table (a Linux VRF device).
Route leaking copies selected routes from one VRF into another, or between a
VRF and the default table, for shared services, internet access from a
customer VRF, or management networks. Leaking is selected by route targets
(as in L3VPN, but locally) or by explicit table-to-table copying with a
policy.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4364 §4.3 | BGP/MPLS IP VPNs | Route Target export and import procedure that RT-based leaking reuses |
| RFC 4360 | BGP Extended Communities Attribute | Route Target encoding |
| (none) | | VRF-lite and leaking are implementation features; Linux VRF is `ip-link(8)` type `vrf` |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | multiple tables + `pipe` (filtered copy), or `l3vpn` (RT-based); protocols bound with `vrf "NAME"` |
| FRR 10.9-dev | yes | `bgpd` `router bgp ASN vrf NAME`; `import vrf NAME`, or `rt vpn`/`import vpn`/`export vpn` with route-maps |
| GoBGP 4.11 | partial | `[[vrfs]]` with RD and import/export RT lists; leaking only by RT overlap between VRFs, nothing to/from the global table |
| bgpfc | partial | VRF-lite: one bgpfcd per VRF (`vrf NAME;`, `docs/config.md`); no leaking between them |

## BIRD

BIRD has any number of routing tables. A VRF is a set of tables plus
protocols bound to a Linux VRF with the `vrf "NAME"` protocol option (sockets
and interfaces restricted to that VRF; `vrf default` means only interfaces in
no VRF). Leaking is done with the `pipe` protocol, which copies routes
between two tables of the same nettype in either direction under import and
export filters; filters can match `bgp_ext_community` or anything else.
RT-based leaking through a VPN table is the `l3vpn` protocol (see
`bgp-l3vpn`); BGP refuses to pass a next hop between different VRFs
(`bird proto/bgp/packets.c`, `bgp_use_next_hop`). Sources: `bird doc/bird.sgml`
(§ "Protocol options": `vrf`; § "Pipe"; § "L3VPN").

```bird
ipv4 table red4;

protocol kernel kred {
	vrf "red";
	ipv4 { table red4; export all; };
	kernel table 10;
}

protocol bgp ce_red {
	vrf "red";
	local 198.51.100.1 as 65000;
	neighbor 198.51.100.2 as 65010;
	ipv4 { table red4; import all; export all; };
}

# leak the default route from master4 into red
protocol pipe leak_default {
	table master4;
	peer table red4;
	export where net = 0.0.0.0/0;
	import none;
}
```

## FRR

Each VRF is its own `router bgp ASN vrf NAME` instance on top of a Linux VRF
that zebra knows. Leaking is configured per VRF address family:
`import vrf OTHER` is the shortcut (RD and RT auto-derived, the default
instance's VPN RIB used as intermediary; `import vrf default` reaches the
global table) with an optional `import vrf route-map NAME`. The explicit form
is `rd vpn export`, `rt vpn import|export|both RTLIST`, `export vpn`,
`import vpn` and `route-map vpn import|export NAME` (which may also `set
extcommunity rt` per prefix). The two forms cannot be mixed for the same
VRFs. Sources: `frr doc/user/bgp.rst` (§ "VRF Route Leaking", "Required
parameters", "General configuration"), `frr bgpd/bgp_mplsvpn.c`.

```frr
router bgp 65001 vrf red
 neighbor 198.51.100.2 remote-as 65010
 address-family ipv4 unicast
  import vrf shared
  import vrf route-map FROM-SHARED
 exit-address-family
!
router bgp 65001 vrf shared
 address-family ipv4 unicast
  redistribute connected
  import vrf red
 exit-address-family
!
route-map FROM-SHARED permit 10
 match ip address prefix-list SHARED-SERVICES
```

## GoBGP

A `[[vrfs]]` entry has a name, RD and `import-rt-list` / `export-rt-list` /
`both-rt-list`. Neighbors join a VRF with `vrf` in `neighbors.config` (or
`gobgp neighbor add ... vrf NAME`). Routes from a VRF neighbor or added with
`gobgp vrf NAME rib add` are stored as VPN routes in the global RIB carrying
the VRF's RD and export RTs; a VPN route goes to a VRF's neighbors when one of
its transitive RTs is in that VRF's import list (`gobgp internal/pkg/table/policy.go`,
`CanImportToVrf`; `gobgp pkg/server/server.go`). Leaking between two VRFs is
therefore RT overlap. There is no mechanism to leak between a VRF and the
global unicast table: only VPN (and VPN flowspec) routes are sent to VRF
neighbors. Kernel VRFs are programmed only through zebra. Sources:
`gobgp docs/sources/configuration.md`, `gobgp docs/sources/cli-command-syntax.md`
(§ "vrf subcommand").

```toml
[[vrfs]]
  [vrfs.config]
    name = "red"
    rd = "65000:10"
    import-rt-list = ["65000:10", "65000:99"]
    export-rt-list = ["65000:10"]

[[vrfs]]
  [vrfs.config]
    name = "shared"
    rd = "65000:99"
    import-rt-list = ["65000:99", "65000:10"]
    export-rt-list = ["65000:99"]

[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-as = 65010
    vrf = "red"
```

## bgpfc

`not planned`. bgpfc has one Loc-RIB and installs into the kernel main table
only (AGENTS.md §3, "FIB"); `docs/config.md` has no VRF or table option.
AGENTS.md §9 puts VPN families out of scope, which covers RT-based leaking;
VRF-lite itself is not mentioned anywhere. A second instance of bgpfcd per
VRF is not described either.

## Differences that matter

- BIRD leaks by copying between tables with filters (`pipe`), with no RD/RT
  needed; FRR and GoBGP leak through RD/RT and a VPN RIB.
- FRR can leak to and from the default (global) table; GoBGP cannot.
- FRR's `import vrf` auto-derives RD/RT; BIRD and GoBGP need them spelled
  out (BIRD only for `l3vpn`).
- GoBGP's RT match skips non-transitive extended communities (RFC 7153
  types), so an RT sent as non-transitive does not import.
