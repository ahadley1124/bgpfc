# BGP Flow Specification (Flowspec)

Flowspec distributes traffic filter rules through BGP: the NLRI is a match
(destination and source prefix, protocol, ports, ICMP type/code, TCP flags,
packet length, DSCP, fragment, IPv6 flow label) and the action is an extended
community (discard via rate 0, rate-limit, redirect to a VRF or an IP, DSCP
marking). Operators use it mainly to push DDoS mitigation rules to edge
routers quickly. A receiver must validate a rule against its unicast routes
before using it, so only the origin of the best path for the destination may
inject filters for it.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8955 | Dissemination of Flow Specification Rules | obsoletes RFC 5575 and RFC 7674; SAFI 133 (and 134 for VPN); §6 validation |
| RFC 8956 | Dissemination of Flow Specification Rules for IPv6 | AFI 2, flow label, offset prefixes |
| RFC 9117 | Revised Validation Procedure for BGP Flow Specifications | relaxes §6 for iBGP / route reflectors |
| RFC 5575, RFC 7674 | (older Flowspec, redirect clarification) | still what FRR and GoBGP docs cite |
| draft-ietf-idr-flowspec-redirect-ip | BGP Flow-Spec Redirect-to-IP Action | FRR and GoBGP |
| draft-ietf-idr-flowspec-l2vpn | BGP Dissemination of L2 Flow Specification Rules | GoBGP (`l2vpn-flowspec`) |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | `flow4`/`flow6` channels and static rules; RFC 8955 §6 + RFC 9117 validation; carries only, no installation |
| FRR 10.9-dev | partial | `bgpd` receive side only; installs into Linux via zebra (ipset/iptables/ip rule); no validation; no VPN flowspec |
| GoBGP 4.11 | partial | IPv4/IPv6, VPN and L2VPN flowspec; originate from CLI/gRPC; carries only, no validation found |
| bgpfc | partial | IPv4 and IPv6; RFC 8955 §6 + RFC 9117 validation, on by default; enforced through nftables (discard, rates, marking; no redirection); no VPN flowspec |

## BIRD

Flowspec rules are routes of nettype `flow4`/`flow6`, exchanged over BGP
channels of the same name (SAFI 133) and originated with `route flow4 {...}`
in a `static` protocol; the action is a set of extended communities on the
route (set in filters through `bgp_ext_community`; the user guide gives no
example of a Flowspec action, so none is shown here). `validate on` (default off "for compatibility reasons") applies RFC
8955 §6 and RFC 9117 against `base table`, which must have `trie on`; the
user guide warns it does not work reliably with `import table`. BIRD does
not program any packet filter: the Linux `kernel` protocol has no flowspec
support, so rules are only carried (route server, controller, reflector).
VPN flowspec (SAFI 134) is not in the channel table. Sources: `bird doc/bird.sgml`
(§ "Flowspec for IPv4 and IPv6", § "BGP" › "Channel configuration":
`validate`, `base table`; § "Static" › "Flowspec Network Type").

```bird
ipv4 table master4 { trie on; };
flow4 table flowtab4;

protocol static flowsrc {
	flow4 { table flowtab4; };
	route flow4 {
		dst 203.0.113.10/32;
		proto 17;
		dport 123;
	};
}

protocol bgp edge1 {
	local 192.0.2.1 as 65000;
	neighbor 192.0.2.2 as 65000;
	flow4 { table flowtab4; import all; export all; validate on; base table master4; };
}
```

## FRR

`bgpd` implements the client side only: it receives Flowspec routes but
cannot originate them (`frr doc/user/flowspec.rst`, "Design Principles").
Received rules are stored in the `ipv4 flowspec`/`ipv6 flowspec` RIB and,
when the action is redirect-IP, redirect-VRF, or rate 0, handed to `zebra`,
which programs `ipset`, `iptables` mangle rules and `ip rule` policy routing.
`local-install IFNAME|any` limits that to interfaces. Only the default VRF
takes Flowspec; `rt redirect import` in a VRF selects it as a redirect target.
Known limits from the docs: the RFC 5575 validation procedure is not
implemented, a positive rate is not applied as shaping, some port/length
combinations cannot be expressed, and PBR state may be left behind after a
crash. No VPN flowspec SAFI (134) in the `address-family` commands. Sources:
`frr doc/user/flowspec.rst`, `frr bgpd/bgp_flowspec.c`, `frr bgpd/bgp_pbr.c`.

```frr
router bgp 65000
 neighbor 192.0.2.2 remote-as 65000
 address-family ipv4 flowspec
  neighbor 192.0.2.2 activate
  local-install eth0
 exit-address-family
 address-family ipv6 flowspec
  neighbor 192.0.2.2 activate
 exit-address-family
```

## GoBGP

Families: `ipv4-flowspec`, `ipv6-flowspec` (SAFI 133), `l3vpn-ipv4-flowspec`,
`l3vpn-ipv6-flowspec`, `l2vpn-flowspec` (SAFI 134). Rules are originated with
`gobgp global rib -a ipv4-flowspec add match ... then ...` or gRPC, and can be
matched and changed by policy. Actions: accept, discard, rate-limit,
redirect (route target, i.e. redirect-to-VRF), redirect-to-ip (with optional
copy), mark (DSCP) and traffic-action (sample, terminal). The CLI code also
builds a redirect that carries an SR Policy colour and an SRv6 SID in a
Prefix-SID attribute (`gobgp cmd/gobgp/global.go`); `flowspec.md` does not
document it.
GoBGP does not validate received rules (no RFC 8955 §6 / RFC 9117 code found)
and does not install them anywhere; its zebra client handles only unicast and
VPN routes. Sources: `gobgp docs/sources/flowspec.md`,
`gobgp pkg/packet/bgp/bgp.go`, `gobgp cmd/gobgp/global.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "192.0.2.2"
    peer-as = 65000
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-flowspec"
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-flowspec"
```

```sh
gobgp global rib -a ipv4-flowspec add match destination 10.0.0.0/24 then discard
gobgp global rib -a ipv4-flowspec add match destination 10.0.0.0/24 then rate-limit 100.0
```

## bgpfc

`families ipv4-flowspec ipv6-flowspec` for a neighbor. Rules are validated
against the unicast routes, again whenever those change, unless
`flowspec-validation no` is set; `match prefix` in a policy is about their
destination prefix, and `maximum-prefix` limits their number. They are handed
on, reflected, sent to monitoring stations and shown (`show routes
ipv4-flowspec`). `flowspec { install yes; }` has the kernel enforce them, as
nftables rules in a table of their own, with counters (`show flowspec`).

## Differences that matter

- Installs rules: only FRR, and only on Linux through netfilter and policy
  routing. BIRD and GoBGP carry rules for others to act on.
- Originates rules: BIRD (static) and GoBGP (CLI/API); FRR cannot.
- Validation (RFC 8955 §6, RFC 9117): only BIRD, and off by default.
- VPN and L2 flowspec: only GoBGP.
