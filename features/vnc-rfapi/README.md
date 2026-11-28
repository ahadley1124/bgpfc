# VNC and RFAPI (NVA / NVE control)

Virtual Network Control (VNC) is an FRR bgpd feature from the IETF NVO3
model: a Network Virtualization Authority (NVA) keeps the forwarding state
of a virtual network and serves it to Network Virtualization Edges (NVEs,
for example hypervisor switches) over a Remote Forwarder Protocol (RFP).
Between NVAs the state travels as BGP L3VPN routes with the Tunnel
Encapsulation attribute giving each NVE's underlay address. RFAPI is the
C API inside bgpd that an RFP implementation (OpenFlow, a custom protocol)
links against. A VNC Gateway (VNC-GW) imports and exports routes between the
virtual network and ordinary customer-edge routers.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 4364 / RFC 4659 | BGP/MPLS IP VPNs / IPv6 VPN extension | NVA-to-NVA route exchange |
| RFC 5512 | The BGP Encapsulation SAFI and the BGP Tunnel Encapsulation Attribute | cited by FRR; obsoleted by RFC 9012 |
| RFC 9012 | The BGP Tunnel Encapsulation Attribute | current text |
| RFC 7432 | BGP MPLS-Based Ethernet VPN | Ethernet Segment Identifier used for L2 NVEs |
| RFC 7365 / RFC 8014 | Framework for DC Network Virtualization / An Architecture for DC Network Virtualization over Layer 3 (NVO3) | NVA/NVE terms; FRR links the NVO3 working group |
| — | RFP / RFAPI | FRR-specific API, no RFC; implementation feature |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no NVA/NVE or RFAPI; BIRD has `protocol l3vpn` for plain RFC 4364 |
| FRR 10.9-dev | yes | `bgpd` VNC/VNC-GW (`bgpd/rfapi/`), built unless `--disable-bgp-vnc`; ships only an example RFP |
| GoBGP 4.11 | no | no NVA/RFP; does encode the Tunnel Encapsulation attribute and `ipv4-encap`/`ipv6-encap` families |
| bgpfc | not planned | VPN families out of scope (AGENTS.md §9); VNC not mentioned |

## BIRD

Not supported. BIRD's RFC 4364 support is the L3VPN protocol between IP and
VPN tables (`bird doc/bird.sgml` § "L3VPN"); there is no NVE registration
API or Tunnel Encapsulation handling for NVEs.

## FRR

VNC lives in bgpd (`frr bgpd/rfapi/`) and is enabled at build time by
default (`--disable-bgp-vnc` turns it off; Debian packaging enables it, the
RPM spec defaults to off, `frr redhat/frr.spec.in`). Configuration sits
under `router bgp`: `vnc defaults` and `vnc nve-group NAME` blocks set the
`rd`, `rt import|export|both`, `response-lifetime` (soft-state refresh for
NVE registrations), `l2rd`, the virtual-network prefix (`prefix vn`) and
underlay prefix (`prefix un`), and export route-maps or prefix-lists;
`vnc l2-group` covers L2 (Ethernet) virtual networks. VNC-GW function:
`vnc redistribute ipv4|ipv6 bgp|bgp-direct|connected|kernel|ospf|rip|static`
with modes `plain|nve-group|resolve-nve`, and `vnc export bgp|zebra mode
none|group-nve|registering-nve|ce`; bgpd's `redistribute vnc-direct` takes
VNC routes into BGP. zebra shows VNC routes as `v`/`V`. Only an example RFP
is included (`rfp example-config-value`); a real NVE protocol must be added
by the integrator. Sources: `frr doc/user/vnc.rst`, `frr doc/user/bgp.rst`
(`redistribute vnc-direct`), `frr configure.ac`.

```frr
router bgp 64512
 bgp router-id 192.168.1.101
 neighbor 192.168.1.100 remote-as 64512
 neighbor 192.168.1.102 remote-as 64512
 address-family ipv4 vpn
  neighbor 192.168.1.100 activate
  neighbor 192.168.1.102 activate
 exit-address-family
 vnc nve-group group1
  prefix vn 172.16.0.0/17
  rd 64512:1
  response-lifetime 200
  rt both 1000:1 1000:2
 exit-vnc
exit
```

## GoBGP

Not supported as such. GoBGP is often used as a controller-side BGP speaker
and can carry `l3vpn-ipv4-unicast`, `ipv4-encap`/`ipv6-encap` and the Tunnel
Encapsulation attribute (RFC 9012 references in
`gobgp pkg/packet/bgp/bgp.go` and `sr_policy.go`), but it has no NVE registration
protocol or RFAPI equivalent; integrators use its gRPC API instead.

## bgpfc

Not planned. VPN families are on the AGENTS.md §9 out-of-scope list, and
bgpfc has no tunnel encapsulation or NVE interface.

## Differences that matter

- VNC is unique to FRR; there is nothing comparable in BIRD or GoBGP.
- FRR's VNC is a framework: without an RFP implementation added by the
  integrator, only the NVA-to-NVA BGP side and the VNC-GW are useful.
- FRR documents the RFC 5512 attribute; peers built to RFC 9012 should
  interoperate for the common tunnel types, but this was not checked here.
- Distribution builds may leave VNC out (FRR's RPM spec defaults
  `with_bgp_vnc` to 0).
