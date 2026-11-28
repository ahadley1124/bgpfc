# NHRP and DMVPN

The Next Hop Resolution Protocol lets routers on a non-broadcast
multi-access (NBMA) network, in practice a multipoint GRE tunnel over the
Internet, find each other's underlay (NBMA) address. Spokes register with a
hub (the Next Hop Server); when traffic flows spoke to spoke through the
hub, the hub can tell the spokes to resolve each other and build a direct
"shortcut" tunnel. Cisco's Dynamic Multipoint VPN (DMVPN) is this design
with IPsec protecting the GRE packets and a routing protocol (often BGP)
over the tunnel.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 2332 | NBMA Next Hop Resolution Protocol (NHRP) | the protocol FRR implements |
| RFC 2784 / RFC 2890 | Generic Routing Encapsulation (GRE) / Key and Sequence Number Extensions to GRE | tunnel (kernel `ip tunnel ... mode gre key`) |
| — | Cisco DMVPN, NHRP redirect/shortcut, Cisco-style authentication | vendor behaviour, no RFC |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no NHRP in docs or code |
| FRR 10.9-dev | yes | `nhrpd`: NHC and NHS, shortcuts, redirect, IPsec via strongSwan VICI, Linux only |
| GoBGP 4.11 | no | no NHRP; the name appears only as ZAPI constants (`gobgp pkg/zebra/zapi.go`) |
| bgpfc | not planned | not BGP; AGENTS.md §9 does not list it |

## BIRD

Not supported. `bird doc/bird.sgml` and the BIRD sources have no NHRP.

## FRR

`nhrpd` implements RFC 2332 for the DMVPN case. It does no prefix routing of
its own: a routing protocol (usually BGP from the hubs) carries prefixes,
and nhrpd installs per-host shortcut routes on the GRE interface when a
spoke-to-spoke path is resolved (NHRP routes have administrative distance
10, protocol number 191). It redistributes resolved neighbours to zebra, so
hubs can `redistribute nhrp` into iBGP. The operator creates the GRE
interface (`ip tunnel add gre1 mode gre key 42 ttl 64`, host address on
it). Interface commands: `ip nhrp network-id`, `ip nhrp nhs ADDR nbma ADDR`
(or `dynamic`), static `ip nhrp map`, `ip nhrp holdtime`, `ip nhrp
registration no-unique`, `ip nhrp shortcut`, `ip nhrp redirect` (needs an
NFLOG group, `nhrp nflog-group`), `ip nhrp authentication` (Cisco-style
cleartext, 8 characters), multicast maps, and `tunnel protection vici
profile NAME` / `tunnel source IFNAME` for IPsec through strongSwan's VICI
socket. `show dmvpn` and `show ip nhrp cache|nhs` report state. Sources:
`frr doc/user/nhrpd.rst`, `frr doc/user/zebra.rst` (§ "Administrative
Distance"), `frr zebra/rt_netlink.h`.

```frr
nhrp nflog-group 1
!
interface gre1
 ip address 10.0.0.254/32
 ip nhrp network-id 1
 ip nhrp redirect
 ip nhrp registration no-unique
 ip nhrp shortcut
 tunnel protection vici profile dmvpn
 tunnel source eth0
!
router bgp 65000
 neighbor SPOKES peer-group
 neighbor SPOKES disable-connected-check
 neighbor 10.0.0.1 remote-as 65001
 neighbor 10.0.0.1 peer-group SPOKES
 address-family ipv4 unicast
  network 172.16.0.0/24
  redistribute nhrp
 exit-address-family
```

## GoBGP

Not supported.

## bgpfc

Not planned. NHRP is not BGP and is not on the AGENTS.md §9 roadmap.

## Differences that matter

- Only FRR implements NHRP; with BIRD or GoBGP another NHRP daemon (FRR's
  nhrpd or opennhrp) would have to run beside them.
- FRR's nhrpd uses per-host shortcut routes rather than opennhrp's subnet
  route (its docs compare the two).
- IPsec is not in nhrpd; it drives strongSwan over VICI.
