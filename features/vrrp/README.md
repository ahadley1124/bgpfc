# VRRP

The Virtual Router Redundancy Protocol lets several routers on a LAN share a
virtual IP address and a virtual MAC (00:00:5e:00:01:VRID for IPv4,
00:00:5e:00:02:VRID for IPv6). One is elected Master by priority and answers
for the address; if its advertisements stop, a Backup takes over. Hosts keep
one static default gateway and still survive a router failure.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5798 | Virtual Router Redundancy Protocol (VRRP) Version 3 for IPv4 and IPv6 | default in FRR |
| RFC 3768 | Virtual Router Redundancy Protocol (VRRP) | VRRPv2, IPv4 only; FRR supports no authentication |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | no | no VRRP in docs or code |
| FRR 10.9-dev | yes | `vrrpd` (Linux 5.1+), v2 and v3, macvlan-based; no Accept_Mode |
| GoBGP 4.11 | no | no VRRP (the name appears only in zebra's route-type list, `gobgp pkg/zebra/zapi.go`) |
| bgpfc | not planned | not BGP; AGENTS.md §9 does not list it |

## BIRD

Not supported. `bird doc/bird.sgml` and the BIRD sources have no VRRP.

## FRR

`vrrpd` runs the election and changes interface state; it needs Linux 5.1 or
later. The virtual MAC is implemented with macvlan devices that the operator
creates on the parent interface (with `ifupdown2`'s `vrrp` line or with
`ip link ... type macvlan mode bridge` and the RFC MAC); the virtual
addresses go on the macvlan, not the parent. The Master keeps the macvlan
up; a Backup puts it into `protodown`. On becoming Master it sends
gratuitous ARP / unsolicited NA and asks zebra to send RAs for the IPv6
router. IPv4 and IPv6 virtual routers with the same VRID run independently.
Per-interface commands: `vrrp VRID [version 2|3]` (default 3),
`advertisement-interval` (ms, multiples of 10), `ip`, `ipv6` (v3 only),
`priority` (1–254; 255 is reserved for the address owner), `preempt` (on by
default), `checksum-with-ipv4-pseudoheader` (on by default), `shutdown`.
`vrrp default ...` sets global defaults and `vrrp autoconfigure` creates
virtual routers from existing macvlan devices. Limits: no Accept_Mode, no
VRRPv2 authentication. Sources: `frr doc/user/vrrp.rst`.

```frr
interface eth0
 vrrp 5 version 3
 vrrp 5 priority 200
 vrrp 5 advertisement-interval 1000
 vrrp 5 ip 10.0.2.16
 vrrp 5 ipv6 2001:db8::370:7334
```

The matching macvlan device (shell, from the same document):

```shell
ip link add vrrp4-2-1 link eth0 addrgenmode random type macvlan mode bridge
ip link set dev vrrp4-2-1 address 00:00:5e:00:01:05
ip addr add 10.0.2.16/24 dev vrrp4-2-1
ip link set dev vrrp4-2-1 up
```

## GoBGP

Not supported.

## bgpfc

Not planned. VRRP is a first-hop redundancy protocol, outside BGP and the
AGENTS.md §9 roadmap.

## Differences that matter

- Only FRR implements VRRP; with BIRD, GoBGP or bgpfc a separate daemon
  (for example keepalived) is needed.
- FRR requires pre-created macvlan devices and does not create them; it
  signals Backup state with `protodown` rather than removing addresses.
- FRR does not implement the Accept_Mode parameter (RFC 5798 §6.1) as a
  setting; whether the Master accepts traffic to the virtual address is left
  to the kernel, which has the address on the macvlan.
- FRR priority 255 (address owner) is reserved and cannot be configured
  (`priority (1-254)`).
