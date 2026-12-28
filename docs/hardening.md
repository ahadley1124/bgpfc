# Hardening a router on the Internet

What to set, and why, on a bgpfcd that talks to other networks, in the order of
RFC 7454 (BCP 194). The files in [`contrib/examples/`](../contrib/examples)
have it all together:

| File | For |
|---|---|
| [`stub.conf`](../contrib/examples/stub.conf) | one provider, and a default route from it |
| [`multihomed.conf`](../contrib/examples/multihomed.conf) | two transits with full tables, and a customer |
| [`ixp.conf`](../contrib/examples/ixp.conf) | an Internet exchange, with route servers and a peer |
| [`ibgp.conf`](../contrib/examples/ibgp.conf) | two border routers of one network |
| [`bogons.conf`](../contrib/examples/bogons.conf) | the prefix lists the others `include` |

`bgpfcd --check` reads a file without starting, and warns of an external
neighbor whose routes are all accepted with no `maximum-prefix`, and of one that
is sent every route there is. bgpfcd itself filters nothing that the file does
not say.

## The host

**Port 179** is for neighbors only (RFC 7454 §4). bgpfcd refuses connections
from anybody else, but only after the kernel has taken them:

```
# /etc/nftables.d/bgp.nft
table inet bgp {
    set neighbors  { type ipv4_addr; elements = { 198.51.100.1, 198.51.100.5 } }
    set neighbors6 { type ipv6_addr; elements = { 2001:db8:ffff:1::1 } }
    chain input {
        type filter hook input priority filter - 10; policy accept;
        tcp dport 179 ip saddr @neighbors accept
        tcp dport 179 ip6 saddr @neighbors6 accept
        tcp dport 179 drop
        tcp sport 179 ct state established accept
        tcp sport 179 drop
        # What claims to be ours, or to come from a neighbor, from elsewhere.
        udp dport { 3784, 4784 } ip saddr != @neighbors drop
    }
}
```

**Source addresses** (BCP 38, BCP 84: RFC 2827, RFC 3704, RFC 8704). Packets
from a customer's or your own hosts leave with their own addresses only. On a
router with one way in and out for each network the kernel can check it by
itself:

```sh
sysctl -w net.ipv4.conf.eth1.rp_filter=1    # strict: the edge towards hosts
```

Not on interfaces to transits, peers or customers with several links: with
more than one path the way back is often another one, and strict mode drops
good traffic. Name the prefixes there instead, which nftables does for both
families:

```
table inet antispoof {
    set customer { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }
    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "eth2" ip saddr != @customer drop
        # Loosely, for the rest: there is a route back through some interface.
        fib saddr oif missing drop
    }
}
```

With a default route or full tables the loose check finds a route for almost
everything; it is of use together with the discard routes of unused parts of
your prefixes, which `originate { PREFIX { discard yes; } }` installs.

**Privileges.** Run bgpfcd as a user of its own with
[`contrib/bgpfcd.service`](../contrib/bgpfcd.service), which also takes
everything else from it that it does not need. The HTTP API is on loopback
only; give it a `token-file`, and leave `writes no`.

## Sessions

- **TTL security** (`ttl-security 1`, RFC 5082, RFC 7454 §5.2): packets from
  further away than the neighbor are dropped by the kernel. Both ends need it.
- **Signed sessions** (`password-file`, RFC 2385; `tcp-ao`, RFC 5925; RFC 7454
  §5.1): where the session crosses something that others can put packets on,
  such as an exchange, or your own network between loopbacks.
- **`role`** (RFC 9234) on every external session: a route that a provider or a
  peer sent then never goes to another of them, even past a mistake in policy.

## Routes in

An import policy for a session that brings the Internet turns away, in any
order:

1. **Special-purpose prefixes** (§6.1.1): `prefix-list BOGONS`.
   `scripts/update-bogons.sh` renews it from IANA's registries, which change
   about once a year.
2. **The default route**, unless it is all you want (§6.1.5).
3. **Too-specific prefixes**: longer than /24 and /48 (§6.1.3).
4. **Your own prefixes** (§6.1.4), and those of exchange LANs you are on.
5. **Paths with private or reserved AS numbers** (§9): `match as-path
   "<private>|<reserved>"`. And `enforce-first-as yes` for every external
   neighbor but route servers: a path has to start with the neighbor's own AS
   (RFC 7454 §9), which bgpfcd, as BIRD, checks only if told to.
6. **RPKI-invalid routes**: `rpki { mode external; }` drops them by itself.

A customer is the other way round: list what it may announce, and its AS, and
reject the rest.

**`maximum-prefix`** (§8) on every external session: a little over what the
neighbor announces today, per family. Its default action, to end the session,
is what you want from a peer or customer; for a transit consider `action warn`,
since losing it is a worse accident than a larger table. Look at your numbers
once a quarter: for full tables they grow.

## Routes out

**Mark, then match.** Set a large community on import that says where a route
is from (RFC 8195), and let export policies match nothing but that. A new
prefix or neighbor then cannot leak through a list that somebody forgot to
change (RFC 7908). Take the marks off what comes from outside, which others
might set, and off what you send: `set large-community remove set MARKS`.

- To transits and peers: your own and your customers' routes, by name.
- To customers: everything, without invalid routes.
- Private AS numbers taken out: `set as-path remove-private all`.
- **Do not tell others the RPKI state** in a community (RFC 10102;
  [`docs/config.md`](config.md), "Policies").

## In operation

- **`bgpfcctl graceful-shutdown`** before maintenance (RFC 8326): neighbors move
  their traffic first. Honor theirs with `match community graceful-shutdown;
  set local-pref 0;`, as the examples do.
- **`convergence`** in a network with an IGP, so that no traffic comes before
  the routes do ([`docs/config.md`](config.md), "Convergence").
- **A blackhole community** for customers under attack, bound to their own
  prefixes ([`docs/config.md`](config.md), "Blackhole").
- **Memory for many neighbors**: `advertisement-interval 0;` on a neighbor sends
  it every change at once (RFC 4271 §9.2.1.1), so that nothing is kept for it of
  what waits and of what it was sent in the last interval. While whole
  tables come or change, that is a few hundred kilobytes for each neighbor, address family and
  RIB thread. The price is one UPDATE for each change of a route that
  flaps, so prefer it for neighbors inside your network, and for a route
  collector, that are to hear of everything soon. BIRD has no such interval.
- **Look at it from outside**: a BMP station or MRT files (`bmp-station`,
  `mrt`) show what your neighbors sent before a filter had it.
- **Alarms**: `bgpfcctl show status` has one line for each; a monitoring system
  reads the same from `GET /v1/status`.
