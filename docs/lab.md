# The lab

How to run bgpfcd against real BGP speakers without going near a real
network: one command on one Linux host, or the same topology on virtual
machines.

> [!IMPORTANT]
> The lab is separate from every production network, AS17290 in particular.
> No production AS number, address, router or RPKI credential is used in it,
> peered with from it, or configured from it.

## Reserved numbers only

| | Used in the lab |
|---|---|
| AS numbers | 64512 to 65534 and 4200000000 to 4294967294 (private use, RFC 6996) |
| IPv4 | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 (RFC 1918); 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (documentation, RFC 5737) |
| IPv6 | fd00::/8 (RFC 4193) and 2001:db8::/32 (documentation, RFC 3849) |

A 32-bit private AS number is in use on purpose: it is what shows a mistake
with four-octet AS numbers or `AS_TRANS` (RFC 6793).

## One host

[`scripts/lab.sh`](../scripts/lab.sh) builds this in network namespaces,
which share nothing with the host's own network:

```text
  transit, FRR                 AS 64512       10.0.1.2 ----+
     192.0.2.0/24, 198.51.100.0/24                         |
                                                           |
  customer, BIRD               AS 4200000100  10.0.2.2 ----+---- bgpfcd, AS 4200000001
     192.0.2.0/24, 203.0.113.0/24, 2001:db8:c::/48         |     10.0.N.1, fd00:N::1
                                                           |
  internal, BIRD               AS 4200000001  10.0.3.2 ----+
     10.200.0.0/16                                         |
                                                           |
  rpki, StayRTR                               10.0.4.2 ----+
```

There are two external neighbors, an internal one, and a destination two
of them have, 192.0.2.0/24, so that there is a best route to choose. bgpfcd
installs its routes in the lab's kernel table.

```sh
sudo apt-get install bird2 frr stayrtr iproute2 tcpdump bgpdump pmacct
cargo build
sudo scripts/lab.sh up
sudo scripts/lab.sh status
sudo scripts/lab.sh ctl show routes 192.0.2.0/24
sudo ip netns exec lab-bgpfc ip route
sudo scripts/lab.sh down
```

Installing FRR and BIRD may start services of their own on the host; the
lab does not use them. The configurations and logs are in `/tmp/bgpfc-lab`.
`scripts/lab.sh vtysh "show bgp ipv4 unicast"` and `scripts/lab.sh birdc
customer show route all` give the other sides' view.

### Forcing a validation state

The cache serves the ROAs in `/tmp/bgpfc-lab/roas.txt`, and tells bgpfcd
within a second or two when they change (RFC 8210 §8.2). Each state of RFC
6811 §2 is one command away, with no UPDATE from anyone:

```sh
# The customer's 192.0.2.0/24 is Valid and transit's is Invalid. Swap them:
sudo scripts/lab.sh roa del 192.0.2.0/24 24 4200000100
sudo scripts/lab.sh roa add 192.0.2.0/24 24 64512
# 203.0.113.0/24 is NotFound until a ROA covers it:
sudo scripts/lab.sh roa add 203.0.113.0/24 24 64500
sudo scripts/lab.sh ctl show routes held
sudo scripts/lab.sh ctl show rpki transitions
```

To go through a relying party too, with a trust anchor, certificates and
signed ROAs of one's own, see `LocalRpki` in
[`interop/src/lib.rs`](../interop/src/lib.rs): it signs a repository with
`openssl` and serves it to Routinator with `rsync` on loopback. The tests in
`interop/tests/routinator.rs` run it, with no network.

## Virtual machines

The same lab with a kernel per router, for what namespaces share: the
kernel's version, its settings, and a crash.

1. Make five virtual machines with any current Linux distribution, named as
   in the figure, and four isolated virtual networks, one from the bgpfcd
   machine to each other one. The networks must have no uplink, no DHCP and
   no address on the host. Give the machines a management interface of
   their own only for installing packages, and take it away afterwards.
2. Give each interface the address of the figure: `.1` on the bgpfcd machine
   and `.2` on the other.
3. Run `sudo scripts/lab.sh up` once on any host. It writes the
   configurations, which name nothing but the addresses above, to
   `/tmp/bgpfc-lab`: `bgpfcd.conf`, `frr/bgpd.conf`, `customer.conf`,
   `internal.conf` and `vrps.json`. Copy each to its machine, then
   `sudo scripts/lab.sh down`.
4. Start the daemons with the commands of `up` in the script, without the
   `ip netns exec` in front. `bgpfcd` needs `CAP_NET_ADMIN` and
   `CAP_NET_BIND_SERVICE`, or root (README, "Run").
5. Check from the bgpfcd machine that nothing else is reachable: `ip route`
   lists the four networks and what bgpfcd installed, and no default route.

### One virtual machine over this host's files

To run the interoperability tests under another kernel, for instance on a
host without IPv6 or TCP-AO (a test that needs what the kernel lacks says
"skipped"), `virtme-ng` boots an installed kernel over the host's own
root file system. It works without hardware virtualization, more slowly:

```sh
sudo apt-get install virtme-ng qemu-system-x86 linux-image-generic   # with VRFs and MPLS
cargo test -p interop --no-run        # prints the paths of the test binaries
sudo vng --disable-kvm --disable-microvm --force-9p -r /boot/vmlinuz-VERSION-generic \
  --user root --cpus 4 --memory 4G --rwdir=/tmp --overlay-rwdir=/etc \
  --overlay-rwdir=/var --overlay-rwdir=/run \
  --exec 'ip link set lo up; TEST-BINARY --include-ignored --test-threads=1'
```

## Reading the packets

Most interoperability problems end with the octets on the wire.

```sh
sudo scripts/lab.sh capture /tmp/lab.pcap      # Ctrl-C ends it
tcpdump -nr /tmp/lab.pcap -vv 'tcp port 179'   # or Wireshark, filter "bgp"
```

The interoperability tests write a file for each lab they build when told
where, and keep the daemons' logs of a test that fails:

```sh
sudo -E env BGPFC_CAPTURE=/tmp "$(command -v cargo)" test -p interop -- --include-ignored
```

Three things to compare with the capture:

- bgpfcd's own view, `bgpfcctl show neighbor ADDR`, and its log at `level
  debug`. A malformed UPDATE is logged whole, in hexadecimal.
- The other side's, `show bgp neighbors` in FRR and `show protocols all` in
  BIRD, for the capabilities each took from the other's OPEN.
- `show bgp PREFIX` and `show route all`, for the attributes that arrived.

## Versions

The suites pass with the releases Ubuntu 24.04 packages: FRR 8.4.4, BIRD
2.14, GoBGP 3.23.0 and StayRTR, and with Routinator 0.15.3 from NLnet Labs.
Debian 12's are too old in two places: the `gobgp` command of 3.10 crashes at
BGP-LS routes, and `pmbmpd` 1.7.7 misreads what 1.7.8 reads. Flow
specifications need `nft` (package `nftables`), and SRv6 a kernel with it.

### Where they differ

What was found while testing against them, and what bgpfcd does:

- FRR compares `MULTI_EXIT_DISC` in the order routes arrived, and prefers
  the older of two external routes. RFC 4271 §9.1.2.2 c and f do neither, nor
  does bgpfcd. With `bgp deterministic-med` and `bgp bestpath
  compare-routerid` FRR chooses the same routes; so does BIRD with
  `deterministic med on`
  (`interop/tests/matrix.rs`, `the_best_routes_are_those_of_frr_and_bird`).
- BIRD made an OLD speaker (`enable as4 off`) still reads the four-octet AS
  number of its neighbor's OPEN, and refuses one its configuration cannot
  name. RFC 6793 §4.1 has an OLD speaker see `AS_TRANS` there. Configure the
  neighbor as `external` instead.
- FRR 8.4 takes a neighbor's BFD `AdminDown` for a failed path and ends the
  BGP session, which RFC 5882 §4.2 says not to do, and itself says `Down`
  when `no neighbor A bfd` is entered. BIRD says nothing when its BFD
  protocol is disabled, which looks like a failed path too.
- FRR may lose the last NOTIFICATION when the connection closes right behind
  it, so bgpfcd waits for a neighbor with graceful restart to close first
  (`Linger` in `crates/bgpfcd/src/peer.rs`).
