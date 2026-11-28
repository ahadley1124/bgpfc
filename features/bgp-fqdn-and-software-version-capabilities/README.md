# Hostname (FQDN) and software version capabilities

Two informational OPEN capabilities that help operators read
`show` output: the hostname capability (code 73) carries the sender's
host name and domain name, and the software version capability (code 75)
carries a free-text version string such as "FRRouting/10.4". Neither
changes routing. The software version draft requires the switch to be
off by default, because the string tells an attacker what to target.

## Standards

| Document | Title | Notes |
|---|---|---|
| draft-walton-bgp-hostname-capability | Hostname Capability for BGP | capability 73; BIRD cites revision -02; never an RFC |
| draft-ietf-idr-software-version | BGP Software Version Capability | capability 75; FRR's docs cite the earlier individual draft, draft-abraitis-bgp-version-capability-18 |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | hostname: `advertise hostname`, `require hostname` (domain not sent); no software version |
| FRR 10.9-dev | yes | `bgpd`; `capability fqdn` on by default; `capability software-version` off by default |
| GoBGP 4.11 | yes | FQDN always sent; software version with `send-software-version`, and always to internal peers |
| bgpfc | not planned | neither is sent; received ones are ignored as unknown capabilities |

## BIRD

`advertise hostname` (default off) sends capability 73 with the name from
the global `hostname` option (default `uname -n`); the domain field is
sent empty ("Domain, not implemented"). `require hostname` refuses a
neighbor that does not send it. A received hostname, with control
characters replaced, is shown in `show protocols all`. No code or
documentation for the software version capability was found.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration";
§ "Global options" `hostname`), `bird proto/bgp/packets.c` (case 73),
`bird proto/bgp/bgp.c`.

```bird
hostname "edge1.example.net";

protocol bgp peer1 {
	local as 64500;
	neighbor 198.51.100.2 as 64501;
	advertise hostname on;
	ipv4 { import all; export none; };
}
```

## FRR

`neighbor PEER capability fqdn` is on by default; `no neighbor PEER
capability fqdn` stops it for peers that object. `bgp default
show-hostname` and `show-nexthop-hostname` print peer names in `show`
output (on in the `datacenter` profile). `clear bgp PEER capabilities`
re-sends a changed FQDN without a reset (with the dynamic capability).
`neighbor PEER capability software-version [latest-encoding]` sends the
version string, capped in length (`BGP_MAX_SOFT_VERSION`); the default is
off, as the draft requires, but `bgp default
software-version-capability` turns it on for all neighbors and the
`datacenter` profile does so by default. `latest-encoding` drops the
inner length byte of older draft revisions; on receipt both encodings are
accepted. The received string appears in `show bgp summary`.
Sources: `frr doc/user/bgp.rst` ("Configuring Peers", "Capability
Negotiation", `bgp default ...`), `frr doc/user/basic.rst` (profile
table), `frr bgpd/bgp_open.c`.

```frr
router bgp 64500
 neighbor 198.51.100.2 remote-as 64501
 neighbor 198.51.100.2 capability software-version latest-encoding
 neighbor 203.0.113.9 remote-as 64502
 no neighbor 203.0.113.9 capability fqdn
```

## GoBGP

`capabilitiesFromConfig` always adds an FQDN capability with
`os.Hostname()` and an empty domain; there is no option to suppress it.
`send-software-version = true` (neighbor or peer group) adds
"GoBGP/<version>", and it is also added for every internal peer whatever
the setting. `gobgp neighbor ADDR` shows the peer's name, domain and
version.
Sources: `gobgp pkg/server/fsm.go` (`capabilitiesFromConfig`),
`gobgp docs/sources/configuration.md`, `gobgp cmd/gobgp/neighbor.go`.

```toml
[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.2"
    peer-as = 64501
    send-software-version = true
```

## bgpfc

`not planned`: neither draft is mentioned in AGENTS.md, README.md or
docs/bgp-rfcs.md. bgpfcd does not send either capability
(`crates/bgpfcd/src/wiring.rs`). Received ones are kept as
`Capability::Unknown` and ignored, as RFC 5492 §5 requires
(`crates/bgpfc-wire/src/capability.rs`), so they do not affect the
session.

## Differences that matter

- Hostname by default: FRR and GoBGP send it, BIRD and bgpfc do not.
  GoBGP has no way to turn it off.
- Software version by default: off in FRR (`traditional`) and BIRD (not
  implemented); GoBGP sends it to all iBGP peers unasked, against the
  draft's off-by-default rule.
- Only BIRD can refuse a session without a hostname (`require hostname`).
- BIRD sends no domain name; GoBGP sends an empty one.
