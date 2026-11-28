# Default eBGP policy (RFC 8212)

RFC 8212 changes the default for external sessions: a speaker must not
accept routes from, or advertise routes to, an eBGP neighbor unless an
import or export policy has been explicitly configured for it. Before it,
most implementations accepted and re-advertised everything by default, and a
forgotten filter turned an edge router into a route leak. iBGP sessions keep
the old default.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8212 | Default External BGP (EBGP) Route Propagation Behavior without Policies | updates RFC 4271 |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | config error if an eBGP channel has no `import` or `export` |
| FRR 10.9-dev | yes | `bgpd`: `bgp ebgp-requires-policy`, on by default (off in the datacenter profile) |
| GoBGP 4.11 | no | `default-import-policy` / `default-export-policy` default to `accept-route` |
| bgpfc | done | every neighbor must name an import and an export policy; AGENTS.md §9 still lists RFC 8212 as out of scope (see below) |

## BIRD

For BGP channels the `import`/`export` filters start undefined. On an
internal (or intra-confederation) session BIRD fills in `import all` and
`export none`; on an external one it refuses the configuration with "EBGP
requires explicit import policy" / "... export policy" (`proto/bgp/bgp.c`).
`import all` / `export all` are allowed, so the RFC is met by the operator
writing a policy, not by a filter of BIRD's choosing. Sources:
`bird doc/bird.sgml` (§ "BGP" › "Channel configuration": "Due to RFC 8212";
§ "Protocol options": `import`, `export` defaults), `bird proto/bgp/bgp.c`.

```bird
protocol bgp upstream {
	local 192.0.2.1 as 64500;
	neighbor 192.0.2.2 as 65010;
	ipv4 {
		import filter upstream_in;	# required on eBGP
		export filter upstream_out;	# required on eBGP
	};
}
```

## FRR

`bgp ebgp-requires-policy` (per `router bgp`) is enabled in the traditional
profile and disabled in the datacenter profile. Without an inbound filter no
routes are accepted, without an outbound one none are announced, and `show
bgp summary` marks the neighbor "(Policy)". Changing the option needs a
session clear. Sources: `frr doc/user/bgp.rst` (§ "Require policy on EBGP").

```frr
router bgp 64500
 bgp ebgp-requires-policy
 neighbor 192.0.2.2 remote-as 65010
 !
 address-family ipv4 unicast
  neighbor 192.0.2.2 route-map UPSTREAM-IN in
  neighbor 192.0.2.2 route-map UPSTREAM-OUT out
 exit-address-family
```

## GoBGP

Not implemented: there is no reference to RFC 8212 in docs or code, and the
global `default-import-policy` and `default-export-policy` default to
`accept-route`. An operator gets the RFC behaviour by setting both defaults
to `reject-route`, globally or per neighbor / peer group. Sources:
`gobgp docs/sources/policy.md` (§ 4.1, § 4.3).

```toml
[global.apply-policy.config]
  default-import-policy = "reject-route"
  default-export-policy = "reject-route"
```

## bgpfc

Done by design, for internal and external neighbors alike: `import` and
`export` are required in every `neighbor` block (docs/config.md, grammar;
`crates/bgpfc-config/src/lower.rs` reports "neighbor X has no `import`"),
must name a defined policy (`crates/bgpfc-config/src/validate.rs`), and a
policy in which no term decides rejects the route (docs/config.md,
"Policies"; `crates/bgpfc-policy/src/lib.rs`). There is no RFC 8212 row in
COMPLIANCE.md, and AGENTS.md §9 and README.md "Later" still name RFC 8212 as
future work; docs/bgp-rfcs.md marks it `done` and notes the mismatch.

```
policy UPSTREAM-IN  { term ok { match prefix-list CUSTOMERS; action accept; } }
policy UPSTREAM-OUT { term ok { match prefix-list OURS; action accept; } }
neighbor 192.0.2.2 { remote-as 65010; import UPSTREAM-IN; export UPSTREAM-OUT; }
```

## Differences that matter

- BIRD rejects the configuration; FRR accepts it and silently filters
  everything (visible as "(Policy)" in `show bgp summary`); GoBGP accepts
  and propagates everything.
- FRR's default depends on the profile (`frr defaults datacenter` turns it
  off).
- bgpfc applies the rule to iBGP too; BIRD gives iBGP `import all` /
  `export none`, FRR and GoBGP leave iBGP alone.
