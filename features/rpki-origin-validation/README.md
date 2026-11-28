# RPKI route origin validation

Route origin validation (ROV) checks the origin AS of a BGP route against
Validated ROA Payloads (VRPs): (prefix, max length, AS) triples a relying
party extracted from signed ROAs. Each route ends up Valid, Invalid or
NotFound, and policy then drops Invalid routes or ranks routes by state. It
stops most accidental origin hijacks and mis-originated more-specifics; it
does not check the rest of the AS_PATH (see `aspa-path-verification`). How
the VRPs reach the router is `rpki-rtr-client`.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 6811 | BGP Prefix Origin Validation | the algorithm (§2), policy on the state (§3), re-validation when VRPs change (§4) |
| RFC 6483 | Validation of Route Origination Using the Resource Certificate PKI and ROAs | outcome table, AS 0 ROAs (§4) |
| RFC 8481 | Clarifications to BGP Origin Validation Based on RPKI | validate every route whatever its source (§4); no policy on the state without operator configuration (§5) |
| RFC 9319 | The Use of maxLength in the RPKI | a route longer than maxLength is Invalid where the VRP covers it |
| RFC 8097 | BGP Prefix Origin Validation State Extended Community | carry the state to IBGP peers; FRR only |
| RFC 9324 | Policy Based on the RPKI without Route Refresh | keep Adj-RIB-In so a VRP change can be applied locally |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `roa_check()` in filters over ROA tables; `rpki reload` re-runs affected routes |
| FRR 10.9-dev | yes | `bgpd -M rpki` (rtrlib); `match rpki` in route-maps; re-validation needs `soft-reconfiguration inbound` |
| GoBGP 4.11 | yes | `rpki-validation-result` policy condition; no automatic re-run of policy on VRP change |
| bgpfc | done | COMPLIANCE.md "RFC 6811 / 8481 / 6483 / 9319"; `bgpfc-rpki`, `bgpfc-rib`; two rows deviate by design |

## BIRD

ROV is a filter operation, not a property of the route. An `rpki` protocol
(or `static` routes of type `roa4`/`roa6`) fills a ROA table; import or
export filters call `roa_check(table)`, which returns `ROA_UNKNOWN`,
`ROA_INVALID` or `ROA_VALID` for `net` and `bgp_path.last`, or
`roa_check(table, prefix, asn)` for an explicit pair. Nothing happens until a
filter uses the result, so there is no built-in "drop invalid" switch. The
channel option `rpki reload` (default on) re-runs import or export filters
for the prefixes a ROA change affects, after a settle time; for BGP this
needs `import table` (or `export table` for export filters), otherwise
`reload filters in NAME` re-validates by hand. Sources:
`bird doc/bird.sgml` (§ "RPKI", § "Filters" › "Operators", § "Channel options" › `rpki reload`),
`bird nest/rt-table.c`.

```bird
roa4 table r4;
roa6 table r6;

protocol rpki validator {
	roa4 { table r4; };
	roa6 { table r6; };
	remote 192.0.2.10 port 3323;
}

filter peer_in_v4 {
	if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject;
	if roa_check(r4, net, bgp_path.last) = ROA_UNKNOWN then bgp_local_pref = 90;
	accept;
}

protocol bgp transit {
	local as 65000;
	neighbor 203.0.113.1 as 64511;
	ipv4 { import table on; import filter peer_in_v4; export none; };
}
```

## FRR

`bgpd` must be started with `-M rpki` and the `frr-rpki-rtrlib` package.
Enabling RPKI does not change best-path selection: Invalid routes stay
candidates until a route-map acts on them. `match rpki valid|invalid|notfound`
matches the state; `match rpki-extcommunity` matches the RFC 8097 extended
community, which `neighbor PEER send-community extended rpki` sends to IBGP
and EBGP-OAD peers. When the cache changes, `bgp_rpki.c` replays the
affected prefixes from the Adj-RIB-In, so a peer needs `soft-reconfiguration
inbound` for VRP changes to move its routes. `show bgp ... rpki
<valid|invalid|notfound>` and `show rpki prefix` inspect the result. The
user guide's example still shows `rpki timeout`, which `bgp_rpki.c` no
longer defines. Sources: `frr doc/user/rpki.rst`, `frr bgpd/bgp_rpki.c`,
`frr bgpd/bgp_route.c`.

```frr
rpki
 rpki cache tcp 192.0.2.10 3323 preference 1
exit
!
router bgp 65000
 neighbor 203.0.113.1 remote-as 64511
 address-family ipv4 unicast
  neighbor 203.0.113.1 soft-reconfiguration inbound
  neighbor 203.0.113.1 route-map RPKI-IN in
 exit-address-family
!
route-map RPKI-IN deny 10
 match rpki invalid
!
route-map RPKI-IN permit 20
 match rpki notfound
 set local-preference 90
!
route-map RPKI-IN permit 30
```

## GoBGP

The ROA table (`internal/pkg/table/roa.go`) holds the VRPs of every
configured RPKI server. Validation is computed when needed: the policy
condition `rpki-validation-result = "valid" | "invalid" | "not-found"` calls
`ROATable.Validate` while the policy runs, and `gobgp neighbor ADDR adj-in`
marks each path `V`, `I` or `N` at display time. A path outside IPv4/IPv6
unicast is never validated and matches no RPKI condition. A VRP change does
not re-run policy by itself; `gobgp neighbor ADDR softresetin` re-applies
import policy to the stored Adj-RIB-In. The RFC 8097 extended community is
stripped from routes received over EBGP (`table_manager.go`). `gobgp neighbor
ADDR adj-in PREFIX validation` explains a verdict (matched VRPs, VRPs that
fail on AS or length). Sources: `gobgp docs/sources/rpki.md`,
`gobgp internal/pkg/table/policy.go`, `gobgp pkg/server/server.go`.

```toml
[[rpki-servers]]
  [rpki-servers.config]
    address = "192.0.2.10"
    port = 3323

[[policy-definitions]]
  name = "RPKI-IN"
  [[policy-definitions.statements]]
    name = "drop-invalid"
    [policy-definitions.statements.conditions.bgp-conditions]
      rpki-validation-result = "invalid"
    [policy-definitions.statements.actions]
      route-disposition = "reject-route"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "203.0.113.1"
    peer-as = 64511
  [neighbors.apply-policy.config]
    import-policy-list = ["RPKI-IN"]
```

## bgpfc

`done` for RFC 6811: every MUST row of COMPLIANCE.md "RFC 6811 / 8481 / 6483
/ 9319" is `done`. The state is a property of each route in the
Adj-RIB-In (`bgpfc-rpki` `RovState`, kept beside the interned attributes).
The `rpki` block's `enforcement` acts on it: `drop-invalid` (the default)
holds Invalid routes out of selection, the FIB and export, and releases them
without an UPDATE when they stop being Invalid; `prefer-valid` ranks Valid >
NotFound > Invalid before LOCAL_PREF; `off` leaves it to policy. Import
policy can `match rpki valid|invalid|not-found|disabled` and `set rpki`
(RFC 6811 §3). A VRP delta re-validates only the prefixes it affects
(`bgpfc-rpki` `AffectedPrefixes`, §4), without route refresh, since the RIB
keeps the routes. `bgpfcctl show rpki validate PREFIX ASN` and `show rpki
transitions` explain and log changes (`docs/control.md`, "Validation
state"). Two rows deviate on purpose: a route not validated reads `disabled`
rather than NotFound (RFC 6811 §2 SHOULD, issue #52), and turning validation
on applies `drop-invalid` unless `enforcement` says otherwise (RFC 8481 §5,
issue #61). RFC 8097 is `later` in `docs/bgp-rfcs.md`. Config:
`docs/config.md`, "RPKI".

```
rpki {
    mode external;
    enforcement off;            # leave the state to policy
    cache 127.0.0.1 port 3323;
}

policy TRANSIT-IN {
    term invalid  { match rpki invalid; action reject; }
    term notfound { match rpki not-found; set local-pref 90; action accept; }
    term rest     { set local-pref 100; action accept; }
}
```

## Differences that matter

- Default action on Invalid: BIRD, FRR and GoBGP do nothing until a
  filter/route-map/policy uses the state (RFC 8481 §5). bgpfc drops Invalid
  routes as soon as `mode external` or `mode sidecar` is set, unless
  `enforcement off` or `prefer-valid` is written.
- Re-validation on VRP change: BIRD does it automatically (`rpki reload`,
  but BGP needs `import table`); FRR only for peers with
  `soft-reconfiguration inbound`; GoBGP not at all without `softresetin`;
  bgpfc always, from the routes it keeps, for the affected prefixes only.
- State as a route property: FRR, GoBGP and bgpfc show it per path; in BIRD
  it exists only as the return value of `roa_check()` unless a filter stores
  it in a custom attribute.
- RFC 8097 extended community: FRR can send and match it; GoBGP strips it
  from EBGP; BIRD and bgpfc have no special handling.
- Origin AS of an AS_SET-terminated path: bgpfc treats it as NONE (Invalid
  where covered, RFC 6483 §2), and no VRP for AS 0 ever matches (RFC 6811
  §2). BIRD's `bgp_path.last` returns 0 for such a path, and
  `net_roa_check()` in `nest/rt-table.c` compares AS numbers without
  special-casing 0, so by the code an AS 0 VRP covering that prefix would
  make the route `ROA_VALID` (not documented; read from source only).
