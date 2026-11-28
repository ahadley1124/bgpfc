# ASPA AS_PATH verification

Autonomous System Provider Authorization (ASPA) objects let an AS publish,
in the RPKI, the set of ASes that are its transit providers. A router that
has these records can check that every hop of a received AS_PATH is a
plausible customer-to-provider or provider-to-customer step, which catches
route leaks and many forged paths that origin validation alone cannot see.
The check has two variants: "upstream" for routes from customers and
lateral peers (the whole path must climb), and "downstream" for routes from
providers (the path may climb and then descend once).

## Standards

| Document | Title | Notes |
|---|---|---|
| draft-ietf-sidrops-aspa-verification | BGP AS_PATH Verification Based on ASPA Objects | the algorithms; BIRD cites revision -16 in `nest/rt-table.c` |
| draft-ietf-sidrops-aspa-profile | A Profile for Autonomous System Provider Authorization | the signed object; consumed by the cache, not the router |
| draft-ietf-sidrops-8210bis | The RPKI to Router Protocol, Version 2 | the ASPA PDU that carries the records to the router |
| RFC 9234 | Route Leak Prevention and Detection Using Roles in UPDATE and OPEN Messages | BGP roles; FRR deliberately keeps the two independent |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | ASPA tables, filled by `protocol rpki` (RTR v2) or `static`; `aspa_check_upstream()` / `aspa_check_downstream()` in filters |
| FRR 10.9-dev | yes | `bgpd -M rpki` with an ASPA-capable librtr; `match aspa upstream|downstream valid|invalid|unknown` |
| GoBGP 4.11 | no | no ASPA PDU, table or policy condition in code or docs |
| bgpfc | out of scope | AGENTS.md §9: ASPA planned for v1.1.0; only the `AspaState::Disabled` placeholder exists |

## BIRD

An `aspa table` holds records (customer AS, list of providers). `protocol
rpki` fills it through an `aspa { table ...; }` channel when the session
runs RTR version 2; `static` can define records by hand (`route aspa 65001
providers 64500, 64501;`, or `route aspa 65001 transit;` for an AS without
providers). Filters call `aspa_check_upstream(table)` or
`aspa_check_downstream(table)`, or `aspa_check(table, path, is_upstream)`,
and get `ASPA_UNKNOWN`, `ASPA_INVALID` or `ASPA_VALID`. The local AS is not
part of the checked path; an empty path or one with confederation segments
is `ASPA_INVALID`. `rpki reload` re-runs the affected routes when the ASPA
table changes, as for ROAs. The direction is chosen in the filter, not
from BGP roles. Sources: `bird doc/bird.sgml` (§ "Routes and network types"
› "Autonomous System Provider Authorization routes", § "Filters" ›
"Operators", § "RPKI", § "Static" › "Autonomous System Provider
Authorization"), `bird nest/rt-table.c`, `bird proto/rpki/packets.c`.

```bird
aspa table at;
roa6 table r6;

protocol rpki validator {
	roa6 { table r6; };
	aspa { table at; };
	remote 192.0.2.10 port 3323;
}

filter from_customer {
	if aspa_check_upstream(at) = ASPA_INVALID then reject "ASPA invalid";
	if roa_check(r6) = ROA_INVALID then reject "ROA invalid";
	accept;
}

filter from_transit {
	if aspa_check_downstream(at) = ASPA_INVALID then bgp_local_pref = 50;
	accept;
}
```

## FRR

ASPA records arrive on the same RTR sessions as ROAs (RTR version 2, no
extra configuration) and are present only if FRR was built against a librtr
with ASPA support; otherwise `match aspa` parses but never matches. The
route-map names the direction: `match aspa upstream|downstream
valid|invalid|unknown`. FRR deliberately does not derive the direction from
`neighbor PEER local-role`, so ASPA can be used without RFC 9234 roles. As
with ROAs, re-evaluation after a cache update replays the Adj-RIB-In and so
needs `soft-reconfiguration inbound`. `show rpki aspa [ASN]` lists records,
`show bgp ... aspa upstream|downstream STATE` filters paths, and the
per-prefix view shows both verdicts. Sources: `frr doc/user/rpki.rst`
(§ "ASPA AS_PATH Verification"), `frr bgpd/bgp_rpki.c`.

```frr
rpki
 rpki cache tcp 192.0.2.10 3323 preference 1
exit
!
router bgp 65000
 neighbor 192.0.2.1 remote-as 65002
 neighbor 203.0.113.1 remote-as 64511
 address-family ipv4 unicast
  neighbor 192.0.2.1 soft-reconfiguration inbound
  neighbor 192.0.2.1 route-map FROM-CUSTOMER in
  neighbor 203.0.113.1 soft-reconfiguration inbound
  neighbor 203.0.113.1 route-map FROM-TRANSIT in
 exit-address-family
!
route-map FROM-CUSTOMER deny 10
 match aspa upstream invalid
!
route-map FROM-CUSTOMER permit 20
!
route-map FROM-TRANSIT permit 10
 match aspa downstream invalid
 set local-preference 50
!
route-map FROM-TRANSIT permit 20
```

## GoBGP

Not supported. The RTR client speaks version 0 only (`pkg/packet/rtr`), and
neither `pkg/` nor `proto/api/` nor `docs/sources/` has ASPA records,
tables or policy conditions.

## bgpfc

Out of scope until the maintainer says otherwise: AGENTS.md §9 lists ASPA as
"planned for v1.1.0". Step 11 added an `AspaState` beside `RovState` on
every route as the one allowed placeholder; its only value is `disabled`
(`crates/bgpfc-rpki/src/state.rs`). `bgpfc-rtr` speaks RTR versions 0 and 1
and has no ASPA PDU, so no records reach the daemon.

## Differences that matter

- Direction: both BIRD and FRR make the operator choose upstream or
  downstream per filter or route-map; neither ties it to BGP roles.
- Unknown records: FRR silently never matches `match aspa` on a build
  without ASPA-capable librtr; BIRD's support is built in.
- Static records: BIRD can define ASPA records locally (`static`), useful
  for testing or for private relationships; FRR takes them only from caches.
- Re-evaluation: BIRD reloads affected routes automatically (with `import
  table` for BGP); FRR only for peers with `soft-reconfiguration inbound`.
- The algorithm is still a draft; both implementations follow a specific
  revision, so verdicts may change between releases.
