# Graceful BGP session shutdown (GRACEFUL_SHUTDOWN community)

Before taking a session or router down for maintenance, the operator
re-announces the affected routes tagged with the well-known GRACEFUL_SHUTDOWN
community (65535:0). Receivers lower those routes' LOCAL_PREF (to 0 in the
RFC's example), so traffic moves to alternative paths while the old ones are
still usable; when the session finally drops, nothing is lost. Inside the AS
the same is done by announcing LOCAL_PREF 0 to iBGP peers. It is distinct from
graceful *restart* (RFC 4724) and from the Administrative Shutdown
communication of RFC 9003.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8326 | Graceful BGP Session Shutdown | GRACEFUL_SHUTDOWN = 0xFFFF0000 (65535:0); receiver behaviour is local policy |
| RFC 6198 | Requirements for the Graceful Shutdown of BGP Sessions | informational background |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | partial | no built-in handling; filters do both sides |
| FRR 10.9-dev | yes | `bgpd`: `bgp graceful-shutdown`, `neighbor X graceful-shutdown`; receiver side automatic |
| GoBGP 4.11 | partial | knows the value as `planned-shut`; policy can tag and match, but cannot set LOCAL_PREF 0 |
| bgpfc | partial | receiving works through policy; no knob to tag own announcements (docs/bgp-rfcs.md) |

## BIRD

There is no GRACEFUL_SHUTDOWN constant or option in BIRD's code or manual
(`proto/bgp/bgp.h` defines only the RFC 1997 and LLGR communities). Both
halves are filter code: an import filter that lowers `bgp_local_pref` when
`(65535, 0)` is present, and, during maintenance, an export filter that adds
it. Changing the export filter and running `configure` (or `reload filters out
<name>`) re-announces the routes. Sources: `bird doc/bird.sgml` (§ "Data types":
`clist`; chapter "Remote control" › "Usage": `configure`, `reload filters`), `bird proto/bgp/bgp.h`.

```bird
filter peer_in {
	if (65535, 0) ~ bgp_community then bgp_local_pref = 0;
	accept;
}
filter peer_out_maintenance {
	bgp_community.add((65535, 0));
	accept;
}
```

## FRR

Receiver side is automatic: a route from an eBGP peer carrying
`graceful-shutdown` gets LOCAL_PREF 0 (`BGP_GSHUT_LOCAL_PREF`) in
`bgp_update`. Sender side: `bgp graceful-shutdown` (per instance, or global
in `config` mode; mutually exclusive) re-announces routes to eBGP peers with
the community and to iBGP peers with LOCAL_PREF 0; `neighbor X
graceful-shutdown` does the same for the routes from one neighbor. The
setting persists across restarts if saved. When aggregating outside a
shutdown, the community is removed from the aggregate. Sources:
`frr doc/user/bgp.rst` (`bgp graceful-shutdown`, `neighbor ...
graceful-shutdown`, § "Communities Attribute"), `frr bgpd/bgp_route.c`,
`frr bgpd/bgp_attr.c`.

```frr
router bgp 64500
 bgp graceful-shutdown
 neighbor 192.0.2.2 remote-as 65010
!
! or, for one neighbor only:
router bgp 64500
 neighbor 198.51.100.2 graceful-shutdown
```

## GoBGP

GoBGP names 0xFFFF0000 `planned-shut` (`WellKnownCommunityNameMap`) and has no
code that acts on it. Tagging is an export policy with `set-community`
`add`, applied at run time with `gobgp neighbor <addr> policy export add`.
On the receiving side a policy can match the community, but `set-local-pref
= 0` does nothing: `NewLocalPrefAction` treats 0 as "no action", so the
lowest settable value is 1. Sources: `gobgp pkg/packet/bgp/bgp.go`,
`gobgp internal/pkg/table/policy.go` (`NewLocalPrefAction`, `ParseCommunity`),
`gobgp docs/sources/cli-command-syntax.md`.

```toml
[[defined-sets.bgp-defined-sets.community-sets]]
  community-set-name = "gshut"
  community-list = ["65535:0"]

[[policy-definitions]]
  name = "gshut-in"
  [[policy-definitions.statements]]
    [policy-definitions.statements.conditions.bgp-conditions.match-community-set]
      community-set = "gshut"
    [policy-definitions.statements.actions.bgp-actions]
      set-local-pref = 1
```

## bgpfc

Partial (docs/bgp-rfcs.md, RFC 8326 `partial`): receiving works through
import policy, `match community 65535:0; set local-pref 0;`
(docs/config.md, "Policies"). There is no command to tag our own
announcements before a shutdown (§4.3, SHOULD); an operator can add the
community in an export policy and reload (`bgpfcctl reload`), which applies
policy-only changes without resetting sessions (AGENTS.md §3, "Config").
No COMPLIANCE.md rows.

```
policy PEER-IN {
    term gshut { match community 65535:0; set local-pref 0; action next; }
    term rest  { action accept; }
}
```

## Differences that matter

- Only FRR acts on the community without configuration, and only for routes
  from eBGP peers.
- FRR's `bgp graceful-shutdown` also sends LOCAL_PREF 0 to iBGP peers; the
  others need an iBGP export policy for that.
- GoBGP cannot set LOCAL_PREF to 0 by policy; use 1.
- BIRD, GoBGP and bgpfc start a shutdown by changing export policy and
  reloading; FRR has a single command.
