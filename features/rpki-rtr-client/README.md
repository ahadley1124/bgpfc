# RPKI-to-Router (RTR) client

RTR is the protocol a router uses to fetch validated RPKI data (VRPs, and in
newer versions router keys and ASPA records) from a relying-party cache such
as Routinator, rpki-client + StayRTR, or FORT. The router keeps a session
per cache, applies incremental updates by serial number, and must keep, poll
and expire the data on timers the cache suggests. Operators run several
caches and rank them so a router keeps validating when one goes away.

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 8210 | The RPKI to Router Protocol, Version 1 | PDUs (§5), timers (§6), version negotiation (§7), sequences (§8), transports (§9), multiple caches (§10) |
| RFC 6810 | The RPKI to Router Protocol (version 0) | still spoken by old caches; BIRD's code cites it as its base |
| draft-ietf-sidrops-8210bis | The RPKI to Router Protocol, Version 2 | adds the ASPA PDU; not cited by name in any of the three projects, but BIRD (`max version` 2) and FRR ("RTR protocol version 2") speak it |
| RFC 1982 | Serial Number Arithmetic | serial comparisons |
| RFC 5925 | The TCP Authentication Option | a SHOULD-level protected transport in RFC 8210 §9; none of the three implements it for RTR |
| RFC 2385 | Protection of BGP Sessions via the TCP MD5 Signature Option | BIRD offers it for RTR |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `protocol rpki`; versions 0–2; TCP, TCP-MD5, SSH; one cache per protocol instance |
| FRR 10.9-dev | yes | `bgpd -M rpki` over rtrlib; TCP and SSH; several caches with `preference` |
| GoBGP 4.11 | partial | version 0 only, plain TCP, no periodic polling; all servers' VRPs merged |
| bgpfc | partial | `bgpfc-rtr`: version 1 with fallback to 0, plain TCP, ranked failover; one MUST row partial; protected transports out of scope (AGENTS.md §9) |

## BIRD

Each `protocol rpki` talks to exactly one cache (`remote`) and fills the
`roa4`, `roa6` and `aspa` tables its channels name. For several caches,
configure several `rpki` protocols; there is no preference or failover
between them, their data simply lands in the tables. Version negotiation
starts at `max version` (default 2) and may downgrade to `min version`
(default 0). Timers default to refresh 3600 s, retry 600 s, expire 7200 s;
`keep` stops the cache's End of Data from overriding them. Transports:
`transport tcp` (default; `authentication md5` adds TCP-MD5) and
`transport ssh` (key file, known-hosts file, user). `ignore max length`
treats every ROA as max length 32/128. Changing only timers reconfigures
without restart. Sources: `bird doc/bird.sgml` (§ "RPKI"),
`bird proto/rpki/rpki.c`, `bird proto/rpki/packets.c`,
`bird proto/rpki/ssh_transport.c`.

```bird
roa4 table r4;
roa6 table r6;
aspa table at;

protocol rpki cache1 {
	roa4 { table r4; };
	roa6 { table r6; };
	aspa { table at; };
	remote 192.0.2.10 port 3323;
	retry keep 90;
	refresh keep 900;
	expire keep 7200;
}

protocol rpki cache2 {
	roa4 { table r4; };
	roa6 { table r6; };
	aspa { table at; };
	remote 192.0.2.11 port 22;
	transport ssh {
		bird private key "/etc/bird/rtr_id_ed25519";
		remote public key "/etc/bird/rtr_known_hosts";
		user "rtr";
	};
}
```

## FRR

The `rpki` module of `bgpd` (`-M rpki`) wraps rtrlib's manager. Each VRF
has its own `rpki` context with a list of caches: `rpki cache tcp HOST PORT
[source A.B.C.D] preference (1-255)` and `rpki cache ssh HOST PORT USER
PRIVKEY [KNOWN_HOSTS] [source A.B.C.D] preference (1-255)`. rtrlib groups
caches by preference and fails over between groups. Timers: `rpki
polling_period` (default 300 s), `rpki retry_interval` (600 s), `rpki
expire_interval` (7200 s). The protocol version is left to rtrlib; ASPA
needs a librtr built with ASPA support and RTR version 2. If no cache
answers, routes are processed without validation; `neighbor PEER rpki
strict` instead keeps that BGP session down until a cache is connected.
`rpki start|stop|reset` control the sessions; `show rpki cache-connection`
and `show rpki cache-server` show their state. Sources:
`frr doc/user/rpki.rst`, `frr bgpd/bgp_rpki.c`, `frr bgpd/bgp_vty.c`.

```frr
rpki
 rpki polling_period 300
 rpki retry_interval 600
 rpki expire_interval 7200
 rpki cache tcp 192.0.2.10 3323 preference 1
 rpki cache ssh 192.0.2.11 22 rtr /etc/frr/rtr_id_ed25519 /etc/frr/rtr_known_hosts preference 2
exit
!
router bgp 65000
 neighbor 203.0.113.1 remote-as 64511
 neighbor 203.0.113.1 rpki strict
```

## GoBGP

`pkg/server/rpki.go` and `pkg/packet/rtr` implement a minimal client. Every
`[[rpki-servers]]` entry gets its own TCP session; their VRPs go into one ROA
table, tagged by source, so validation uses the union of all caches. The
client sends version 0 PDUs only (the `Version` field is never set) and
understands no Router Key or ASPA PDU. It sends a Reset Query on connect
and a Serial Query only when a Serial Notify arrives: there is no periodic
polling. On disconnect it retries every 30 s and keeps the stale ROAs for
`record-lifetime` (default 3600 s). The `refresh-time`, `hold-time` and
`preference` keys exist in `bgp_configs.go` but the client never reads them.
Runtime control: `gobgp rpki server ADDR reset|softreset|enable|disable`,
`gobgp rpki server`, `gobgp rpki table`. Sources: `gobgp docs/sources/rpki.md`,
`gobgp pkg/server/rpki.go`, `gobgp pkg/packet/rtr/rtr.go`,
`gobgp pkg/config/oc/bgp_configs.go`.

```toml
[[rpki-servers]]
  [rpki-servers.config]
    address = "192.0.2.10"
    port = 3323
    record-lifetime = 7200

[[rpki-servers]]
  [rpki-servers.config]
    address = "192.0.2.11"
    port = 3323
```

## bgpfc

`partial`. `bgpfc-rtr` implements RFC 8210 version 1 and falls back to RFC
6810 (version 0) per §7; `version 0` in the block starts there. Every MUST
row of COMPLIANCE.md "RFC 8210 / 6810" is `done` except §5.1 (flush on a
Session ID mismatch), which is `partial`: done where bgpfcd detects the
mismatch. `cache HOST port N preference N` lists caches; one is used at a
time, lowest preference first, and a more preferred one is retried every
Retry Interval (§4, §10). Data is replaced whole per cache and kept across
failover until another cache sends a full set; it never outlives the
Expire Interval, capped by `max-expire`. Reconnects use a jittered back-off
(`backoff MIN MAX`), which COMPLIANCE.md records as a deviation from the §6
Retry Interval. TCP keep-alive is on for every connection (`tcp-keepalive`,
§9), local bounds are `max-vrps`, `reply-timeout`, `response-timeout` and
`connect-timeout`. Router Key PDUs are decoded and dropped (BGPsec is out of
scope). Transport is plain TCP only: SSH, TLS, TCP-MD5, TCP-AO and IPsec are
out of scope (AGENTS.md §4 "RTR transport", §9), and `docs/config.md` tells
operators to keep the cache on loopback or a trusted network. Version 2
(ASPA) is not implemented. `mode sidecar` runs Routinator and points the
client at it on loopback. `bgpfcctl show rpki` shows the session.

```
rpki {
    mode external;
    version 1;
    cache 127.0.0.1 port 3323 preference 0;
    cache 192.0.2.11 port 3323 preference 10;
    backoff 1 600;
    max-expire 7200;
    tcp-keepalive idle 60 interval 10 count 6;
}
```

## Differences that matter

- Several caches: FRR and bgpfc rank them and use the best one that works;
  BIRD needs one protocol per cache and merges them; GoBGP merges all of
  them and ignores `preference`.
- Polling: BIRD, FRR and bgpfc poll on the Refresh Interval; GoBGP only
  reacts to Serial Notify, so a lost notify leaves it stale until the
  session drops.
- Versions: BIRD 0–2, FRR whatever its rtrlib speaks (2 with ASPA), bgpfc 0–1,
  GoBGP 0 only. A cache that refuses version 0 will not serve GoBGP.
- Transports: only BIRD (SSH, TCP-MD5) and FRR (SSH) offer a protected
  transport. None implements TCP-AO or TLS for RTR.
- Default refresh: FRR polls every 300 s, BIRD 3600 s unless the cache says
  otherwise, bgpfc follows the cache's End of Data (3600 s in version 0).
