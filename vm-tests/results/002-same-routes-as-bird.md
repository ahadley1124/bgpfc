# 002: the same routes as BIRD, next hops too

**Yes.** With one file in BIRD's language `9700d6e` sends its neighbors what BIRD 2.20.1 sends, to the octet of every attribute, the
next hop among them, for all 1,371,482 networks and after each of five steps. One attribute of one network is the only difference.

The table and the machine are those of [the comparison with BIRD](2026-12-26-bird-3.4.1-against-0c565f9.md): 78 sessions, 4 receivers,
15,881,156 routes. One recorded run of each, not timed. Compared is what the receivers were told of each network: AS path, origin, next hop, MED,
the three kinds of communities, and every unknown attribute. The reference is BIRD 2.20.1 with the same file.

The steps: the load; the peer with the most best routes lost; that peer back; a reload with another import filter (`if bgp_path ~ [= * AS * =] then
reject; bgp_local_pref = 200; accept;` for every neighbor); a reload back to `import all`.

| After | Networks, IPv4 / IPv6 | bgpfcd, BIRD's file | bgpfcd, its own language | BIRD 3.4.1 |
|---|---|---|---|---|
| the load | 1,100,360 / 271,122 | 0 differ | next hop alone, all | 0 differ |
| the loss | 1,100,360 / 271,122 | 1: attribute 39 | next hop alone, all; 1 also attribute 39 | 0 differ |
| the return | 1,100,360 / 271,122 | 0 differ | next hop alone, all | 0 differ |
| the reload | 1,050,310 / 266,250 | 0 differ | next hop alone, all | 0 differ |
| the reload back | 1,100,360 / 271,122 | 0 differ | next hop alone, all | **294,865 / 26,452 differ** |

## By question

1. **One file for both:** `bird -f -c FILE -s SOCKET` took the file as it was, with no warning. All 15,881,156 routes were held, those with an empty path
   among them. This table has no route with AS 0 in its path. Both reloads answered `Reconfigured`, and no session was lost.
2. **bgpfcd's own language:** the next hop is all that differs, and it is what the earlier comparison met: bgpfcd names itself, BIRD passes on the
   router's address. [004](004-several-cores.md) also has the peers chosen, which are the same for every network (with `5ed4794`).
3. **The loss, the return and the reloads** are in the table.

**Every other difference, by kind and count:** attribute 39, Next Hop-Dependent Characteristics, on 1 IPv4 network after the loss, with either language. BIRD
passes it on; bgpfcd takes it off. With BIRD's file bgpfcd passes on the router's next hop, so the characteristics would still be about
that next hop: **please look whether taking it off is right in that case** (RFC 10093). In its own language it names itself, and there it has to go.

## BIRD 3.4.1 after the reload back

It ended with other routes than BIRD 2.20.1 and bgpfcd for 321,317 networks: another path, large communities and next hop, so another peer's route.
All neighbors had been asked for their routes again and had sent them, BIRD used no more processor time, and no UPDATE followed. The input was the
same as for the others. It was seen in one run and not looked into, so take it as an observation: it may be a fault of BIRD 3.4.1, or of
this test in a way that touches BIRD 3.4.1 alone. In 003, where BIRD 3.4.1 is reloaded as well, the routes will be looked at again.

## Beside the question

These were single runs with recording on, so they do not count as measurements: the reload took bgpfcd 44 s and 58 s with BIRD's file, BIRD 2.20.1 363 s for the first
one, and BIRD 3.4.1 252 s and 377 s. The peak of BIRD 3.4.1 was 4006 MB, reached at the first reload.
