# 002: the same routes as BIRD, next hops too

**Commit:** `9700d6e` (how to get it: 001).

**Compare with:** BIRD 2.20.1 and BIRD 3.4.1, on the table that is on that machine. Totals only in the
results.

1. Give both programs **the same file in BIRD's language**: `bgpfcd -c bird.conf` reads it
   (`docs/bird.md`). Every neighbor that only receives gets every route; compare for each network the
   AS path, next hop, communities, MED and origin sent. Expected: no difference but for routes with AS 0
   in their path, which RFC 7607 §2 has treated as withdrawn. Routes with an empty path are taken
   now, as BIRD's default is `enforce first as off`.
2. The same with bgpfcd's own language. There **every next hop differs** where the neighbors share one
   link: bgpfcd names itself, and BIRD passes on the address of the router on that link. RFC 4271
   §5.1.3 2) allows both. Please confirm that this is what the earlier comparison met, and that all
   else is the same.
3. Then take the neighbor with the most best routes away and bring it back, reload with another
   import filter and back, and compare once more.

Please list every other difference by kind and count, with no route in it.
