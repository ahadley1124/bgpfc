# Five public tables with filters and RPKI: bgpfc de88fc0 and BIRD 2.20.1 (2026-12-26)

Middle of three rounds, with the smallest and largest. **No failures:** no session was lost, every
event came to its end, and **no route was wrong**: after every event of every round what the receivers
had was the same, with all attributes, as with BIRD 2.20.1 for the same input.

| | | bgpfc de88fc0 | BIRD 2.20.1 |
|---|---|---|---|
| A | Load everything | 47.0 s (45.8 to 47.1) | 72.4 s (70.5 to 73.1) |
| B | One full table, the others there | 6.4 s (6.3 to 6.5) | 10.9 s (10.5 to 11.2) |
| C | The largest feed is lost | 1.5 s (1.4 to 1.5) | 6.1 s (5.3 to 6.4) |
| D | That feed comes back | 9.6 s (9.3 to 10.1) | 16.3 s (16.0 to 17.9) |
| E | The three largest feeds are lost at once | 9.4 s (9.2 to 9.9) | 31.6 s (29.6 to 32.8) |
| F | All filters are reloaded | 34.9 s (34.6 to 35.4) | 118.4 s (114.0 to 119.6) |
| M | Memory with everything | 477 MB (474 to 478) | 2151 MB (2149 to 2151) |
| M | Memory with the five IPv4 feeds alone | 375 MB (373 to 375) | 1665 MB (1663 to 1666) |
| H | Print all best IPv4 routes | 0.92 s (0.89 to 0.94) | 2.82 s (2.64 to 2.89) |
| H | Number of routes | 2.9 ms (2.9 to 3.2) | 925 ms (882 to 1152) |
| H | **One network with all its routes** | **13.6 ms (13.5 to 13.8)** | **3.1 ms (3.1 to 3.3)** |
| H | One neighbor | 2.9 ms (2.7 to 3.1) | 3.0 ms (2.9 to 3.1) |
| H | All neighbors | 2.7 ms (2.7 to 3.0) | 3.0 ms (2.9 to 3.2) |

Processor time of the daemon, middle, in seconds:

| | bgpfc | BIRD 2.20.1 |
|---|---|---|
| A | 59.2 | 72.3 |
| B | 7.9 | 10.9 |
| C | 1.5 | 6.6 |
| D | 11.3 | 16.3 |
| E | 15.3 | 32.2 |
| F | 42.5 | 118.4 |

**To look at:** asking for one network is the one command where bgpfc is slower, 13.6 ms against 3.1 ms, of which
2.7 ms are the start of a program. It was so in every round. The command was `bgpfcctl show route NET all`.

## What was run

- **Machine:** virtual machine, 4 CPUs (Intel Xeon E5-2450 class, 2.1 GHz), 7.8 GB of memory, no swap, Debian 13,
  Linux 6.12.122. Nothing else ran. The peers are played on the same machine and used 2 to 20 % of the
  processor time.
- **bgpfc:** main at `de88fc0`, `cargo build --release --locked`, rustc 1.99.0. FIB in dry-run.
- **BIRD:** 2.20.1, tag `v2.20.1` (`ec2e18691f4a`) of the project's own repository, its default flags.
- **Table:** RouteViews, collector `route-views.eqix`, `rib.20261226.0800.bz2`, sha256 `d197f9ce4b8c76f8...`.
  The five sessions with the most routes of each family: 5 IPv4 and 5 IPv6, 6,830,275 routes for
  1,143,903 IPv4 and 287,704 IPv6 networks. Four more sessions only receive.
- **RPKI:** `vrps.csv` of console.rpki-client.org, fetched 2026-12-26 14:37 UTC, 1,052,719 entries, sha256
  `18f1bc7c5bfc37c1...`, from one RTR cache on the machine, there before the routes.
- **Import filters, the same for both:** no default route, nothing longer than /24 or /48, no private or reserved
  networks, no path of more than 64 ASes, no RPKI invalid route; local preference 100, and a community for each
  session, which is what the reload changes.
- **Best route** as RFC 4271 has it, MED compared among routes of one neighboring AS, the lowest router
  identifier last.
- **Times** are taken outside of the daemons: from the start of the event to the last UPDATE at any of the four
  receivers, after which 5 s have to pass without one. Each event also has to arrive as such, by networks that only
  one session has. Memory is `Rss` 60 s after the load.
- Both daemons once without timing, then three rounds in turns, 60 s of rest between two runs, a fresh daemon for each.

## What to keep in mind

- BIRD 2.20.1 keeps the routes as they were received (`import table on`), which it needs to apply RPKI changes
  by itself. bgpfcd keeps those that RPKI holds back; for routes that a filter refused for another reason it asks the
  neighbor again at a reload. That is part of the difference in memory.
- Both refuse paths with an AS_SET (RFC 9774), the default of both. bgpfcd has `advertisement-interval 0`, as BIRD
  has no such interval, and `enforce-first-as no`.
- The peak of bgpfcd's memory (`VmHWM`) was 504 MB with everything.
- Changes of the RPKI list have not been measured. A trial with a tenth of the networks stopped at a list in
  which three entries were announced twice; bgpfcd answers that with "Duplicate Announcement Received" (RFC 8210 §5.6,
  §12) and reads the list again, without end if the cache does not correct it. The fault was in the list as it was
  changed for the test, not in bgpfcd.
- Memory with 10 and 20 sessions is not there, as there were five.
- One table on one virtual machine: the times are for comparing these two here, not for other machines.
