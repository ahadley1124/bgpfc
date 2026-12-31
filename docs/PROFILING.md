# Profiling

`bgpfcd` can measure itself: how long the work on each UPDATE and route
takes, how much memory a route costs, and how often attributes repeat. A
load generator and a benchmark harness drive it reproducibly, so a change's
effect on time and memory shows up as a number in `bench/results.csv`.

Everything here is behind the Cargo feature `profiling`. A default build
has none of it: the crates depend on `bgpfc-prof` only through that
feature, every hook is `#[cfg(feature = "profiling")]`, there is no
counting allocator and no clock read, and `nm target/release/bgpfcd` shows
no `bgpfc_prof` or `Counting` symbol. Nothing changes what the daemon does;
the instrumentation only observes.

All of it is std only. External profilers (`perf`, `heaptrack`, `valgrind`)
are described below as recipes; none is needed.

## Build

```sh
# Optimised like release, with full debug info for perf and heaptrack.
cargo build --profile profiling --features profiling
```

This builds `target/profiling/bgpfcd` and `bgpfcctl` with the
instrumentation, and the tools of `crates/bgpfc-bench`: `bgp_loadgen` and
`bgp_bench`. Run the command at the workspace root: `bgpfc-bench` has no
`profiling` feature of its own, so `-p bgpfc-bench --features profiling`
alone is refused. `cargo build --features profiling` gives a debug build of
the same.

The default build stays as it was:

```sh
cargo build --release
```

## Run

`contrib/bgpfc-bench.conf` needs no privileges: it listens on
127.0.0.1:11179, keeps the FIB in dry-run, and has two neighbors, a passive
127.0.0.1 for a load generator that connects and an active 127.0.0.2:11180
for one that listens.

```sh
./target/profiling/bgpfcd -c contrib/bgpfc-bench.conf
```

bgpfcd uses a route only if its next hop resolves in the kernel's main
routing table (RFC 4271 §9.1.2), in dry-run as in install mode. A route whose next hop does not resolve is held:
received and counted, but not in the Loc-RIB, the FIB or any UPDATE sent
on, which is less work than a measurement means to measure. So run where
the load generator's next hops resolve: on a host where 192.0.2.0/24 (its
default next hops, 192.0.2.1–4) is a connected network, or in a network
namespace of their own with a `veth` pair that has an address in it, as for
install mode below; `bgp_bench` too, which starts both programs itself. An
address on `lo` does not do: its network goes into the kernel's `local` table
and not into the main one (seen on Linux 6.18), so that every route is held and
the figures look better than they are. `rib_prefixes` counts held routes too:
`bgpfcctl show nexthops` tells. An MRT replay keeps
the collector's next hops: give that namespace a route to each, such as
`ip route add NEXT_HOP/32 dev lo`.

In a second terminal, one of the scenarios:

```sh
# load: a synthetic 1M-prefix table, End-of-RIB, then hold the session.
./target/profiling/bgp_loadgen --connect 127.0.0.1:11179

# churn: after the load, 1000 random changes a second for 10 seconds.
./target/profiling/bgp_loadgen --connect 127.0.0.1:11179 --scenario churn --rate 1000 --duration 10

# withdraw-all: after the load, withdraw every route.
./target/profiling/bgp_loadgen --connect 127.0.0.1:11179 --scenario withdraw-all

# flap: after the load, Cease, wait, reconnect and resend, three times.
./target/profiling/bgp_loadgen --connect 127.0.0.1:11179 --scenario flap --cycles 3 --gap 1

# the other way round: bgpfcd connects to the load generator.
./target/profiling/bgp_loadgen --listen 127.0.0.2:11180
```

To measure install mode without touching the host's routes, run both
programs in a network namespace of their own, with `lo` up for the session, an
address in 192.0.2.0/24 on a `veth` interface so the load generator's next hops
(192.0.2.1–4) resolve, and `fib { mode install; }` in the configuration:

```sh
sed 's/mode dry-run/mode install/' contrib/bgpfc-bench.conf > install.conf
sudo unshare -n sh -c '
  ip link set lo up && ip link add v0 type veth peer name v1
  ip addr add 192.0.2.10/24 dev v0 && ip link set v0 up && ip link set v1 up
  ./target/profiling/bgpfcd -c install.conf &
  sleep 1; ./target/profiling/bgp_loadgen --connect 127.0.0.1:11179'
```

`bgp_loadgen --help` lists every option: table size (`--prefixes`,
`--attr-sets`, `--seed`), session (`--asn`, `--router-id`, `--hold-time`,
`--extended` for 65535-octet UPDATEs), and `--hold SECS` to end the session
after the scenario instead of when the daemon closes it. Each phase prints
what it sent and how fast:

```
loadgen phase=load updates=50009 prefixes=1000000 bytes=7408508 ms=1767 updates_per_s=28299 prefixes_per_s=565897 bytes_per_s=4192452
```

That is the time to hand the UPDATEs to TCP, not the time the daemon took
to process them: the daemon's `event=table_load` line says that.

While a session is up:

```sh
./target/profiling/bgpfcctl -s /tmp/bgpfc-bench.sock stats
```

prints the report line now. `stats` exists only in profiling builds and
only on the control socket: metrics are not served over HTTP.

### The synthetic table

`--prefixes N` IPv4 prefixes, unique, shaped like the public table (about
62 % /24, a third /23–/16, about 1 % shorter), over `--attr-sets M`
attribute sets (default 50 000), each with its own `AS_PATH` of 2 to 8 ASes
starting with the load generator's AS. A few paths carry thousands of
prefixes and most carry a few. ORIGIN, MED and communities vary between
sets; `LOCAL_PREF` is sent only on an internal session. The table depends
only on the options and `--seed`: the same seed gives the same table.
Prefixes sharing a set are packed into as few UPDATEs as fit 4096 octets,
or 65535 with `--extended`.

### A real table from MRT

RouteViews and RIPE RIS publish `TABLE_DUMP_V2` dumps compressed; std has
no decompressor, so decompress first:

```sh
curl -O https://archive.routeviews.org/route-views.sg/bgpdata/2026.10/RIBS/rib.20261001.0000.bz2
bunzip2 -k rib.20261001.0000.bz2            # RIPE RIS: gunzip -k bview.20261001.0000.gz
./target/profiling/bgp_loadgen --mrt rib.20261001.0000 --mrt-list
./target/profiling/bgp_loadgen --connect 127.0.0.1:11179 --mrt rib.20261001.0000 --mrt-peer 39
```

`--mrt-list` prints the collector's peers and how many routes each has;
without `--mrt-peer` the one with the most is replayed. The routes go out
as an external speaker sends them: the load generator's AS prepended, no
`LOCAL_PREF`, attribute sets shared between routes that carry the same
ones. Entries the daemon would treat as withdrawn (malformed, or `AS_SET`
per RFC 9774) and routes whose path holds the daemon's AS are left out;
`event=mrt ... skipped=` counts the first kind.

### Environment

| Variable | Effect |
|---|---|
| `BGP_PROFILE_INTERVAL_SECS=N` | also report every `N` seconds (off by default) |
| `BGP_PROFILE_SPANS=0` | no span timing: histograms stay empty, everything else is reported |
| `BGP_PROFILE_LOAD_IDLE_SECS=N` | end a table load that has no End-of-RIB after `N` seconds without an UPDATE (default 10; `0`: End-of-RIB only) |
| `BGP_PROFILE_DUPLICATION=0` | no walk through the routes after a table load or an End-of-RIB, and no `duplication` line. The walk allocates much for a moment, hundreds of megabytes with several neighbors that send full tables, which is in `peak`, `rss_kb` and `hwm_kb` of every line after it: turn it off to measure those. `bgp_bench` hands it on to `bgpfcd` and does not note it in its results, so compare like with like |

## The benchmark harness

```sh
./target/profiling/bgp_bench --scenario load --runs 5
```

Each run writes a config like the one above into a scratch directory,
starts `bgpfcd`, starts `bgp_loadgen` against it, waits for the
scenario's report lines, then stops the daemon with SIGTERM. After the
runs it prints the median, minimum and maximum of:

| Metric | From |
|---|---|
| `load_us` | the first `table_load`: first UPDATE to End-of-RIB, µs |
| `updates_per_s` | the same line: UPDATEs the RIB handled per second |
| `bytes_per_prefix` | the same line |
| `peak_live_bytes` | `peak` when the scenario ended |
| `peak_rss_kb` | `hwm_kb` when the scenario ended |
| `residual_bytes` | `withdraw-all`, `flap`: live bytes after the withdrawals or the last session reset, minus live bytes before the first load |

and appends one row to `bench/results.csv`:

```
timestamp,git_rev,dirty,scenario,prefixes,seed,params,runs,load_us,updates_per_s,peak_live_bytes,bytes_per_prefix,peak_rss_kb,residual_bytes
2026-10-24T21:20:02.120Z,847fb00,0,load,1000000,1,attr_sets=50000;extended=false;spans=on,5,3205533,15600,341670804,341,360396,
```

The row is compared with the last earlier row of the same scenario, size,
seed and `params` (the other options that change the result). A time
metric (`load_us` up, `updates_per_s` down) or a memory metric
(`peak_live_bytes`, `bytes_per_prefix`, `peak_rss_kb` up) worse by more
than `--threshold` percent (default 10) is a regression, and `bgp_bench`
exits with status 1 (2 for an error). `residual_bytes` is shown and never
checked; its baseline can be near zero.

`bench/results.csv` is git-ignored: the figures belong to one machine.
Compare rows from the same host only; the same binary ran 21 % slower
after this container moved to another host. `--no-record` compares
without appending, `--results FILE` keeps another history, `--keep` keeps
each run's directory with the configuration and both programs' logs.
`bgp_bench --help` lists the rest, including `--mrt FILE` for a real
table, `--extended`, and `--spans off`.

### Micro-benchmarks

```sh
cargo bench -p bgpfc-bench --bench micro            # or a name filter: ... micro best_path
```

UPDATE decoding (one prefix, so mostly the attribute section; and a full
4096-octet message per prefix), RIB insert (alone, and with a second peer
up to export to), withdraw, peer down and sending the table to a second
peer per route over 100 000 routes, the
decision process over 1–16 candidates,
interning an attribute set already held, and `Instant::now` itself. Each
warms up for 300 ms and reports the median of 15 samples, setup excluded,
using only `std::time::Instant` and `std::hint::black_box`.

The criterion benches (`cargo bench -p bgpfc-wire`, `-p bgpfc-rib`,
`-p bgpfc-policy`) measure what they did before; the RIB's now passes a
`Vec` as the output sink.

### Tests

```sh
cargo test --workspace --features profiling
cargo test -p bgpfcd --features profiling -- --ignored     # loadgen to daemon, 10 000 prefixes;
                                                            # two peers, 100 000 each
```

## Reading the report line

The daemon writes each report to stderr as a log line with `msg="profile"`,
whatever the log level:

```
2026-10-24T21:20:00.533Z INFO  msg="profile" event=table_load uptime_ms=4075 peer=127.0.0.1 end=eor prefixes=1000000 ...
```

After `msg="profile"` it is space-separated `key=value` pairs; values
never contain spaces, so split on spaces, then each pair on its first `=`
(`bgpfc_prof::report::fields` does this). `bgpfcctl stats` prints the same
pairs without the log prefix.

### Events

| `event` | When |
|---|---|
| `table_load` | a peer's table load ended: its End-of-RIB arrived for every negotiated family, or `BGP_PROFILE_LOAD_IDLE_SECS` passed without an UPDATE |
| `duplication` | right after `table_load` and `eor`: the RIB walk below, unless `BGP_PROFILE_DUPLICATION=0` |
| `eor` | an End-of-RIB after the table load: a sync point the load generator sends after churn and withdrawals |
| `peer_down` | the RIB removed a peer's routes after its session went down |
| `interval` | every `BGP_PROFILE_INTERVAL_SECS` |
| `shutdown` | clean shutdown (SIGTERM, SIGINT) |
| `stats` | `bgpfcctl stats` |

The End-of-RIB marker (RFC 4724 §2) is an UPDATE with nothing in it, or
for IPv6 one with only an empty `MP_UNREACH_NLRI`. The daemon does not
implement graceful restart; profiling builds recognise the marker only to
end the measurement.

### Fields of `table_load`

| Field | Meaning |
|---|---|
| `peer` | the neighbor |
| `end` | `eor`, or `idle` when the idle timeout ended it (the load time then ends at the last UPDATE) |
| `prefixes` | routes in the peer's Adj-RIB-In at the end |
| `updates` | UPDATEs during the load, End-of-RIB included. One with routes for several parts of the table counts once |
| `load_ms`, `load_us` | from the first RIB thread that has done an UPDATE after Established to the last one that is done with the End-of-RIB |
| `updates_per_s`, `prefixes_per_s` | rates over that time |
| `live_before` | live heap bytes when the session came up |
| `bytes_per_prefix` | `(live - live_before) / prefixes`: what a route costs across every thread (Loc-RIB, Adj-RIB-In, FIB table, interned attributes); see the caveats |

### Fields every report carries

| Field | Meaning |
|---|---|
| `uptime_ms` | since the daemon started |
| `live`, `peak` | heap bytes in use now, and the most ever, by the counting allocator |
| `allocs`, `deallocs` | allocator calls; a `realloc` is one allocation |
| `rss_kb`, `hwm_kb` | `VmRSS` and `VmHWM` from `/proc/self/status`. Far above `live`/`peak` means memory the allocator holds without the program using it: fragmentation, or large short-lived buffers (see `peer_down` below) |
| `rib_prefixes` | Loc-RIB destinations, all families |
| `adj_rib_in`, `adj_rib_out` | routes in all Adj-RIBs-In and -Out |
| `updates_rx`, `updates_tx` | UPDATE messages received (before decoding) and sent |
| `prefixes_announced`, `prefixes_withdrawn` | routes in the UPDATEs received; treat-as-withdraw counts as withdrawn |
| `bytes_rx`, `bytes_tx` | BGP octets read and written, headers included |
| `best_path_runs` | decision process runs: one per destination whose routes changed, none for a new destination (its one route is the best) |
| `sessions_established`, `sessions_dropped` | sessions reaching and leaving Established |

Then, for each histogram, `<name>.count`, `.sum_ns`, `.max_ns`, `.p50_ns`,
`.p90_ns` and `.p99_ns`. The percentiles come from 64 power-of-two
buckets, interpolated inside the bucket and capped at the largest sample:
an estimate is within a factor of two, and close for smooth distributions.
The histograms count from daemon start, not per event.

| Histogram | One sample is |
|---|---|
| `fsm_open_to_established` | the first OPEN sent or received on a connection to Established |
| `msg_parse_update` | one `UpdateMessage::decode` (peer thread) |
| `attr_parse` | the path attribute section of one UPDATE |
| `rib_insert` | one announced route into the Adj-RIB-In, import policy and the decision process for its destination included |
| `rib_remove` | one withdrawn route out of the Adj-RIB-In |
| `best_path` | one decision process run for one destination (see `best_path_runs`) |
| `adj_rib_out_build` | packing one peer's batch of changes into UPDATEs, the session rewrite of each attribute set included |
| `rib_peer_down` | removing every route of a peer that went down |
| `rib_update` | a RIB thread on what one UPDATE has for its part of the table: Adj-RIB-In, decision process, Adj-RIB-Out, outputs handed to the FIB and peer threads |
| `update_total` | one UPDATE from the start of its decode on the peer thread to the first RIB thread that has a part of it finishing that, the wait in the RIB queue included |

`update_total` minus `rib_update` is the time an UPDATE waited in the
queue: during a table load the RIB thread is the bottleneck, and the
p50 of `update_total` is tens of milliseconds while `rib_update` is tens
of microseconds.

### Fields of `duplication`

The parts of a table over several cores (`threads`) are added up, so that an attribute set or path that
several of them use counts once for each.

| Field | Meaning |
|---|---|
| `destinations`, `routes` | destinations, and routes (candidates) over all of them |
| `table_bytes` | heap octets of the tables: each destination with its key, twice, and its first route |
| `attr_sets` | distinct attribute sets the routes use, by allocation |
| `attr_values` | distinct attribute sets by value; equal to `attr_sets` while interning works |
| `interned` | sets the interner holds. A set goes with its last route; one still held elsewhere at that moment (a control-plane reply, say) goes at the next sweep |
| `pool_bytes` | heap octets of the table that gives the attributes of the routes their numbers |
| `as_paths` | distinct `AS_PATH`s among the sets |
| `as_path_bytes`, `as_path_bytes_if_interned` | `AS_PATH` heap octets as stored (one copy per set) and if each distinct path were stored once: their difference is what interning paths separately would save |
| `candidate_bytes` | heap octets of the per-destination route vectors: only destinations with routes from two or more peers have one (a single route is held inline) |
| `adj_rib_out` | Adj-RIB-Out entries, all peers. They are counted, not stored: what a peer was told follows from the Loc-RIB and export |
| `pre_policy` | routes that keep the attributes they were received with besides those import policy made of them (policy changed or rejected them); that costs a set for each set received, and nothing for each route |
| `pacing_bytes` | heap octets the RFC 4271 §9.2.1.1 pacing of all peers has room for: destinations held back, their wake-ups, and the advertisements and withdrawals of the last interval (about five octets an IPv4 destination advertised one at a time, kept for an interval) |
| `walk_ms` | how long the walk took, in the part where it took longest (the RIB thread is busy meanwhile) |

### Structure sizes

```sh
./target/profiling/bgpfcd --print-sizes
```

prints `size_of` for the structures a route is made of (`Prefix` 18,
`Destination` 32 with its first route inline, `Route` 24 for each further
one, `AttrSet` 48, an installed IPv4 route in the FIB 9 octets on
x86-64), and for the
messages and the per-peer state.

## External profilers

Recipes for tools you may have; none is required. They all want the
`profiling` profile for symbols. Leave out `--features profiling` if the
counting allocator should not be in the picture.

```sh
# CPU: sampled call graphs.
perf record -g --call-graph dwarf -F 999 -- ./target/profiling/bgpfcd -c contrib/bgpfc-bench.conf
perf report

# Flame graphs, if installed.
flamegraph -- ./target/profiling/bgpfcd -c contrib/bgpfc-bench.conf
samply record ./target/profiling/bgpfcd -c contrib/bgpfc-bench.conf

# Heap: every allocation with its call stack.
heaptrack ./target/profiling/bgpfcd -c contrib/bgpfc-bench.conf
heaptrack_gui heaptrack.bgpfcd.*.zst

# Heap over time; slow, so use a small table (bgp_loadgen --prefixes 20000).
valgrind --tool=massif ./target/profiling/bgpfcd -c contrib/bgpfc-bench.conf
ms_print massif.out.*

# Peak RSS of the whole run.
/usr/bin/time -v ./target/profiling/bgpfcd -c contrib/bgpfc-bench.conf
```

Start the daemon under the tool, run `bgp_loadgen` from another terminal,
and stop the daemon with Ctrl-C (SIGINT is a clean shutdown).

## What to look for

- **Per-prefix allocations.** A synthetic load makes about one allocation
  per prefix (`allocs` on the `table_load` line), two thirds of them
  still live at the end (`allocs` minus `deallocs`): the buckets of the RIB's
  tables, the blocks of the FIB's, and the attribute sets with their paths and
  communities. A new destination holds its route inline; only a
  second peer's route to it allocates (`candidate_bytes`), sized exactly.
  An UPDATE's own work reuses buffers kept in the RIB. Much more than one
  allocation a prefix means something per route started allocating
  again.
- **Duplicated attributes.** `attr_sets` against `routes` says how well
  attribute sets are shared; `attr_values` equal to `attr_sets` says the
  interner leaves no duplicates. `as_path_bytes` against
  `as_path_bytes_if_interned` says whether interning `AS_PATH`s on their
  own would pay off.
- **Per-peer cost.** A peer that is sent routes costs no table of its
  own: its Adj-RIB-Out is what export makes of the Loc-RIB (`adj_rib_out`
  counts it), and the session rewrite is applied when encoding
  (`adj_rib_out_build`), so `interned` does not grow with the peers
  either. What a second session adds is its queues: add one to see.
- **Live bytes after `withdraw-all` or `flap`** (`residual_bytes`): an
  attribute set goes with its last route, so `interned` drops to zero
  with the routes and what stays is the maps' own capacity, which goes
  back by halves: 0.4 to 3.2 MB after tables of 1000 to 2 million routes,
  more after some small ones than after the largest. The same figure after
  every flap cycle means nothing leaks.
- **`rss_kb` after routes went.** The C library keeps freed memory; bgpfcd has
  it return it a second after half of the routes have gone, so `rss_kb` falls
  then and not before.
- **`hwm_kb` against `peak`.** They stay close. RIB outputs go to the FIB
  thread in bounded batches as they are produced, so a peer with a full
  table going down builds no table-sized list (it raised RSS by 150 MB
  before).
- **Which thread is the bottleneck.** During a load the RIB thread is:
  `rib_update` is most of `load_us`, and the queue wait
  (`update_total` minus `rib_update`) is long. Its time per route
  grows with the table as long as the processor's cache has part of it. In
  install mode the FIB thread is: netlink requests go to the kernel 256
  to a message with one acknowledgement, and most of the time is the
  kernel's.

## Baseline

From this branch, in a 4-CPU cloud container (figures move with the host;
see above). Synthetic table: 1 000 000 prefixes, 50 000 attribute sets,
seed 1, IPv4, 4096-octet UPDATEs, spans on, medians of 5 runs. The first
two columns were measured interleaved, one run of each at a time, on the
same host; 52f8429 is the end of the first round of memory work. The third
is where the profiling tools were added (24ae7d9), measured earlier on a
host that ran about 9 % faster (52f8429 loaded in 1.64 s there).

| | now | 52f8429 | 24ae7d9 |
|---|---|---|---|
| table load | 1.77 s (1.64–1.90), 28 300 UPDATEs/s | 1.79 s (1.75–1.88), 27 900 UPDATEs/s | 3.26 s, 15 300 UPDATEs/s |
| of which on the RIB thread (`rib_update`) | 1.37 s; inserts and the decision process 0.73 s | 1.43 s; 0.83 s | 2.9 s |
| decode on the peer thread (`msg_parse_update`) | 0.15 s, in parallel | 0.17 s | 0.22 s |
| bytes per prefix | 57 | 121 | 341 |
| peak live / peak RSS | 57.4 MB / 66.2 MB | 121.7 MB / 130.4 MB | 341.7 MB / 360.4 MB |
| allocations during the load | 0.78 M | 1.02 M | 7.7 M |
| spans off | 1.64 s | 1.63 s | 3.02 s |
| `withdraw-all`: peak live, residual | 89.3 MB, 0.20 MB | 153.6 MB, 0.76 MB | 373.6 MB, 13.7 MB |
| `flap`, 3 cycles: `rib_peer_down`, live after a reset, `hwm_kb` | 0.47–0.56 s, 0.42 MB, 68–71 MB | 0.45–0.56 s, 0.98 MB, 133–138 MB | 1.2–1.3 s, 14.2 MB, 595 MB |

With one peer the load time is the same; the time saved is in sending
routes to other peers, which a single peer does not exercise (see "Two
peers" below and the micro-benchmarks).

A real table, RouteViews `route-views.sg` 2026-10-01 00:00, peer 39
(AS23673): 1 114 715 routes over 159 391 attribute sets and 137 311
`AS_PATH`s, interleaved as above: load 2.05 s (1.93–2.30), RIB thread
1.71 s, 84 octets per prefix, 95.2 MB peak live, 110.3 MB RSS; at
52f8429 2.71 s (2.31–3.03), 2.22 s, 161 octets, 180.5 MB, 195.4 MB (at
24ae7d9: 4.55 s, 386 octets, 431 MB, 457 MB).

A profiling build is slower than the default build. Measured from outside
at 52f8429, interleaved, from starting the load generator until the
daemon reports every route received (session setup included, so not
comparable with `load_us`): 1.87 s in the default build, 1.99 s in the
profiling build with spans off and 2.06 s with spans on. Compare
profiling builds with profiling builds. In another run the same way,
interleaved with 24ae7d9's default build: 1.95 s and 130 MB of RSS
against 3.38 s and 360 MB.

Install mode, 1M routes into the kernel of a network namespace of their
own (a veth pair, one end 192.0.2.10/24, so the load generator's next
hops resolve), default build, three runs each, interleaved, timed until
every route is in the kernel: 4.4–4.6 s and 86.5 MB RSS, against
6.1–6.6 s and 130.6 MB at 52f8429 on the same host (9.4–9.6 s and 416 MB
at 24ae7d9, which held the desired and the installed routes as two
tables, on the faster host). The FIB thread bounds it: 3.1–3.3 s of CPU
(4.6–5.1 s at 52f8429), two thirds of it in the kernel, now that
requests go 256 to a netlink message with one acknowledgement. Listing
the kernel table while it fills (`ip route | wc -l`) slows the inserts;
count it once, at the end.

Two peers, one relaying its full table to the other, in a network
namespace, release build: the synthetic million peaks at 69 MB RSS and the
RouteViews table at 117 MB, about what one peer needs, since a peer's
Adj-RIB-Out is no longer stored (measured before `AS_PATH`s were packed,
which saves as much here as with one peer: no peer holds sets of its
own). Before this branch the peer loading the
table was reset (Cease, Out of Resources) about 39 000 UPDATEs in, every
time: the RIB's UPDATEs to it went through its input queue, full of its
own. With that fixed and the Adj-RIB-Out still a hash map per peer, the
synthetic million peaked at 201 MB.

## What one of each thing takes

`scripts/calls.py` has valgrind count the instructions, calls and allocations of one of each thing that
the RIB does, with tables of 50,000, 200,000 and 800,000 destinations that each have three routes
(`crates/bgpfc-rib/benches/calls.rs`). The numbers are the same on every machine and in every run, but for a
few in a thousand, so that a change that costs a call for each route is seen, and what is O(1) takes as
many whatever the size of the table is. The calls and allocations are those with 800,000. Of 27 December 2026:

| One | Instructions, 50,000 | 800,000 | Calls | Allocations |
|---|---|---|---|---|
| route to a new destination | 19,139 | 19,015 | 310 | 20 |
| route again as it was | 8,196 | 8,442 | 138 | 7 |
| route behind the best that changes | 11,127 | 10,806 | 187 | 7 |
| best route that changes | 21,553 | 21,540 | 369 | 19 |
| best route withdrawn | 18,126 | 18,101 | 317 | 20 |
| other route withdrawn | 4,029 | 4,007 | 72 | 2 |
| only route withdrawn | 9,251 | 9,823 | 159 | 6 |
| look at the routes of a destination | 814 | 809 | 13 | 1 |
| longest match | 287 | 282 | 3 | 0 |
| VRP that changes, of one for every second destination | 116,353 | 79,496 | 764 | 83 |
| counts of a neighbor | 2,167 | 2,167 | 43 | 5 |
| neighbor without a route that goes | 2,892 | 2,908 | 53 | 1 |
| route that a changed import policy marks | 9,083 | 8,925 | 156 | 4 |
| route that it marks otherwise the next time | 10,076 | 9,896 | 166 | 5 |

Each UPDATE has one prefix here, which is the dearest there is: its attributes are looked at for that
one alone. The VRP comes in a new set, as from a cache, that shares with the one before what is the same;
in a small table more of the hundred that change lie in one page of the RIB's, so that each costs more.

What takes longer the more routes there are, since it is about many of them:

- A neighbor with more routes than are remembered of it (`bgpfc-rib`, `few.rs`) that goes: one way through the table.
- A changed import policy, `enforcement`, `aspa` or `maximum-paths`, and the first whole set of VRPs: every route is judged again. An import
  policy and the VRPs go some destinations at a time, so that other messages are handled meanwhile; the other three go in one.
- A changed best route is told to each group of neighbors that are alike once, and to each neighbor with a policy that asks who it is.
- A change of the kernel's table looks at each next hop in use, and then only at the destinations of those that it concerns.

## Build settings

What Cargo and the compiler can do, on the whole daemon at 1.2.1: medians of 15 interleaved loads of the
synthetic million over 50,000 sets, and of 4 with a set for each route. Size is that of `bgpfcd` without its
debug information. The loads of one build differ by 10 % and more, so that only the sizes tell for sure.

| Release build | Load | Load, a set each | Peak RSS | Size |
|---|---|---|---|---|
| thin LTO, as it was | 864 ms | 4.54 s | 91.6 MB | 10.7 MB |
| full LTO, as it is | 840 ms | 4.55 s | 91.3 MB | 10.2 MB |
| full LTO, `opt-level = 2` | 886 ms | 4.42 s | 90.8 MB | 9.7 MB |
| full LTO, `opt-level = "s"` | 910 ms | 4.95 s | 89.0 MB | 7.0 MB |
| full LTO, profile-guided | 880 ms | 4.40 s | 91.1 MB | 11.1 MB |

`codegen-units = 1` was set before. `panic = "abort"` is none of the choices: a peer thread that panics is
started again (`peer.rs`, `recover`). A newer processor as `target-cpu` (`x86-64-v3`) made no difference to
the convergence benchmark.

### Profile-guided builds

`scripts/build.sh --pgo` builds a `bgpfcd` that counts what it does, has it load, change and withdraw two
tables of 200,000 routes, and builds it again with the counts. It needs `llvm-profdata`
(`rustup component add llvm-tools`) and a default route or a network 192.0.2.0/24, for the next hops to resolve. The
convergence benchmark gains a sixth from a profile of its own; the daemon, as the table above says, nothing that can
be told from chance. So it is not what a release is built with.

## Next-hop changes

RFC 4271 §9.1.2: the RIB resolves every next hop its routes use against a
copy of the kernel's routing table, and keeps for each next hop the
destinations with a route through it, so that a change of the kernel's
table decides again only the destinations of the next hops whose
resolution it changed. Measured in another 4-CPU container, about 1.7
times slower than the one above (36451f0 loaded the synthetic million in
3.0 s there): compare the columns, not the hosts.

The index against e4ff055, the commit before it, interleaved, one round
of each at a time, three rounds; each cell is the lowest and highest of
the three rounds' medians. The benches, the insert ones here and the
next-hop ones below:

```sh
BGPFC_BENCH_ROUTES=1000000 cargo bench -p bgpfc-rib --bench rib -- 'insert_|next_hop_'
```

and the rest `bgp_bench --scenario load --runs 5`, as in "Baseline".

| | e4ff055 | with the index |
|---|---|---|
| `insert_1000000_from_one_peer_to_one_peer` | 398–410 ms | 451–481 ms (+16 %) |
| `insert_1000000_from_two_peers_to_one_peer` | 772–832 ms | 876–906 ms (+11 %) |
| table load (`load_us`) | 2.84–2.95 s | 3.00–3.06 s (+4 %) |
| bytes per prefix | 57 | 62 |
| peak live / peak RSS | 57.4 MB / 67.1 MB | 63.0 MB / 73.5 MB |

The million IPv4 destinations of one next hop cost 5.5 MB: 5 octets each
(`Ipv4Key`) in a sorted vector, and the logs of the destinations that
came and went since it was last sorted. Adding or removing one is a push
onto a log; the logs are folded in, merged in place, at the end of an
input once they are a quarter of the set, and when the next hop's
destinations are read, which only a change of its resolution does. The
`BTreeSet`s the design started from were measured first, against
36451f0 on the same host: inserts 627 ms and 1.34 s (+59 %), load 3.95 s
(+31 %), 68 octets a prefix, 68.5 MB live, 78.4 MB RSS. A B-tree insert
per route descends a tree as large as the table, cache misses included:
about 450 instructions a route under callgrind, and 0.23 µs a route on
the one-peer insert, where the design had counted 0.1 µs.

The stalls: one peer's million routes through
192.0.2.1, on a network the kernel's table has as connected, and a second
peer up to export to.

| bench | the change | time |
|---|---|---|
| `next_hop_unresolved_1000000` | 192.0.2.0/24 goes: 1M routes held, 1M FIB deletes, 1M withdrawals queued | 544 ms |
| `next_hop_resolved_again_1000000` | it comes back | 573 ms |
| `next_hop_moved_1000000` | it goes through 10.0.0.1 on another interface: 1M FIB changes, no decision, no UPDATE | 337 ms |
| `next_hop_flip_1000_of_1000000` | a second next hop with 1000 routes stops resolving, or resolves again | 0.39 ms |

`withdraw_1000000_on_peer_down` takes 440 ms on the same host: losing the
next hop of a full table stalls the RIB about as long as losing the peer
that sent it, and a next hop with a thousand routes costs what a thousand
routes do, however large the table.

## Forty neighbors with full tables

What a route costs when many neighbors have one to the same destination, which is what the
RIB is laid out for. The table is that of a route collector: 40 neighbors, 13.2 million IPv4
routes to 1.1 million destinations, all exported to two more neighbors. Measured from the
outside, by a program that plays the neighbors, on a virtual machine with four processors
of 2.1 GHz; "memory" is `Rss` and `Swap` of `/proc/PID/smaps_rollup` a minute after the
last UPDATE. The designs were tried one after the other, each on top of those above that
stayed:

| Tried | Before | After | |
|---|---|---|---|
| a route as a number of its attributes, its peer and its states (`bc9aee1`; #264, #265, #266) | 24 octets | 8 | stays |
| a hash table that grows a bucket at a time, in place of a B-tree (`d99af8c`; #267) | 540 ns a lookup, 48 to 61 octets a destination | 145 ns, 35 octets | stays |
| the same with open addressing that doubles | | 30 to 58 octets, and half as much again while it grows | does not |
| each set of attributes in one allocation (`1a3653d`; #269) | 180 octets a set | 140 | stays |
| what neighbors are told that are told the same, worked out once (`8780669`) | load 96 s | 41 s | stays |
| UPDATEs handed on in bundles from the socket to the RIB (`b659928`) | load 41 s | 32 s | stays |
| fewer malloc arenas and lower thresholds to give memory back (#268) | | no gain | does not: `shrink.rs` gives back what is free already |
| what policy changed of a route kept, not the whole (`0c3760b`) | 1391 MB | 1189 MB | stays; with a filter that changes every route |
| the same kept once for all sets it was done to (`fd1c57f`) | 1189 MB | 738 MB | stays, with the rest of that batch |
| Only to Customer and the aggregator with the other attributes (`07b8fde`) | 707 MB | 625 MB | stays; without filters |
| the destinations of a next hop in 2 octets each, not 5 (`163253c`) | 625 MB | 618 MB | stays; without filters |
| policy asked once for routes that share their attributes, and neighbors woken less often (`1c28ebd`, `042500a`) | 274 s | 224 s | stays; 100 neighbors with an export policy each, three tables of a million |
| neighbors told while the kernel is busy (`c26a414`) | 20 s | 8 s | stays; to the last UPDATE after three neighbors were lost, with 1.1 million routes in the kernel |
| free memory given back once nothing large has happened for a while, not only after a loss (`f663ceb`; #268) | 609 to 648 MB | 578 to 592 MB | stays; same times |
| equal filters of a file in BIRD's language as one, so that neighbors told alike are told once (`f9d043f`) | more than 120 s | 37 s | stays; 34 s with the file in our own language |
| destinations, their routes and the attributes that those are compared with fetched into the processor's cache for 32 at a time, before their turn (`ahead.rs`) | load 25.6 s, 81.8 s of processor time | 22.1 s, 69.4 s | stays; 20 neighbors, 22.2 million routes of public tables |
| 16 octets less in a set of attributes: what few routes have behind the pointer for the communities, a MED only where it is not zero, the first AS read in the path (`attr_set.rs`) | 909 MB | 857 MB | stays; the same tables, same times |
| 8 octets less for the number of a set, and its index in one list (`pool.rs`, `numbers.rs`) | 857 MB | 817 MB | stays; same times |
| a destination in 16 octets, was 24: several routes in an array of one of 32 sizes, whose length no pointer carries (`store.rs`) | 359.8 MiB | 347.4 MiB | stays; same times; the convergence benchmark, 10 neighbors, 1 million destinations, `BGPFC_BENCH_MIXED=1` |
| the routes of a destination with several in slabs of the table, not each in an allocation (`slab.rs`) | 340.1 MiB; 427.4 once one neighbor has gone, 433.3 once four have | 308.5 MiB; 397.8; 401.6 | stays; medians of 5 of the convergence benchmark, 10 neighbors, 1 million destinations, `BGPFC_BENCH_MIXED=1`, once free memory is given back. Loads take as long, neighbors that go 13 % less. With 3 neighbors 125.9 MiB was, 128.0 is, and 203.3, 194.1 once two have gone. Where each neighbor has an order of its own (`BGPFC_BENCH_OWN_ORDER=1`) 339.8 MiB was, 321.3 is, and up to 33 MiB more than before while every second neighbor loads |
| the pools of the C library limited to 4 or 8 (`M_ARENA_MAX`) | 909 MB, load 22.2 s | 884 MB, 33.1 s and 889 MB, 28.8 s | does not: the threads of the neighbors and of the table wait for each other |
| the C library's cache for each thread and its fast bins turned off (`GLIBC_TUNABLES` in `contrib/bgpfcd.service`) | 64 MB | 54 MB | stays, in the unit; `RssAnon` of v1.2.1 with one neighbor and a synthetic million, same times. 281 and 258 MB with ten of them. With `spent.rs` there is less to gain: 41 and 39 MB, 207 and 202, for some 4 to 7 % more processor time with several neighbors. It leaves the pools as many as they are, unlike the row above, but every call takes the lock of one |
| all of the memory work after v1.2.1 together, from the queues to the slabs, in a release build with 2 RIB threads | resident 62 MB, 80 at the most (1 neighbor of a million); 105 and 398 (4 of 500,000, 6 s apart); 272 and 1188 (10 of a million) | 41 and 55; 56 and 77; 207 and 232 | medians of three, FIB in dry-run, against `checks-6`; the ten are settled in 18 s, were 53 |
| vector instructions to find a prefix among those of its bucket, and a neighbor's route among those of a destination | 22 ns, 20 ns | 23 ns, 16 ns | does not: a route takes 3.2 µs, and nearly all of a search was the wait for main memory |
| the installed routes in sorted blocks of up to 128, in place of a B-tree (`bgpfc-fib`, `blocks.rs`) | 16.4 to 21.0 octets a route of IPv4, 35.7 to 45.0 of IPv6 | 9.8 to 10.7, 23.0 to 25.1 | stays; install mode alone, by the order they came in; as fast to fill, to look up and to remove, and a reconcile that changes nothing takes a third of the time |
| the UPDATEs that the RIB threads are done with freed by the peer threads that decoded them (`spent.rs`) | 138 to 149 MB; 65 to 67 MB | 104 to 107 MB; 58 to 59 MB | stays; same times; `RssAnon` once free memory was given back, after four synthetic tables of 500,000 routes 6 s apart, and after one of a million. With `glibc.malloc.tcache_count=0` it is 101 to 102 MB and 55 to 57 MB, with this or without |
| UPDATEs to a neighbor gathered over time | | 5 to 10 % by estimate | not built: it would delay each |

### What takes no longer with more routes

Looking up a route, its neighbor's counts, the VRPs that cover a prefix and the routes of a
next hop are lookups in hash tables. What a change costs is O(1) for each route that it is
about, with the number of routes to that destination as the bound; losing a neighbor is
O(its routes). `docs/control.md`, "What a command costs", has the commands.

## Caveats

- `bytes_per_prefix` counts everything allocated during the load in every
  thread, and the snapshot is taken at the End-of-RIB: UPDATEs the peer
  thread has already decoded for the next phase are counted too. After
  `withdraw-all` the queued withdrawals show up as 143 octets per prefix
  against 121 for `load`. Use `load` for the per-prefix figure.
- The FIB thread may still be a few thousand changes behind at the
  End-of-RIB (its queue holds 64 batches of up to 256), so the FIB table
  is slightly undercounted.
- `flap` cycles take about ten seconds each: after a reset the daemon holds
  the peer in Idle (RFC 4271 §8.1.1 damping, 10 s jittered) and the load
  generator retries until it is let in.
- In `--listen` mode start the load generator first, or the daemon waits
  for its next connect retry (5 s in `contrib/bgpfc-bench.conf`).

## Where the time of one change goes

Most of it is threads that wait for each other: each one that has to be woken takes about 25 µs on a
cloud machine, where a bare echo between two threads takes 65 µs and to choose the next route and encode
it 20 to 27 µs. Every change used to go through four or five of them: the reader, the neighbor's thread,
the hub, a RIB thread, and the thread of each neighbor that is told. Now there are two, while nothing waits
before it: the reader thread goes on as far as the queue of the RIB thread (`seat.rs`, `cores::tell`), and
that writes to up to eight neighbors itself.

A route that is replaced while nothing else happens, until the last neighbor has read of it: medians on
four cores, both ends on localhost, the test's own time included, two runs of each.

| | before | now |
|---|---|---|
| one RIB thread, 3 neighbors told | 173, 191 µs | 109, 121 µs |
| four, 3 neighbors | 202, 212 µs | 133, 148 µs |
| four, 40 neighbors | 423, 458 µs | 357, 365 µs |
| CPU of bgpfcd for 10,000 changes, four at a time, one RIB thread and 3 neighbors | 0.29, 0.32 s | 0.15, 0.16 s |

Under load the threads are awake, and what is there goes together, by the queues as ever: a neighbor's
table of a million routes takes as long as before.

`cargo bench -p bgpfc-rib --bench add_path` has what peers cost that are sent several paths.
