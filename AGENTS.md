# AGENTS.md

Rules for anyone writing code in this repository, whether human or AI. Read the
whole file before your first change. Where this file and your instincts
disagree, this file wins. If this file is silent or ambiguous, ask the
maintainer rather than guessing, and propose an edit to this file in the same
PR.

bgpfc is a std-only BGP-4 routing daemon for Linux. See [`README.md`](README.md)
for what it does and [`RESOURCES.md`](RESOURCES.md) for the RFCs.

---

## 1. The non-negotiables

1. **std only in shipped code.** No crate in `crates/` may have a
   `[dependencies]` or `[build-dependencies]` entry other than another
   `bgpfc-*` workspace crate. That rules out `libc`, `serde`, `bytes`,
   `thiserror`, `log`, `regex`, `nix`, `socket2`, and so on. If you think you
   need one, write the 50 lines yourself. `scripts/check-deps.sh` enforces this.
2. **Crates are fine for verification.** `proptest` and `criterion` may go in
   `[dev-dependencies]`. `libfuzzer-sys` and `arbitrary` live only in `fuzz/`.
   The interop harness lives only in `interop/`. None of these may ever leak
   into a normal dependency edge of a shipped crate.
3. **`unsafe` only in `bgpfc-sys`.** Every other crate starts with
   `#![forbid(unsafe_code)]`. In `bgpfc-sys`:
   - every `unsafe` block has a `// SAFETY:` comment explaining why it is
     sound;
   - `#![deny(unsafe_op_in_unsafe_fn)]` and
     `#![warn(clippy::undocumented_unsafe_blocks)]` are on;
   - `unsafe` never escapes. The crate exports only safe wrappers, such as
     `NetlinkSocket::send(&self, &[u8])`, and no raw pointers or file
     descriptors.
   - The counting global allocator of profiling builds lives here too
     (`bgpfc_sys::alloc`, behind the `profiling` feature): its
     `unsafe impl GlobalAlloc` forwards to `System`.
4. **OS access goes through hand-written `extern "C"` declarations** in
   `bgpfc-sys`. std already links glibc or musl, so declaring `socket`,
   `bind`, `sendto`, `recvfrom`, `setsockopt`, `getsockopt`, `close`,
   `setuid`, `setgid`, `setgroups`, and `getuid` adds no dependency. Rules:
   - Declare only what you use.
   - Take constants and struct layouts from the Linux uapi headers. Cite the
     header in a comment, for example `// <linux/rtnetlink.h>`.
   - Add a test that asserts `size_of`/`align_of` for every `#[repr(C)]`
     struct.
   - Wrap file descriptors in `std::os::fd::OwnedFd` immediately.
   - Do not use inline-asm syscalls, and do not shell out to `ip`.
5. **Linux only.** Gate `bgpfc-sys` and `bgpfc-fib` I/O on
   `#[cfg(target_os = "linux")]`. Do not add abstraction layers for other
   operating systems.
6. **Never crash on peer input.** Error handling is pragmatic. `unwrap()` is
   fine for genuine internal invariants, but a malformed message from a
   neighbor, a bad config file, or a bad control-socket request must become a
   typed error and the correct protocol reaction, never a panic. Slice
   indexing on wire data must be bounds-checked, either through a cursor type
   or `get()`. When you do `unwrap`, the reason must be obvious, or carry an
   `// invariant:` comment.

## 2. Workspace layout

```
Cargo.toml              [workspace], shared [workspace.lints], profile settings
rust-toolchain.toml     channel = "<current stable>", components = rustfmt, clippy, miri
crates/
  bgpfc-wire/           codec: header, OPEN, UPDATE, NOTIFICATION, KEEPALIVE,
                        ROUTE-REFRESH, path attributes, capabilities, NLRI.
                        Pure: &[u8] -> Result<T, DecodeError>, T -> Vec<u8>.
  bgpfc-fsm/            RFC 4271 §8 FSM. Pure: (State, Event, Instant) ->
                        (State, Vec<Action>). Never reads the clock, never
                        touches sockets.
  bgpfc-rib/            Adj-RIB-In per peer, Loc-RIB, Adj-RIB-Out per peer,
                        decision process (§9.1), update generation.
  bgpfc-policy/         prefix lists, AS-path regex (own engine), community
                        match, set actions, evaluation.
  bgpfc-filter/         the filter language of BIRD: lexer, parser, checked programs and
                        what runs them on a route. Pure.
  bgpfc-config/         lexer -> parser -> AST -> validated Config. Errors
                        carry line:col and a caret snippet. `bird/` reads files in
                        BIRD's language into the same Config (docs/bird.md).
  bgpfc-fib/            rtnetlink message encode/decode (pure, Miri-tested),
                        FIB reconciliation (desired vs. installed), the
                        read-only monitor of the kernel's routing table, and
                        flow specifications as nftables rules.
                        Uses bgpfc-sys for the sockets only.
  bgpfc-mrt/            RFC 6396 and RFC 8050: the records of MRT files, written and
                        read. Pure but for the `Read` a reader is given.
  bgpfc-bmp/            RFC 7854, RFC 8671 and RFC 9069: the messages of the BGP
                        Monitoring Protocol, written and read. Pure.
  bgpfc-sys/            unsafe FFI boundary: sockets, netlink, setsockopt,
                        TCP connect options, privilege drop, capability
                        inspection, network namespaces, memory.
  bgpfc-log/            leveled logger to stderr.
  bgpfc-control/        Unix-socket line protocol, minimal HTTP/1.1 server,
                        JSON writer (and a minimal JSON reader if needed).
  bgpfc-birdc/          the commands of BIRD's command line as version 3.4.1 has them, its
                        filter expressions, and the protocol of its socket. Pure. From its
                        documentation and what it answers: none of its code, which is GPL.
  bgpfc-rpki/           VRP set, RFC 6811 route origin validation, ASPA set and
                        path verification, the keys of routers and the signatures of
                        paths (RFC 8205), and the ValidationSource trait.
                        Pure: no sockets, no clock.
  bgpfc-rtr/            RFC 8210 RTR, and version 2: PDU codec (pure, Miri-tested), session
                        machine with injected time, and the client thread.
  bgpfc-igp/            what OSPF and IS-IS share: the checksum of ISO 8473, the
                        back-off of RFC 8405, next hops. Pure.
  bgpfc-ospf/           RFC 2328 and RFC 5340: OSPF for IPv4 and IPv6, with the
                        database, the sessions and the routes. Pure: no sockets,
                        injected time.
  bgpfc-isis/           ISO 10589, RFC 1195, RFC 5305 and RFC 5308: IS-IS for IPv4 and
                        IPv6, both levels, the same way.
  bgpfc-rip/            RFC 2453, RFC 2080, RFC 2091 and RFC 4822: RIP for IPv4 and
                        IPv6. Pure: no sockets, injected time and randomness.
  bgpfc-radv/           RFC 4861 §6.2, RFC 4191 and RFC 8106: router advertisements.
                        Pure: no sockets, injected time and randomness.
  bgpfc-babel/          RFC 8966, with RFC 8967, RFC 9229 and RFC 9616: Babel for IPv4 and
                        IPv6, with authentication and costs by delay. Pure: no sockets,
                        injected time and randomness.
  bgpfc-crypto/         MD5, SHA-1, SHA-2, HMAC and BLAKE2, for the authentication of
                        protocols that carry their own, and ECDSA with P-256 for
                        BGPsec. Pure.
  bgpfc-bfd/            RFC 5880 to 5883: packets, SHA1 authentication, the session
                        machine and the table of sessions. Pure: no sockets,
                        injected time and randomness.
  bgpfc-sidecar/        Routinator supervision: a child process spawned and
                        restarted through std::process::Command.
  bgpfcd/               daemon binary: wiring, threads, signals.
  bgpfc-igpd/           the IGP daemon: raw and packet sockets, interfaces, the kernel's routes,
                        its configuration and its commands (docs/igp.md).
  bgpfcctl/             CLI binary.
  bgpfc-prof/           profiling instruments: counters, log2 histograms, span
                        timers, /proc memory, the report line. Linked only
                        through the `profiling` features (docs/PROFILING.md).
  bgpfc-bench/          dev tooling, never linked by the daemon: bgp_loadgen,
                        bgp_bench, the MRT replay, std-only micro-benchmarks.
fuzz/                   cargo-fuzz crate, NOT a workspace member. Nightly allowed.
                        seeds/ and checks/ are also replayed by `cargo test`.
interop/                dev-only crate: drives BIRD / FRR / GoBGP in network
                        namespaces or containers, with RTR caches (StayRTR and
                        a stub of its own) and a fake Routinator. Not a
                        workspace default-member.
benches/ (per crate)    criterion benches as dev-dependencies.
bench/results.csv       bgp_bench history; machine-specific, git-ignored.
scripts/                build.sh (what to install), check.sh, check-deps.sh, miri.sh, calls.py,
                        lab.sh (docs/lab.md)
contrib/                bgpfcd.service, example configs; examples/ has complete
                        ones, which the tests load.
docs/                   config.md (grammar), control.md (CLI + HTTP API), igp.md,
                        bird.md (running BIRD's files and commands),
                        hardening.md,
                        lab.md, PROFILING.md, design notes.
COMPLIANCE.md           RFC requirement matrix (see §6).
```

The dependency direction is strictly downward:
`bgpfcd → {control, rib, policy, fsm, config, fib, log} → wire`, and `fib → sys`.
Route origin validation adds `rpki → {wire, crypto}`, `rtr → {rpki, wire, log}`,
`sidecar → {sys, log}`, `rib → rpki`, and `config → rpki`, so that the
configuration reads validation states and enforcement modes as `bgpfc-rpki`
spells them; `bgpfcd` may depend on all three. BFD adds `bgpfcd → bfd → crypto`,
both without `wire`, the IGP
`igpd → {ospf, isis, rip, radv, babel, config, control, fib, policy, sys, log}` and `{ospf, isis} → {igp, crypto,
wire}`, `{rip, babel} → {crypto, wire}`, `radv → wire` with `config → isis` for its system IDs, areas and levels and
`config → {rip, radv, babel}` for the settings of their interfaces, MRT files `{bgpfcd, bench} → mrt → wire`, and BMP
`bgpfcd → bmp → wire`, `rib → sys` for a hint to the processor alone (`fetch`), and BIRD's commands `{bgpfcd, igpd, bgpfcctl} → birdc → filter → wire`,
with the filters of its files `{bgpfcd, igpd, policy, config} → filter`; `policy → log` for what those
print, and `config → log` for its levels and targets.
`wire`, `fsm`, `policy`, `config`, `rpki`, `rtr`, `bfd`, `mrt`, `bmp`, `filter`, and `birdc` must not
depend on `sys`. Keep protocol logic pure so it can be tested without sockets or time.
`bgpfc-prof` is a leaf below `wire`; `wire`, `rib` and `bgpfcd` reach it only
through their `profiling` feature, so a default build does not link it.
`bgpfc-bench` sits on top and only `bgpfcd`'s tests depend on it.

The crate names and boundaries above are the plan. Changing them, for example
by merging two crates, is fine if it is justified in the PR description and
this file is updated in the same PR.

## 3. Architecture

**Threading model: threads and channels, and whoever has the work does it.** There is
no async runtime and no hand-rolled epoll. To wake a thread takes longer than most of what is
done with one change (`docs/PROFILING.md`), so what comes while nothing waits goes on without:
from the neighbor to the RIB on the thread that has read it, and to other neighbors on the RIB
thread. Under load everything goes by the queues, from thread to thread.

- **Listener thread**: `TcpListener` on the configured addresses. When it
  accepts a connection, it identifies the peer by remote address and hands the
  `TcpStream` to the coordinator. Before that it sets the neighbor's TTL on
  the accepted socket (1 for an external neighbor without `multihop`; the
  SYN-ACK has already left with the listener's) and its keys, which the
  listener has too (TCP MD5, TCP-AO), and it closes a connection
  to another local address than the neighbor's `local-address`. A
  connection from an address with no neighbor, in the range of a
  `dynamic-neighbors`, goes to the coordinator, which adds the neighbor to
  its configuration as a reload would and takes it out again once it has
  had no session for a while (`dynamic.rs`).
- **Peer thread** (one per configured neighbor), and one that reads for each connection
  (`reader.rs`). The `TcpStream` and that peer's `bgpfc-fsm` state sit behind a lock of
  the peer's own (`seat.rs`), and one thread at a time deals with them: the reader with what
  it has read, unless there is much, which it leaves to the peer thread; the peer thread with
  timers and its queue; a RIB thread that writes a few UPDATEs, which only tries the
  lock and wakes the peer thread if it cannot have it. What is said here of the peer thread is
  true of whichever has the lock. No RIB thread may ever wait for it: who has it may wait for the
  RIB. The peer connects through `bgpfc_sys::TcpConnect`,
  with the neighbor's TTL and bound to its `local-address`, since std's
  `TcpStream` can do neither.
  - The peer thread sleeps until the next deadline, and is woken if that comes sooner.
    Time spent waiting for the RIB does not count for the Hold Timer (`Fsm::held_up`).
  - Each decoded message becomes an FSM event, and the actions the FSM returns
    are executed (send, close, connect, notify the RIB).
  - It sends `RibMsg::{PeerUp, Update, PeerDown, RouteRefresh}` to the RIB
    thread and receives `PeerCmd::{Send(Vec<u8>), Stop, Clear}`.
  - It never waits in a write. What the neighbor does not take at once stays with
    the connection (`peer.rs`, `Unsent`) and is tried again, while the thread goes on
    with what comes in: two routers that send each other a table and read nothing
    meanwhile would wait for each other for ever. The `SendHoldTimer` (RFC 9687) ends the session of a neighbor
    that takes nothing.
  - A panic in it is contained: the session ends with a Cease (RFC 4486 §4,
    Administrative Reset) and a `PeerDown`, and the thread starts again as new
    after a minute (`peer.rs`, `recover`). §1.6 stands all the same: input
    must not cause one.
- **Panics elsewhere**: bgpfcd cannot go on without the RIB, FIB and kernel
  threads, so a panic in one ends it (`vital.rs`), for the service manager
  to restart.
- **Connection collision (§6.8)**: resolved by the coordinator, which owns the
  peer table and can see both connections.
- **RIB threads**: the table is in as many parts as `threads` says, or as there
  are cores (`cores.rs`). Each part is a whole `Rib` that has every route to
  some blocks of addresses (`bgpfc-rib`, `shard.rs`) and one thread that owns it:
  what follows of "the RIB thread" is true of each. In front of them the **hub**
  gets every `RibMsg` in order and hands it on in that order, on its own thread or, for
  UPDATEs while it has nothing to do, on that of the peer (`cores.rs`, `tell`): to one part what is
  about a destination, to all what is about a session, the kernel's table or the
  configuration. Peer threads take their UPDATEs apart themselves, so that the
  hub's work does not grow with the routes. Behind them the **gatherer** puts
  together what the parts say of one thing: answers, and the lines of the log
  (`bgpfc-rib`, `join.rs`). The parts share counts and marks
  of a session (`Joint`): the routes for its limits, and who of them sends an
  End-of-RIB, BoRR or EoRR for all. And they have the attributes that an UPDATE for
  several of them came to, which never change, once and not once each: the first to
  make a set leaves it for the others beside the message (`bgpfc-rib`, `pool.rs`,
  `Common`), with no lock. After a change of import policy they find each other's
  new sets in one map until all routes are judged, the only thing of the table
  that has locks. No other route data is shared. What has to look at several destinations at
  once keeps the table in one part (`cores::alone`), and then there is neither
  hub nor gatherer.
- **RIB thread**: the only owner of all RIB state of its part. It runs import policy, the
  decision process, export policy, and update generation. It sends outbound
  UPDATEs to peer threads and route deltas to the FIB thread. **There is no
  `Mutex` around RIB data.** It also keeps the copy of the kernel's table
  that next hops resolve in (RFC 4271 §9.1.2), and an index from each next
  hop to the destinations with a route through it, so that a change of the
  table decides again only those destinations. Peers with a session alike and one
  export policy that does not ask who they are, whose updates are not paced, are
  told the same but for their own routes: `bgpfc-rib` (`groups.rs`) works that out
  and encodes it once, and their threads share the octets (`outbox.rs`).
  A destination is nowhere near the processor, so what the next UPDATEs look at is fetched
  before their turn, 32 destinations at a time (`bgpfc-rib`, `ahead.rs`).
- **Planes** (`planes.rs`): a file in BIRD's language may have several tables of a kind
  (`docs/bird.md`, "Tables"). Each beside the main ones has a RIB thread and a FIB thread of its
  own, which know nothing of the others, with a configuration of its own
  (`bgpfc_config::bird::Settings::planes`), in which the filters of a `pipe` follow those of the
  protocols whose routes come through it. The main RIB thread is told everything and hands on what
  concerns a plane, in its order; nothing goes the other way but the answers to what it asks.
  Two of them, one for IPv4 and one for IPv6, may have one table of the kernel's: each FIB then
  leaves the other family alone (`Fib::leaving`).
- **FIB thread**: owns the netlink socket. It reconciles the desired routes
  from the RIB against the routes actually installed. In dry-run mode it logs
  the netlink operations it would perform and stops there. In install mode,
  when the kernel thread asks (`RibMsg::VerifyFib`, passed on in order as
  `FibMsg::Verify`), it dumps the kernel's routes of its protocol and puts
  back what the kernel removed without a notification (`Fib::verify`).
- **Kernel thread**: owns a second netlink socket, subscribed to the route,
  link and address groups before it dumps. `main` reads the kernel's main
  table through it before the RIB thread exists, so no route is judged
  without one; the thread then forwards the changes to the RIB thread
  (`RibMsg::Kernel`), keeping only the routes a next hop may resolve
  through: not bgpfcd's own (its protocol number). A default route is one of
  them, which the RIB uses where nothing else matches, as BIRD does, unless
  `resolve-via-default no` is set.
  It keeps them as the kernel holds them (`bgpfc_fib::mirror`), every
  route at a destination and metric in the kernel's order, placed by the
  notifications' `nlmsg_flags`, and hands the RIB, which keeps one a
  destination and metric, the one the kernel uses there when it changes.
  It hands on together, by their net effect, the notifications that come
  within 10 ms of the first of a batch. It reads the table whole again
  when notifications were lost (`ENOBUFS`), when an interface goes down or
  away or an IPv4 address is removed, since IPv4 then drops routes without
  a notification each, and when a change cannot be placed for sure (a
  route of bgpfcd's among others' at one destination and metric): 100 ms
  after the first cause and a second after the read before at the
  earliest, and again, after a pause that doubles up to a minute, while a
  read is not the whole table. It tells the peer threads of neighbors that are
  `direct` in a file of BIRD's (`link.rs`) when their network or its carrier goes, which
  ends the session. After a whole read that any of those but
  the startup asked for, it has the FIB check its routes
  (`RibMsg::VerifyFib`). It never writes to the kernel, in dry-run and
  install mode alike.
- **Flowspec thread** (`flowspec.rs`): has the kernel filter traffic as the
  flow specifications in the Loc-RIB say, with nftables rules in tables of its
  own (`bgpfc_fib::filter`), written anew in one transaction at each change. The
  RIB thread only rings a bell, and the thread asks it for the rules. It does
  nothing but log unless `flowspec { install yes; }` is set.
- **BGPsec** (`bgpsec.rs`): a peer thread checks the signatures of the paths it
  receives, before the RIB thread sees them, and makes the one that the RIB thread
  left open in a path it sends. The keys to check with come with the VRPs. When they
  change, the RIB thread finds the routes concerned, and one more thread checks those
  again (`RibMsg::Checked`).
- **BFD threads** (`bfd.rs`): one owns every BFD session and sends its
  packets; one more for each UDP socket they arrive on, open while a
  neighbor with `bfd` needs it and a little longer, hands them over through a bounded queue. A
  peer thread says when its BGP session is up, which starts the BFD
  session; a session that fails tells the peer thread through its handle
  (`PeerHandle::path_failed`), which interrupts a blocked write too. OSPF of a file in
  BIRD's language has sessions there as well (`igpd.rs`), and so have the file's own
  neighbors and the routers of static routes with `bfd` (`lookout.rs`): the kernel thread says
  where our addresses are, and one more thread hands on to the RIB which routers answer.
- **Control thread(s)**: the Unix-socket server and the HTTP server. They
  query the RIB and coordinator through request/response channels, for
  example `(Query, mpsc::Sender<Reply>)`. They never read shared state
  directly, but for the `Brief` that each peer thread leaves in its handle
  whenever its session changes, so that a list of thousands of neighbors wakes
  none of their threads. What is asked of several threads is asked of all before the
  first answer is waited for. On a Unix socket a few threads wait for clients and
  answer them themselves (`control::Clerks`).
- **MRT threads** (`mrt.rs`): one writes the updates, which the peer
  threads encode and queue, bounded by octets: a full queue loses records,
  counted and logged, and holds no session up. The other asks the RIB
  thread for the Adj-RIBs-In, a page at a time, and writes the table to a
  file it renames when it is whole. Files are opened after the privilege
  drop.
- **BMP threads** (`bmp.rs`): one for each monitoring station, which
  connects to it and writes what is in its queue. The RIB thread alone
  fills the queues (`bmp/feed.rs`), so that sessions and routes stand in
  them in the order things happened: the tables a page at a time as the
  station takes them, the changes at once. A queue is bounded by octets and
  the RIB thread never waits for one: a full queue ends the station's
  session, never a BGP session, and the next one tells everything anew.
- **Freed memory** (`shrink.rs`): once the Adj-RIBs-In hold half the routes
  they did, the RIB thread has the C library return what is free to the system
  (`malloc_trim(3)`; glibc gives nearly none back by itself). So does the
  coordinator once a hundred dynamic neighbors have gone. That leaves alone what
  is free at the end of each thread's heap, of which glibc is told at the start
  to keep no more than a mebibyte (`mallopt(3)`). And once things are calm after much
  has changed, once a minute at the most: a table that keeps its size leaves holes too.
  That is done once more after the longest advertisement interval in use, when pacing has
  forgotten the load.
- **UPDATEs that are done with** (`spent.rs`): the RIB threads hand them back, a list at a time and
  without waiting, to the peer thread that decoded them, which frees them. glibc would give
  their memory to what a RIB thread asks for next, and the table would lie all over the heaps
  of the peer threads.
- **Why a session ended** (`ended.rs`): the peer thread keeps it in the words that
  BIRD's commands have.
- **Convergence** (`convergence.rs`, `lifecycle.rs`): the RIB thread follows
  when the neighbors have sent their routes and the FIB thread has installed
  them, and tells the coordinator once a start, which tells systemd and runs
  the operator's programs, each on a thread of its own that waits for it. A
  stop with such a program or a drain goes through stages in the
  coordinator's loop, which goes on serving meanwhile.
- **Signals**: std has no signal API, so `bgpfc-sys` installs a minimal
  `SIGTERM`/`SIGHUP`/`SIGINT` handler that only writes to a self-pipe or sets
  an `AtomicBool`. Everything else happens on normal threads. The self-pipe
  is created close-on-exec (`pipe2(O_CLOEXEC)`), so no child inherits it.
  The sidecar and the hooks each wait for their own child: nothing in
  bgpfcd may ignore
  `SIGCHLD`, call `waitpid(-1)` or run a reaper thread, or the sidecar loses
  its child (`bgpfc-sidecar`, `Sidecar`, "Threads").
- **Backpressure**: use bounded `mpsc::sync_channel` between peer threads and
  the RIB thread. A slow peer must not be able to grow memory without bound.
  Outbound queues per peer are bounded too. A whole table goes to a
  peer in pages, bounded in routes and in octets, the next one when it has room (`bgpfc-rib`, `walk.rs`), so
  that a slow one is not behind before it has begun. A peer that falls behind with reading
  keeps its session, and it is logged: its queue is left alone, and the RIB thread keeps each
  destination that changes once, with what the peer has of it, to tell it of the latest once
  it has read what waited (`bgpfc-rib`, `behind.rs`), so that this is bounded by the table.
  Never drop updates silently.
  A slow kernel holds up nobody: changes that find the FIB thread's queue full wait in
  the RIB thread (`fib_queue.rs`), those of one destination made one, so that they are
  bounded by the table.

**The IGP daemon** (`bgpfc-igpd`) is a process by itself, so that a fault in it
leaves BGP alone. Its main thread owns every engine (`Ospf` of `bgpfc-ospf`, `Isis` of `bgpfc-isis`,
`Rip` of `bgpfc-rip`, `Babel` of `bgpfc-babel`, and `Radv` of `bgpfc-radv`, which has no routes to give),
each behind the trait `Speaker` (`speaker.rs`), which
is given packets, interfaces and the time, and gives back what to send, which
routes changed and what to log. One thread reads the socket of each
interface, a raw one or for RIP one of UDP, one follows the interfaces (`bgpfc-fib`, `interfaces.rs`), one the
kernel's routes if some are redistributed, and one changes the kernel's routes,
which carry protocol 188 or 187 and metric 110. bgpfcd knows it by those routes alone.
For the `ospf`, `rip`, `radv` and `babel` protocols of a file in BIRD's language bgpfcd starts one itself (`bgpfcd`, `igpd.rs`),
which then has no thread for the kernel's routes: what it finds goes to the RIB thread (`Rib::learn`), and
what policy has it tell its neighbors of comes back (`Rib`, `igp.rs`), which for RIP and Babel are their own routes too, a line for each
(`bgpfc-control`, `igp.rs`; `bgpfc-igpd`, `under.rs`).

**Address families.** Everything that is done with a route is written once, for
IP prefixes and for the destinations of other families alike:

- `bgpfc_wire::nlri::Codec` reads and writes the NLRI of a family whose
  destinations are no IP prefixes, as canonical octets, one module each
  (`link_state.rs`). Such a family needs a codec, a name in
  `AddressFamily::KNOWN`, fuzz seeds and its rows in COMPLIANCE.md.
- The RIB numbers those destinations (`bgpfc-rib`, `names.rs`), and keeps
  routes to them by that number, `Prefix::Object`. Numbers are the RIB's own:
  no message or listing has one.
- What an NLRI says besides the destination, a label or an EVPN gateway, belongs
  to the route: `PathAttrs::nlri_rest`, handed on as it came with the next hop
  it came with.
- Routes of VPNs go only to the peers that asked for one of their route targets
  (RFC 4684, `bgpfc-rib`, `members.rs`).
- A route that is not to forward packets by is `Forward::Nowhere`: its next hop
  need not resolve, and what is about IP prefixes alone (origin validation,
  ASPA, the Only to Customer attribute) passes it by.

**Time.** Use `std::time::Instant` for timers and `SystemTime` for log
timestamps, MRT files and BMP only. FSM and RIB code receive `now: Instant` as an argument so
tests can drive time deterministically.

**FIB.**
- Routes use rtnetlink with `rtm_protocol = 186` (RTPROT_BGP, configurable)
  in the main table.
- At startup, the FIB thread dumps the routes that carry our protocol number,
  diffs them against the (empty) desired set, and removes the stale ones.
  Those of a family some neighbor has `graceful-restart yes` for stay until
  route selection for the family is no longer deferred (RFC 4724 §4.1, step
  18); the reconcile then removes the ones not learned again.
  Never touch routes with another protocol number.
- A route not installed yet goes in with `NLM_F_EXCL`, so that another
  program's route with its destination and metric (20, zebra's too) stays:
  the kernel answers `EEXIST` and the route waits, reported as a failure,
  until the RIB offers it again once that route leaves the kernel's table.
  A route of ours whose hop changes replaces itself (`NLM_F_REPLACE`), with
  no moment without a route.
- `mode dry-run | install` comes from config, can be overridden with a CLI
  flag, and can be toggled at runtime through the control channel. **The
  default is dry-run.** Switching from dry-run to install performs a full
  reconcile.
- The best path of a prefix, or with `maximum-paths` up to 64 that are level
  with it through RFC 4271 §9.1.2.2 e) (`bgpfc-rib`, `multipath.rs`), as one
  route with `RTA_MULTIPATH`. Do not use nexthop objects or groups. The
  reconcile compares the whole set of hops with their weights. What is
  advertised is the one best path all the same.
- A route goes in through the hop its next hop resolves to: the gateway and
  interface (`oif`) of the kernel route that resolves it, or the next hop
  itself on a connected network, with its interface. A delete the kernel
  answers `ESRCH` is done: the kernel removed the route itself.

**Privileges.** Support both modes described in the README:

- **Capabilities (recommended).** At startup, parse `CapEff` from
  `/proc/self/status`. Do not use FFI for this. Fail with a clear message
  that names any capability that is missing and needed.
- **Root, then drop.** Open listeners and the netlink socket first. Then call
  `setgroups` → `setgid` → `setuid`, and verify that `setuid(0)` now fails.
  The FIB thread, and the flowspec thread if it enforces rules, alone keep a
  capability over it, `CAP_NET_ADMIN` (`fib::keep_net_admin_over`): the kernel asks it of the
  thread that sends a change of routes or rules, whoever opened the socket.
- **Network namespace** (`netns`, `--netns`). Join it first, in both modes:
  on the main thread while it is the only thread, before any socket is
  opened and before the privilege drop, as `setns(2)` acts on the calling
  thread and needs `CAP_SYS_ADMIN`. Check for the capability first, verify
  the join from `/proc/thread-self/ns/net`, and drop `CAP_SYS_ADMIN` right
  after it, root or not. Any failure stops the start.

**VRFs.** One bgpfcd is of one VRF of the kernel's (`vrf`), as it is of one
network namespace: its listeners, its sessions and BFD are bound to the VRF's
interface (`SO_BINDTODEVICE`), and its table is the FIB's and the one that next
hops resolve in. RTR, BMP and HTTP stay in the default VRF. The routes of a
VPN are turned into those of the VRF and back at the RIB's edge
(`bgpfc-rib`, `edge.rs`), so that nothing within knows of them; their next
hops resolve in the main table, which a second kernel thread follows, and a
hop has with it what packets are put into (`bgpfc_wire::encap`). What
packets come to us in is led into the VRF by the FIB thread
(`bgpfc-fib`, `arrivals.rs`).

A file in BIRD's language may have several VRFs. The table of each is a plane, or the main one, with a
kernel thread of its own that reads the VRF's table (`kernel.rs`, `Tables::of_vrf`), and each
neighbor says with its device which it is in (`Config::device_of`), which has a listener of
its own. The `l3vpn` protocols take routes between those tables and that of the VPNs, which
is a family of the main RIB (`bgpfc-rib`, `crossing.rs`): the RIB thread that has the route works out
what it is on the other side, its way with it, since the next hop can be looked for only where it is
from, and leaves it at the place of the other thread (`bgpfcd`, `crossroads.rs`). There the last word on each
destination counts, so that a place is bounded by the table and no RIB thread waits for another.

**Labels** (`mpls`). Routes that come with labels are routes to IP prefixes like
others, with the label beside them. Every next hop that a route is used with has
a label of ours (`bgpfc-rib`, `labels.rs`), which the FIB thread has the kernel
swap; the RIB thread is the only one that gives any. In BIRD's language routes have the
labels, not next hops (`fec.rs`): a protocol with an `mpls` channel gives each route one after its import
policy, as the route's label policy says, and there is a route of our own to each label, of the family
`AddressFamily::LABELS`, which is no family of a neighbor's.

Ship `contrib/bgpfcd.service` with the ambient-capabilities setup.

**Control plane.**
- `bgpfcctl` speaks a line-oriented request/response protocol over a Unix
  socket. Document it in `docs/control.md`.
- BIRD's commands (`bird.rs`, on `bgpfc-birdc`), for `birdc` over a socket of its own and
  for `bgpfcctl`: the words, the numbers and the layout of BIRD 3.4.1, put together from
  the reports that bgpfcctl's own commands show. BIRD is under the GPL: nothing of its
  code or its help is copied.
- The HTTP server is hand-written HTTP/1.1 and JSON-only:
  - Bind to loopback only. Reject a non-loopback `listen` address at config
    validation.
  - Write endpoints return 403 unless `writes yes;` is set.
  - If a token file is configured, require `Authorization: Bearer`.
  - Cap request size, header count, and connection count, and set read
    timeouts.
  - There is no TLS.
- JSON output is produced by a small writer in `bgpfc-control` that handles
  escaping correctly. Test it against a reference parser in dev-dependencies
  if useful.

**Profiling** (`docs/PROFILING.md`).
- Every hook is a `#[cfg(feature = "profiling")]` statement that only
  observes: it never changes a result, a protocol decision or the default
  build. Counters and histograms are relaxed atomics in `bgpfc-prof`.
- Profiling builds read the clock in `wire` and `rib` for histograms only;
  the FSM is not instrumented and stays clock-free.
- Report lines go to stderr as `msg="profile"` log lines whatever the log
  level, and to `bgpfcctl stats`; never over HTTP or the network.

**Logging.**
- `bgpfc-log` writes one line per event to stderr, in this format:
  `2026-10-03T12:34:56.789Z INFO  msg="session established" peer=198.51.100.1 hold=90`.
  `msg` comes first and is always quoted; fields follow in call order and
  are quoted only when they contain whitespace, `"`, `\` or `=`.
- Levels are `error`, `warn`, `info`, `debug`, and `trace`.
- Timestamps are UTC, formatted by hand from `SystemTime`, because std has no
  date formatting.
- No global allocator tricks and no `log` crate facade.

**Config.**
- The config language is block-style, in the spirit of BIRD and OpenBGPD. The
  README shows an example.
- `docs/config.md` holds the grammar in EBNF and is authoritative. Update it
  in the same commit as any parser change.
- The parser reports every error with `file:line:col`, and recovers enough to
  report several errors in one pass.
- Validation is a separate pass after parsing. It checks:
  - undefined policy or prefix-list references;
  - duplicate neighbors;
  - that every neighbor has an import and an export policy;
  - that the HTTP listen address is loopback.
- Reload is triggered by SIGHUP or `bgpfcctl reload`. It diffs the old and new
  config, applies only what changed, and resets only the sessions whose
  session parameters changed. Policy-only changes are applied on the RIB
  thread without a reset: a changed export policy to the Loc-RIB, and a
  changed import policy to the routes the Adj-RIBs-In kept, held ones
  included (RFC 4271 §3 (a), `Rib::reimport`), some destinations at a time, so that
  other messages are handled meanwhile. So is a changed export policy, neighbor by
  neighbor, which is a walk through the table (`bgpfc-rib`, `walk.rs`): what the walk has
  not come to is exported by the old policy still, whatever changes. And so is validation
  data that may concern every route, as the first whole set does (`Rib::validation_changed`). The RIB does not keep the
  routes an import policy rejected whatever their validation state, so
  that `maximum-prefix` bounds a filtered peer's memory. For a changed
  import policy it therefore sends a route refresh (RFC 2918), where the
  peer supports it, for each family in which import policy dropped a
  route since the session came up or the family was last asked for. A
  route refresh names only the family (RFC 2918 §3), so the peer sends
  all of it again: under an import policy that rejects any route at all,
  every change of it asks. An export change sends none.

**BIRD's files.** `bgpfc-config` tells by the text which language a file is in. One of BIRD's
is lowered into the same `Config`, so that nothing else knows of it, but for what our own
language has no words for (`Neighbor::also`, `Config::bird`) and the filters, which
`bgpfc-policy` runs (`bird.rs`). What cannot be done as BIRD does is an error at its place, and
what makes no difference a warning: nothing is passed over in silence. The reference is the
behavior of BIRD 3.4.1; its code is GPL and none of it is copied, nor are its texts. A change here
is compared with BIRD itself: the same file in both, what each sends and installs, and what
each answers.

**Policy (v1).**
- Per-neighbor `import` and `export` policies are ordered lists of terms.
  Each term has match clauses and then actions. A term ends with `accept`,
  `reject`, or `next`. If no term decides, the route is rejected.
- Match clauses: `prefix`, `prefix-list` (with `ge`/`le`), `as-path` regex,
  `community`/`ext-community`/`large-community`, `origin`, `neighbor`, and
  `rpki` (the RFC 6811 validation state).
- Set actions: `local-pref`, `med`, add/remove/replace communities (all three
  kinds), `as-path prepend`, `next-hop self`, and, in import policies only,
  `rpki` (the validation state the route is used with, RFC 6811 §3).
- The AS-path regex engine is our own. Operators match on ASN tokens, not
  characters: `^ $ . * + ? [ ] ( ) |` and `_`. Build it as a Thompson NFA or
  a backtracker with a step limit, so that pathological patterns cannot hang
  the RIB thread.

## 4. Protocol rules

- **Implement to the RFC text, not to another daemon's behavior.** Where an
  RFC is ambiguous, follow what BIRD and FRR do. Document it in a
  `// NOTE(interop):` comment and in COMPLIANCE.md.
- **Cite the section on every rule**: `// RFC 4271 §6.3: ...`,
  `// RFC 7606 §7.3`. This applies to every check, every NOTIFICATION
  code/subcode choice, every timer default, and every decision-process step.
  A reviewer must be able to trace each line of protocol logic to its source.
- **Error handling (RFC 7606).** Classify every attribute error as one of
  session reset, treat-as-withdraw, attribute discard, or AFI/SAFI disable.
  Do not reset a session where 7606 says treat-as-withdraw.
- **NOTIFICATIONs** use the exact code/subcode from RFC 4271 §6, 4486, 6608,
  and 7606, and carry the correct data field.
- **Cease / Shutdown** messages follow RFC 9003. `bgpfcctl` can send a shutdown
  communication string.
- **Send hold timer (RFC 9687).** Implement it. A peer that stops reading must
  not wedge us.
- **AS_SET (RFC 9774).** Never generate AS_SET. Treat received AS_SET per
  9774.
- **AS 0 (RFC 7607).** Implement as specified.
- **Extended messages (RFC 8654).** Negotiate the capability. The maximum
  message length is 4096 bytes unless both sides advertise it, in which case
  it is 65535. This applies to encode and decode alike.
- **4-octet ASN (RFC 6793).** Full support, including AS4_PATH/AS4_AGGREGATOR
  reconstruction for old speakers, and AS_TRANS.
- **Address families in v1**: IPv4 unicast and IPv6 unicast. That includes
  IPv6 link-local next hops (RFC 2545) and IPv4 NLRI over an IPv6 next hop
  (RFC 8950).
- **RTR transport (RFC 8210 §9).** RTR runs over plain TCP, the one
  transport §9 makes mandatory to implement. The protected transports §9
  lists (SSH, TLS, TCP-AO, IPsec) are out of scope, but for TCP MD5, which a
  file in BIRD's language may ask for (`client::Config::connector`). §9 requires a
  router and a cache on unprotected TCP to share a trusted, controlled
  network, so operators keep the cache on loopback or a trusted network.
  `docs/config.md` says so next to the `rpki` block. Every connection has
  TCP keep-alive on (§9: routers "SHOULD enable keep-alives when
  available"), with the `rpki` block's `tcp-keepalive` times. `bgpfc-rtr`
  must not depend on `bgpfc-sys` (§2), so `bgpfcd` sets it through the
  client's per-connection hook, `client::Config::check`, which runs on
  each new connection before its first PDU, and again on the connection
  in use (`Client::check_again`) when a reload changes the times.

## 5. Testing and verification

**Every change ships with tests.** The level of testing depends on the layer:

| Layer | Required |
|---|---|
| `bgpfc-wire` | Unit tests with byte vectors copied from the RFCs and from real captures. `proptest` round-trips (`decode(encode(x)) == x`, and `encode(decode(b)) == b` for canonical inputs). A fuzz target per top-level decoder. The seeds of `fuzz/seeds/update`, malformed UPDATEs and every input that once broke the decoder, replayed by `cargo test` with the reaction each must meet. Miri. |
| `bgpfc-fsm` | Table-driven tests covering every (state, event) pair in RFC 4271 §8.2.2, with injected time. |
| `bgpfc-rib` | ASPA: each mode on a leaked route, the direction by role, a change of the records or the mode. Decision-process tests per step of route selection, the validation step of `prefer-valid` included (§9.1.2.2), and a proptest of route selection against a model of §9.1.2.2's elimination. Tests that hold and release routes per `enforcement` mode and per state import policy sets. Proptest invariants: Loc-RIB is a function of the Adj-RIBs-In, policy and the `enforcement`, and is independent of arrival order; after a change of import policy applied from the Adj-RIBs-In, with the route refresh it asks for answered, it equals a RIB built under the new policy. Interior costs: the nearer exit, and a change of the cost. Next-hop resolution against a kernel table: held and released routes, longest match and lowest metric, through a default route only if told to and never through our own, nor by a route that hides the way to its next hop, the hop installed, the RPKI holds first; proptests that the lookup matches a linear scan, that the next-hop index is exactly the routes' next hops, and that the Loc-RIB is a function of the kernel table too. The slabs that have the routes: a proptest that they have the slices of the destinations and no others whatever happens to a table, which a debug build checks of every table at its end, and that one that shrinks gives its room back. Graceful restart: stale routes kept, replaced and removed, deferred route selection, and a proptest that stale routes end as if deleted and learned again, long-lived ones included. Flow specifications: who may have which traffic filtered, and a proptest that following the unicast routes gives what looking at all of them would. Route reflection: the RFC 4456 §6 table, the attributes a reflected route carries, routes that come back, and what export policy cannot change. Multipath: which routes share, per step of route selection, the limits, the weights, and that the hops the FIB is given are a function of the routes, in the proptests of arrival order and of the kernel table. |
| `bgpfc-policy` | Regex engine tests, including pathological-pattern step-limit tests. Filters that ask for the validity of other origins and of paths: a proptest that new VRPs and ASPA records give what they would have from the start. A fuzz target. |
| `bgpfc-filter` | Expressions with what `eval` of BIRD 3.4.1 answers to each, whole filters on a route of the tests' own, every error with its place, and proptests that no text and no octets are a panic. |
| `bgpfc-config` | Golden tests: input file → AST/debug output, and input file → error message snapshot. A fuzz target. |
| `bgpfc-filter` | Expressions with the values that BIRD 3.4.1 gives (`tests/expressions.txt`), whole filters and functions, what is refused, and that no text makes the reader or the runner panic. |
| `bgpfc-fib` | Netlink encode/decode tests against byte captures from `ip -d monitor` or strace. Miri on the pure parts. A reconcile-logic proptest, and one of the table of installed routes against a `BTreeMap`. Flow specifications: the compiled nftables rules run on packets by an interpreter, against what RFC 8955 says of rule and packet. |
| `bgpfc-sys` | Layout assertions. Real-socket tests where no privileges are needed. Mark tests that need privileges `#[ignore]`, and document how to run them. |
| `bgpfc-rpki` | Validation vectors from RFC 6811 §2 (the Route Origin ASN for each kind of final segment; Covered and Matched), the RFC 6483 §2 outcome table and §4 AS 0 ROAs, and the RFC 9319 §3 maxLength examples, covering NotFound, Valid, and Invalid by origin AS and by prefix length in both families. VRP bounds from RFC 8210 §5.1, §5.6 and §5.7. Proptests that check validation against the RFC 6811 §2.1 pseudo-code run over a plain list, VRP insert and remove against a set model, and that validating again only the routes `AffectedPrefixes` names, a merged backlog of changes included, gives the states validating every route gives. For ASPA: the provider list rules, the authorization function, both procedures of draft-ietf-sidrops-aspa-verification-29 on paths worked out by hand, and a proptest against the definition of its §5.2. For signed paths: the examples of RFC 8608 §A.3 and §A.4, and every part of what is signed changed. Miri, since the RTR decoder fills its VRP set. No fuzz target: the crate decodes no bytes. |
| `bgpfc-rtr` | Unit tests with PDU byte vectors laid out as in the figures of RFC 8210 §5 and RFC 6810 §5, and from a capture of a real version 0 session. `proptest` round-trips of the codec, and framer properties: the same PDUs, and the same error, however the stream is cut. Fuzz targets for the PDU decoder and framer and for the client session. Miri. Version 2: the ASPA PDU, its own size limit, which errors flush the data, and the fallback to version 1. Table-driven session tests with injected time: every PDU type and every transport and timer event in every state, then the RFC 8210 §8 sequences, the §7 version fallback, the §6 timers and stale data. A proptest of the session against a simulated cache that updates, restarts, goes away and runs out of data: every commit is a whole set the cache held, and the session ends in sync with it. Client tests against an in-process cache served from a std `TcpListener`. |
| `bgpfc-bfd` | Packets laid out as in the figures of RFC 5880 §4, every discard of §6.8.6, SHA-1 on the RFC 3174 vectors, and what the key did not sign refused. Session tests with injected time: every state against every state of the neighbor, the timers and the Poll Sequences of §6.8.3. Proptests of two sessions against each other: Up while the path works, Down once it does not, and recovery from loss. A fuzz target for packets and sessions, whose seeds `cargo test` replays. Miri. |
| `bgpfc-ospf` | Packets and LSAs as in the figures of RFC 2328 §A and RFC 5340 §A, under Miri, and what of a packet is refused. Simulated networks with a clock of their own, in both versions and with IPv4 in version 3: elections, links cut with and without a word, routers that start again, with help and without, keys, areas, ranges, stub and not-so-stubby areas, virtual links, networks without broadcasts, and a proptest of random networks, with packets lost, whose routes are compared with the shortest ways worked out from the links. A fuzz target for packets and the engine, whose seeds `cargo test` replays. |
| `bgpfc-babel` | TLVs as in the figures of RFC 8966 §4.6, RFC 8967 §6 and RFC 9616 §6, packets of BIRD read and written again octet for octet, and what of a packet is ignored while the rest is taken, under Miri. One process whose neighbors say what a test has them say: Hellos lost, late and unscheduled, requests answered and handed on, feasibility by what was told since a route came, routes that get too old. Codes against another implementation, challenges, packets sent again, keys changed one after the other. Simulated networks: links cut with and without a word, packets lost and late, routers that start again or stop, and a proptest of random networks that finds no loop at any moment and the shortest ways in the end. A fuzz target for packets and the engine, whose seeds `cargo test` replays. |
| `bgpfc-crypto` | The vectors of the RFCs, and every length about the edges of a block against digests of another implementation. For signatures: RFC 6979 §A.2.5, RFC 8608 §A.2, keys and signatures of OpenSSL, and each octet of a signature or a key changed. Miri, but not for signatures. |
| `bgpfc-sidecar` | Supervisor state-machine tests with injected time (start, exit, restart backoff, shutdown). Process tests against stub executables that exit, hang, or ignore `SIGTERM`, never against a real Routinator. Its log lines: the level each names, and the validation runs they report. |
| `bgpfc-mrt` | Records laid out as in the figures of RFC 6396 §4 and RFC 8050 §4, read back by the reader, and a proptest that no record makes the reader panic. What bgpfcd writes, its files and their failures are tested in `bgpfcd`, and by `bgpdump` in `interop/`. |
| `bgpfc-birdc` | Every short form and expression against what `birdc` 3.4.1 made of it; a proptest that no line makes the parser panic. In `bgpfcd`: the answers over both sockets, a configuration undone and one confirmed; tables and pipes with their threads, through reloads, and routes that cross between VRFs; and `birdc` itself in `interop/tests/birdc.rs`, whose answers from BIRD and from bgpfcd are compared; `show ospf state` of BIRD and bgpfc-igpd in `interop/tests/ospf.rs`. |
| `bgpfc-bmp` | Messages laid out as in the figures of RFC 7854 §4, read back by the reader, and a proptest that no octets make the reader panic. In `bgpfcd`: that the tables and the changes sent to a station that was there from the start give what one that connects later is sent, in every view; the order of a session, a slow station, one that goes; and `pmbmpd` in `interop/`. |
| `bgpfc-rip` | Packets as in the figures of RFC 2453 §4, RFC 2080 §2.1 and RFC 2091 §5.1, under Miri, digests that BIRD made, and what of a packet is refused. Simulated networks with a clock of their own, in both kinds: links cut with and without a word, horizons, garbage, several next hops, passwords that change, version 1, demand circuits over a bad line, and a proptest of random networks, with packets lost, that everybody finds the shortest ways worked out from the links. A fuzz target for packets and the engine, whose seeds `cargo test` replays. |
| `bgpfc-radv` | Advertisements as in the figures of RFC 4861 §4.2 and §4.6, RFC 4191 §2.3 and RFC 8106 §5, solicitations that are none (§6.1.1), and with a clock of its own: when advertisements go out, whom an answer is for, the trigger, what is gone, a stop, and routers that do not agree. A fuzz target for packets and the engine, whose seeds `cargo test` replays. Miri. |
| `bgpfc-isis` | PDUs as in the figures of RFC 1142 §9 and of the RFCs of their TLVs, under Miri, and digests that another program computed. Simulated networks as those of `bgpfc-ospf`: LANs whose speaker changes, links cut, routers that start again or stop, keys, overload, two levels with leaking, two topologies, thousands of prefixes in many LSPs, an hour of renewals, and the proptest of random networks. What others say in our name, purges, and numbers that are used up. A fuzz target for PDUs and the engine, whose seeds `cargo test` replays. |
| `bgpfc-igpd` | Secrets, arguments; the rest in `interop/tests/ospf.rs`: OSPF version 2 and 3 with BIRD and FRR, signed, areas, redistribution, costs by link speed, and BGP that takes the exit which OSPF has nearer; and in `interop/tests/isis.rs`: IS-IS with FRR on a LAN and a link of two, signed, a link that goes and comes back, a stop, two levels with leaking, and two topologies. RIP and RIPng between a BIRD and FRR in `interop/tests/bird_rip.rs`, and router advertisements to two hosts in `interop/tests/bird_radv.rs`; Babel between a BIRD and FRR in `interop/tests/bird_babel.rs`. |
| `interop/` | Scenarios against BIRD, FRR, and GoBGP: session up, prefixes exchanged both ways, withdraw, route refresh, NOTIFICATION on bad input, 4-octet ASN with a 2-octet peer. A reload that changes import policy imports the kept routes again with no ROUTE-REFRESH, one that changes only export policy sends none, and the next import change, after import policy dropped a route, asks for that family alone, whole; the FIB reports what it did in `fib: changes` lines and, at debug, a line per route, never naming a route import policy rejected. Route origin validation with VRPs over RTR from StayRTR, an independent cache: each state of BIRD's routes, a VRP change that moves them without an UPDATE, a cache that goes away, restarts, fails over and comes back, or never answers, a reload, and `mode disabled`; TCP keep-alive on bgpfcd's connection to the cache, and a reload of `tcp-keepalive` that sets it on that connection with no new one; `startup hold` holding every route, through a reload to `accept` and back, until a late cache's first full set, then releasing all but the Invalid ones. What acts on the state: Invalid routes held by the default `drop-invalid` and kept from the kernel and a relay, ROAs created, changed and deleted moving installed routes with the per-route log lines and `show rpki transitions`, `prefer-valid` against a higher LOCAL_PREF, a reload of the `enforcement` that leaves the RTR client alone, `enforcement off`, and import policy that matches and sets the state; a stub cache of the crate's own stands in where StayRTR cannot. The Routinator sidecar, with `bgpfcd --user nobody` and a fake Routinator, a script that answers `--version`, records its arguments and `exec`s the stub cache: the arguments derived from the block, Routinator started after the privilege drop with no capabilities, RTR on loopback only, a server of another user on its port refused, a version mismatch, a missing binary and root without `--user` stopping the start, the stop order at `SIGTERM`, no restart when Routinator is signalled with bgpfcd, and no orphan after `SIGKILL` (Routinator's own child, which the fake leaves as `rsync` would, gone with its process group at a stop or restart, and left to the service manager after a `SIGKILL` of bgpfcd), a killed Routinator restarted with the data held, one that keeps failing backing off and raising the alarm, one a reload could not start raising its alarm until a reload starts it, a cold start that converges without hanging, the import-policy hold until the first set, a reload walk across settings and modes, and the warning of a weaker owner check, once, before Routinator starts. And the real Routinator 0.15 at `/usr/bin/routinator`, with no network: a repository the harness signs with `openssl` and serves with `rsync` on loopback (`LocalRpki`), a block that sets every option bgpfcd derives an argument from, all of them taken, the version check, Routinator as `nobody` on a loopback port only, the client in sync over RTR version 1 with keep-alive on, BIRD's routes validated, and a stop that leaves no process. Multihop in a lab routed through a third namespace: an external neighbor two hops away down at TTL 1 with the log and `show neighbor` saying why, up with `multihop` and `local-address`, the directly connected session up with TTL 1; a route installed through the gateway that resolves its next hop, held, removed and withdrawn when that route goes and back when it returns, with one `rib: next hops changed` line; an internal session over loopbacks with the system's TTL. bgpfcd started from the host with `--netns` or `netns`: sessions, installed routes, the HTTP API, RTR and the sidecar in the namespace, `CAP_SYS_ADMIN` gone after the join, and `--check` and a start without the capability refused. Graceful restart with BIRD and FRR in both roles: a neighbor that restarts with and without forwarding state, one that does not return, a graceful and a hard reset, and bgpfcd killed and started again with the kernel's routes kept. Long-lived graceful restart with BIRD and FRR: routes that outlive the Restart Time, passed on only to who knows what that means, and ours kept by each. Enhanced route refresh with BIRD and FRR: refreshes bracketed both ways, and plain ones where one side lacks the capability. TTL security over a router, near enough and too far, whichever side connects, and with FRR and BIRD one hop away. Graceful shutdown towards BIRD and FRR: the community on the routes sent, the routes received demoted, the session closed with its message and kept down until cancelled, and `graceful-shutdown yes` by reload with no reset. A stub speaker of the crate's own (`bgp-stub`) that sends malformed UPDATEs, with FRR and BIRD behind bgpfcd watching each route go and no session reset; OLD speakers (RFC 6793) on both sides of a four-octet AS; the best routes of FRR, BIRD and bgpfcd compared over a few hundred destinations; and IPv6 routes both ways, which needs a kernel with IPv6 (`docs/lab.md`). Route reflection between FRR and BIRD: clients and a non-client, a reload that makes bgpfcd a reflector and unmakes it, and two reflectors of one client in one cluster and in two. ASPA: a synthetic route leak shown, depreferred and dropped, a cache without version 2 raising the alarm, and a signed ASPA object through the real Routinator. Multipath: routes of BIRD and FRR installed as one kernel route, weighted by bandwidth, one of three gone, and a reload that turns it on and off. Signed sessions: TCP MD5 with BIRD and FRR, whichever side connects, a wrong key, one changed by a reload, an empty key file and an unsigned side; TCP-AO between two bgpfcd, keys changed with the session up, on a kernel that has it (`docs/lab.md`). BFD with FRR's `bfdd` and BIRD: a path cut with every link up ends the session within the detection time, a multihop session with SHA1, a wrong key that keeps nothing from BGP, BFD turned off with the BGP session left alone, and IPv6 on a kernel that has it. Dynamic neighbors: BIRD and FRR from one signed range, its limit, reloads of the block, and one that goes. Flow specifications: rules of GoBGP and BIRD through bgpfcd to each other and FRR, held while the traffic is not their sender's; and enforced by the kernel, where bgpfcd's own session is let through and its stop leaves no rule. BGP-LS: a topology through bgpfcd to GoBGP and, octet for octet, to a stub, with an NLRI out of order passed over. MRT: the updates and the table of routes from two BIRDs, some with Path Identifiers, read by `bgpdump`, and another file by reload. Sessions between link-local addresses with FRR and BIRD, over links with no other address, on a kernel with IPv6. VRFs, on a kernel that has them: two with the same addresses and prefixes, a bgpfcd in each; and VPNs with FRR as the other router, over MPLS through a reflector and over SRv6, until the customers reach each other. Labels of our own between FRR and two bgpfcd, and IPv6 over IPv4 with labels. A provider edge with two VRFs in BIRD's language (`vpn.rs`), run by BIRD and by bgpfcd: what the kernel, FRR and `birdc` see of each compared, with customers that reach each other. Confederations: bgpfcd in one Member-AS, BIRD or FRR in another, and a BIRD outside that sees one AS. A route server for three BIRDs, one of them kept from the best route. Outbound route filters with FRR in both directions, and a reload that sends another list. A flapping route of BIRD damped and used again. BIRD's configuration (`bird_config.rs`, `bird_ospf.rs` with OSPF, `bird_ospf_options.rs` with each of its options, a neighbor of FRR's that starts again among them, and `bird_babel.rs` with Babel, where FRR's `babeld` is a neighbor too, and which goes on through a changed file, a protocol that is disabled and begins anew, and a link that goes and comes back): one file run by BIRD and by bgpfcd in the same place, one of them with Ethernet VPNs and flow specifications, and what their neighbors and the kernel get and what `birdc` says compared; and options of such files one by one, through interfaces, neighbors and reloads that come and go (`bird_options.rs`). BGPsec: a path signed through three bgpfcd with keys of OpenSSL that StayRTR serves, keys that go, come and are rolled over, and BIRD without it. Uses network namespaces and needs root, so it runs in CI and on demand. |
| benches | `criterion` benches for UPDATE decode, RIB insert/withdraw at full-table scale (~1M IPv4 + ~250k IPv6), and policy evaluation; std-only micro-benchmarks in `bgpfc-bench`. Do not regress them without saying so in the PR. |
| `bgpfc-prof`, `bgpfc-bench`, profiling | Histogram bucket and percentile math; allocator arithmetic on a private instance, under Miri; UPDATE packing against the size limit and round-tripped through the daemon's decoder; MRT parsing from hand-built records; the ignored loadgen-to-daemon test (`cargo test -p bgpfcd --features profiling -- --ignored`). `bgp_bench` keeps the time and memory history (`docs/PROFILING.md`); quote it when a change claims to be faster or smaller. |

Miri cannot run FFI. Put real syscalls behind
`#[cfg(not(miri))]` and keep the encode/decode logic separate so Miri can cover
it. Besides the crates with `unsafe` or a byte decoder of their own,
`scripts/miri.sh` runs `bgpfc-rpki`, whose VRP set the RTR decoder fills.

### Gates: all must pass before every commit

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --features profiling -- -D warnings
cargo test --workspace
cargo test --workspace --features profiling
scripts/check-deps.sh                                   # std-only enforcement
cargo +nightly miri test -p bgpfc-wire -p bgpfc-sys -p bgpfc-fib \
  -p bgpfc-rpki -p bgpfc-rtr -p bgpfc-bfd -p bgpfc-mrt -p bgpfc-bmp \
  -p bgpfc-crypto -p bgpfc-igp -p bgpfc-ospf -p bgpfc-isis -p bgpfc-rip -p bgpfc-radv \
  -p bgpfc-babel \
  --features bgpfc-sys/profiling   # via scripts/miri.sh
```

`scripts/check.sh` runs all seven. If a gate fails, fix the cause. Never
`#[allow]` a lint, `#[ignore]` a test, or loosen a gate to get green without
the maintainer's explicit agreement. What is agreed to is an `#[expect]` with a
`reason`, never an `#[allow]`: it is an error itself once it is no longer needed.

`check-deps.sh` must fail if `cargo tree -e normal,build --workspace` (with
`fuzz/` and `interop/` excluded) lists any package that is not a `bgpfc-*`
workspace member.

**Milestone 0** creates `scripts/check.sh`, `scripts/check-deps.sh`,
`scripts/miri.sh`, `rust-toolchain.toml`, the workspace lint table, and a
GitHub Actions workflow running the same gates, plus a separate interop job.
Until then, run whatever gates exist.

### Workspace lints (set in root `Cargo.toml`)

```toml
[workspace.lints.rust]
unsafe_code = "forbid"          # bgpfc-sys overrides to "deny" + per-block expect
missing_docs = "warn"
unreachable_pub = "warn"

[workspace.lints.clippy]
all = { level = "warn", priority = -1 }
pedantic = { level = "warn", priority = -1 }
undocumented_unsafe_blocks = "deny"
dbg_macro = "deny"
allow_attributes = "warn"
todo = "warn"
```

## 6. Compliance tracking

`COMPLIANCE.md` lists every MUST, SHOULD, and MAY in each in-scope RFC, one
row per requirement:

| RFC § | Requirement (short) | Level | Status | Code | Test |
|---|---|---|---|---|---|

- **Status** is one of `done`, `partial`, `todo`, `n/a`, or `deviates`.
  `deviates` needs a reason.
- **Code** and **Test** are file paths.
- A PR that implements protocol behavior updates the matching rows.
- The README must not claim compliance with an RFC until every MUST row for
  it is `done`.

## 7. Style

- Rust 2024 edition, current stable toolchain, pinned in
  `rust-toolchain.toml`. No nightly features in shipped crates. `fuzz/` and
  Miri may use nightly.
- A link-local address inside the process has its interface in it
  (`bgpfc_wire::scope`): `scope::raw` before it goes to the wire, the kernel or
  a file, `scope::parse` for what people write, `scope::show` for what they
  read.
- Wire types are typed. Use newtypes such as `Asn(u32)`, `RouterId(Ipv4Addr)`,
  and `HoldTime(u16)` with validated constructors, and enums for codes and
  subcodes with a `Unknown(u8)` variant where the RFC allows unknown values.
- **Errors**: one enum per crate, implementing `std::error::Error` and
  `Display` by hand. Decode errors carry enough information to build the
  NOTIFICATION, namely code, subcode, and data.
- **Parsing**: use a small `Reader<'a>` cursor (`u8()`, `u16_be()`,
  `take(n)`, ...) that returns `Result`. Do not use manual offset arithmetic
  on raw slices.
- **Complexity**: what is done for each route of a table is O(1), in time that
  the number of routes does not change: at most O(the routes to that
  destination) or O(the peers) at once. No input is handled in O(routes ×
  peers) looks at main memory where O(routes) would do, and none in
  O(routes²). A function the RIB runs for each route says in its doc comment
  what it costs, as `Time: O(1).`; `bgpfc-rib/tests/complexity.rs` holds the
  files where that matters most to it, and `const` assertions the sizes of what
  there is one of for each route. `cargo bench -p bgpfc-rib --bench convergence` has several full
  tables come and go; quote it, and what it was before, when a change touches
  that path.
- **Allocation**: avoid per-route heap churn in hot paths. Attribute sets are
  interned or shared with `Arc` across routes with identical attributes.
- **Docs**: every `pub` item has a doc comment. Module docs list the RFCs the
  module implements.
- **Comments**: explain *why* and cite the RFC. Do not narrate the code.
- Keep functions small enough to test. Prefer pure functions plus a thin I/O
  shell.

## 8. Git workflow

- **One logical change per commit.** Use Conventional Commit prefixes with the
  crate as the scope, and an imperative, lowercase subject of 72 characters or
  fewer:
  - `feat(wire): add OPEN message decoder`
  - `fix(fsm): reset ConnectRetryCounter on ManualStop`
  - `test(rib): cover MED tie-break across neighbor AS`
  - `docs(config): document prefix-list ge/le`
  - `chore(ci): add miri job`
- Types: `feat`, `fix`, `test`, `docs`, `refactor`, `perf`, `chore`, `ci`.
- Every commit compiles and passes the gates. Do not commit with "fix tests
  later".
- Open one PR per milestone feature, not one giant PR. The PR description
  lists:
  - the RFC sections implemented;
  - the COMPLIANCE.md rows changed;
  - how the change was tested.
- Do not rewrite published history on shared branches.

## 9. Roadmap

Work roughly in this order. Each step should end with a green gate run and an
updated COMPLIANCE.md.

Steps 0–9 are complete: they built v1. Their text stays as a record of what
v1 covers. Steps 10 to 15 are complete as well, and their text stays as a
record of what they added; step 11 also did the part of step 13 that
re-evaluates only the prefixes a VRP delta affects (RFC 6811 §4), and step
12 the part that adds the `rpki` config, external caches or disabled. So
are the post-14 follow-ups listed after step 14, which came before step 15.
Steps 16 to 25 are complete; v1.0.0 is released after step 20, v1.1.0 after
step 21 and v1.2.0 after step 31. The maintainer put steps 26 to 31 in scope on 2026-12-25:
the open issues of the RFC audit (#169), to be built in about that order,
one PR an issue or more. The issues say what each needs. After the last
one, ask the maintainer what comes next.

0. **Skeleton.**
   - Workspace, toolchain pin, lints, and the scripts in `scripts/`.
   - CI.
   - Empty crates with `#![forbid(unsafe_code)]`.
   - `bgpfc-log`.
1. **Codec (`bgpfc-wire`).**
   - Header, OPEN (with RFC 9072 extended optional parameters), and
     capabilities (5492, 6793, 4760, 2918, 8654).
   - KEEPALIVE, NOTIFICATION (4271 §6, 4486, 6608, 9003), and ROUTE-REFRESH.
   - UPDATE with all well-known attributes, AS_PATH/AS4_PATH,
     MP_REACH/MP_UNREACH, and communities (1997, 4360, 8092).
   - RFC 7606 error classification.
   - Proptest, fuzz targets, and Miri.
2. **FSM (`bgpfc-fsm`).**
   - Full RFC 4271 §8 state machine, including the RFC 9687 send hold timer.
3. **Sessions (`bgpfcd`).**
   - Listener, peer threads, and collision detection.
   - Establish a session with BIRD in `interop/`.
4. **Config (`bgpfc-config`).**
   - Lexer, parser, validation, and `docs/config.md`.
   - Reload diffing.
5. **RIB (`bgpfc-rib`).**
   - Adj-RIB-In, decision process, Loc-RIB, Adj-RIB-Out, and update
     generation and packing.
   - Route refresh, and 4-octet ASN interop with 2-octet peers.
6. **Policy (`bgpfc-policy`).**
   - Prefix lists, the AS-path regex engine, community match/set, and wiring
     into the RIB.
7. **FIB (`bgpfc-fib` + `bgpfc-sys`).**
   - rtnetlink route add/delete/dump, startup flush, and reconcile.
   - Dry-run and install modes, and the runtime toggle.
8. **Control (`bgpfc-control`, `bgpfcctl`).**
   - Unix-socket protocol, HTTP/JSON API, and `docs/control.md`.
9. **Hardening.**
   - Both privilege modes and `contrib/bgpfcd.service`.
   - Full-table benchmarks, and the interop matrix against FRR and GoBGP.
   - Fuzzing campaign.
   - README status update.
10. **v1 gaps (branch `m10-v1-gaps`).**
    - MRAI pacing (issue #66).
    - RFC 8950 extended next hop.
    - The RFC 4271 §6.7 prefix limit and the RFC 4486 §4 retry bound.
    - RFC 4271 §6.3 NEXT_HOP semantic checks.
    - The RFC 4760 §7 and §5.1 rows in COMPLIANCE.md.
11. **Validation source (new crate `bgpfc-rpki`, issues #52, #56).**
    - A `RovState`, plus an `AspaState` placeholder, on every route.
    - The `ValidationSource` trait, with a null source.
    - A re-evaluation command on the RIB thread's channel.
12. **RTR client (new crate `bgpfc-rtr`, issues #57, #58).**
    - RFC 8210 version 1, falling back to version 0 (RFC 6810) as RFC 8210
      §7 allows.
    - Reconnect with backoff.
    - A stale-data policy for VRPs from a cache that has gone away
      (RFC 8210 §6, Expire Interval).
13. **ROV (issues #59–#61).**
    - RFC 6811 in the decision process, and a policy match on validation
      state (RFC 6811 §3).
    - Drop Invalid by default, with a non-enforcing prefer-valid mode.
    - Re-evaluate only the prefixes a VRP delta affects (RFC 6811 §4).
    - `rpki` config: external caches, or disabled.
14. **Routinator sidecar (new crate `bgpfc-sidecar`, issues #70–#72).**
    - A Routinator child supervised through `std::process::Command`.
      Routinator is an external executable; bgpfc neither bundles nor links
      it.
    - `PR_SET_PDEATHSIG` through `bgpfc-sys`. Setting it takes an `unsafe`
      `pre_exec` hook, so `bgpfc-sys` owns the hook behind a safe wrapper
      (§1.3). The signal fires when the spawning *thread* exits, so spawn
      from a thread that lives as long as the daemon.
    - Localhost RTR auto-wiring.
    - A unified config surface for external caches and the sidecar.

**Post-14 follow-ups** (branch `followups-r1`, one PR): the maintainer's
decisions after reviewing step 14, and the answers that followed.
- RTR TCP keep-alive on every connection (RFC 8210 §9), set from `bgpfcd`
  through the client's per-connection hook (§4, "RTR transport"), with
  `tcp-keepalive idle|interval|count` in the `rpki` block (60, 10, 6 by
  default; the kernel's bounds), applied at a reload to the connection in
  use.
- The FIB thread's log folded: a `fib: changes` line at info at most once a
  second, counts by operation, sample prefixes and dry-run or install;
  each route at debug, and at most three failure lines a change, and
  three between two `fib: changes` lines, at error.
- The sidecar's owner check is `partial` in COMPLIANCE.md (RFC 8210 §9,
  §13), as it tells users apart and nothing finer; bgpfcd warns, and starts
  all the same, when it runs as `nobody`, as the overflow user or in a user
  namespace.
- `rpki { startup accept | hold; }`: `hold` holds every route until the
  first full set (RFC 6811 §2, "unless explicitly configured").
- A changed import policy imports the routes the RIB kept again at once
  (RFC 4271 §3 (a)). The routes it rejected whatever their state are not
  kept, so a route refresh, which has the peer send the whole family
  again, still goes out for each family where import policy dropped one
  since the session came up or the family was last asked for (§3 (b));
  an export change sends none.
- Routinator 0.15.3 as the tested release, and an interop scenario that
  runs the real one, offline, which CI installs from NLnet Labs' packages.

15. **Multihop and network namespaces (branch `m15-multihop`).**
    - TTL 1 for eBGP unless `multihop`, the system TTL for iBGP, and
      `local-address`, through a socket builder in `bgpfc-sys`.
    - Next-hop resolution from the kernel's main table over rtnetlink
      (RFC 4271 §9.1.2, §9.1.2.1): a kernel thread follows it, the RIB
      resolves and indexes next hop → destinations, routes with an
      unresolvable next hop are held; install via the immediate gateway
      and interface; `show nexthops`.
    - `netns` / `--netns`: bgpfcd joins a network namespace itself.
    - Later, as the owner decided: the RFC 4271 §6.3 b subnet check, an
      interior cost from the kernel's metrics, and an FRR best-path corpus.
16. **ADD-PATH (RFC 7911).**
    - Capability 69, a Send/Receive value per `<AFI, SAFI>`, negotiated per
      family and direction (§4, §5).
    - The Path Identifier in NLRI, in the UPDATE's own fields and the MP
      attributes, only where negotiated (§3). The Adj-RIB-In keys routes by
      peer, prefix and identifier.
    - `add-path receive FAMILY yes`: every path takes part in the decision
      process; the FIB still gets the one best path.
    - `add-path send FAMILY N | all`: the N best paths, or every path export
      policy accepts, each under an identifier of ours that stays with it
      while it is sent.
    - A path whose next hop goes, or that import policy or validation
      judges anew, is withdrawn from or sent to the peers that take several
      paths also when it is not the best.
17. **BGP roles and OTC (RFC 9234).** Capability 9, the role check at OPEN
    with a strict mode, and the Only to Customer attribute.
18. **Graceful restart (RFC 4724, RFC 8538)**, as receiving and restarting
    speaker: capability 64, End-of-RIB, stale routes and their timer, the
    N bit and Hard Reset, and a startup FIB flush that waits.
    `graceful-restart yes` per neighbor, off by default. A stale route is
    judged like any other: by validation, import policy and next-hop
    resolution.
19. **Enhanced route refresh (RFC 7313).** Capability 70, BoRR and EoRR,
    and the purge of routes not refreshed. On unless `enhanced-refresh no`,
    and used where both sides advertised it.
20. **Open RFC items (`docs/bgp-rfcs.md`).** RFC 6286 §2.2 and §2.3, the
    RFC 8212 rows, GRACEFUL_SHUTDOWN (RFC 8326), GTSM (RFC 5082), RFC 8642
    §6, and the RFC 5396 citation. `ttl-security` per neighbor;
    `bgpfcctl graceful-shutdown` and `graceful-shutdown yes`, whose marks
    the RIB adds after policy (`bgpfc-rib`, `shutdown.rs`) and whose
    timing the coordinator owns (`bgpfcd`, `drain.rs`).
21. **V1.1.0**: ASPA (issues #28, #78 to #81), off by default; fuller
    sidecar supervision (#73); the malformed-UPDATE fuzz harness and corpus
    (#77).
    - ASPA is complete: `rpki { aspa MODE; }`, RTR version 2, a verdict on
      every route of a neighbor with a `role`, `show rpki aspa`. The code
      follows draft-ietf-sidrops-aspa-verification-29 and
      draft-ietf-sidrops-8210bis-32 and cites them with the revision.
    - The sidecar's state comes from its log as well: the time of the last
      validation, with an alarm when it stops validating, and alarms for
      data that ages and expires.
    - `fuzz/seeds/` holds the corpus and `fuzz/checks/` what each target
      asserts; `cargo test` replays every seed.
22. **Route reflection (RFC 4456) and multipath (ECMP).**
    - Route reflection is complete: `route-reflector-client`,
      `cluster-id`, `client-to-client-reflection`, ORIGINATOR_ID and
      CLUSTER_LIST in route selection and loop detection (`bgpfc-rib`,
      `reflection.rs`). Export policy cannot change the NEXT_HOP, AS_PATH,
      LOCAL_PREF or MED of a reflected route (RFC 4456 §10), but for the
      next hop with `set next-hop self all`.
    - Multipath is complete: `maximum-paths` and `multipath-relax`, off by
      default, applied by a reload with no reset; weights from the Link
      Bandwidth extended community (RFC 10005).
23. **TCP-MD5 (RFC 2385) and TCP-AO (RFC 5925)**, through `bgpfc-sys`.
    - Complete: `password-file` and `tcp-ao` per neighbor, the secrets in
      files of their own that `bgpfcd` reads (`auth.rs`) at the start, before
      the privilege drop, and at a reload. A session that should be signed
      never runs unsigned: a file or kernel that fails stops the start or
      the reload.
    - A reload changes TCP-AO keys on the running session; any other change
      of a key resets it.
24. **BFD (RFC 5880 to 5883)** for BGP neighbors.
    - Complete: `bfd` per neighbor, off by default, over one hop or several,
      with SHA1 authentication, and Cease / BFD Down (RFC 9384). BGP is never
      held back for BFD (no strict mode). No Demand mode, no Echo function.
25. **BMP (RFC 7854), MRT dumps (RFC 6396), neighbor templates and dynamic
    neighbors.**
    - MRT is complete: `mrt { updates FILE; table FILE interval N; }`,
      `bgpfcctl dump mrt` and `show mrt`.
    - BMP is complete: `bmp-station` blocks, with the views `pre-policy`,
      `post-policy`, `adj-rib-out` and `loc-rib`. No Route Mirroring, no
      Adj-RIB-Out before policy, and bgpfcd is always the side that connects.
    - Neighbor templates are complete: `template` blocks, resolved in
      `bgpfc-config` (`lower/template.rs`), so that nothing else knows of
      them.
    - Dynamic neighbors are complete: `dynamic-neighbors PREFIX` blocks, for
      neighbors that connect to us, with one AS a range. No TCP-AO for a
      range, and no kernel routes kept for them over a restart of bgpfcd.

26. **Defects and policy.** Each is small and stands alone.
    - Marking BGP packets CS6 (#123); the data of a cache that reports a
      Session ID mismatch (#137); the rest of the RFC 4271 §6.3 next-hop
      checks (#124).
    - Policy: attributes matched and removed by code, with Next Hop-Dependent
      Characteristics and Tunnel Encapsulation kept from where they do not
      belong (#139, #161); private AS numbers removed (#129); community sets
      (#132).
    - Per neighbor: warnings and other actions at a prefix limit (#128),
      `local-as` (#135), and no first-AS check towards a route server (#147).
27. **Routes of our own, and an IGP beside us.** The interior cost (#125);
    originated and redistributed routes (#133), discard routes (#131) and
    aggregates (#134); origin validation on export (#138); when BGP has
    converged (#166); link-local next hops and neighbors (#126); AIGP (#149);
    example configurations and a hardening guide (#136).
28. **Larger BGP features.** Long-lived graceful restart (#144),
    confederations (#146), a route server (#147), outbound route filtering
    (#150), and flap damping (#151). All off by default.
29. **More address families.** Flowspec (#156), BGP-LS (#157), labeled unicast
    (#158), L3VPN with VRFs (#159), EVPN (#160), and SRv6 and SR Policy
    (#161). The first to land agrees on what a family is in `wire`, `rib` and
    `policy`.
    - Complete as far as a router needs: flow specifications with the kernel's
      filter to enforce them; BGP-LS; labels of our own and Prefix-SIDs
      (RFC 8669); a VRF, and VPNs over MPLS and SRv6 for it; routes over SRv6
      without one. EVPN and SR Policy are passed on as a route reflector does,
      with no use of their own.
30. **A native IGP**, as a daemon of its own in this workspace, so that it can
    fail without taking BGP down: OSPFv2 (#163), OSPFv3 (#164) and IS-IS
    (#165). §2 gets its crates with the first PR. A route takes 24 octets in
    OSPF and 16 in IS-IS, with traffic engineering apart, and the buffers of
    the shortest-path computation are kept from one to the next.
    - Complete: `bgpfc-igpd` with OSPFv2, OSPFv3 and IS-IS (docs/igp.md).
31. **BGPsec (#162)**, off by default. Its cryptography is hand-written like
    everything else here (§1.1), so the documentation says that it has had no
    outside review.
    - Complete but for confederations: `bgpsec` and `bgpsec-not-valid` per neighbor,
      a `bgpsec` block with our key, `match bgpsec`. The code to check and to sign
      is `bgpfc-rpki`'s (`signed.rs`) on `bgpfc-crypto`'s (`p256.rs`).

**Out of scope until the maintainer says otherwise:** the protected RTR
transports but TCP MD5 (RFC 8210 §9; see §4), multicast, and non-Linux platforms. A step
of the roadmap that is not built yet is out of scope for the PRs before it.
Do not add hooks or abstractions "for later"; the `AspaState` placeholder in
step 11 is the one exception the maintainer asked for. Build cleanly, and
refactor when a feature actually lands.

## 10. When unsure

- Read the RFC section before writing the code. RESOURCES.md links them, and
  `resources/` has offline copies of some.
- If a requirement conflicts with this file, stop and ask.
- If you notice something wrong in this file, fix it in its own
  `docs(agents): ...` commit.
