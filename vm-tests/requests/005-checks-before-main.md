# 005: check the commits that wait for main

**From number 60 on, see request 006 instead.**

Two things for the desktop, whose results so far were read at 23:00 UTC:

- **Do not run again what has a PASS in `vm-tests/results/005-cloud.md`**: `e956ddc`, `907df54`,
  `c4d4524`, `6c64ab9`, `5d8864a`, `1ff33ae` and `4836f6e` have passed there and are merged. Go on with
  the first number that has no PASS anywhere, which is `a72c3bf` or later.
- `a_user_namespace_weakens_the_owner_check` fails since the checks run as root, with "failed to execute
  ... Permission denied": others may not enter `/home/bench`, and the test starts the program as nobody.
  `chmod o+x /home/bench /home/bench/checks`, or a clone outside of the home directory, is the remedy.
  Nothing is wrong with the commits.

**So that nothing is done twice, from 23:10 UTC on:** the cloud machine takes the desktop's share from the
front, lowest number first, and writes a PASS into the file above. **The desktop takes its share from the
back: number 58 first, then 56, 55, 53 and so on downwards**, until the two meet, and then number 61 on of
request 006. The Miri runs stay with the desktop, lowest number first: they are what the cloud machine
does not do, and `811de5a`, `ddf6441` and `9082cb2` are next.

Branch **`checks`** (tip `def1e06`), on top of `main` at `bacbad4`: 83 commits, in the order in
which they must be merged. Nothing here is merged by whoever checks it.

    git fetch origin checks && git checkout --detach COMMIT

Number 1 has passed everything already. No other one is being checked anywhere: what ran on the
cloud machine is paused. Who takes which is said by the user's own sessions, not here.

## The checks of a commit

All of the quick ones, for every commit, with the toolchain of `rust-toolchain.toml`:

    cargo fmt --all --check
    scripts/check-deps.sh
    cargo clippy --workspace --all-targets -- -D warnings
    cargo clippy --workspace --all-targets --features profiling -- -D warnings
    cargo test --workspace --no-fail-fast
    cargo test --workspace --features profiling --no-fail-fast

`CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0` makes the builds faster and smaller, and changes
nothing that is tested. The two runs of the tests may go at once, with a `CARGO_TARGET_DIR` each, but only with a network
each, as `quick.sh` gives them (see below): otherwise one takes port 179 from the other, and
`aspas_are_shown_and_asked_for` fails for want of a socket. That is so up to number 59.
Keep the target directories from one commit to the next. On four cores that was a minute a commit
with the test programs side by side, and five to eight minutes as written here.

A script does the quick ones with the test programs side by side, each in a network namespace of its
own. It was tried on number 1 on four cores: 87 s with the first build. Copy it out of the clone, for
the commits that are checked out do not have it, and run it in the clone:

    git show origin/vm-tests:vm-tests/tools/quick.sh > ~/tools/quick.sh
    git show origin/vm-tests:vm-tests/tools/side_by_side.py > ~/tools/side_by_side.py
    bash ~/tools/quick.sh ~/logs COMMIT COMMIT ...

It prints a line for each commit as it is asked for below. `PT=12` in front has twelve programs run at
once.

Miri, only for the commits that have a word in the column "Miri": for the others its result is that
of the commit before, since nothing it runs has changed. With nightly and
`MIRIFLAGS=-Zmiri-strict-provenance`, each word is a run by itself:

    wire   cargo +nightly miri test -p bgpfc-wire
    rtr    cargo +nightly miri test -p bgpfc-rtr
    fib    cargo +nightly miri test -p bgpfc-fib
    bfd    cargo +nightly miri test -p bgpfc-bfd
    rest   cargo +nightly miri test -p bgpfc-sys -p bgpfc-rpki -p bgpfc-mrt -p bgpfc-bmp \
             -p bgpfc-crypto -p bgpfc-igp -p bgpfc-ospf -p bgpfc-isis \
             --features bgpfc-sys/profiling

From number 76 on `rest` has `-p bgpfc-rip` too, and `-p bgpfc-radv` from where
`crates/bgpfc-radv` is there. For about seven minutes each on four cores, `rtr` up to a quarter of
an hour. They need nothing of each other and little of the machine but one core, so they go well
side by side, also for commits that are far apart.

Once, on the last commit alone, as root and with BIRD, FRR, GoBGP, StayRTR and Routinator:

    cargo build -p bgpfcd -p bgpfcctl -p bgpfc-igpd
    cargo test -p interop -- --include-ignored --test-threads=2
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
    cargo test -p bgpfcd --features profiling -- --ignored

## What to write down

In `vm-tests/results/005-NAME.md`, NAME being the machine's, a line for each commit as soon as it is
done, and push it:

    COMMIT quick PASS 74s
    COMMIT miri-wire PASS 410s
    COMMIT quick FAIL test: NAME_OF_THE_TEST, and the lines of the failure

A test that fails is run once more by itself, and both results are written down. Go on with the next
commit meanwhile.

The branch `fix7-unfinished` is work that is not done: nothing on it is to be checked.

## The commits

| # | Commit | Miri | So far | Subject |
|---|---|---|---|---|
| 1 | `fcd5078` | - | passed all | test(interop): wait for ospf to be settled after a cut |
| 2 | `9ca4d7d` | - |  | fix(rib): show no route as exported that its role keeps back |
| 3 | `77ee2b0` | - |  | fix(rib): let connected networks go to the kernel as in BIRD |
| 4 | `0479bf9` | - |  | fix(bgpfcd): show where recursive static routes are found |
| 5 | `eedab1e` | - |  | fix(config): have the usual tables where a static protocol ends |
| 6 | `9d7efa5` | - |  | fix(config): heed gateway direct and gateway recursive |
| 7 | `c8ec169` | fib |  | feat(bgpfcd): end sessions over one link when it fails |
| 8 | `ddc5e94` | - |  | fix(bgpfcd): name neighbors in a range as BIRD does |
| 9 | `5ade7b7` | - |  | fix(config): pass over no option of BIRD without a word |
| 10 | `62d25d6` | - |  | docs(bird): say when new roas count for routes that are there |
| 11 | `8958ad7` | - |  | fix(policy): have routes without a path be of as 0 to roa_check |
| 12 | `01ccdf4` | wire rtr rest fib bfd |  | feat(policy): let filters verify paths and ask for any origin |
| 13 | `e956ddc` | - |  | fix(config): refuse a file of BIRD without a protocol |
| 14 | `907df54` | - |  | docs(bird): say what merge paths does not put together |
| 15 | `c614ab1` | - |  | feat(bgpfcd): mark the routes that deterministic med sets aside |
| 16 | `c4d4524` | - |  | feat(bgpfcd): count what was imported as BIRD does |
| 17 | `6c64ab9` | - |  | fix(bgpfcd): have the channels of neighbors shown as in BIRD |
| 18 | `174edd0` | - |  | fix(config): keep what filters reject where BIRD has an import table |
| 19 | `5d8864a` | - |  | perf(rib): look ahead only where there are routes |
| 20 | `1ff33ae` | - |  | fix(rib): tell others of a route that goes through one of them |
| 21 | `4c2ebc7` | - |  | fix(bgpfcd): use stale routes last in BIRD's files as it does |
| 22 | `4836f6e` | - |  | fix(rib): take routes without a path where no AS is asked for |
| 23 | `a72c3bf` | - |  | fix(rib): keep an IGP's routes when the kernel's are read again |
| 24 | `80bcc05` | - |  | fix(bgpfcd): ask no IGP what next hops on our links cost |
| 25 | `6f02287` | - |  | feat(bgpfcd): answer more commands as BIRD 3.4.1 does |
| 26 | `cd458fb` | rest |  | fix(ospf): tell of an address by itself at no cost |
| 27 | `5c6146c` | - |  | fix(rib): rank stale routes among those of one preference |
| 28 | `a2a28ea` | - |  | fix(bgpfcd): hand the routes of OSPF on through pipes |
| 29 | `f606fa0` | - |  | fix(bgpfcd): take OSPF's routes where a pipe leads alone |
| 30 | `d5ca05c` | - |  | docs(profiling): say what stays after every route has gone |
| 31 | `d4b0c1f` | - |  | fix(rib): have a preferred route of OSPF say what next hops cost |
| 32 | `2449678` | - |  | feat(rib): let several RIBs have one table together |
| 33 | `da0e735` | - |  | fix(rib): end a refresh in time that marked no route |
| 34 | `3dae4e9` | fib |  | feat(fib): reconcile the routes of a part of the table |
| 35 | `a34b5b7` | - |  | feat: spread the route table over several cores |
| 36 | `1d6eb02` | wire rtr rest fib |  | fix(rib): keep the Partial bit of the attributes we know |
| 37 | `59d48ed` | wire rtr rest fib |  | feat(rib): ignore prefixes that are no networks of hosts |
| 38 | `dae4ec1` | wire rtr rest fib bfd |  | fix(wire): withdraw routes with a wrongly flagged AGGREGATOR |
| 39 | `032ebed` | - |  | fix(rib): pass communities on as often as they came |
| 40 | `3b86b1d` | - |  | fix(rib): heed LLGR_STALE from every neighbor |
| 41 | `811de5a` | wire rtr rest fib |  | fix(wire): pass on an attribute of code 33 that is transitive |
| 42 | `f0ac3d6` | - |  | fix(rib): use what another reflector of our cluster reflected |
| 43 | `8e1eab6` | - |  | fix(rib): rank by AIGP with a distance of one at least |
| 44 | `24f05f1` | - |  | fix(rib): share no traffic with a route the kernel is not to have |
| 45 | `4c2cf91` | - |  | feat(config): know of graceful restart and stale routes by default |
| 46 | `e098278` | - |  | feat: keep an external route that is as good as a new one |
| 47 | `8d4b3fd` | - |  | fix(fsm): end a session on a second OPEN |
| 48 | `70361b0` | - |  | perf(bgpfcd): use all that the parts of the table list |
| 49 | `858bdc9` | - |  | test(bgpfcd): run the table with two hundred threads too |
| 50 | `4d22adf` | - |  | docs(bird): say that empty lists of communities are not shown |
| 51 | `ddf6441` | rtr |  | test(rtr): keep the port of a cache that is away |
| 52 | `7527d2e` | - |  | fix(rib): withdraw a route that no UPDATE has room for |
| 53 | `cbb987f` | - |  | fix(bgpfcd): take long messages from our OPEN on |
| 54 | `7fae206` | - |  | fix(bgpfcd): end no session while its messages wait |
| 55 | `cb9205b` | - |  | perf(rib): keep attributes once for all parts of the table |
| 56 | `e4b4330` | - |  | fix(rib): go through the table in pages when policy changes |
| 57 | `9396c87` | - |  | fix(filter): make no attributes longer than there is room for |
| 58 | `742ccba` | - |  | test(bgpfcd): send nothing of the session before |
| 59 | `9082cb2` | wire rtr rest fib |  | feat(rib): give routes labels, and let them cross between tables |
| 60 | `1004653` | fib |  | feat: run the labels, l3vpn protocols and VRFs of BIRD's files |
| 61 | `b0b9b7c` | wire rtr rest fib |  | feat: run the ethernet vpns and flow rules of bird's files |
| 62 | `8f3e0e8` | fib |  | feat: let ipv4 and ipv6 of a vrf share a table of the kernel's |
| 63 | `e9a8ee2` | - |  | feat(config): check the first AS of a path only when told to |
| 64 | `2f34f2c` | fib |  | feat(rib): tell of the next hop on a shared link in our own language too |
| 65 | `2491e52` | wire rtr rest fib |  | fix(rib): use and pass on link-local next hops on their own link |
| 66 | `dd91ed4` | - |  | fix(rib): take only hosts on our networks as next hops one hop away |
| 67 | `f46a3bb` | wire rtr rest fib |  | fix(wire): take an AIGP metric of the greatest value there is |
| 68 | `81b71ee` | fib |  | feat(rib): resolve next hops through a default route, as BIRD does |
| 69 | `68ae0b0` | wire rtr rest fib |  | fix(bgpfcd): end the session on prefixes that cannot be read, as BIRD |
| 70 | `5efde07` | wire rtr rest fib bfd |  | fix(wire): pass over what BIRD passes over, and know PMSI_TUNNEL |
| 71 | `bcd5663` | - |  | fix(rib): say no cost of a next hop where nobody knows one |
| 72 | `3245c0d` | - |  | docs(rib): claim no more of link-local next hops than is tested |
| 73 | `abf1ba8` | - |  | docs(bird): say when a route has a new time |
| 74 | `4fe8c9f` | - |  | perf(rib): keep the time of a route beside it |
| 75 | `527411c` | - |  | feat(config): keep when routes last changed for BIRD's files |
| 76 | `f88a5bf` | wire rtr rest fib bfd |  | feat(rip): add RIP and RIPng as a protocol engine |
| 77 | `7d85b76` | rest fib |  | feat(sys): add UDP sockets on one interface |
| 78 | `ddfd0fb` | wire rtr rest fib bfd |  | feat(igpd): run RIP and RIPng from BIRD's files |
| 79 | `599b2ce` | wire rtr rest fib bfd |  | test(interop): compare RIP of bgpfcd and BIRD |
| 80 | `6678505` | wire rtr rest fib bfd |  | feat(igpd): send router advertisements from BIRD's files |
| 81 | `34b1743` | - |  | fix(bgpfcd): wait longer for the greeting of bgpfc-igpd |
| 82 | `1044ebd` | - |  | fix(rib): reach a network of ours directly, not through an IGP |
| 83 | `def1e06` | wire rtr rest fib bfd |  | test(interop): compare router advertisements with BIRD |
