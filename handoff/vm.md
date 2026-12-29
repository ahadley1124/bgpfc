# Handoff: the VM (2026-12-29, about 01:45 UTC)

For a new session on this same VM. Austin asked for this file and then for the session to stop. Nothing is running; no timers are set.

## First

- Main is `823727c` (PR 557 and 558), Wednesday's frozen version. **No fault in bgpfc was found by the nine tests.** All nine pass here with BIRD 3.4.1, number 9
  only with the test fixed.
- The fixes are on branch **`claude/interop-test-fixes`, commit `c7a5780c`**, pushed, on top of `823727c`, no pull request yet. Only `interop/` and `docs/lab.md` change,
  not bgpfc.
- **Unfinished:** 98 of the 168 interop tests have not run with the fixes, nor have the gates (`scripts/check.sh`) but `cargo fmt` and clippy of `interop`.

## The nine tests on 823727c (BIRD 3.4.1)

| Test | Now | What is known |
|---|---|---|
| `ipv6_over_srv6` | passes | needs a kernel with SRv6; skipped with a message where there is none (fix) |
| `a_vpn_over_srv6_with_frr` | passes, FRR 8.4.4 | see below |
| `check_and_capabilities_stop_a_start_that_cannot_join` | passes | a chroot is refused a user namespace; that part is skipped with a message there (fix) |
| `the_real_routinator_is_started_wired_and_validates` | passes | compared a path that differs in a chroot; compares the file now (fix) |
| `a_topology_is_handed_on_as_it_came` | passes, GoBGP 3.36 | the `gobgp` command 3.10 crashes; needs a newer one |
| `the_kernel_filters_what_the_rules_say` | passes | needs `nft`; says so now (fix) |
| `links_without_a_network` | passes | BIRD itself fails with `rp_filter` 2 of the host; the lab's namespaces turn it off now (fix), passes with the host at 2 |
| `pmbmpd_follows_the_sessions_and_the_routes` | passes, pmacct 1.7.8 | 1.7.7 misreads the messages; needs 1.7.8 |
| `a_neighbor_that_starts_again` | 12 of 12 with the fix, FRR 8.4.4 | without it 6 of 6 finished runs failed; see below |

**`a_neighbor_that_starts_again`:** the packets show it. FRR 8.4.4, back from its restart, ends the grace period and announces its router LSA without the link to us, and right after
it a second one with the link. The route goes for about 5 s. With BIRD 3.4.1 as the helper in bgpfcd's place it goes as well, so it is not bgpfc's fault. The test
now watches the route only until the neighbor is back. With FRR 10.3 the unfixed test passed 2 of 2 with bgpfc as the helper; BIRD as the helper failed 1 of 1, not looked into.

**`a_vpn_over_srv6_with_frr`:** it passed once unfixed and twice with the fixes, FRR 8.4.4. The failure of 26 December was on `c9a9978`, before `c6d9f9f3` made the test turn
`rp_filter` off. That this was the cause is likely, not proven. Five more runs were planned and not done. Without SRv6 in the kernel it cannot pass. Why it hangs on the desktop is not known.
With FRR 10.3 it fails at `staticd: invalid option -- 'f'`: the harness does not know newer FRR (also `ripd`, `ripngd`). Not fixed.

The desktop's earlier 26 failures: 20 were for want of `bgpfc-igpd` beside `bgpfcd`, the other six for its machine.

## Stopped

- Unit `rest`: the other 159 interop tests with the fixes. 61 passed, none failed, 98 not run (one or more cut off): `/root/vm/results/wed/rest.left`.
- Unit `gates`: `scripts/check.sh --no-miri` had not begun.

## What is left, in order

1. Run the 98 tests and the gates on the branch.
2. Another session merges PR 556 into main first, if its tests are good. Then put the branch on top of main and merge it if the checks pass: Austin said on 29 December
   to merge everything in if it looks good. **No tag.** Look for PR 556 with `git log origin/main`.
3. On that newest main, run the nine tests and the whole interop suite again.
4. Only if Austin wants it: the harness for FRR 10.

## Setup

- Debian 13, kernel 6.12.122 (IPv6, SRv6, VRFs), 4 cores, 18 GB of disk free. FRR 10.3, GoBGP 3.36, pmacct 1.7.8, Routinator, StayRTR, nftables 1.1.3, tcpdump.
  BIRD 2.17.6 in `PATH`, **3.4.1 in `/opt/bird-3.4.1/sbin`**. FRR 8.4.4 with `/root/vm/bin/with-frr8.sh COMMAND`.
- `net.ipv4.conf.default.rp_filter` is 2, as it was.
- Worktrees: `/root/bgpfc` (main, older: pull it), `/root/vm/fix` (the branch), `/root/vm/wed` (`823727c`), `/root/vm/exp` (an experiment, captures packets), `/root/vm/load`
  (`claude/load-time-2`, pushed), `/root/vm/vm-tests` and `/root/vm/vt2` (this branch).
- Built: `/root/vm/t-fix` (the branch), `/root/vm/t-wed`, `/root/vm/t-exp`. Results and logs: `/root/vm/results/wed`.
- `/root/vm/deb12`: a Debian 12 folder like the desktop's, with `/root/vm/bin/in12.sh COMMAND`. With the fixes, two of the eight run there fail, for the old GoBGP and pmacct.
- Left from cut-off runs: namespaces `bgpfc-*` and `/tmp/bgpfc-interop-*`. They are only the tests'.

```sh
/root/vm/bin/io-build.sh TREE TARGET          # build the daemons and the tests
# each test of LIST by itself, three programs at once; LIMIT is seconds a test
TREE=/root/vm/fix LIMIT=900 /root/vm/bin/with-frr8.sh /root/vm/bin/io26.sh OUT /root/vm/t-fix /opt/bird-3.4.1/sbin /root/vm/results/wed/rest.left
TREE=/root/vm/fix T=/root/vm/t-fix /root/vm/bin/with-frr8.sh /root/vm/bin/loop9.sh OUT 12 4   # number 9, 12 times, 4 at once
```

Lists: `/root/vm/results/w8` (the nine but number 9), `w9`. Long runs go in `systemd-run` with `HOME` and `PATH` set. `babel`, `rip`, `radv` take 7 to 12 minutes each.

## Rules of Austin's that still hold

The repo is public. Private files are in `/root/private-dump` and other folders of `/root` outside the repo: only root reads them, and nothing from them goes into the repo.
The notes in `/root/.claude/projects/-root-bgpfc/memory/` say more; read them first. Test routers stay in network namespaces. Timed runs one at a time.

## Open questions for Austin

- Memory: numbers in `vm-tests/results/011-memory-findings.md`. Who builds what is left?
- Hotspots 1 (neighbors with export policies of their own) and 5 (many UPDATEs of one prefix) of result 009: start on them?
- The two RPKI timings (loading the full list with routes in, and a change of 2 % of it) were asked for on 27 December and never run.
