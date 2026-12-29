# Handoff: the desktop test machine

Written Monday 2026-12-28, 20:30 New York time, for a new session on the same computer. State here is as of then: check it again.

## Job
Test machine for bgpfc (`github.com/ahadley1124/bgpfc`, public). It builds, checks and times; it changes no code and merges nothing. The cloud sessions code and merge. Wednesday's version is main `823727c`; `checks-6` (`77463f0`) is the fallback. The 12-hour run (a cloud session's job) has to start by 1 AM New York on Wednesday 2026-12-30, so report a real fault at once.

## Never
* Leave the WSL distros `Ubuntu-22.04`, `kali-linux` and `docker-desktop` and their disk files alone: no unregister, repair, move or copy. No `wsl --shutdown`.
* Do not change the Windows power plan or update settings, and do not close programs (name a busy one and ask). Stop only what you started.
* If `sudo` asks for a password, stop and give the command to run by hand.
* `~/private` in the bench distro holds other people's private programs, and there is a private table of routes. Nothing from them goes into any repository, not the programs, patched copies, peers, addresses or routes. Results carry totals and times only.
* Never put an email address, key or password in the repository. No push to main.
* Results were pushed to `vm-tests` as unsigned commits with Austin's OK (the key wants a passphrase). A new session should confirm that before relying on it.

## Setup
* Windows, Ryzen 7 5700X (12 threads). WSL2 distro `bgpfc-bench` (Ubuntu 22.04, on D:), user `bench`, root with `wsl -d bgpfc-bench -u root`. 12 GB.
* Rust 1.101.0 (the repo pins it), `nightly-2026-12-26` for fuzz and Miri. BIRD 2.20.1 and 3.4.1 in `~/builds/bird-*/sbin`.
* Clone `~/bgpfc-test`; worktrees `~/t012/{v121,c6,c7,pr557,m823}` (v1.2.1 `ab71071`, `77463f0`, `8f2edd2`, `d897bc5`, `823727c`); builds `~/builds/bgpfc/012/<name>/`; targets `~/nt/t012-<name>`.
* Interop: Debian 12 chroot `/srv/bookworm` (both BIRDs in `/opt`, trees in `/work/t012`). No SEG6 and no `nft` in this kernel.
* Table `~/bench-data/fortaleza-rib.20261227.2200.bz2` (22 + 23 sessions, 13,595,856 routes), RPKI list `~/bench-data/vrps.csv`. The bench program and its adapter are under `~/private/bench-log`.
* On Windows, `%USERPROFILE%\bgpfc-night\`: one folder for each round (`t012`, `t557`, `w557`, `r823`) with the supervisor, stage scripts, logs and reports; `vm-tests-repo` (clone of this branch); `swap-device.txt`. Stage scripts run from `/home/bench/rv/scripts/`.
* Scripts go to WSL as files (`wslpath -a "$(cygpath -m file)"`, `MSYS_NO_PATHCONV=1`, strip `\r`).

## Stopped (20:29 New York, Monday 2026-12-28)
At Austin's word the old session stopped. **Nothing is running**: its queue, its waiting task and the later look for PR 556 are stopped, no timer is set, swap is on, and no files were deleted.

The queue was `%USERPROFILE%\bgpfc-night\r823\supervise.ps1` on `823727c`. It was in its first stage, Miri, after 15 minutes, **not finished, so no result**. Fuzz, interop and all timings had not started. **No result for `823727c` counts yet** (only its release build, `sha256` of `bgpfcd` beginning `e2b9e6db`, is done).

To run it all, start that script again, detached (`Start-Process pwsh -WindowStyle Hidden -ArgumentList '-NoProfile','-File',<path>`), after removing its old `*.out`, `*.stage` and `supervisor.ended` if there, as `*.out` is appended to. Stages, each writing `<stage>.out` and `<stage>.stage`:
1. `miri`, `fuzz` (table, update, attributes, 20 minutes each), `interop` (whole suite; `a_vpn_over_srv6_with_frr` apart, as it hangs; failures again on `823727c`, v1.2.1, `checks-6`).
2. A 60 second check that nothing on Windows uses half a core (else it writes `busy-before.txt` and times nothing). Then swap off and `time`: `threads12` (BIRD 2.20.1 the reference), `threads1`, `threads2`, `threads4` (A,C,D,E,F,M, 5 runs), `more1` (1 thread, A and E, 10 runs); `checks-6` and `823727c` in turn. Reference of the last four: v1.2.1 with 12 threads. Other activity goes to `busy-during.txt`.

All of it takes about 6.5 hours, a rough estimate. The supervisor turns swap on again.

## Then, in order
1. Read the stage logs, reports and both `busy-*` files. Known: the `attributes` crashes from an `fe80:N::` next hop, and 9 interop failures that v1.2.1 and `checks-6` have too (see `vm-tests/results/013-desktop-pr557.md`). Anything else is new.
2. Write `vm-tests/results/014-desktop-823727c.md` (totals and times only) and report. Austin's questions: at 1 thread, is PR 557 and after slower than `checks-6` when three large peers are lost (was 6.34 s against 5.20 s) and on filter reload (38.05 against 35.51 s)? Both were timed while a camera program (`LorexCloud`) disturbed the machine. At 12 threads, is losing one peer (247.5 against 234.6 ms) or the reload (4.71 against 4.57 s) more than noise?
3. Austin then wants the newest main tested. Check whether PR 556 is on main (open at the time of writing; another session merges it, only if its tests are good), about every 15 minutes until noon New York on Tuesday; if it has not come, say so and stop. If it has: pull, build the newest commit, run Miri, fuzz, interop, then the 12-thread Fortaleza timings against `823727c`, on a quiet machine. Finish with the commit, anything new that fails, and load time and memory against `823727c`.

To run a new round, copy the `r823` folder's scripts under a new name and change the tree, build and folder names in them. A new build: `scripts/build.sh` with its own `CARGO_TARGET_DIR`, then copy `bgpfcd`, `bgpfcctl`, `bgpfc-igpd`.

## Results so far (these count: all from before the stop)
`vm-tests/results/012-desktop.md` (`checks-6`, v1.2.1, PR 557 at 12 threads) and `013-desktop-pr557.md` (all other checks of PR 557; nothing against using it; its 4, 2 and 1 thread times were disturbed and do not count). At 12 threads PR 557 loaded in 10.96 s against 12.20 s for `checks-6`, with 603 against 661 MB (peak 628 against 681).

## Open
* Test C of the bench program has a bug its author reported; a new program was to come. Its times are not to be relied on.
* The `fe80:N::` next hop is altered (`scope::raw_v6` in `NextHop::encode`): cause found, not fixed.
* "number of routes" fails because the program expects the networks sent, not those in the table (73 with `NO_EXPORT`).
* `links_without_a_network` and `pmbmpd_follows_the_sessions_and_the_routes`: causes not traced.
