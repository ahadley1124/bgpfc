# 007: main with everything that is finished

**Commit:** `8d15a50`, the tip of `main` when this was written (00:42 UTC). For the **desktop**: stop what else runs there
first. If it runs on `58cc544` already, go on with that: what came since makes no difference to times and memory.

    git fetch origin main && git checkout --detach 8d15a50

**Not begun yet?** Then take `627945c` instead, the tip of `main` at 01:38 UTC: number 107 in it keeps the session of a
neighbor that has read again when its routes have very long attributes, which point 4 is about. If it has begun, go on: with the
routes of real tables both do the same.

It has numbers 1 to 98 of requests 005 and 006, with the repairs that came of interop, the change for neighbors that read slowly (number 88) included. That came right
after the rest, so there is this one request in place of the two that were announced.

What comes before and after it is in request 006. While times are measured, nothing else is to run.

**Build:** `scripts/build.sh`, and what it installs. Measure nothing else.

**Measure:**

1. **Load, memory and loss**, the setup of 004, with `threads 1` and `threads 4`, five runs each in turns: seconds,
   processor time, peak memory, memory 60 s after, the largest session lost and back.
2. **The same routes** for `threads 1` and `threads 4` and for BIRD, as in 002: totals of what differs, after the
   load, the loss and the return.
3. **One file in BIRD's language for both daemons**, with the filters and ROAs of 003, and reloads of the filter.
4. **A neighbor that reads nothing**: one session of the 78 whose other side stops reading while the largest session
   is lost and comes back three times, for five minutes. Its session is to stay up as long as it reads again within
   the send hold time (8 minutes if nothing is set), the others are not to wait, and memory is not to grow with
   each loss. Once it reads again it must hold the same routes as a receiver beside it. Then the same with one that never
   reads again: its session ends by the send hold timer, and nobody else's.
5. **A long run** to end with, as in 004, on all cores that `threads` takes by itself (leave it out of the file).

**What differs from 5ed4794, and matters for a comparison:**

- With a file in BIRD's language bgpfcd keeps when each route last changed, as BIRD does. In our own language that
  is `route-times yes;`, off if it is left out.
- `threads` left out means as many as there are cores.
- `graceful-restart` is `aware` if left out, as in BIRD.

**Please give**, besides the times, sessions lost, lines of the log at `warn` or above by kind and count, and
anything that BIRD and bgpfcd answer differently to the same command. The write-up goes to
`vm-tests/results/007-desktop.md`: totals and times only.
