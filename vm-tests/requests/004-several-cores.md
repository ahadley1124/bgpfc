# 004: the route table over several cores

**Commit:** `5ed4794`, from the bundle here, in a clone that has `main` at `f2dd004` or later:

    git bundle unbundle vm-tests/requests/5ed4794.bundle
    git checkout --detach 5ed4794

It has the commits of 001 to 003 as well. **Please do this one first**, and stop a long run for it if one
is going.

**What is new:** the table is in as many parts as there are cores, each with a thread of its own
(`threads N;` in the file sets how many; docs/config.md, "Several cores"). Here, where the machine was busy
with other work, 13.2 million routes from 40 peers took 39 to 44 s with one thread and 27 s with two, and every
chosen route was the same. Four threads were no faster than two there, as the peers want the same four
cores.

Two defaults have changed, so that the same job is compared: put `graceful-restart no;` in each
neighbor (it is `aware` now, as in BIRD), and keep `enforce-first-as no;`.

**1. Time and memory.** The setup of "BIRD 3.4.1 against bgpfc 0c565f9", 78 sessions, five runs each in turns
with nothing else running:

| | |
|---|---|
| `5ed4794` with `threads 1`, `threads 2`, `threads 3`, `threads 4` | the load, processor time, peak memory, memory 60 s after |
| `9700d6e` | the same: whether `threads 1` costs anything against it |

Then the largest session lost and back, and all but the largest lost, for `threads 1` and `threads 4`.

**2. The same routes.** The best route of every network, and what each receiver was sent, for `threads 1`, `2`
and `4`, and for BIRD 2.20.1 if it is there: totals of what differs. After the load, after the loss and after
the return.

**3. A long run**, once 1 and 2 are done: `threads 4`, six hours or more, with sessions that go and
come, a reload of the policies every few minutes and queries meanwhile. Memory by the minute, sessions
lost, and at the end the routes again as in 2 against a daemon freshly started.

If something is odd, please give the lines of the log with the times, and `top -H` of the daemon if it
uses processor time with nothing to do: that was a bug of this work that is fixed.

**4. One command again.** "Five public tables" has `bgpfcctl show route NET all` at 13.6 ms against 3.1 ms of
BIRD's. `bb054c4`, which `5ed4794` has and `de88fc0` has not, answers such commands without waking other
threads; here it takes 1.4 ms, the start of the program included. Please time it again as you did, and with
`bgpfcctl bird show route NET all`, which asks once instead of twice.
