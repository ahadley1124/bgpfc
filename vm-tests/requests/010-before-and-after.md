# 010: the same as 007 with what is there now (for the desktop, when 007 is done)

**Build:** branch `checks-5` at `9b520d5` (the same code as `bffe626` and `8883786`) (`git fetch origin checks-5`). The figures of 007 (`8d15a50`) are the ones from before.

Same tables, same settings, 5 runs each, nothing else running:

1. A, C, D, E and the memory 60 seconds after the load, with `threads 1`, `4` and `12`. No BIRD: it is what it was.
2. A changed import policy on all neighbors (each route gets another community): from the reload until the last UPDATE, and the CPU time. With `threads 1` and
   `4`, of `8d15a50` and of `9b520d5` (the same code as `bffe626` and `8883786`).
3. If there is a cache at hand (StayRTR or the test program's): one VRP that changes with a full set of them loaded, from the change to the UPDATE,
   with both builds.

Expected here, on a busy machine: about 13 to 20 % less memory, one VRP in a millisecond and not in 200, loads about as fast as before. **If a load
takes more than 3 % longer than in 007, that matters more than all the rest: say so first.**

Results in `results/010-desktop.md`, totals and times alone.
