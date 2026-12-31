# Plan

## Goals

1. **Memory** below the Rust version's 603 MB on the RouteViews Fortaleza table
   (13.6 million routes, real filters and RPKI, 12 threads, commit `dc938e9a`).
   That is about 44 bytes a route, all included.
2. **Speed**: see changes down to a microsecond; anything finer is not a target.
   A single peer going down, and a single peer coming up, each take under 1 second,
   preferably under 400 ms. The table size for those two was not given; the
   assumption is a full-table peer on the Fortaleza setup of goal 1.
   (These targets were relayed by another session from the user.)
3. **Multi-threaded by default**: as many parts of the table as there are cores,
   with no setting needed.

A smaller footprint will come from the layout of the data, not from the change of
language. Each step that stores routes is measured against `main` before the next.

## What Rattle costs (read at Rattle commit 3237c1496)

- Its authors call it a research preview, not for production use.
- It needs x86-64-v3 (AVX2, BMI2, FMA). The daemon built from this branch will not
  run on older processors, such as the Xeon E5-2450 of the test VM.
- Building the compiler takes 4 to 6 hours on 12 cores with 32 GiB of memory;
  using it takes 16 GiB.
- There is no `mmap`, no way to start a process (hooks, the Routinator sidecar),
  few system calls in `os::linux`, and no `asm!`.
- A foreign function's contract is an axiom, and no theorem covers an executable
  that has one. Netlink and socket options may need such calls, so those parts are
  to sit in one small crate, as `bgpfc-sys` does.

## Rules

- Unsigned, unproved or unmeasured work is named as such. No contract is weakened
  to get a proof through, and `proved = False` is for timing runs only.
- Peer input never crashes the daemon; arithmetic and indexing are proved in range.
- No code is copied from BIRD or FRR.
- Protocol behavior follows the RFCs, cited by section, as on `main`.

## Order of work

| Step | What | Done when |
|---|---|---|
| 0 | Toolchain built from source, pinned commit | a shipped example proves and runs |
| 1 | BGP message header, decode and encode | proved, with round-trip contracts and tests |
| 2 | UPDATE, attributes and NLRI | same octets in and out as `main` on its seeds |
| 3 | Route store, one part a core | **memory, time, peer-down and peer-up compared with `main`** |
| 4 | Decision process | proved against a list-based specification |
| 5 | Policy, filters, RPKI | same verdicts as `main` |
| 6 | Sessions and FSM | session with BIRD in a network namespace |
| 7 | Kernel routes (netlink) | reconcile proved; FFI confined |
| 8 | Control, config, the other protocols | one at a time |

Step 3 is where the goals are first tested. If the store is not clearly smaller and
no slower there, stop and decide again before going on.

The Rust version is about 280,000 lines. This is a long effort, one proved slice
at a time.
