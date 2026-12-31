# Plan

Reference: `main` at `bc00a68a`, about 280,000 lines of Rust.
Toolchain: `anthropics/rattle` at `3237c1496` ("Initial release").

## Toolchain

`scripts/toolchain.sh` checks the machine and builds the compiler. It needs
x86-64 Linux with AVX2, and Rattle's README asks for 32 GiB of memory to build
it (16 GiB to use it), about 10 GB of disk, rustup, Bazelisk and gcc. The build
takes four to six hours on 12 cores, by the same README.

The bgpfc test VM cannot do it: its processor has no AVX2 and it has 7 GiB.

### Measured

A cloud VM with AVX2 and AVX-512, 4 cores, 15 GiB of memory and 20 GiB of added
swap: the bootstrap was started on 2026-12-31 at 22:40 UTC and had not finished
when this was written. Whether it can be built there is not yet known.

## State

`wire/` holds a first draft of the message header, KEEPALIVE and NOTIFICATION,
with contracts and the Rust tests carried over. It has never been compiled or
proved, so none of it counts as ported. `toolchain/` (ignored by git) is the
checkout of Rattle that `MODULE.bazel` names.

## Order

Each step follows the dependencies of the Rust crates and ends verified.

1. `wire`: the message header and KEEPALIVE first, then NOTIFICATION, OPEN,
   ROUTE-REFRESH and UPDATE. Proved: no input panics, and decoding what was
   encoded gives the message back.
2. `crypto`, `log`.
3. `fsm`: RFC 4271 section 8, with every (state, event) pair.
4. `policy`, `filter`, `rib`: route selection proved against a model of
   RFC 4271 section 9.1.
5. `config`, `control`, `rpki`, `rtr`, `mrt`, `bmp`, `bfd`.
6. `sys` and `fib`, then `bgpfcd` and `bgpfcctl`.
7. `birdc`, the IGPs, `sidecar`.

## Known gaps

Read in Rattle's documentation and libraries, not yet tried.

- Netlink, and the socket options for TCP MD5, TCP-AO, TTL security and
  binding to a device, are not in Rattle's libraries. They need `asm fn` with
  contracts, or C calls, which leave the executable without a theorem.
- The library cannot start a process, which `sidecar` and the hooks do.
- Most of the library has no functional contracts yet.
- Only x86-64 Linux.
