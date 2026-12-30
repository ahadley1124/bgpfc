# Porting bgpfc to Blood

This branch rewrites bgpfc from Rust to [Blood](https://blood-lang.org) 0.0.26, which `workspace.blood` pins. The Rust
in `crates/` is the reference and stays until the Blood package that replaces it gives the same results. The branch is
an experiment: Blood is pre-alpha and its authors say not to use it in production.

AGENTS.md holds here but for what is about Rust, Cargo, Clippy and Miri. What follows takes the place of that.

## Packages

- `crates/bgpfc-NAME` becomes `blood/NAME`, package and namespace `bgpfc.NAME`. The daemons and tools become
  `bgpfc.bgpfcd`, `bgpfc.igpd`, `bgpfc.ctl`.
- A Rust module `foo.rs` becomes `foo.blood` in the same namespace; its tests go to `foo_tests.blood`.
- Dependencies go the way AGENTS.md §2 has them. No packages but `std` and our own; `verify` in `test_deps` only.
- Only `bgpfc.sys` has an `ffi` block or provides `std.Unsafe`. It lists each C symbol by name, never `*`.
- Pure packages set `caps: []`.

## Behavior

- Wire bytes, log lines, configuration, command output and error texts are the same octet for octet.
- Every RFC citation, `NOTE(interop)` and `invariant:` comment comes along, and doc comments on `pub` items.
- Input from outside never traps. Blood traps on overflow, on indexing out of bounds and on cutting a `str` within a
  character, so wire data is read through the `Reader` cursor and arithmetic on it is checked. Conversions such as
  `to_u8()` wrap silently: check the range first where Rust used `try_from`.
- `std.Map` and `std.Set` are unseeded: where a peer chooses the keys, use `std.SecureMap` or an ordered structure.
- Time comes in as an argument, as in Rust.

## From Rust to Blood

| Rust | Blood |
|---|---|
| `Result<T, E>` as a return type | `-> T needs { S } fails { E }`, in that order |
| `dyn Trait`, associated types | an `enum`, a generic with a trait bound, or a `service` with a `layer` |
| a stored closure that captures | a struct of what it captures and a function on it |
| `Arc<T>` for sharing attributes | see the design note of the package; `std.sync.Shared` is linear |
| `mpsc` | `std.sync.Channel` |
| a mutable `static` | state that is passed, or a service; there are no mutable globals |
| macros (`info!(...)`) | functions that take fields |
| `proptest` | `test "..." (seed: u64, mut t: std.Tape)` or `verify.property` |

## Done means

- Every Rust test has a Blood test with the same input and the same expected value. One that cannot be ported is
  listed in `blood/STATUS.md` with the reason. None is weakened, skipped or left out in silence.
- `blood check`, `blood lint` and `blood test` pass for the package, with no `todo`, stub or placeholder in it.
- `blood/STATUS.md` has the package's line: Rust tests, Blood tests, what is missing.

## Tests that need a network of their own

Tests that change routes are tagged `privileged` and refuse to run where there is a network already in use. So
`blood test` for everything is two commands, the second as root:

```sh
blood test --skip-tag privileged
BLOOD_JOBS=1 unshare --net blood test --tag privileged blood/fib
```

## Building

Binaries that are run or measured are built with link-time optimisation over the whole program, as the Rust's release
profile has it (`lto = "fat"`):

```sh
blood build --release --lto full bgpfc.bgpfcd.main -o bgpfcd
```

Without it small functions of one package are not inlined into another. The flag needs `ld.lld`.
