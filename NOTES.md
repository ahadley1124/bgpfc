# Notes

What was run, how long it took, peak memory, and what is open.

## Status

- **Step 0 (toolchain): done.** `//tests/programs/cat` of Rattle 3237c1496 proved
  and ran.
- **Step 1 (header): done.** `//crates/bgpfc_wire` builds with its proofs, and its
  8 tests pass. No `unproved`, no `proved = False`, no axioms listed.

## Runs

| What | Result | Time | Peak RAM | Peak swap |
|---|---|---|---|---|
| `./bootstrap.sh` | stages 4 and 5 equal, `build/rattle` sha256 `f33002fb...5747e0` | 16,060 s (4 h 28 min) | 8.6 GB | 0 |
| `echo hello \| bazel run //tests/programs/cat` (first build: logic and std) | proved, printed `hello` | 496 s | 10.3 GB | 0.16 GB |
| `bazel clean && bazel test //crates/bgpfc_wire:all` | proved, 8 of 8 pass | 498 s | 11.3 GB | 0.29 GB |
| the same after editing only `tests.rt` | proved, 8 of 8 pass | 190 s | not measured | not measured |

Peaks are the whole machine's used memory, sampled every 5 s. `bootstrap.sh`
says itself that no theorem covers the compiler it builds.

## What step 1 proves

`decode`, `encode` and `frame` are each equal to a function in
`crates/bgpfc_wire/specs/Lib.antt` for every input, and are total (no panic,
they terminate). That specification is what has to be read against RFC 4271
§4.1 and §6.1 and RFC 8654; a proof cannot say that it states the RFC.

- `decode` also: an accepted length is at least 19, and the first 19 octets are
  exactly the encoding of the header returned.
- `encode` also: if the length is within the bounds of the type, decoding its
  output, with any octets after it, returns that type and length.

As a check that the contracts bite, each of these was planted alone and refused
by the build: marker octet 254, NOTIFICATION minimum 20, Extended Message ignored
for UPDATE, a wrong Length octet in `encode`, `frame` dropping the body.

## Differences from `header.rs` on `main`

- The error is an enum with `subcode` and `data` functions, not a `DecodeError`;
  the error code (1) is not represented.
- `TooLong` carries only `len`, not `what` and `max`.
- `body_len` requires a length of at least 19, which `decode` guarantees.

## Open

- The two implementations have not been run against each other on the same input.
- `main`'s header has no benchmark here and nothing was measured for speed.
- The executable the tests run comes from a compiler no theorem covers.
- Steps 2 and later are not started. The one-peer up and down targets in
  `PLAN.md` are first measurable at step 3.

## Machine

x86-64, 4 cores, 16 GiB, 60 GB of writable disk, no swap as delivered. A 32 GiB
swap file was added (`fallocate`, `mkswap`, `swapon`), leaving 27 GB of disk.
The bootstrap did not need it.

## Setup

Rattle 3237c1496 is cloned beside this repository as `../rattle`.

    (cd ../rattle/antt && rustup target add x86_64-unknown-linux-musl)
    (cd ../rattle/rattle && ./bootstrap.sh)

`bootstrap.sh` needs only Cargo. Verifying a crate needs Bazel, and this
machine's network refuses `releases.bazel.build`, `bcr.bazel.build` and
`mirror.bazel.build`. Both are published on GitHub, which is reachable:

- Bazel 9.3.1 from the `bazelbuild/bazel` release (checksum matches the published
  one, `7f775b54...ef585c`).
- A clone of `bazelbuild/bazel-central-registry`, given with
  `--registry=file://...`.

Java also needs the proxy's trust store. The `--bazelrc` used:

    startup --host_jvm_args=-Djavax.net.ssl.trustStore=/etc/ssl/certs/java/cacerts --host_jvm_args=-Djavax.net.ssl.trustStoreType=JKS
    common --registry=file:///path/to/bazel-central-registry

The crate's `MODULE.bazel` expects Rattle at `../rattle`. Then:

    bazel test //crates/bgpfc_wire:all
    bazel run //crates/bgpfc_wire:bgpfc_wire.dev   # quick trial, no verdict

Disk: the Bazel cache reached about 15 GB, and the bootstrap's `build/stage1`..
`stage5` (about 6 GB) were deleted afterwards; `build/rattle` does not need them.
