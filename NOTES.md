# Notes

What was run, how long it took, peak memory, and what is open.

## Status

- **Step 0 (toolchain): done.** `//tests/programs/cat` of Rattle 3237c1496 proved
  and ran.
- **Step 1 (header): drafted only.** `crates/bgpfc_wire` has not been parsed,
  compiled, proved or tested by anything yet.

## Runs

| What | Result | Time | Peak RAM | Peak swap |
|---|---|---|---|---|
| `./bootstrap.sh` | stages 4 and 5 equal, `build/rattle` sha256 `f33002fb...5747e0` | 16,060 s (4 h 28 min) | 8.6 GB | 0 |
| `echo hello \| bazel run //tests/programs/cat` (first build: logic and std) | proved, printed `hello` | 496 s | 10.3 GB | 0.16 GB |

Peaks are the whole machine's used memory, sampled every 5 s. `bootstrap.sh`
says itself that no theorem covers the compiler it builds.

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

Java also needs the proxy's trust store:
`--host_jvm_args=-Djavax.net.ssl.trustStore=/etc/ssl/certs/java/cacerts`.
`bazel build --nobuild` of `tests/outside` then resolved every dependency.
