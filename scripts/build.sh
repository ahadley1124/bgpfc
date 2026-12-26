#!/usr/bin/env bash
# What to install: target/release/{bgpfcd,bgpfcctl,bgpfc-igpd}.
#
# bgpfcctl is linked with the C library in it: it needs nothing of it that the
# system has to provide, and a command is over in a quarter less time, most of
# which is the start of the program. bgpfcd is not, as it looks up the names of
# hosts, which the C library does with what the system has.
set -euo pipefail
cd "$(dirname "$0")/.."

out=${CARGO_TARGET_DIR:-target}
cargo build --release "$@"
if RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static" \
  cargo build --release -p bgpfcctl --target-dir "$out/static"; then
  install -m 755 "$out/static/release/bgpfcctl" "$out/release/bgpfcctl"
else
  echo "build: no static C library here (Debian: libc6-dev, Fedora: glibc-static):" \
    "bgpfcctl needs the shared one" >&2
fi
