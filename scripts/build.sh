#!/usr/bin/env bash
# What to install: target/release/{bgpfcd,bgpfcctl,bgpfc-igpd}.
#
#   scripts/build.sh [--pgo] [OPTION OF cargo build...]
#
# --pgo has the compiler know what bgpfcd does most: it builds one that counts, has it
# load and withdraw tables, and builds again with the counts (docs/PROFILING.md,
# "Profile-guided builds"). It takes twice as long, and needs llvm-profdata:
# `rustup component add llvm-tools`.
#
# bgpfcctl is linked with the C library in it: it needs nothing of it that the
# system has to provide, and a command is over in a quarter less time, most of
# which is the start of the program. bgpfcd is not, as it looks up the names of
# hosts, which the C library does with what the system has.
set -euo pipefail
cd "$(dirname "$0")/.."

out=${CARGO_TARGET_DIR:-target}

# train: leave in $1, a directory of its own, what bgpfcd counted, as `bgpfcd.profdata`.
train() (
  dir=$1
  profdata=$(find "$(rustc --print sysroot)/lib/rustlib" -name llvm-profdata -print -quit)
  if [ -z "$profdata" ]; then
    echo "build: --pgo needs llvm-profdata: rustup component add llvm-tools" >&2
    return 1
  fi
  RUSTFLAGS="${RUSTFLAGS:-} -C profile-generate=$dir" \
    cargo build --release -p bgpfcd -p bgpfc-bench -p bgpfcctl --target-dir "$dir/target"
  bin=$dir/target/release

  # Two neighbors on loopback, each with a table, so that routes compete and are sent on.
  sed "s|/tmp/bgpfc-bench.sock|$dir/sock|" contrib/bgpfc-bench.conf >"$dir/bgpfcd.conf"
  # A next hop that resolves: a route with another is held, and little is done with it.
  hop=$(ip -4 route show default 2>/dev/null | awk '$2 == "via" { print $3; exit }')
  table=(--prefixes 200000 --attr-sets 40000 --next-hop "${hop:-192.0.2.1}" --hold 1)
  # Only bgpfcd's counts are wanted.
  tool() { LLVM_PROFILE_FILE=/dev/null "$@"; }
  LLVM_PROFILE_FILE=$dir/bgpfcd-%p.profraw "$bin/bgpfcd" -c "$dir/bgpfcd.conf" &
  daemon=$!
  trap 'kill "$daemon" 2>/dev/null || true' EXIT
  tool "$bin/bgp_loadgen" --listen 127.0.0.2:11180 --seed 2 --scenario churn --rate 5000 "${table[@]}" &
  second=$!
  tool "$bin/bgp_loadgen" --connect 127.0.0.1:11179 --scenario withdraw-all "${table[@]}"
  if [ "$(tool "$bin/bgpfcctl" -s "$dir/sock" show fib | wc -l)" -lt 1000 ]; then
    echo "build: bgpfcd used no routes: no network here that ${hop:-192.0.2.1} is on" >&2
    return 1
  fi
  tool "$bin/bgpfcctl" -s "$dir/sock" show routes >/dev/null
  wait "$second"
  # It writes the counts as it ends.
  kill -TERM "$daemon"
  wait "$daemon"
  "$profdata" merge -o "$dir/bgpfcd.profdata" "$dir"/bgpfcd-*.profraw
)

if [ "${1:-}" = --pgo ]; then
  shift
  mkdir -p "$out"
  pgo=$(cd "$out" && pwd)/pgo
  mkdir -p "$pgo"
  rm -f "$pgo"/*.prof*
  train "$pgo"
  export RUSTFLAGS="${RUSTFLAGS:-} -C profile-use=$pgo/bgpfcd.profdata"
fi
cargo build --release "$@"
if RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static" \
  cargo build --release -p bgpfcctl --target-dir "$out/static"; then
  install -m 755 "$out/static/release/bgpfcctl" "$out/release/bgpfcctl"
else
  echo "build: no static C library here (Debian: libc6-dev, Fedora: glibc-static):" \
    "bgpfcctl needs the shared one" >&2
fi
