#!/usr/bin/env bash
# AGENTS.md §5: Miri on the crates with unsafe code or byte-level parsing,
# the profiling build's counting allocator in bgpfc-sys included, and on
# bgpfc-rpki, whose VRP set the RTR decoder in bgpfc-rtr fills.
# Needs `rustup toolchain install nightly -c miri -c rust-src` once.
set -euo pipefail
cd "$(dirname "$0")/.."

export MIRIFLAGS="${MIRIFLAGS:--Zmiri-strict-provenance}"
exec cargo +nightly miri test -p bgpfc-wire -p bgpfc-sys -p bgpfc-fib \
  -p bgpfc-rpki -p bgpfc-rtr -p bgpfc-bfd -p bgpfc-mrt -p bgpfc-bmp -p bgpfc-crypto -p bgpfc-igp -p bgpfc-ospf -p bgpfc-isis -p bgpfc-rip -p bgpfc-radv -p bgpfc-babel --features bgpfc-sys/profiling "$@"
