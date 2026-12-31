#!/bin/bash
# Builds the Rattle compiler at the commit that PLAN.md names.
#   scripts/toolchain.sh DIRECTORY
set -euo pipefail

commit=3237c1496
dir=${1:?usage: toolchain.sh DIRECTORY}

fail() { echo "toolchain: $*" >&2; exit 1; }
[ "$(uname -sm)" = "Linux x86_64" ] || fail "needs x86-64 Linux"
grep -qw avx2 /proc/cpuinfo || fail "the processor has no AVX2"
for tool in git gcc rustup bazel; do
  command -v "$tool" > /dev/null || fail "$tool is not installed"
done
memory=$(awk '/^MemTotal/ { print int($2 / 1048576) }' /proc/meminfo)
[ "$memory" -ge 30 ] || echo "toolchain: warning: ${memory} GiB of memory, Rattle asks for 32" >&2

[ -d "$dir/.git" ] || git clone https://github.com/anthropics/rattle "$dir"
git -C "$dir" checkout --quiet "$commit"
(cd "$dir/antt" && rustup target add x86_64-unknown-linux-musl)
(cd "$dir/rattle" && ./bootstrap.sh)
