#!/usr/bin/env bash
# quick.sh LOGS COMMIT...: the quick checks of request 005 on each commit, in the clone one is in, with
# the logs in the directory LOGS, outside of the clone. A line for each on standard output.
D=$(cd "$(dirname "$0")" && pwd); L=$(mkdir -p "$1" && cd "$1" && pwd); shift
cp "$D/side_by_side.py" "$L/"   # a commit that is checked out does not have it
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 D L
step(){ local n=$1; shift; "$@" >"$L/$C-$n.log" 2>&1 || echo "$n" >>"$L/$C.failed"; }
std(){ step fmt cargo fmt --all --check; step deps scripts/check-deps.sh
  step clippy cargo clippy --workspace --all-targets -- -D warnings; step test python3 "$L/side_by_side.py"; }
prof(){ export CARGO_TARGET_DIR=$PWD/target/profiling
  step clippy-prof cargo clippy --workspace --all-targets --features profiling -- -D warnings
  step test-prof python3 "$L/side_by_side.py" --features profiling; }
for C in "$@"; do
  export C; s=$SECONDS; rm -f "$L/$C.failed"; git checkout -q --detach "$C" || { echo "$C quick FAIL checkout"; continue; }
  std & prof & wait
  if [ -e "$L/$C.failed" ]; then echo "$C quick FAIL $(tr '\n' ' ' <"$L/$C.failed")"; else echo "$C quick PASS $((SECONDS-s))s"; fi
  # Test programs of older commits, which nothing needs any more.
  find target -path '*/deps/*' -type f -perm -u+x ! -name '*.so' -mmin +60 -delete 2>/dev/null
done
