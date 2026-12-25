#!/usr/bin/env bash
# Lists the RFCs of the working groups around BGP that docs/bgp-rfcs.md does
# not have, newest last. Run it by hand; it needs the network, so no gate
# does.
#
#   scripts/new-rfcs.sh [FIRST]     RFCs from number FIRST on (default 9900)
set -euo pipefail
cd "$(dirname "$0")/.."

first="${1:-9900}"
groups='idr|grow|sidrops|bess|lsr|bfd|lsvr|spring'

curl -sfL https://www.rfc-editor.org/rfc-index.xml |
  tr -d '\n' | sed 's/<rfc-entry>/\n&/g' |
  grep -E "<wg_acronym>($groups)</wg_acronym>" |
  sed -E 's/^<rfc-entry> *<doc-id>RFC0*([0-9]+)<\/doc-id> *<title>([^<]*)<.*<wg_acronym>([a-z]+)<.*/\1 \3 \2/' |
  sort -n | while read -r number group title; do
    if [ "$number" -ge "$first" ] && ! grep -q "^| \[$number\]" docs/bgp-rfcs.md; then
      echo "RFC $number ($group): $title"
    fi
  done
