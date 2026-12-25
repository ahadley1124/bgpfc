#!/usr/bin/env bash
# Write the special-purpose prefixes of contrib/examples/bogons.conf anew, from
# the IANA registries (RFC 6890, RFC 8190): those that are not globally
# reachable, which RFC 7454 §6.1.1 has dropped on Internet sessions. Run it by
# hand, and read the difference before you use it.
#
#   scripts/update-bogons.sh                 # fetches both registries
#   scripts/update-bogons.sh V4.csv V6.csv   # uses files fetched before
#
# Needs python3, and curl to fetch.
set -euo pipefail
cd "$(dirname "$0")/.."
out=contrib/examples/bogons.conf
url=https://www.iana.org/assignments
if [ $# -eq 2 ]; then
    v4=$1 v6=$2
elif [ $# -eq 0 ]; then
    dir=$(mktemp -d)
    trap 'rm -rf "$dir"' EXIT
    v4=$dir/v4.csv v6=$dir/v6.csv
    curl -fsS -o "$v4" "$url/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv"
    curl -fsS -o "$v6" "$url/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv"
else
    sed -n '2,11p' "$0" >&2
    exit 2
fi
python3 - "$v4" "$v6" "$out" <<'PY'
import csv, ipaddress, re, sys

def rows(name):
    """Network, name, RFC and whether it is globally reachable."""
    with open(name, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            r = {k.strip(): " ".join((v or "").split()) for k, v in r.items() if k}
            if r["Termination Date"] not in ("", "N/A"):
                continue
            # A block may have a footnote, and a row more than one block.
            for block in re.sub(r"\[\d+\]", "", r["Address Block"]).split(","):
                rfc = re.search(r"RFC\s?(\d+)", r["RFC"])
                yield (ipaddress.ip_network(block.strip()), r["Name"],
                       f"RFC {rfc[1]}" if rfc else "IANA", r["Globally Reachable"].startswith("True"))

lines, most = [], {4: 24, 6: 48}
for version, name in ((4, sys.argv[1]), (6, sys.argv[2])):
    found = list(rows(name))
    if len(found) < 10:
        sys.exit(f"{name}: not the registry: {len(found)} blocks")
    reachable = [n for n, _, _, ok in found if ok and n.prefixlen <= most[version]]
    # Not a block with parts that are announced: its other parts have rows of
    # their own.
    bad = [f for f in found if not f[3] and not any(n.subnet_of(f[0]) for n in reachable)]
    for net, what, rfc, _ in sorted(bad):
        if any(net != o[0] and net.subnet_of(o[0]) for o in bad):
            continue
        whole = net.max_prefixlen
        item = f"{net}" if net.prefixlen == whole else f"{net} le {whole}"
        lines.append(f"    {item + ';':<27} # {what.lower()} ({rfc})")

text = open(sys.argv[3], encoding="utf-8").read()
new, n = re.subn(r"(    # BEGIN registries\n).*?(    # END registries\n)",
                 lambda m: m[1] + "\n".join(lines) + "\n" + m[2], text, flags=re.S)
if n != 1:
    sys.exit(f"{sys.argv[3]}: the marks are gone")
open(sys.argv[3], "w", encoding="utf-8").write(new)
PY
git --no-pager diff --stat -- "$out"
