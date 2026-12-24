#!/usr/bin/env bash
# A BGP lab on one Linux host: bgpfcd between FRR and BIRD, with an RPKI
# cache whose ROAs are made and revoked on demand. docs/lab.md explains it.
#
#   scripts/lab.sh up                     build and start everything
#   scripts/lab.sh status                 the sessions, as each side has them
#   scripts/lab.sh ctl WORD...            bgpfcctl of the lab's bgpfcd
#   scripts/lab.sh vtysh COMMAND          one command to FRR's bgpd
#   scripts/lab.sh birdc customer|internal WORD...
#   scripts/lab.sh roa add|del PREFIX MAXLEN ASN
#   scripts/lab.sh capture [FILE]         tcpdump of all BGP and RTR traffic
#   scripts/lab.sh down                   stop and remove everything
#
# Needs root, iproute2, FRR, BIRD 2 and StayRTR, and a built bgpfcd and
# bgpfcctl (BGPFC_BIN, by default target/debug). Its files are in LAB_DIR,
# by default /tmp/bgpfc-lab.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
bin=${BGPFC_BIN:-$root/target/debug}
dir=${LAB_DIR:-/tmp/bgpfc-lab}

# Private-use and documentation numbers only (docs/lab.md).
our_as=4200000001 transit_as=64512 customer_as=4200000100

# A kernel booted without IPv6 leaves the lab with IPv4 alone.
ipv6() { [ -e /proc/net/if_inet6 ]; }

in_ns() { local ns=lab-$1; shift; ip netns exec "$ns" "$@"; }

# start NAME NAMESPACE COMMAND...: in the background, its pid in NAME.pid
start() {
  local name=$1 ns=$2; shift 2
  ip netns exec "lab-$ns" "$@" >"$dir/$name.log" 2>&1 </dev/null &
  echo $! >"$dir/$name.pid"
}

# link NAMESPACE N: join it to bgpfcd's on 10.0.N.0/24 and fd00:N::/64
link() {
  ip netns add "lab-$1"
  ip link add "lab-$1" netns lab-bgpfc type veth peer name eth0 netns "lab-$1"
  ip -n lab-bgpfc addr add "10.0.$2.1/24" dev "lab-$1"
  ip -n "lab-$1" addr add "10.0.$2.2/24" dev eth0
  if ipv6; then
    ip -n lab-bgpfc addr add "fd00:$2::1/64" dev "lab-$1" nodad
    ip -n "lab-$1" addr add "fd00:$2::2/64" dev eth0 nodad
  fi
  ip -n lab-bgpfc link set "lab-$1" up
  ip -n "lab-$1" link set eth0 up
  ip -n "lab-$1" link set lo up
}

write_roas() { # from roas.txt, a "PREFIX MAXLEN ASN" a line
  local comma=''
  {
    printf '{"metadata":{"generated":0},"roas":['
    while read -r prefix maxlen asn; do
      printf '%s{"prefix":"%s","maxLength":%s,"asn":"AS%s","ta":"lab"}' "$comma" "$prefix" "$maxlen" "$asn"
      comma=,
    done <"$dir/roas.txt"
    printf ']}\n'
  } >"$dir/vrps.json.new"
  mv "$dir/vrps.json.new" "$dir/vrps.json"
}

write_configs() {
  cat >"$dir/bgpfcd.conf" <<CONF
router-id 10.0.0.1;
local-as $our_as;
log { level debug; }
listen { address 10.0.1.1; port 179; }
listen { address 10.0.2.1; port 179; }
listen { address 10.0.3.1; port 179; }
control { socket $dir/bgpfcd.sock; }
fib { mode install; }
rpki {
    mode external;
    cache 10.0.4.2 port 3323;
}
policy ANY { term all { action accept; } }
neighbor 10.0.1.2 { remote-as $transit_as; import ANY; export ANY; }
neighbor 10.0.2.2 { remote-as $customer_as; import ANY; export ANY; }
neighbor 10.0.3.2 { remote-as $our_as; import ANY; export ANY; }
CONF
  # Transit and the customer both have 192.0.2.0/24, so there is a best
  # route to choose; the customer is the AS its ROA names.
  mkdir -p "$dir/frr"
  cat >"$dir/frr/bgpd.conf" <<CONF
hostname transit
router bgp $transit_as
 bgp router-id 10.0.1.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor 10.0.1.1 remote-as $our_as
 address-family ipv4 unicast
  network 192.0.2.0/24
  network 198.51.100.0/24
  neighbor 10.0.1.1 activate
 exit-address-family
CONF
  chown -R frr:frr "$dir/frr"
  cat >"$dir/customer.conf" <<CONF
router id 10.0.2.2;
protocol device { }
protocol static { ipv4; route 192.0.2.0/24 blackhole; route 203.0.113.0/24 blackhole; }
protocol bgp bgpfc {
    local 10.0.2.2 as $customer_as;
    neighbor 10.0.2.1 as $our_as;
    ipv4 { import all; export where source = RTS_STATIC; };
}
CONF
  if ipv6; then
    cat >>"$dir/bgpfcd.conf" <<CONF
listen { address fd00:2::1; port 179; }
neighbor fd00:2::2 { remote-as $customer_as; import ANY; export ANY; }
CONF
    cat >>"$dir/customer.conf" <<CONF
protocol static { ipv6; route 2001:db8:c::/48 blackhole; }
protocol bgp bgpfc6 {
    local fd00:2::2 as $customer_as;
    neighbor fd00:2::1 as $our_as;
    ipv6 { import all; export where source = RTS_STATIC; };
}
CONF
  fi
  cat >"$dir/internal.conf" <<CONF
router id 10.0.3.2;
protocol device { }
protocol direct { ipv4; }
# The other links, through bgpfcd: an internal neighbor gets the next hops
# of external routes unchanged (RFC 4271 §5.1.3) and has to reach them.
protocol static { ipv4; route 10.0.0.0/16 via 10.0.3.1; }
protocol static own { ipv4; route 10.200.0.0/16 blackhole; }
protocol bgp bgpfc {
    local 10.0.3.2 as $our_as;
    neighbor 10.0.3.1 as $our_as;
    ipv4 { import all; export where proto = "own"; };
}
CONF
  cat >"$dir/roas.txt" <<ROAS
192.0.2.0/24 24 $customer_as
198.51.100.0/24 24 $transit_as
ROAS
  write_roas
}

up() {
  [ -x "$bin/bgpfcd" ] || { echo "no $bin/bgpfcd: cargo build, or set BGPFC_BIN" >&2; exit 1; }
  [ ! -e "$dir" ] || { echo "$dir exists: $0 down first" >&2; exit 1; }
  mkdir -p "$dir"
  chmod 755 "$dir"
  write_configs
  ip netns add lab-bgpfc
  ip -n lab-bgpfc link set lo up
  link transit 1; link customer 2; link internal 3; link rpki 4
  start stayrtr rpki stayrtr -bind 10.0.4.2:3323 -metrics.addr 127.0.0.1:9847 \
    -cache "$dir/vrps.json" -checktime=false -refresh 1
  start transit transit /usr/lib/frr/bgpd -Z -n -S -z "$dir/frr/no-zebra" \
    -f "$dir/frr/bgpd.conf" -i "$dir/frr/bgpd.pid" --vty_socket "$dir/frr" \
    --log stdout -l 10.0.1.2
  start customer customer bird -f -c "$dir/customer.conf" -s "$dir/customer.sock"
  start internal internal bird -f -c "$dir/internal.conf" -s "$dir/internal.sock"
  start bgpfcd bgpfc "$bin/bgpfcd" -c "$dir/bgpfcd.conf"
  echo "the lab is starting; '$0 status' shows its sessions, and the logs are in $dir"
}

down() {
  # Only what this lab started, in its own namespaces.
  for ns in bgpfc transit customer internal rpki; do
    if ip netns pids "lab-$ns" >/dev/null 2>&1; then
      ip netns pids "lab-$ns" | xargs -r kill 2>/dev/null || true
      sleep 0.5
      ip netns pids "lab-$ns" | xargs -r kill -9 2>/dev/null || true
      ip netns del "lab-$ns"
    fi
  done
  if [ -f "$dir/bgpfcd.conf" ]; then rm -r "$dir"; fi
}

ctl() { "$bin/bgpfcctl" -s "$dir/bgpfcd.sock" "$@"; }
frr() { in_ns transit vtysh --vty_socket "$dir/frr" -d bgpd -c "$1"; }

roa() {
  local action=$1 line="$2 $3 $4"
  grep -vxF "$line" "$dir/roas.txt" >"$dir/roas.new" || true
  if [ "$action" = add ]; then echo "$line" >>"$dir/roas.new"; fi
  mv "$dir/roas.new" "$dir/roas.txt"
  # StayRTR reads the file every second and notifies its routers.
  write_roas
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  status)
    ctl show neighbors
    ctl show rpki
    frr "show bgp summary"
    ;;
  ctl) shift; ctl "$@" ;;
  vtysh) frr "$2" ;;
  birdc) sock=$dir/$2.sock; shift 2; birdc -s "$sock" "$@" ;;
  roa)
    { [ $# -eq 5 ] && [[ $2 == add || $2 == del ]]; } || { echo "usage: $0 roa add|del PREFIX MAXLEN ASN" >&2; exit 2; }
    shift; roa "$@"
    ;;
  capture)
    file=${2:-$dir/lab.pcap}
    echo "writing $file; Ctrl-C ends it" >&2
    in_ns bgpfc tcpdump -i any -U -w "$file" 'tcp port 179 or tcp port 3323'
    ;;
  *) sed -n '2,/^set /{/^#/s/^# \{0,1\}//p}' "$0"; exit 2 ;;
esac
