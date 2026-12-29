package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"sort"
	"strings"
)

const las = 64500

func writeConf(p *player, kind, mode, variant, rtr, out string) {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("router id 10.1.255.254;")
	w("log stderr all;")
	if kind == "bird3" {
		w("threads 4;")
	}
	w("define LAS = %d;", las)
	w("protocol device { scan time 60; }")
	w("protocol direct { ipv4; interface \"vdut\"; }")
	w("protocol static nh6 { ipv6; route 2001:db8:1::/48 via \"vdut\"; }")
	filt := mode == "filter"
	if filt {
		w("roa4 table roas4; roa6 table roas6;")
		h, port, _ := strings.Cut(rtr, ":")
		w("protocol rpki cache { roa4 { table roas4; }; roa6 { table roas6; }; remote %s port %s; retry keep 5; refresh keep 900; expire keep 172800; }", h, port)
		b.WriteString(`
define BOGON_ASNS = [ 0, 23456, 64496..131071, 4200000000..4294967295 ];
define BOGONS4 = [ 0.0.0.0/8+, 10.0.0.0/8+, 100.64.0.0/10+, 127.0.0.0/8+, 169.254.0.0/16+, 172.16.0.0/12+,
  192.0.0.0/24+, 192.0.2.0/24+, 192.168.0.0/16+, 198.18.0.0/15+, 198.51.100.0/24+, 203.0.113.0/24+, 224.0.0.0/3+ ];
define BOGONS6 = [ ::/8+, 100::/64+, 2001:2::/48+, 2001:10::/28+, 2001:db8::/32+, 2002::/16+, 3ffe::/16+,
  fc00::/7+, fe80::/10+, fec0::/10+, ff00::/8+ ];
define TRANSIT_FREE = [ 174, 701, 1299, 2914, 3257, 3320, 3356, 3491, 5511, 6453, 6461, 6762, 6830, 7018, 12956 ];

function common(int pn; int lp; bool small) -> bool
{
  if bgp_path.len > 64 then return false;
  if bgp_path ~ BOGON_ASNS then return false;
  if small && bgp_path ~ [= * TRANSIT_FREE * TRANSIT_FREE * TRANSIT_FREE * =] then return false;
  bgp_large_community.delete([(LAS, *, *)]);
  bgp_large_community.add((LAS, 1, pn));
  bgp_large_community.add((LAS, 3, VARIANT));
  bgp_local_pref = lp;
  if (65535, 0) ~ bgp_community then bgp_local_pref = 0;
  if bgp_path ~ [= 6667 * =] then bgp_local_pref = bgp_local_pref + 5;
  if VARIANT = 2 && bgp_path.len > 5 then { bgp_local_pref = bgp_local_pref - 10; bgp_community.add((LAS, 5)); }
  if VARIANT = 2 && pn % 3 = 0 then bgp_med = 0;
  return true;
}
function in4(int pn; int lp; bool small) -> bool
{
  if net ~ BOGONS4 || net.len > 24 || net.len < 8 then return false;
  case roa_check(roas4, net, bgp_path.last_nonaggregated) {
    ROA_INVALID: return false;
    ROA_VALID: bgp_large_community.add((LAS, 2, 1));
  }
  return common(pn, lp, small);
}
function in6(int pn; int lp; bool small) -> bool
{
  if net ~ BOGONS6 || net.len > 48 || net.len < 16 then return false;
  case roa_check(roas6, net, bgp_path.last_nonaggregated) {
    ROA_INVALID: return false;
    ROA_VALID: bgp_large_community.add((LAS, 2, 1));
  }
  return common(pn, lp, small);
}
filter to_peer {
  if source != RTS_BGP then reject;
  bgp_large_community.delete([(LAS, *, *)]);
  if bgp_path.first ~ [ 174, 3356 ] then bgp_path.prepend(LAS);
  accept;
}
`)
	}
	exp := "where source = RTS_BGP"
	if kind == "bird2" || kind == "bird3" || kind == "bgpfcd" {
		// `%` is no operator of the filter language.
	}
	for i, s := range p.s {
		f, n := "ipv4", 4
		if s.v6 {
			f, n = "ipv6", 6
		}
		im, ex, tb := "all", exp, ""
		if s.recv {
			im = "none"
		} else if filt {
			lp := 100 + 10*(i%3)
			if variant == "B" {
				lp = 100 + 10*((i+1)%3)
			}
			im = fmt.Sprintf("where in%d(%d, %d, %v)", n, i, lp, s.n < 400000 && !(s.v6 && s.n > 200000))
			ex = "filter to_peer"
			if kind != "bird3" { // it asks for the routes again; with the table its memory would not fit
				tb = "import table on; "
			}
		}
		if s.v6 {
			tb += "gateway recursive; "
		}
		w("protocol bgp %s { local 10.1.255.254 as LAS; neighbor %s as %d; passive on; hold time 90; allow bgp_med on; path metric on; med metric off; deterministic med on; %s { import %s; export %s; %s}; }",
			s.name, s.src, s.as, f, im, ex, tb)
	}
	t := b.String()
	t = strings.ReplaceAll(t, "allow bgp_med on; ", "")
	v := "1"
	if variant == "B" {
		v = "2"
	}
	t = strings.ReplaceAll(t, "define LAS", "define VARIANT = "+v+";\ndefine LAS")
	t = strings.ReplaceAll(t, "pn % 3 = 0", "pn ~ [0, 3, 6, 9, 12, 15, 18, 21, 24]")
	must(os.WriteFile(out, []byte(t), 0o644))
}

type vrp struct {
	Prefix    string `json:"prefix"`
	MaxLength int    `json:"maxLength"`
	ASN       string `json:"asn"`
	Expires   int64  `json:"expires"`
}

// cmdVRPs writes the set X of a cache, of a CSV of rpki-client or made from the table, and Y, which differs by about one in a hundred.
func cmdVRPs(csv, dir, outX, outY string) {
	rnd := rand.New(rand.NewSource(556))
	type on struct {
		p netip.Prefix
		o uint32
	}
	origins := map[netip.Prefix]map[uint32]int{}
	sc, err := os.ReadFile(dir + "/sessions")
	must(err)
	for i, l := range strings.Split(strings.TrimSpace(string(sc)), "\n") {
		d, err := os.ReadFile(fmt.Sprintf("%s/%02d.upd", dir, i))
		must(err)
		v6 := strings.Contains(l, " v6 ")
		for len(d) > 0 {
			n := int(binary.BigEndian.Uint16(d[16:]))
			m := d[19:n]
			d = d[n:]
			al := int(binary.BigEndian.Uint16(m[2:]))
			at, nl := m[4:4+al], m[4+al:]
			var org uint32
			for len(at) > 0 {
				h, l := 3, int(at[2])
				if at[0]&0x10 != 0 {
					h, l = 4, int(binary.BigEndian.Uint16(at[2:]))
				}
				v := at[h : h+l]
				if at[1] == 2 && l >= 6 {
					org = binary.BigEndian.Uint32(v[l-4:])
				}
				if at[1] == 14 {
					nl = v[5+int(v[3]):]
				}
				at = at[h+l:]
			}
			nlri(nl, v6, func(k key) {
				a := netip.AddrFrom16(k.a)
				if !v6 {
					a = netip.AddrFrom4([4]byte(k.a[:4]))
				}
				p := netip.PrefixFrom(a, int(k.l))
				if origins[p] == nil {
					origins[p] = map[uint32]int{}
				}
				origins[p][org]++
			})
		}
	}
	var nets []on
	for p, m := range origins {
		var best uint32
		for o, n := range m {
			if n > m[best] || n == m[best] && o < best {
				best = o
			}
		}
		nets = append(nets, on{p, best})
	}
	sort.Slice(nets, func(i, j int) bool { return nets[i].p.String() < nets[j].p.String() })
	seen := map[string]bool{}
	var x []vrp
	add := func(to *[]vrp, p netip.Prefix, ml int, as uint32) bool {
		v := vrp{p.String(), ml, fmt.Sprintf("AS%d", as), 1893456000}
		k := fmt.Sprint(v.Prefix, ml, as)
		if seen[k] {
			return false
		}
		seen[k] = true
		*to = append(*to, v)
		return true
	}
	if csv != "-" {
		fh, err := os.Open(csv)
		must(err)
		s := bufio.NewScanner(fh)
		for s.Scan() {
			f := strings.Split(s.Text(), ",")
			var as uint32
			var ml int
			if n, _ := fmt.Sscanf(f[0]+" "+f[2], "AS%d %d", &as, &ml); n != 2 {
				if n, _ = fmt.Sscanf(f[0]+" "+f[2], "%d %d", &as, &ml); n != 2 {
					continue
				}
			}
			p, err := netip.ParsePrefix(f[1])
			if err == nil {
				add(&x, p.Masked(), ml, as)
			}
		}
	} else {
		for _, n := range nets {
			switch q := rnd.Float64(); {
			case q < 0.45:
				add(&x, n.p, n.p.Bits(), n.o)
			case q < 0.55:
				top := 24
				if n.p.Addr().Is6() {
					top = 48
				}
				add(&x, n.p, max(top, n.p.Bits()), n.o)
			case q < 0.56:
				add(&x, n.p, n.p.Bits(), n.o+1)
			case q < 0.562:
				add(&x, n.p, n.p.Bits(), 0)
			}
		}
	}
	// Y: one in 200 gone, and new ones for networks of the table, most right and some not.
	var y []vrp
	for _, v := range x {
		if rnd.Intn(200) != 0 {
			y = append(y, v)
		}
	}
	gone := len(x) - len(y)
	nw := 0
	for nw < gone {
		n := nets[rnd.Intn(len(nets))]
		as := n.o
		if rnd.Intn(3) == 0 {
			as = 65551 + uint32(rnd.Intn(9))
		}
		if add(&y, n.p, n.p.Bits(), as) {
			nw++
		}
	}
	for f, v := range map[string][]vrp{outX: x, outY: y} {
		b, err := json.Marshal(map[string]any{"metadata": map[string]any{"vrps": len(v)}, "roas": v})
		must(err)
		must(os.WriteFile(f, b, 0o644))
	}
	fmt.Println("nets", len(nets), "X", len(x), "Y", len(y), "gone", gone, "new", nw)
}
