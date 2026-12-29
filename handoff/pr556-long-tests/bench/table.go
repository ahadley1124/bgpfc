package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"
)

// ask sends a command to a socket of BIRD's kind and gives each line of the answer.
func ask(sock, cmd string, f func(string)) error {
	c, err := net.Dial("unix", sock)
	if err != nil {
		return err
	}
	defer c.Close()
	r := bufio.NewReaderSize(c, 1<<20)
	if _, err := r.ReadString('\n'); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(c, "%s\n", cmd); err != nil {
		return err
	}
	for {
		l, err := r.ReadString('\n')
		if err != nil {
			return err
		}
		l = l[:len(l)-1]
		if l != "" && l[0] == '+' {
			continue
		}
		if len(l) > 4 && l[0] >= '0' && l[0] <= '9' {
			end := l[4] == ' '
			f(l[5:])
			if end {
				if l[0] == '8' || l[0] == '9' {
					return fmt.Errorf("%s", l)
				}
				return nil
			}
		} else if l != "" {
			f(l[1:])
		}
	}
}
func askText(sock, cmd string) string {
	var b strings.Builder
	if err := ask(sock, cmd, func(l string) { b.WriteString(l + "\n") }); err != nil {
		return b.String() + "error: " + err.Error()
	}
	return b.String()
}

const recLen = 40

func putRec(w io.Writer, b []byte, k key, proto string, best bool, p part) {
	copy(b, k.a[:])
	b[16], b[17], b[22], b[23] = k.l, 0, 0, 0
	if k.v6 {
		b[17] = 1
	}
	copy(b[18:22], proto+"    ")
	if best {
		b[22] = 1
	}
	for i, x := range p {
		binary.BigEndian.PutUint32(b[24+4*i:], x)
	}
	w.Write(b[:recLen])
}

// normal takes from a line of an attribute its kind and what is compared of it.
func normal(l string) (int, string) {
	l = strings.TrimSpace(l)
	if strings.HasPrefix(l, "via ") || strings.HasPrefix(l, "dev ") {
		return 1, l
	}
	n, v, _ := strings.Cut(l, ":")
	n = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(n), "bgp."), "bgp_")
	v = strings.TrimSpace(v)
	switch n {
	case "type", "source", "preference", "from", "igp_metric", "internal route handling values", "hostentry", "nexthop", "local_metric", "igp metric", "local metric", "gw", "stale":
		return -1, ""
	case "as_path", "path":
		return 0, v
	case "next_hop":
		return 1, "nh " + v
	case "community", "ext_community", "large_community":
		return 2, n + " " + v
	}
	return 3, n + " " + v
}

func dumpTable(sock, out string) (int, error) {
	fh, err := os.Create(out)
	must(err)
	w := bufio.NewWriterSize(fh, 1<<20)
	buf := make([]byte, recLen)
	n := 0
	for _, t := range []string{"master4", "master6"} {
		var k key
		var proto string
		var best, have, cont bool
		var p part
		var kind int
		var toks []string // of the communities being read
		flushC := func() {
			if len(toks) > 0 {
				sort.Strings(toks[1:])
				p[2] += h32([]byte(strings.Join(toks, "")))
				toks = nil
			}
		}
		flush := func() {
			flushC()
			if have && strings.HasPrefix(proto, "p") {
				putRec(w, buf, k, proto, best, p)
				n++
			}
			have = false
		}
		err := ask(sock, "show route table "+t+" all", func(l string) {
			if l == "" || strings.HasPrefix(l, "Table ") {
				return
			}
			if l[0] != '\t' {
				if l[0] == ' ' && !strings.Contains(l, " [") { // a list that goes on
					l = "\t\t" + l
				} else {
					flush()
					if l[0] != ' ' {
						q, err := netip.ParsePrefix(l[:strings.IndexByte(l, ' ')])
						if err != nil {
							panic(l)
						}
						k = key{l: uint8(q.Bits()), v6: q.Addr().Is6()}
						if k.v6 {
							k.a = q.Addr().As16()
						} else {
							a := q.Addr().As4()
							k.a = [16]byte{}
							copy(k.a[:], a[:])
						}
						l = l[strings.IndexByte(l, ' '):]
					}
					i := strings.IndexByte(l, '[')
					j := strings.IndexByte(l, ']')
					proto, _, _ = strings.Cut(l[i+1:j], " ")
					rest := l[j+1:]
					best = strings.Contains(rest, " * ")
					have = true
					p = part{}
					// The preference alone: what the way to the next hop costs is written differently.
					pref := rest[strings.IndexByte(rest, '(')+1:]
					pref = pref[:strings.IndexAny(pref, "-/)")]
					p[3] = h32([]byte(strings.TrimSpace(l[:i]) + " " + pref + " " + rest[strings.LastIndexByte(rest, ' ')+1:]))
					return
				}
			}
			cont = strings.HasPrefix(l, "\t\t") || strings.HasPrefix(l, "\t ")
			if cont && kind == 2 {
				toks = append(toks, splitC(l)...)
				return
			}
			flushC()
			i, v := normal(l)
			kind = i
			switch {
			case i == 2:
				name, list, _ := strings.Cut(v, " ")
				toks = append([]string{name}, splitC(list)...)
				if len(toks) == 1 {
					toks = nil
				}
			case i >= 0:
				p[i] += h32([]byte(v))
			}
		})
		flush()
		if err != nil {
			return n, err
		}
	}
	must(w.Flush())
	return n, fh.Close()
}
func splitC(l string) []string {
	var r []string
	for {
		i := strings.IndexByte(l, '(')
		if i < 0 {
			return r
		}
		j := strings.IndexByte(l, ')')
		r = append(r, strings.ReplaceAll(l[i:j+1], " ", ""))
		l = l[j+1:]
	}
}

func (p *player) dump(out string) {
	fh, err := os.Create(out)
	must(err)
	w := bufio.NewWriterSize(fh, 1<<20)
	buf := make([]byte, recLen)
	for _, s := range p.s {
		if s.recv {
			s.tmu.Lock()
			for k, v := range s.tab {
				putRec(w, buf, k, s.name, true, v)
			}
			s.tmu.Unlock()
		}
	}
	must(w.Flush())
	must(fh.Close())
}

type recs struct{ b []byte }

func (r recs) Len() int           { return len(r.b) / recLen }
func (r recs) at(i int) []byte    { return r.b[i*recLen : (i+1)*recLen] }
func (r recs) Less(i, j int) bool { return string(r.at(i)[:22]) < string(r.at(j)[:22]) }
func (r recs) Swap(i, j int) {
	var t [recLen]byte
	copy(t[:], r.at(i))
	copy(r.at(i), r.at(j))
	copy(r.at(j), t[:])
}
func recName(b []byte) string {
	a := netip.AddrFrom16([16]byte(b[:16]))
	if b[17] == 0 {
		a = netip.AddrFrom4([4]byte(b[:4]))
	}
	return fmt.Sprintf("%s/%d %s", a, b[16], strings.TrimSpace(string(b[18:22])))
}

// cmdCmp compares two files of records. It gives false if anything differs.
func cmdCmp(fa, fb string, show int) bool {
	st := time.Now()
	var r [2]recs
	done := make(chan bool)
	for i, f := range []string{fa, fb} {
		go func() {
			b, err := os.ReadFile(f)
			must(err)
			r[i] = recs{b}
			sort.Sort(r[i])
			done <- true
		}()
	}
	<-done
	<-done
	a, b := r[0], r[1]
	c := map[string]int{}
	ex := func(kind string, x []byte) {
		c[kind]++
		if c[kind] <= show {
			fmt.Printf("  %s: %s\n", kind, recName(x))
		}
	}
	i, j, same := 0, 0, 0
	for i < a.Len() || j < b.Len() {
		switch {
		case j >= b.Len() || i < a.Len() && string(a.at(i)[:22]) < string(b.at(j)[:22]):
			ex("only in first", a.at(i))
			i++
		case i >= a.Len() || string(b.at(j)[:22]) < string(a.at(i)[:22]):
			ex("only in second", b.at(j))
			j++
		default:
			x, y := a.at(i), b.at(j)
			ok := true
			if x[22] != y[22] {
				ex("best", x)
				ok = false
			}
			for q, n := range []string{"path", "next hop", "communities", "rest"} {
				if string(x[24+4*q:28+4*q]) != string(y[24+4*q:28+4*q]) {
					ex(n, x)
					ok = false
				}
			}
			if ok {
				same++
			}
			i++
			j++
		}
	}
	fmt.Printf("%s | %s: %d and %d records, %d the same, different: %v (%.0fs)\n", fa, fb, a.Len(), b.Len(), same, c, time.Since(st).Seconds())
	return len(c) == 0 && a.Len() > 0
}
