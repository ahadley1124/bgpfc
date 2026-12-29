package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"sort"
)

type mpeer struct {
	addr netip.Addr
	as   uint32
}
type ribEntry struct {
	peer  int
	attrs []byte
}

func openMRT(path string) (io.Reader, *exec.Cmd) {
	c := exec.Command("lbzip2", "-dc", path)
	c.Stderr = os.Stderr
	o, err := c.StdoutPipe()
	must(err)
	must(c.Start())
	return bufio.NewReaderSize(o, 1<<20), c
}

// readMRT calls f for each destination of a TABLE_DUMP_V2 file.
func readMRT(path string, f func(peers []mpeer, v6 bool, plen int, pfx [16]byte, es []ribEntry)) {
	r, c := openMRT(path)
	var peers []mpeer
	hdr := make([]byte, 12)
	var buf []byte
	other := map[[2]uint16]int{}
	for {
		if _, err := io.ReadFull(r, hdr); err == io.EOF {
			break
		} else {
			must(err)
		}
		t, s, n := binary.BigEndian.Uint16(hdr[4:]), binary.BigEndian.Uint16(hdr[6:]), int(binary.BigEndian.Uint32(hdr[8:]))
		if cap(buf) < n {
			buf = make([]byte, n*2)
		}
		b := buf[:n]
		_, err := io.ReadFull(r, b)
		must(err)
		if t != 13 {
			other[[2]uint16{t, s}]++
			continue
		}
		switch s {
		case 1:
			b = b[4:]
			l := int(binary.BigEndian.Uint16(b))
			b = b[2+l:]
			k := int(binary.BigEndian.Uint16(b))
			b = b[2:]
			for i := 0; i < k; i++ {
				ty := b[0]
				b = b[5:]
				var p mpeer
				if ty&1 != 0 {
					p.addr = netip.AddrFrom16([16]byte(b[:16]))
					b = b[16:]
				} else {
					p.addr = netip.AddrFrom4([4]byte(b[:4]))
					b = b[4:]
				}
				if ty&2 != 0 {
					p.as = binary.BigEndian.Uint32(b)
					b = b[4:]
				} else {
					p.as = uint32(binary.BigEndian.Uint16(b))
					b = b[2:]
				}
				peers = append(peers, p)
			}
		case 2, 4, 8, 10:
			b = b[4:]
			pl := int(b[0])
			var pfx [16]byte
			nb := (pl + 7) / 8
			copy(pfx[:], b[1:1+nb])
			b = b[1+nb:]
			k := int(binary.BigEndian.Uint16(b))
			b = b[2:]
			es := make([]ribEntry, 0, k)
			for i := 0; i < k; i++ {
				p := int(binary.BigEndian.Uint16(b))
				b = b[6:]
				if s >= 8 {
					b = b[4:]
				}
				l := int(binary.BigEndian.Uint16(b))
				es = append(es, ribEntry{p, b[2 : 2+l]})
				b = b[2+l:]
			}
			f(peers, s == 4 || s == 10, pl, pfx, es)
		default:
			other[[2]uint16{t, s}]++
		}
	}
	must(c.Wait())
	if len(other) > 0 {
		fmt.Fprintln(os.Stderr, "other records:", other)
	}
}

func cmdPeers(path string) {
	type k struct {
		p  int
		v6 bool
	}
	n := map[k]int{}
	var ps []mpeer
	readMRT(path, func(peers []mpeer, v6 bool, pl int, pfx [16]byte, es []ribEntry) {
		ps = peers
		for _, e := range es {
			n[k{e.peer, v6}]++
		}
	})
	var ks []k
	for x := range n {
		ks = append(ks, x)
	}
	sort.Slice(ks, func(i, j int) bool { return n[ks[i]] > n[ks[j]] })
	t := 0
	for _, x := range ks {
		t += n[x]
		fmt.Println(x.p, x.v6, n[x], ps[x.p].as, ps[x.p].addr)
	}
	fmt.Println("sessions", len(ks), "routes", t)
}
