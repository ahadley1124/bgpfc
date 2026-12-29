package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

// prep MRT OUT v4:3 v6:102 ...: for each session a file of UPDATEs, and OUT/sessions.
func cmdPrep(path, out string, sel []string) {
	type k struct {
		p  int
		v6 bool
	}
	idx := map[k]int{}
	for i, s := range sel {
		f, p, _ := strings.Cut(s, ":")
		n, err := strconv.Atoi(p)
		must(err)
		idx[k{n, f == "v6"}] = i
	}
	type rec struct{ attr, pfx uint32 }
	recs := make([][]rec, len(sel))
	var arena []byte
	var off []uint32 // attr id -> offset /4
	seed := maphash.MakeSeed()
	ids := map[uint64]uint32{}
	type pfx struct {
		l uint8
		a [16]byte
	}
	var pfxs []pfx
	nh := map[netip.Addr]int{}
	var peers []mpeer
	skipped := map[string]int{}
	var tmp []byte
	readMRT(path, func(ps []mpeer, v6 bool, pl int, a [16]byte, es []ribEntry) {
		peers = ps
		id := -1
		for _, e := range es {
			s, ok := idx[k{e.peer, v6}]
			if !ok {
				continue
			}
			tmp = tmp[:0]
			b := e.attrs
			var hop netip.Addr
			for len(b) > 0 {
				fl, ty := b[0], b[1]
				var l, h int
				if fl&0x10 != 0 {
					l, h = int(binary.BigEndian.Uint16(b[2:])), 4
				} else {
					l, h = int(b[2]), 3
				}
				v := b[h : h+l]
				all := b[:h+l]
				b = b[h+l:]
				switch ty {
				case 3:
					hop, _ = netip.AddrFromSlice(v)
				case 14:
					if v[0] == 0 { // whole, not shortened
						v = v[3:]
					}
					hop, _ = netip.AddrFromSlice(v[1:17])
				case 5, 9, 10, 15:
					skipped["attr"+strconv.Itoa(int(ty))]++
				case 8, 16, 32:
					if l == 0 {
						skipped["empty"+strconv.Itoa(int(ty))]++
					} else {
						tmp = append(tmp, all...)
					}
				default:
					tmp = append(tmp, all...)
				}
			}
			n, ok := nh[hop]
			if !ok {
				n = len(nh) + 1
				nh[hop] = n
			}
			// The next hop as a number, in front.
			key := append(binary.BigEndian.AppendUint32(nil, uint32(n)), tmp...)
			hs := maphash.Bytes(seed, key)
			at, ok := ids[hs]
			if !ok {
				at = uint32(len(off))
				ids[hs] = at
				off = append(off, uint32(len(arena)/4))
				arena = binary.BigEndian.AppendUint32(arena, uint32(len(key)))
				arena = append(arena, key...)
				for len(arena)%4 != 0 {
					arena = append(arena, 0)
				}
			}
			if id < 0 {
				id = len(pfxs)
				pfxs = append(pfxs, pfx{uint8(pl), a})
			}
			recs[s] = append(recs[s], rec{at, uint32(id)})
		}
	})
	must(os.MkdirAll(out, 0o755))
	list, err := os.Create(out + "/sessions")
	must(err)
	total := 0
	for i, s := range sel {
		f, p, _ := strings.Cut(s, ":")
		n, _ := strconv.Atoi(p)
		v6 := f == "v6"
		r := recs[i]
		recs[i] = nil
		total += len(r)
		first := map[uint32]uint32{}
		for j, x := range r {
			if _, ok := first[x.attr]; !ok {
				first[x.attr] = uint32(j)
			}
		}
		sort.SliceStable(r, func(a, b int) bool { return first[r[a].attr] < first[r[b].attr] })
		fh, err := os.Create(fmt.Sprintf("%s/%02d.upd", out, i))
		must(err)
		w := bufio.NewWriterSize(fh, 1<<20)
		msgs := 0
		for j := 0; j < len(r); {
			o := int(off[r[j].attr]) * 4
			l := int(binary.BigEndian.Uint32(arena[o:]))
			key := arena[o+4 : o+4+l]
			hop := binary.BigEndian.Uint32(key)
			at := append([]byte(nil), key[4:]...)
			var nlri []byte
			e := j
			room := 4096 - 23 - len(at) - 7 - 40
			for e < len(r) && r[e].attr == r[j].attr {
				q := pfxs[r[e].pfx]
				nb := (int(q.l) + 7) / 8
				if len(nlri)+1+nb > room {
					break
				}
				nlri = append(append(nlri, q.l), q.a[:nb]...)
				e++
			}
			if e == j {
				panic("attributes too long")
			}
			j = e
			if v6 {
				m := []byte{0, 2, 1, 16, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, byte(hop >> 8), byte(hop), 0}
				m = append(m, nlri...)
				at = append(at, 0x90, 14, byte(len(m)>>8), byte(len(m)))
				at = append(at, m...)
				nlri = nil
			} else {
				at = append(at, 0x40, 3, 4, 10, 1, byte(hop>>8), byte(hop))
			}
			w.Write(update(nil, at, nlri))
			msgs++
		}
		must(w.Flush())
		must(fh.Close())
		fmt.Fprintf(list, "%d %s %d %d %d\n", i, f, peers[n].as, len(r), msgs)
	}
	must(list.Close())
	fmt.Println("sessions", len(sel), "routes", total, "networks", len(pfxs), "attribute sets", len(off), "MB", len(arena)>>20, "next hops", len(nh), skipped)
}

func update(wd, at, nlri []byte) []byte {
	n := 23 + len(wd) + len(at) + len(nlri)
	b := make([]byte, 0, n)
	for i := 0; i < 16; i++ {
		b = append(b, 255)
	}
	b = append(b, byte(n>>8), byte(n), 2, byte(len(wd)>>8), byte(len(wd)))
	b = append(b, wd...)
	b = append(b, byte(len(at)>>8), byte(len(at)))
	b = append(b, at...)
	return append(b, nlri...)
}
