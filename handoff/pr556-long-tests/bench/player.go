package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type key struct {
	a  [16]byte
	l  uint8
	v6 bool
}
type part [4]uint32 // path, next hop, communities, rest

type sess struct {
	name                      string
	v6                        bool
	as                        uint32
	src                       string
	data                      []byte // UPDATEs to send
	n                         int    // routes in them
	recv                      bool   // keeps what it is told
	mu                        sync.Mutex
	conn                      net.Conn
	up                        atomic.Bool
	want                      atomic.Bool // should be up
	mine                      atomic.Bool // the test closes it
	idle                      atomic.Bool // everything is sent
	ref                       chan struct{}
	last                      atomic.Int64 // last UPDATE received
	heard                     atomic.Int64
	ups, wds, sent, refreshes atomic.Int64
	tab                       map[key]part
	sum                       uint64
	tmu                       sync.Mutex
	pl                        *player
}
type player struct {
	s       []*sess
	lost    atomic.Int64
	silence atomic.Int64
	logf    func(string, ...any)
	dst     string
	las     uint32
	noERR   bool
}

func mix(k key, p part) uint64 {
	h := fnv.New64a()
	var b [34]byte
	copy(b[:], k.a[:])
	b[16] = k.l
	if k.v6 {
		b[17] = 1
	}
	for i, x := range p {
		binary.LittleEndian.PutUint32(b[18+4*i:], x)
	}
	h.Write(b[:])
	return h.Sum64()
}
func (s *sess) set(k key, p *part) {
	old, ok := s.tab[k]
	if ok {
		s.sum -= mix(k, old)
	}
	if p == nil {
		delete(s.tab, k)
	} else {
		s.tab[k] = *p
		s.sum += mix(k, *p)
	}
}
func h32(b []byte) uint32 { h := fnv.New32a(); h.Write(b); return h.Sum32() }

func nlri(b []byte, v6 bool, f func(key)) error {
	for len(b) > 0 {
		k := key{l: b[0], v6: v6}
		n := (int(k.l) + 7) / 8
		if n > 16 || len(b) < 1+n {
			return fmt.Errorf("bad NLRI")
		}
		copy(k.a[:], b[1:1+n])
		b = b[1+n:]
		f(k)
	}
	return nil
}

// sorted communities, hashed: their order is not compared.
func comms(b []byte, sz int) uint32 {
	var c []string
	for i := 0; i+sz <= len(b); i += sz {
		c = append(c, string(b[i:i+sz]))
	}
	sort.Strings(c)
	return h32([]byte(strings.Join(c, "")))
}

func (s *sess) update(b []byte) error {
	s.tmu.Lock()
	defer s.tmu.Unlock()
	wl := int(binary.BigEndian.Uint16(b))
	wd := b[2 : 2+wl]
	b = b[2+wl:]
	al := int(binary.BigEndian.Uint16(b))
	at, nl := b[2:2+al], b[2+al:]
	var p part
	var reach []byte
	for len(at) > 0 {
		fl, ty := at[0], at[1]
		h, l := 3, int(at[2])
		if fl&0x10 != 0 {
			h, l = 4, int(binary.BigEndian.Uint16(at[2:]))
		}
		v := at[h : h+l]
		at = at[h+l:]
		switch ty {
		case 2:
			p[0] = h32(v)
		case 3:
			p[1] = h32(v)
		case 8:
			p[2] += 3 * comms(v, 4)
		case 16:
			p[2] += 5 * comms(v, 8)
		case 32:
			p[2] += 7 * comms(v, 12)
		case 14:
			n := int(v[3])
			p[1] = h32(v[4 : 4+n])
			reach = v[5+n:]
		case 15:
			if err := nlri(v[3:], true, func(k key) { s.set(k, nil) }); err != nil {
				return err
			}
		default:
			// Without the Partial bit and the one for a long attribute.
			p[3] += h32(append([]byte{fl &^ 0x30, ty}, v...))
		}
	}
	if err := nlri(wd, false, func(k key) { s.set(k, nil) }); err != nil {
		return err
	}
	if err := nlri(reach, true, func(k key) { s.set(k, &p) }); err != nil {
		return err
	}
	return nlri(nl, false, func(k key) { s.set(k, &p) })
}

func msg(t byte, body ...byte) []byte {
	n := 19 + len(body)
	b := []byte(strings.Repeat("\xff", 16))
	return append(append(b, byte(n>>8), byte(n), t), body...)
}

func (s *sess) afi() byte {
	if s.v6 {
		return 2
	}
	return 1
}
func (s *sess) open() []byte {
	caps := []byte{1, 4, 0, s.afi(), 0, 1, 2, 0, 65, 4, byte(s.as >> 24), byte(s.as >> 16), byte(s.as >> 8), byte(s.as)}
	if !s.pl.noERR {
		caps = append(caps, 70, 0)
	}
	as := s.as
	if as > 65535 {
		as = 23456
	}
	ip := netip.MustParseAddr(s.src).As4()
	b := []byte{4, byte(as >> 8), byte(as), 0, 90, ip[0], ip[1], ip[2], ip[3], byte(len(caps) + 2), 2, byte(len(caps))}
	return msg(1, append(b, caps...)...)
}
func (s *sess) write(c net.Conn, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c.SetWriteDeadline(time.Now().Add(20 * time.Minute))
	_, err := c.Write(b)
	return err
}

func (s *sess) run() {
	for {
		if !s.want.Load() {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(s.src)}, Control: func(_, _ string, rc syscall.RawConn) error {
			return rc.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, 1) })
		}}
		c, err := d.Dial("tcp", s.dst())
		if err != nil {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		s.mine.Store(false)
		err = s.talk(c)
		was := s.up.Swap(false)
		c.Close()
		if !s.mine.Load() {
			if was {
				s.pl.lost.Add(1)
				s.pl.logf("LOST %s: %v", s.name, err)
			}
			time.Sleep(300 * time.Millisecond)
		}
		s.tmu.Lock()
		s.tab, s.sum = map[key]part{}, 0
		s.tmu.Unlock()
	}
}
func (s *sess) dst() string { return s.pl.dst }

func (s *sess) talk(c net.Conn) error {
	s.mu.Lock()
	s.conn = c
	s.mu.Unlock()
	if err := s.write(c, s.open()); err != nil {
		return err
	}
	r := bufio.NewReaderSize(c, 1<<18)
	done := make(chan struct{})
	defer close(done)
	s.heard.Store(time.Now().UnixNano())
	hdr := make([]byte, 19)
	body := make([]byte, 65536)
	for {
		c.SetReadDeadline(time.Now().Add(95 * time.Second))
		if err := readFull(r, hdr); err != nil {
			return err
		}
		now := time.Now().UnixNano()
		if q := now - s.heard.Swap(now); s.up.Load() && q > s.pl.silence.Load() {
			s.pl.silence.Store(q)
		}
		n, t := int(binary.BigEndian.Uint16(hdr[16:]))-19, hdr[18]
		if t == 2 {
			s.last.Store(now)
			s.ups.Add(1)
			if !s.recv {
				if _, err := r.Discard(n); err != nil {
					return err
				}
				continue
			}
		}
		b := body[:n]
		if err := readFull(r, b); err != nil {
			return err
		}
		switch t {
		case 1:
			if err := s.write(c, msg(4)); err != nil {
				return err
			}
		case 2:
			if err := s.update(b); err != nil {
				return err
			}
		case 3:
			return fmt.Errorf("NOTIFICATION %d/%d %q", b[0], b[1], b[2:])
		case 4:
			if !s.up.Swap(true) {
				go s.feed(c, done)
			}
		case 5:
			if b[2] == 0 {
				s.refreshes.Add(1)
				s.idle.Store(false)
				select {
				case s.ref <- struct{}{}:
				default:
				}
			}
		}
	}
}
func readFull(r *bufio.Reader, b []byte) error {
	for n := 0; n < len(b); {
		m, err := r.Read(b[n:])
		if err != nil {
			return err
		}
		n += m
	}
	return nil
}

func (s *sess) feed(c net.Conn, done chan struct{}) {
	eor := msg(2, 0, 0, 0, 0)
	if s.v6 {
		eor = msg(2, 0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1)
	}
	all := func(before, after []byte) error {
		s.idle.Store(false)
		b := append([]byte(nil), before...)
		for i := 0; i < len(s.data); {
			e := i
			for e < len(s.data) && e-i < 60000 {
				e += int(binary.BigEndian.Uint16(s.data[e+16:]))
			}
			if err := s.write(c, append(b, s.data[i:e]...)); err != nil {
				return err
			}
			b = b[:0]
			i = e
		}
		err := s.write(c, append(b, after...))
		s.sent.Add(1)
		s.idle.Store(len(s.ref) == 0)
		return err
	}
	for len(s.ref) > 0 {
		<-s.ref
	}
	if all(nil, eor) != nil {
		return
	}
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if s.write(c, msg(4)) != nil {
				return
			}
		case <-s.ref:
			var a, b []byte
			if !s.pl.noERR {
				a, b = msg(5, 0, s.afi(), 1, 1), msg(5, 0, s.afi(), 2, 1)
			}
			if all(a, b) != nil {
				return
			}
		}
	}
}

func (s *sess) stop() {
	s.want.Store(false)
	s.mine.Store(true)
	s.mu.Lock()
	c := s.conn
	s.mu.Unlock()
	if c != nil {
		c.(*net.TCPConn).SetLinger(0)
		c.Close()
	}
}

func newPlayer(dir, dst string, las uint32, logf func(string, ...any)) *player {
	p := &player{dst: dst, las: las, logf: logf}
	txt, err := os.ReadFile(dir + "/sessions")
	must(err)
	add := func(s *sess) {
		s.pl, s.ref, s.tab = p, make(chan struct{}, 1), map[key]part{}
		s.idle.Store(true)
		p.s = append(p.s, s)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(txt)), "\n") {
		var i, n, m int
		var as uint32
		var f string
		fmt.Sscan(l, &i, &f, &as, &n, &m)
		fh, err := os.Open(fmt.Sprintf("%s/%02d.upd", dir, i))
		must(err)
		st, _ := fh.Stat()
		d, err := syscall.Mmap(int(fh.Fd()), 0, int(st.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
		must(err)
		add(&sess{name: fmt.Sprintf("p%02d", i), v6: f == "v6", as: as, n: n, data: d, src: fmt.Sprintf("10.1.200.%d", i+1)})
	}
	for i, as := range []uint32{64501, 64502, las, las} {
		add(&sess{name: fmt.Sprintf("r%d", i+1), v6: i%2 == 1, as: as, recv: true, src: fmt.Sprintf("10.1.201.%d", i+1)})
	}
	return p
}
