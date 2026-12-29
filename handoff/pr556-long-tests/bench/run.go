package main

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type bench struct {
	p          *player
	out        string
	kind, bin  string
	mode, vari string
	vrps       string
	sock, conf string
	cmd        *exec.Cmd
	cache      *exec.Cmd
	pid        int
	log        *os.File
	fails      int
}

func (b *bench) logf(f string, a ...any) {
	l := time.Now().UTC().Format("01-02 15:04:05.000 ") + fmt.Sprintf(f, a...)
	fmt.Println(l)
	fmt.Fprintln(b.log, l)
}
func (b *bench) cpu() float64 {
	t, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", b.pid))
	if err != nil {
		return -1
	}
	f := strings.Fields(string(t[strings.LastIndexByte(string(t), ')')+2:]))
	u, _ := strconv.Atoi(f[11])
	s, _ := strconv.Atoi(f[12])
	return float64(u+s) / 100
}
func (b *bench) mem() (rss, hwm int) {
	t, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", b.pid))
	for _, l := range strings.Split(string(t), "\n") {
		if strings.HasPrefix(l, "VmRSS:") {
			fmt.Sscan(l[6:], &rss)
		}
		if strings.HasPrefix(l, "VmHWM:") {
			fmt.Sscan(l[6:], &hwm)
		}
	}
	return rss / 1024, hwm / 1024
}
func self() float64 {
	var r syscall.Rusage
	syscall.Getrusage(0, &r)
	return float64(r.Utime.Sec+r.Stime.Sec) + float64(r.Utime.Usec+r.Stime.Usec)/1e6
}

const rtrAddr = "10.1.210.1:3323"

func (b *bench) startCache() {
	c := exec.Command("/root/lt/stayrtr", "-bind", rtrAddr, "-cache", b.out+"/cache.json", "-refresh", "5", "-checktime=false", "-metrics.addr", "")
	fh, err := os.OpenFile(b.out+"/cache.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	must(err)
	c.Stdout, c.Stderr = fh, fh
	must(c.Start())
	b.cache = c
	fh.Close()
}
func (b *bench) stopCache() { b.cache.Process.Kill(); b.cache.Wait() }
func (b *bench) setVRPs(v string) {
	d, err := os.ReadFile("/root/lt/data/vrps-" + v + ".json")
	must(err)
	must(os.WriteFile(b.out+"/cache.tmp", d, 0o644))
	must(os.Rename(b.out+"/cache.tmp", b.out+"/cache.json"))
	b.vrps = v
}

func (b *bench) start() {
	writeConf(b.p, b.kind, b.mode, b.vari, rtrAddr, b.conf)
	fh, err := os.Create(b.out + "/daemon.log")
	must(err)
	b.cmd = exec.Command("ip", "netns", "exec", "dut", b.bin, "-f", "-c", b.conf, "-s", b.sock)
	b.cmd.Stdout, b.cmd.Stderr = fh, fh
	must(b.cmd.Start())
	b.pid = b.cmd.Process.Pid
	go func() { err := b.cmd.Wait(); b.logf("daemon ended: %v", err); b.pid = 0 }()
	for i := 0; ; i++ {
		if ask(b.sock, "show status", func(string) {}) == nil {
			break
		}
		if i > 600 || b.pid == 0 {
			b.logf("FAULT daemon does not answer")
			os.Exit(3)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// settle waits until nothing more comes: no UPDATE at any receiver for `quiet`, everything sent and the daemon idle.
// It gives the time from `from` to the last UPDATE at a receiver, and at any session.
func (b *bench) settle(name string, from time.Time, cpu0 float64, up int, limit time.Duration) {
	quiet := 6 * time.Second
	c, at := b.cpu(), time.Now()
	idleSince := time.Time{}
	self0 := self()
	for {
		time.Sleep(500 * time.Millisecond)
		if b.pid == 0 {
			b.logf("FAULT %s: the daemon is gone", name)
			b.fails++
			return
		}
		n := b.cpu()
		load := (n - c) / time.Since(at).Seconds()
		c, at = n, time.Now()
		if load > 0.04 {
			idleSince = time.Time{}
		} else if idleSince.IsZero() {
			idleSince = time.Now()
		}
		ok := !idleSince.IsZero() && time.Since(idleSince) > quiet
		have := 0
		var last, any int64
		for _, s := range b.p.s {
			if s.up.Load() {
				have++
			}
			if s.want.Load() && !s.idle.Load() {
				ok = false
			}
			l := s.last.Load()
			any = max(any, l)
			if s.recv {
				last = max(last, l)
			}
		}
		if time.Since(time.Unix(0, any)) < quiet || time.Since(from) < quiet {
			ok = false
		}
		if last < from.UnixNano() && (strings.HasPrefix(name, "r") || strings.HasPrefix(name, "cache")) {
			ok = false // a reload or other ROAs change something for the receivers
		}
		if ok && have == up {
			rss, hwm := b.mem()
			b.logf("EVENT %-12s %8.2f s  any %8.2f s  cpu %8.1f s  player %6.1f s  rss %d MB  peak %d MB  sessions %d", name,
				time.Unix(0, last).Sub(from).Seconds(), time.Unix(0, any).Sub(from).Seconds(), b.cpu()-cpu0, self()-self0, rss, hwm, have)
			return
		}
		if time.Since(from) > limit {
			b.logf("FAULT %s: not settled after %v: %d of %d sessions, load %.2f", name, limit, have, up, load)
			b.fails++
			return
		}
	}
}

func (b *bench) snap(name string) {
	st := time.Now()
	b.p.dump(b.out + "/" + name + ".wire")
	n, err := dumpTable(b.sock, b.out+"/"+name+".table")
	if err != nil {
		b.logf("FAULT table %s: %v", name, err)
		b.fails++
	}
	s := ""
	for _, r := range b.p.s {
		if r.recv {
			r.tmu.Lock()
			s += fmt.Sprintf(" %s:%d:%016x", r.name, len(r.tab), r.sum)
			r.tmu.Unlock()
		}
	}
	b.logf("SNAP %s: %d routes in the tables, %.0f s, receivers%s", name, n, time.Since(st).Seconds(), s)
}

func (b *bench) lose(is []int) {
	for _, i := range is {
		b.p.s[i].stop()
	}
}
func (b *bench) back(is []int) {
	for _, i := range is {
		b.p.s[i].idle.Store(false)
		b.p.s[i].want.Store(true)
	}
}
func (b *bench) reload(v string) {
	b.vari = v
	writeConf(b.p, b.kind, b.mode, v, rtrAddr, b.conf)
	t := askText(b.sock, "configure")
	if !strings.Contains(t, "econfigur") {
		b.logf("FAULT configure: %s", t)
		b.fails++
	}
}

func newBench(kind, bin, mode, data, out string) *bench {
	must(os.MkdirAll(out, 0o755))
	b := &bench{out: out, kind: kind, bin: bin, mode: mode, vari: "A", sock: out + "/ctl", conf: out + "/bird.conf"}
	var err error
	b.log, err = os.Create(out + "/run.log")
	must(err)
	b.p = newPlayer(data, "10.1.255.254:179", las, b.logf)
	h := map[string]string{}
	h["bin"], _ = filepath.EvalSymlinks(bin)
	b.logf("START %s %s mode %s data %s", kind, h["bin"], mode, data)
	return b
}

func (b *bench) load() int {
	all := len(b.p.s)
	if b.mode == "filter" {
		b.setVRPs("X")
		b.startCache()
		time.Sleep(4 * time.Second)
	}
	b.start()
	if b.mode == "filter" { // the ROAs first
		time.Sleep(15 * time.Second)
		b.logf("cache: %s", strings.ReplaceAll(askText(b.sock, "show route count"), "\n", "; "))
	}
	for _, s := range b.p.s {
		go s.run()
	}
	for _, s := range b.p.s {
		if s.recv {
			s.want.Store(true)
		}
	}
	for i := 0; i < 100; i++ {
		n := 0
		for _, s := range b.p.s {
			if s.recv && s.up.Load() {
				n++
			}
		}
		if n == 4 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	t, c := time.Now(), b.cpu()
	for _, s := range b.p.s {
		s.idle.Store(s.recv)
		s.want.Store(true)
	}
	b.settle("load", t, c, all, 40*time.Minute)
	return all
}
func (b *bench) after60(name string) {
	if os.Getenv("LT_FAST") == "" {
		time.Sleep(60 * time.Second)
	}
	r, h := b.mem()
	b.logf("MEM %s: rss %d MB, peak %d MB", name, r, h)
}
func (b *bench) end() {
	b.logf("END faults %d, sessions lost that the test did not reset %d, longest silence %.1f s", b.fails, b.p.lost.Load(), float64(b.p.silence.Load())/1e9)
	for _, s := range b.p.s {
		s.stop()
	}
	if b.cache != nil {
		b.stopCache()
	}
	if b.pid != 0 {
		syscall.Kill(b.pid, syscall.SIGTERM)
		for i := 0; i < 600 && b.pid != 0; i++ {
			time.Sleep(100 * time.Millisecond)
		}
		if b.pid != 0 {
			b.logf("does not end by SIGTERM; killed")
			syscall.Kill(b.pid, syscall.SIGKILL)
		}
	}
	b.logf("DONE")
	if b.fails > 0 || b.p.lost.Load() > 0 {
		os.Exit(1)
	}
}

// cmdRun does the events of one run. With snaps the routes are written after each.
func cmdRun(kind, bin, mode, data, out string, snaps bool) {
	b := newBench(kind, bin, mode, data, out)
	all := b.load()
	b.after60("load")
	snap := func(n string) {
		if snaps {
			b.snap(n)
		}
	}
	snap("1-load")
	for {
		if _, err := os.Stat(out + "/hold"); err != nil {
			break
		}
		time.Sleep(time.Second)
	}
	three := []int{0, 1, 2}
	ev := func(name string, up int, f func()) {
		t, c := time.Now(), b.cpu()
		f()
		b.settle(name, t, c, up, 60*time.Minute)
	}
	ev("three lost", all-3, func() { b.lose(three) })
	snap("2-lost")
	ev("three back", all, func() { b.back(three) })
	b.after60("back")
	snap("3-back")
	if mode == "filter" && os.Getenv("LT_PART") == "" {
		ev("reload B", all, func() { b.reload("B") })
		snap("4-BX")
		ev("rpki Y", all, func() { b.setVRPs("Y"); time.Sleep(6 * time.Second) })
		snap("5-BY")
		ev("reload A", all, func() { b.reload("A") })
		snap("6-AY")
		ev("rpki X", all, func() { b.setVRPs("X"); time.Sleep(6 * time.Second) })
		b.after60("end")
		snap("7-AX")
	}
	b.end()
}

// cmdSoak goes on for so many hours. refs has a line `AX r1:n:sum ...` for each state.
func cmdSoak(kind, bin, data, out string, hours float64, refs string) {
	want := map[string]string{}
	if t, err := os.ReadFile(refs); err == nil {
		for _, l := range strings.Split(strings.TrimSpace(string(t)), "\n") {
			k, v, _ := strings.Cut(l, " ")
			want[k] = v
		}
	}
	b := newBench(kind, bin, "filter", data, out)
	b.logf("soak %.2f h, states to compare with: %d", hours, len(want))
	all := b.load()
	go func() {
		mf, _ := os.Create(out + "/memory.csv")
		for ; b.pid != 0; time.Sleep(30 * time.Second) {
			r, h := b.mem()
			fmt.Fprintf(mf, "%d,%d,%d,%.1f\n", time.Now().Unix(), r, h, b.cpu())
		}
	}()
	check := func(n int) {
		s := ""
		for _, r := range b.p.s {
			if r.recv {
				r.tmu.Lock()
				s += fmt.Sprintf(" %s:%d:%016x", r.name, len(r.tab), r.sum)
				r.tmu.Unlock()
			}
		}
		s = s[1:]
		k := b.vari + b.vrps
		if w, ok := want[k]; ok && w != s {
			b.logf("FAULT cycle %d state %s: receivers have %s, BIRD %s", n, k, s, w)
			b.fails++
			b.p.dump(fmt.Sprintf("%s/fault-%d-%s.wire", out, n, k))
		} else {
			b.logf("CHECK cycle %d state %s ok=%v lost %d faults %d", n, k, ok, b.p.lost.Load(), b.fails)
		}
	}
	check(0)
	rnd := rand.New(rand.NewSource(12))
	begin := time.Now()
	for n := 1; time.Since(begin).Hours() < hours && b.pid != 0; n++ {
		var is []int
		switch n % 4 {
		case 1:
			is = []int{0, 1, 2}
		case 2:
			is = rnd.Perm(40)[:6]
		case 3:
			is = []int{rnd.Intn(8)}
		case 0:
			is = []int{15, 16, 17, 18, rnd.Intn(15)}
		}
		t, c := time.Now(), b.cpu()
		b.lose(is)
		if n%5 == 0 { // back before the daemon is through with the loss
			time.Sleep(700 * time.Millisecond)
		} else {
			b.settle(fmt.Sprintf("lost %d", len(is)), t, c, all-len(is), 30*time.Minute)
		}
		t, c = time.Now(), b.cpu()
		b.back(is)
		if n%7 == 0 { // a reload while the routes come
			time.Sleep(time.Second)
			b.reload(map[string]string{"A": "B", "B": "A"}[b.vari])
		}
		b.settle(fmt.Sprintf("back %d", len(is)), t, c, all, 30*time.Minute)
		check(n)
		t, c = time.Now(), b.cpu()
		b.reload(map[string]string{"A": "B", "B": "A"}[b.vari])
		b.settle("reload "+b.vari, t, c, all, 30*time.Minute)
		check(n)
		if n%2 == 0 {
			v := map[string]string{"X": "Y", "Y": "X"}[b.vrps]
			t, c = time.Now(), b.cpu()
			b.stopCache()
			time.Sleep(time.Duration(5+rnd.Intn(40)) * time.Second)
			b.setVRPs(v)
			b.startCache()
			time.Sleep(8 * time.Second)
			b.settle("cache "+v, t, c, all, 30*time.Minute)
			check(n)
		} else if n%3 == 0 {
			b.stopCache()
			time.Sleep(3 * time.Second)
			b.startCache()
			time.Sleep(10 * time.Second)
			check(n)
		}
	}
	b.after60("end")
	if b.pid != 0 {
		t, c := time.Now(), b.cpu()
		if b.vari != "A" {
			b.reload("A")
		}
		if b.vrps != "X" {
			b.setVRPs("X")
			time.Sleep(8 * time.Second)
		}
		b.settle("final state", t, c, all, 30*time.Minute)
		check(-1)
		b.snap("final-AX")
	}
	b.end()
}
