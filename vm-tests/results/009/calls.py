#!/usr/bin/env python3
"""calls.py [-v OP] : calls and instructions for each operation of the RIB, by callgrind; -f OP K=V...: by function"""
import collections, concurrent.futures as cf, os, re, subprocess as sp, sys, tempfile
def run(op, **k):
    env = dict(os.environ, CALLS_OP=op, **{"CALLS_" + a.upper(): str(v) for a, v in k.items()})
    with tempfile.TemporaryDirectory() as d:
        o = sp.run(["valgrind","--tool=callgrind",f"--callgrind-out-file={d}/o","--zero-before=calls::measured","--dump-after=calls::measured","/opt/bgpfc/calls"],env=env,capture_output=True,text=True)
        m = re.search(r"done=(\d+) fib=(\d+) sent=(\d+)", o.stdout)
        if not m: raise SystemExit(op + o.stderr[-800:])
        names, cur, ir, calls, own, skip = {}, None, 0, collections.Counter(), collections.Counter(), False
        def nm(s):
            i, _, r = s.partition(" "); 
            if r: names[i] = r
            return names[i]
        for l in open(f"{d}/o.1"):
            l = l.rstrip("\n")
            if l.startswith("fn="): cur = nm(l[3:])
            elif l.startswith("cfn="): c = nm(l[4:])
            elif l.startswith("calls="): calls[c] += int(l[6:].split()[0]); skip = True
            elif l and (l[0].isdigit() or l[0] in "+-*"):
                if skip: skip = False
                else: v = int(l.split()[1]); own[cur] += v; ir += v
    return int(m[1]), int(m[2]), int(m[3]), ir, calls, own
def short(s): return re.sub(r"Cs[0-9A-Za-z]{10,13}_\d*|\.llvm\.\d+", "", s)[-95:]
if __name__ == "__main__":
    if sys.argv[1] == "-f":
        k = dict(a.split("=") for a in sys.argv[3:]); n, fib, sent, ir, calls, own = run(sys.argv[2], **k)
        print(f"{sys.argv[2]} {k}: {sum(calls.values())/n:.1f} calls, {ir/n:.0f} instructions each; fib {fib} sent {sent}")
        for f, v in own.most_common(28): print(f"{v/n:9.1f} instr {calls[f]/n:8.2f} calls  {short(f)}")
    else:
        jobs = [(op, dict(a.split("=") for a in ks.split(","))) for op in sys.argv[1].split(",") for ks in sys.argv[2:]]
        with cf.ThreadPoolExecutor(4) as ex:
            for (op, k), (n, fib, sent, ir, calls, own) in zip(jobs, ex.map(lambda j: run(j[0], **j[1]), jobs)):
                al = sum(v for f, v in calls.items() if f in ("malloc","realloc","calloc","free","posix_memalign","cfree") )
                print(f"{op:14s} {' '.join(a+'='+b for a,b in k.items()):28s} calls {sum(calls.values())/n:9.1f}  heap {al/n:7.2f}  instr {ir/n:10.0f}  fib {fib/n:5.2f} sent {sent/n:6.3f}", flush=True)
