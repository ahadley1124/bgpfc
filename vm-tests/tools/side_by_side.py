#!/usr/bin/env python3
"""side_by_side.py [options of cargo test]: `cargo test --workspace` with the test programs side by side.

Run it in the root of the repository. Each program gets a network namespace of its own, so that none
takes the ports of another; that needs root or user namespaces. PT is how many run at once (6). The
tests in documents run at the end. The exit status is 0 if all of them passed.
"""
import json, os, subprocess as sp, sys, time
from concurrent.futures import ThreadPoolExecutor

opts = sys.argv[1:]
NET = ('ip link set lo up; ip link add eth0 type veth peer name far0; ip link set far0 up; '
       'ip addr add 192.0.2.2/24 dev eth0; ip link set eth0 up; ip route add default via 192.0.2.1; exec "$@"')
OWN = ['unshare', '-n'] if os.geteuid() == 0 else ['unshare', '-r', '-n']
if sp.run([*OWN, 'true']).returncode:
    sys.exit('no network namespaces here: use `cargo test --workspace` itself')
built = sp.run(['cargo', 'test', '--workspace', '--no-run', '--message-format=json-render-diagnostics', *opts],
               stdout=sp.PIPE, text=True)
if built.returncode:
    sys.exit(built.returncode)
programs = []
for line in built.stdout.splitlines():
    m = json.loads(line) if line.startswith('{') else {}
    if m.get('reason') == 'compiler-artifact' and m.get('executable') and m['profile']['test']:
        programs.append((m['executable'], os.path.dirname(m['manifest_path']), m['target']['name']))
slow = ['bgpfc_rib', 'start', 'bgpfc_config', 'bgpfcd', 'slow_peer', 'again']
programs.sort(key=lambda p: slow.index(p[2]) if p[2] in slow else len(slow))


def run(p):
    exe, folder, name = p
    start = time.time()
    r = sp.run([*OWN, 'bash', '-c', NET, 'x', exe], cwd=folder, env={**os.environ, 'CARGO_MANIFEST_DIR': folder},
               stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT, text=True, errors='replace')
    return f'     Running {name} ({exe}) in {time.time() - start:.1f}s\n{r.stdout}', r.returncode, name


failed = []
with ThreadPoolExecutor(int(os.environ.get('PT', 6))) as pool:
    for text, code, name in pool.map(run, programs):
        print(text, flush=True)
        if code:
            failed.append(name)
            print(f'error: test failed: {name} ({code})', flush=True)
print(f'{len(programs)} test programs, {len(failed)} failed {" ".join(failed)}')
docs = sp.run(['cargo', 'test', '--workspace', '--doc', *opts])
sys.exit(1 if failed or docs.returncode or not programs else 0)
