//! `protocol ospf` in a configuration of BIRD's (`docs/bird.md`): BIRD and bgpfcd run the same
//! file, one after the other in the same place, between two routers that are BIRD. The kernel,
//! the routes of the others and what `birdc` says are the same, and OSPF comes back if its
//! process ends.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` and `birdc` on `PATH`, and a
//! built `bgpfcd` and `bgpfc-igpd`.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use interop::{Daemon, Lab, bgpfcd_path, igpd_path, wait_for};

/// What `birdc` says at `socket`, but for its greeting, the times and the order of the routes.
fn birdc(socket: &Path, command: &str) -> Vec<String> {
    let mut cmd = Command::new("birdc");
    let out = cmd.arg("-s").arg(socket).args(command.split(' ')).output();
    let text = String::from_utf8_lossy(&out.unwrap().stdout).into_owned();
    let is_time = |w: &&str| {
        w.len() == 12 && w.matches(':').count() == 2 || w.contains('.') && w.parse::<f32>().is_ok()
    };
    let mut blocks: Vec<String> = Vec::new();
    for line in text.lines().skip(1) {
        // BIRD's own numbers.
        if line.contains("Internal route handling") {
            continue;
        }
        let words = line.split([' ', ']', '\t']).filter(is_time);
        let line = words.fold(line.trim_end().to_owned(), |l, w| l.replace(w, "TIME"));
        match blocks.last_mut() {
            Some(last) if line.starts_with('\t') => {
                last.push('\n');
                last.push_str(&line);
            }
            _ => blocks.push(line),
        }
    }
    blocks.sort();
    blocks
}

/// The file that both run in A: two areas, routes told of and taken with filters, a signed
/// link, and a BGP session whose next hops are found through OSPF.
fn file(lab: &Lab) -> String {
    let (ab, ac) = (lab.a_link(), lab.a2_link());
    format!(
        "router id 192.0.2.1;\n\
         ipv4 table side;\n\
         protocol pipe also {{ table master4; peer table side; import none;\n\
           export where source ~ [ RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT2 ]; }}\n\
         protocol device {{ }}\n\
         protocol bfd watch {{ interface \"*\" {{ interval 100 ms; multiplier 3; }}; }}\n\
         protocol direct {{ ipv4; interface \"v*\"; }}\n\
         protocol static own {{ ipv4;\n\
           route 10.200.1.0/24 blackhole;\n\
           route 10.200.2.0/24 via {b} {{ ospf_metric1 = 33; }};\n\
           route 10.200.3.0/24 unreachable {{ ospf_metric2 = 44; ospf_tag = 9; }};\n\
           route 10.200.4.0/24 via {c} via {b};\n\
         }}\n\
         protocol kernel {{ ipv4 {{ export where source != RTS_DEVICE; }}; }}\n\
         protocol ospf v2 inside {{\n\
           ipv4 {{ import filter {{ if net = 10.9.9.0/24 then reject; accept; }};\n\
             export where source = RTS_STATIC && net != 10.200.1.0/24; }};\n\
           area 0 {{\n\
             stubnet 172.16.9.0/24 {{ cost 77; }};\n\
             interface \"{ab}\" {{ bfd; cost 10; hello 1; dead count 4; wait 2; type ptp; }};\n\
             interface \"lo\" {{ stub; }};\n\
           }};\n\
           area 1 {{ interface \"{ac}\" {{ hello 1; wait 2; cost 7;\n\
             authentication cryptographic; password \"a secret\"; }}; }};\n\
         }}\n\
         protocol bgp far {{ local 10.6.6.6 as 65000; neighbor 10.8.8.8 as 65000;\n\
           connect delay time 1; connect retry time 1; ipv4 {{ import all; export none; }}; }}\n",
        b = lab.b_addr,
        c = lab.c_addr,
    )
}

fn neighbor(lab: &Lab, ns: &str, name: &str, body: &str) -> (Daemon, PathBuf) {
    let conf = format!(
        "protocol device {{ }}\n\
         protocol bfd {{ interface \"*\" {{ interval 100 ms; multiplier 3; }}; }}\n\
         protocol kernel {{ ipv4 {{ export where source ~ [ RTS_OSPF, RTS_OSPF_IA, \
           RTS_OSPF_EXT1, RTS_OSPF_EXT2 ]; }}; }}\n{body}"
    );
    let path = lab.dir.join(format!("{name}.conf"));
    fs::write(&path, conf).unwrap();
    let socket = lab.dir.join(format!("{name}.ctl"));
    let mut cmd = lab.exec(ns, "bird");
    cmd.arg("-f").arg("-c").arg(path).arg("-s").arg(&socket);
    let log = lab.dir.join(format!("{name}.log"));
    (Daemon::start(cmd, log), socket)
}

/// The two others: B tells of routes from outside with metrics of both types, and C, in the
/// other area, has a loopback address and routes of BGP with it as the next hop.
fn neighbors(lab: &Lab) -> [(Daemon, PathBuf); 2] {
    let b = neighbor(
        lab,
        &lab.b,
        "b",
        &format!(
            "router id 192.0.2.2;\n\
             protocol static {{ ipv4; route 10.9.1.0/24 blackhole {{ ospf_metric1 = 12; }}; \
               route 10.9.2.0/24 blackhole {{ ospf_metric2 = 13; ospf_tag = 77; }}; \
               route 10.9.9.0/24 blackhole; }}\n\
             protocol ospf v2 o {{ ipv4 {{ export where source = RTS_STATIC; }}; area 0 {{ \
               interface \"{}\" {{ bfd; hello 1; dead count 4; type ptp; }}; }}; }}",
            lab.b_link()
        ),
    );
    let c = neighbor(
        lab,
        lab.c.as_ref().unwrap(),
        "c",
        "router id 192.0.2.3;\n\
         protocol static { ipv4; route 10.77.0.0/16 blackhole; }\n\
         protocol ospf v2 o { ipv4 { export none; }; area 1 { interface \"lo\" { stub; }; \
           interface \"v*\" { hello 1; wait 2; dead count 4; authentication cryptographic; \
             password \"a secret\"; }; }; }\n\
         protocol bgp n { local 10.8.8.8 as 65000; neighbor 10.6.6.6 as 65000; \
           connect delay time 1; connect retry time 1; error wait time 1, 2; \
           ipv4 { export where source = RTS_STATIC; next hop self; }; }",
    );
    [b, c]
}

/// The routes that `ip route` has in A by whoever is tested.
fn kernel(lab: &Lab) -> Vec<String> {
    let text = Daemon::ip_in(lab, &lab.a, &["route", "show"]);
    let mut routes: Vec<String> = Vec::new();
    for line in text.lines() {
        match routes.last_mut() {
            Some(last) if line.starts_with('\t') => last.push_str(line),
            _ => routes.push(line.trim_end().replace("proto 186", "proto bird")),
        }
    }
    routes.retain(|r| r.contains("metric 32"));
    routes.sort();
    routes
}

struct Tested<'a> {
    lab: &'a Lab,
    others: [&'a Path; 2],
    socket: PathBuf,
}

impl Tested<'_> {
    fn start(&self, program: &Path, config: &Path) -> Daemon {
        let _ = fs::remove_file(&self.socket);
        let mut cmd = self.lab.exec(&self.lab.a, program.to_str().unwrap());
        cmd.arg("-f")
            .arg("-c")
            .arg(config)
            .arg("-s")
            .arg(&self.socket);
        Daemon::start(cmd, self.lab.dir.join("run.log"))
    }

    /// Everything that is to be the same, once nothing changes any more.
    fn outcome(&self, daemon: &Daemon) -> Vec<(String, Vec<String>)> {
        let all = || {
            let mut all = vec![("the kernel".to_owned(), kernel(self.lab))];
            for other in self.others {
                let routes = birdc(other, "show route protocol o all");
                all.push((format!("{}", other.display()), routes));
            }
            for command in [
                "show route",
                "show route table side",
                "show route protocol inside",
                "show route export inside",
                "show route noexport inside",
                "show ospf neighbors",
                "show bfd sessions",
                "show ospf interface",
                "show ospf topology",
                "show ospf state",
                "show protocols",
            ] {
                all.push((command.to_owned(), birdc(&self.socket, command)));
            }
            all
        };
        let up = || {
            let far = birdc(&self.socket, "show route 10.77.0.0/16");
            let told = birdc(self.others[1], "show route 10.200.3.0/24");
            far.len() > 1 && told.len() > 1
        };
        let is_up = wait_for(Duration::from_secs(60), up);
        assert!(is_up, "{}\n{:#?}", daemon.log_text(), all());
        // A router may make its LSA anew 5 seconds after the last one at the earliest (RFC 2328
        // §12.4, MinLSInterval), so that what goes with a neighbor is away for a while.
        let (mut last, mut same) = (all(), 0);
        let settled = wait_for(Duration::from_mins(1), || {
            std::thread::sleep(Duration::from_secs(2));
            let now = all();
            let is_same = std::mem::replace(&mut last, now) == last;
            same = if is_same { same + 1 } else { 0 };
            same == 5
        });
        assert!(settled, "{}", daemon.log_text());
        last
    }

    fn stop(&self, mut daemon: Daemon) {
        assert!(daemon.terminate(Duration::from_secs(20)), "it goes on");
        assert_eq!(
            kernel(self.lab),
            Vec::<String>::new(),
            "it took its routes away"
        );
        // The others hear that it goes, and do not wait for it.
        let gone = wait_for(Duration::from_secs(10), || {
            let routes = birdc(self.others[0], "show route protocol o");
            !routes.iter().any(|r| r.contains("[192.0.2.1]"))
        });
        assert!(gone, "the others still have its routes");
    }
}

#[test]
#[ignore = "needs root, bird and iproute2"]
fn the_same_ospf_does_the_same() {
    let mut lab = Lab::new("bo", 213);
    let c = lab.add_c();
    for (ns, addr) in [(&lab.a, "10.6.6.6/32"), (&c, "10.8.8.8/32")] {
        let mut ip = lab.exec(ns, "ip");
        let status = ip.args(["addr", "add", addr, "dev", "lo"]).status();
        assert!(status.unwrap().success());
    }
    let config = lab.dir.join("bird.conf");
    fs::write(&config, file(&lab)).unwrap();
    // By this name it takes BIRD's arguments, and OSPF's process lies beside it.
    let ours = lab.dir.join("bird");
    let _ = igpd_path();
    symlink(bgpfcd_path(), &ours).unwrap();
    let others = neighbors(&lab);
    let t = Tested {
        lab: &lab,
        others: [&others[0].1, &others[1].1],
        socket: lab.dir.join("run.ctl"),
    };
    let daemon = t.start(Path::new("bird"), &config);
    let theirs = t.outcome(&daemon);
    t.stop(daemon);
    let daemon = t.start(&ours, &config);
    let same = |own: &[(String, Vec<String>)]| {
        for ((what, a), (_, b)) in theirs.iter().zip(own) {
            assert_eq!(a, b, "{what}\n{}", daemon.log_text());
        }
    };
    same(&t.outcome(&daemon));
    assert!(theirs[0].1.len() > 8, "{:?}", theirs[0]);

    // Without its process OSPF comes back, and what it told too.
    let mut kill = lab.exec(&lab.a, "pkill");
    let status = kill
        .args(["-KILL", "-P", &daemon.pid().to_string()])
        .status();
    assert!(status.unwrap().success());
    let routes = || birdc(&t.socket, "show route protocol inside").len();
    assert!(
        wait_for(Duration::from_secs(10), || routes() < 3),
        "it stays"
    );
    same(&t.outcome(&daemon));

    // Hellos go to all, and what goes to B alone does not reach it: BFD notices that.
    let lost = || {
        (daemon.log_text())
            .matches("why=\"bfd session down\"")
            .count()
    };
    assert_eq!(lost(), 0, "{}", daemon.log_text());
    lab.cut(lab.a_addr, lab.b_addr, true);
    let noticed = wait_for(Duration::from_secs(3), || lost() > 0);
    lab.cut(lab.a_addr, lab.b_addr, false);
    assert!(noticed, "{}", daemon.log_text());
    same(&t.outcome(&daemon));
    t.stop(daemon);
}
