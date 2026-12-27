//! `protocol babel` in a configuration of BIRD's (`docs/bird.md`): BIRD and bgpfcd run the same
//! file, one after the other in the same place, between a router that is BIRD and one that is
//! FRR's `babeld`. The kernel, the routes of the others and what `birdc` says are the same, at the
//! start, after a change of the file, a protocol that is disabled, one that begins anew, and a link
//! that goes; and Babel comes back if its process ends.
//!
//! Every test is `#[ignore]`: it needs root, a kernel with IPv6, `iproute2`, `bird` and `birdc` on
//! `PATH`, FRR, and a built `bgpfcd` and `bgpfc-igpd`.

use std::fs;
use std::ops::Range;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use interop::igp::{Frr, sh};
use interop::{Daemon, Lab, bgpfcd_path, igpd_path, wait_for};

/// What was seen, each with what was asked.
type Seen = Vec<(String, Vec<String>)>;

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
        // BIRD's own numbers, and how often each has said a thing.
        let is_count = [
            "Internal route handling",
            "Import updates:",
            "Import withdraws:",
        ];
        let is_count =
            is_count.iter().any(|w| line.contains(w)) || line.contains("Export updates:");
        if is_count || line.contains("Export withdraws:") {
            continue;
        }
        let words = line.split([' ', ']', '\t']).filter(is_time);
        let line = words.fold(line.trim_end().to_owned(), |l, w| l.replace(w, "TIME"));
        // The column is as wide as what is in it.
        let line = line.split("TIME").map(str::trim_end).collect::<Vec<_>>();
        let line = line.join(" TIME");
        match blocks.last_mut() {
            Some(last) if line.starts_with('\t') => {
                last.push('\n');
                last.push_str(&line);
            }
            _ => blocks.push(line),
        }
    }
    // The sequence numbers go on from one of the two to the other, as the neighbors do, and what
    // others were told of is remembered for five minutes, which decides what is feasible; and the
    // Hellos of FRR may be late.
    blocks.retain(|b| !b.contains("<none>"));
    let left_out: [Range<usize>; 2] = match command.split(' ').nth(2) {
        Some("entries") => [69..77, 55..61],
        Some("routes") => [69..75, 67..69],
        Some("neighbors") => [50..57, 0..0],
        _ => [0..0, 0..0],
    };
    for line in &mut blocks {
        for part in &left_out {
            if part.end > line.len() {
                continue;
            }
            let is_used = line.get(part.clone()) == Some(" *");
            line.replace_range(part.clone(), if is_used { " *" } else { "" });
        }
    }
    blocks.sort();
    blocks
}

/// The links: of A to B and to C, and of the two others to each other.
struct Links {
    lab: Lab,
    c: String,
}

/// The names of the link between B and C.
const BC: [&str; 2] = ["babbc", "babcb"];

fn links(tag: &str, subnet: u8) -> Links {
    let mut lab = Lab::new(tag, subnet);
    let c = lab.add_c();
    assert!(lab.add_ipv6(), "a kernel without IPv6");
    let [to_c, to_b] = BC;
    let made = format!(
        "ip link add {to_c} type veth peer name {to_b} netns {c} &&
         ip addr add 10.97.{subnet}.2/24 dev {to_c} && ip link set {to_c} up &&
         ip netns exec {c} ip addr add 10.97.{subnet}.3/24 dev {to_b} &&
         ip netns exec {c} ip link set {to_b} up"
    );
    assert_eq!(sh(&lab, &lab.b, &made), "");
    // Duplicate address detection of the link-local ones.
    std::thread::sleep(Duration::from_secs(3));
    Links { lab, c }
}

impl Links {
    /// The file that both run in A: routes told of and taken with filters, a signed link, and one
    /// with other times, on which Hellos go as they do by default: `babeld` takes a link for lost
    /// at once, and goes back to it late.
    fn file(&self) -> String {
        let (ab, ac) = (self.lab.a_link(), self.lab.a2_link());
        format!(
            "router id 192.0.2.1;\n\
             ipv4 table side;\n\
             protocol pipe also {{ table master4; peer table side; import none;\n\
               export where source = RTS_BABEL; }}\n\
             protocol device {{ }}\n\
             protocol direct {{ ipv4; ipv6; interface \"v*\"; }}\n\
             protocol static own {{ ipv4;\n\
               route 10.200.1.0/24 blackhole;\n\
               route 10.200.2.0/24 via {c} {{ babel_metric = 33; }};\n\
               route 10.200.3.0/24 unreachable;\n\
               route 10.200.4.0/24 via {c};\n\
             }}\n\
             protocol static six {{ ipv6; route 2001:db8:a1::/48 blackhole; \
               route 2001:db8:a2::/48 via 2001:db8:8::2; }}\n\
             protocol kernel {{ ipv4 {{ export where source != RTS_DEVICE; }}; }}\n\
             protocol kernel {{ ipv6 {{ export where source != RTS_DEVICE; }}; }}\n\
             protocol babel inside {{\n\
               ipv4 {{ import filter {{ if net = 10.9.9.0/24 then reject;\n\
                   if net = 10.9.2.0/24 then preference = 210; accept; }};\n\
                 export where source ~ [ RTS_STATIC, RTS_BABEL ] && net != 10.200.1.0/24; }};\n\
               ipv6 {{ import all; export filter {{ if source = RTS_STATIC then {{\n\
                   babel_metric = 5; accept; }} if source = RTS_BABEL then accept; reject; }}; }};\n\
               interface \"{ab}\" {{ hello interval 1 s; rxcost 10; rtt cost 0;\n\
                 authentication mac; password \"a secret\"; }};\n\
               interface \"{ac}\" {{ limit 6; update interval 3 s; }};\n\
             }}\n",
            c = self.lab.c_addr,
        )
    }

    /// B, which is BIRD, with routes of its own.
    fn b(&self) -> (Daemon, PathBuf) {
        let conf = format!(
            "router id 192.0.2.2;\n\
             protocol device {{ }}\n\
             protocol kernel {{ ipv4 {{ export where source = RTS_BABEL; }}; }}\n\
             protocol kernel {{ ipv6 {{ export where source = RTS_BABEL; }}; }}\n\
             protocol static {{ ipv4; route 10.9.1.0/24 blackhole {{ babel_metric = 12; }};\n\
               route 10.9.2.0/24 blackhole; route 10.9.9.0/24 blackhole; }}\n\
             protocol static {{ ipv6; route 2001:db8:b1::/48 blackhole; }}\n\
             protocol babel o {{\n\
               ipv4 {{ export where source ~ [ RTS_STATIC, RTS_BABEL ]; }};\n\
               ipv6 {{ export where source ~ [ RTS_STATIC, RTS_BABEL ]; }};\n\
               interface \"{}\" {{ hello interval 1 s; rxcost 20; rtt cost 0;\n\
                 authentication mac; password \"a secret\"; }};\n\
               interface \"{}\" {{ hello interval 1 s; rxcost 300; rtt cost 0; }}; }}\n",
            self.lab.b_link(),
            BC[0]
        );
        let path = self.lab.dir.join("b.conf");
        fs::write(&path, conf).unwrap();
        let socket = self.lab.dir.join("b.ctl");
        let mut cmd = self.lab.exec(&self.lab.b, "bird");
        cmd.arg("-f").arg("-c").arg(path).arg("-s").arg(&socket);
        (Daemon::start(cmd, self.lab.dir.join("b.log")), socket)
    }

    /// C, which is FRR, with routes of its own.
    fn c(&self) -> Frr {
        let own = "ip route 10.77.0.0/16 blackhole\nipv6 route 2001:db8:c1::/48 blackhole\n";
        let to_a = sh(&self.lab, &self.c, "ls /sys/class/net | grep ^v");
        let to_a = to_a.trim();
        // It would keep to a way that was the nearest one for a while longer than others do.
        let lines = format!(
            "router babel\n babel smoothing-half-life 0\n network {to_a}\n network {}\n redistribute ipv4 static\n \
             redistribute ipv6 static\ninterface {to_a}\n babel wired\n babel hello-interval 4000\n \
             babel update-interval 4000\ninterface {}\n babel wired\n babel hello-interval 4000\n",
            BC[1], BC[1]
        );
        let config = [("zebra", ""), ("staticd", own), ("babeld", "")];
        let frr = Frr::start(&self.lab, &self.c, &config);
        // Told of an interface before zebra has said everything of it, `babeld` of FRR 8.4 joins
        // the group twice there, fails, and says nothing any more.
        let at = self.lab.dir.join(format!("frr-{}", self.c));
        let at = at.display();
        fs::write(self.lab.dir.join("babeld.conf"), lines).unwrap();
        let again = format!("vtysh --vty_socket {at} -d babeld -f {at}/../babeld.conf");
        let _ = sh(&self.lab, &self.c, &again);
        frr
    }

    /// Whether A has its address of IPv6 on `link`.
    fn has_ipv6(&self, link: &str) -> bool {
        let all = Daemon::ip_in(&self.lab, &self.lab.a, &["-6", "addr", "show", "dev", link]);
        all.contains("2001:db8:")
    }

    /// The routes that A's kernel has by whoever is tested.
    fn kernel(&self) -> Vec<String> {
        let mut routes = Vec::new();
        for family in ["-4", "-6"] {
            let text = Daemon::ip_in(&self.lab, &self.lab.a, &[family, "route", "show"]);
            let text = text.replace("proto 186", "proto bird");
            routes.extend(text.lines().map(|r| r.trim_end().to_owned()));
        }
        routes.retain(|r| r.contains("proto bird"));
        routes.sort();
        routes
    }
}

struct Tested<'a> {
    links: &'a Links,
    b: &'a Path,
    c: &'a Frr,
    config: PathBuf,
    socket: PathBuf,
}

impl Tested<'_> {
    fn start(&self, program: &Path) -> Daemon {
        fs::write(&self.config, self.links.file()).unwrap();
        let _ = fs::remove_file(&self.socket);
        let lab = &self.links.lab;
        let mut cmd = lab.exec(&lab.a, program.to_str().unwrap());
        cmd.arg("-f").arg("-c").arg(&self.config);
        cmd.arg("-s").arg(&self.socket);
        Daemon::start(cmd, lab.dir.join("run.log"))
    }

    fn ask(&self, command: &str) -> Vec<String> {
        birdc(&self.socket, command)
    }

    /// What moves last: the kernel, what the others have heard, and all that is heard here.
    fn outside(&self) -> Seen {
        let mut all = vec![("the kernel".to_owned(), self.links.kernel())];
        for command in ["show route protocol o all", "show babel entries"] {
            all.push((format!("B: {command}"), birdc(self.b, command)));
        }
        let heard = self.c.vtysh(&self.links.lab, "babeld", "show babel route");
        // What it has heard, but for how long ago, and for the numbers.
        let words = |l: &str| {
            let numbers = l.split_once(" seqno ");
            let numbers = numbers.and_then(|(a, b)| Some((a, b.split_once(" via ")?.1)));
            numbers.map_or_else(|| l.to_owned(), |(a, b)| format!("{a} via {b}"))
        };
        let mut heard: Vec<String> = heard.lines().map(words).collect();
        heard.retain(|l| l.contains("installed"));
        heard.sort();
        all.push(("C".to_owned(), heard));
        for command in ["show babel routes", "show babel neighbors"] {
            all.push((command.to_owned(), self.ask(command)));
        }
        all
    }

    /// Everything that is to be the same.
    fn all(&self) -> Seen {
        let mut all = self.outside();
        for command in [
            "show route",
            "show route all",
            "show route table side",
            "show route protocol inside",
            "show route export inside",
            "show route noexport inside",
            "show babel interfaces",
            "show babel entries",
            "show protocols",
            "show protocols all inside",
        ] {
            all.push((command.to_owned(), self.ask(command)));
        }
        all
    }

    /// What there is once nothing changes any more.
    fn outcome(&self) -> Seen {
        let (mut last, mut since) = (self.outside(), Instant::now());
        let settled = wait_for(Duration::from_mins(10), || {
            std::thread::sleep(Duration::from_secs(1));
            let now = self.outside();
            if now != last {
                (last, since) = (now.clone(), Instant::now());
            }
            // `babeld` may keep one that it has lost for a while, and then has another.
            let is_lost = |(_, seen): &(String, Vec<String>)| {
                (seen.iter()).any(|l| l.contains(" metric 65535 "))
            };
            // Longer than any update interval, or most of them.
            !now.iter().any(is_lost) && since.elapsed() > Duration::from_secs(20)
        });
        assert!(settled, "{last:#?}");
        self.all()
    }

    /// Wait until there is what `theirs` says.
    fn arrive(&self, what: &str, theirs: &Seen, daemon: &Daemon) {
        let mut others = String::new();
        let is_same = wait_for(Duration::from_mins(3), || {
            let all = self.all();
            let differs = theirs.iter().zip(&all).filter(|(a, b)| a != b);
            let one = |((asked, a), (_, b)): (&(String, _), &(String, _))| {
                format!("{asked}\nBIRD: {a:#?}\nbgpfcd: {b:#?}\n")
            };
            others = differs.map(one).collect::<String>();
            others.is_empty()
        });
        assert!(is_same, "{what}: {others}{}", daemon.log_text());
    }

    /// Start `program`, have it go through everything, and stop it. After each step there is to be
    /// what `theirs` has, unless that is empty: it is filled then.
    fn walk(&self, program: &Path, theirs: &mut Vec<Seen>) {
        let lab = &self.links.lab;
        let mut daemon = self.start(program);
        let up = || self.ask("show route 10.77.0.0/16").len() > 1;
        let is_up = wait_for(Duration::from_mins(2), up);
        assert!(is_up, "{}\n{:#?}", daemon.log_text(), self.all());
        let known = std::mem::take(theirs);
        let is_ours = !known.is_empty();
        let mut step = |what: &str, daemon: &Daemon| {
            println!("{}: {what}", program.display());
            let known = known.get(theirs.len());
            theirs.push(known.map_or_else(
                || self.outcome(),
                |seen| {
                    self.arrive(what, seen, daemon);
                    Vec::new()
                },
            ));
        };
        step("start", &daemon);

        // Other filters, costs and times, and a route more: nobody is lost meanwhile.
        let text = (self.links.file())
            .replace("10.9.9.0/24", "10.9.1.0/24")
            .replace("net != 10.200.1.0/24", "net != 10.200.2.0/24")
            .replace("rxcost 10;", "rxcost 40;")
            .replace("update interval 3 s;", "update interval 5 s;")
            .replace("babel_metric = 5;", "babel_metric = 6;");
        fs::write(&self.config, text).unwrap();
        self.ask("configure");
        // BIRD begins anew for another import filter.
        if is_ours {
            let neighbors = self.ask("show babel neighbors");
            assert_eq!(neighbors.len(), 4, "it begins anew: {neighbors:#?}");
        }
        step("another file", &daemon);

        for (command, said) in [
            ("disable inside", "inside: disabled"),
            ("enable inside", "inside: enabled"),
            ("restart inside", "inside: restarted"),
        ] {
            assert_eq!(self.ask(command), [said]);
            step(command, &daemon);
        }
        for (command, said) in [
            ("reload filters inside", "inside: reload failed"),
            ("show babel routes six", "six: Not a Babel protocol"),
        ] {
            assert_eq!(self.ask(command), [said]);
        }

        // The nearer way goes, and there is one through C; and it comes back.
        let link = lab.a_link();
        for state in ["down", "up"] {
            assert_eq!(sh(lab, &lab.a, &format!("ip link set {link} {state}")), "");
            if state == "up" {
                // It lost those of IPv6 with the link.
                assert!(lab.add_ipv6() || self.links.has_ipv6(&link));
            }
            step(&format!("link {state}"), &daemon);
        }
        assert!(daemon.terminate(Duration::from_secs(20)), "it goes on");
        let none = || self.links.kernel().is_empty();
        assert!(wait_for(Duration::from_secs(5), none), "it leaves routes");
        // The others hear that it goes, and do not wait for it.
        let gone = wait_for(Duration::from_secs(5), || {
            let routes = birdc(self.b, "show route protocol o");
            !routes
                .iter()
                .any(|r| r.contains("[00:00:00:00:c0:00:02:01]"))
        });
        assert!(gone, "the others still have its routes");
    }
}

#[test]
#[ignore = "needs root, a kernel with IPv6, bird, FRR and iproute2"]
fn the_same_babel_does_the_same() {
    let links = links("bb", 214);
    // By this name it takes BIRD's arguments, and Babel's process lies beside it.
    let ours = links.lab.dir.join("bird");
    let _ = igpd_path();
    symlink(bgpfcd_path(), &ours).unwrap();
    let (_b, b) = links.b();
    let c = links.c();
    let t = Tested {
        links: &links,
        b: &b,
        c: &c,
        config: links.lab.dir.join("bird.conf"),
        socket: links.lab.dir.join("run.ctl"),
    };
    // Their own link is up before A is there, which would be the way for them until then.
    let direct = || {
        let its = |a: &str| birdc(&b, &format!("show route {a}")).concat();
        its("10.77.0.0/16").contains("(130/96)") && its("2001:db8:c1::/48").contains("(130/96)")
    };
    assert!(
        wait_for(Duration::from_mins(2), direct),
        "B and C do not meet"
    );
    let mut seen = Vec::new();
    t.walk(Path::new("bird"), &mut seen);
    assert!(seen[0][0].1.len() > 8, "{:?}", seen[0]);
    let first = seen[0].clone();
    t.walk(&ours, &mut seen);

    // Without its process Babel comes back, and what it told too.
    let daemon = t.start(&ours);
    t.arrive("start", &first, &daemon);
    let mut kill = links.lab.exec(&links.lab.a, "pkill");
    let status = kill
        .args(["-KILL", "-P", &daemon.pid().to_string()])
        .status();
    assert!(status.unwrap().success());
    let routes = || t.ask("show route protocol inside").len();
    let is_gone = wait_for(Duration::from_secs(10), || routes() < 3);
    assert!(is_gone, "it stays");
    t.arrive("again", &first, &daemon);
}
