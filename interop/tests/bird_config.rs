//! A configuration in BIRD's language (`docs/bird.md`): BIRD and bgpfcd run the same file, one
//! after the other in the same place, with the same command line. What their neighbors get,
//! what the kernel gets and what `birdc` says are the same.
//!
//! Every test is `#[ignore]`: it needs root, `iproute2`, `bird` and `birdc` on `PATH`, and a
//! built `bgpfcd`.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use interop::{Daemon, Lab, bgpfcd_path, wait_for};

/// What `birdc` says at `socket`, but for its greeting and what is of its own daemon alone: the
/// times, and BIRD's numbers for its routes. The routes are in order.
fn birdc(socket: &Path, command: &str) -> Vec<String> {
    let mut cmd = Command::new("birdc");
    let out = cmd.arg("-s").arg(socket).args(command.split(' ')).output();
    let text = String::from_utf8_lossy(&out.unwrap().stdout).into_owned();
    let is_time = |w: &&str| w.len() == 12 && w.matches(':').count() == 2 && w.contains('.');
    let mut routes: Vec<String> = Vec::new();
    let mut net = String::new();
    for line in text.lines().skip(1) {
        if line.contains("Internal route handling") || line.contains("Type: ") {
            continue;
        }
        let words = line.split([' ', ']']).filter(is_time);
        let line = words.fold(line.trim_end().to_owned(), |l, w| l.replace(w, "TIME"));
        // A route is a line with the network, or without that of the one before, and those
        // that are set in.
        if line.starts_with('\t') && !routes.is_empty() {
            let _ = write!(routes.last_mut().unwrap(), "\n{line}");
            continue;
        }
        if !line.starts_with(' ') {
            line.split(' ')
                .next()
                .unwrap_or_default()
                .clone_into(&mut net);
        }
        routes.push(format!(
            "{net} {}",
            line.trim_start_matches(&net[..]).trim_start()
        ));
    }
    routes.sort();
    routes
}

/// Channels and routes that the neighbors have besides those to IPv4 prefixes.
#[derive(Clone, Copy, Default)]
struct More<'a> {
    /// The tables, and the static routes in them, `AS` and `ADDR` being the neighbor's.
    routes: &'a str,
    /// The channels of the session.
    channels: &'a str,
}

/// The neighbors, each a BIRD of its own, which has one session with an address. They tell
/// routes of many kinds.
fn neighbors(lab: &Lab, others: &[String; 3], more: More<'_>) -> [Daemon; 3] {
    let a = lab.a_addr;
    let statics = [
        "route 192.0.2.0/25 blackhole { bgp_med = 50; bgp_community.add((65001, 1)); }; \
         route 192.0.2.128/25 blackhole { bgp_path.prepend(64500); bgp_path.prepend(64501); }; \
         route 100.64.0.0/16 blackhole { bgp_origin = ORIGIN_INCOMPLETE; }; \
         route 0.0.0.0/0 blackhole;",
        "route 192.0.2.0/25 blackhole { bgp_path.prepend(64502); }; \
         route 198.51.100.0/24 blackhole { bgp_community.add((65535, 65281)); }; \
         route 198.51.101.0/24 blackhole { bgp_large_community.add((64999, 1, 2)); };",
        "route 192.0.2.0/25 blackhole { bgp_local_pref = 200; }; \
         route 203.0.113.0/24 blackhole;",
    ];
    [0, 1, 2].map(|i| {
        let (local, statics, asn) = (&others[i], statics[i], [65_001, 65_002, 65_000][i]);
        let own = more.routes.replace("AS", &asn.to_string());
        let own = own.replace("ADDR", local);
        let channels = more.channels;
        let conf = format!(
            "router id {local};\nprotocol device {{ }}\n{own}\n\
             protocol static {{ ipv4 {{ import all; }}; {statics} }}\n\
             protocol bgp n {{ local {local} as {asn}; neighbor {a} as 65000; \
             strict bind; connect retry time 1; connect delay time 1; error wait time 1, 2; \
             ipv4 {{ import all; export where source = RTS_STATIC; }}; {channels} }}"
        );
        let path = lab.dir.join(format!("n{i}.conf"));
        fs::write(&path, conf).unwrap();
        let mut cmd = lab.exec(&lab.b, "bird");
        cmd.arg("-f").arg("-c").arg(path);
        cmd.arg("-s").arg(lab.dir.join(format!("n{i}.ctl")));
        Daemon::start(cmd, lab.dir.join(format!("n{i}.log")))
    })
}

/// The file that both run.
fn file(lab: &Lab, others: &[String; 3]) -> String {
    let [one, two, three] = others;
    format!(
        "router id {0};\n\
         define ME = 65000;\n\
         define OURS = [ 10.200.0.0/16+ ];\n\
         protocol device {{ }}\n\
         protocol direct {{ ipv4 {{ import filter {{\n\
           if ifname = \"lo\" then preference = 241; accept; }}; }}; interface \"lo\", \"v*\"; }}\n\
         protocol static own {{ ipv4;\n\
           route 10.200.1.0/24 blackhole;\n\
           route 10.200.2.0/24 via {two};\n\
           route 10.200.3.0/24 unreachable {{ bgp_community.add((ME, 3)); }};\n\
           route 10.200.4.0/24 prohibit;\n\
           route 10.200.5.0/24 via 10.7.7.7;\n\
         }}\n\
         function wanted(int most) {{\n\
           if net = 0.0.0.0/0 then return false;\n\
           return bgp_path.len <= most && net.len <= 25;\n\
         }}\n\
         filter from_transit {{\n\
           if ! wanted(5) then reject;\n\
           case bgp_path.first {{ 65001: bgp_local_pref = 120; else: bgp_local_pref = 90; }}\n\
           if bgp_origin = ORIGIN_INCOMPLETE then bgp_med = 7;\n\
           bgp_large_community.add((ME, 1, bgp_path.last));\n\
           accept;\n\
         }}\n\
         filter to_transit {{\n\
           if net ~ OURS && source = RTS_STATIC then {{\n\
             if gw = {two} then bgp_med = 9;\n\
             if dest = RTD_PROHIBIT then bgp_med = 8;\n\
             bgp_path.prepend(ME); accept; }}\n\
           if (65001, 1) ~ bgp_community then {{ bgp_community.add((65535, 65281)); accept; }}\n\
           if bgp_path ~ [= * 64500 =] then {{ bgp_next_hop = {0}; bgp_med = bgp_path.len; accept; }}\n\
           reject;\n\
         }}\n\
         protocol kernel {{ ipv4 {{ export filter {{\n\
           if source = RTS_DEVICE then reject;\n\
           krt_prefsrc = {0}; krt_metric = 5; accept; }}; }}; }}\n\
         template bgp PEER {{ local {0} as ME; direct; connect retry time 1; connect delay time 1; }}\n\
         protocol bgp one from PEER {{ neighbor {one} as 65001; description \"the first\";\n\
           ipv4 {{ import filter from_transit; export filter to_transit; }}; }}\n\
         protocol bgp two from PEER {{ neighbor {two} as 65002;\n\
           ipv4 {{ import limit 100 action block; import filter from_transit;\n\
             export where source = RTS_STATIC || proto = \"one\"; }}; }}\n\
         protocol bgp three from PEER {{ neighbor {three} as ME; rr client;\n\
           ipv4 {{ preference 130; import all; export all; next hop self ebgp; }}; }}\n",
        lab.a_addr
    )
}

/// The routes that `ip route` has in A and in three tables of its own, whoever put them there.
fn kernel(lab: &Lab) -> Vec<String> {
    let mut lines = Vec::new();
    for table in ["main", "100", "101", "102"] {
        // There is no table before it has a route, which is no error here.
        let args = ["route", "show", "table", table];
        let out = lab.exec(&lab.a, "ip").args(args).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        let of_file = |l: &&str| l.contains("metric 32") || table != "main";
        let its = text.lines().filter(of_file);
        let its = its.map(|l| l.trim_end().replace("proto 186", "proto bird"));
        lines.extend(its.map(|l| format!("{table}: {l}")));
    }
    lines.sort();
    lines
}

/// What a BIRD before version 3 makes of a route's lines, which bgpfcd prints as version 3 does.
fn as_before(answer: &[String]) -> Vec<String> {
    let line = |l: &str| {
        let (key, rest) = l.strip_prefix('\t').and_then(|l| l.split_once(':'))?;
        match key {
            "preference" | "from" | "source" => return Some(None),
            "bgp_path" => return Some(Some(format!("\tBGP.as_path:{rest}"))),
            _ => {}
        }
        let name = key.strip_prefix("bgp_")?;
        Some(Some(format!("\tBGP.{name}:{rest}")))
    };
    let route = |r: &String| {
        let lines = r.lines();
        let lines = lines.filter_map(|l| line(l).unwrap_or_else(|| Some(l.to_owned())));
        // The kind of a route that leads nowhere has no name there.
        let lines = lines.collect::<Vec<_>>().join("\n");
        lines.replace("} unknown [", "}  [")
    };
    answer.iter().map(route).collect()
}

/// Everything that is to be the same.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    kernel: Vec<String>,
    /// What each neighbor has from the daemon.
    sent: Vec<Vec<String>>,
    /// Commands, each with its answer.
    said: Vec<(&'static str, Vec<String>)>,
}

fn run(lab: &Lab, program: &Path, config: &Path, commands: &[&'static str]) -> Outcome {
    let neighbors = [0, 1, 2].map(|i| lab.dir.join(format!("n{i}.ctl")));
    let socket = lab.dir.join("run.ctl");
    let _ = fs::remove_file(&socket);
    let mut cmd = lab.exec(&lab.a, program.to_str().unwrap());
    cmd.arg("-f").arg("-c").arg(config).arg("-s").arg(&socket);
    let mut daemon = Daemon::start(cmd, lab.dir.join("run.log"));
    let established = |s: &Path, n: usize| {
        let all = birdc(s, "show protocols");
        all.iter().filter(|l| l.contains("Established")).count() == n
    };
    let up = wait_for(Duration::from_secs(60), || {
        let all = neighbors.iter().all(|n| established(n, 1));
        all && socket.exists() && established(&socket, 3)
    });
    let states = birdc(&socket, "show protocols");
    assert!(up, "{}\n{states:?}", daemon.log_text());
    // The same twice in a row: nothing more comes.
    let all = || {
        let sent = |n: &PathBuf| birdc(n, "show route table all all protocol n");
        Outcome {
            kernel: kernel(lab),
            sent: neighbors.iter().map(sent).collect(),
            said: commands.iter().map(|c| (*c, birdc(&socket, c))).collect(),
        }
    };
    let mut last = all();
    let settled = wait_for(Duration::from_secs(20), || {
        std::thread::sleep(Duration::from_millis(1500));
        let now = all();
        std::mem::replace(&mut last, now) == last
    });
    assert!(settled, "{}", daemon.log_text());
    assert!(daemon.terminate(Duration::from_secs(20)), "it goes on");
    assert_eq!(kernel(lab), Vec::<String>::new(), "it took its routes away");
    last
}

#[test]
#[ignore = "needs root, bird and iproute2"]
fn the_same_file_does_the_same() {
    let lab = Lab::new("bf", 212);
    // `lo` has an address that is in no route of the main table.
    let status = lab
        .exec(&lab.a, "ip")
        .args(["addr", "add", "10.6.6.6/32", "dev", "lo"])
        .status();
    assert!(status.unwrap().success());
    let others = [12, 13, 14].map(|h| lab.add_b_addr(h).to_string());
    let config = lab.dir.join("bird.conf");
    fs::write(&config, file(&lab, &others)).unwrap();
    does_the_same(
        &lab,
        &others,
        &config,
        &[
            "show route all",
            "show route primary",
            "show route filter from_transit",
            "show route where wanted(2) && ME = 65000",
            "show route export one",
            "show route export three all",
            "show route noexport one",
            "show route protocol two",
            "show route for 192.0.2.7 all",
            "show route where ifname = \"lo\"",
            "show route where dest = RTD_UNREACHABLE || gw = 10.7.7.7",
            "show static own",
            "eval ME + 1",
        ],
        More::default(),
    );
}

/// Several tables, neighbors in each, pipes between them, and three tables of the kernel's.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn tables_and_pipes_do_the_same() {
    let lab = Lab::new("bt", 215);
    let others = [12, 13, 14].map(|h| lab.add_b_addr(h).to_string());
    let [one, two, three] = &others;
    let text = format!(
        "router id {0};\n\
         define ME = 65000;\n\
         ipv4 table up; ipv4 table cust; ipv4 table small; ipv4 table unused;\n\
         protocol device {{ }}\n\
         protocol static black {{ ipv4; route 10.200.1.0/24 blackhole;\n\
           route 10.200.2.0/24 blackhole {{ bgp_community.add((ME, 7)); }}; }}\n\
         protocol static own {{ ipv4 {{ table cust; preference 210; }};\n\
           route 10.200.1.0/24 unreachable; route 10.200.3.0/24 via {two}; }}\n\
         protocol kernel {{ ipv4 {{ export all; }}; }}\n\
         protocol kernel k100 {{ kernel table 100; ipv4 {{ table small; export all; }}; }}\n\
         protocol kernel k101 {{ kernel table 101; metric 77;\n\
           ipv4 {{ table cust; export where source = RTS_BGP; }}; }}\n\
         filter to_master {{\n\
           if bgp_path ~ [= * 64500 * =] then {{\n\
             bgp_local_pref = 70; bgp_community.add((ME, 70)); accept; }}\n\
           if net = 0.0.0.0/0 then reject;\n\
           preference = 90;\n\
           accept;\n\
         }}\n\
         protocol pipe upm {{ table up; peer table master4; import none; export filter to_master; }}\n\
         protocol pipe cm {{ table cust; peer table master4;\n\
           export all; import where proto = \"one\" || source = RTS_STATIC; }}\n\
         protocol pipe ms {{ table master4; peer table small;\n\
           export where bgp_path.len < 3; import none; }}\n\
         protocol pipe off {{ disabled; table small; peer table up; }}\n\
         template bgp PEER {{ local {0} as ME; direct; connect retry time 1; connect delay time 1; }}\n\
         protocol bgp one from PEER {{ neighbor {one} as 65001;\n\
           ipv4 {{ table up; import where bgp_path.len < 9; export all; }}; }}\n\
         protocol bgp two from PEER {{ neighbor {two} as 65002;\n\
           ipv4 {{ table cust; import limit 100 action warn; import all; export all; }}; }}\n\
         protocol bgp three from PEER {{ neighbor {three} as ME; rr client;\n\
           ipv4 {{ import all; export all; next hop self ebgp; }}; }}\n",
        lab.a_addr
    );
    let config = lab.dir.join("bird.conf");
    fs::write(&config, text).unwrap();
    does_the_same(
        &lab,
        &others,
        &config,
        &[
            "show route",
            "show route table all all",
            "show route table cust primary",
            "show route count table all",
            "show route export upm",
            "show route export cm all",
            "show route noexport upm",
            "show route preexport ms",
            "show route export one",
            "show route export two all",
            "show route noexport k101",
            "show route export k100",
            "show route protocol one table small",
            "show route for 192.0.2.7 table cust",
            "show route table unused",
            "show route protocol upm",
            "show static own",
            "show protocols",
        ],
        More::default(),
    );
}

/// Routes of Ethernet VPNs, for a BIRD that has them.
const EVPN: &str = "evpn table ev;
    protocol static vpns { evpn;
      route evpn imet AS:1 100 ADDR blackhole {
        bgp_ext_community.add((rt, AS, 1)); };
      route evpn mac AS:1 0 00:11:22:33:44:55 10.1.1.1 via ADDR mpls 500 {
        evpn_esi = hex:00:01:02:03:04:05:06:07:08:09; };
      route evpn mac AS:1 9 00:11:22:33:44:56 * via ADDR mpls 501;
      route evpn ead AS:1 0 hex:00:11:22:33:44:55:66:77:88:99 via ADDR mpls 99; }";

/// Flow specifications.
const FLOWS: &str = "flow4 table f4; flow6 table f6;
    protocol static four { flow4; route flow4 { dst ADDR/32; fragment is_fragment;
      tcp flags 2/3; }; }
    protocol static six { flow6; route flow6 { dst ::ffff:ADDR/128 offset 8; label 7; }; }";

/// Routes of Ethernet VPNs and flow specifications, of the file itself and of its neighbors,
/// through a filter and on. A BIRD before version 3.1 knows of flow specifications alone.
#[test]
#[ignore = "needs root, bird and iproute2"]
fn ethernet_vpns_and_flows_do_the_same() {
    let lab = Lab::new("be", 218);
    let version = Command::new("bird").arg("--version").output().unwrap();
    let has_evpn = String::from_utf8_lossy(&version.stderr).contains("version 3");
    let others = [12, 13, 14].map(|h| lab.add_b_addr(h).to_string());
    let mut own = String::from(
        "protocol static s4 { flow4;
           route flow4 { dst 10.0.0.0/8; proto = 23; dport > 24 && < 30 || 40..50; };
           route flow4 { dst 10.2.0.0/16; } {
             bgp_ext_community.add((generic, 0x80060000, 0)); }; }
         protocol static s6 { flow6; route flow6 { dst 2001:db8::/32; next header 17; }; }\n",
    );
    let mut channels = String::from(
        "flow4 { import filter some; export all; }; flow6 { import all; export all; };",
    );
    let mut commands = vec![
        "show route table f4 all",
        "show route table f6 all",
        "show route flow4 { dst 10.2.0.0/16; }",
        "show static s4",
    ];
    let mut filter = "if net.type = NET_FLOW4 then bgp_med = net.dst.len;".to_owned();
    if has_evpn {
        let _ = write!(
            own,
            "protocol static se {{ evpn;
               route evpn imet 65000:1 100 {0} blackhole;
               route evpn mac 65000:1 0 00:11:22:33:44:55 10.1.1.1 via {0} mpls 500 {{
                 bgp_ext_community.add((rt, 65000, 9)); }};
               route evpn mac 65000:1 0 00:11:22:33:44:56 * via {1} mpls 501;
               route evpn es 65000:1 hex:00:11:22:33:44:55:66:77:88:99 {0} blackhole; }}\n",
            lab.a_addr, others[1]
        );
        // The neighbors are all in one place, and BIRD 3.4.1 ends with a route that has a label
        // and leads to an address of its own.
        channels.push_str(" evpn { import filter some; export all; next hop self ebgp; };");
        commands.extend([
            "show route table ev all",
            "show route table ev where net.evpn_type = NET_EVPN_IMET",
            "show route evpn imet 65000:1 100 192.0.2.99",
            "show static se",
            "show route count table all",
        ]);
        filter.push_str(
            " if net.type = NET_EVPN && net.evpn_type = NET_EVPN_MAC && net.evpn_tag = 9 \
             then reject;",
        );
    }
    let tables = if has_evpn { "evpn table ev;" } else { "" };
    let text = file(&lab, &others);
    let peer = "template bgp PEER {";
    assert!(text.contains(peer));
    let own = format!(
        "flow4 table f4; flow6 table f6; {tables}\n{own}filter some {{ {filter} accept; }}\n\
         {peer} {channels}"
    );
    let config = lab.dir.join("bird.conf");
    fs::write(&config, text.replace(peer, &own)).unwrap();
    let all = format!("{FLOWS}\n{EVPN}");
    let more = if has_evpn {
        More {
            routes: &all,
            channels: "flow4 { import all; export where source = RTS_STATIC; };
                flow6 { import all; export where source = RTS_STATIC; };
                evpn { import all; export where source = RTS_STATIC; };",
        }
    } else {
        More {
            routes: FLOWS,
            channels: "flow4 { import all; export where source = RTS_STATIC; };
                flow6 { import all; export where source = RTS_STATIC; };",
        }
    };
    does_the_same(&lab, &others, &config, &commands, more);
}

/// BIRD and bgpfcd with `config`: what the kernel and the neighbors have of each, and what each
/// says to `commands`, is the same.
fn does_the_same(
    lab: &Lab,
    others: &[String; 3],
    config: &Path,
    commands: &[&'static str],
    more: More<'_>,
) {
    // By this name it takes BIRD's arguments.
    let ours: PathBuf = lab.dir.join("bird");
    symlink(bgpfcd_path(), &ours).unwrap();
    let checked = Command::new(&ours)
        .arg("-p")
        .arg("-c")
        .arg(config)
        .output()
        .unwrap();
    assert!(checked.status.success(), "{checked:?}");
    assert!(
        checked.stdout.is_empty() && checked.stderr.is_empty(),
        "{checked:?}"
    );
    let _neighbors = neighbors(lab, others, more);
    let theirs = run(lab, Path::new("bird"), config, commands);
    let ours = run(lab, &ours, config, commands);
    assert!(theirs.kernel.len() > 7, "{theirs:?}");
    assert!(theirs.sent.iter().any(|s| s.len() > 3), "{theirs:?}");
    assert_eq!(theirs.kernel, ours.kernel);
    for (n, (a, b)) in theirs.sent.iter().zip(&ours.sent).enumerate() {
        assert_eq!(a, b, "sent to {n}");
    }
    let is_old = (theirs.said.iter()).any(|(_, a)| a.iter().any(|r| r.contains("\tBGP.")));
    for ((command, a), (_, b)) in theirs.said.iter().zip(&ours.said) {
        let b = if is_old { &as_before(b) } else { b };
        assert_eq!(a, b, "{command}");
    }
}

/// `krt_metric` counts with `metric 0`. The kernel tells routes apart by their metrics, so that
/// none of before may be left when one gets another.
#[test]
#[ignore = "needs root and iproute2"]
fn a_route_may_have_a_metric_of_its_own() {
    let lab = Lab::new("km", 213);
    let config = lab.dir.join("bird.conf");
    let write = |filter: &str| {
        let text = format!(
            "router id {0};\nprotocol device {{ }}\nprotocol static {{ ipv4;\n\
             route 10.200.1.0/24 via {1};\n\
             route 10.200.2.0/24 via {1} {{ krt_metric = 55; }};\n}}\n\
             protocol kernel {{ metric 0; ipv4 {{ export filter {{ {filter} accept; }}; }}; }}\n",
            lab.a_addr, lab.b_addr
        );
        fs::write(&config, text).unwrap();
    };
    write("if net = 10.200.1.0/24 then krt_metric = 100;");
    let ours: PathBuf = lab.dir.join("bird");
    symlink(bgpfcd_path(), &ours).unwrap();
    let socket = lab.dir.join("run.ctl");
    let mut cmd = lab.exec(&lab.a, ours.to_str().unwrap());
    cmd.arg("-f").arg("-c").arg(&config).arg("-s").arg(&socket);
    let mut daemon = Daemon::start(cmd, lab.dir.join("run.log"));
    let metrics = || -> Vec<(String, String)> {
        let text = Daemon::ip_in(&lab, &lab.a, &["route", "show"]);
        let ours = text.lines().filter(|l| l.starts_with("10.200."));
        let metric = |l: &str| {
            let after = l.split("metric ").nth(1).unwrap_or("0");
            after.split(' ').next().unwrap_or_default().to_owned()
        };
        ours.map(|l| (l[..12].to_owned(), metric(l))).collect()
    };
    let has = |first: &str| {
        let one = |net: &str, metric: &str| (net.to_owned(), metric.to_owned());
        let wanted = [one("10.200.1.0/2", first), one("10.200.2.0/2", "55")];
        wait_for(Duration::from_secs(20), || metrics() == wanted)
    };
    assert!(has("100"), "{:?}\n{}", metrics(), daemon.log_text());
    for (filter, metric) in [
        ("if net = 10.200.1.0/24 then krt_metric = 7;", "7"),
        ("", "0"),
    ] {
        write(filter);
        let said = birdc(&socket, "configure");
        assert!(said.iter().any(|l| l.contains("Reconfigured")), "{said:?}");
        assert!(has(metric), "{:?}\n{}", metrics(), daemon.log_text());
    }
    assert!(daemon.terminate(Duration::from_secs(20)), "it goes on");
    assert_eq!(metrics(), []);
}
