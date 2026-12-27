//! Other routers that speak an IGP, for the tests of `bgpfc-igpd`: BIRD, and the daemons of
//! FRR, each with nothing but the lines that a test gives it.

use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::{Daemon, Lab, wait_for};

/// Run a shell command in namespace `ns`; what it says.
///
/// # Panics
/// If there is no `sh`.
#[must_use]
pub fn sh(lab: &Lab, ns: &str, command: &str) -> String {
    let out = lab
        .exec(ns, "sh")
        .args(["-c", command])
        .output()
        .expect("sh");
    let said = [out.stdout, out.stderr].concat();
    String::from_utf8_lossy(&said).into_owned()
}

/// BIRD with nothing but `config`.
pub struct Bird {
    _daemon: Daemon,
    socket: PathBuf,
}

impl Bird {
    /// Start it in `ns`.
    ///
    /// # Panics
    /// If it cannot be spawned.
    #[must_use]
    pub fn start(lab: &Lab, ns: &str, config: &str) -> Bird {
        let path = |end: &str| lab.dir.join(format!("bird-{ns}.{end}"));
        fs::write(path("conf"), config).expect("bird config");
        let mut cmd = lab.exec(ns, "bird");
        cmd.args(["-f", "-c", path("conf").to_str().expect("path")]);
        cmd.args(["-s", path("ctl").to_str().expect("path")]);
        cmd.args(["-P", path("pid").to_str().expect("path")]);
        Bird {
            _daemon: Daemon::start(cmd, path("log")),
            socket: path("ctl"),
        }
    }

    /// What `birdc show` says.
    ///
    /// # Panics
    /// If there is no `birdc`.
    #[must_use]
    pub fn show(&self, words: &str) -> String {
        let mut cmd = Command::new("birdc");
        cmd.arg("-s").arg(&self.socket).arg("show");
        let out = cmd.args(words.split_whitespace()).output().expect("birdc");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

/// `zebra` and FRR's `ospfd` or `ospf6d`, each with its lines of `config`.
pub struct Frr {
    daemons: Vec<(String, Daemon)>,
    dir: PathBuf,
    ns: String,
}

/// Start the daemon `name` of FRR in `ns`, with its files in `dir`.
fn spawn(lab: &Lab, ns: &str, dir: &Path, name: &str) -> Daemon {
    let path = |file: String| dir.join(file).to_str().expect("path").to_owned();
    let mut cmd = lab.exec(ns, &format!("/usr/lib/frr/{name}"));
    cmd.args(["-z", &path("zserv.api".to_owned())]);
    cmd.args(["-f", &path(format!("{name}.conf"))]);
    cmd.args(["-i", &path(format!("{name}.pid"))]);
    cmd.args(["--vty_socket", dir.to_str().expect("path"), "-P", "0"]);
    let log = lab.dir.join(format!("frr-{ns}-{name}.log"));
    let daemon = Daemon::start(cmd, log);
    let vty = dir.join(format!("{name}.vty"));
    let up = wait_for(Duration::from_mins(3), || vty.exists());
    assert!(up, "{name}: {}", daemon.log_text());
    daemon
}

/// Tell the daemon `name` what is in its file again.
fn configure(lab: &Lab, ns: &str, dir: &Path, name: &str) {
    let at = dir.to_str().expect("path");
    let again = format!("vtysh --vty_socket {at} -d {name} -f {at}/{name}.conf");
    let _ = sh(lab, ns, &again);
}

impl Frr {
    /// Start them in `ns`, each with its lines.
    ///
    /// # Panics
    /// If one does not come up.
    #[must_use]
    pub fn start(lab: &Lab, ns: &str, config: &[(&str, &str)]) -> Frr {
        let dir = lab.dir.join(format!("frr-{ns}"));
        // The sockets of ones that were here before say nothing of these.
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("frr dir");
        for (name, lines) in config {
            let text = format!("hostname frr\nlog stdout\n{lines}\n");
            fs::write(dir.join(format!("{name}.conf")), text).expect("frr config");
        }
        let _ = Command::new("chown")
            .args(["-R", "frr:frr", dir.to_str().expect("path")])
            .status();
        let all = config.iter();
        let daemons = all.map(|(name, _)| ((*name).to_owned(), spawn(lab, ns, &dir, name)));
        let daemons = daemons.collect();
        // A daemon that reads what is said of an interface before zebra has told it of
        // that one forgets some of it, so it is told again.
        std::thread::sleep(Duration::from_secs(1));
        for (name, _) in config {
            configure(lab, ns, &dir, name);
        }
        Frr {
            daemons,
            dir: dir.clone(),
            ns: ns.to_owned(),
        }
    }

    /// Kill `daemon`, and start it again after `pause`.
    ///
    /// # Panics
    /// If there is none, or it does not come up.
    pub fn kill_and_start(&mut self, lab: &Lab, daemon: &str, pause: Duration) {
        let its = self.daemons.iter_mut().find(|(name, _)| name == daemon);
        let (_, its) = its.expect("a daemon");
        its.kill();
        std::thread::sleep(pause);
        let _ = fs::remove_file(self.dir.join(format!("{daemon}.vty")));
        *its = spawn(lab, &self.ns, &self.dir, daemon);
        std::thread::sleep(Duration::from_secs(1));
        configure(lab, &self.ns, &self.dir, daemon);
    }

    /// What `command` says of `daemon`.
    ///
    /// # Panics
    /// If the path is not of text.
    #[must_use]
    pub fn vtysh(&self, lab: &Lab, daemon: &str, command: &str) -> String {
        let dir = self.dir.to_str().expect("path");
        let words = format!("vtysh --vty_socket {dir} -d {daemon} -c '{command}'");
        sh(lab, &self.ns, &words)
    }
}

/// What was found under each name, in order.
pub type Found = Vec<(String, Vec<String>)>;

/// Where what we did is not what BIRD did, with both; empty if nowhere.
#[must_use]
pub fn differences(theirs: &Found, own: &Found) -> String {
    let mut all = String::new();
    // What was done stands before what was found after it.
    let mut last = "the start";
    for ((what, a), (_, b)) in theirs.iter().zip(own) {
        if a != b {
            let (a, b) = (a.join("\n"), b.join("\n"));
            let _ = write!(
                all,
                "=== {what}, after {last}\n--- BIRD\n{a}\n--- we\n{b}\n"
            );
        }
        let is_found = ["show", "the kernel", "the routes", "sent on"];
        if !is_found.iter().any(|w| what.starts_with(w)) {
            last = what;
        }
    }
    all
}

/// The IP packets that A sends on `dev`, which is an Ethernet, and `filter` of `tcpdump` takes,
/// while `what` is done and for `seconds` after it.
///
/// # Panics
/// If `tcpdump` does not run.
#[must_use]
pub fn sent(lab: &Lab, dev: &str, filter: &str, seconds: u64, what: impl FnOnce()) -> Vec<Vec<u8>> {
    let file = lab.dir.join("sent.pcap");
    let mut cmd = lab.exec(&lab.a, "tcpdump");
    cmd.args(["-i", dev, "-Q", "out", "-Z", "root", "--immediate-mode"]);
    cmd.args(["-U", "-w", file.to_str().expect("path"), filter]);
    let mut capture = Daemon::start(cmd, lab.dir.join("tcpdump.log"));
    let is_there = || capture.log_text().contains("listening on");
    let is_there = wait_for(Duration::from_mins(3), is_there);
    assert!(is_there, "{}", capture.log_text());
    what();
    std::thread::sleep(Duration::from_secs(seconds));
    assert!(capture.terminate(Duration::from_mins(1)), "tcpdump goes on");
    let octets = fs::read(&file).expect("what tcpdump wrote");
    let mut found = Vec::new();
    // The file header, then for each packet the times and lengths, and an Ethernet header.
    let mut rest = octets.get(24..).unwrap_or_default();
    while let Some((head, more)) = rest.split_first_chunk::<16>() {
        let len = u32::from_le_bytes([head[8], head[9], head[10], head[11]]);
        let (packet, after) = more.split_at(usize::try_from(len).expect("a packet"));
        rest = after;
        found.push(packet[14..].to_vec());
    }
    found
}

/// What `birdc` says at `socket`, but for its greeting, the times, BIRD's own numbers, and the
/// order of the routes.
///
/// # Panics
/// If there is no `birdc`.
#[must_use]
pub fn birdc(socket: &Path, command: &str) -> Vec<String> {
    let mut cmd = Command::new("birdc");
    let out = cmd.arg("-s").arg(socket).args(command.split(' ')).output();
    let text = String::from_utf8_lossy(&out.expect("birdc").stdout).into_owned();
    let is_time = |w: &&str| {
        w.len() == 12 && w.matches(':').count() == 2 || w.contains('.') && w.parse::<f32>().is_ok()
    };
    let mut blocks: Vec<String> = Vec::new();
    for line in text.lines().skip(1) {
        // What is not counted here, and BIRD's own numbers.
        if line.contains("Internal route handling")
            || line.contains(" updates: ")
            || line.contains(" withdraws: ")
        {
            continue;
        }
        let words = line.split([' ', ']', '\t']).filter(is_time);
        let mut line = words.fold(line.trim_end().to_owned(), |l, w| l.replace(w, "TIME"));
        // How many spaces are before a time goes by its length.
        while line.contains("  TIME") {
            line = line.replace("  TIME", " TIME");
        }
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

/// A route of the kernel in `ns`, without what it says of the interface.
#[must_use]
pub fn kernel_route(lab: &Lab, ns: &str, prefix: &str) -> String {
    let family = if prefix.contains(':') { "-6" } else { "-4" };
    sh(lab, ns, &format!("ip {family} route show {prefix}"))
}

/// Whether a TCP connection from `ns` to `addr` reaches a host: it is refused, as nobody
/// listens, and not lost.
#[must_use]
pub fn reaches(lab: &Lab, ns: &str, addr: &str, from: &str) -> bool {
    let words =
        format!("ip route get {addr} from {from} && timeout 3 bash -c '</dev/tcp/{addr}/9'");
    sh(lab, ns, &words).contains("refused")
}

/// A lab with A in the middle, which forwards, and loopback addresses 192.0.2.1 to .3.
///
/// # Panics
/// If it cannot be made.
#[must_use]
pub fn middle(tag: &str, subnet: u8) -> (Lab, String) {
    let mut lab = Lab::new(tag, subnet);
    let c = lab.add_c();
    for (n, ns) in [(1, &lab.a), (2, &lab.b), (3, &c)] {
        let done = sh(&lab, ns, &format!("ip addr add 192.0.2.{n}/32 dev lo"));
        assert_eq!(done, "");
    }
    let _ = sh(&lab, &lab.a, "echo 1 > /proc/sys/net/ipv4/ip_forward");
    (lab, c)
}
