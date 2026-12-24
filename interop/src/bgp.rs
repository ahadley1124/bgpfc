//! UPDATE bodies put together octet by octet (RFC 4271 §4.3), well formed
//! or not, and the `bgp-stub` speaker (`src/bin/bgp-stub.rs`) that sends
//! them.

use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::{Child, Stdio};
use std::time::Duration;

use crate::{Lab, bin_path, wait_for};

/// ORIGIN IGP, as an attribute.
pub const ORIGIN_IGP: [u8; 4] = [0x40, 1, 1, 0];

/// A path attribute with these flags and type code and a one-octet length
/// field.
///
/// # Panics
/// If `value` is longer than 255 octets.
#[must_use]
pub fn attribute(flags: u8, code: u8, value: &[u8]) -> Vec<u8> {
    let mut a = vec![
        flags,
        code,
        u8::try_from(value.len()).expect("a short value"),
    ];
    a.extend_from_slice(value);
    a
}

/// `AS_PATH` with one `AS_SEQUENCE` of four-octet AS numbers, as between
/// NEW speakers (RFC 6793 §4.1).
#[must_use]
pub fn as_path(path: &[u32]) -> Vec<u8> {
    attribute(0x40, 2, &as_sequence(path))
}

/// An `AS_SEQUENCE` of four-octet AS numbers.
///
/// # Panics
/// If it has more than 255 of them.
#[must_use]
pub fn as_sequence(path: &[u32]) -> Vec<u8> {
    let mut segment = vec![2, u8::try_from(path.len()).expect("a short path")];
    segment.extend(path.iter().flat_map(|a| a.to_be_bytes()));
    segment
}

/// `NEXT_HOP`.
#[must_use]
pub fn next_hop(addr: Ipv4Addr) -> Vec<u8> {
    attribute(0x40, 3, &addr.octets())
}

/// An UPDATE body that announces `prefixes`, all of them /24, with the
/// attributes in `attributes`.
///
/// # Panics
/// If the attributes are longer than their length field can say.
#[must_use]
pub fn announce(attributes: &[Vec<u8>], prefixes: &[[u8; 3]]) -> Vec<u8> {
    let attributes = attributes.concat();
    let mut body = vec![0, 0];
    let length = u16::try_from(attributes.len()).expect("attributes that fit");
    body.extend_from_slice(&length.to_be_bytes());
    body.extend_from_slice(&attributes);
    for prefix in prefixes {
        body.push(24);
        body.extend_from_slice(prefix);
    }
    body
}

/// `octets` in hexadecimal.
#[must_use]
pub fn hex(octets: &[u8]) -> String {
    octets.iter().fold(String::new(), |mut s, b| {
        // Writing to a `String` cannot fail.
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Who a `bgp-stub` is.
#[derive(Clone, Copy, Debug)]
pub struct StubOpts {
    /// Its address, which it connects from.
    pub local: Ipv4Addr,
    /// Its BGP Identifier.
    pub router_id: Ipv4Addr,
    /// Its AS.
    pub asn: u32,
    /// An OLD speaker, without four-octet AS numbers (RFC 6793 §3).
    pub old: bool,
}

/// A running `bgp-stub`; killed on drop.
pub struct Stub {
    child: Child,
    log: PathBuf,
}

impl Stub {
    /// Start one in namespace `ns` that connects to `peer`. `name` names
    /// its log, `bgp-stub-<name>.log`.
    ///
    /// # Panics
    /// If it cannot be started.
    #[must_use]
    pub fn start(lab: &Lab, ns: &str, name: &str, peer: Ipv4Addr, opts: StubOpts) -> Stub {
        let log = lab.dir.join(format!("bgp-stub-{name}.log"));
        let mut cmd = lab.exec(ns, bin_path("bgp-stub").to_str().expect("path"));
        cmd.args([opts.local, peer, opts.router_id].map(|a| a.to_string()))
            .arg(opts.asn.to_string())
            .arg(if opts.old { "old" } else { "new" })
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(fs::File::create(&log).expect("log file"));
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("spawning {cmd:?}: {e}"));
        Stub { child, log }
    }

    /// What it logged so far.
    #[must_use]
    pub fn log_text(&self) -> String {
        fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Wait for its session.
    ///
    /// # Panics
    /// If none comes up in 40 seconds.
    pub fn wait_up(&self) {
        let up = wait_for(Duration::from_secs(40), || {
            self.log_text().lines().any(|l| l == "up")
        });
        assert!(up, "no session:\n{}", self.log_text());
    }

    /// Whether the session it had is over.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.log_text().lines().any(|l| l == "closed")
    }

    /// Send an UPDATE with this body.
    ///
    /// # Panics
    /// If the stub is gone.
    pub fn send(&mut self, body: &[u8]) {
        let input = self.child.stdin.as_mut().expect("a piped input");
        writeln!(input, "{}", hex(body)).expect("a running stub");
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
