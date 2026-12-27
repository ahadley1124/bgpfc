//! `protocol rip`: read, and made into what `bgpfc-igpd` runs ([`crate::igp::Rip`]).

use std::net::IpAddr;
use std::time::Duration;

use bgpfc_filter::At;
use bgpfc_filter::parse::Read;
use bgpfc_rip::config::Checks;
use bgpfc_rip::{Auth, Horizon, Kind, Talk};
use bgpfc_wire::types::AddressFamily;

use super::Interface;
use super::lower::Lower;
use super::password::Password;
use super::read::{Channel, Protocol, Reader};
use crate::igp::{self, Room};

/// How many next hops a route has with `ecmp` and no limit.
const PATHS: u8 = 16;

/// `rip`.
#[derive(Clone, Debug)]
pub(super) struct Rip {
    kind: Kind,
    infinity: u8,
    paths: u8,
    interfaces: Vec<Port>,
}

/// `authentication`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Authentication {
    #[default]
    None,
    Plaintext,
    Cryptographic,
}

/// `interface`.
#[derive(Clone, Debug)]
struct Port {
    at: At,
    /// What it is without its passwords.
    run: igp::RipInterface,
    authentication: Authentication,
    passwords: Vec<Password>,
}

impl Rip {
    pub(super) fn new(is_ng: bool) -> Rip {
        Rip {
            kind: if is_ng { Kind::Ng } else { Kind::Rip },
            infinity: 16,
            paths: PATHS,
            interfaces: Vec::new(),
        }
    }

    /// Which routes these are.
    pub(super) fn family(&self) -> AddressFamily {
        match self.kind {
            Kind::Rip => AddressFamily::IPV4_UNICAST,
            Kind::Ng => AddressFamily::IPV6_UNICAST,
        }
    }
}

impl igp::RipInterface {
    /// One with nothing said of it, of `kind`.
    fn usual(kind: Kind, among: Vec<Interface>) -> igp::RipInterface {
        let is_v4 = kind == Kind::Rip;
        // RFC 2453 §3.6: "The maximum datagram size is 512 octets", which has 28 before it.
        let room = if is_v4 { Room::Octets(532) } else { Room::Mtu };
        igp::RipInterface {
            among,
            metric: 1,
            weight: 1,
            talk: Talk::Both,
            horizon: Horizon::Poison,
            mode: None,
            address: None,
            port: kind.port(),
            version: if is_v4 { 2 } else { 1 },
            demand: false,
            checks: Checks {
                version: false,
                zeros: true,
                // RFC 2080 §2.4.2.
                ttl: !is_v4,
            },
            ttl: if is_v4 { 1 } else { 255 },
            times: bgpfc_rip::Times::default(),
            // CS6, and what the kernel has for control.
            tos: 0xc0,
            priority: 7,
            receives: room,
            sends: room,
            needs_link: true,
            bfd: false,
            auth: Auth::None,
        }
    }
}

impl Reader<'_, '_> {
    pub(super) fn rip_option(&mut self, r: &mut Rip, channels: &mut Vec<Channel>) -> Read<()> {
        if self.phrase("ecmp")? {
            let on = self.switch()?;
            let mut most = PATHS;
            if self.phrase("limit")? {
                most = u8::try_from(self.bounded(0, 255)?).unwrap_or(u8::MAX);
            }
            r.paths = if on { most.max(1) } else { 0 };
        } else if self.phrase("infinity")? {
            r.infinity = u8::try_from(self.bounded(1, 255)?).unwrap_or(u8::MAX);
        } else if self.phrase("interface")? {
            let port = self.rip_port(r.kind)?;
            r.interfaces.push(port);
        } else {
            let known = channels.len();
            if !self.channel(channels)? {
                return Err(self.p.words.unexpected("an option of a RIP protocol")?);
            }
            let wants = if r.kind == Kind::Ng { "ipv6" } else { "ipv4" };
            let is = |c: &Channel| c.name == wants;
            if !channels.iter().all(is) || channels.len() > 1 && channels.len() > known {
                return Err(self.p.wrong("Different channel type"));
            }
        }
        Ok(())
    }

    fn rip_port(&mut self, kind: Kind) -> Read<Port> {
        let at = self.p.words.last().clone();
        let among = self.interfaces()?;
        if among.iter().any(|i| i.mask.is_none() || i.prefix.is_some()) {
            return Err(self.p.wrong("Interface name/mask expected, not IP prefix"));
        }
        let mut port = Port {
            at,
            run: igp::RipInterface::usual(kind, among),
            authentication: Authentication::None,
            passwords: Vec::new(),
        };
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.p.words.sign(";")? {
                    continue;
                }
                let is_known = self.rip_port_option(kind, &mut port.run)?
                    || self.rip_packet_option(&mut port.run)?
                    || self.rip_secret_option(kind, &mut port)?;
                if !is_known {
                    return Err(self.p.words.unexpected("an option of an interface")?);
                }
                self.p.words.expect(";")?;
            }
        }
        let is_cryptographic = port.authentication == Authentication::Cryptographic;
        if port.passwords.iter().any(|p| p.how.is_some()) && !is_cryptographic {
            let text = "Password algorithm option requires cryptographic authentication";
            return Err(self.p.wrong(text));
        }
        Ok(port)
    }

    /// The options that say what RIP does.
    fn rip_port_option(&mut self, kind: Kind, i: &mut igp::RipInterface) -> Read<bool> {
        let is_ng = kind == Kind::Ng;
        if self.phrase("metric")? {
            let n = self.ranged("Metric", 1, 255)?;
            i.metric = u8::try_from(n).unwrap_or(u8::MAX);
        } else if self.phrase("mode multicast")? {
            i.mode = Some(igp::RipMode::Multicast);
        } else if self.phrase("mode broadcast")? {
            i.mode = Some(igp::RipMode::Broadcast);
            if is_ng {
                return Err(self.p.wrong("Broadcast not supported in RIPng"));
            }
        } else if self.phrase("passive")? {
            i.talk = if self.switch()? {
                Talk::Listens
            } else {
                Talk::Both
            };
        } else if self.phrase("address")? {
            let a = self.address()?;
            if a.is_ipv4() == is_ng {
                return Err(self.p.wrong("IP address version mismatch"));
            }
            i.address = Some(a);
        } else if self.phrase("version only")? {
            i.checks.version = self.switch()?;
        } else if self.phrase("version")? {
            let n = self.p.number()?;
            if is_ng {
                return Err(self.p.wrong("Version not supported in RIPng"));
            }
            let version = u8::try_from(n).ok().filter(|n| matches!(n, 1 | 2));
            i.version = version.ok_or_else(|| self.p.wrong("Unsupported version"))?;
        } else if self.phrase("split horizon")? {
            let on = self.switch()?;
            i.horizon = match (on, i.horizon) {
                (false, _) => Horizon::Open,
                (true, Horizon::Open) => Horizon::Poison,
                (true, other) => other,
            };
        } else if self.phrase("poison reverse")? {
            let on = self.switch()?;
            i.horizon = match (on, i.horizon) {
                (_, Horizon::Open) => Horizon::Open,
                (true, _) => Horizon::Poison,
                (false, _) => Horizon::Split,
            };
        } else if self.phrase("check zero")? {
            i.checks.zeros = self.switch()?;
        } else if self.phrase("demand circuit")? {
            i.demand = self.switch()?;
        } else if self.phrase("update time")? {
            i.times.update = self.seconds("Update time")?;
        } else if self.phrase("timeout time")? {
            i.times.timeout = self.seconds("Timeout time")?;
        } else if self.phrase("garbage time")? {
            i.times.garbage = self.seconds("Garbage time")?;
        } else if self.phrase("retransmit time")? {
            i.times.retransmit = self.time()?;
            if i.times.retransmit.is_zero() {
                return Err(self.p.wrong("Retransmit time must be positive"));
            }
        } else if self.phrase("ecmp weight")? {
            let n = self.ranged("ECMP weight", 1, 256)?;
            i.weight = u16::try_from(n).unwrap_or(1);
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// So many seconds, one at least.
    fn seconds(&mut self, what: &str) -> Read<Duration> {
        match self.p.number()? {
            0 => Err(self.p.wrong(format!("{what} must be positive"))),
            n => Ok(Duration::from_secs(n.into())),
        }
    }

    /// The options that say how packets come and go.
    fn rip_packet_option(&mut self, i: &mut igp::RipInterface) -> Read<bool> {
        if self.phrase("port")? {
            let port = u16::try_from(self.p.number()?).ok().filter(|p| *p > 0);
            i.port = port.ok_or_else(|| self.p.wrong("Invalid port number"))?;
        } else if self.phrase("rx buffer")? {
            let n = self.ranged("RX length", 256, 65_535)?;
            i.receives = Room::Octets(u16::try_from(n).unwrap_or(u16::MAX));
        } else if self.phrase("tx length")? {
            let n = self.ranged("TX length", 256, 65_535)?;
            i.sends = Room::Octets(u16::try_from(n).unwrap_or(u16::MAX));
        } else if self.phrase("tx class")? {
            let n = self.ranged("TX class", 0, 255)?;
            i.tos = u8::try_from(n & 0xfc).unwrap_or(0);
        } else if self.phrase("tx dscp")? {
            let n = self.ranged("TX DSCP", 0, 63)?;
            i.tos = u8::try_from(n << 2).unwrap_or(0);
        } else if self.phrase("tx priority")? {
            i.priority = self.p.number()?;
        } else if self.phrase("ttl security tx only")? {
            (i.ttl, i.checks.ttl) = (255, false);
        } else if self.phrase("ttl security")? {
            let on = self.switch()?;
            (i.ttl, i.checks.ttl) = (if on { 255 } else { 1 }, on);
        } else if self.phrase("check link")? {
            i.needs_link = self.switch()?;
        } else if self.phrase("bfd")? {
            i.bfd = self.switch()?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn rip_secret_option(&mut self, kind: Kind, port: &mut Port) -> Read<bool> {
        if self.phrase("authentication")? {
            let kinds = [
                ("none", Authentication::None),
                ("plaintext", Authentication::Plaintext),
                ("cryptographic", Authentication::Cryptographic),
                ("md5", Authentication::Cryptographic),
            ];
            let Some(found) = self.one_of(&kinds)? else {
                let text = "NONE or PLAINTEXT or CRYPTOGRAPHIC or MD5";
                return Err(self.p.words.unexpected(text)?);
            };
            port.authentication = found;
            if found == Authentication::None {
                return Ok(true);
            }
        } else if !self.passwords(&mut port.passwords)? {
            return Ok(false);
        }
        if kind == Kind::Ng {
            return Err(self.p.wrong("Authentication not supported in RIPng"));
        }
        Ok(true)
    }
}

impl Lower<'_> {
    /// What `bgpfc-igpd` runs for the RIP protocol `p`.
    pub(super) fn rip(&mut self, p: &Protocol, r: &Rip) -> igp::Rip {
        if p.vrf.is_some() {
            self.wrong(&p.at, "bgpfc has RIP in the default VRF alone");
        }
        igp::Rip {
            pos: (self.pos)(&p.at),
            name: Some(p.name.to_string()),
            kind: r.kind,
            infinity: r.infinity,
            max_paths: r.paths,
            interfaces: r.interfaces.iter().map(|i| self.rip_interface(i)).collect(),
        }
    }

    fn rip_interface(&mut self, i: &Port) -> igp::RipInterface {
        let mut run = i.run.clone();
        if (i.authentication == Authentication::None) != i.passwords.is_empty() {
            let text = "Authentication and password options should be used together";
            if i.passwords.is_empty() {
                self.wrong(&i.at, text);
            } else {
                self.warn(&i.at, text);
            }
        }
        let is_multicast = |a: IpAddr| a.is_multicast();
        // The group is joined where packets go to one.
        if run.mode == Some(igp::RipMode::Multicast)
            && run.address.is_some_and(|a| !is_multicast(a))
        {
            let text = "`address` is no group, which `mode multicast` needs";
            self.wrong(&i.at, text);
        }
        if run.demand && run.horizon != Horizon::Poison {
            // RFC 2091 §3.3.
            let text = "a demand circuit has split horizon with poisoned reverse always";
            self.warn(&i.at, text);
        }
        let secrets = i.passwords.iter().map(Password::for_rip).collect();
        run.auth = match i.authentication {
            Authentication::None => Auth::None,
            Authentication::Plaintext => Auth::Password(secrets),
            Authentication::Cryptographic => Auth::Digest(secrets),
        };
        run
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Result<crate::ast::Config, String> {
        let text = format!("router id 192.0.2.1; {text}");
        crate::parse_str("t.conf", &text).map_err(|e| e.to_string())
    }

    fn port(options: &str) -> Result<igp::RipInterface, String> {
        let text = format!("protocol rip r {{ ipv4; interface \"a\" {{ {options} }}; }}");
        let mut all = read(&text)?.bird.unwrap().rip;
        Ok(all.remove(0).run.interfaces.remove(0))
    }

    #[test]
    fn what_bird_refuses_is_refused() {
        for (text, why) in [
            (
                "protocol rip { ipv6; interface \"a\"; }",
                "Different channel",
            ),
            ("protocol rip ng { ipv4; }", "Different channel"),
            ("protocol rip { interface 10.0.0.0/8; }", "not IP prefix"),
            ("protocol rip { infinity 256; }", "out of range"),
            ("protocol rip { area 0 { }; }", "unexpected"),
            ("protocol rip { vrf \"x\"; }", "default VRF"),
            (
                "protocol rip ng { interface \"a\" { mode broadcast; }; }",
                "Broadcast",
            ),
            (
                "protocol rip ng { interface \"a\" { version 2; }; }",
                "Version",
            ),
            (
                "protocol rip ng { interface \"a\" { password \"x\"; }; }",
                "Authentication",
            ),
            (
                "protocol rip ng { interface \"a\" { address 10.0.0.1; }; }",
                "version mismatch",
            ),
            (
                "ipv4 table u; protocol pipe { table master4; peer table u; import all; } \
                 protocol rip { ipv4 { table u; }; }",
                "RIP in the main table alone",
            ),
        ] {
            let e = read(text).expect_err(text);
            assert!(e.contains(why), "{text}: {e}");
        }
        for (options, why) in [
            ("metric 0;", "range 1-255"),
            ("version 3;", "Unsupported version"),
            ("port 65536;", "port"),
            ("update time 0;", "positive"),
            ("retransmit time 0 ms;", "positive"),
            ("ecmp weight 257;", "range 1-256"),
            ("rx buffer 255;", "range 256-65535"),
            ("tx dscp 64;", "range 0-63"),
            ("password \"x\" { algorithm hmac sha1; };", "cryptographic"),
            ("authentication plaintext;", "used together"),
            ("password \"x\" { id 256; };", "range 0-255"),
            ("password \"x\" { from \"now\"; };", "date/time"),
            (
                "authentication cryptographic; password \"0123456789abcdef0123456789abcdef0\" \
                 { algorithm blake2s128; };",
                "exceeds maximum length of 32 B for Blake2s-128",
            ),
            ("mode multicast; address 10.0.0.1;", "no group"),
            ("nonsense;", "unexpected"),
        ] {
            let e = port(options).expect_err(options);
            assert!(e.contains(why), "{options}: {e}");
        }
    }

    #[test]
    fn passwords_with_blake2() {
        let text = "authentication cryptographic; password \"x\" { algorithm blake2b512; };";
        let bgpfc_rip::Auth::Digest(all) = port(text).unwrap().auth else {
            panic!("{text}");
        };
        assert_eq!(
            all[0].how,
            bgpfc_rip::How::Code(bgpfc_crypto::Mac::Blake2b512)
        );
    }

    #[test]
    fn horizons_are_two_switches() {
        for (options, horizon) in [
            ("", Horizon::Poison),
            ("split horizon;", Horizon::Poison),
            ("split horizon no;", Horizon::Open),
            ("split horizon no; poison reverse yes;", Horizon::Open),
            ("poison reverse no;", Horizon::Split),
            ("poison reverse no; split horizon yes;", Horizon::Split),
        ] {
            assert_eq!(port(options).unwrap().horizon, horizon, "{options}");
        }
    }
}
