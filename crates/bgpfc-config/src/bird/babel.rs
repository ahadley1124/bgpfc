//! `protocol babel`: read, and made into what `bgpfc-igpd` runs ([`crate::babel`]).

use std::net::IpAddr;
use std::time::Duration;

use bgpfc_babel::Rtt;
use bgpfc_babel::auth::{Auth, Key};
use bgpfc_babel::config::PORT;
use bgpfc_crypto::{Hash, Mac};
use bgpfc_filter::parse::Read;
use bgpfc_filter::{At, Token};

use super::lower::Lower;
use super::read::{Channel, Protocol, Reader};
use crate::babel::{BabelInterface, LinkType, NextHop};

/// How often there is a Hello, and what a link costs, without words of the file.
const HELLO: Duration = Duration::from_secs(4);
const COST: u16 = 96;
const WIRELESS_COST: u16 = 256;
/// What the longest delay adds to that of a tunnel.
const TUNNEL_COST: u16 = 96;
/// How many of 16 Hellos have to come.
const LIMIT: u8 = 12;
/// What packets have of the interval of Hellos: 16 bits of hundredths of a second.
const LEAST: Duration = Duration::from_millis(10);
const MOST: Duration = Duration::from_millis(655_350);
/// CS6, and the priority of what keeps a network running.
const CLASS: u8 = 0xc0;
const PRIORITY: u32 = 7;

/// `babel`.
#[derive(Clone, Debug, Default)]
pub(super) struct Babel {
    random_router_id: bool,
    interfaces: Vec<BabelInterface>,
    not_here: Vec<(&'static str, At)>,
}

/// An `interface` as far as it is read. What is not said depends on the rest.
struct Port {
    of: BabelInterface,
    rxcost: Option<u16>,
    hello: Option<Duration>,
    update: Option<Duration>,
    rtt_cost: Option<u16>,
    /// `authentication mac`, and whether `permissive`.
    mac: Option<bool>,
    keys: Vec<Key>,
}

/// The algorithms, with what a wrong one is called.
const ALGORITHMS: [(&str, Option<Mac>, &str); 14] = [
    ("keyed md5", None, ""),
    ("keyed sha1", None, ""),
    ("keyed sha256", None, ""),
    ("keyed sha384", None, ""),
    ("keyed sha512", None, ""),
    ("hmac md5", Some(Mac::Hmac(Hash::Md5)), ""),
    ("hmac sha1", Some(Mac::Hmac(Hash::Sha1)), ""),
    ("hmac sha256", Some(Mac::Hmac(Hash::Sha256)), ""),
    ("hmac sha384", Some(Mac::Hmac(Hash::Sha384)), ""),
    ("hmac sha512", Some(Mac::Hmac(Hash::Sha512)), ""),
    ("blake2s128", Some(Mac::Blake2s128), "Blake2s-128"),
    ("blake2s256", Some(Mac::Blake2s256), "Blake2s-256"),
    ("blake2b256", Some(Mac::Blake2b256), "Blake2b-256"),
    ("blake2b512", Some(Mac::Blake2b512), "Blake2b-512"),
];

impl Reader<'_, '_> {
    pub(super) fn babel_option(&mut self, b: &mut Babel, channels: &mut Vec<Channel>) -> Read<()> {
        if self.phrase("interface")? {
            let port = self.babel_port(b)?;
            b.interfaces.push(port);
        } else if self.phrase("randomize router id")? {
            b.random_router_id = self.switch()?;
        } else {
            if !self.channel(channels)? {
                return Err(self.p.words.unexpected("an option of a Babel protocol")?);
            }
            let is = |c: &Channel, name: &str| c.name == name;
            let kinds = ["ipv4", "ipv6", "ipv6 sadr"];
            if !channels.iter().all(|c| kinds.iter().any(|k| is(c, k))) {
                return Err(self.p.wrong("Unsupported channel type"));
            }
            let has = |name| channels.iter().any(|c| is(c, name));
            if has("ipv6") && has("ipv6 sadr") {
                return Err(self.p.wrong("Both ipv6 and ipv6-sadr channels"));
            }
        }
        Ok(())
    }

    fn babel_port(&mut self, b: &mut Babel) -> Read<BabelInterface> {
        let names = self.interfaces()?;
        if names.iter().any(|n| n.mask.is_none() || n.prefix.is_some()) {
            let why = "Interface name/mask expected, not IP prefix";
            return Err(self.p.wrong(why));
        }
        let mut port = Port {
            of: BabelInterface {
                names,
                kind: LinkType::Wired,
                rxcost: 0,
                limit: LIMIT,
                check_link: true,
                hello: HELLO,
                update: HELLO,
                port: PORT,
                tx_length: None,
                class: CLASS,
                priority: PRIORITY,
                next_hop: NextHop::default(),
                extended: true,
                rtt: Rtt {
                    send: true,
                    min: Duration::from_millis(10),
                    max: Duration::from_millis(120),
                    cost: 0,
                    decay: 42,
                },
                auth: None,
            },
            rxcost: None,
            hello: None,
            update: None,
            rtt_cost: None,
            mac: None,
            keys: Vec::new(),
        };
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.p.words.sign(";")? {
                    continue;
                }
                let known = self.babel_port_option(&mut port)?
                    || self.babel_packet_option(&mut port)?
                    || self.babel_secret(b, &mut port)?;
                if !known {
                    return Err(self.p.words.unexpected("an option of an interface")?);
                }
                self.p.words.expect(";")?;
            }
        }
        port.done().map_err(|why| self.p.wrong(why))
    }

    /// A number of 16 bits that is wrong, as `why` says, outside of a range.
    fn short(&mut self, least: u32, most: u32, why: &str) -> Read<u16> {
        let n = self.p.number()?;
        let n = u16::try_from(n)
            .ok()
            .filter(|_| (least..=most).contains(&n));
        n.ok_or_else(|| self.p.wrong(why))
    }

    fn babel_interval(&mut self, what: &str) -> Read<Option<Duration>> {
        let t = self.time()?;
        if (LEAST..=MOST).contains(&t) {
            return Ok(Some(t));
        }
        let why = format!("{what} interval must be in range 10 ms - 655 s");
        Err(self.p.wrong(why))
    }

    fn babel_port_option(&mut self, port: &mut Port) -> Read<bool> {
        let of = &mut port.of;
        if self.phrase("type")? {
            let kinds = [
                ("wired", LinkType::Wired),
                ("wireless", LinkType::Wireless),
                ("tunnel", LinkType::Tunnel),
            ];
            of.kind = match self.one_of(&kinds)? {
                Some(kind) => kind,
                None => return Err(self.p.words.unexpected("WIRED or WIRELESS or TUNNEL")?),
            };
        } else if self.phrase("rxcost")? {
            port.rxcost = Some(self.short(1, 65_535, "Invalid rxcost")?);
        } else if self.phrase("limit")? {
            let n = self.short(1, 16, "Limit must be in range 1-16")?;
            of.limit = u8::try_from(n).unwrap_or(LIMIT);
        } else if self.phrase("hello interval")? {
            port.hello = self.babel_interval("Hello")?;
        } else if self.phrase("update interval")? {
            port.update = self.babel_interval("Update")?;
        } else if self.phrase("check link")? {
            of.check_link = self.switch()?;
        } else if self.phrase("next hop ipv4")? {
            let IpAddr::V4(a) = self.address()? else {
                return Err(self.p.wrong("Must be an IPv4 address"));
            };
            of.next_hop.ipv4 = Some(a);
        } else if self.phrase("next hop ipv6")? {
            let IpAddr::V6(a) = self.address()? else {
                return Err(self.p.wrong("Must be an IPv6 address"));
            };
            of.next_hop.ipv6 = Some(a);
        } else if self.phrase("next hop prefer")? {
            let kinds = [("native", false), ("ipv6", true)];
            of.next_hop.prefer_ipv6 = match self.one_of(&kinds)? {
                Some(prefers) => prefers,
                None => return Err(self.p.words.unexpected("IPV6 or NATIVE")?),
            };
        } else if self.phrase("extended next hop")? {
            of.extended = self.switch()?;
        } else if self.phrase("rtt min")? {
            of.rtt.min = self.time()?;
        } else if self.phrase("rtt max")? {
            of.rtt.max = self.time()?;
        } else if self.phrase("rtt cost")? {
            port.rtt_cost = Some(self.short(0, 65_534, "RTT cost must be < 65535")?);
        } else if self.phrase("rtt decay")? {
            of.rtt.decay = self.short(1, 256, "RTT decay must be between 1-256")?;
        } else if self.phrase("send timestamps")? {
            of.rtt.send = self.switch()?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// What is about packets and sockets.
    fn babel_packet_option(&mut self, port: &mut Port) -> Read<bool> {
        let of = &mut port.of;
        let length = |what| format!("{what} must be in range 256-65535");
        if self.phrase("port")? {
            of.port = self.short(1, 65_535, "Invalid port number")?;
        } else if self.phrase("rx buffer")? {
            // There is room for the longest.
            self.short(256, 65_535, &length("RX buffer"))?;
        } else if self.phrase("tx length")? {
            of.tx_length = Some(self.short(256, 65_535, &length("TX length"))?);
        } else if self.phrase("tx class")? {
            let n = self.short(0, 255, "TX class must be in range 0-255")?;
            of.class = n.to_be_bytes()[1] & 0xfc;
        } else if self.phrase("tx dscp")? {
            let n = self.short(0, 63, "TX DSCP must be in range 0-63")?;
            of.class = n.to_be_bytes()[1] << 2;
        } else if self.phrase("tx priority")? {
            of.priority = self.p.number()?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn babel_secret(&mut self, b: &mut Babel, port: &mut Port) -> Read<bool> {
        if self.phrase("authentication")? {
            let kinds = [
                ("none", None),
                ("mac permissive", Some(true)),
                ("mac", Some(false)),
            ];
            port.mac = match self.one_of(&kinds)? {
                Some(mac) => mac,
                None => return Err(self.p.words.unexpected("MAC or NONE")?),
            };
        } else if self.phrase("passwords")? {
            self.p.words.expect("{")?;
            while !self.p.words.sign("}")? {
                if !self.phrase("password")? && !self.phrase("key")? {
                    return Err(self.p.words.unexpected("PASSWORD or KEY")?);
                }
                self.babel_password(b, &mut port.keys)?;
                self.p.words.expect(";")?;
            }
        } else if self.phrase("password")? || self.phrase("key")? {
            self.babel_password(b, &mut port.keys)?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn babel_password(&mut self, b: &mut Babel, keys: &mut Vec<Key>) -> Read<()> {
        let at = self.p.words.last().clone();
        let secret = self.secret()?;
        // RFC 8967 §4.1: HMAC-SHA256 is what everybody has.
        let mut algorithm = (Some(Mac::Hmac(Hash::Sha256)), "");
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.phrase("id")? {
                    // Packets of Babel do not say which key it is.
                    self.short(0, 255, "Password ID must be in range 0-255")?;
                } else if self.phrase("algorithm")? {
                    let known = ALGORITHMS.map(|(word, mac, name)| (word, (mac, name)));
                    algorithm = match self.one_of(&known)? {
                        Some(algorithm) => algorithm,
                        None => return Err(self.p.words.unexpected("an algorithm")?),
                    };
                } else {
                    // When it is to be used.
                    b.not_here.push(("password with times", at.clone()));
                    while !matches!(self.p.words.peek()?, Token::Sign(";") | Token::End) {
                        self.p.words.take()?;
                    }
                }
                self.p.words.expect(";")?;
            }
        }
        let (Some(mac), name) = algorithm else {
            return Err(self
                .p
                .wrong("Only HMAC and Blake2 algorithms are supported"));
        };
        if let Some(most) = mac.longest_key().filter(|most| secret.len() > *most) {
            return Err(self.p.wrong(format!(
                "Key length ({} B) exceeds maximum length of {most} B for {name}",
                secret.len()
            )));
        }
        keys.push(Key { mac, secret });
        Ok(())
    }
}

impl Port {
    /// The interface with what the file does not say.
    fn done(self) -> Result<BabelInterface, &'static str> {
        let mut of = self.of;
        let (cost, delay) = match of.kind {
            LinkType::Wired => (COST, 0),
            LinkType::Wireless => (WIRELESS_COST, 0),
            LinkType::Tunnel => (COST, TUNNEL_COST),
        };
        of.rxcost = self.rxcost.unwrap_or(cost);
        // A cost of 0 is as if there were none.
        of.rtt.cost = self.rtt_cost.filter(|c| *c > 0).unwrap_or(delay);
        if of.rtt.cost > 0 && !of.rtt.send {
            return Err("Can't set RTT cost when sending timestamps is disabled");
        }
        if of.rtt.min >= of.rtt.max {
            return Err("Min RTT must be smaller than max RTT");
        }
        of.hello = self.hello.unwrap_or(HELLO);
        of.update = self.update.unwrap_or((of.hello * 4).min(MOST));
        if self.mac.is_some() == self.keys.is_empty() {
            return Err("Authentication and password options should be used together");
        }
        of.auth = self.mac.map(|permissive| Auth {
            keys: self.keys,
            permissive,
        });
        Ok(of)
    }
}

impl Lower<'_> {
    /// What `bgpfc-igpd` runs for the Babel protocol `p`.
    pub(super) fn babel(&mut self, p: &Protocol, b: &Babel) -> crate::babel::Babel {
        for (what, at) in &b.not_here {
            self.wrong(at, format!("bgpfc has no `{what}` for Babel"));
        }
        for c in p.channels.iter().filter(|c| c.name == "ipv6 sadr") {
            let why = "bgpfcd has no tables of routes by the source of packets (`ipv6 sadr`), and \
                       tells the kernel of none";
            self.wrong(&c.at, why);
        }
        if p.vrf.is_some() {
            self.wrong(&p.at, "bgpfc has Babel in no VRF");
        }
        let has = |name: &str| p.channels.iter().any(|c| c.name == name);
        crate::babel::Babel {
            name: p.name.to_string(),
            ipv4: has("ipv4"),
            ipv6: has("ipv6"),
            random_router_id: b.random_router_id,
            interfaces: b.interfaces.clone(),
        }
    }
}
