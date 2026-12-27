//! `protocol radv`: read, and made into what `bgpfc-igpd` runs ([`crate::igp::Radv`]).

use bgpfc_filter::parse::Read;
use bgpfc_filter::{At, Net, Value};
use bgpfc_radv::config::Settings;
use bgpfc_radv::{Domain, Interval, Lifetime, Options, Preference, PrefixInfo};
use bgpfc_wire::prefix::Prefix;

use super::Interface;
use super::lower::Lower;
use super::read::{Channel, Protocol, Reader};
use crate::igp;

/// `radv`.
#[derive(Clone, Debug, Default)]
pub(super) struct Radv {
    /// `trigger`.
    trigger: Option<Prefix>,
    /// `propagate routes`.
    propagates: bool,
    common: bgpfc_radv::Config,
    interfaces: Vec<Port>,
}

/// `interface`: what is not said of it follows from the rest.
#[derive(Clone, Debug)]
struct Port {
    among: Vec<Interface>,
    settings: Settings,
}

/// What is said, before what follows from it.
#[derive(Clone, Debug, Default)]
struct Said {
    least: Option<u32>,
    lifetime: Option<u32>,
    route_lifetime: Option<u32>,
    prefix_linger: Option<u32>,
    route_linger: Option<u32>,
}

impl Reader<'_, '_> {
    pub(super) fn radv_option(&mut self, r: &mut Radv, channels: &mut Vec<Channel>) -> Read<()> {
        if self.radv_said(&mut r.common.prefixes, &mut r.common.options)? {
            return Ok(());
        }
        if self.phrase("interface")? {
            let port = self.radv_port()?;
            r.interfaces.push(port);
        } else if self.phrase("trigger")? {
            r.trigger = Some(self.prefix6()?);
        } else if self.phrase("propagate routes")? {
            r.propagates = self.switch()?;
        } else if self.phrase("neighbors")? {
            return Err(self.p.wrong("bgpfc finds no neighbors by router discovery"));
        } else {
            let known = channels.len();
            if !self.channel(channels)? {
                return Err(self.p.words.unexpected("an option of a RAdv protocol")?);
            }
            let is = |c: &Channel| c.name == "ipv6";
            if !channels.iter().all(is) || channels.len() > 1 && channels.len() > known {
                return Err(self.p.wrong("Different channel type"));
            }
        }
        Ok(())
    }

    fn prefix6(&mut self) -> Read<Prefix> {
        match self.p.value()? {
            Value::Net(Net::Ip(p @ Prefix::V6 { .. })) => Ok(p),
            _ => Err(self.p.wrong("IPv6 prefix expected")),
        }
    }

    /// What may stand in the protocol and in an interface alike.
    fn radv_said(&mut self, prefixes: &mut Vec<PrefixInfo>, o: &mut Options) -> Read<bool> {
        if self.phrase("prefix")? {
            let prefix = self.radv_prefix()?;
            prefixes.push(prefix);
        } else if self.phrase("rdnss")? {
            let (servers, holds) =
                self.radv_names("ns", "No nameserver in RDNSS section", |r| {
                    match r.address()? {
                        std::net::IpAddr::V6(a) => Ok(a),
                        std::net::IpAddr::V4(_) => Err(r.p.wrong("IPv6 address expected")),
                    }
                })?;
            o.servers.extend(servers.into_iter().map(|s| (s, holds)));
        } else if self.phrase("dnssl")? {
            let (domains, holds) =
                self.radv_names("domain", "No domain in DNSSL section", |r| {
                    let text = r.p.text()?;
                    Domain::new(&text).ok_or_else(|| r.p.wrong("Invalid domain dame"))
                })?;
            o.domains.extend(domains.into_iter().map(|d| (d, holds)));
        } else if self.phrase("custom option type")? {
            let kind = self.ranged("RA cusom type", 0, 255)?;
            if !self.phrase("value")? {
                return Err(self.p.words.unexpected("VALUE")?);
            }
            let Value::Bytes(octets) = self.p.value()? else {
                return Err(self.p.wrong("Bytestring expected"));
            };
            let kind = u8::try_from(kind).unwrap_or(u8::MAX);
            o.custom.push((kind, octets.to_vec()));
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// One thing, or in braces several, each after `word`, with how long they hold.
    fn radv_names<T>(
        &mut self,
        word: &str,
        none: &str,
        mut one: impl FnMut(&mut Self) -> Read<T>,
    ) -> Read<(Vec<T>, Interval)> {
        let mut holds = Interval::default();
        if !self.p.words.sign("{")? {
            return Ok((vec![one(self)?], holds));
        }
        let mut all = Vec::new();
        while !self.p.words.sign("}")? {
            if self.p.words.sign(";")? {
                continue;
            }
            if self.phrase(word)? {
                all.push(one(self)?);
            } else if self.phrase("lifetime mult")? {
                holds = Interval::Times(self.ranged("Multiplier", 1, 254)?);
            } else if self.phrase("lifetime")? {
                holds = Interval::Seconds(self.p.number()?);
            } else {
                return Err(self
                    .p
                    .words
                    .unexpected("LIFETIME or what the section is of")?);
            }
            self.p.words.expect(";")?;
        }
        if all.is_empty() {
            return Err(self.p.wrong(none));
        }
        Ok((all, holds))
    }

    /// `sensitive`, which says whether what stands before it depends on the trigger.
    fn sensitive(&mut self, l: &mut Lifetime) -> Read<()> {
        if self.phrase("sensitive")? {
            l.while_active = self.switch()?;
        }
        Ok(())
    }

    fn radv_prefix(&mut self) -> Read<PrefixInfo> {
        let mut p = PrefixInfo::usual(self.prefix6()?);
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.p.words.sign(";")? {
                    continue;
                }
                if self.phrase("skip")? {
                    p.skip = self.switch()?;
                } else if self.phrase("onlink")? {
                    p.flags.on_link = self.switch()?;
                } else if self.phrase("autonomous")? {
                    p.flags.autonomous = self.switch()?;
                } else if self.phrase("pd preferred")? {
                    p.flags.delegated = self.switch()?;
                } else if self.phrase("valid lifetime")? {
                    p.valid.seconds = self.p.number()?;
                    self.sensitive(&mut p.valid)?;
                } else if self.phrase("preferred lifetime")? {
                    p.preferred.seconds = self.p.number()?;
                    self.sensitive(&mut p.preferred)?;
                } else {
                    return Err(self.p.words.unexpected("an option of a prefix")?);
                }
                self.p.words.expect(";")?;
            }
        }
        // RFC 4861 §4.6.2: "this value MUST NOT exceed the Valid Lifetime field".
        if p.preferred.seconds > p.valid.seconds {
            let text = "Preferred lifetime must be at most Valid lifetime";
            return Err(self.p.wrong(text));
        }
        if p.valid.while_active && !p.preferred.while_active {
            let text = "Valid lifetime sensitive requires that Preferred lifetime is sensitive too";
            return Err(self.p.wrong(text));
        }
        Ok(p)
    }

    fn radv_port(&mut self) -> Read<Port> {
        let among = self.interfaces()?;
        if among.iter().any(|i| i.mask.is_none() || i.prefix.is_some()) {
            return Err(self.p.wrong("Interface name/mask expected, not IP prefix"));
        }
        let mut s = Settings::default();
        let mut said = Said::default();
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.p.words.sign(";")? {
                    continue;
                }
                let is_known = self.radv_time(&mut s, &mut said)?
                    || self.radv_field(&mut s)?
                    || self.radv_own(&mut s)?
                    || self.radv_said(&mut s.prefixes, &mut s.options)?;
                if !is_known {
                    return Err(self.p.words.unexpected("an option of an interface")?);
                }
                self.p.words.expect(";")?;
            }
        }
        self.radv_follows(&mut s, &said)?;
        Ok(Port { among, settings: s })
    }

    /// What follows from the longest interval, and what has to be so.
    fn radv_follows(&self, s: &mut Settings, said: &Said) -> Read<()> {
        let most = s.interval.1;
        // RFC 4861 §6.2.1: "0.33 * MaxRtrAdvInterval".
        s.interval.0 = said.least.unwrap_or((most / 3).max(3));
        if s.interval.0 > 3 && s.interval.0 > most * 3 / 4 {
            let text = "Min RA interval must be at most 3/4 * Max RA interval";
            return Err(self.p.wrong(text));
        }
        for (what, said, to) in [
            ("Default lifetime", said.lifetime, &mut s.lifetime.seconds),
            (
                "Route lifetime",
                said.route_lifetime,
                &mut s.route_lifetime.seconds,
            ),
            (
                "Prefix linger time",
                said.prefix_linger,
                &mut s.prefix_linger,
            ),
            ("Route linger time", said.route_linger, &mut s.route_linger),
        ] {
            *to = said.unwrap_or(3 * most);
            if *to > 0 && *to < most {
                let text = format!("{what} must be either 0 or at least Max RA interval");
                return Err(self.p.wrong(text));
            }
        }
        Ok(())
    }

    fn radv_time(&mut self, s: &mut Settings, said: &mut Said) -> Read<bool> {
        if self.phrase("min ra interval")? {
            let n = self.p.number()?;
            if n < 3 {
                return Err(self.p.wrong("Min RA interval must be at least 3"));
            }
            said.least = Some(n);
        } else if self.phrase("max ra interval")? {
            s.interval.1 = self.ranged("Max RA interval", 4, 1800)?;
        } else if self.phrase("min delay")? {
            s.delay = self.p.number()?;
            if s.delay == 0 {
                return Err(self.p.wrong("Min delay must be positive"));
            }
        } else if self.phrase("default lifetime")? {
            said.lifetime = Some(self.ranged("Default lifetime", 0, 9000)?);
            self.sensitive(&mut s.lifetime)?;
        } else if self.phrase("route lifetime")? {
            said.route_lifetime = Some(self.p.number()?);
            self.sensitive(&mut s.route_lifetime)?;
        } else if self.phrase("prefix linger time")? {
            said.prefix_linger = Some(self.p.number()?);
        } else if self.phrase("route linger time")? {
            said.route_linger = Some(self.p.number()?);
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn preference(&mut self) -> Read<Preference> {
        let all = [
            ("low", Preference::Low),
            ("medium", Preference::Medium),
            ("high", Preference::High),
        ];
        match self.one_of(&all)? {
            Some(p) => Ok(p),
            None => Err(self.p.words.unexpected("LOW or MEDIUM or HIGH")?),
        }
    }

    fn radv_field(&mut self, s: &mut Settings) -> Read<bool> {
        if self.phrase("solicited ra unicast")? {
            s.unicast = self.switch()?;
        } else if self.phrase("managed")? {
            s.managed = self.switch()?;
        } else if self.phrase("other config")? {
            s.other = self.switch()?;
        } else if self.phrase("link mtu")? {
            s.mtu = self.p.number()?;
        } else if self.phrase("reachable time")? {
            s.reachable = self.ranged("Reachable time", 0, 3_600_000)?;
        } else if self.phrase("retrans timer")? {
            s.retransmit = self.p.number()?;
        } else if self.phrase("current hop limit")? {
            let n = self.ranged("Current hop limit", 0, 255)?;
            s.hop_limit = u8::try_from(n).unwrap_or(u8::MAX);
        } else if self.phrase("default preference")? {
            s.preference = self.preference()?;
        } else if self.phrase("route preference")? {
            s.route_preference = self.preference()?;
        } else if self.phrase("router discovery")? {
            if self.switch()? {
                return Err(self.p.wrong("bgpfc finds no neighbors by router discovery"));
            }
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn radv_own(&mut self, s: &mut Settings) -> Read<bool> {
        if self.phrase("rdnss local")? {
            s.own.servers = self.switch()?;
        } else if self.phrase("dnssl local")? {
            s.own.domains = self.switch()?;
        } else if self.phrase("custom option local")? {
            s.own.custom = self.switch()?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}

impl Lower<'_> {
    /// What `bgpfc-igpd` runs for the `RAdv` protocol `p`.
    pub(super) fn radv(&mut self, p: &Protocol, r: &Radv) -> igp::Radv {
        if p.vrf.is_some() {
            self.wrong(&p.at, "bgpfc has RAdv in the default VRF alone");
        }
        for c in &p.channels {
            self.radv_channel(&c.at, c);
        }
        let interfaces = r.interfaces.iter().map(|i| igp::RadvInterface {
            among: i.among.clone(),
            settings: i.settings.clone(),
        });
        igp::Radv {
            pos: (self.pos)(&p.at),
            name: Some(p.name.to_string()),
            trigger: r.trigger,
            propagates: r.propagates,
            common: r.common.clone(),
            interfaces: interfaces.collect(),
        }
    }

    /// Nothing comes in through the channel: an import filter has nothing to do.
    fn radv_channel(&mut self, at: &At, c: &Channel) {
        if matches!(c.import, Some(super::Through::Filter(_))) {
            self.warn(at, "RAdv has no routes for a table: `import` does nothing");
        }
    }
}

#[cfg(test)]
mod tests {
    fn read(text: &str) -> Result<crate::ast::Config, String> {
        let text = format!("router id 192.0.2.1; {text}");
        crate::parse_str("t.conf", &text).map_err(|e| e.to_string())
    }

    #[test]
    fn what_bird_refuses_is_refused() {
        for (options, why) in [
            ("ipv4;", "Different channel"),
            ("trigger 10.0.0.0/8;", "IPv6 prefix"),
            (
                "prefix 2001:db8::/32 { valid lifetime 5; };",
                "at most Valid",
            ),
            (
                "prefix 2001:db8::/32 { valid lifetime 90000 sensitive; };",
                "is sensitive too",
            ),
            ("rdnss { lifetime 5; };", "No nameserver"),
            ("rdnss 10.0.0.1;", "IPv6 address"),
            ("dnssl { };", "No domain"),
            ("dnssl \"a..b\";", "Invalid domain"),
            (
                "rdnss { ns 2001:db8::1; lifetime mult 255; };",
                "range 1-254",
            ),
            ("custom option type 256 value hex:00;", "range 0-255"),
            ("custom option type 25 value 5;", "Bytestring"),
            ("neighbors;", "router discovery"),
            ("interface \"a\" { router discovery; };", "router discovery"),
            ("interface \"a\" { max ra interval 3; };", "range 4-1800"),
            ("interface \"a\" { min ra interval 2; };", "at least 3"),
            ("interface \"a\" { min ra interval 451; };", "at most 3/4"),
            (
                "interface \"a\" { default lifetime 599; };",
                "Default lifetime",
            ),
            (
                "interface \"a\" { default lifetime 9001; };",
                "range 0-9000",
            ),
            ("interface \"a\" { route lifetime 1; };", "Route lifetime"),
            (
                "interface \"a\" { prefix linger time 1; };",
                "Prefix linger",
            ),
            ("interface \"a\" { min delay 0; };", "positive"),
            (
                "interface \"a\" { default preference 1; };",
                "LOW or MEDIUM",
            ),
            ("interface 2001:db8::/32;", "not IP prefix"),
            ("interface \"a\" { nonsense; };", "unexpected"),
        ] {
            let e = read(&format!("protocol radv {{ {options} }}")).expect_err(options);
            assert!(e.contains(why), "{options}: {e}");
        }
    }
}
