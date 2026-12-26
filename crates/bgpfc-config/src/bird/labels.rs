//! `mpls domain`, `mpls` channels, and the options of the `l3vpn` protocol.

use std::sync::Arc;

use bgpfc_filter::parse::{Read, Symbol};
use bgpfc_filter::{Type, Value};

use super::read::{Channel, Reader};

/// The first number that is no label (RFC 3032 §2.1: 20 bits).
const LABELS: u32 = 1 << 20;

/// `mpls domain`: labels that protocols share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Domain {
    pub(super) name: Arc<str>,
    /// `label range`: `static` and `dynamic`, which are there anyway, first.
    pub(super) ranges: Vec<Range>,
}

/// Some of the labels of a domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    /// What it is called.
    pub name: Arc<str>,
    /// The first.
    pub start: u32,
    /// How many there are.
    pub length: u32,
}

impl Range {
    /// The first, and the one after the last.
    #[must_use]
    pub fn bounds(&self) -> (u32, u32) {
        (self.start, self.start + self.length)
    }
}

impl Domain {
    /// One with the ranges that every one has.
    fn new(name: Arc<str>) -> Domain {
        let range = |name: &str, start, length| Range {
            name: name.into(),
            start,
            length,
        };
        Domain {
            name,
            ranges: vec![range("static", 16, 984), range("dynamic", 1000, 9000)],
        }
    }

    pub(super) fn range(&self, name: &str) -> Option<&Range> {
        self.ranges.iter().find(|r| *r.name == *name)
    }
}

/// `label policy`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LabelPolicy {
    /// Labels that routes ask for.
    Static,
    /// One for each prefix.
    #[default]
    Prefix,
    /// One for each next hop.
    Aggregate,
    /// One for a VRF.
    Vrf,
}

/// What an `mpls` channel has besides what every channel has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct OfLabels {
    /// Without a word, the first domain.
    pub(super) domain: Option<Arc<str>>,
    /// Without a word, `dynamic`.
    pub(super) range: Option<Arc<str>>,
    pub(super) policy: LabelPolicy,
}

/// `import target` and `export target`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Targets {
    All,
    /// From the first to the second of each; none for `none`.
    These(Vec<(u64, u64)>),
}

/// `l3vpn`.
#[derive(Clone, Debug, Default)]
pub(super) struct L3vpn {
    pub(super) rd: Option<u64>,
    pub(super) import: Option<Targets>,
    pub(super) export: Option<Vec<u64>>,
}

/// Whether an extended community of these octets is a Route Target (RFC 4360 §4, RFC 5668
/// §2, RFC 7153 §2.2: of the types with an AS or an address, the sub-type 2).
fn is_target(c: u64) -> bool {
    matches!(c >> 48, 0x0002 | 0x0102 | 0x0202)
}

impl Reader<'_, '_> {
    /// After `mpls domain`.
    pub(super) fn domain(&mut self) -> Read<()> {
        let name = self.p.name()?;
        self.p.define(&name, Symbol::Other("mpls domain"))?;
        let mut domain = Domain::new(name.into());
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if !self.phrase("label range")? {
                    return Err(self.p.words.unexpected("LABEL")?);
                }
                self.range(&mut domain)?;
                self.p.words.expect(";")?;
            }
        }
        // The two that are there anyway may be within others.
        let mut own: Vec<&Range> = (domain.ranges.iter())
            .filter(|r| !matches!(&*r.name, "static" | "dynamic"))
            .collect();
        own.sort_by_key(|r| r.start);
        let mut before: Option<&Range> = None;
        for r in own {
            if let Some(b) = before.filter(|b| r.start < b.bounds().1) {
                let text = format!("MPLS label ranges {} and {} intersect", b.name, r.name);
                self.file.notes.push((self.p.words.last().clone(), text));
            }
            before = before.filter(|b| b.bounds().1 >= r.bounds().1).or(Some(r));
        }
        self.file.domains.push(domain);
        self.p.words.expect(";")
    }

    fn range(&mut self, domain: &mut Domain) -> Read<()> {
        let name = self.p.name()?;
        let at = domain.ranges.iter().position(|r| *r.name == *name);
        let usual = matches!(name.as_str(), "static" | "dynamic");
        if !usual {
            self.p.define(&name, Symbol::Other("mpls range"))?;
        }
        let known = at.filter(|_| usual).map(|at| &domain.ranges[at]);
        let (mut start, mut length) = (known.map(|r| r.start), known.map(|r| r.length));
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                let (what, to) = if self.phrase("start")? {
                    ("start", &mut start)
                } else if self.phrase("length")? {
                    ("length", &mut length)
                } else {
                    return Err(self.p.words.unexpected("START or LENGTH")?);
                };
                let n = self.p.number()?;
                if n >= LABELS {
                    let text = format!("MPLS label range {what} must be less than 2^20");
                    return Err(self.p.wrong(text));
                }
                if n == 0 && what == "length" {
                    return Err(self.p.wrong("MPLS label range length must be nonzero"));
                }
                *to = Some(n);
                self.p.words.expect(";")?;
            }
        }
        let (Some(start), Some(length)) = (start, length) else {
            return Err(self
                .p
                .wrong("MPLS label range start and length must be specified"));
        };
        if start + length > LABELS {
            return Err(self.p.wrong("MPLS label range end must be less than 2^20"));
        }
        let name = name.into();
        let range = Range {
            name,
            start,
            length,
        };
        match at.filter(|_| usual) {
            Some(at) => domain.ranges[at] = range,
            None => domain.ranges.push(range),
        }
        Ok(())
    }

    /// The `mpls` channel of a protocol that gives labels, if one comes next.
    pub(super) fn mpls_channel(&mut self, channels: &mut Vec<Channel>) -> Read<bool> {
        if !self.phrase("mpls")? {
            return Ok(false);
        }
        if self.file.domains.is_empty() {
            self.note("No MPLS domain defined");
            self.file.domains.push(Domain::new("mpls1".into()));
        }
        self.named_channel("mpls", 11, channels, false)?;
        Ok(true)
    }

    /// One of the options that only an `mpls` channel has.
    pub(super) fn label_option(&mut self, c: &mut Channel) -> Read<bool> {
        let labels = &mut c.labels;
        if self.phrase("domain")? {
            let name = self.p.name()?;
            if !self.file.domains.iter().any(|d| *d.name == *name) {
                return Err(self.p.wrong(format!("{name}: no such MPLS domain")));
            }
            labels.domain = Some(name.into());
        } else if self.phrase("label range")? {
            let name = self.p.name()?;
            let known = self.file.domains.iter().any(|d| d.range(&name).is_some());
            if !known {
                return Err(self.p.wrong(format!("{name}: no such MPLS label range")));
            }
            labels.range = Some(name.into());
        } else if self.phrase("label policy")? {
            let policies = [
                ("static", LabelPolicy::Static),
                ("prefix", LabelPolicy::Prefix),
                ("aggregate", LabelPolicy::Aggregate),
                ("vrf", LabelPolicy::Vrf),
            ];
            let Some(policy) = self.one_of(&policies)? else {
                let known = "STATIC or PREFIX or AGGREGATE or VRF";
                return Err(self.p.words.unexpected(known)?);
            };
            labels.policy = policy;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    pub(super) fn l3vpn_option(&mut self, l: &mut L3vpn, channels: &mut Vec<Channel>) -> Read<()> {
        if self.phrase("route distinguisher")? || self.phrase("rd")? {
            l.rd = Some(self.distinguisher()?);
        } else if self.phrase("import target all")? {
            l.import = Some(Targets::All);
        } else if self.phrase("import target")? {
            l.import = Some(Targets::These(self.targets()?));
        } else if self.phrase("export target")? {
            l.export = Some(self.given_targets()?);
        } else if self.phrase("route target")? {
            let all = self.targets()?;
            l.export = Some(all.iter().map(|t| t.0).collect());
            l.import = Some(Targets::These(all));
        } else if !self.mpls_channel(channels)? && !self.channel(channels)? {
            return Err(self.p.words.unexpected("an option of an l3vpn protocol")?);
        }
        Ok(())
    }

    pub(super) fn distinguisher(&mut self) -> Read<u64> {
        match self.p.value()? {
            Value::Rd(rd) => Ok(rd),
            _ => Err(self.p.words.unexpected("VPN_RD")?),
        }
    }

    /// Of a range, a route gets the first.
    fn given_targets(&mut self) -> Read<Vec<u64>> {
        Ok(self.targets()?.iter().map(|t| t.0).collect())
    }

    /// `none`, one Route Target or a set of them.
    pub(super) fn targets(&mut self) -> Read<Vec<(u64, u64)>> {
        if self.phrase("none")? {
            return Ok(Vec::new());
        }
        let long = |n: u128| u64::try_from(n).unwrap_or(u64::MAX);
        let all = match self.p.constant_term()? {
            Value::Ec(c) => vec![(c, c)],
            Value::Set(s) if matches!(s.of(), Type::Ec | Type::Void) => {
                s.ranges().iter().map(|r| (long(r.0), long(r.1))).collect()
            }
            _ => return Err(self.p.wrong("Route target or a set of them expected")),
        };
        if !all.iter().all(|t| is_target(t.0) && is_target(t.1)) {
            return Err(self.p.wrong("Extended community is not route target"));
        }
        Ok(all)
    }

    /// What an `l3vpn` protocol needs to have.
    pub(super) fn l3vpn_is_whole(&self, l: &L3vpn, channels: &[Channel]) -> Read<()> {
        let has = |name: &str| channels.iter().any(|c| c.name == name);
        let what = match () {
            () if has("ipv4") != has("vpn4") => {
                "For IPv4 L3VPN, both IPv4 and VPNv4 channels must be specified"
            }
            () if has("ipv6") != has("vpn6") => {
                "For IPv6 L3VPN, both IPv6 and VPNv6 channels must be specified"
            }
            () if !has("mpls") => "MPLS channel not specified",
            () if l.rd.is_none_or(|rd| rd == 0) => "Route distinguisher not specified",
            () => match (&l.import, &l.export) {
                (None, None) => "Route target not specified",
                (None, _) => "Import target not specified",
                (_, None) => "Export target not specified",
                _ => return Ok(()),
            },
        };
        Err(self.p.wrong(what))
    }
}
