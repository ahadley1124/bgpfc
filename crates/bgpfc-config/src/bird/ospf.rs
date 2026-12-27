//! `protocol ospf`: read, and made into what `bgpfc-igpd` runs ([`crate::igp`]).

use std::collections::BTreeSet;

use bgpfc_filter::parse::Read;
use bgpfc_filter::{At, Net, Token, Value};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Afi};

use super::Interface;
use super::lower::Lower;
use super::read::{Channel, Protocol, Reader, dotted};
use crate::igp::{self, Algorithm};

/// What an interface and a `stubnet` cost without `cost`.
const COST: u16 = 10;
/// What the default route of a stub area costs without `default cost`.
const STUB_COST: u32 = 1000;
/// How many next hops a route has with `ecmp` and no limit.
const PATHS: u8 = 16;

/// What an OSPF protocol is or has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Is {
    /// `stub router`.
    StubRouter,
    /// `merge external`.
    MergingExternals,
    /// `rfc5838 no`: IPv4 has the instances of IPv6.
    SharingInstances,
}

/// `ospf`.
#[derive(Clone, Debug)]
pub(super) struct Ospf {
    /// `v3`.
    pub(super) is_v3: bool,
    is: Vec<Is>,
    paths: u8,
    /// `instance id`.
    instance: Option<u8>,
    areas: Vec<Area>,
    not_here: Vec<(&'static str, At)>,
}

/// What an area is or has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Has {
    /// `stub`.
    Stub,
    /// `nssa`.
    Nssa,
    /// `summary`.
    Summary,
    /// `default nssa`.
    DefaultNssa,
    /// `translator`.
    Translator,
}

/// `area`.
#[derive(Clone, Debug)]
struct Area {
    at: At,
    id: u32,
    has: Vec<Has>,
    default_cost: u32,
    /// `default cost2`.
    default_cost2: Option<u32>,
    /// `translator stability`.
    stability: u32,
    externals: Vec<igp::ExternalRange>,
    /// `networks`, and which of them are hidden.
    networks: Vec<(Prefix, bool)>,
    stubnets: Vec<igp::Stubnet>,
    interfaces: Vec<Port>,
}

/// `interface` of an area.
#[derive(Clone, Debug)]
struct Port {
    at: At,
    names: Vec<Interface>,
    cost: u16,
    hello: u32,
    dead: Option<u32>,
    dead_count: u32,
    wait: Option<u32>,
    bfd: bool,
    retransmit: u32,
    delay: u32,
    priority: u8,
    kind: Option<igp::LinkKind>,
    stub: bool,
    packets: igp::Packets,
    pair: igp::Pair,
    authentication: Authentication,
    keys: Vec<Password>,
}

/// `authentication`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Authentication {
    #[default]
    None,
    Simple,
    Cryptographic,
}

/// `password`.
#[derive(Clone, Debug)]
struct Password {
    secret: Vec<u8>,
    id: u32,
    algorithm: Option<&'static str>,
}

impl Area {
    fn set(&mut self, what: Has, on: bool) {
        self.has.retain(|w| *w != what);
        self.has.extend(on.then_some(what));
    }

    fn has(&self, what: Has) -> bool {
        self.has.contains(&what)
    }
}

impl Ospf {
    pub(super) fn new(is_v3: bool) -> Ospf {
        Ospf {
            is_v3,
            is: Vec::new(),
            paths: PATHS,
            instance: None,
            areas: Vec::new(),
            not_here: Vec::new(),
        }
    }

    fn set(&mut self, what: Is, on: bool) {
        self.is.retain(|w| *w != what);
        self.is.extend(on.then_some(what));
    }

    /// Whether it has no `area`.
    pub(super) fn is_empty(&self) -> bool {
        self.areas.is_empty()
    }
}

impl Reader<'_, '_> {
    /// Note `what` as one of those that there is nothing for here, if the switch after it is on.
    fn if_on(&mut self, o: &mut Ospf, what: &'static str) -> Read<()> {
        let at = self.p.words.last().clone();
        if self.switch()? {
            o.not_here.push((what, at));
        }
        Ok(())
    }

    /// A number in a range that has a name.
    pub(super) fn ranged(&mut self, what: &str, least: u32, most: u32) -> Read<u32> {
        let n = self.p.number()?;
        if (least..=most).contains(&n) {
            return Ok(n);
        }
        let text = format!("{what} must be in range {least}-{most}");
        Err(self.p.wrong(text))
    }

    pub(super) fn ospf_option(&mut self, o: &mut Ospf, channels: &mut Vec<Channel>) -> Read<()> {
        if self.phrase("area")? {
            return self.area(o);
        }
        if self.phrase("rfc1583compat")? {
            self.if_on(o, "rfc1583compat")?;
        } else if self.phrase("rfc5838")? {
            o.set(Is::SharingInstances, !self.switch()?);
            if !o.is_v3 {
                return Err(self.p.wrong("RFC5838 option requires OSPFv3"));
            }
        } else if self.phrase("vpn pe")? {
            self.if_on(o, "vpn pe")?;
        } else if self.phrase("stub router")? {
            o.set(Is::StubRouter, self.switch()?);
        } else if self.phrase("graceful restart time")? {
            self.p.number()?;
        } else if self.phrase("graceful restart aware")? {
            let at = self.p.words.last().clone();
            o.not_here.push(("graceful restart", at));
        } else if self.phrase("graceful restart")? {
            self.if_on(o, "graceful restart")?;
        } else if self.phrase("ecmp")? {
            let limit = matches!(self.p.words.peek()?, Token::Word(w) if w == "limit");
            let on = limit || self.switch()?;
            let most = if self.phrase("limit")? {
                self.bounded(1, 255)?
            } else {
                PATHS.into()
            };
            let most = u8::try_from(most).unwrap_or(u8::MAX);
            o.paths = if on { most } else { 1 };
        } else if self.phrase("merge external")? {
            o.set(Is::MergingExternals, self.switch()?);
        } else if self.phrase("tick")? {
            self.p.number()?;
            self.note(
                "routes are computed as soon as something changes, and less often if much does",
            );
        } else if self.phrase("instance id")? {
            o.instance = Some(u8::try_from(self.bounded(0, 255)?).unwrap_or(u8::MAX));
        } else {
            let known = channels.len();
            if !self.channel(channels)? {
                return Err(self.p.words.unexpected("an option of an OSPF protocol")?);
            }
            let wants = if o.is_v3 {
                ["ipv4", "ipv6"]
            } else {
                ["ipv4"; 2]
            };
            let is = |c: &Channel| wants.contains(&c.name.as_str());
            if !channels.iter().all(is) || channels.len() > 1 && channels.len() > known {
                return Err(self.p.wrong("Different channel type"));
            }
        }
        Ok(())
    }

    fn area(&mut self, o: &mut Ospf) -> Read<()> {
        let at = self.p.words.last().clone();
        let id = self.id()?;
        let mut a = Area {
            at,
            id,
            has: Vec::new(),
            default_cost: STUB_COST,
            default_cost2: None,
            stability: igp::Nssa::STABILITY,
            externals: Vec::new(),
            networks: Vec::new(),
            stubnets: Vec::new(),
            interfaces: Vec::new(),
        };
        self.p.words.expect("{")?;
        while !self.p.words.sign("}")? {
            if self.p.words.sign(";")? {
                continue;
            }
            self.area_option(o, &mut a)?;
            self.p.words.expect(";")?;
        }
        if a.id == 0 && (a.has(Has::Stub) || a.has(Has::Nssa)) {
            return Err(self.p.wrong("Backbone area cannot be stub/NSSA"));
        }
        if a.has(Has::DefaultNssa) && !(a.has(Has::Nssa) && a.has(Has::Summary)) {
            let text = "Only NSSA areas with summary propagation can use NSSA default route";
            return Err(self.p.wrong(text));
        }
        if a.default_cost2.is_some() && !a.has(Has::DefaultNssa) {
            return Err(self
                .p
                .wrong("Only NSSA default route can use type 2 metric"));
        }
        o.areas.push(a);
        Ok(())
    }

    fn area_option(&mut self, o: &mut Ospf, a: &mut Area) -> Read<()> {
        if self.phrase("interface")? {
            let port = self.ospf_port(o)?;
            a.interfaces.push(port);
        } else if self.phrase("stubnet")? {
            let stubnet = self.stubnet()?;
            a.stubnets.push(stubnet);
        } else if self.phrase("networks")? {
            self.p.words.expect("{")?;
            while !self.p.words.sign("}")? {
                let prefix = self.prefix()?;
                a.networks.push((prefix, self.phrase("hidden")?));
                self.p.words.expect(";")?;
            }
        } else if self.phrase("external")? {
            self.p.words.expect("{")?;
            while !self.p.words.sign("}")? {
                let prefix = self.prefix()?;
                let advertise = !self.phrase("hidden")?;
                let tag = if advertise && self.phrase("tag")? {
                    self.p.number()?
                } else {
                    0
                };
                a.externals.push(igp::ExternalRange {
                    prefix,
                    advertise,
                    tag,
                });
                self.p.words.expect(";")?;
            }
        } else if self.phrase("stub")? {
            a.set(Has::Stub, self.switch()?);
        } else if self.phrase("nssa")? {
            a.set(Has::Nssa, self.switch()?);
        } else if self.phrase("summary")? {
            a.set(Has::Summary, self.switch()?);
        } else if self.phrase("default nssa")? {
            a.set(Has::DefaultNssa, self.switch()?);
        } else if self.phrase("default cost2")? {
            a.default_cost2 = Some(self.ranged("Default cost", 1, 0x00ff_fffe)?);
        } else if self.phrase("default cost")? {
            a.default_cost = self.ranged("Default cost", 1, 0x00ff_fffe)?;
        } else if self.phrase("translator stability")? {
            a.stability = self.p.number()?;
        } else if self.phrase("translator")? {
            a.set(Has::Translator, self.switch()?);
        } else if self.phrase("virtual link")? {
            let at = self.p.words.last().clone();
            let why = "bgpfc has no virtual links";
            return Err(bgpfc_filter::Error {
                at: Some(at),
                message: why.to_owned(),
            });
        } else {
            return Err(self.p.words.unexpected("an option of an area")?);
        }
        Ok(())
    }

    fn prefix(&mut self) -> Read<Prefix> {
        match self.p.value()? {
            Value::Net(Net::Ip(p)) => Ok(p),
            _ => Err(self.p.wrong("IP prefix expected")),
        }
    }

    fn stubnet(&mut self) -> Read<igp::Stubnet> {
        let prefix = self.prefix()?;
        let (mut cost, mut is_hidden, mut covers_all) = (COST, false, false);
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.phrase("hidden")? {
                    is_hidden = self.switch()?;
                } else if self.phrase("summary")? {
                    covers_all = self.switch()?;
                } else if self.phrase("cost")? {
                    let n = self.ranged("Cost", 1, 65_535)?;
                    cost = u16::try_from(n).unwrap_or(u16::MAX);
                } else {
                    return Err(self.p.words.unexpected("an option of a stubnet")?);
                }
                self.p.words.expect(";")?;
            }
        }
        Ok(igp::Stubnet {
            prefix,
            cost: (!is_hidden).then_some(cost),
            covers_all,
        })
    }

    fn ospf_port(&mut self, o: &mut Ospf) -> Read<Port> {
        let at = self.p.words.last().clone();
        let mut port = Port {
            at: at.clone(),
            names: self.interfaces()?,
            cost: COST,
            hello: 10,
            dead: None,
            dead_count: 4,
            wait: None,
            bfd: false,
            retransmit: 5,
            delay: 1,
            priority: 1,
            kind: None,
            stub: false,
            packets: igp::Packets::default(),
            pair: igp::Pair::default(),
            authentication: Authentication::None,
            keys: Vec::new(),
        };
        if self.phrase("instance")? && self.bounded(0, 255)? != 0 {
            o.not_here.push(("instance", at));
        }
        if !self.p.words.sign("{")? {
            return Ok(port);
        }
        while !self.p.words.sign("}")? {
            if self.p.words.sign(";")? {
                continue;
            }
            if !self.port_option(o, &mut port)?
                && !self.packet_option(&mut port.packets)?
                && !self.v2_option(o, &mut port)?
                && !self.rare_port_option(o, &mut port)?
            {
                return Err(self.p.words.unexpected("an option of an interface")?);
            }
            self.p.words.expect(";")?;
        }
        self.check_keys(o, &port)?;
        Ok(port)
    }

    fn check_keys(&self, o: &Ospf, port: &Port) -> Read<()> {
        let why = match port.authentication {
            Authentication::None if !port.keys.is_empty() => {
                "Password option without authentication option does not make sense"
            }
            Authentication::Simple if o.is_v3 => "Plaintext authentication not supported in OSPFv3",
            Authentication::None | Authentication::Simple
                if port.keys.iter().any(|k| k.algorithm.is_some()) =>
            {
                "Password algorithm option requires cryptographic authentication"
            }
            _ => return Ok(()),
        };
        Err(self.p.wrong(why))
    }

    fn port_option(&mut self, o: &mut Ospf, port: &mut Port) -> Read<bool> {
        let interval = 65_535;
        if self.phrase("cost")? {
            let n = self.ranged("Cost", 1, 65_535)?;
            port.cost = u16::try_from(n).unwrap_or(u16::MAX);
        } else if self.phrase("hello")? {
            port.hello = self.ranged("Hello interval", 1, interval)?;
        } else if self.phrase("retransmit")? {
            port.retransmit = self.ranged("Retransmit interval", 1, interval)?;
        } else if self.phrase("transmit delay")? {
            port.delay = self.ranged("Transmit delay", 1, interval)?;
        } else if self.phrase("priority")? {
            let n = self.ranged("Priority", 0, 255)?;
            port.priority = u8::try_from(n).unwrap_or(u8::MAX);
        } else if self.phrase("wait")? {
            let n = self.p.number()?;
            if n < 2 {
                return Err(self.p.wrong("Wait interval must be greater than one"));
            }
            port.wait = Some(n);
        } else if self.phrase("dead count")? {
            port.dead_count = self.p.number()?;
            if port.dead_count < 2 {
                return Err(self.p.wrong("Dead count must be greater than one"));
            }
        } else if self.phrase("dead")? {
            let n = self.p.number()?;
            if n < 2 {
                return Err(self.p.wrong("Dead interval must be greater than one"));
            }
            port.dead = Some(n);
        } else if self.phrase("type")? {
            let at = self.p.words.last().clone();
            let kinds = [
                ("broadcast", Some(igp::LinkKind::Broadcast)),
                ("bcast", Some(igp::LinkKind::Broadcast)),
                ("pointopoint", Some(igp::LinkKind::PointToPoint)),
                ("ptp", Some(igp::LinkKind::PointToPoint)),
                ("nonbroadcast", None),
                ("nbma", None),
                ("pointomultipoint", None),
                ("ptmp", None),
            ];
            match self.one_of(&kinds)? {
                Some(Some(kind)) => port.kind = Some(kind),
                Some(None) => o
                    .not_here
                    .push(("type nonbroadcast` or `pointomultipoint", at)),
                None => return Err(self.p.words.unexpected("a type of link")?),
            }
        } else if self.phrase("stub")? {
            port.stub = self.switch()?;
        } else if self.phrase("authentication")? {
            let kinds = [
                ("none", Authentication::None),
                ("simple", Authentication::Simple),
                ("cryptographic", Authentication::Cryptographic),
            ];
            port.authentication = match self.one_of(&kinds)? {
                Some(kind) => kind,
                None => return Err(self.p.words.unexpected("NONE or SIMPLE or CRYPTOGRAPHIC")?),
            };
        } else if self.phrase("passwords")? {
            self.p.words.expect("{")?;
            while !self.p.words.sign("}")? {
                if !self.phrase("password")? && !self.phrase("key")? {
                    return Err(self.p.words.unexpected("PASSWORD or KEY")?);
                }
                self.password(o, &mut port.keys)?;
                self.p.words.expect(";")?;
            }
        } else if self.phrase("password")? || self.phrase("key")? {
            self.password(o, &mut port.keys)?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// The options that say how packets come and go.
    fn packet_option(&mut self, p: &mut igp::Packets) -> Read<bool> {
        if self.phrase("tx length")? {
            let n = self.ranged("TX length", 256, 65_535)?;
            p.longest = Some(u16::try_from(n).unwrap_or(u16::MAX));
        } else if self.phrase("tx class")? {
            let n = self.ranged("TX class", 0, 255)?;
            p.tos = u8::try_from(n & 0xfc).unwrap_or(0);
        } else if self.phrase("tx dscp")? {
            let n = self.ranged("TX DSCP", 0, 63)?;
            p.tos = u8::try_from(n << 2).unwrap_or(0);
        } else if self.phrase("tx priority")? {
            p.priority = self.p.number()?;
        } else if self.phrase("ttl security tx only")? {
            (p.ttl, p.checks_ttl) = (255, false);
        } else if self.phrase("ttl security")? {
            let on = self.switch()?;
            (p.ttl, p.checks_ttl) = (if on { 255 } else { 1 }, on);
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// Those of version 2 alone.
    fn v2_option(&mut self, o: &Ospf, port: &mut Port) -> Read<bool> {
        let what = if self.phrase("real broadcast")? {
            port.packets.broadcast = self.switch()?;
            "Real broadcast"
        } else if self.phrase("ptp netmask")? {
            port.pair.netmask = Some(self.switch()?);
            "PtP netmask"
        } else if self.phrase("ptp address")? {
            port.pair.address = Some(self.switch()?);
            "PtP address"
        } else {
            return Ok(false);
        };
        if o.is_v3 {
            return Err(self.p.wrong(format!("{what} option requires OSPFv2")));
        }
        Ok(true)
    }

    /// Those that make no difference to routes, or that there is nothing for here.
    fn rare_port_option(&mut self, o: &mut Ospf, port: &mut Port) -> Read<bool> {
        if self.phrase("poll")? {
            self.p.number()?;
        } else if self.phrase("bfd")? {
            port.bfd = self.switch()?;
        } else if self.phrase("strict nonbroadcast")? {
            self.switch()?;
        } else if self.phrase("rx buffer")? {
            if self.one_of(&[("normal", ()), ("large", ())])?.is_none() {
                self.p.number()?;
            }
        } else if self.phrase("check link")? {
            let at = self.p.words.last().clone();
            if !self.switch()? {
                o.not_here.push(("check link no", at));
            }
        } else if self.phrase("link lsa suppression")? {
            if !o.is_v3 {
                return Err(self.p.wrong("Link LSA suppression option requires OSPFv3"));
            }
            port.pair.no_link_lsa = self.switch()?;
        } else if self.phrase("neighbors")? {
            self.p.words.expect("{")?;
            while !self.p.words.sign("}")? {
                self.address()?;
                self.phrase("eligible")?;
                self.p.words.expect(";")?;
            }
            self.note("`neighbors` are for links of a type without broadcasts");
        } else if self.phrase("ecmp weight")? {
            if self.bounded(1, 256)? != 1 {
                o.not_here
                    .push(("ecmp weight", self.p.words.last().clone()));
            }
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn password(&mut self, o: &mut Ospf, keys: &mut Vec<Password>) -> Read<()> {
        let at = self.p.words.last().clone();
        let mut key = Password {
            secret: self.secret()?,
            id: u32::try_from(keys.len()).unwrap_or(u32::MAX) + 1,
            algorithm: None,
        };
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.phrase("id")? {
                    key.id = self.bounded(0, 65_535)?;
                } else if self.phrase("algorithm")? {
                    let known = [
                        "keyed md5",
                        "keyed sha1",
                        "hmac sha1",
                        "hmac sha256",
                        "hmac sha384",
                        "hmac sha512",
                    ];
                    key.algorithm = self.one_of(&known.map(|a| (a, a)))?;
                    if key.algorithm.is_none() {
                        return Err(self.p.words.unexpected("an algorithm")?);
                    }
                } else {
                    // When it is to be used.
                    o.not_here.push(("password with times", at.clone()));
                    while !matches!(self.p.words.peek()?, Token::Sign(";") | Token::End) {
                        self.p.words.take()?;
                    }
                }
                self.p.words.expect(";")?;
            }
        }
        keys.push(key);
        Ok(())
    }
}

/// Which family an OSPF protocol routes.
pub(super) fn family(o: &Ospf, channels: &[Channel]) -> AddressFamily {
    match channels.first() {
        Some(c) if c.name == "ipv6" => AddressFamily::IPV6_UNICAST,
        None if o.is_v3 => AddressFamily::IPV6_UNICAST,
        _ => AddressFamily::IPV4_UNICAST,
    }
}

impl Lower<'_> {
    /// What `bgpfc-igpd` runs for the OSPF protocol `p`.
    pub(super) fn ospf(&mut self, p: &Protocol, o: &Ospf) -> igp::Ospf {
        for (what, at) in &o.not_here {
            self.wrong(at, format!("bgpfc has no `{what}` for OSPF"));
        }
        let afi = family(o, &p.channels).afi;
        // RFC 5838 §2.1.
        let first = if o.is_v3 && afi == Afi::Ipv4 && !o.is.contains(&Is::SharingInstances) {
            64
        } else {
            0
        };
        let mut areas: Vec<igp::Area> = Vec::new();
        for a in &o.areas {
            if areas.iter().any(|b| b.id == dotted(a.id)) {
                self.wrong(&a.at, "an area has one `area` here");
                continue;
            }
            let area = self.area(a, o.is_v3);
            areas.push(area);
        }
        igp::Ospf {
            pos: (self.pos)(&p.at),
            name: Some(p.name.to_string()),
            version: if o.is_v3 { 3 } else { 2 },
            afi,
            instance: o.instance.unwrap_or(first),
            reference_bandwidth: 100_000,
            max_paths: o.paths,
            stub_router: o.is.contains(&Is::StubRouter),
            merge_externals: o.is.contains(&Is::MergingExternals),
            redistribute: Vec::new(),
            default_route: None,
            areas,
        }
    }

    fn area(&mut self, a: &Area, is_v3: bool) -> igp::Area {
        let stub = igp::Stub {
            summaries: a.has(Has::Summary),
            default_cost: a.default_cost,
        };
        let kind = match (a.has(Has::Nssa), a.has(Has::Stub)) {
            (true, _) => igp::AreaKind::Nssa(igp::Nssa {
                stub,
                default: a.has(Has::DefaultNssa).then_some(igp::Metric {
                    metric: a.default_cost2.unwrap_or(a.default_cost),
                    type_2: a.default_cost2.is_some(),
                    tag: 0,
                }),
                always_translates: a.has(Has::Translator),
                stability: a.stability,
            }),
            (false, true) => igp::AreaKind::Stub(stub),
            _ => igp::AreaKind::Normal,
        };
        let interfaces = a.interfaces.iter().map(|i| self.port(i, is_v3)).collect();
        igp::Area {
            pos: (self.pos)(&a.at),
            id: dotted(a.id),
            kind,
            ranges: a.networks.iter().map(|(p, hidden)| (*p, !hidden)).collect(),
            externals: a.externals.clone(),
            stubnets: a.stubnets.clone(),
            interfaces,
        }
    }

    fn port(&mut self, i: &Port, is_v3: bool) -> igp::OspfInterface {
        let auth = match i.authentication {
            Authentication::None => igp::Auth::None,
            _ if i.keys.is_empty() => {
                self.wrong(&i.at, "`authentication` needs a `password`");
                igp::Auth::None
            }
            Authentication::Simple => {
                if i.keys.len() > 1 {
                    self.wrong(&i.at, "bgpfc has one `password` for simple authentication");
                }
                igp::Auth::Plain(crate::ast::Key(i.keys[0].secret.as_slice().into()))
            }
            Authentication::Cryptographic => self.digests(i, is_v3),
        };
        let hello = u16::try_from(i.hello).unwrap_or(u16::MAX);
        let short = |n: u32| u16::try_from(n).unwrap_or(u16::MAX);
        igp::OspfInterface {
            pos: (self.pos)(&i.at),
            // Another than any other has: its secrets go by it.
            name: format!("{:?}", i.at),
            among: i.names.clone(),
            cost: Some(i.cost),
            kind: if i.stub {
                Some(igp::LinkKind::Passive)
            } else {
                i.kind
            },
            hello,
            dead: i.dead.unwrap_or(i.hello.saturating_mul(i.dead_count)),
            bfd: i.bfd,
            wait: Some(i.wait.unwrap_or(i.hello.saturating_mul(i.dead_count))),
            retransmit: short(i.retransmit),
            delay: short(i.delay),
            priority: i.priority,
            ignore_mtu: false,
            packets: i.packets,
            pair: i.pair,
            auth,
        }
    }

    fn digests(&mut self, i: &Port, is_v3: bool) -> igp::Auth {
        let mut ids = BTreeSet::new();
        let mut keys = Vec::new();
        for k in &i.keys {
            let algorithm = match k.algorithm {
                None if is_v3 => Algorithm::HmacSha256,
                None | Some("keyed md5") => Algorithm::Md5,
                Some("hmac sha1") => Algorithm::HmacSha1,
                Some("hmac sha256") => Algorithm::HmacSha256,
                Some("hmac sha384") => Algorithm::HmacSha384,
                Some("hmac sha512") => Algorithm::HmacSha512,
                Some(other) => {
                    self.wrong(&i.at, format!("bgpfc has no `{other}` for OSPF"));
                    continue;
                }
            };
            if !ids.insert(k.id) {
                self.wrong(&i.at, "a password has an ID of its own here");
            }
            keys.push(igp::Key {
                id: u16::try_from(k.id).unwrap_or(u16::MAX),
                algorithm,
                secret_file: "".into(),
                hex: false,
                secret: Some(crate::ast::Key(k.secret.as_slice().into())),
            });
        }
        igp::Auth::Keys(keys)
    }
}
