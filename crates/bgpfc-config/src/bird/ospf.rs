//! `protocol ospf`: read, and made into what `bgpfc-igpd` runs ([`crate::igp`]).

use bgpfc_crypto::Hash;
use bgpfc_filter::parse::Read;
use bgpfc_filter::{At, Net, Token, Value};
use bgpfc_rip::How;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Afi};

use super::Interface;
use super::lower::Lower;
use super::password::Password;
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
    /// `rfc1583compat`.
    LikeRfc1583,
    /// `graceful restart no`.
    Helpless,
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
    /// `virtual link`, each with the router that it goes to.
    virtual_links: Vec<(u32, Port)>,
}

/// `interface` of an area.
#[derive(Clone, Debug)]
struct Port {
    at: At,
    names: Vec<Interface>,
    instance: Option<u8>,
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
    needs_link: bool,
    weight: u16,
    statics: igp::Statics,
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

impl Area {
    fn set(&mut self, what: Has, on: bool) {
        self.has.retain(|w| *w != what);
        self.has.extend(on.then_some(what));
    }

    /// Its interfaces, and its virtual links.
    fn ports(&self) -> impl Iterator<Item = &Port> {
        (self.interfaces.iter()).chain(self.virtual_links.iter().map(|(_, p)| p))
    }

    fn has(&self, what: Has) -> bool {
        self.has.contains(&what)
    }
}

impl Port {
    fn new(at: At, names: Vec<Interface>) -> Port {
        Port {
            at,
            names,
            instance: None,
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
            needs_link: true,
            weight: 1,
            statics: igp::Statics::default(),
            authentication: Authentication::None,
            keys: Vec::new(),
        }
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
            let on = self.switch()?;
            o.set(Is::LikeRfc1583, on && !o.is_v3);
            if on && o.is_v3 {
                // RFC 5340 §4.8: "RFC1583Compatibility is not an OSPF for IPv6" parameter.
                self.note("OSPF for IPv6 has no compatibility with RFC 1583");
            }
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
            self.ranged("Graceful restart time", 1, 1800)?;
        } else if self.phrase("graceful restart aware")? {
            o.set(Is::Helpless, false);
        } else if self.phrase("graceful restart")? {
            let at = self.p.words.last().clone();
            let on = self.switch()?;
            o.set(Is::Helpless, !on);
            if on {
                o.not_here.push(("graceful restart yes", at));
            }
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
            virtual_links: Vec::new(),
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
        if a.id == 0 && !a.virtual_links.is_empty() {
            return Err(self.p.wrong("Virtual link cannot be in backbone"));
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
            let to = self.id()?;
            let mut port = Port::new(at, Vec::new());
            port.instance = self.instance()?;
            if self.p.words.sign("{")? {
                while !self.p.words.sign("}")? {
                    if self.p.words.sign(";")? {
                        continue;
                    }
                    if !self.session_option(&mut port)? {
                        let what = "an option of a virtual link";
                        return Err(self.p.words.unexpected(what)?);
                    }
                    self.p.words.expect(";")?;
                }
            }
            self.check_keys(o, &port)?;
            a.virtual_links.push((to, port));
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
        let mut port = Port::new(at, self.interfaces()?);
        port.instance = self.instance()?;
        if !self.p.words.sign("{")? {
            return Ok(port);
        }
        while !self.p.words.sign("}")? {
            if self.p.words.sign(";")? {
                continue;
            }
            if !self.port_option(&mut port)?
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

    /// `instance` after an interface or a virtual link.
    fn instance(&mut self) -> Read<Option<u8>> {
        if !self.phrase("instance")? {
            return Ok(None);
        }
        let n = self.ranged("Instance ID", 0, 255)?;
        Ok(u8::try_from(n).ok())
    }

    fn check_keys(&self, o: &Ospf, port: &Port) -> Read<()> {
        let why = match port.authentication {
            Authentication::None if !port.keys.is_empty() => {
                "Password option without authentication option does not make sense"
            }
            Authentication::Simple if o.is_v3 => "Plaintext authentication not supported in OSPFv3",
            Authentication::None | Authentication::Simple
                if port.keys.iter().any(|k| k.how.is_some()) =>
            {
                "Password algorithm option requires cryptographic authentication"
            }
            Authentication::Cryptographic
                if o.is_v3 && (port.keys.iter()).any(|k| matches!(k.how, Some(How::Keyed(_)))) =>
            {
                "Keyed hash algorithms are not allowed, use HMAC algorithms"
            }
            _ => return Ok(()),
        };
        Err(self.p.wrong(why))
    }

    /// The options that say how two routers speak to each other.
    fn session_option(&mut self, port: &mut Port) -> Read<bool> {
        let interval = 65_535;
        if self.phrase("hello")? {
            port.hello = self.ranged("Hello interval", 1, interval)?;
        } else if self.phrase("retransmit")? {
            port.retransmit = self.ranged("Retransmit interval", 1, interval)?;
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
        } else if !self.passwords(&mut port.keys)? {
            return Ok(false);
        }
        Ok(true)
    }

    fn port_option(&mut self, port: &mut Port) -> Read<bool> {
        if self.phrase("cost")? {
            let n = self.ranged("Cost", 1, 65_535)?;
            port.cost = u16::try_from(n).unwrap_or(u16::MAX);
        } else if self.phrase("transmit delay")? {
            port.delay = self.ranged("Transmit delay", 1, 65_535)?;
        } else if self.phrase("priority")? {
            let n = self.ranged("Priority", 0, 255)?;
            port.priority = u8::try_from(n).unwrap_or(u8::MAX);
        } else if self.phrase("type")? {
            let kinds = [
                ("broadcast", igp::LinkKind::Broadcast),
                ("bcast", igp::LinkKind::Broadcast),
                ("pointopoint", igp::LinkKind::PointToPoint),
                ("ptp", igp::LinkKind::PointToPoint),
                ("nonbroadcast", igp::LinkKind::NonBroadcast),
                ("nbma", igp::LinkKind::NonBroadcast),
                ("pointomultipoint", igp::LinkKind::PointToMultipoint),
                ("ptmp", igp::LinkKind::PointToMultipoint),
            ];
            port.kind = self.one_of(&kinds)?;
            if port.kind.is_none() {
                return Err(self.p.words.unexpected("a type of link")?);
            }
        } else if self.phrase("stub")? {
            port.stub = self.switch()?;
        } else {
            return self.session_option(port);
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
            port.statics.poll = self.p.number()?;
            if port.statics.poll == 0 {
                return Err(self.p.wrong("Poll int must be greater than zero"));
            }
        } else if self.phrase("bfd")? {
            port.bfd = self.switch()?;
        } else if self.phrase("strict nonbroadcast")? {
            port.statics.strict = self.switch()?;
        } else if self.phrase("rx buffer")? {
            if self.one_of(&[("normal", ()), ("large", ())])?.is_none() {
                self.p.number()?;
            }
        } else if self.phrase("check link")? {
            port.needs_link = self.switch()?;
        } else if self.phrase("link lsa suppression")? {
            if !o.is_v3 {
                return Err(self.p.wrong("Link LSA suppression option requires OSPFv3"));
            }
            port.pair.no_link_lsa = self.switch()?;
        } else if self.phrase("neighbors")? {
            self.p.words.expect("{")?;
            while !self.p.words.sign("}")? {
                let address = self.address()?;
                if address.is_ipv4() == o.is_v3 {
                    self.note("this neighbor is of the other family than the packets of OSPF");
                }
                port.statics
                    .neighbors
                    .push((address, self.phrase("eligible")?));
                self.p.words.expect(";")?;
            }
        } else if self.phrase("ecmp weight")? {
            let n = self.ranged("ECMP weight", 1, 256)?;
            port.weight = u16::try_from(n).unwrap_or(1);
        } else {
            return Ok(false);
        }
        Ok(true)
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
        let first = o.areas.iter().flat_map(|a| &a.virtual_links).next();
        if let Some((_, port)) = first {
            if o.areas.len() < 2 {
                self.wrong(&port.at, "Vlinks cannot be used on single area router");
            }
            // RFC 5838 §2.8.
            if o.is_v3 && afi == Afi::Ipv4 {
                let text = "Vlinks not supported in AFs other than IPv6 unicast";
                self.wrong(&port.at, text);
            }
        }
        // RFC 5838 §2.1.
        let first = if o.is_v3 && afi == Afi::Ipv4 && !o.is.contains(&Is::SharingInstances) {
            64
        } else {
            0
        };
        let its = o.instance.unwrap_or(first);
        // RFC 5838 §2.1: which are for what.
        let known = match afi {
            _ if !o.is_v3 || o.is.contains(&Is::SharingInstances) => 0..=u8::MAX,
            Afi::Ipv4 => 64..=95,
            _ => 0..=31,
        };
        for port in o.areas.iter().flat_map(Area::ports) {
            let n = port.instance.unwrap_or(its);
            if !known.contains(&n) {
                let text = format!("Instance ID {n} invalid for given channel type");
                self.wrong(&port.at, text);
            }
        }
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
            instance: its,
            reference_bandwidth: 100_000,
            max_paths: o.paths,
            rfc1583: o.is.contains(&Is::LikeRfc1583),
            restart: if o.is.contains(&Is::Helpless) {
                igp::Restart::None
            } else {
                igp::Restart::Helps
            },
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
        let mut virtual_links = Vec::new();
        for (to, port) in &a.virtual_links {
            if a.has(Has::Stub) || a.has(Has::Nssa) {
                // RFC 2328 §3.6.
                let text = "a virtual link cannot go through a stub area, this one is never up";
                self.warn(&port.at, text);
            } else {
                virtual_links.push((dotted(*to), self.port(port, is_v3)));
            }
        }
        igp::Area {
            pos: (self.pos)(&a.at),
            id: dotted(a.id),
            kind,
            ranges: a.networks.iter().map(|(p, hidden)| (*p, !hidden)).collect(),
            externals: a.externals.clone(),
            stubnets: a.stubnets.clone(),
            interfaces,
            virtual_links,
        }
    }

    fn port(&mut self, i: &Port, is_v3: bool) -> igp::OspfInterface {
        let auth = match i.authentication {
            Authentication::None => igp::Auth::None,
            _ if i.keys.is_empty() => {
                self.wrong(&i.at, "`authentication` needs a `password`");
                igp::Auth::None
            }
            Authentication::Simple => igp::Auth::Plain(self.secrets(i, is_v3)),
            Authentication::Cryptographic => igp::Auth::Keys(self.secrets(i, is_v3)),
        };
        let hello = u16::try_from(i.hello).unwrap_or(u16::MAX);
        let short = |n: u32| u16::try_from(n).unwrap_or(u16::MAX);
        igp::OspfInterface {
            pos: (self.pos)(&i.at),
            // Another than any other has: its secrets go by it.
            name: format!("{:?}", i.at),
            among: i.names.clone(),
            instance: i.instance,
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
            needs_link: i.needs_link,
            weight: i.weight,
            statics: i.statics.clone(),
            auth,
        }
    }

    fn secrets(&mut self, i: &Port, is_v3: bool) -> Vec<igp::Key> {
        let mut keys = Vec::new();
        for k in &i.keys {
            let algorithm = match k.how {
                None if is_v3 => Algorithm::HmacSha256,
                None => Algorithm::Md5,
                Some(how) => {
                    let Some(algorithm) = algorithm(how) else {
                        let name = super::password::name(how);
                        self.wrong(&i.at, format!("bgpfc has no `{name}` for OSPF"));
                        continue;
                    };
                    algorithm
                }
            };
            keys.push(igp::Key {
                id: k.id.into(),
                algorithm,
                secret_file: "".into(),
                hex: false,
                secret: Some(crate::ast::Key(k.secret.as_slice().into())),
                signs: k.signs.clone(),
                accepted: k.accepted.clone(),
            });
        }
        keys
    }
}

fn algorithm(how: How) -> Option<Algorithm> {
    Some(match how {
        How::Keyed(Hash::Md5) => Algorithm::Md5,
        How::Keyed(Hash::Sha1) => Algorithm::KeyedSha1,
        How::Keyed(Hash::Sha256) => Algorithm::KeyedSha256,
        How::Keyed(Hash::Sha384) => Algorithm::KeyedSha384,
        How::Keyed(Hash::Sha512) => Algorithm::KeyedSha512,
        How::Hmac(Hash::Md5) => Algorithm::HmacMd5,
        How::Hmac(Hash::Sha1) => Algorithm::HmacSha1,
        How::Hmac(Hash::Sha256) => Algorithm::HmacSha256,
        How::Hmac(Hash::Sha384) => Algorithm::HmacSha384,
        How::Hmac(Hash::Sha512) => Algorithm::HmacSha512,
        // SHA-224 has no name in the file.
        How::Code(_) | How::Keyed(Hash::Sha224) | How::Hmac(Hash::Sha224) => return None,
    })
}

#[cfg(test)]
mod tests {
    fn read(text: &str) -> Result<crate::ast::Config, String> {
        let text = format!("router id 192.0.2.1; {text}");
        crate::parse_str("t.conf", &text).map_err(|e| e.to_string())
    }

    #[test]
    fn what_bird_refuses_is_refused() {
        for (text, why) in [
            ("v2 { ipv6; }", "Different channel"),
            ("v2 { rfc5838; }", "OSPFv3"),
            ("v2 { area 0 { stub; }; }", "cannot be stub"),
            ("v2 { area 1 { default nssa; }; }", "Only NSSA areas"),
            ("v2 { area 1 { nssa; default nssa; }; }", "Only NSSA areas"),
            (
                "v2 { area 1 { nssa; summary; default cost2 5; }; }",
                "Only NSSA default route",
            ),
            ("v2 { area 1 { default cost 0; }; }", "range 1-16777214"),
            ("v2 { area 1 { default cost2 16777215; }; }", "range 1-1677"),
            (
                "v2 { area 1 { external { 10.0.0.0/8 hidden tag 7; }; }; }",
                "expected",
            ),
            ("v2 { area 0 { virtual link 2.2.2.2; }; }", "in backbone"),
            ("v2 { area 1 { virtual link 2.2.2.2; }; }", "single area"),
            (
                "v3 { ipv4; area 0 { }; area 1 { virtual link 2.2.2.2; }; }",
                "IPv6 unicast",
            ),
            (
                "v3 { area 0 { interface \"a\" instance 32; }; }",
                "Instance ID 32 invalid for given channel type",
            ),
            (
                "v3 { ipv4; instance id 3; area 0 { interface \"a\"; }; }",
                "Instance ID 3 invalid",
            ),
            (
                "v2 { area 0 { interface \"a\" instance 256; }; }",
                "range 0-255",
            ),
            (
                "v2 { area 0 { }; area 1 { virtual link 2.2.2.2 { cost 4; }; }; }",
                "a virtual link",
            ),
        ] {
            let error = read(&format!("protocol ospf {text}")).unwrap_err();
            assert!(error.contains(why), "{text}: {error}");
        }
    }

    #[test]
    fn what_bird_refuses_of_an_interface_is_refused() {
        for (version, option, why) in [
            (3, "ptp netmask no;", "PtP netmask option requires OSPFv2"),
            (3, "ptp address;", "PtP address option requires OSPFv2"),
            (3, "real broadcast;", "Real broadcast option requires"),
            (2, "link lsa suppression;", "requires OSPFv3"),
            (2, "ecmp weight 0;", "ECMP weight must be in range 1-256"),
            (2, "tx length 255;", "TX length must be"),
            (2, "poll 0;", "Poll int must be greater than zero"),
            (2, "dead count 1;", "Dead count must be greater than one"),
            (3, "authentication simple; password \"a\";", "Plaintext"),
            (2, "password \"a\";", "without authentication"),
            (
                2,
                "authentication simple; password \"a\" { algorithm hmac sha1; };",
                "requires cryptographic",
            ),
            (
                3,
                "authentication cryptographic; password \"a\" { algorithm keyed sha1; };",
                "Keyed hash algorithms are not allowed",
            ),
            (
                2,
                "authentication cryptographic; password \"a\" { id 256; };",
                "Password ID must be in range 0-255",
            ),
            (2, "type star;", "a type of link"),
        ] {
            let text = format!(
                "protocol ospf v{version} {{ area 0 {{ interface \"a\" {{ {option} }}; }}; }}"
            );
            let error = read(&text).unwrap_err();
            assert!(error.contains(why), "{text}: {error}");
        }
    }
}
