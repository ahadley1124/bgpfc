//! The options of the `bgp` protocol and of its channels.

use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_filter::parse::Read;
use bgpfc_filter::{At, Net, Token, Value};
use bgpfc_wire::prefix::Prefix;

use super::others::BfdOptions;
use super::read::{Channel, Reader};
use crate::ast::LinkLocalFormat;

/// An option with more than on and off: whom it is for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum For {
    /// No route.
    #[default]
    None,
    /// Every route.
    All,
    /// Those of internal neighbors.
    Internal,
    /// Those of external ones.
    External,
}

/// `graceful restart` and `long lived graceful restart`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Restart {
    Off,
    Aware,
    On,
}

/// `authentication`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Auth {
    None,
    Md5,
    Ao,
}

/// A key of `keys`.
#[derive(Clone, Debug, Default)]
pub(super) struct Key {
    pub(super) send_id: Option<u8>,
    pub(super) recv_id: Option<u8>,
    pub(super) algorithm: Option<&'static str>,
    pub(super) secret: Vec<u8>,
    pub(super) preferred: bool,
    pub(super) deprecated: bool,
}

/// `local role`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    Peer,
    Provider,
    Customer,
    RouteServer,
    RouteServerClient,
}

/// How a neighbor's AS is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum PeerType {
    Internal,
    External,
}

/// `bfd`.
#[derive(Clone, Debug)]
pub(super) enum UseBfd {
    Off,
    On,
    With(Box<BfdOptions>),
}

/// The switches that a protocol may set, which are off or on as in [`Switch::is_on`]
/// without being named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Switch {
    StrictBind,
    FreeBind,
    Passive,
    ReflectorClient,
    RouteServerClient,
    ConfederationMember,
    PathMetric,
    MedMetric,
    IgpMetric,
    PreferOlder,
    DeterministicMed,
    DisableAfterError,
    RouteRefresh,
    EnhancedRefresh,
    FourOctets,
    ExtendedMessages,
    Capabilities,
    Hostname,
    NeedRouteRefresh,
    NeedEnhancedRefresh,
    NeedFourOctets,
    NeedExtendedMessages,
    NeedHostname,
    NeedGracefulRestart,
    NeedLongLived,
    NeedRoles,
    InterpretCommunities,
    AllowLocalPref,
    AllowMed,
    AllowSets,
    FirstAs,
    TtlSecurity,
    CheckLink,
    OnLink,
    DisableRx,
    SetKey,
}

/// Each with its words, and whether it is on without being named.
pub(super) const SWITCHES: [(&str, Switch, bool); 36] = [
    ("strict bind", Switch::StrictBind, false),
    ("free bind", Switch::FreeBind, false),
    ("passive", Switch::Passive, false),
    ("rr client", Switch::ReflectorClient, false),
    ("rs client", Switch::RouteServerClient, false),
    ("confederation member", Switch::ConfederationMember, false),
    ("path metric", Switch::PathMetric, true),
    ("med metric", Switch::MedMetric, false),
    ("igp metric", Switch::IgpMetric, true),
    ("prefer older", Switch::PreferOlder, false),
    ("deterministic med", Switch::DeterministicMed, false),
    ("disable after error", Switch::DisableAfterError, false),
    ("enable route refresh", Switch::RouteRefresh, true),
    (
        "enable enhanced route refresh",
        Switch::EnhancedRefresh,
        true,
    ),
    ("enable as4", Switch::FourOctets, true),
    ("enable extended messages", Switch::ExtendedMessages, false),
    ("capabilities", Switch::Capabilities, true),
    ("advertise hostname", Switch::Hostname, false),
    ("require route refresh", Switch::NeedRouteRefresh, false),
    (
        "require enhanced route refresh",
        Switch::NeedEnhancedRefresh,
        false,
    ),
    ("require as4", Switch::NeedFourOctets, false),
    (
        "require extended messages",
        Switch::NeedExtendedMessages,
        false,
    ),
    ("require hostname", Switch::NeedHostname, false),
    (
        "require graceful restart",
        Switch::NeedGracefulRestart,
        false,
    ),
    (
        "require long lived graceful restart",
        Switch::NeedLongLived,
        false,
    ),
    ("require roles", Switch::NeedRoles, false),
    ("interpret communities", Switch::InterpretCommunities, true),
    ("allow bgp_local_pref", Switch::AllowLocalPref, false),
    ("allow bgp_med", Switch::AllowMed, false),
    ("allow as sets", Switch::AllowSets, false),
    ("enforce first as", Switch::FirstAs, false),
    ("ttl security", Switch::TtlSecurity, false),
    ("check link", Switch::CheckLink, true),
    ("onlink", Switch::OnLink, false),
    ("disable rx", Switch::DisableRx, false),
    ("setkey", Switch::SetKey, true),
];

/// The numbers that a protocol may set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Number {
    HoldTime,
    MinHoldTime,
    StartupHoldTime,
    KeepaliveTime,
    MinKeepaliveTime,
    SendHoldTime,
    ConnectDelayTime,
    ConnectRetryTime,
    ErrorForgetTime,
    RestartTime,
    MinRestartTime,
    MaxRestartTime,
    StaleTime,
    MinStaleTime,
    MaxStaleTime,
    DefaultMed,
    DefaultLocalPref,
    Confederation,
    NameDigits,
    SizeWarning,
}

/// Each with its words, and the least and the most it may be.
const NUMBERS: [(&str, Number, u32, u32); 21] = [
    ("hold time", Number::HoldTime, 0, 65535),
    ("min hold time", Number::MinHoldTime, 0, u32::MAX),
    ("startup hold time", Number::StartupHoldTime, 0, u32::MAX),
    ("keepalive time", Number::KeepaliveTime, 1, 65535),
    ("min keepalive time", Number::MinKeepaliveTime, 0, u32::MAX),
    ("send hold time", Number::SendHoldTime, 0, u32::MAX),
    ("connect delay time", Number::ConnectDelayTime, 0, u32::MAX),
    ("start delay time", Number::ConnectDelayTime, 0, u32::MAX),
    ("connect retry time", Number::ConnectRetryTime, 0, u32::MAX),
    ("error forget time", Number::ErrorForgetTime, 0, u32::MAX),
    ("graceful restart time", Number::RestartTime, 0, 4095),
    ("min graceful restart time", Number::MinRestartTime, 0, 4095),
    ("max graceful restart time", Number::MaxRestartTime, 0, 4095),
    ("long lived stale time", Number::StaleTime, 0, 0xff_ffff),
    (
        "min long lived stale time",
        Number::MinStaleTime,
        0,
        0xff_ffff,
    ),
    (
        "max long lived stale time",
        Number::MaxStaleTime,
        0,
        0xff_ffff,
    ),
    ("default bgp_med", Number::DefaultMed, 0, u32::MAX),
    (
        "default bgp_local_pref",
        Number::DefaultLocalPref,
        0,
        u32::MAX,
    ),
    ("confederation", Number::Confederation, 0, u32::MAX),
    ("dynamic name digits", Number::NameDigits, 0, 10),
    ("tx size warning", Number::SizeWarning, 0, u32::MAX),
];

/// The options of a `bgp` protocol. What is not in the file is not here.
#[derive(Clone, Debug, Default)]
pub(super) struct Bgp {
    pub(super) local_address: Option<IpAddr>,
    pub(super) local_port: Option<u16>,
    pub(super) local_as: Option<u32>,
    pub(super) neighbor: Option<IpAddr>,
    pub(super) range: Option<Prefix>,
    pub(super) port: Option<u16>,
    pub(super) remote_as: Option<u32>,
    pub(super) peer_type: Option<PeerType>,
    pub(super) interface: Option<Arc<str>>,
    /// `interface range`.
    pub(super) interfaces: Option<At>,
    /// `direct` is 0.
    pub(super) multihop: Option<u8>,
    pub(super) cluster_id: Option<u32>,
    pub(super) dynamic_name: Option<Arc<str>>,
    pub(super) switches: Vec<(Switch, bool, At)>,
    pub(super) numbers: Vec<(Number, u32, At)>,
    /// `error wait time`.
    pub(super) error_wait: Option<(u32, u32)>,
    /// `disable after cease`, for some or all of the reasons.
    /// For which subcodes (RFC 4486 §4); none is any.
    pub(super) after_cease: Option<Vec<u8>>,
    /// `allow local as`: how many times.
    pub(super) allow_local_as: Option<u32>,
    pub(super) restart: Option<Restart>,
    pub(super) long_lived: Option<Restart>,
    pub(super) authentication: Option<Auth>,
    pub(super) password: Option<Arc<str>>,
    pub(super) keys: Vec<Key>,
    pub(super) role: Option<Role>,
    pub(super) bfd: Option<UseBfd>,
}

impl Bgp {
    /// Whether `switch` is on, and where the file says so if it does.
    pub(super) fn is_on(&self, switch: Switch) -> bool {
        match self.switches.iter().rev().find(|s| s.0 == switch) {
            Some(s) => s.1,
            None => (SWITCHES.iter()).any(|s| s.1 == switch && s.2),
        }
    }

    /// The number that the file has for it.
    pub(super) fn number(&self, number: Number) -> Option<u32> {
        let found = self.numbers.iter().rev().find(|n| n.0 == number);
        found.map(|n| n.1)
    }
}

/// What a channel of BGP has or has not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Is {
    Secondary,
    Validated,
    Mandatory,
    ExtendedNextHop,
    PathsIn,
    PathsOut,
    AigpOriginate,
}

/// `next hop address`, `add paths` and what else a channel of BGP has.
#[derive(Clone, Debug, Default)]
pub(super) struct OfChannel {
    pub(super) is: Vec<Is>,
    pub(super) next_hop_address: Option<IpAddr>,
    pub(super) import_table: bool,
    pub(super) next_hop_self: Option<For>,
    /// `link local next hop format`.
    pub(super) link_local_format: Option<LinkLocalFormat>,
    pub(super) next_hop_keep: Option<For>,
    /// `gateway recursive`.
    pub(super) recursive: Option<bool>,
    pub(super) aigp: Option<bool>,
    pub(super) cost: Option<u32>,
    pub(super) restart: Option<bool>,
    pub(super) long_lived: Option<bool>,
    pub(super) stale_time: Option<u32>,
    /// Options that there is nothing for here if they are on: their words and where.
    pub(super) not_here: Vec<(&'static str, At)>,
}

impl OfChannel {
    /// Whether it is `what`.
    pub(super) fn is(&self, what: Is) -> bool {
        self.is.contains(&what)
    }

    fn set(&mut self, what: Is, on: bool) {
        self.is.retain(|w| *w != what);
        self.is.extend(on.then_some(what));
    }
}

impl Reader<'_, '_> {
    /// A number from `least` to `most`.
    pub(super) fn bounded(&mut self, least: u32, most: u32) -> Read<u32> {
        let n = self.p.number()?;
        if (least..=most).contains(&n) {
            return Ok(n);
        }
        Err(self
            .p
            .wrong(format!("Value {n} out of range ({least}-{most})")))
    }

    fn port(&mut self) -> Read<u16> {
        let n = self.p.number()?;
        let port = u16::try_from(n).ok().filter(|p| *p > 0);
        port.ok_or_else(|| self.p.wrong("Invalid port number"))
    }

    /// `%interface` after an address.
    fn scope(&mut self) -> Read<Option<Arc<str>>> {
        if self.p.words.sign("%")? {
            return Ok(Some(self.p.name()?.into()));
        }
        Ok(None)
    }

    /// Whether an address comes next, or a constant that may be one.
    fn at_address(&mut self) -> Read<bool> {
        Ok(match self.p.words.peek()? {
            Token::Ip4(_) | Token::Ip6(_) | Token::Sign("(") => true,
            Token::Word(w) | Token::Name(w) => matches!(
                self.p.symbols.get(w),
                Some(bgpfc_filter::Symbol::Constant(Value::Ip(_)))
            ),
            _ => false,
        })
    }

    pub(super) fn bgp_option(&mut self, b: &mut Bgp, channels: &mut Vec<Channel>) -> Read<()> {
        if self.bgp_channel(channels)? {
            return Ok(());
        }
        if self.phrase("local role")? {
            let roles = [
                ("peer", Role::Peer),
                ("provider", Role::Provider),
                ("customer", Role::Customer),
                ("rs_server", Role::RouteServer),
                ("rs_client", Role::RouteServerClient),
            ];
            b.role = self.one_of(&roles)?;
            if b.role.is_none() {
                return Err(self.p.words.unexpected("a role")?);
            }
        } else if self.phrase("local")? {
            self.local(b)?;
        } else if self.phrase("neighbor")? {
            self.neighbor(b)?;
        } else if self.phrase("source address")? {
            b.local_address = Some(self.address()?);
        } else if self.phrase("interface range")? {
            b.interfaces = Some(self.p.words.last().clone());
            self.interfaces()?;
        } else if self.phrase("interface")? {
            b.interface = Some(self.p.text()?);
        } else if self.phrase("direct")? {
            b.multihop = Some(0);
        } else if self.phrase("multihop")? {
            b.multihop = Some(if matches!(self.p.words.peek()?, Token::Sign(";")) {
                64
            } else {
                let n = self.bounded(1, 255)?;
                u8::try_from(n).unwrap_or(u8::MAX)
            });
        } else if self.phrase("rr cluster id")? {
            b.cluster_id = Some(self.id()?);
        } else if self.phrase("error wait time")? {
            let least = self.p.number()?;
            self.p.words.expect(",")?;
            b.error_wait = Some((least, self.p.number()?));
        } else if self.phrase("disable after cease")? {
            self.after_cease(b)?;
        } else if self.phrase("allow local as")? {
            b.allow_local_as = Some(if matches!(self.p.words.peek()?, Token::Sign(";")) {
                u32::MAX
            } else {
                self.p.number()?
            });
        } else if !self.bgp_security(b)? && !self.bgp_setting(b)? {
            return Err(self.p.words.unexpected("an option of BGP")?);
        }
        Ok(())
    }

    fn after_cease(&mut self, b: &mut Bgp) -> Read<()> {
        if !self.p.words.sign("{")? {
            b.after_cease = self.switch()?.then(Vec::new);
            return Ok(());
        }
        let reasons = [
            ("cease", 0),
            ("prefix limit hit", 1),
            ("administrative shutdown", 2),
            ("peer deconfigured", 3),
            ("administrative reset", 4),
            ("connection rejected", 5),
            ("configuration change", 6),
            ("connection collision", 7),
            ("out of resources", 8),
        ];
        let mut subcodes = Vec::new();
        loop {
            match self.one_of(&reasons)? {
                Some(subcode) => subcodes.push(subcode),
                None => return Err(self.p.words.unexpected("a reason of a Cease")?),
            }
            if self.p.words.sign("}")? {
                break;
            }
            self.p.words.expect(",")?;
        }
        b.after_cease = Some(subcodes);
        Ok(())
    }

    /// Passwords, graceful restart and BFD.
    fn bgp_security(&mut self, b: &mut Bgp) -> Read<bool> {
        if self.phrase("authentication")? {
            let kinds = [("none", Auth::None), ("md5", Auth::Md5), ("ao", Auth::Ao)];
            b.authentication = self.one_of(&kinds)?;
            if b.authentication.is_none() {
                return Err(self.p.words.unexpected("NONE or MD5 or AO")?);
            }
        } else if self.phrase("password")? {
            b.password = Some(self.p.text()?);
        } else if self.phrase("keys")? {
            self.keys(b)?;
        } else if matches!(self.p.words.peek_at(2)?, Token::Word(w) if w == "time") {
            return Ok(false);
        } else if self.phrase("graceful restart")? {
            b.restart = Some(self.restart()?);
        } else if self.phrase("long lived graceful restart")? {
            b.long_lived = Some(self.restart()?);
        } else if self.phrase("bfd graceful")? {
            b.bfd = Some(UseBfd::On);
            self.note("a session that BFD ends is restarted as BGP has it, gracefully or not");
        } else if self.phrase("bfd")? {
            b.bfd = Some(if self.p.words.sign("{")? {
                UseBfd::With(Box::new(self.bfd_options()?))
            } else if self.switch()? {
                UseBfd::On
            } else {
                UseBfd::Off
            });
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn restart(&mut self) -> Read<Restart> {
        if self.phrase("aware")? {
            return Ok(Restart::Aware);
        }
        Ok(if self.switch()? {
            Restart::On
        } else {
            Restart::Off
        })
    }

    /// One of [`SWITCHES`] or [`NUMBERS`].
    fn bgp_setting(&mut self, b: &mut Bgp) -> Read<bool> {
        if self.phrase("dynamic name")? {
            if self.phrase("digits")? {
                let n = self.bounded(0, 10)?;
                let at = self.p.words.last().clone();
                b.numbers.push((Number::NameDigits, n, at));
            } else {
                b.dynamic_name = Some(self.p.text()?);
            }
            return Ok(true);
        }
        for (words, switch, _) in SWITCHES {
            if self.phrase(words)? {
                let at = self.p.words.last().clone();
                let on = self.switch()?;
                b.switches.push((switch, on, at));
                return Ok(true);
            }
        }
        for (words, number, least, most) in NUMBERS {
            if self.phrase(words)? {
                let at = self.p.words.last().clone();
                let n = self.bounded(least, most)?;
                if number == Number::HoldTime && (1..3).contains(&n) {
                    return Err(self.p.wrong("Hold time must be in range 3-65535 or zero"));
                }
                b.numbers.push((number, n, at));
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn local(&mut self, b: &mut Bgp) -> Read<()> {
        if self.at_address()? {
            b.local_address = Some(self.address()?);
            if let Some(interface) = self.scope()? {
                b.interface = Some(interface);
            }
        }
        loop {
            if self.phrase("port")? {
                b.local_port = Some(self.port()?);
            } else if self.phrase("as")? {
                b.local_as = Some(self.p.number()?);
            } else {
                return Ok(());
            }
        }
    }

    fn neighbor(&mut self, b: &mut Bgp) -> Read<()> {
        let is_range = self.phrase("range")?;
        if is_range || self.at_address()? {
            if b.neighbor.is_some() || b.range.is_some() {
                return Err(self
                    .p
                    .wrong("Only one neighbor per BGP instance is allowed"));
            }
            if is_range {
                let Value::Net(Net::Ip(p)) = self.p.value()? else {
                    return Err(self.p.wrong("IP prefix expected"));
                };
                b.range = Some(p);
            } else {
                b.neighbor = Some(self.address()?);
                if let Some(interface) = self.scope()? {
                    b.interface = Some(interface);
                }
            }
        }
        loop {
            if self.phrase("port")? {
                b.port = Some(self.port()?);
            } else if self.phrase("as")? {
                b.remote_as = Some(self.p.number()?);
            } else if self.phrase("internal")? {
                b.peer_type = Some(PeerType::Internal);
            } else if self.phrase("external")? {
                b.peer_type = Some(PeerType::External);
            } else if self.phrase("onlink")? {
                let at = self.p.words.last().clone();
                b.switches.push((Switch::OnLink, true, at));
            } else {
                return Ok(());
            }
        }
    }

    fn keys(&mut self, b: &mut Bgp) -> Read<()> {
        self.p.words.expect("{")?;
        b.keys.clear();
        while !self.p.words.sign("}")? {
            if !self.phrase("key")? {
                return Err(self.p.words.unexpected("KEY")?);
            }
            self.p.words.expect("{")?;
            let mut key = Key::default();
            while !self.p.words.sign("}")? {
                self.key_option(&mut key)?;
                self.p.words.expect(";")?;
            }
            self.p.words.expect(";")?;
            if key.preferred && key.deprecated {
                return Err(self.p.wrong("Key cannot be both preferred and deprecated"));
            }
            let what = match &key {
                Key { send_id: None, .. } => "No key Send ID",
                Key { recv_id: None, .. } => "No key Recv ID",
                Key { secret, .. } if secret.is_empty() => "No secret defined for a key",
                _ => {
                    b.keys.push(key);
                    continue;
                }
            };
            return Err(self.p.wrong(what));
        }
        for (i, k) in b.keys.iter().enumerate() {
            let before = &b.keys[..i];
            if before
                .iter()
                .any(|o| o.send_id == k.send_id || o.recv_id == k.recv_id)
            {
                return Err(self.p.wrong("Multiple keys with one Send ID or Recv ID"));
            }
        }
        Ok(())
    }

    fn key_option(&mut self, key: &mut Key) -> Read<()> {
        let id = |r: &mut Self| -> Read<Option<u8>> { Ok(u8::try_from(r.bounded(0, 255)?).ok()) };
        if self.phrase("id")? {
            key.send_id = id(self)?;
            key.recv_id = key.send_id;
        } else if self.phrase("send id")? {
            key.send_id = id(self)?;
        } else if self.phrase("recv id")? {
            key.recv_id = id(self)?;
        } else if self.phrase("algorithm")? {
            let known = [
                "keyed md5",
                "keyed sha1",
                "keyed sha256",
                "keyed sha384",
                "keyed sha512",
                "hmac md5",
                "hmac sha1",
                "hmac sha224",
                "hmac sha256",
                "hmac sha384",
                "hmac sha512",
                "cmac aes128",
            ]
            .map(|a| (a, a));
            key.algorithm = self.one_of(&known)?;
            if key.algorithm.is_none() {
                return Err(self.p.words.unexpected("an algorithm")?);
            }
        } else if self.phrase("secret")? {
            key.secret = self.secret()?;
        } else if self.phrase("preferred")? {
            key.preferred = true;
        } else if self.phrase("deprecated")? {
            key.deprecated = true;
        } else {
            return Err(self.p.words.unexpected("an option of a key")?);
        }
        Ok(())
    }

    /// A key as text or as octets.
    pub(super) fn secret(&mut self) -> Read<Vec<u8>> {
        match self.p.value()? {
            Value::Text(t) => Ok(t.as_bytes().to_vec()),
            Value::Bytes(b) => Ok(b.to_vec()),
            _ => Err(self.p.wrong("String or bytestring expected")),
        }
    }

    /// A channel of BGP, if one comes next.
    fn bgp_channel(&mut self, channels: &mut Vec<Channel>) -> Read<bool> {
        // `neighbors` is a channel, `neighbor` is not.
        if self.phrase("neighbors")? {
            return Err(self.p.wrong("bgpfc finds no neighbors by router discovery"));
        }
        if self.mpls_channel(channels)? {
            return Ok(true);
        }
        let kinds = [
            "ipv4 multicast",
            "ipv6 multicast",
            "ipv4 mpls",
            "ipv6 mpls",
            "vpn4 mpls",
            "vpn6 mpls",
            "vpn4 multicast",
            "vpn6 multicast",
            "ipv4",
            "ipv6",
            "flow4",
            "flow6",
            "evpn",
        ]
        .map(|k| (k, k));
        let Some(name) = self.one_of(&kinds)? else {
            return Ok(false);
        };
        if name.ends_with("multicast") {
            return Err(self.p.wrong("bgpfc has no multicast routes"));
        }
        let kind = name.split(' ').next().and_then(super::read::net);
        self.named_channel(name, kind.unwrap_or(0), channels, true)?;
        Ok(true)
    }

    fn whom(&mut self) -> Read<For> {
        if let Some(f) = self.one_of(&[("ibgp", For::Internal), ("ebgp", For::External)])? {
            return Ok(f);
        }
        Ok(if self.switch()? { For::All } else { For::None })
    }

    pub(super) fn bgp_channel_option(&mut self, c: &mut Channel) -> Read<bool> {
        let b = &mut c.bgp;
        if self.phrase("next hop self")? {
            b.next_hop_self = Some(self.whom()?);
        } else if self.phrase("next hop keep")? {
            b.next_hop_keep = Some(self.whom()?);
        } else if self.phrase("next hop address")? {
            b.next_hop_address = Some(self.address()?);
        } else if self.phrase("next hop prefer")? {
            if self.one_of(&[("global", ()), ("local", ())])?.is_none() {
                return Err(self.p.words.unexpected("GLOBAL or LOCAL")?);
            }
            self.note("a next hop with both addresses is resolved by its link-local one");
        } else if self.phrase("link local next hop format")? {
            let formats = [
                ("native", LinkLocalFormat::Native),
                ("single", LinkLocalFormat::Single),
                ("double", LinkLocalFormat::Double),
            ];
            let format = self.one_of(&formats)?;
            if format.is_none() {
                return Err(self.p.words.unexpected("NATIVE or SINGLE or DOUBLE")?);
            }
            b.link_local_format = format;
        } else if self.phrase("missing lladdr")? {
            if self
                .one_of(&[("self", ()), ("drop", ()), ("ignore", ())])?
                .is_none()
            {
                return Err(self.p.words.unexpected("SELF or DROP or IGNORE")?);
            }
        } else if self.phrase("gateway direct")? {
            b.recursive = Some(false);
        } else if self.phrase("gateway recursive")? {
            b.recursive = Some(true);
        } else if self.phrase("secondary")? {
            b.set(Is::Secondary, self.switch()?);
        } else if self.phrase("validate")? {
            b.set(Is::Validated, self.switch()?);
        } else if self.phrase("mandatory")? {
            b.set(Is::Mandatory, self.switch()?);
        } else if self.phrase("extended next hop")? {
            b.set(Is::ExtendedNextHop, self.switch()?);
        } else if self.phrase("add paths")? {
            let ways = [("rx", (true, false)), ("tx", (false, true))];
            let (paths_in, paths_out) = if let Some(way) = self.one_of(&ways)? {
                way
            } else {
                let on = self.switch()?;
                (on, on)
            };
            b.set(Is::PathsIn, paths_in);
            b.set(Is::PathsOut, paths_out);
        } else if self.phrase("igp table")? {
            self.igp_table()?;
        } else if self.phrase("base table")? {
            self.table_name(0)?;
            self.note("flow specifications are validated with the routes of the first tables");
        } else {
            return self.rare_channel_option(c);
        }
        Ok(true)
    }

    fn rare_channel_option(&mut self, c: &mut Channel) -> Read<bool> {
        let b = &mut c.bgp;
        for words in [
            "require extended next hop",
            "require add paths",
            "ignore otc",
        ] {
            if self.phrase(words)? {
                let at = self.p.words.last().clone();
                if self.switch()? {
                    b.not_here.push((words, at));
                }
                return Ok(true);
            }
        }
        for words in ["min long lived stale time", "max long lived stale time"] {
            if self.phrase(words)? {
                let at = self.p.words.last().clone();
                self.bounded(0, 0xff_ffff)?;
                b.not_here.push((words, at));
                return Ok(true);
            }
        }
        if self.phrase("import table")? {
            // The routes that a filter accepts are there as they came anyway.
            b.import_table = self.switch()?;
        } else if self.phrase("export table")? {
            self.switch()?;
        } else if self.phrase("export settle time")? {
            self.time()?;
            self.time()?;
        } else if self.phrase("aigp originate")? {
            b.aigp = Some(true);
            b.set(Is::AigpOriginate, true);
        } else if self.phrase("aigp")? {
            b.aigp = Some(self.switch()?);
            b.set(Is::AigpOriginate, false);
        } else if self.phrase("cost")? {
            b.cost = Some(self.bounded(1, u32::MAX)?);
        } else if self.phrase("graceful restart")? {
            b.restart = Some(self.switch()?);
        } else if self.phrase("long lived graceful restart")? {
            b.long_lived = Some(self.switch()?);
        } else if self.phrase("long lived stale time")? {
            b.stale_time = Some(self.bounded(0, 0xff_ffff)?);
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}
