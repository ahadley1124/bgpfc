//! The file of the IGP daemon ([`crate::igp`]).
//!
//! Implements: RFC 2328 §C (the parameters of an area and an interface, with their
//! bounds); RFC 5838 §2.1 (which Instance ID is for which family); RFC 5340 §C.1, §C.3.

use std::net::Ipv4Addr;
use std::str::FromStr;

use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::Afi;

use super::{FILE_START, Lowerer, Named, Once};
use crate::ast::FibMode;
use crate::igp::{
    Algorithm, Area, AreaKind, Auth, Config, Fib, Key, LinkKind, Metric, Nssa, Ospf, OspfInterface,
    Packets, Pair, Redistribute, Restart, Role, Statics, Stub,
};
use crate::parser::{Arg, Statement};

/// The largest metric there is (RFC 2328 §B, `LSInfinity`, less one).
const MAX_METRIC: u32 = 0xff_fffe;
/// Mbit/s: a link of 100 Gbit/s costs 1.
pub(super) const REFERENCE_BANDWIDTH: u32 = 100_000;
/// Routes that a `redistribute` takes unless it says otherwise.
const MAXIMUM: u32 = 10_000;

impl Lowerer {
    pub(super) fn igp_file(&mut self, statements: &[Statement]) -> Option<Config> {
        let mut router_id = Once::new("router-id");
        let mut log_level = Once::new("log");
        let mut netns = Once::new("netns");
        let mut socket = Once::new("control");
        let mut fib = Once::new("fib");
        let mut named = Named::default();
        let mut isis = Once::new("isis");
        let mut ospf: Vec<Ospf> = Vec::new();
        for s in statements {
            match s.keyword.as_str() {
                "router-id" => router_id.read(self, s, Lowerer::router_id),
                "log" => log_level.read(self, s, Lowerer::log),
                "netns" => netns.read(self, s, Lowerer::netns),
                "control" => socket.read(self, s, Lowerer::igp_control),
                "fib" => fib.read(self, s, Lowerer::igp_fib),
                "prefix-list" => self.named(s, &mut named),
                "ospf" => {
                    let Some(new) = self.ospf(s) else { continue };
                    let same = |o: &Ospf| (o.version, o.instance) == (new.version, new.instance);
                    if ospf.iter().any(same) {
                        self.err(s.pos, "another `ospf` has this version and instance");
                    }
                    ospf.push(new);
                }
                "isis" => isis.read(self, s, Lowerer::isis),
                _ => self.unknown(s, "the configuration"),
            }
        }
        if !router_id.seen {
            self.err(FILE_START, "`router-id` is required");
        }
        let isis = isis.value;
        let all = ospf.iter().flat_map(|o| &o.redistribute);
        let all = all.chain(isis.iter().flat_map(|i| &i.redistribute));
        let wanted = all.map(|r| (r.pos, r.prefix_list.as_ref()));
        let leaked = isis
            .iter()
            .map(|i| (i.pos, i.leak.as_ref().and_then(Option::as_ref)));
        for (pos, name) in wanted.chain(leaked) {
            let known = |n: &&String| named.prefix_lists.iter().any(|l| l.name == **n);
            if let Some(name) = name.filter(|n| !known(n)) {
                self.err(pos, format!("prefix-list `{name}` is not defined"));
            }
        }
        let [socket, bird_socket] = socket.value.unwrap_or_default();
        Some(Config {
            router_id: router_id.value?.to_u32().into(),
            log_level: log_level.value.unwrap_or(bgpfc_log::Level::Info),
            netns: netns.value,
            socket,
            bird_socket,
            fib: fib.value.unwrap_or_default(),
            prefix_lists: named.prefix_lists,
            ospf,
            isis,
            rip: Vec::new(),
            radv: Vec::new(),
            babel: Vec::new(),
        })
    }

    /// The two sockets.
    fn igp_control(&mut self, s: &Statement) -> Option<[Option<std::path::PathBuf>; 2]> {
        let mut socket = Once::new("socket");
        let mut bird = Once::new("bird-socket");
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "socket" => socket.read(self, t, Lowerer::path),
                "bird-socket" => bird.read(self, t, Lowerer::path),
                _ => self.unknown(t, "`control`"),
            }
        }
        Some([socket.value, bird.value])
    }

    fn igp_fib(&mut self, s: &Statement) -> Option<Fib> {
        let mut fib = Fib::default();
        for t in self.block(s, 0)? {
            match t.keyword.as_str() {
                "mode" => {
                    let known = [("dry-run", FibMode::DryRun), ("install", FibMode::Install)];
                    fib.mode = self.one_of(t, &known).unwrap_or(fib.mode);
                }
                "table" => fib.table = self.fib_table(t).unwrap_or(fib.table),
                "metric" => match &t.args[..] {
                    [n] | [n, _] if t.block.is_none() => {
                        let value = self.number(n, 1..=0x7fff_ffff);
                        fib.metric = value.unwrap_or(fib.metric);
                        if let Some(more) = t.args.get(1) {
                            fib.plus_cost = more.value == "plus-cost";
                            if !fib.plus_cost {
                                self.err(more.pos, format!("`{}` is not `plus-cost`", more.value));
                            }
                        }
                    }
                    _ => self.err(t.pos, "`metric` takes a number and `plus-cost`"),
                },
                _ => self.unknown(t, "`fib`"),
            }
        }
        Some(fib)
    }

    /// A number within `range`.
    pub(super) fn number<T>(&mut self, a: &Arg, range: std::ops::RangeInclusive<T>) -> Option<T>
    where
        T: FromStr + PartialOrd + std::fmt::Display,
    {
        let what = format!("a number from {} to {}", range.start(), range.end());
        let found = a.value.parse().ok().filter(|n| range.contains(n));
        if found.is_none() {
            self.err(a.pos, format!("`{}` is not {what}", a.value));
        }
        found
    }

    pub(super) fn number_of<T>(
        &mut self,
        t: &Statement,
        range: std::ops::RangeInclusive<T>,
    ) -> Option<T>
    where
        T: FromStr + PartialOrd + std::fmt::Display,
    {
        let a = self.arg(t)?.clone();
        self.number(&a, range)
    }

    /// The one of `known` that the statement names.
    pub(super) fn one_of<T: Copy>(&mut self, t: &Statement, known: &[(&str, T)]) -> Option<T> {
        let a = self.arg(t)?.clone();
        let found = known.iter().find(|(name, _)| *name == a.value);
        if found.is_none() {
            let names: Vec<_> = known.iter().map(|(name, _)| format!("`{name}`")).collect();
            self.err(
                a.pos,
                format!("`{}` is not {}", a.value, names.join(" or ")),
            );
        }
        found.map(|(_, value)| *value)
    }

    /// An area number, or an address that stands for one (RFC 2328 §C.2).
    fn area_id(&mut self, a: &Arg) -> Option<Ipv4Addr> {
        let number = a.value.parse::<u32>().ok().map(Ipv4Addr::from);
        let id = number.or_else(|| a.value.parse().ok());
        if id.is_none() {
            self.err(a.pos, format!("`{}` is not an area", a.value));
        }
        id
    }

    /// `ospf [v2|v3] { ... }`.
    fn ospf(&mut self, s: &Statement) -> Option<Ospf> {
        let version = match &s.args[..] {
            [] => 2,
            [a] if a.value == "v2" => 2,
            [a] if a.value == "v3" => 3,
            _ => {
                self.err(s.pos, "`ospf` takes `v2` or `v3`, and a block");
                return None;
            }
        };
        let block = self.block(s, s.args.len())?;
        let mut afi = Once::new("family");
        let mut instance = Once::new("instance");
        let mut out = Ospf {
            pos: s.pos,
            name: None,
            merge_externals: true,
            rfc1583: false,
            restart: Restart::None,
            role: Role::Plain,
            version,
            afi: if version == 2 { Afi::Ipv4 } else { Afi::Ipv6 },
            instance: 0,
            reference_bandwidth: REFERENCE_BANDWIDTH,
            max_paths: 16,
            stub_router: false,
            redistribute: Vec::new(),
            default_route: None,
            areas: Vec::new(),
        };
        for t in block {
            match t.keyword.as_str() {
                "family" if version == 3 => {
                    let known = [("ipv4", Afi::Ipv4), ("ipv6", Afi::Ipv6)];
                    afi.read(self, t, |l, t| l.one_of(t, &known));
                }
                "instance" if version == 3 => {
                    instance.read(self, t, |l, t| Some((l.number_of(t, 0..=255u8)?, t.pos)));
                }
                "family" | "instance" => {
                    let what = &t.keyword;
                    self.err(t.pos, format!("`{what}` is of `ospf v3` alone"));
                }
                "reference-bandwidth" => {
                    let n = self.number_of(t, 1..=u32::MAX);
                    out.reference_bandwidth = n.unwrap_or(out.reference_bandwidth);
                }
                "maximum-paths" => {
                    out.max_paths = self.number_of(t, 1..=64).unwrap_or(out.max_paths);
                }
                "stub-router" => out.stub_router = self.yes_no(t).unwrap_or_default(),
                "redistribute" => out.redistribute.extend(self.igp_redistribute(t, true)),
                "default-route" => {
                    let default = self.external_metric(t, "`default-route`", true, |_, _| false);
                    out.default_route = Some(default);
                }
                "area" => {
                    let Some(area) = self.ospf_area(t, version) else {
                        continue;
                    };
                    if out.areas.iter().any(|a| a.id == area.id) {
                        self.err(t.pos, format!("area {} is defined twice", area.id));
                    }
                    out.areas.push(area);
                }
                _ => self.unknown(t, "`ospf`"),
            }
        }
        out.afi = afi.value.unwrap_or(out.afi);
        // RFC 5838 §2.1: 0 to 31 for IPv6 unicast, 64 to 95 for IPv4 unicast.
        let (first, last) = match out.afi {
            Afi::Ipv4 if version == 3 => (64, 95),
            _ => (0, 31),
        };
        out.instance = instance.value.map_or(first, |(n, _)| n);
        if let Some((n, pos)) = instance.value
            && !(first..=last).contains(&n)
        {
            let message = format!("instances of this family are {first} to {last}, not {n}");
            self.err(pos, message + " (RFC 5838 §2.1)");
        }
        self.check_areas(&out);
        Some(out)
    }

    fn check_areas(&mut self, o: &Ospf) {
        if o.areas.is_empty() {
            self.err(o.pos, "`ospf` has no `area`");
        }
        let mut seen: Vec<&str> = Vec::new();
        for i in o.areas.iter().flat_map(|a| &a.interfaces) {
            if seen.contains(&i.name.as_str()) {
                self.err(i.pos, format!("interface `{}` is in two places", i.name));
            }
            seen.push(&i.name);
        }
        for area in o.areas.iter().filter(|a| a.kind != AreaKind::Normal) {
            if area.id == Ipv4Addr::UNSPECIFIED {
                self.err(area.pos, "the backbone is no stub area (RFC 2328 §3.6)");
            }
        }
        for area in &o.areas {
            let strange = |(p, _): &&(Prefix, bool)| p.afi() != o.afi;
            if let Some((p, _)) = area.ranges.iter().find(strange) {
                self.err(area.pos, format!("range {p} is not of the family"));
            }
        }
    }

    /// `PROTOCOL... { ... }`.
    pub(super) fn igp_redistribute(&mut self, s: &Statement, ospf: bool) -> Option<Redistribute> {
        let names = Statement {
            block: None,
            ..s.clone()
        };
        let protocols = self.igp_protocols(&names, ospf);
        let mut prefix_list = Once::new("prefix-list");
        let mut maximum = Once::new("maximum");
        let metric = self.external_metric(s, "`redistribute`", ospf, |l, t| {
            match t.keyword.as_str() {
                "prefix-list" => {
                    prefix_list.read(l, t, |l, t| l.arg(t).map(|a| a.value.clone()));
                }
                "maximum" => maximum.read(l, t, |l, t| l.number_of(t, 1..=u32::MAX)),
                _ => return false,
            }
            true
        });
        Some(Redistribute {
            pos: s.pos,
            protocols: protocols?,
            prefix_list: prefix_list.value,
            maximum: maximum.value.unwrap_or(MAXIMUM),
            metric,
        })
    }

    /// `metric`, `tag` and, of OSPF, `type`, in a block or not at all; `other` takes what
    /// else may be there.
    pub(super) fn external_metric(
        &mut self,
        s: &Statement,
        context: &str,
        ospf: bool,
        mut other: impl FnMut(&mut Lowerer, &Statement) -> bool,
    ) -> Metric {
        let mut out = Metric {
            metric: 20,
            type_2: true,
            tag: 0,
        };
        for t in s.block.iter().flatten() {
            match t.keyword.as_str() {
                "metric" => out.metric = self.number_of(t, 0..=MAX_METRIC).unwrap_or(out.metric),
                "type" if ospf => {
                    let known = [("1", false), ("2", true)];
                    out.type_2 = self.one_of(t, &known).unwrap_or(out.type_2);
                }
                "tag" => out.tag = self.number_of(t, 0..=u32::MAX).unwrap_or(out.tag),
                _ if other(self, t) => {}
                _ => self.unknown(t, context),
            }
        }
        out
    }

    /// `area ID { ... }`.
    fn ospf_area(&mut self, s: &Statement, version: u8) -> Option<Area> {
        let block = self.block(s, 1)?;
        let id = self.area_id(&s.args[0]);
        let mut kind = Once::new("stub` or `nssa");
        let mut ranges = Vec::new();
        let mut interfaces = Vec::new();
        for t in block {
            match t.keyword.as_str() {
                "stub" => kind.read(self, t, |l, t| l.stub(t).map(AreaKind::Stub)),
                "nssa" => kind.read(self, t, |l, t| {
                    let stub = l.stub(t)?;
                    // RFC 3101 §2.4.
                    let default = Metric {
                        metric: stub.default_cost,
                        type_2: true,
                        tag: 0,
                    };
                    Some(AreaKind::Nssa(Nssa {
                        stub,
                        default: Some(default),
                        always_translates: false,
                        stability: Nssa::STABILITY,
                    }))
                }),
                "range" => ranges.extend(self.range(t)),
                "interface" => interfaces.extend(self.ospf_interface(t, version)),
                _ => self.unknown(t, "an `area`"),
            }
        }
        Some(Area {
            pos: s.pos,
            id: id?,
            kind: kind.value.unwrap_or(AreaKind::Normal),
            ranges,
            externals: Vec::new(),
            stubnets: Vec::new(),
            interfaces,
            virtual_links: Vec::new(),
        })
    }

    fn stub(&mut self, s: &Statement) -> Option<Stub> {
        if !s.args.is_empty() {
            self.err(s.pos, format!("`{}` takes no arguments", s.keyword));
            return None;
        }
        let mut out = Stub {
            summaries: true,
            default_cost: 1,
        };
        for t in s.block.iter().flatten() {
            match t.keyword.as_str() {
                "no-summary" => out.summaries = self.args(t, 0).is_none(),
                "default-cost" => {
                    let cost = self.number_of(t, 0..=MAX_METRIC);
                    out.default_cost = cost.unwrap_or(out.default_cost);
                }
                _ => self.unknown(t, "a `stub` or `nssa`"),
            }
        }
        Some(out)
    }

    fn range(&mut self, t: &Statement) -> Option<(Prefix, bool)> {
        match (&t.args[..], &t.block) {
            ([p], None) => Some((self.parse(p, "a prefix (`address/length`)")?, true)),
            ([p, no], None) if no.value == "not-advertise" => {
                Some((self.parse(p, "a prefix (`address/length`)")?, false))
            }
            _ => {
                self.err(t.pos, "`range` takes a prefix and `not-advertise`");
                None
            }
        }
    }

    /// `interface NAME;` or `interface NAME { ... }`.
    fn ospf_interface(&mut self, s: &Statement, version: u8) -> Option<OspfInterface> {
        let [name] = &s.args[..] else {
            self.err(s.pos, "`interface` takes one name");
            return None;
        };
        let mut hello = Once::new("hello-interval");
        let mut dead = Once::new("dead-interval");
        let mut out = OspfInterface {
            pos: s.pos,
            name: name.value.clone(),
            among: Vec::new(),
            instance: None,
            cost: None,
            kind: None,
            hello: 10,
            dead: 40,
            wait: None,
            retransmit: 5,
            delay: 1,
            priority: 1,
            ignore_mtu: false,
            bfd: false,
            packets: Packets::default(),
            pair: Pair::default(),
            needs_link: true,
            weight: 1,
            statics: Statics::default(),
            auth: Auth::None,
        };
        for t in s.block.iter().flatten() {
            match t.keyword.as_str() {
                // RFC 2328 §C.3: "The interface output cost must always be greater
                // than 0", and 65535 is for routers that are gone around.
                "cost" => out.cost = self.number_of(t, 1..=65_534),
                "type" => {
                    let known = [
                        ("broadcast", LinkKind::Broadcast),
                        ("point-to-point", LinkKind::PointToPoint),
                        ("passive", LinkKind::Passive),
                    ];
                    out.kind = self.one_of(t, &known);
                }
                "hello-interval" => hello.read(self, t, |l, t| l.number_of(t, 1..=65_535)),
                "dead-interval" => dead.read(self, t, |l, t| l.number_of(t, 2..=65_535)),
                "retransmit-interval" => {
                    out.retransmit = self.number_of(t, 1..=3600).unwrap_or(out.retransmit);
                }
                "transmit-delay" => out.delay = self.number_of(t, 1..=3600).unwrap_or(out.delay),
                "priority" => out.priority = self.number_of(t, 0..=255).unwrap_or(out.priority),
                "ignore-mtu" => out.ignore_mtu = self.yes_no(t).unwrap_or_default(),
                "password-file" | "key" => self.igp_auth(t, Some(version), &mut out.auth),
                _ => self.unknown(t, "an `interface`"),
            }
        }
        out.hello = hello.value.unwrap_or(out.hello);
        out.dead = dead.value.unwrap_or(u32::from(out.hello) * 4).min(65_535);
        if out.dead <= u32::from(out.hello) {
            self.err(
                s.pos,
                "`dead-interval` has to be longer than `hello-interval`",
            );
        }
        Some(out)
    }

    /// `password-file` or one `key`, added to `auth`, of an OSPF of `version` or of IS-IS.
    pub(super) fn igp_auth(&mut self, t: &Statement, version: Option<u8>, auth: &mut Auth) {
        let both = |l: &mut Lowerer| {
            l.err(t.pos, "there is one `password-file`, or keys");
        };
        if t.keyword == "password-file" {
            if version == Some(3) {
                self.err(t.pos, "`password-file` is of version 2 alone; use a `key`");
            }
            match (&auth, self.path(t)) {
                (Auth::None, Some(path)) => *auth = Auth::Password(path),
                (_, Some(_)) => both(self),
                (_, None) => {}
            }
            return;
        }
        let Some(key) = self.igp_key(t, version) else {
            return;
        };
        match auth {
            Auth::None => *auth = Auth::Keys(vec![key]),
            Auth::Keys(keys) if keys.iter().any(|k| k.id == key.id) => {
                self.err(t.pos, format!("two keys have the number {}", key.id));
            }
            Auth::Keys(keys) => keys.push(key),
            Auth::Password(_) | Auth::Plain(_) => both(self),
        }
    }

    /// `key ID { ... }`.
    fn igp_key(&mut self, s: &Statement, version: Option<u8>) -> Option<Key> {
        let block = self.block(s, 1)?;
        // RFC 2328 §D.3 has eight bits for it, RFC 7166 §4.1 and RFC 5310 §3.1 sixteen.
        let last = if version == Some(2) { 255 } else { 65_535 };
        let id = self.number(&s.args[0].clone(), 0..=last);
        let mut algorithm = Once::new("algorithm");
        let mut secret_file = Once::new("secret-file");
        let mut hex = Once::new("secret-format");
        for t in block {
            match t.keyword.as_str() {
                "algorithm" => {
                    let known = [
                        ("hmac-sha-256", Algorithm::HmacSha256),
                        ("hmac-sha-1", Algorithm::HmacSha1),
                        ("hmac-sha-384", Algorithm::HmacSha384),
                        ("hmac-sha-512", Algorithm::HmacSha512),
                        ("md5", Algorithm::Md5),
                    ];
                    // RFC 7166 §4.3 has no MD5.
                    let known = &known[..if version == Some(3) { 4 } else { 5 }];
                    algorithm.read(self, t, |l, t| l.one_of(t, known));
                }
                "secret-file" => secret_file.read(self, t, Lowerer::path),
                "secret-format" => hex.read(self, t, Lowerer::secret_format),
                _ => self.unknown(t, "a `key`"),
            }
        }
        if !secret_file.seen {
            self.err(s.pos, "`key` needs a `secret-file`");
        }
        Some(Key {
            id: id?,
            algorithm: algorithm.value.unwrap_or_default(),
            secret_file: secret_file.value?,
            hex: hex.value.unwrap_or(false),
            secret: None,
            signs: Key::EVER,
            accepted: Key::EVER,
        })
    }
}

/// Lower the statements of the IGP daemon's file.
pub(crate) fn lower_igp(
    statements: &[Statement],
) -> Result<Config, Vec<crate::error::ConfigError>> {
    let mut l = Lowerer::new();
    let config = l.igp_file(statements);
    match config {
        Some(config) if l.errors.is_empty() => Ok(config),
        _ => Err(l.errors),
    }
}
