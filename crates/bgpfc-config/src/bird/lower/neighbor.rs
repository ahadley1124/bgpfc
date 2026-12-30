//! `bgp` protocols as neighbors.

use crate::bird::Numbered;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::{NonZeroU8, NonZeroU32};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bgpfc_wire::capability::{Capability, GracefulRestart as RestartCapability};
use bgpfc_wire::role::{LocalRole, Role};
use bgpfc_wire::scope;
use bgpfc_wire::types::{AddressFamily, Asn, ClusterId, HoldTime, RestartTime};

use super::super::bgp::{self, Bgp, For, Is, Number, PeerType, Restart, SWITCHES, Switch, UseBfd};
use super::super::others::BfdOptions;
use super::super::password::Password;
use super::super::read::{Channel, Kind, Limit, LimitAction, Protocol, Through, takes};
use super::super::{Before, ChannelFilter, Here, NextHop};
use super::labels::giving;
use super::{Lower, family, same_kind};
use crate::ast::{
    self, AddPathSend, Also, AoAlgorithm, AoChain, AoKey, Authentication, Bfd, BfdAuth, BfdKey,
    BfdMethod, Confederation, DynamicNeighbors, GracefulRestart, Key, LimitOn, LinkLocalFormat,
    LocalAs, MaximumPrefix, Neighbor, SendHoldTime, Waits,
};

/// The port of BGP.
const PORT: u16 = 179;

/// What the switches that bgpfcd has nothing for would have to be, and why.
const FIXED: [(Switch, bool, &str); 3] = [
    (
        Switch::DisableRx,
        false,
        "bgpfcd reads what its neighbors send",
    ),
    (
        Switch::FourOctets,
        true,
        "bgpfcd always has AS numbers of four octets",
    ),
    (
        Switch::Capabilities,
        true,
        "bgpfcd always advertises its capabilities",
    ),
];

/// A neighbor that says nothing of itself but what it has to.
fn usual() -> Option<&'static Neighbor> {
    static USUAL: OnceLock<Option<Neighbor>> = OnceLock::new();
    let read = || {
        let text = "router-id 192.0.2.1; local-as 64512; policy P {} neighbor 192.0.2.2 { \
                    remote-as 64513; import P; export P; }";
        crate::parse_str("", text).ok()?.neighbors.pop()
    };
    USUAL.get_or_init(read).as_ref()
}

impl Lower<'_> {
    /// Every `bgp` protocol.
    pub(super) fn neighbors(&mut self) {
        let all: Vec<(&Protocol, &Bgp)> = (self.protocols())
            .filter_map(|p| match &p.kind {
                Kind::Bgp(b) => Some((p, &**b)),
                _ => None,
            })
            .collect();
        self.ases(&all);
        self.listeners(&all);
        self.reflectors(&all);
        self.comparisons(&all);
        for (p, b) in all {
            if let Some(n) = self.neighbor(p, b) {
                self.one_address(p, &n);
                if self.is_plane && !self.here(p, &n) {
                    continue;
                }
                match b.range {
                    None => self.config.neighbors.push(n),
                    Some(prefix) => {
                        let digits = b.number(Number::NameDigits).unwrap_or(0);
                        let names = Numbered {
                            protocol: Arc::clone(&p.name),
                            name: b.dynamic_name.clone().unwrap_or_else(|| "dynbgp".into()),
                            digits: usize::try_from(digits).unwrap_or(0),
                        };
                        self.bird.numbered.push(names.clone());
                        self.config.dynamic.push(DynamicNeighbors {
                            prefix,
                            limit: 1000,
                            neighbor: n,
                            names: Some(names),
                        });
                    }
                }
            }
        }
    }

    /// Note what of `n` concerns the tables that this is for. Whether it is a neighbor here, which
    /// one with nothing still is in the main configuration, for its session.
    fn here(&mut self, p: &Protocol, n: &Neighbor) -> bool {
        let of = |elsewhere: Option<bool>| -> Vec<AddressFamily> {
            let of = p.channels.iter().filter(|c| c.elsewhere == elsewhere);
            of.filter_map(told).collect()
        };
        let here = Here {
            neighbor: n.scope(),
            own: of(None),
            through: of(Some(true)),
        };
        self.bird.here.push(here);
        !p.channels.is_empty()
    }

    /// Refuse a second neighbor with the address of another, which may be one in another VRF.
    fn one_address(&mut self, p: &Protocol, n: &Neighbor) {
        let is_its =
            |o: &&Neighbor| o.scope() == n.scope() && o.range.is_some() == n.range.is_some();
        let same = self.config.neighbors.iter().find(is_its);
        let vrf = |n: &Neighbor| n.also.iter().any(|a| matches!(a, Also::Vrf(_)));
        if let Some(other) = same.filter(|o| vrf(o) || vrf(n)) {
            let text = format!(
                "bgpfcd tells neighbors apart by their addresses, also those of several VRFs, and \
                 `{}` has that of `{}`",
                p.name,
                other.name.as_deref().unwrap_or_default()
            );
            self.wrong(&p.at, text);
        }
    }

    /// Which AS is ours: that of most neighbors, and the confederation it is in.
    fn ases(&mut self, all: &[(&Protocol, &Bgp)]) {
        let mut count: BTreeMap<u32, usize> = BTreeMap::new();
        for (_, b) in all {
            if let Some(asn) = b.local_as {
                *count.entry(asn).or_default() += 1;
            }
        }
        // Of those there are as many of, the lowest.
        let most = count
            .iter()
            .max_by_key(|(asn, n)| (**n, std::cmp::Reverse(**asn)));
        if let Some((asn, _)) = most {
            self.config.local_as = Asn(*asn);
        }
        let mut identifier = None;
        let mut members = Vec::new();
        for (p, b) in all {
            let own = b.number(Number::Confederation).filter(|n| *n != 0);
            if identifier.is_some_and(|i| i != own) {
                self.wrong(&p.at, "bgpfcd is of one confederation, for all neighbors");
            }
            identifier = Some(own);
            if b.is_on(Switch::ConfederationMember) && b.remote_as != b.local_as {
                members.extend(b.remote_as.map(Asn));
            }
        }
        if let Some(Some(id)) = identifier {
            members.sort_unstable();
            members.dedup();
            self.config.confederation = Some(Confederation {
                identifier: Asn(id),
                members,
            });
        }
    }

    fn listeners(&mut self, all: &[(&Protocol, &Bgp)]) {
        let mut listen: Vec<SocketAddr> = Vec::new();
        for (p, b) in all {
            let port = b.local_port.unwrap_or(PORT);
            let at = if b.is_on(Switch::StrictBind) {
                let Some(address) = b.local_address else {
                    self.wrong(&p.at, "`strict bind` needs `source address` with bgpfcd");
                    continue;
                };
                SocketAddr::new(address, port)
            } else {
                SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port)
            };
            // Of one that listens on every address it changes nothing.
            let is_free = b.is_on(Switch::StrictBind) && b.is_on(Switch::FreeBind);
            if is_free && !self.bird.free.contains(&at) {
                self.bird.free.push(at);
            }
            if let Some(vrf) = &p.vrf {
                let one = (at, Arc::clone(vrf));
                if !self.bird.listen.contains(&one) {
                    self.bird.listen.push(one);
                }
            } else if !listen.contains(&at) {
                listen.push(at);
            }
        }
        // Without a neighbor in the default VRF, for those that commands start.
        if !listen.is_empty() || !self.bird.listen.is_empty() {
            self.config.listen = listen;
        }
    }

    /// The cluster that the clients are in, if that is one.
    fn reflectors(&mut self, all: &[(&Protocol, &Bgp)]) {
        let clients = all.iter().filter(|b| b.1.is_on(Switch::ReflectorClient));
        let mut ids = clients.map(|(_, b)| b.cluster_id);
        let first = ids.next().flatten();
        if ids.all(|id| id == first) {
            self.config.cluster_id = first.map(ClusterId);
        }
    }

    /// What bgpfcd does not do of what `b` asks for.
    fn refuse(&mut self, b: &Bgp) {
        for (switch, on, at) in &b.switches {
            if let Some(fixed) = FIXED.iter().find(|f| f.0 == *switch && f.1 != *on) {
                let words = SWITCHES.iter().find(|s| s.1 == *switch).map_or("", |s| s.0);
                self.wrong(at, format!("`{words}`: {}", fixed.2));
            }
        }
        for (number, n, at) in &b.numbers {
            let text = match number {
                Number::MinRestartTime | Number::MaxRestartTime => {
                    "bgpfcd keeps to the restart time that the neighbor says"
                }
                Number::MinStaleTime | Number::MaxStaleTime => {
                    "bgpfcd keeps stale routes for its own `long lived stale time` at most"
                }
                Number::DefaultMed if *n != 0 => "bgpfcd takes a MED that is missing for 0",
                _ => continue,
            };
            self.wrong(at, text);
        }
        if let Some(at) = &b.interfaces {
            self.wrong(at, "bgpfcd has no `interface range`");
        }
    }

    fn neighbor(&mut self, p: &Protocol, b: &Bgp) -> Option<Neighbor> {
        self.refuse(b);
        let Some(local_as) = b.local_as else {
            self.wrong(&p.at, "Local AS number must be set");
            return None;
        };
        let addr = match (b.neighbor, b.range) {
            (Some(a), _) => a,
            (None, Some(range)) => range.addr(),
            (None, None) => {
                self.wrong(&p.at, "Neighbor must be configured");
                return None;
            }
        };
        let addr = self.scoped(p, b, addr)?;
        let remote_as = match (b.remote_as, b.peer_type) {
            (Some(asn), _) => asn,
            (None, Some(PeerType::Internal)) => local_as,
            // Whichever AS it says that it is in (`Neighbor::remote_as`).
            (None, Some(PeerType::External)) => 0,
            (None, None) => {
                self.wrong(&p.at, "Remote AS number (or peer type) must be set");
                return None;
            }
        };
        let is_internal = remote_as == local_as;
        let global = self.config.local_as.0;
        if is_internal && local_as != global {
            let text = format!("bgpfcd has internal neighbors in one AS, {global}");
            self.wrong(&p.at, text);
            return None;
        }
        // With the defaults of a neighbor in our own language for what has none here.
        let mut n = usual()?.clone();
        n.pos = (self.pos)(&p.at);
        n.addr = addr;
        n.range = b.range;
        n.remote_as = Asn(remote_as);
        n.name = b.range.is_none().then(|| p.name.to_string());
        n.description = p.description.as_ref().map(ToString::to_string);
        n.port = b.port.unwrap_or(PORT);
        n.local_as = (local_as != global).then_some(LocalAs {
            asn: Asn(local_as),
            no_prepend: true,
            replace: true,
        });
        // One in a range has come to us.
        n.passive = b.is_on(Switch::Passive) || b.range.is_some();
        n.allow_as_set = b.is_on(Switch::AllowSets);
        n.first_as = b.is_on(Switch::FirstAs).into();
        n.client = b.is_on(Switch::ReflectorClient).into();
        let cluster = b.cluster_id.map(ClusterId);
        let own = cluster.filter(|_| b.is_on(Switch::ReflectorClient));
        let own = own.filter(|_| cluster != self.config.cluster_id);
        n.also.extend(own.map(Also::Cluster));
        n.route_server_client = self.route_server_client(p, b);
        n.restart_limit = b.is_on(Switch::DisableAfterError).then_some(0);
        n.role = b.role.map(|r| LocalRole {
            role: match r {
                bgp::Role::Peer => Role::Peer,
                bgp::Role::Provider => Role::Provider,
                bgp::Role::Customer => Role::Customer,
                bgp::Role::RouteServer => Role::RouteServer,
                bgp::Role::RouteServerClient => Role::RouteServerClient,
            },
            strict: b.is_on(Switch::NeedRoles),
        });
        // BIRD paces nothing but by its own settling.
        n.advertisement_interval = Some(Duration::ZERO);
        if n.client == ast::Client::Yes && !is_internal {
            self.wrong(&p.at, "Only internal neighbor can be RR client");
        }
        if n.route_server_client != ast::RouteServerClient::No && is_internal {
            self.wrong(&p.at, "Only external neighbor can be RS client");
        }
        self.hops(p, b, &mut n, is_internal);
        self.timers(p, b, &mut n);
        self.keys(p, b, &mut n);
        self.bfd(p, b, &mut n, is_internal);
        self.channels(p, b, &mut n, is_internal);
        self.restarts(p, b, &mut n);
        n.also.extend(self.also(p, b));
        Some(n)
    }

    /// Whether it is a client of a route server, and may have another route than the best.
    fn route_server_client(&mut self, p: &Protocol, b: &Bgp) -> ast::RouteServerClient {
        if !b.is_on(Switch::RouteServerClient) {
            return ast::RouteServerClient::No;
        }
        let with = p
            .channels
            .iter()
            .filter(|c| c.bgp.is(Is::Secondary))
            .count();
        if with == 0 {
            return ast::RouteServerClient::BestOnly;
        }
        if with < p.channels.len() {
            let text = "bgpfcd has `secondary` for all channels of a neighbor or for none";
            self.wrong(&p.at, text);
        }
        ast::RouteServerClient::Yes
    }

    /// What bgpfcd's own language has no words for.
    fn also(&mut self, p: &Protocol, b: &Bgp) -> Vec<Also> {
        let mut also: Vec<Also> = p.vrf.iter().map(|v| Also::Vrf(Arc::clone(v))).collect();
        if p.disabled {
            also.push(Also::Disabled);
        }
        if let Some(n) = b.number(Number::MinHoldTime).filter(|n| *n > 0) {
            also.push(Also::MinHoldTime(u16::try_from(n).unwrap_or(u16::MAX)));
        }
        if let Some(n) = b.number(Number::MinKeepaliveTime).filter(|n| *n > 0) {
            also.push(Also::MinKeepaliveTime(u16::try_from(n).unwrap_or(u16::MAX)));
        }
        if let Some(n) = b.allow_local_as.filter(|n| *n > 0) {
            also.push(Also::OwnAs(u8::try_from(n).unwrap_or(u8::MAX)));
        }
        let or = |number, assumed| b.number(number).unwrap_or(assumed);
        also.push(Also::Waits(Waits {
            after_errors: b.error_wait.unwrap_or((60, 300)),
            forget: or(Number::ErrorForgetTime, 300),
            connect_delay: or(Number::ConnectDelayTime, 5).max(1),
            open: or(Number::StartupHoldTime, 240),
        }));
        if let Some(subcodes) = &b.after_cease {
            also.push(Also::DisableAfterCease(subcodes.clone()));
        }
        for (switch, on, what) in [
            (Switch::AllowLocalPref, true, Also::LocalPref),
            (Switch::AllowMed, true, Also::Med),
            (Switch::InterpretCommunities, false, Also::AnyCommunities),
            (Switch::PathMetric, false, Also::AnyLength),
            (Switch::IgpMetric, false, Also::AnyCost),
            (Switch::MedMetric, true, Also::AllMeds),
            (Switch::DeterministicMed, true, Also::DeterministicMed),
            (Switch::RouteRefresh, false, Also::NoRefresh),
        ] {
            if b.is_on(switch) == on {
                also.push(what);
            }
        }
        if b.is_on(Switch::RouteServerClient) && b.is_on(Switch::InterpretCommunities) {
            also.push(Also::HeedCommunities);
        }
        // Of one that is asked for, the code is all that counts.
        let long_lived = Capability::LongLived(Vec::new());
        let restart = Capability::GracefulRestart(RestartCapability {
            restarting: false,
            notification: false,
            restart_time: RestartTime::MAX,
            families: Vec::new(),
        });
        for (switch, capability) in [
            (Switch::NeedRouteRefresh, Capability::RouteRefresh),
            (
                Switch::NeedEnhancedRefresh,
                Capability::EnhancedRouteRefresh,
            ),
            (Switch::NeedFourOctets, Capability::FourOctetAs(Asn(0))),
            (Switch::NeedExtendedMessages, Capability::ExtendedMessage),
            (Switch::NeedHostname, host_name("")),
            (Switch::NeedGracefulRestart, restart),
            (Switch::NeedLongLived, long_lived),
        ] {
            if b.is_on(switch) {
                also.push(Also::Require(capability));
            }
        }
        for c in p.channels.iter().filter(|c| c.bgp.is(Is::Mandatory)) {
            also.extend(told(c).map(|f| Also::Require(Capability::Multiprotocol(f))));
        }
        if b.is_on(Switch::Hostname) {
            let given = p.hostname.as_deref().or(self.file.hostname.as_deref());
            let own = given.map(str::to_owned);
            let host = || std::fs::read_to_string("/proc/sys/kernel/hostname").ok();
            let name = own.or_else(host).unwrap_or_default();
            also.push(Also::Advertise(host_name(name.trim())));
        }
        // The routes of `import table` are there before the filter sees them.
        let keeps = |c: &&Channel| c.keep_filtered || c.bgp.import_table;
        let keeps = p.channels.iter().filter(keeps).count();
        if keeps > 0 {
            if keeps < p.channels.len() {
                self.wrong(
                    &p.at,
                    "bgpfcd has `import keep filtered` and `import table` for all channels or for \
                     none",
                );
            }
            also.push(Also::KeepFiltered);
        }
        also
    }

    /// Refuse what counts in route selection for some neighbors alone: BIRD goes by it where
    /// one of two routes is of such a neighbor.
    fn comparisons(&mut self, all: &[(&Protocol, &Bgp)]) {
        for (switch, words) in [
            (Switch::PathMetric, "path metric"),
            (Switch::MedMetric, "med metric"),
            (Switch::IgpMetric, "igp metric"),
        ] {
            let mut each = all.iter().map(|(p, b)| (&p.at, b.is_on(switch)));
            let Some((_, first)) = each.next() else {
                continue;
            };
            if let Some((at, _)) = each.find(|(_, on)| *on != first) {
                let text = format!("bgpfcd has `{words}` for all neighbors or for none");
                self.wrong(at, text);
            }
        }
    }

    /// The address with its interface, for one that needs it.
    fn scoped(&mut self, p: &Protocol, b: &Bgp, addr: IpAddr) -> Option<IpAddr> {
        let is_link_local = matches!(addr, IpAddr::V6(a) if a.is_unicast_link_local());
        match (&b.interface, is_link_local) {
            (Some(interface), true) => {
                if let Some(a) = scope::parse(&format!("{addr}%{interface}")) {
                    return Some(a);
                }
                self.wrong(&p.at, format!("no interface {interface}"));
                None
            }
            (None, true) if b.range.is_none() => {
                self.wrong(&p.at, "Link-local addresses require defined interface");
                None
            }
            (Some(_), false) => {
                self.warn(
                    &p.at,
                    "the kernel's routes say which interface a session goes over",
                );
                Some(addr)
            }
            _ => Some(addr),
        }
    }

    /// `gateway`: whether next hops have to be on our own networks, or may be found through
    /// other routes.
    fn gateway(&mut self, p: &Protocol, n: &mut Neighbor, is_direct: bool) {
        let mut modes = p.channels.iter().map(|c| c.bgp.recursive);
        if !is_direct && modes.clone().any(|m| m == Some(false)) {
            self.wrong(&p.at, "Multihop BGP cannot use direct gateway mode");
        }
        let found = |m: Option<bool>| m.unwrap_or(!is_direct);
        let is_recursive = modes.next().map_or(!is_direct, found);
        if modes.any(|m| found(m) != is_recursive) {
            let text = "bgpfcd has `gateway recursive` for all channels of a neighbor or for none";
            self.wrong(&p.at, text);
        }
        n.next_hop_check = (!is_recursive).into();
        let mut costs = p.channels.iter().map(|c| c.bgp.cost);
        let cost = costs.next().flatten();
        if costs.any(|c| c != cost) {
            self.wrong(
                &p.at,
                "bgpfcd has one `cost` for all channels of a neighbor",
            );
        }
        if is_recursive && cost.is_some() {
            self.warn(&p.at, "`cost` does nothing with `gateway recursive`");
        }
        n.also
            .extend(cost.filter(|_| !is_recursive).map(Also::Cost));
    }

    /// How far away the neighbor is, and the address the session runs from.
    fn hops(&mut self, p: &Protocol, b: &Bgp, n: &mut Neighbor, is_internal: bool) {
        // Without a word an internal one is far away.
        let hops = b.multihop.unwrap_or(if is_internal { 64 } else { 0 });
        let is_direct = hops == 0;
        n.multihop = match (hops, b.multihop) {
            // The system's TTL, which is 64.
            (_, None) => None,
            (0, _) if is_internal => NonZeroU8::new(1),
            (n, _) => NonZeroU8::new(n),
        };
        if b.is_on(Switch::TtlSecurity) {
            n.multihop = None;
            n.ttl_security = NonZeroU8::new(hops.max(1));
        }
        if is_direct {
            n.also.push(Also::Direct);
        }
        if is_direct && !b.is_on(Switch::CheckLink) {
            n.also.push(Also::NoLinkCheck);
        }
        let asked = b.switches.iter().find(|s| s.0 == Switch::CheckLink && s.1);
        if let Some((_, _, at)) = asked.filter(|_| !is_direct) {
            self.wrong(at, "Multihop BGP cannot depend on link state");
        }
        self.gateway(p, n, is_direct);
        if b.is_on(Switch::FreeBind) {
            n.also.push(Also::FreeBind);
        }
        if b.is_on(Switch::OnLink) {
            self.wrong(&p.at, "bgpfcd has no `onlink` for neighbors");
        }
        let Some(local) = b.local_address else { return };
        if !same_kind(local, n.addr) {
            self.wrong(
                &p.at,
                "Local address and neighbor address must be of one IP version",
            );
            return;
        }
        n.local_address = self.scoped(p, b, local);
    }

    fn timers(&mut self, p: &Protocol, b: &Bgp, n: &mut Neighbor) {
        let seconds = |n: u32| Duration::from_secs(n.into());
        let hold = b.number(Number::HoldTime).unwrap_or(240);
        // invariant: the reader has seen to it that it is one.
        n.hold_time = (u16::try_from(hold).ok().and_then(HoldTime::new)).unwrap_or(HoldTime::ZERO);
        let keepalive = b.number(Number::KeepaliveTime);
        if keepalive.is_some_and(|k| hold > 0 && k > hold) {
            self.wrong(&p.at, "Keepalive time must be at most hold time");
        }
        n.keepalive_time = keepalive.map(seconds);
        n.connect_retry_time = seconds(b.number(Number::ConnectRetryTime).unwrap_or(120));
        // Twice the hold time, as RFC 9687 §6 has it but for the eight minutes.
        let send = b.number(Number::SendHoldTime).map(u16::try_from);
        n.send_hold_time = match send {
            None => SendHoldTime::Twice,
            Some(Ok(0)) => SendHoldTime::Off,
            Some(Ok(n)) => SendHoldTime::Seconds(n),
            Some(Err(_)) => SendHoldTime::Seconds(u16::MAX),
        };
    }

    fn keys(&mut self, p: &Protocol, b: &Bgp, n: &mut Neighbor) {
        use bgp::Auth;
        match (b.authentication, &b.password, b.keys.is_empty()) {
            (None | Some(Auth::Md5), Some(password), true) => {
                if b.authentication.is_none() {
                    self.warn(&p.at, "Missing authentication option, assuming MD5");
                }
                let key = Key(password.as_bytes().into());
                n.authentication = Some(Authentication::Md5Key(key));
            }
            (Some(Auth::Md5), None, _) => self.wrong(
                &p.at,
                "MD5 authentication and password option should be used together",
            ),
            (Some(Auth::Ao), None, false) => self.key_chain(p, b, n),
            (Some(Auth::Ao), None, true) => {
                self.wrong(
                    &p.at,
                    "AO authentication and keys option should be used together",
                );
            }
            (None | Some(Auth::None), None, true) => {}
            _ => self.wrong(&p.at, "Authentication and its keys do not fit together"),
        }
    }

    fn key_chain(&mut self, p: &Protocol, b: &Bgp, n: &mut Neighbor) {
        if b.range.is_some() {
            self.wrong(
                &p.at,
                "AO authentication not supported on dynamic BGP sessions",
            );
            return;
        }
        // The first is the one that the neighbor is asked to use.
        let mut keys: Vec<_> = b.keys.iter().collect();
        keys.sort_by_key(|k| (!k.preferred, k.deprecated));
        if keys.first().is_none_or(|k| k.deprecated) {
            self.wrong(&p.at, "There must be a key that is not deprecated");
            return;
        }
        let mut made = Vec::new();
        for k in keys {
            let algorithm = match k.algorithm.unwrap_or("hmac sha1") {
                "hmac sha1" => AoAlgorithm::HmacSha1,
                "cmac aes128" => AoAlgorithm::Aes128Cmac,
                other => {
                    let text = format!(
                        "bgpfcd has `hmac sha1` and `cmac aes128` for TCP-AO (RFC 5926), and no \
                         `{other}`"
                    );
                    self.wrong(&p.at, text);
                    continue;
                }
            };
            made.push(AoKey {
                send_id: k.send_id.unwrap_or(0),
                recv_id: k.recv_id.unwrap_or(0),
                algorithm,
                include_options: true,
                secret_file: "".into(),
                hex: false,
                secret: Some(Key(k.secret.as_slice().into())),
            });
        }
        let chain = p.name.to_string();
        self.config.ao_chains.push(AoChain {
            pos: (self.pos)(&p.at),
            name: chain.clone(),
            keys: made,
        });
        n.authentication = Some(Authentication::Ao { chain });
    }

    fn bfd(&mut self, p: &Protocol, b: &Bgp, n: &mut Neighbor, is_internal: bool) {
        let own = match &b.bfd {
            None | Some(UseBfd::Off) => return,
            Some(UseBfd::On) => None,
            Some(UseBfd::With(o)) => Some(&**o),
        };
        let is_far = b.multihop.map_or(is_internal, |h| h > 0);
        if is_far && b.local_address.is_none() {
            self.wrong(
                &p.at,
                "Multihop BGP with BFD requires specified local address",
            );
        }
        // Those of the `bfd` protocol, and over them those that stand here.
        let of = self.protocols().find_map(|p| match &p.kind {
            Kind::Bfd(b) => Some(b),
            _ => None,
        });
        let Some(bfd) = of else {
            self.wrong(&p.at, "`bfd` needs a `protocol bfd`");
            return;
        };
        let patterns: Vec<_> = bfd.interfaces.iter().map(|i| &i.1).collect();
        let shared = if is_far {
            bfd.multihop.as_ref()
        } else {
            match (&bfd.interfaces[..], &b.interface) {
                ([], _) => None,
                (all, Some(name)) => all.iter().find(|i| takes(&i.0, name)).map(|i| &i.1),
                ([one], None) => Some(&one.1),
                (_, None) => {
                    let first = patterns.first();
                    let same = |o: &&BfdOptions| {
                        first.is_some_and(|f| {
                            let of = |o: &BfdOptions| (o.receive, o.send, o.idle, o.multiplier);
                            of(f) == of(o)
                        })
                    };
                    if !patterns.iter().all(same) {
                        self.wrong(
                            &p.at,
                            "give the neighbor its `interface`: `bfd` has other options for each",
                        );
                    }
                    first.copied()
                }
            }
        };
        n.bfd = Some(self.bfd_session(shared, own, is_far));
    }

    /// What the `bfd` protocol says for the neighbors of `p`, which are on links.
    pub(super) fn links_with_bfd(&mut self, p: &Protocol) {
        let found = self.protocols().find_map(|p| match &p.kind {
            Kind::Bfd(b) => Some(b),
            _ => None,
        });
        let Some(bfd) = found else {
            self.wrong(&p.at, "`bfd` needs a `protocol bfd`");
            return;
        };
        let mut all: Vec<_> = (bfd.interfaces.iter())
            .map(|(names, o)| (names.clone(), self.bfd_session(Some(o), None, false)))
            .collect();
        all.push((Vec::new(), self.bfd_session(None, None, false)));
        self.bird.bfd = all;
    }

    pub(super) fn bfd_session(
        &mut self,
        shared: Option<&BfdOptions>,
        own: Option<&BfdOptions>,
        is_far: bool,
    ) -> Bfd {
        // What BIRD has without a word: 100 ms, 10 ms, a second and five packets.
        let send = pick(own, shared, |o| o.send).unwrap_or(Duration::from_millis(100));
        let receive = pick(own, shared, |o| o.receive).unwrap_or(Duration::from_millis(10));
        let idle = pick(own, shared, |o| o.idle);
        let passive = pick(own, shared, |o| o.passive.clone()).filter(|(on, _)| *on);
        if let Some((_, at)) = passive.as_ref().filter(|_| !is_far) {
            let why = "`passive` does nothing for a neighbor on a link: there both sides have to \
                       begin (RFC 5881 §3)";
            self.warn(at, why);
        }
        let millis = |d: Duration| {
            let n = u32::try_from(d.as_millis()).unwrap_or(u32::MAX);
            NonZeroU32::new(n).unwrap_or(NonZeroU32::MIN)
        };
        let multiplier = pick(own, shared, |o| o.multiplier).unwrap_or(5);
        let auth = pick(own, shared, |o| Some((o.method?, o.passwords.clone())));
        let auth = auth.map(|(method, passwords)| self.bfd_auth(method, &passwords));
        Bfd {
            interval: millis(send),
            receive: Some(millis(receive)),
            idle: idle.map(millis),
            passive: passive.is_some() && is_far,
            multiplier: (u8::try_from(multiplier).ok().and_then(NonZeroU8::new))
                .unwrap_or(NonZeroU8::MIN),
            multihop: Some(is_far),
            auth,
        }
    }

    fn bfd_auth(&mut self, of: (BfdMethod, bool), passwords: &[Password]) -> BfdAuth {
        let (method, meticulous) = of;
        // RFC 5880 §4.2 to §4.4.
        let most = match method {
            BfdMethod::Simple | BfdMethod::Md5 => 16,
            BfdMethod::Sha1 => 20,
        };
        if let Some(p) = passwords.iter().find(|p| p.secret.len() > most) {
            let why = format!("a password of BFD ends after {most} octets here, as with BIRD");
            self.warn(&p.at, why);
        }
        let key = |p: &Password| BfdKey {
            id: p.id,
            key: Key(p.secret[..p.secret.len().min(most)].into()),
            signs: p.signs.clone(),
            accepted: p.accepted.clone(),
        };
        BfdAuth {
            method,
            file: "".into(),
            keys: passwords.iter().map(key).collect(),
            key_id: 0,
            meticulous,
        }
    }

    fn restarts(&mut self, p: &Protocol, b: &Bgp, n: &mut Neighbor) {
        let mode = b.restart.unwrap_or(Restart::Aware);
        let time = b.number(Number::RestartTime).unwrap_or(120);
        n.graceful_restart = (mode != Restart::Off).then(|| GracefulRestart {
            restart_time: (u16::try_from(time).ok().and_then(RestartTime::new))
                .unwrap_or(RestartTime::MAX),
            stale_time: Duration::from_secs(ast::DEFAULT_STALE_TIME.into()),
            aware: mode == Restart::Aware,
        });
        n.enhanced_refresh = b
            .is_on(Switch::EnhancedRefresh)
            .then_some(ast::EnhancedRefresh {
                stale_time: Duration::from_secs(ast::DEFAULT_REFRESH_STALE_TIME.into()),
            });
        if b.is_on(Switch::PreferOlder) {
            n.also.push(Also::PreferOlder);
        }
        if !b.is_on(Switch::ExtendedMessages) {
            n.also.push(Also::NoExtendedMessages);
        }
        if b.long_lived.unwrap_or(Restart::Aware) == Restart::Aware && mode != Restart::Off {
            n.also.push(Also::LongLivedAware);
        }
        if b.long_lived == Some(Restart::On) {
            if mode == Restart::Off {
                self.wrong(
                    &p.at,
                    "Long-lived graceful restart requires basic graceful restart",
                );
            }
            let of_all = b.number(Number::StaleTime).unwrap_or(3600);
            n.long_lived = (p.channels.iter())
                .filter(|c| c.bgp.long_lived != Some(false))
                .filter_map(|c| Some((told(c)?, c.bgp.stale_time.unwrap_or(of_all))))
                .collect();
        }
        for c in &p.channels {
            let differs = c.bgp.restart.is_some_and(|on| on != (mode == Restart::On));
            if differs {
                self.wrong(
                    &c.at,
                    "bgpfcd has graceful restart for all channels or for none",
                );
            }
        }
    }

    /// The families, and what their routes go through.
    fn channels(&mut self, p: &Protocol, b: &Bgp, n: &mut Neighbor, is_internal: bool) {
        n.families.clear();
        let (mut import, mut export) = (Vec::new(), Vec::new());
        let policy = giving(p).map(|c| c.labels.policy);
        for c in &p.channels {
            let Some(family) = told(c) else {
                continue;
            };
            n.families.push(family);
            if !is_internal && c.import.is_none() {
                self.wrong(&c.at, "EBGP requires explicit import policy");
            }
            if !is_internal && c.export.is_none() {
                self.wrong(&c.at, "EBGP requires explicit export policy");
            }
            self.channel(b, c, family, n);
            // It has the labels of the routes of the table beside them.
            let family = in_table(family);
            if import.iter().any(|i: &ChannelFilter| i.family == family) {
                let text = "bgpfcd has routes of one kind from a neighbor with labels or without";
                self.wrong(&c.at, text);
            }
            self.check(&c.at, c.import.as_ref(), false);
            self.check(&c.at, c.export.as_ref(), false);
            let mut from = ChannelFilter::new(family, c.import.clone().unwrap_or(Through::All));
            from.before = Before {
                preference: c.preference.filter(|n| *n != 100),
                local_pref: b.number(Number::DefaultLocalPref).filter(|n| *n != 100),
                label: policy.filter(|_| c.name.ends_with("mpls")),
            };
            let mut to = ChannelFilter::new(family, c.export.clone().unwrap_or(Through::None));
            to.within = c.export_in;
            to.before.local_pref = from.before.local_pref;
            to.originates_aigp = c.bgp.is(Is::AigpOriginate);
            to.next_hop = NextHop {
                own: c.bgp.next_hop_self.unwrap_or(For::None),
                keep: c.bgp.next_hop_keep.unwrap_or(For::None),
                address: c.bgp.next_hop_address,
            };
            import.push(from);
            export.push(to);
        }
        // As BIRD has them in the OPEN.
        n.families.sort_unstable();
        self.link_local_format(p, n);
        n.import = self.filtering(&format!("{}.import", p.name), import);
        n.export = self.filtering(&format!("{}.export", p.name), export);
    }

    /// `link local next hop format`, of the channels that have next hops of IPv6.
    fn link_local_format(&mut self, p: &Protocol, n: &mut Neighbor) {
        let mut formats = (p.channels.iter())
            .filter(|c| c.bgp.link_local_format.is_some() || c.name.starts_with("ipv6"))
            .map(|c| c.bgp.link_local_format.unwrap_or_default());
        let first = formats.next().unwrap_or_default();
        if formats.any(|f| f != first) {
            let text = "bgpfcd has one `link local next hop format` for all channels of a neighbor";
            self.wrong(&p.at, text);
        }
        if first != LinkLocalFormat::default() {
            n.also.push(Also::LinkLocalFormat(first));
        }
    }

    fn channel(&mut self, b: &Bgp, c: &Channel, family: AddressFamily, n: &mut Neighbor) {
        for (what, at) in &c.bgp.not_here {
            self.wrong(at, format!("bgpfcd has no `{what}`"));
        }
        let wrong = [(
            c.bgp.is(Is::Secondary) && !b.is_on(Switch::RouteServerClient),
            "bgpfcd has `secondary` for route server clients alone",
        )];
        for (is, text) in wrong {
            if is {
                self.wrong(&c.at, text);
            }
        }
        if !c.rpki_reload {
            self.warn(
                &c.at,
                "bgpfcd looks again at the routes that new ROAs are about: `rpki reload off` \
                 changes nothing",
            );
        }
        let is_flow = matches!(family, AddressFamily::IPV4_FLOW | AddressFamily::IPV6_FLOW);
        if is_flow {
            n.flow_validation = c.bgp.is(Is::Validated).into();
        }
        if c.bgp.is(Is::ExtendedNextHop) && c.name.starts_with("ipv4") {
            n.extended_next_hop.push(family);
        }
        if c.bgp.is(Is::PathsIn) {
            n.add_path_receive.push(family);
        }
        if c.bgp.is(Is::PathsOut) {
            n.add_path_send.push((family, AddPathSend::All));
        }
        if let Some(on) = c.bgp.aigp {
            n.aigp = Some(on);
        }
        limits(c, family, n);
    }
}

/// The family of the routes that a neighbor is told through `c`: none for those to labels.
fn told(c: &Channel) -> Option<AddressFamily> {
    family(&c.name).filter(|f| *f != AddressFamily::LABELS)
}

/// The family of the table that routes of `family` from a neighbor are in.
fn in_table(family: AddressFamily) -> AddressFamily {
    match family {
        AddressFamily::IPV4_LABELED => AddressFamily::IPV4_UNICAST,
        AddressFamily::IPV6_LABELED => AddressFamily::IPV6_UNICAST,
        other => other,
    }
}

/// The limits of a channel.
fn limits(c: &Channel, family: AddressFamily, n: &mut Neighbor) {
    let action = |l: &Limit| match l.action {
        LimitAction::Warn => ast::LimitAction::Log,
        LimitAction::Block => ast::LimitAction::Discard,
        // As `error wait time` has it without a word.
        LimitAction::Restart => ast::LimitAction::Restart(Duration::from_mins(1)),
        LimitAction::Disable => ast::LimitAction::Disable,
    };
    for (limit, on) in [
        (&c.receive_limit, LimitOn::Kept),
        (&c.import_limit, LimitOn::Accepted),
        (&c.export_limit, LimitOn::Sent),
    ] {
        let Some(limit) = limit else { continue };
        n.maximum_prefix.push(MaximumPrefix {
            on,
            family,
            max: limit.most,
            warn: None,
            action: action(limit),
        });
    }
}

/// The capability that says what the host is called (draft-walton-bgp-hostname-capability §2),
/// with no domain.
fn host_name(name: &str) -> Capability {
    const CODE: u8 = 73;
    let name = name.as_bytes().get(..64).unwrap_or(name.as_bytes());
    let mut value = vec![u8::try_from(name.len()).unwrap_or(0)];
    value.extend_from_slice(name);
    value.push(0);
    Capability::Unknown { code: CODE, value }
}

/// What a neighbor's own options of BFD have, or else those of all.
fn pick<T: Clone>(
    own: Option<&BfdOptions>,
    shared: Option<&BfdOptions>,
    of: fn(&BfdOptions) -> Option<T>,
) -> Option<T> {
    own.and_then(of).or_else(|| shared.and_then(of))
}
