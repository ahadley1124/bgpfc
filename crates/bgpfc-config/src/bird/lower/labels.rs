//! Labels, VPNs and VRFs: which protocols give labels, `l3vpn`, and of which VRF a table is.

use std::sync::Arc;

use bgpfc_filter::tree::{Does, Expr, Statement};
use bgpfc_filter::value::constant;
use bgpfc_filter::{Attribute, Known, Net, Value};
use bgpfc_wire::community::ExtendedCommunity;
use bgpfc_wire::evpn;
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::vpn::{RouteDistinguisher, labeled_key};

use super::super::labels::{Domain, L3vpn, LabelPolicy, Targets};
use super::super::read::{Channel, Kind, Protocol, Through};
use super::super::{ChannelFilter, CrossesInto, Crossing, LabelDomain, Labeler};
use super::{Lower, body_of, family, into, made};
use crate::ast::Vrf;

/// What the routes of an `l3vpn` protocol are preferred with that go into a VRF, and into the
/// table of the VPNs, without `preference`.
const INTO_VRF: u32 = 80;
const INTO_VPN: u32 = 120;

/// The octets that name `net` ([`bgpfc_wire::nlri::Nlri::key`]), and their family; none if it is
/// an IP prefix or nothing that there are routes to.
#[must_use]
pub fn object(net: &Net) -> Option<(AddressFamily, Box<[u8]>)> {
    match net {
        Net::Vpn(rd, prefix) => {
            let family = match prefix {
                Prefix::V4 { .. } => AddressFamily::IPV4_VPN,
                _ => AddressFamily::IPV6_VPN,
            };
            let rd = RouteDistinguisher(rd.to_be_bytes());
            Some((family, labeled_key(Some(rd), *prefix)))
        }
        Net::Mpls(label) => Some((AddressFamily::LABELS, label.to_be_bytes().into())),
        Net::Evpn(rd, route) => {
            let rd = RouteDistinguisher(rd.to_be_bytes());
            Some((AddressFamily::EVPN, evpn::key(rd, route)))
        }
        Net::Flow(f) => {
            let family = if f.v6 {
                AddressFamily::IPV6_FLOW
            } else {
                AddressFamily::IPV4_FLOW
            };
            Some((family, f.rule.to_vec().into()))
        }
        _ => None,
    }
}

/// Whether a channel called `channel` is one for `net`.
pub(super) fn fits(net: &Net, channel: &str) -> bool {
    let kind = match net {
        Net::Ip(Prefix::V4 { .. }) => "ipv4",
        Net::Ip(_) => "ipv6",
        Net::Vpn(_, Prefix::V4 { .. }) => "vpn4",
        Net::Vpn(..) => "vpn6",
        Net::Mpls(_) => "mpls",
        Net::Evpn(..) => "evpn",
        Net::Flow(f) if f.v6 => "flow6",
        Net::Flow(_) => "flow4",
        // The rest are none that there are networks of here.
        Net::Roa(..) | Net::Aspa(_) => return false,
        _ => return true,
    };
    channel.starts_with(kind)
}

/// The preference of a channel of an `l3vpn` protocol.
pub(super) fn preference(channel: &str) -> u32 {
    match channel {
        "ipv4" | "ipv6" => INTO_VRF,
        "mpls" => 0,
        _ => INTO_VPN,
    }
}

/// Give a route this label policy, before a filter has its say.
pub(super) fn label_by(policy: LabelPolicy) -> Statement {
    let name = match policy {
        LabelPolicy::Static => "MPLS_POLICY_STATIC",
        LabelPolicy::Prefix => "MPLS_POLICY_PREFIX",
        LabelPolicy::Aggregate => "MPLS_POLICY_AGGREGATE",
        LabelPolicy::Vrf => "MPLS_POLICY_VRF",
    };
    let value = constant(name).unwrap_or(Value::Void);
    Statement {
        line: 0,
        does: Does::Set(Attribute::Known(Known::MplsPolicy), Expr::Is(value)),
    }
}

/// The `mpls` channel of a protocol that gives labels.
pub(super) fn giving(p: &Protocol) -> Option<&Channel> {
    let gives = matches!(p.kind, Kind::Bgp(_) | Kind::Static(_) | Kind::L3vpn(_));
    p.channels.iter().find(|c| gives && c.name == "mpls")
}

impl<'f> Lower<'f> {
    /// What of the protocols has to do with labels and VPNs. The neighbors are there.
    pub(super) fn labels(&mut self) {
        self.bird.domains = (self.file.domains.iter())
            .map(|d| LabelDomain {
                name: Arc::clone(&d.name),
                ranges: d.ranges.clone(),
            })
            .collect();
        let mut used: Option<&Domain> = None;
        for p in self.protocols().filter(|p| !p.disabled) {
            if let Some(c) = giving(p) {
                self.labeler(p, c, &mut used);
            }
        }
        self.l3vpns();
    }

    fn labeler(&mut self, p: &Protocol, c: &Channel, used: &mut Option<&'f Domain>) {
        let Some(source) = self.place(p) else { return };
        let domains = &self.file.domains;
        let domain = match &c.labels.domain {
            Some(name) => domains.iter().find(|d| d.name == *name),
            None => domains.first(),
        };
        // invariant: the reader has seen to it that there is one.
        let Some(domain) = domain else { return };
        if used.is_some_and(|u| u.name != domain.name) {
            self.wrong(&c.at, "bgpfcd has one MPLS domain for all protocols");
        }
        *used = Some(domain);
        let range = c.labels.range.as_deref().unwrap_or("dynamic");
        let (Some(range), Some(fixed)) = (domain.range(range), domain.range("static")) else {
            self.wrong(&c.at, "MPLS label range from different MPLS domain");
            return;
        };
        let (range, fixed) = (range.bounds(), fixed.bounds());
        if matches!(c.import, Some(Through::Filter(_))) {
            let text = "bgpfcd has `import all` and `import none` alone for the routes to labels";
            self.wrong(&c.at, text);
        }
        self.without_limits(c);
        let neighbor = if matches!(p.kind, Kind::Bgp(_)) {
            let is_its = |n: &&crate::ast::Neighbor| n.name.as_deref() == Some(&*p.name);
            let own = self
                .config
                .neighbors
                .iter()
                .find(is_its)
                .map(crate::ast::Neighbor::scope);
            let is_its = |d: &&crate::ast::DynamicNeighbors| {
                (d.names.as_ref()).is_some_and(|n| n.protocol == p.name)
            };
            let range = || self.config.dynamic.iter().find(is_its).map(|d| d.prefix);
            let Some(neighbor) = own.or_else(range) else {
                return;
            };
            Some(neighbor)
        } else {
            None
        };
        self.bird.labelers.push(Labeler {
            source,
            neighbor,
            range,
            fixed,
            vrf: p.vrf.clone(),
            announces: c.import != Some(Through::None),
        });
    }

    fn without_limits(&mut self, c: &Channel) {
        if c.import_limit.is_some() || c.receive_limit.is_some() || c.export_limit.is_some() {
            self.wrong(&c.at, "bgpfcd has limits for the channels of `bgp` alone");
        }
    }

    /// The `l3vpn` protocols: what goes from one table to the other, and what it goes through.
    fn l3vpns(&mut self) {
        let mut imports: Vec<ChannelFilter> = Vec::new();
        for p in self.protocols().filter(|p| !p.disabled) {
            let Kind::L3vpn(l) = &p.kind else { continue };
            let Some(source) = self.place(p) else {
                continue;
            };
            let policy = giving(p).map_or(LabelPolicy::default(), |c| c.labels.policy);
            for c in p.channels.iter().filter(|c| c.name != "mpls") {
                self.without_limits(c);
                if c.elsewhere.is_some() {
                    let text = "bgpfcd has no routes of an `l3vpn` protocol that go on through a \
                                `pipe`";
                    self.wrong(&c.at, text);
                    continue;
                }
                // invariant: the reader takes no other.
                let Some(family) = l3vpn_family(&c.name) else {
                    continue;
                };
                self.check(&c.at, c.import.as_ref(), false);
                self.check(&c.at, c.export.as_ref(), false);
                let mut export =
                    ChannelFilter::new(family, c.export.clone().unwrap_or(Through::All));
                export.within = c.export_in;
                self.bird.crossings.push(Crossing {
                    source,
                    export,
                    into: into_other(l, family, p),
                });
                let mut import = c.import.clone().unwrap_or(Through::All);
                if !family.is_unicast() {
                    let (body, slots) = body_of(&import);
                    let body = std::iter::once(label_by(policy)).chain(body);
                    import = Through::Filter(made(body.collect(), slots));
                }
                let own = c.preference.unwrap_or(preference(&c.name));
                into(&mut imports, family, (&p.name, import, own));
            }
        }
        if !imports.is_empty() {
            let name = self.filtering("l3vpn", imports);
            self.bird.crossing_import = Some(name);
        }
    }

    /// Of which VRF the table for IP routes is that this is for.
    pub(super) fn vrf(&mut self) {
        for p in self.protocols().filter(|p| p.vrf.is_some()) {
            let has_none = matches!(
                p.kind,
                Kind::Ospf(_) | Kind::Rpki(_) | Kind::Bmp(_) | Kind::Bfd(_)
            );
            if has_none {
                let text = "bgpfcd has protocols of this kind in the default VRF alone";
                self.wrong(&p.at, text);
            }
        }
        let is_here = |p: &&Protocol| {
            let has = |c: &Channel| matches!(c.name.split(' ').next(), Some("ipv4" | "ipv6"));
            let has_table = p.channels.iter().any(|c| has(c) && c.elsewhere.is_none());
            // Those two need no neighbor on a network.
            let need_none = matches!(p.kind, Kind::Kernel(_) | Kind::L3vpn(_)) && p.vrf.is_none();
            let of_tables = matches!(
                p.kind,
                Kind::Bgp(_) | Kind::Kernel(_) | Kind::Direct(_) | Kind::Static(_) | Kind::L3vpn(_)
            );
            of_tables && has_table && !need_none && !(p.disabled && self.is_plane)
        };
        let mut all = self.protocols().filter(is_here);
        let Some(first) = all.next() else { return };
        if let Some(other) = all.find(|p| p.vrf != first.vrf) {
            let text = format!(
                "bgpfcd looks for the neighbors of a table in one VRF, and `{}` is not of that of \
                 `{}`",
                other.name, first.name
            );
            self.wrong(&other.at, text);
        }
        self.config.vrf = first.vrf.as_ref().map(|name| Vrf {
            name: name.to_string(),
            vpn: None,
        });
    }
}

/// The family of a channel of `l3vpn`.
fn l3vpn_family(name: &str) -> Option<AddressFamily> {
    match name {
        "vpn4" => Some(AddressFamily::IPV4_VPN),
        "vpn6" => Some(AddressFamily::IPV6_VPN),
        name => family(name),
    }
}

fn into_other(l: &L3vpn, family: AddressFamily, p: &Protocol) -> CrossesInto {
    if !family.is_unicast() {
        let import = match &l.import {
            Some(Targets::These(all)) => Some(all.clone()),
            // invariant: the reader has seen to it that there are some.
            Some(Targets::All) | None => None,
        };
        return CrossesInto::Vrf { import };
    }
    let export = l.export.iter().flatten();
    CrossesInto::Vpn {
        rd: RouteDistinguisher(l.rd.unwrap_or(0).to_be_bytes()),
        export: export.map(|t| ExtendedCommunity(t.to_be_bytes())).collect(),
        vrf: p.vrf.clone(),
    }
}
