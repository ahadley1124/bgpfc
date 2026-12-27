//! The attribute set of a route, shared between every route that carries
//! the same attributes (AGENTS.md §7, "Allocation").
//!
//! Implements: RFC 4271 §4.3 (the well-known attributes), §5 (unknown
//! optional transitive attributes are carried with the Partial bit, and that
//! of a known one is kept);
//! RFC 4760 §3 (the next hop of multiprotocol routes); RFC 8950 §3 (IPv4
//! routes with an IPv6 next hop); RFC 1997, 4360, 8092 (communities);
//! RFC 7911 §3 (the Path Identifiers of announced and sent prefixes);
//! RFC 4456 §8 (`ORIGINATOR_ID` and `CLUSTER_LIST`);
//! RFC 9234 §5 (the Only to Customer attribute, kept in the set so that it
//! is passed on unchanged); RFC 10093 §2.2, §2.3 (Next Hop-Dependent
//! Characteristics only with the next hop they are about).

use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_wire::aigp::Aigp;
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Aggregator, Origin, Partial, PathAttribute, code, flags};
use bgpfc_wire::bgpsec::Signed;
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use bgpfc_wire::encap::Encap;
use bgpfc_wire::link_state;
use bgpfc_wire::mp::{MpReach, NextHop};
use bgpfc_wire::nhc::Nhc;
use bgpfc_wire::nlri::{Codec, Objects};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::tunnel;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, PathId, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PathIds, UpdateMessage};

use crate::attr_set::AttrSet;
use crate::extra::Extra;
use crate::nexthop::{Hop, KERNELS, Target};
use crate::reflection::Reflection;

/// An optional transitive attribute this implementation does not know,
/// kept for forwarding (RFC 4271 §5).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct UnknownAttribute {
    /// Attribute Flags, Extended Length bit cleared.
    pub flags: u8,
    /// Attribute Type Code.
    pub code: u8,
    /// Attribute value.
    pub value: Vec<u8>,
}

/// What our own policy says of a route beside its attributes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Marks {
    /// Export policy set the MED for the session the set is sent on. RFC
    /// 4271 §5.1.4 bars a *received* MED from other neighboring ASes, not
    /// one this router's policy chose, so
    /// [`rewrite`](crate::export::rewrite) sends an external peer a MED only
    /// with this mark. Import policy never leaves it set.
    pub med: bool,
    /// Export policy set the next hop with `set next-hop self all`, which
    /// holds for a reflected route too, where RFC 4456 §10 has the next hop
    /// left alone otherwise.
    pub next_hop: bool,
    /// The route goes before any other that is not: a Route Target membership
    /// from a client of ours, for RFC 4684 §3.2, "if the best path ... is a route
    /// received from a non-client peer, and if there is an alternative path to
    /// the same destination from a client, the attributes of the client path are
    /// advertised".
    pub preferred: bool,
    /// Where the traffic to the route goes.
    pub forward: Forward,
    /// Who says what the origin is.
    pub origin: OriginSaid,
}

/// Who says what the origin of a route is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OriginSaid {
    /// Its neighbor, or policy.
    #[default]
    Somebody,
    /// Nobody: it is IGP because a route has one. A route of our own that no filter gave one, of
    /// which BIRD's filters see none.
    Nobody,
}

/// Where the traffic to a route goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Forward {
    /// To its next hop.
    #[default]
    NextHop,
    /// The same, and whoever is sent the route is told of that next hop, whatever the session
    /// would have put there. Export policy alone says so.
    Given,
    /// Nowhere: import policy, or a statement of our own, has it dropped
    /// here (`set next-hop blackhole`, RFC 7999 §3.3). The next hop is then
    /// as received, and used for nothing.
    Discard,
    /// Where the kernel's own routes send it: a route of our own
    /// ([`crate::local`]), which has no next hop and is not installed.
    Kernel,
    /// Nowhere: a route of a family that is not for forwarding. Its next hop, if
    /// it has one, only says who had the route first, and need not resolve.
    Nowhere,
    /// To its next hop, if there is a way there; without one the route counts all the same,
    /// after those with one. A route of a VPN, or to a label, in the tables of a file in
    /// BIRD's language: whoever is sent it, or takes it into a VRF, is to know of it.
    Loose,
    /// The same for a route of EVPN: what its NLRI has besides, no router on the way there is
    /// to put packets into.
    Overlay,
    /// The way that it came with ([`Extra::hops`]), without which it goes nowhere. There is no
    /// next hop to look for: another table has found it.
    Hops,
}

/// Where a route with `next_hop` goes whose traffic is dropped: a route of our own has the way
/// it is dropped there, of [`Hop::DROPS`].
pub(crate) fn drops(next_hop: &NextHop) -> IpAddr {
    let how = match next_hop {
        NextHop::Ipv4(a) => Hop::DROPS.iter().find(|h| h.gateway == IpAddr::V4(*a)),
        _ => None,
    };
    how.unwrap_or(&Hop::DISCARD).gateway
}

/// The path attributes of one route, in canonical form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathAttrs {
    /// ORIGIN.
    pub origin: Origin,
    /// `AS_PATH` (four-octet ASNs; RFC 6793 §4.2.3 merged any `AS4_PATH`).
    pub as_path: AsPath,
    /// `NEXT_HOP`, or the `MP_REACH_NLRI` next hop.
    pub next_hop: NextHop,
    /// `MULTI_EXIT_DISC`.
    pub med: Option<u32>,
    /// What our own policy says of the route beside its attributes: no
    /// part of what is received or sent.
    pub marks: Marks,
    /// `LOCAL_PREF`; present on routes from internal peers (RFC 4271
    /// §5.1.5) and set by policy otherwise.
    pub local_pref: Option<u32>,
    /// `ATOMIC_AGGREGATE`.
    pub atomic_aggregate: bool,
    /// AGGREGATOR.
    pub aggregator: Option<Aggregator>,
    /// COMMUNITIES, sorted. One that came several times is there as often. The lists are boxed slices, not
    /// `Vec`s: an interned set never grows, and a table has one set per
    /// path, so the capacity field would cost 32 octets a set (four
    /// lists) for nothing.
    pub communities: Box<[Community]>,
    /// Extended Communities, sorted, and as often as they came.
    pub ext_communities: Box<[ExtendedCommunity]>,
    /// Large Communities, sorted and unique.
    pub large_communities: Box<[LargeCommunity]>,
    /// Optional transitive attributes that are only passed on, by type code:
    /// those not known, and the Next Hop-Dependent Characteristics.
    pub unknown: Box<[UnknownAttribute]>,
    /// Only to Customer: the AS that marked the route as not for a
    /// provider, a peer or a route server (RFC 9234 §5). "Once the OTC
    /// Attribute has been set, it MUST be preserved unchanged", so it is
    /// part of the set like any attribute passed on.
    pub otc: Option<Asn>,
    /// `ORIGINATOR_ID` and `CLUSTER_LIST` (RFC 4456 §8), on routes from
    /// internal peers only.
    pub reflection: Option<Box<Reflection>>,
    /// The Accumulated IGP Metric (RFC 7311), from the sessions that it is
    /// enabled on.
    pub aigp: Option<Box<Aigp>>,
    /// What the NLRI of the route says besides its destination, as
    /// [`Nlri::rest`](bgpfc_wire::nlri::Nlri::rest) has it: its label, and of a
    /// route of EVPN more.
    pub nlri_rest: Box<[u8]>,
    /// The path with its signatures (RFC 8205), and what came of checking them.
    /// [`PathAttrs::as_path`] is what counts of the path.
    pub signed: Option<Box<Signed>>,
    /// Which of the attributes above have the Partial bit. What it says of one that
    /// is not there means nothing.
    pub partial: Partial,
    /// What policy keeps with the route besides: no part of what is received or sent.
    pub extra: Option<Box<Extra>>,
}

/// Sort `list` and drop repeats; the common case, already so, allocates
/// nothing.
pub(crate) fn sort_unique<T: Ord + Copy>(list: &mut Box<[T]>) {
    if list.is_sorted_by(|a, b| a < b) {
        return;
    }
    let mut v = std::mem::take(list).into_vec();
    v.sort_unstable();
    v.dedup();
    *list = v.into_boxed_slice();
}

/// What an UPDATE announces, one entry per part of the message, each with
/// the next hop that goes with it (RFC 4760 §3): `NEXT_HOP` for the
/// RFC 4271 NLRI field, the attribute's own for `MP_REACH_NLRI`. IPv4
/// unicast may come in both at once (RFC 7606 §5.1), and in the latter with
/// an IPv6 next hop (RFC 8950 §3). Empty when treated as withdraw; the
/// NLRI field is left out when `NEXT_HOP` is missing, which the decoder
/// already turned into treat-as-withdraw. Each part comes with the Path
/// Identifiers of its prefixes (RFC 7911 §3), as many as the prefixes or
/// none when its family has no ADD-PATH.
pub fn announced(update: &DecodedUpdate) -> impl Iterator<Item = Announced<'_>> {
    let m = &update.message;
    let live = update.treated_as_withdraw.is_none();
    let nlri = m
        .next_hop()
        .filter(|_| live && !m.nlri.is_empty())
        .map(|n| Announced {
            family: AddressFamily::IPV4_UNICAST,
            next_hop: NextHop::Ipv4(n),
            prefixes: &m.nlri,
            ids: m.nlri_ids(),
            rest: &[],
        });
    let mp = (m.mp_reach.as_ref())
        .filter(|r| live && !r.nlri.is_empty())
        .into_iter()
        .flat_map(move |r| {
            let mut from = 0;
            std::iter::from_fn(move || {
                let nlri = r.nlri.get(from..).filter(|left| !left.is_empty())?;
                // As many as say the same besides the destination. IP prefixes
                // have no more to say.
                let of = r.objects.all.get(from..).unwrap_or_default();
                let rest = of.first().map_or(&[][..], |n| &n.rest);
                let n = match of {
                    [] => nlri.len(),
                    of => of.iter().take_while(|n| *n.rest == *rest).count(),
                };
                let ids = m.mp_reach_ids().get(from..from + n).unwrap_or_default();
                from += n;
                Some(Announced {
                    family: r.family,
                    next_hop: r.next_hop,
                    prefixes: &nlri[..n],
                    ids,
                    rest,
                })
            })
        });
    nlri.into_iter().chain(mp)
}

/// Routes of one UPDATE that have the same attributes.
#[derive(Clone, Copy, Debug)]
pub struct Announced<'a> {
    /// Their family.
    pub family: AddressFamily,
    /// Their next hop.
    pub next_hop: NextHop,
    /// Their destinations.
    pub prefixes: &'a [Prefix],
    /// The Path Identifier of each, or none (RFC 7911 §3).
    pub ids: &'a [PathId],
    /// What their NLRI say besides the destination, such as a label.
    pub rest: &'a [u8],
}

/// `m`, which announces routes and withdraws none, with the Path Identifiers
/// of its prefixes (RFC 7911 §3).
pub(crate) fn add_paths(mut m: UpdateMessage, ids: Vec<PathId>) -> UpdateMessage {
    let mut path_ids = PathIds::default();
    if m.mp_reach.is_some() {
        path_ids.mp_reach = ids;
    } else {
        path_ids.nlri = ids;
    }
    m.path_ids = Some(Box::new(path_ids));
    m
}

impl Forward {
    /// Whether a route that goes there counts though there is no way to its next hop.
    #[must_use]
    pub const fn is_loose(self) -> bool {
        matches!(self, Forward::Loose | Forward::Overlay)
    }

    /// Where a route of `family` from a neighbor goes: with tables as those `in_bird`, a route
    /// of a VPN goes to its next hop too.
    pub(crate) const fn of(family: AddressFamily, in_bird: bool) -> Forward {
        match Codec::of(family) {
            _ if family.is_unicast() => Forward::NextHop,
            Some(Codec::Labeled { .. }) if in_bird => Forward::Loose,
            Some(Codec::Evpn) if in_bird => Forward::Overlay,
            _ => Forward::Nowhere,
        }
    }
}

impl PathAttrs {
    /// As the RIB keeps them.
    #[must_use]
    pub fn pack(&self) -> Arc<AttrSet> {
        self.clone().into()
    }

    /// The attributes an UPDATE gives the routes it announces with
    /// `next_hop`, which [`announced`] picks per part of the message.
    #[must_use]
    pub fn from_update(m: &UpdateMessage, next_hop: NextHop) -> PathAttrs {
        let mut attrs = PathAttrs {
            origin: Origin::Incomplete,
            as_path: AsPath::empty(),
            next_hop,
            med: None,
            local_pref: None,
            atomic_aggregate: false,
            marks: Marks::default(),
            aggregator: None,
            communities: Box::default(),
            ext_communities: Box::default(),
            large_communities: Box::default(),
            unknown: Box::default(),
            otc: None,
            aigp: None,
            nlri_rest: Box::default(),
            reflection: None,
            signed: None,
            partial: m.partial,
            extra: None,
        };
        let mut unknown = Vec::new();
        let (mut originator, mut clusters) = (None, None);
        for a in &m.attributes {
            match a {
                PathAttribute::Origin(o) => attrs.origin = *o,
                PathAttribute::AsPath(p) => attrs.as_path = p.clone(),
                PathAttribute::MultiExitDisc(v) => attrs.med = Some(*v),
                PathAttribute::LocalPref(v) => attrs.local_pref = Some(*v),
                PathAttribute::AtomicAggregate => attrs.atomic_aggregate = true,
                PathAttribute::Aggregator(g) => attrs.aggregator = Some(*g),
                PathAttribute::Communities(c) => attrs.communities = c.as_slice().into(),
                PathAttribute::ExtendedCommunities(c) => {
                    attrs.ext_communities = c.as_slice().into();
                }
                PathAttribute::LargeCommunities(c) => attrs.large_communities = c.as_slice().into(),
                PathAttribute::OnlyToCustomer(a) => attrs.otc = Some(*a),
                PathAttribute::Aigp(a) => attrs.aigp = Some(Box::new(a.clone())),
                // Which keys it was checked with is for the caller to know.
                PathAttribute::BgpsecPath(s) => {
                    attrs.signed = Some(Box::new(Signed {
                        keys: 0,
                        ..s.clone()
                    }));
                }
                PathAttribute::OriginatorId(id) => originator = Some(*id),
                PathAttribute::ClusterList(list) => clusters = Some(list),
                // RFC 9552 §5.3: for the routes of its family alone.
                PathAttribute::Unknown { code, .. }
                    if *code == link_state::ATTRIBUTE
                        && (m.mp_reach.as_ref())
                            .is_none_or(|r| r.family != AddressFamily::LINK_STATE) => {}
                PathAttribute::Unknown { flags, code, value } => {
                    unknown.push(UnknownAttribute {
                        flags: *flags,
                        code: *code,
                        value: value.clone(),
                    });
                }
                // The caller chose the next hop for the part of the message
                // the routes came in; the MP attributes are never in
                // `attributes`, the decoder lifts them out.
                PathAttribute::NextHop(_)
                | PathAttribute::MpReach(_)
                | PathAttribute::MpUnreach(_) => {}
            }
        }
        if originator.is_some() || clusters.is_some() {
            attrs.reflection = Some(Box::new(Reflection {
                originator,
                clusters: clusters.map(|c| c.as_slice().into()).unwrap_or_default(),
                from: None,
            }));
        }
        attrs.unknown = unknown.into_boxed_slice();
        attrs.normalise();
        attrs
    }

    /// Sort the lists so equal attribute sets compare
    /// equal whatever order they arrived in. RFC 8092 §3: "duplicate" large
    /// communities "MUST NOT be transmitted".
    ///
    /// NOTE(interop): nobody says so of the other two kinds, which are each "a set" (RFC 1997,
    /// RFC 4360 §2). One that a neighbor sent several times is sent on as often, as BIRD does.
    pub fn normalise(&mut self) {
        self.communities.sort_unstable();
        self.ext_communities.sort_unstable();
        sort_unique(&mut self.large_communities);
        self.unknown.sort_by_key(|u| u.code);
    }

    /// Which of the attributes that [`Partial`] tells of there are.
    fn optional(&self) -> Partial {
        Partial::those(|c| match c {
            code::AGGREGATOR => self.aggregator.is_some(),
            code::COMMUNITIES => !self.communities.is_empty(),
            code::EXTENDED_COMMUNITIES => !self.ext_communities.is_empty(),
            code::LARGE_COMMUNITIES => !self.large_communities.is_empty(),
            _ => self.otc.is_some(),
        })
    }

    /// Say nothing with [`PathAttrs::partial`] of what is not there.
    pub(crate) fn trim_partial(&mut self) {
        let there = self.optional();
        self.partial = Partial::those(|c| self.partial.has(c) && there.has(c));
    }

    /// Set the Partial bits after policy, which had the route with `before`; `ours` if we
    /// originate it. RFC 4271 §5: once set the bit "MUST NOT be set back to 0 by the current
    /// AS", and if new optional transitive attributes "are not attached by the originator, the
    /// Partial bit in the Attribute Flags octet is set to 1".
    ///
    /// NOTE(interop): the Only to Customer attribute that RFC 9234 §5 has us add, which is no
    /// policy, goes without it, as with BIRD.
    ///
    /// Time: O(1).
    pub(crate) fn mark_partial(&mut self, before: &AttrSet, ours: bool) {
        let (was, had) = (before.partial(), before.optional());
        self.partial = Partial::those(|c| was.has(c) || !ours && !had.has(c));
        self.trim_partial();
    }

    /// Leave out Next Hop-Dependent Characteristics that are not about the
    /// route's next hop, which it came with from `sender`, or which we gave
    /// it (`None`). RFC 10093 §2.3 for a route received: "If the two do not
    /// match ... the NHC MUST be discarded"; §2.2 for one we send: "If S has
    /// changed N, it MUST NOT propagate the NHC unchanged", and bgpfc has no
    /// characteristic of its own to put in a new one.
    pub(crate) fn drop_foreign_characteristics(&mut self, sender: Option<(RouterId, Asn)>) {
        let foreign = |u: &UnknownAttribute| {
            u.code == code::NEXT_HOP_CHARACTERISTICS
                && !Nhc::decode(&u.value).is_some_and(|n| n.describes(&self.next_hop, sender))
        };
        if self.unknown.iter().any(foreign) {
            self.remove_unknown(code::NEXT_HOP_CHARACTERISTICS);
        }
    }

    /// The value of the attribute `code` that nothing here reads.
    pub(crate) fn unknown_value(&self, code: u8) -> Option<&[u8]> {
        let found = self.unknown.iter().find(|u| u.code == code);
        found.map(|u| &u.value[..])
    }

    /// Leave out what says how to tunnel traffic: RFC 9012 §11 wants it, and the
    /// Encapsulation Extended Community, filtered "by default for EBGP
    /// sessions", both ways, and RFC 8669 §5 the Prefix-SID attribute kept "at
    /// the administrative boundary of the SR domain".
    pub(crate) fn leave_sr_domain(&mut self) {
        self.remove_unknown(tunnel::TUNNEL_ENCAPSULATION);
        self.remove_unknown(tunnel::PREFIX_SID);
        let has = |c: &ExtendedCommunity| tunnel::is_encapsulation(*c);
        if self.ext_communities.iter().any(has) {
            let mut kept = std::mem::take(&mut self.ext_communities).into_vec();
            kept.retain(|c| !tunnel::is_encapsulation(*c));
            self.ext_communities = kept.into();
        }
    }

    /// See to the tunnels of a route of `family` that came from within the
    /// domain; `false` if it is to be treated as withdrawn.
    pub(crate) fn check_tunnels(&mut self, family: AddressFamily) -> bool {
        // RFC 8669 §6: ignored, "and not advertise it to other BGP peers".
        if (self.unknown_value(tunnel::PREFIX_SID)).is_some_and(|v| !tunnel::is_prefix_sid(v)) {
            self.remove_unknown(tunnel::PREFIX_SID);
        }
        let encapsulation = self.unknown_value(tunnel::TUNNEL_ENCAPSULATION);
        if let Some(Codec::SrPolicy { .. }) = Codec::of(family) {
            return tunnel::is_sr_policy(encapsulation, &self.communities, &self.ext_communities);
        }
        // RFC 9012 §6 lists the families that it is for.
        let listed = family.is_unicast()
            || matches!(Codec::of(family), Some(Codec::Labeled { .. } | Codec::Evpn));
        let Some(value) = encapsulation.filter(|_| listed) else {
            return true;
        };
        let Some(usable) = tunnel::usable(value) else {
            return false;
        };
        for u in &mut self.unknown {
            if u.code == tunnel::TUNNEL_ENCAPSULATION {
                usable.clone_into(&mut u.value);
            }
        }
        true
    }

    /// Whether the attributes are more than an [`AttrSet`](crate::AttrSet) holds, and four times
    /// what any message does (RFC 8654 §4), so that a policy that made them of a route has to
    /// have it rejected.
    ///
    /// Time: O(1).
    #[must_use]
    pub fn is_oversized(&self) -> bool {
        let communities = self.communities.len()
            + 2 * self.ext_communities.len()
            + 3 * self.large_communities.len();
        self.as_path.words().len() + communities > 65_000
    }

    /// Leave out what is discarded where it is malformed, with the route kept (RFC 7606 §7.6
    /// and §7.7, RFC 7311 §3.2); whether there was any.
    pub(crate) fn discard(&mut self) -> bool {
        let atomic = std::mem::take(&mut self.atomic_aggregate);
        let aggregator = self.aggregator.take().is_some();
        self.aigp.take().is_some() || aggregator || atomic
    }

    /// Leave out the attribute `code`; whether there was one.
    pub(crate) fn remove_unknown(&mut self, code: u8) -> bool {
        let has = self.unknown.iter().any(|u| u.code == code);
        if has {
            let mut kept = std::mem::take(&mut self.unknown).into_vec();
            kept.retain(|u| u.code != code);
            self.unknown = kept.into_boxed_slice();
        }
        has
    }

    /// The next hop to use as an address (the global one for IPv6). That of
    /// [`Hop::DISCARD`] stands for a route whose traffic is dropped, and
    /// [`KERNELS`] for one that the kernel has a route for.
    #[must_use]
    pub fn next_hop_addr(&self) -> IpAddr {
        match self.marks.forward {
            Forward::NextHop | Forward::Given | Forward::Loose | Forward::Overlay => {}
            Forward::Discard => return drops(&self.next_hop),
            Forward::Kernel | Forward::Nowhere | Forward::Hops => return KERNELS,
        }
        match &self.next_hop {
            NextHop::None => KERNELS,
            NextHop::Ipv4(a) => IpAddr::V4(*a),
            NextHop::Ipv6 { global, .. } => IpAddr::V6(*global),
        }
    }

    /// The next hop to resolve, as [`AttrSet::target`] has it.
    #[must_use]
    pub fn target(&self) -> Target {
        Target {
            addr: self.next_hop_addr(),
            encap: match self.marks.forward {
                Forward::NextHop | Forward::Loose => Encap::read(&self.nlri_rest),
                _ => Encap::None,
            },
            label: self.extra.as_ref().and_then(|e| e.label.given()),
        }
    }

    /// Whether the route carries `c` (RFC 1997 well-known values among
    /// them).
    #[must_use]
    pub fn has_community(&self, c: Community) -> bool {
        self.communities.binary_search(&c).is_ok()
    }

    /// Give the route the community `c`, unless it has it.
    pub fn add_community(&mut self, c: Community) {
        if let Err(at) = self.communities.binary_search(&c) {
            let mut communities = std::mem::take(&mut self.communities).into_vec();
            communities.insert(at, c);
            self.communities = communities.into();
        }
    }

    /// Build the UPDATE announcing `nlri` of `family` with these
    /// attributes. IPv4 unicast uses the RFC 4271 fields; every other
    /// family goes in `MP_REACH_NLRI` (RFC 4760 §3), and so does a route with a
    /// signed path (RFC 8205 §4.1).
    #[must_use]
    pub fn to_update(&self, family: AddressFamily, nlri: Vec<Prefix>) -> UpdateMessage {
        self.clone().into_update(family, nlri)
    }

    /// [`PathAttrs::to_update`] without a copy of the attributes.
    #[must_use]
    pub fn into_update(mut self, family: AddressFamily, nlri: Vec<Prefix>) -> UpdateMessage {
        let (next_hop, signed) = (self.next_hop, self.signed.take());
        self.trim_partial();
        let partial = self.partial;
        let mut attributes = self.into_attributes();
        pass_on(&mut attributes);
        let is_signed = signed.is_some();
        attributes.extend(signed.map(|s| PathAttribute::BgpsecPath(*s)));
        UpdateMessage {
            partial,
            ..update_with(attributes, next_hop, is_signed, family, nlri)
        }
    }

    /// As [`PathAttrs::into_update`], with the flags the attributes came with:
    /// not to send the routes on, but to say what they are, with an `AS_PATH`.
    pub(crate) fn into_description(
        mut self,
        family: AddressFamily,
        nlri: Vec<Prefix>,
    ) -> UpdateMessage {
        let next_hop = self.next_hop;
        self.trim_partial();
        let partial = self.partial;
        UpdateMessage {
            partial,
            ..update_with(self.into_attributes(), next_hop, false, family, nlri)
        }
    }

    /// The attributes other than the next hop, in type order, with the
    /// flags they came with, but for what [`PathAttrs::partial`] says.
    #[must_use]
    pub fn attributes(&self) -> Vec<PathAttribute> {
        self.clone().into_attributes()
    }

    /// [`PathAttrs::attributes`] without a copy of them.
    fn into_attributes(self) -> Vec<PathAttribute> {
        let mut out = Vec::with_capacity(8);
        out.push(PathAttribute::Origin(self.origin));
        out.push(PathAttribute::AsPath(self.as_path));
        out.extend(self.med.map(PathAttribute::MultiExitDisc));
        out.extend(self.local_pref.map(PathAttribute::LocalPref));
        if self.atomic_aggregate {
            out.push(PathAttribute::AtomicAggregate);
        }
        out.extend(self.aggregator.map(PathAttribute::Aggregator));
        if !self.communities.is_empty() {
            out.push(PathAttribute::Communities(self.communities.into_vec()));
        }
        if let Some(r) = self.reflection {
            out.extend(r.originator.map(PathAttribute::OriginatorId));
            if !r.clusters.is_empty() {
                out.push(PathAttribute::ClusterList(r.clusters.into_vec()));
            }
        }
        if !self.ext_communities.is_empty() {
            let list = self.ext_communities.into_vec();
            out.push(PathAttribute::ExtendedCommunities(list));
        }
        out.extend(self.aigp.map(|a| PathAttribute::Aigp(*a)));
        if !self.large_communities.is_empty() {
            let list = self.large_communities.into_vec();
            out.push(PathAttribute::LargeCommunities(list));
        }
        out.extend(self.otc.map(PathAttribute::OnlyToCustomer));
        out.extend(self.unknown.into_iter().map(|u| PathAttribute::Unknown {
            flags: u.flags,
            code: u.code,
            value: u.value,
        }));
        out
    }

    /// Whether the next hop belongs to `afi`'s address family. IPv4 NLRI
    /// may carry an IPv6 next hop (RFC 8950), so this is informational.
    #[must_use]
    pub fn next_hop_afi(&self) -> Afi {
        match self.next_hop {
            NextHop::Ipv4(_) => Afi::Ipv4,
            NextHop::Ipv6 { .. } => Afi::Ipv6,
            NextHop::None => Afi::Unknown(0),
        }
    }
}

/// Give `attributes` the flags they have when a route is sent on.
fn pass_on(attributes: &mut [PathAttribute]) {
    for a in attributes {
        if let PathAttribute::Unknown { flags, code, .. } = a
            && !matches!(
                *code,
                code::NEXT_HOP_CHARACTERISTICS
                    | code::PMSI_TUNNEL
                    | tunnel::PREFIX_SID
                    | tunnel::TUNNEL_ENCAPSULATION
            )
            && *flags & flags::TRANSITIVE != 0
        {
            // RFC 4271 §5: an unrecognised optional transitive
            // attribute is passed on with the Partial bit set.
            *flags |= flags::PARTIAL;
        }
    }
}

/// The UPDATE that announces `nlri` of `family` through `next_hop` with
/// `attributes`, `signed` ones or not.
fn update_with(
    attributes: Vec<PathAttribute>,
    next_hop: NextHop,
    signed: bool,
    family: AddressFamily,
    nlri: Vec<Prefix>,
) -> UpdateMessage {
    let mut m = UpdateMessage {
        attributes,
        ..UpdateMessage::default()
    };
    match (family, next_hop) {
        (AddressFamily::IPV4_UNICAST, NextHop::Ipv4(n)) if !signed => {
            m.attributes.push(PathAttribute::NextHop(n));
            m.nlri = nlri;
        }
        _ => {
            m.mp_reach = Some(MpReach {
                family,
                next_hop,
                nlri,
                objects: Objects::default(),
            });
        }
    }
    m.attributes.sort_by_key(PathAttribute::code);
    m
}

/// Octets on their way to a hasher, passed on in long runs.
pub(crate) struct Chunks<'a, H: Hasher> {
    state: &'a mut H,
    buf: [u8; 128],
    used: usize,
}

impl<'a, H: Hasher> Chunks<'a, H> {
    pub(crate) fn new(state: &'a mut H) -> Self {
        Chunks {
            state,
            buf: [0; 128],
            used: 0,
        }
    }

    pub(crate) fn put(&mut self, octets: &[u8]) {
        if self.used + octets.len() > self.buf.len() {
            self.flush();
            if octets.len() > self.buf.len() {
                self.state.write(octets);
                return;
            }
        }
        self.buf[self.used..self.used + octets.len()].copy_from_slice(octets);
        self.used += octets.len();
    }

    pub(crate) fn len(&mut self, n: usize) {
        // invariant: no attribute list is anywhere near 2^32 long; the
        // value only has to be the same for equal lists.
        self.put(&u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
    }

    pub(crate) fn flush(&mut self) {
        if self.used > 0 {
            self.state.write(&self.buf[..self.used]);
            self.used = 0;
        }
    }
}
