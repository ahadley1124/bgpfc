//! The attribute set of a route, shared between every route that carries
//! the same attributes (AGENTS.md §7, "Allocation").
//!
//! Implements: RFC 4271 §4.3 (the well-known attributes), §5 (unknown
//! optional transitive attributes are carried with the Partial bit);
//! RFC 4760 §3 (the next hop of multiprotocol routes); RFC 8950 §3 (IPv4
//! routes with an IPv6 next hop); RFC 1997, 4360, 8092 (communities);
//! RFC 7911 §3 (the Path Identifiers of announced and sent prefixes);
//! RFC 4456 §8 (`ORIGINATOR_ID` and `CLUSTER_LIST`);
//! RFC 9234 §5 (the Only to Customer attribute, kept in the set so that it
//! is passed on unchanged); RFC 10093 §2.2, §2.3 (Next Hop-Dependent
//! Characteristics only with the next hop they are about).

use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState};
use std::net::IpAddr;
use std::sync::Arc;

use bgpfc_wire::aigp::Aigp;
use bgpfc_wire::as_path::AsPath;
use bgpfc_wire::attribute::{Aggregator, Origin, PathAttribute, code, flags};
use bgpfc_wire::bgpsec::Signed;
use bgpfc_wire::community::{Community, ExtendedCommunity, LargeCommunity};
use bgpfc_wire::link_state;
use bgpfc_wire::mp::{MpReach, NextHop};
use bgpfc_wire::nhc::Nhc;
use bgpfc_wire::nlri::{Codec, Objects};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::tunnel;
use bgpfc_wire::types::{AddressFamily, Afi, Asn, PathId, RouterId};
use bgpfc_wire::update::{DecodedUpdate, PathIds, UpdateMessage};

use crate::attr_set::AttrSet;
use crate::nexthop::{Hop, KERNELS};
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
}

/// Where the traffic to a route goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Forward {
    /// To its next hop.
    #[default]
    NextHop,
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
    /// COMMUNITIES, sorted and unique. The lists are boxed slices, not
    /// `Vec`s: an interned set never grows, and a table has one set per
    /// path, so the capacity field would cost 32 octets a set (four
    /// lists) for nothing.
    pub communities: Box<[Community]>,
    /// Extended Communities, sorted and unique.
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
}

/// Sort `list` and drop repeats; the common case, already so, allocates
/// nothing.
fn sort_unique<T: Ord + Copy>(list: &mut Box<[T]>) {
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

impl PathAttrs {
    /// As the RIB keeps them.
    #[must_use]
    pub fn pack(&self) -> AttrSet {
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
            }));
        }
        attrs.unknown = unknown.into_boxed_slice();
        attrs.normalise();
        attrs
    }

    /// Sort and deduplicate the sets so equal attribute sets compare
    /// equal whatever order they arrived in.
    pub fn normalise(&mut self) {
        sort_unique(&mut self.communities);
        sort_unique(&mut self.ext_communities);
        sort_unique(&mut self.large_communities);
        self.unknown.sort_by_key(|u| u.code);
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
        if self
            .ext_communities
            .iter()
            .any(|c| tunnel::is_encapsulation(*c))
        {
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
            Forward::NextHop => {}
            Forward::Discard => return Hop::DISCARD.gateway,
            Forward::Kernel | Forward::Nowhere => return KERNELS,
        }
        match &self.next_hop {
            NextHop::None => KERNELS,
            NextHop::Ipv4(a) => IpAddr::V4(*a),
            NextHop::Ipv6 { global, .. } => IpAddr::V6(*global),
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
        let mut attributes = self.to_attributes();
        attributes.extend(
            self.signed
                .iter()
                .map(|s| PathAttribute::BgpsecPath((**s).clone())),
        );
        self.update_with(attributes, self.signed.is_some(), family, nlri)
    }

    /// As [`PathAttrs::to_update`], with the flags the attributes came with:
    /// not to send the routes on, but to say what they are, with an `AS_PATH`.
    pub(crate) fn describe(&self, family: AddressFamily, nlri: Vec<Prefix>) -> UpdateMessage {
        self.update_with(self.attributes(), false, family, nlri)
    }

    fn update_with(
        &self,
        attributes: Vec<PathAttribute>,
        signed: bool,
        family: AddressFamily,
        nlri: Vec<Prefix>,
    ) -> UpdateMessage {
        let mut m = UpdateMessage {
            attributes,
            ..UpdateMessage::default()
        };
        match (family, &self.next_hop) {
            (AddressFamily::IPV4_UNICAST, NextHop::Ipv4(n)) if !signed => {
                m.attributes.push(PathAttribute::NextHop(*n));
                m.nlri = nlri;
            }
            _ => {
                m.mp_reach = Some(MpReach {
                    family,
                    next_hop: self.next_hop,
                    nlri,
                    objects: Objects::default(),
                });
            }
        }
        m.attributes.sort_by_key(PathAttribute::code);
        m
    }

    /// The attributes other than the next hop, in type order, as the route
    /// is sent on.
    fn to_attributes(&self) -> Vec<PathAttribute> {
        let mut out = self.attributes();
        for a in &mut out {
            if let PathAttribute::Unknown { flags, code, .. } = a
                && !matches!(
                    *code,
                    code::NEXT_HOP_CHARACTERISTICS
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
        out
    }

    /// The attributes other than the next hop, in type order, with the
    /// flags they came with.
    #[must_use]
    pub fn attributes(&self) -> Vec<PathAttribute> {
        let mut out = vec![
            PathAttribute::Origin(self.origin),
            PathAttribute::AsPath(self.as_path.clone()),
        ];
        if let Some(m) = self.med {
            out.push(PathAttribute::MultiExitDisc(m));
        }
        if let Some(l) = self.local_pref {
            out.push(PathAttribute::LocalPref(l));
        }
        if self.atomic_aggregate {
            out.push(PathAttribute::AtomicAggregate);
        }
        if let Some(a) = self.aggregator {
            out.push(PathAttribute::Aggregator(a));
        }
        if !self.communities.is_empty() {
            out.push(PathAttribute::Communities(self.communities.to_vec()));
        }
        if let Some(r) = &self.reflection {
            out.extend(r.originator.map(PathAttribute::OriginatorId));
            if !r.clusters.is_empty() {
                out.push(PathAttribute::ClusterList(r.clusters.to_vec()));
            }
        }
        if !self.ext_communities.is_empty() {
            out.push(PathAttribute::ExtendedCommunities(
                self.ext_communities.to_vec(),
            ));
        }
        if let Some(a) = &self.aigp {
            out.push(PathAttribute::Aigp((**a).clone()));
        }
        if !self.large_communities.is_empty() {
            out.push(PathAttribute::LargeCommunities(
                self.large_communities.to_vec(),
            ));
        }
        if let Some(a) = self.otc {
            out.push(PathAttribute::OnlyToCustomer(a));
        }
        for u in &self.unknown {
            out.push(PathAttribute::Unknown {
                flags: u.flags,
                code: u.code,
                value: u.value.clone(),
            });
        }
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

/// Shares one allocation between routes with equal attributes.
///
/// Sets are kept by their hash, worked out once per call: hashing a whole
/// set is most of what interning costs, and a table of the sets
/// themselves hashed each one again to insert it and again every time the
/// table grew. The hash is keyed (`RandomState`), so a peer cannot choose
/// sets that collide; two different sets that collide anyway are not
/// shared, which costs memory, not correctness.
#[derive(Debug)]
pub struct Interner<S = RandomState> {
    sets: HashMap<u64, Arc<AttrSet>, BuildHasherDefault<Prehashed>>,
    hasher: S,
    /// Size after the last sweep; a sweep runs when the set doubles.
    swept_at: usize,
}

/// The hasher of a table keyed by hashes already worked out: it passes
/// them through.
#[derive(Default)]
struct Prehashed(u64);

impl Hasher for Prehashed {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        // Only u64 keys are hashed here; this keeps any other input usable.
        for &b in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(b);
        }
    }

    fn write_u64(&mut self, v: u64) {
        self.0 = v;
    }
}

impl Default for Interner {
    fn default() -> Self {
        Interner::with_hasher(RandomState::new())
    }
}

impl<S: BuildHasher> Interner<S> {
    /// An empty interner hashing with `hasher`.
    pub fn with_hasher(hasher: S) -> Interner<S> {
        Interner {
            sets: HashMap::default(),
            hasher,
            swept_at: 0,
        }
    }

    /// The shared instance of `attrs`.
    pub fn intern(&mut self, attrs: impl Into<AttrSet>) -> Arc<AttrSet> {
        let attrs = attrs.into();
        let hash = self.hasher.hash_one(&attrs);
        if let Some(a) = self.sets.get(&hash) {
            if **a == attrs {
                return Arc::clone(a);
            }
            // A collision: this one is not shared.
            return Arc::new(attrs);
        }
        if self.sets.len() >= 2 * self.swept_at.max(1024) {
            self.sweep();
        }
        let a = Arc::new(attrs);
        self.sets.insert(hash, Arc::clone(&a));
        a
    }

    /// Give back one holder's share of `attrs`, and drop the entry as well
    /// when that was the last one outside the interner. Removing a route
    /// through here frees its attribute set with the route, rather than at
    /// the next sweep; the sweep remains for sets released otherwise.
    pub fn release(&mut self, attrs: Arc<AttrSet>) {
        // Two holders: the interner and `attrs`. No other thread can take
        // a new one from nothing, so the count cannot rise meanwhile.
        if Arc::strong_count(&attrs) == 2 {
            let hash = self.hasher.hash_one(&*attrs);
            // Equal attributes in another allocation are not ours to drop.
            if self
                .sets
                .get(&hash)
                .is_some_and(|held| Arc::ptr_eq(held, &attrs))
            {
                self.sets.remove(&hash);
            }
        }
        drop(attrs);
        self.shrink();
    }

    /// Drop entries no route uses any more.
    pub fn sweep(&mut self) {
        self.sets.retain(|_, a| Arc::strong_count(a) > 1);
        self.swept_at = self.sets.len();
        self.shrink();
    }

    /// Give back most of the table once it is mostly empty, as after a peer
    /// with a full table goes: a hash table keeps its capacity otherwise.
    /// Halving the length each time keeps this O(1) per removal.
    fn shrink(&mut self) {
        if self.sets.capacity() > 64 && self.sets.len() < self.sets.capacity() / 4 {
            self.sets.shrink_to(self.sets.len() * 2);
        }
    }

    /// Distinct attribute sets held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.sets.len()
    }

    /// Entries the table has room for without growing.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.sets.capacity()
    }

    /// Whether nothing is interned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sets.is_empty()
    }
}
