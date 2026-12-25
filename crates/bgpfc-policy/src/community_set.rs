//! Matching communities against the sets of the configuration
//! (`docs/config.md`, "Community sets").

use bgpfc_config::community::{CommunityKind, CommunityPattern, Fields};
use bgpfc_rib::PathAttrs;

/// A compiled set of communities: the entries with one first number, most
/// of them in practice, sorted by it, so that a large set costs a search
/// and not a scan.
#[derive(Clone, Debug, Default)]
pub struct CommunitySet {
    /// Entries for one first number: an AS, or an extended type.
    by_first: Vec<CommunityPattern>,
    /// The entries with a range of them.
    wide: Vec<CommunityPattern>,
}

impl CommunitySet {
    /// The set with these entries.
    #[must_use]
    pub fn new(entries: &[CommunityPattern]) -> CommunitySet {
        let one_first = |p: &&CommunityPattern| p.0[0].0 == p.0[0].1;
        let (mut by_first, wide): (Vec<CommunityPattern>, _) = entries.iter().partition(one_first);
        by_first.sort_unstable();
        CommunitySet { by_first, wide }
    }

    /// Whether `community` is in the set.
    #[must_use]
    pub fn contains(&self, community: impl Fields) -> bool {
        let fields = community.fields();
        let from = self.by_first.partition_point(|p| p.0[0].0 < fields[0]);
        self.by_first[from..]
            .iter()
            .take_while(|p| p.0[0].0 == fields[0])
            .chain(&self.wide)
            .any(|p| p.matches(fields))
    }

    /// Whether the route has a community of `kind` that is in the set.
    pub(crate) fn any_of(&self, kind: CommunityKind, attrs: &PathAttrs) -> bool {
        match kind {
            CommunityKind::Standard => attrs.communities.iter().any(|c| self.contains(*c)),
            CommunityKind::Extended => attrs.ext_communities.iter().any(|c| self.contains(*c)),
            CommunityKind::Large => attrs.large_communities.iter().any(|c| self.contains(*c)),
        }
    }

    /// Leave of the communities of `kind` those in the set, with `keep`, or
    /// those that are not.
    pub(crate) fn filter(&self, kind: CommunityKind, keep: bool, attrs: &mut PathAttrs) {
        match kind {
            CommunityKind::Standard => self.retain(keep, &mut attrs.communities),
            CommunityKind::Extended => self.retain(keep, &mut attrs.ext_communities),
            CommunityKind::Large => self.retain(keep, &mut attrs.large_communities),
        }
    }

    fn retain<C: Fields>(&self, keep: bool, list: &mut Box<[C]>) {
        let mut left = std::mem::take(list).into_vec();
        left.retain(|c| self.contains(*c) == keep);
        *list = left.into_boxed_slice();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bgpfc_wire::community::Community;
    use proptest::prelude::*;

    fn field() -> impl Strategy<Value = (u32, u32)> {
        (0u32..5, 0u32..5).prop_map(|(a, b)| (a.min(b), a.max(b)))
    }

    proptest! {
        /// The search finds what a look at every entry does.
        #[test]
        fn a_set_holds_what_any_of_its_entries_does(
            entries in proptest::collection::vec((field(), field()), 0..12),
            asn in 0u16..6,
            value in 0u16..6,
        ) {
            let entries: Vec<_> = (entries.into_iter())
                .map(|(a, b)| CommunityPattern([a, b, (0, 0)]))
                .collect();
            let c = Community::new(asn, value);
            let any = entries.iter().any(|p| p.matches(c.fields()));
            prop_assert_eq!(CommunitySet::new(&entries).contains(c), any);
        }
    }
}
