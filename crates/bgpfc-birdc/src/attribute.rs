//! The lines that an attribute of a route is shown in. BIRD 3.4.1 goes on in the next line with a
//! long list of communities, and shows only the beginning of a long path. `birdc` takes no line of
//! 4096 octets: it drops it, and the route is shown without what stood there.

/// From how much on a list of clusters ends, its name included.
const CLUSTERS: usize = 495;
/// The same of the providers of an ASPA record.
const PROVIDERS: usize = 488;
/// How long another attribute may be, without its name: a path, and a string.
const MOST: [usize; 2] = [499, 500];
/// What is left of one that is longer.
const LEFT: usize = 488;

/// The lines for the attribute `name` with `value`, each with the tabs that it begins with.
///
/// Which kind of value it is says its text: `(1,2)` is a community, `(1, 2, 3)` a large one and
/// `(rt, 1, 2)` an extended one.
///
/// NOTE(interop): for a string of more than 500 characters BIRD shows the value of whichever
/// attribute it showed before. Here it is the beginning of the string.
///
/// Time: O(n), n the length of `value`.
#[must_use]
pub fn lines(name: &str, value: &str) -> Vec<String> {
    let whole = format!("\t{name}: {value}");
    // Without the tab, which counts for nothing below.
    let named = name.len() + 2;
    let end = match name {
        "bgp_cluster_list" => Some(CLUSTERS),
        "aspa_providers" => Some(PROVIDERS),
        _ => None,
    };
    if let Some(end) = end {
        return vec![match first_end(&whole[1..], named, end) {
            Some(at) => format!("{} ...", &whole[..=at]),
            None => whole,
        }];
    }
    if let Some(end) = list(value) {
        return folded(&whole[1..], named, end);
    }
    let is_path = value.bytes().all(|b| !b.is_ascii_alphabetic());
    let most = MOST[usize::from(!is_path)];
    if value.len() <= most {
        return vec![whole];
    }
    let left = value.floor_char_boundary(LEFT);
    vec![format!("\t{name}: {}...", &value[..left])]
}

/// From how much on a line of the list of communities `value` ends, if it is one.
fn list(value: &str) -> Option<usize> {
    let (first, _) = value.strip_prefix('(')?.split_once(')')?;
    if first.starts_with(|c: char| c.is_ascii_alphabetic()) {
        first.contains(", ").then_some(436)
    } else if first.contains(", ") {
        Some(435)
    } else {
        first.contains(',').then_some(476)
    }
}

/// The first blank of `text` after `from` that has `end` octets or more before it.
fn first_end(text: &str, from: usize, end: usize) -> Option<usize> {
    let from = end.max(from);
    let rest = text.get(from..)?;
    rest.find(' ').map(|at| from + at)
}

/// The list `text`, whose first community begins at `from`, in lines of about `end` octets.
fn folded(text: &str, from: usize, end: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let (mut rest, mut from, mut tabs) = (text, from, "\t");
    // Communities have blanks within them.
    while let Some(at) = (rest.get(end.max(from).saturating_sub(1)..))
        .and_then(|r| r.find(") ("))
        .map(|at| end.max(from) - 1 + at + 1)
    {
        lines.push(format!("{tabs}{}", &rest[..at]));
        (rest, from, tabs) = (&rest[at + 1..], 0, "\t\t");
    }
    lines.push(format!("{tabs}{rest}"));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `n` octets of `item`, with a blank between two of them.
    fn many(item: &str, n: usize) -> String {
        vec![item; n].join(" ")
    }

    #[test]
    fn short_ones_have_one_line() {
        for (name, value) in [
            ("bgp_path", "65001 65002"),
            ("bgp_path", ""),
            ("bgp_community", "(1,2) (3,4)"),
            ("bgp_atomic_aggr", ""),
            ("mine", "some text"),
        ] {
            assert_eq!(lines(name, value), [format!("\t{name}: {value}")]);
        }
    }

    /// Where BIRD 3.4.1 begins a new line: once a line, with its name but without its tabs,
    /// has 476 octets, or 436 and 435 of the longer kinds.
    #[test]
    fn a_list_of_communities_goes_on_in_the_next_line() {
        for (name, item, end) in [
            ("bgp_community", "(65000,12345)", 476),
            ("mine", "(1,2)", 476),
            ("bgp_ext_community", "(rt, 65000, 12)", 436),
            ("bgp_ext_community", "(generic, 0x1, 0x22)", 436),
            ("bgp_large_community", "(65000, 1, 23)", 435),
        ] {
            let value = many(item, 400);
            let all = lines(name, &value);
            assert!(all.len() > 4, "{name}");
            for (at, line) in all.iter().enumerate() {
                let tabs = if at == 0 { "\t" } else { "\t\t" };
                let text = line.strip_prefix(tabs).unwrap();
                assert!(!text.starts_with('\t') && text.ends_with(')'), "{line}");
                assert!(text.len() < end + item.len() + 1, "{line}");
                if at + 1 < all.len() {
                    assert!(text.len() >= end, "{line}");
                }
            }
            let text: Vec<&str> = all.iter().map(|l| l.trim_start()).collect();
            assert_eq!(text.join(" "), format!("{name}: {value}"));
        }
    }

    /// One octet makes the difference, and the last community of all begins no line of its own
    /// for nothing.
    #[test]
    fn a_line_ends_at_its_octet() {
        // `mine: ` and communities of six octets with their blanks.
        let value = format!("(1,23) {}", many("(1,2)", 77));
        let text = format!("mine: {value}");
        assert_eq!(text.len(), 474);
        assert_eq!(lines("mine", &format!("{value} (9,9)")).len(), 1);
        let value = value.replace("(1,23)", "(1,2345)");
        assert_eq!(format!("mine: {value}").len(), 476);
        assert_eq!(lines("mine", &value).len(), 1);
        let two = lines("mine", &format!("{value} (9,9)"));
        assert_eq!(two[1..], ["\t\t(9,9)"]);
    }

    #[test]
    fn a_long_list_of_numbers_ends_with_dots() {
        for (name, end) in [("bgp_cluster_list", 495), ("aspa_providers", 488)] {
            let all = lines(name, &many("65001", 300));
            let [line] = &all[..] else {
                panic!("{all:?}");
            };
            let text = line.strip_suffix(" 65001 ...").unwrap();
            assert!((end - 6..end).contains(&(text.len() - 1)), "{line}");
        }
        // One that has them with its last number is whole.
        let value = format!("{} 1234567890", many("65001", 78));
        assert_eq!("bgp_cluster_list: ".len() + value.len(), 496);
        assert_eq!(
            lines("bgp_cluster_list", &value),
            [format!("\tbgp_cluster_list: {value}")]
        );
    }

    #[test]
    fn a_path_and_a_string_are_cut_at_their_octet() {
        let path = |n: usize| "1234 ".repeat(120)[..n].trim_end().to_owned();
        assert_eq!(
            lines("mine", &path(499)),
            [format!("\tmine: {}", path(499))]
        );
        let long = path(504);
        assert_eq!(long.len(), 504);
        assert_eq!(
            lines("mine", &long),
            [format!("\tmine: {}...", &long[..488])]
        );
        let text = |n: usize| "x".repeat(n);
        assert_eq!(
            lines("mine", &text(500)),
            [format!("\tmine: {}", text(500))]
        );
        assert_eq!(
            lines("mine", &text(501)),
            [format!("\tmine: {}...", text(488))]
        );
        // Never within a character.
        let two = "é".repeat(400);
        assert_eq!(
            lines("mine", &two),
            [format!("\tmine: {}...", "é".repeat(244))]
        );
    }
}
