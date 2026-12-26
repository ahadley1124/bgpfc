//! A file in BIRD's language that somebody has broken gives errors, each with a place in it, and
//! never a panic (AGENTS.md §1.6): the golden files with parts taken out, doubled, moved, cut
//! off, or with other words in between.

use proptest::prelude::*;

const FILES: [&str; 8] = [
    include_str!("golden/bird-babel.conf"),
    include_str!("golden/bird-edge.conf"),
    include_str!("golden/bird-ospf.conf"),
    include_str!("golden/bird-radv.conf"),
    include_str!("golden/bird-rip.conf"),
    include_str!("golden/bird-refused.conf"),
    include_str!("golden/bird-roas.conf"),
    include_str!("golden/bird-statics.conf"),
];

/// What people leave out, put in twice or mistake for something else.
const WORDS: [&str; 40] = [
    "{",
    "}",
    ";",
    "[",
    "]",
    "(",
    ")",
    "\"",
    "/*",
    "#",
    ",",
    "=",
    "~",
    "!",
    "..",
    "::",
    "%",
    "0",
    "-1",
    "4294967296",
    "10.0.0.0/33",
    "2001:db8::/129",
    "route",
    "protocol",
    "template",
    "filter",
    "function",
    "if",
    "then",
    "else",
    "case",
    "accept",
    "include",
    "from",
    "ipv4",
    "all",
    "none",
    "on",
    "\u{e9}",
    "'",
];

#[derive(Clone, Debug)]
enum Edit {
    Remove(usize, usize),
    Double(usize, usize),
    Insert(usize, usize),
    Move(usize, usize, usize),
    Cut(usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    let (at, len) = (any::<usize>(), 1usize..60);
    prop_oneof![
        3 => (at, len.clone()).prop_map(|(a, n)| Edit::Remove(a, n)),
        2 => (at, len.clone()).prop_map(|(a, n)| Edit::Double(a, n)),
        4 => (at, 0..WORDS.len()).prop_map(|(a, w)| Edit::Insert(a, w)),
        2 => (at, len, at).prop_map(|(a, n, b)| Edit::Move(a, n, b)),
        1 => at.prop_map(Edit::Cut),
    ]
}

/// `at` as a place in `text` between two characters.
fn place(text: &str, at: usize) -> usize {
    let at = at % (text.len() + 1);
    (0..=at).rev().find(|i| text.is_char_boundary(*i)).unwrap()
}

fn apply(text: &mut String, edit: &Edit) {
    let range = |text: &str, at: usize, n: usize| {
        let from = place(text, at);
        from..place(text, (from + n).min(text.len()))
    };
    match *edit {
        Edit::Remove(at, n) => text.replace_range(range(text, at, n), ""),
        Edit::Double(at, n) => {
            let r = range(text, at, n);
            let part = text[r.clone()].to_owned();
            text.insert_str(r.end, &part);
        }
        Edit::Insert(at, w) => text.insert_str(place(text, at), &format!(" {} ", WORDS[w])),
        Edit::Move(at, n, to) => {
            let r = range(text, at, n);
            let part = text[r.clone()].to_owned();
            text.replace_range(r, "");
            text.insert_str(place(text, to), &part);
        }
        Edit::Cut(at) => text.truncate(place(text, at)),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(600))]
    #[test]
    fn a_broken_file_is_refused_with_a_place(
        file in 0..FILES.len(),
        edits in proptest::collection::vec(edit(), 1..5),
    ) {
        let mut text = FILES[file].to_owned();
        for e in &edits {
            apply(&mut text, e);
        }
        match bgpfc_config::parse_str("broken", &text) {
            Ok(c) => prop_assert!(bgpfc_config::ConfigDiff::between(&c, &c).is_empty()),
            Err(e) => {
                let said = e.to_string();
                let at = said.strip_prefix("broken:").and_then(|s| s.split(':').next());
                let line: usize = at.and_then(|n| n.parse().ok()).unwrap_or(0);
                prop_assert!((1..=text.lines().count() + 1).contains(&line), "{}", said);
            }
        }
    }
}
