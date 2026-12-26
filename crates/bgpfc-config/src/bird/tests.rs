//! What is said of single statements. Whole files are in `tests/golden`.

use super::*;

fn parsed(text: &str) -> Result<Config, String> {
    crate::parse_str("t.conf", text).map_err(|e| e.to_string())
}

/// A file with one neighbor that has `options`, with `channel` in its channel.
fn neighbor(options: &str, channel: &str) -> String {
    format!(
        "router id 192.0.2.1; protocol bgp b {{ local as 65000; neighbor 192.0.2.2 as 65001; \
         {options} ipv4 {{ import all; export all; {channel} }}; }}"
    )
}

#[test]
fn files_are_told_apart_by_what_stands_in_them() {
    for ours in [
        "router-id 192.0.2.1; local-as 65000;",
        "neighbor 192.0.2.1 { remote-as 1; }",
        "# protocol bgp { }\nlocal-as 65000;",
    ] {
        assert!(!is_bird(ours), "{ours}");
    }
    for bird in [
        "router id 192.0.2.1;",
        "protocol device { }",
        "log syslog all;",
        "define X = 5; protocol kernel { }",
        "ipv4 table t; include \"x\";",
    ] {
        assert!(is_bird(bird), "{bird}");
    }
}

#[test]
fn what_cannot_be_done_is_refused_and_says_why() {
    for (options, channel, why) in [
        ("prefer older on;", "", "compares router IDs"),
        ("enable as4 off;", "", "AS numbers of four octets"),
        ("capabilities off;", "", "advertises its capabilities"),
        ("default bgp_med 7;", "", "a MED that is missing for 0"),
        (
            "router id 192.0.2.9;",
            "",
            "one router ID for all protocols",
        ),
        ("rr client;", "", "Only internal neighbor can be RR client"),
        ("hold time 2;", "", "old time"),
        ("", "cost 5;", "no `cost`"),
        (
            "",
            "import filter { ifname = \"eth0\"; accept; };",
            "cannot set `ifname`",
        ),
        (
            "",
            "export filter { from = 192.0.2.3; accept; };",
            "cannot set `from`",
        ),
        (
            "",
            "import where aspa_check(a, bgp_path, true) = ASPA_VALID;",
            "a: no such table",
        ),
        ("nonsense;", "", "t.conf:1:"),
    ] {
        let e = parsed(&neighbor(options, channel)).expect_err(options);
        assert!(e.contains(why), "{options} {channel}: {e}");
        assert!(e.starts_with("t.conf:1:"), "{e}");
    }
    for (text, why) in [
        ("protocol rip { ipv4; interface \"eth0\"; }", "no RIP"),
        ("protocol babel { ipv6; interface \"eth0\"; }", "no Babel"),
        (
            "protocol radv { interface \"eth0\"; }",
            "router advertisements",
        ),
        (
            "ipv4 table u; protocol pipe { table master4; peer table u; }",
            "one table",
        ),
        (
            "roa4 table r; protocol static { roa4 { table r; }; route 192.0.2.0/24 blackhole; }",
            "incompatible with channel type",
        ),
        (
            "log fixed \"/tmp/x\" 100000 all; protocol device { }",
            "fixed size",
        ),
        (
            "protocol static { ipv4; route 192.0.2.0/25 via 192.0.2.129 bfd; }",
            "`bfd`",
        ),
    ] {
        let e = parsed(&format!("router id 192.0.2.1; {text}")).expect_err(text);
        assert!(e.contains(why), "{text}: {e}");
    }
}

#[test]
fn what_makes_no_difference_is_a_warning() {
    for (options, channel) in [("", "rpki reload off;"), ("password \"x\";", "")] {
        let c = parsed(&neighbor(options, channel)).unwrap();
        assert_eq!(c.warnings.len(), 1, "{options} {channel}: {:?}", c.warnings);
    }
}

#[test]
fn comparisons_have_to_be_the_same_for_all() {
    let two = |a: &str, b: &str| {
        let one = |n: u8, more: &str| {
            format!(
                "protocol bgp {{ local as 65000; neighbor 192.0.2.{n} as 65001; {more} \
                 ipv4 {{ import all; export all; }}; }} "
            )
        };
        parsed(&format!("router id 192.0.2.1; {}{}", one(2, a), one(3, b)))
    };
    for words in ["path metric off;", "med metric on;", "igp metric off;"] {
        assert!(two(words, words).is_ok(), "{words}");
        let e = two(words, "").unwrap_err();
        assert!(e.contains("for all neighbors or for none"), "{e}");
    }
}

#[test]
fn protocols_are_listed_as_bird_lists_them() {
    let text = "router id 192.0.2.1; protocol device { } protocol direct { ipv4; } \
                protocol static black { ipv4; } protocol kernel { ipv4; } \
                protocol bgp one { local as 1; neighbor 192.0.2.2 as 1; ipv4; } \
                protocol bgp two { local as 1; neighbor 192.0.2.3 as 1; ipv4; }";
    let settings = parsed(text).unwrap().bird.unwrap();
    let names: Vec<&str> = settings.listed().iter().map(|p| &*p.name).collect();
    // As `birdc show protocols` of BIRD 3.4.1 has them for this file.
    assert_eq!(
        names,
        ["kernel1", "one", "two", "device1", "direct1", "black"]
    );
}

#[test]
fn interfaces_are_matched_by_the_first_pattern_about_them() {
    let one = |takes, mask: Option<&str>, prefix: Option<&str>| Interface {
        takes,
        mask: mask.map(Into::into),
        prefix: prefix.map(|p| p.parse().unwrap()),
    };
    let is = |patterns: &[Interface], name: &str, addr: &str| {
        Interface::is_among(patterns, name, addr.parse().unwrap())
    };
    assert!(is(&[], "eth0", "192.0.2.1"));
    let but = [
        one(false, Some("eth1"), None),
        one(true, Some("eth*"), None),
    ];
    assert!(is(&but, "eth0", "192.0.2.1") && !is(&but, "eth1", "192.0.2.1"));
    assert!(!is(&but, "lo", "192.0.2.1"));
    let within = [one(true, Some("eth*"), Some("192.0.2.0/24"))];
    assert!(is(&within, "eth0", "192.0.2.1") && !is(&within, "eth0", "198.51.100.1"));
}

#[test]
fn a_log_takes_the_classes_that_it_names() {
    use bgpfc_log::{Level, To};
    let text = "router id 192.0.2.1; protocol device { } log syslog name \"r\" { warning, bug }; \
                log \"/x/bird.log\" 100000 \"/x/old\" all;";
    let logs = parsed(text).unwrap().logs;
    assert_eq!(logs[0].to, To::Syslog("r".to_owned()));
    assert_eq!(logs[0].levels, [Level::Error, Level::Warn]);
    let file = To::File {
        path: "/x/bird.log".into(),
        limit: Some((100_000, "/x/old".into())),
    };
    assert_eq!((&logs[1].to, logs[1].levels.len()), (&file, 5));
}

/// Neighbors whose filters say the same have one between them, wherever in the file each stands:
/// what goes to them is worked out once.
#[test]
fn equal_filters_are_one() {
    let one = |n: u8, export: &str| {
        format!(
            "protocol bgp {{ local as 65000; neighbor 192.0.2.{n} as 65001;\n\
             ipv4 {{ import all;\n export {export}; }}; }}\n"
        )
    };
    let same = "where source = RTS_BGP && bgp_path.len < 5";
    let text = [
        one(2, same),
        one(3, same),
        one(4, "where source = RTS_BGP && bgp_path.len < 6"),
        one(
            5,
            "filter { if source = RTS_BGP && bgp_path.len < 5 then accept; reject; }",
        ),
    ];
    let c = parsed(&format!("router id 192.0.2.1;\n{}", text.concat())).unwrap();
    let of = |n: usize| c.neighbors[n].export.as_str();
    assert_eq!(of(0), of(1));
    assert!([2, 3].iter().all(|n| of(0) != of(*n)));
    assert_ne!(of(2), of(3));
}
