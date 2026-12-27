//! What is said of single statements. Whole files are in `tests/golden`.

use super::*;
use crate::ast::{Also, NextHopCheck};
use std::assert_matches;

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
        (
            "ipv6 sadr table s; protocol babel { ipv6 sadr; interface \"eth0\"; }",
            "no tables of routes by the source",
        ),
        (
            "roa4 table r; roa4 table s; protocol static { roa4 { table r; }; } \
             protocol static { roa4 { table s; }; }",
            "one table for each kind",
        ),
        (
            "ipv4 table u; protocol pipe { table master4; peer table u; } \
             protocol pipe { table u; peer table master4; } protocol static { ipv4; }",
            "two ways through pipes",
        ),
        (
            "ipv4 table u; protocol pipe { table master4; peer table u; import limit 5; }",
            "no limits for a `pipe`",
        ),
        (
            "ipv4 table u; protocol pipe { table master4; peer table u; } \
             protocol kernel { learn; ipv4 { table u; }; }",
            "`learn` for the main table alone",
        ),
        (
            "ipv4 table u; protocol pipe { table master4; peer table u; } \
             protocol mrt { table \"*\"; filename \"/x\"; period 5; }",
            "dumps the main tables alone",
        ),
        (
            "ipv4 table u; protocol kernel { ipv4 { export all; }; } \
             protocol kernel { ipv4 { table u; export all; }; }",
            "Kernel table 254 already registered",
        ),
        (
            "protocol pipe { table master4; peer table master4; }",
            "must be different",
        ),
        (
            "protocol pipe { table master4; peer table master6; }",
            "must have the same type",
        ),
        ("template pipe P { table master4; }", "Secondary routing"),
        ("protocol pipe { peer table master4; }", "Primary routing"),
        (
            "roa4 table r; protocol static { roa4 { table r; }; route 192.0.2.0/24 blackhole; }",
            "incompatible with channel type",
        ),
        (
            "log fixed \"/tmp/x\" 100000 all; protocol device { }",
            "fixed size",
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

/// Each table beside the main one has a configuration, of what is in it.
#[test]
fn tables_of_one_kind_are_a_configuration_each() {
    let text = "router id 192.0.2.1; ipv4 table one; ipv4 table two; ipv4 table unused;
        filter own { if net ~ 10.0.0.0/8 then accept; reject; }
        protocol device { }
        protocol static s { ipv4; route 10.1.0.0/16 blackhole; }
        protocol static t { ipv4 { table two; }; route 10.2.0.0/16 blackhole; }
        protocol kernel { ipv4 { export all; }; }
        protocol kernel k2 { kernel table 100; ipv4 { table one; export all; }; }
        protocol pipe p { table master4; peer table one; import none; export filter own; }
        protocol pipe q { table one; peer table two; import none; export all; }
        protocol pipe off { disabled; table two; peer table master4; }
        protocol bgp a { local as 65000; neighbor 192.0.2.2 as 65001;
          ipv4 { import where bgp_path.len < 5; export all; }; ipv6 { import all; export all; }; }
        protocol bgp b { local as 65000; neighbor 192.0.2.3 as 65001;
          ipv4 { table one; import all; import limit 9; export all; }; }
        protocol bgp c { local as 65000; neighbor 192.0.2.4 as 65001;
          ipv4 { table two; import none; export where proto = \"a\"; }; }";
    let c = parsed(text).unwrap();
    let all =
        |c: &Config| -> Vec<String> { c.neighbors.iter().filter_map(|n| n.name.clone()).collect() };
    let networks = |c: &Config| -> Vec<String> {
        let own = c.originate.iter().flat_map(|o| &o.networks);
        own.map(|n| n.prefix.to_string()).collect()
    };
    let bird = |c: &Config| c.bird.clone().unwrap();
    let import = |c: &Config, n: usize| {
        let bird = bird(c);
        let named = |f: &&Filtering| f.name == c.neighbors[n].import;
        bird.filterings.iter().find(named).unwrap().channels[0]
            .through
            .clone()
    };
    let (v4, v6) = (AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST);
    let here = |c: &Config| -> Vec<(Vec<AddressFamily>, Vec<AddressFamily>)> {
        bird(c)
            .here
            .into_iter()
            .map(|h| (h.own, h.through))
            .collect()
    };
    // All sessions are of the main one, whose tables these are.
    assert_eq!(all(&c), ["a", "b", "c"]);
    assert_eq!(networks(&c), ["10.1.0.0/16"]);
    assert_eq!(c.fib.table, 254);
    assert_eq!(
        here(&c),
        [(vec![v4, v6], vec![]), (vec![], vec![]), (vec![], vec![])]
    );
    assert_eq!(c.neighbors[1].families, [v4]);
    assert_eq!(c.neighbors[1].maximum_prefix.len(), 1);
    assert_eq!(import(&c, 1), Through::None);
    // The others are what comes to them.
    let planes = bird(&c).planes;
    let names: Vec<&str> = planes.iter().map(|p| &*p.0).collect();
    assert_eq!(names, ["one", "two"]);
    let (one, two) = (&planes[0].1, &planes[1].1);
    assert_eq!(all(one), ["a", "b"]);
    assert_eq!(networks(one), ["10.1.0.0/16"]);
    assert_eq!(
        (one.fib.table, one.fib.mode),
        (100, crate::ast::FibMode::Install)
    );
    assert_eq!(
        here(one),
        [(vec![], vec![v4]), (vec![v4], vec![]), (vec![], vec![])]
    );
    assert_eq!(import(one, 1), Through::All);
    assert_matches!(import(one, 0), Through::Filter(_));
    assert_eq!(all(two), ["a", "b", "c"]);
    // That of the table itself is before the one that came to it.
    assert_eq!(networks(two), ["10.2.0.0/16", "10.1.0.0/16"]);
    assert_eq!(two.fib.mode, crate::ast::FibMode::DryRun);
    assert_matches!(import(two, 0), Through::Filter(_));
    // Every protocol has the same place in each, by which commands find its name.
    let sources = |c: &Config| -> Vec<Option<u16>> {
        let own = c.originate.iter().flat_map(|o| &o.networks);
        own.map(|n| n.source).collect()
    };
    assert_eq!(
        (sources(one), sources(two)),
        (vec![Some(1)], vec![Some(2), Some(1)])
    );
    assert!(
        planes
            .iter()
            .all(|p| bird(&p.1).protocols == bird(&c).protocols)
    );
    let pipe = bird(&c).protocols.into_iter().find_map(|p| p.pipe).unwrap();
    assert_eq!((&*pipe.import, &*pipe.export), ("REJECT", "own"));
    // With one table of a kind, whatever it is called, there is nothing of this.
    let c = parsed("router id 192.0.2.1; ipv4 table one; protocol static { ipv4 { table one; }; }");
    assert_eq!(bird(&c.unwrap()).planes, []);
}

/// The main tables that there are stay so, used or not, as the sessions of the others would start
/// again otherwise.
#[test]
fn the_main_table_stays_while_the_file_has_it() {
    let text = "router id 192.0.2.1; ipv4 table one; ipv4 table two;
        protocol static s { ipv4 { table two; }; route 10.2.0.0/16 blackhole; }
        protocol bgp a { local as 65000; neighbor 192.0.2.2 as 65001;
          ipv4 { table one; import all; export all; }; }";
    let bird = parsed(text).unwrap().bird.unwrap();
    let names = |b: &Settings| -> (Vec<String>, Vec<String>) {
        let others = b.planes.iter().map(|p| p.0.to_string());
        (
            b.main.iter().map(ToString::to_string).collect(),
            others.collect(),
        )
    };
    let of = |main: &str, others: &[&str]| {
        let others = others.iter().map(ToString::to_string).collect();
        (vec![main.to_owned()], others)
    };
    assert_eq!(names(&bird), of("one", &["two"]));
    let with = |running: &str| {
        let main = [Arc::from(running)];
        let source = bird.source.as_ref().unwrap();
        let config = source.switched(&BTreeMap::new(), &main, &|_| Vec::new());
        names(&config.unwrap().bird.unwrap())
    };
    assert_eq!(with("two"), of("two", &["one"]));
    assert_eq!(with("master4"), of("master4", &["one", "two"]));
    // One that the file no longer has.
    assert_eq!(with("three"), of("one", &["two"]));
}

/// A filter for the kernel may set what its routes have no place for, and ask for it later.
#[test]
fn filters_for_the_kernel_may_set_attributes_of_bgp() {
    let kernel = |act: &str| {
        parsed(&format!(
            "router id 192.0.2.1; protocol static {{ ipv4; route 192.0.2.0/24 blackhole; }}
             protocol kernel {{ ipv4 {{ export filter {{ {act} accept; }}; }}; }}"
        ))
    };
    kernel("bgp_med = 5; bgp_community.add((1, 2)); if bgp_med > 4 then krt_metric = 7;").unwrap();
    let refused = kernel("dest = RTD_BLACKHOLE;").unwrap_err();
    assert!(refused.contains("cannot set `dest`"), "{refused}");
    let refused = kernel("krt_mtu = 1400;").unwrap_err();
    assert!(refused.contains("no `krt_mtu`"), "{refused}");
}

/// What the session of a neighbor has is in the main configuration, whichever table is its own.
#[test]
fn a_session_with_another_table_keeps_what_filters_reject() {
    let with = |keep: &str| {
        let text = format!(
            "router id 192.0.2.1; ipv4 table one; protocol static {{ ipv4; }}
             protocol bgp a {{ local as 65000; neighbor 192.0.2.2 as 65001;
               ipv4 {{ table one; import all; export all; {keep} }}; }}"
        );
        parsed(&text).unwrap()
    };
    let (without, keeps) = (with(""), with("import keep filtered;"));
    // The routes of an import table are there before a filter sees them.
    assert_eq!(with("import table;").neighbors, keeps.neighbors);
    let plane = |c: &Config| c.bird.as_ref().unwrap().planes[0].1.clone();
    for (old, new) in [(&without, &keeps), (&plane(&without), &plane(&keeps))] {
        assert!(new.neighbors[0].also.contains(&Also::KeepFiltered));
        // It starts again for that, as in BIRD.
        let diff = crate::ConfigDiff::between(old, new);
        assert_eq!(diff.reset, [new.neighbors[0].addr]);
    }
}

/// Next hops are looked for in the table for neighbors that are far away, and as `gateway` has it.
#[test]
fn next_hops_are_where_gateway_says() {
    let of = |options: &str, channel: &str| {
        let mut c = parsed(&neighbor(options, channel))?;
        let n = c.neighbors.remove(0);
        Ok::<_, String>((n.next_hop_check, n.also.contains(&Also::Direct)))
    };
    let (on, off) = (NextHopCheck::On, NextHopCheck::Off);
    assert_eq!(of("", ""), Ok((on, true)));
    assert_eq!(of("", "gateway recursive;"), Ok((off, true)));
    assert_eq!(of("multihop 3;", ""), Ok((off, false)));
    let wrong = of("multihop 3;", "gateway direct;").unwrap_err();
    assert!(wrong.contains("cannot use direct gateway mode"), "{wrong}");
    let mixed = "ipv6 { import all; export all; gateway recursive; };";
    assert!(of(mixed, "").unwrap_err().contains("all channels"));
}

/// A session over one link ends with it, unless `check link` is off.
#[test]
fn sessions_over_one_link_go_with_its_carrier() {
    let of = |options: &str| {
        let mut c = parsed(&neighbor(options, ""))?;
        let also = c.neighbors.remove(0).also;
        Ok::<_, String>([Also::Direct, Also::NoLinkCheck].map(|a| also.contains(&a)))
    };
    assert_eq!(of(""), Ok([true, false]));
    assert_eq!(of("check link off;"), Ok([true, true]));
    assert_eq!(of("multihop;"), Ok([false, false]));
    assert!(
        of("multihop; check link;")
            .unwrap_err()
            .contains("link state")
    );
}

/// `aigp originate` is of the export, and has the session carry the attribute.
#[test]
fn neighbors_told_what_routes_cost() {
    let of = |channel: &str| {
        let c = parsed(&neighbor("", channel)).unwrap();
        let n = &c.neighbors[0];
        let bird = c.bird.as_ref().unwrap();
        let named = |name: &str| bird.filterings.iter().find(|f| f.name == name).unwrap();
        let does = |name: &str| named(name).channels[0].originates_aigp;
        (n.aigp, does(&n.import), does(&n.export))
    };
    assert_eq!(of(""), (None, false, false));
    assert_eq!(of("aigp;"), (Some(true), false, false));
    assert_eq!(of("aigp originate;"), (Some(true), false, true));
}

/// `cost` is for next hops on a link, and the same for all channels.
#[test]
fn what_it_costs_to_reach_a_neighbor() {
    let of = |options: &str, channel: &str| {
        let c = parsed(&neighbor(options, channel))?;
        Ok::<_, String>((c.neighbors[0].fixed_cost(), c.warnings.len()))
    };
    assert_eq!(of("", ""), Ok((None, 0)));
    assert_eq!(of("", "cost 5;"), Ok((Some(5), 0)));
    assert_eq!(of("", "cost 5; gateway recursive;"), Ok((None, 1)));
    let mixed = "ipv6 { import all; export all; cost 6; };";
    assert!(of(mixed, "cost 5;").unwrap_err().contains("one `cost`"));
}

/// Clients of a route reflector may be of several clusters.
#[test]
fn clusters_of_clients() {
    let of = |ids: [&str; 3]| {
        let one = |(i, id): (usize, &str)| {
            format!(
                "protocol bgp {{ local as 65000; neighbor 192.0.2.{} as 65000; {id}
                   ipv4 {{ import all; export all; }}; }} ",
                i + 2
            )
        };
        let all: String = ids.into_iter().enumerate().map(one).collect();
        let c = parsed(&format!("router id 192.0.2.1; {all}")).unwrap();
        let ids = c.neighbors.iter().map(|n| c.reflector(n));
        ids.map(|r| r.map(|r| (r.client, r.cluster_id.to_string())))
            .collect::<Vec<_>>()
    };
    let is = |client, id: &str| Some((client, id.to_owned()));
    let one = "rr client; rr cluster id 1.1.1.1;";
    let two = "rr client; rr cluster id 2.2.2.2;";
    assert_eq!(of(["", "", ""]), [None, None, None]);
    let same = [
        is(true, "1.1.1.1"),
        is(true, "1.1.1.1"),
        is(false, "1.1.1.1"),
    ];
    assert_eq!(of([one, one, ""]), same);
    let each = [
        is(true, "1.1.1.1"),
        is(true, "2.2.2.2"),
        is(true, "192.0.2.1"),
    ];
    assert_eq!(of([one, two, "rr client;"]), each);
}

/// `mrtdump`: what of whom goes to the one file.
#[test]
fn messages_in_a_file() {
    let none = "ipv4 { import none; export none; };";
    let of = |global: &str, own: &str| {
        let text = format!(
            "router id 192.0.2.1; {global}
             protocol bgp {{ local as 65000; neighbor 192.0.2.2 as 65001; {own} {none} }}
             protocol bgp {{ local as 65000; neighbor range 198.51.100.0/24 as 65001; {none} }}"
        );
        let mrt = parsed(&text).unwrap().mrt;
        assert_eq!(mrt.whole_seconds, mrt.updates.is_some());
        let only = mrt
            .only
            .iter()
            .map(|(p, d)| (p.to_string(), d.states, d.messages));
        (mrt.updates.map(|u| u.name), only.collect::<Vec<_>>())
    };
    let nothing = || (None, Vec::new());
    assert_eq!(of("", "mrtdump all;"), nothing());
    assert_eq!(of("mrtdump \"/x\";", ""), nothing());
    let file = |name: &str| Some(name.to_owned());
    let all = "mrtdump \"/x%d\"; mrtdump protocols all;";
    assert_eq!(of(all, ""), (file("/x%%d"), Vec::new()));
    let one = ("192.0.2.2/32".to_owned(), true, false);
    assert_eq!(of(all, "mrtdump { states };"), (file("/x%%d"), vec![one]));
    let range = ("198.51.100.0/24".to_owned(), false, false);
    let own = of("mrtdump \"/x\";", "mrtdump { states, messages };");
    assert_eq!(own, (file("/x"), vec![range]));
}

/// `free bind` is for the address that `strict bind` listens at, and for the one to connect from.
#[test]
fn addresses_that_need_not_be_there() {
    let of = |options: &str| {
        let c = parsed(&neighbor(options, "")).unwrap();
        let free = c.bird.unwrap().free;
        let is_free = c.neighbors[0].also.contains(&Also::FreeBind);
        (
            free.iter().map(ToString::to_string).collect::<Vec<_>>(),
            is_free,
        )
    };
    let nothing: Vec<String> = Vec::new();
    assert_eq!(of("source address 192.0.2.1;"), (nothing.clone(), false));
    assert_eq!(of("source address 192.0.2.1; free bind;"), (nothing, true));
    let both = "source address 192.0.2.1; strict bind; free bind;";
    assert_eq!(of(both), (vec!["192.0.2.1:179".to_owned()], true));
}

/// What the neighbors in a range are called, and which protocol they are of.
#[test]
fn neighbors_in_a_range_have_the_name_and_a_number() {
    let text = "router id 192.0.2.1; ipv4 table one; protocol static { ipv4; }
        protocol bgp far { local as 65000; neighbor range 192.0.2.0/24 as 65001;
          dynamic name \"cust\"; dynamic name digits 3;
          ipv4 { table one; import all; export all; }; }
        protocol bgp { local as 65000; neighbor range 198.51.100.0/24 as 65001;
          ipv4 { import all; export all; }; }";
    let c = parsed(text).unwrap();
    let names: Vec<String> = (c.dynamic.iter())
        .map(|d| d.names.as_ref().unwrap().name(7))
        .collect();
    assert_eq!(names, ["cust007", "dynbgp7"]);
    let bird = c.bird.unwrap();
    assert_eq!(&*bird.protocol("cust012").unwrap().name, "far");
    assert!(bird.has_table("cust012", "one") && !bird.has_table("cust012", "master4"));
    assert_eq!(bird.protocol("cust01x"), None);
    assert_eq!(&*bird.protocol("dynbgp1").unwrap().name, "bgp1");
}

/// `check link` of `static` is about each next hop, and off where the file does not say it.
#[test]
fn routes_that_take_a_carrier() {
    use crate::ast::Way;
    let of = |options: &str| {
        let text = format!(
            "router id 192.0.2.1; protocol static {{ {options} ipv4;
               route 192.0.2.0/24 via 192.0.2.7 via \"eth0\"; route 198.51.100.0/24 via \"eth0\";
               route 203.0.113.0/24 recursive 192.0.2.7; }}
             protocol direct {{ ipv4; {options} }}"
        );
        let c = parsed(&text).unwrap();
        let all = c.originate.unwrap().networks.into_iter();
        let ways: Vec<Way> = all.map(|n| n.way.unwrap()).collect();
        (ways, c.bird.unwrap().directs[0].check_link)
    };
    let gateway = || Way::Gateway("192.0.2.7".parse().unwrap());
    let link = || Way::Link("eth0".to_owned());
    let recursive = Way::Recursive("192.0.2.7".parse().unwrap());
    let plain = [
        Way::Several(vec![(gateway(), 1), (link(), 1)]),
        link(),
        recursive.clone(),
    ];
    assert_eq!(of(""), (plain.to_vec(), false));
    assert_eq!(of("check link no;"), (plain.to_vec(), false));
    let lit = |way| Way::Lit(Box::new(way));
    let lit = [
        Way::Several(vec![(lit(gateway()), 1), (lit(link()), 1)]),
        lit(link()),
        recursive,
    ];
    assert_eq!(of("check link;"), (lit.to_vec(), true));
}

/// Whatever would make a difference and does not is said.
#[test]
fn nothing_is_passed_over_without_a_word() {
    let of = |text: &str| parsed(&format!("router id 192.0.2.1; ipv4 table one; {text}"));
    let route = "ipv4; route 192.0.2.0/24 blackhole;";
    let wrong = of("protocol direct { ipv4; host on; }").unwrap_err();
    assert!(wrong.contains("no `host`"), "{wrong}");
    let c = of(&format!(
        "protocol static {{ check link no; igp table one; {route} }}"
    ))
    .unwrap();
    assert!(format!("{:?}", c.warnings[0]).contains("next hops are looked for"));
    let wrong = parsed(&neighbor("disable rx;", "")).unwrap_err();
    assert!(wrong.contains("reads what its neighbors send"), "{wrong}");
    // A protocol may go by a name of its own.
    let c = parsed(&neighbor("advertise hostname; hostname \"edge\";", "")).unwrap();
    let said = |a: &Also| matches!(a, Also::Advertise(c) if format!("{c:?}").contains("101, 100, 103, 101"));
    assert!(c.neighbors[0].also.iter().any(said));
}

/// Each interval of BFD is its own, and what is not said is as BIRD has it.
#[test]
fn intervals_of_bfd() {
    let of = |bfd: &str, options: &str| {
        let text = neighbor(options, "").replace("protocol bgp", &format!("{bfd} protocol bgp"));
        let c = parsed(&text).unwrap();
        (c.neighbors[0].bfd.clone().unwrap(), c.warnings)
    };
    let millis = |b: &crate::ast::Bfd| {
        let of = |n: std::num::NonZeroU32| n.get();
        (
            of(b.interval),
            b.receive.map(of),
            b.idle.map(of),
            b.multiplier.get(),
        )
    };
    let (b, _) = of("protocol bfd { }", "bfd on;");
    assert_eq!(millis(&b), (100, Some(10), None, 5));
    let (b, _) = of(
        "protocol bfd { interface \"*\" { interval 40 ms; }; }",
        "bfd on;",
    );
    assert_eq!(millis(&b), (40, Some(40), None, 5));
    let bfd = "protocol bfd { interface \"*\" { min tx interval 1 s; idle tx interval 3 s; passive; }; \
               multihop { min rx interval 200 ms; multiplier 3; passive; }; }";
    let (b, warnings) = of(bfd, "bfd on;");
    assert_eq!(millis(&b), (1000, Some(10), Some(3000), 5));
    // RFC 5881 §3: there both sides have to begin.
    assert!(!b.passive && format!("{warnings:?}").contains("`passive` does nothing"));
    let (b, warnings) = of(bfd, "multihop; source address 192.0.2.1; bfd on;");
    assert_eq!(millis(&b), (100, Some(200), None, 3));
    assert!(b.passive && !format!("{warnings:?}").contains("`passive`"));
}

/// Sessions of BFD that no other protocol asks for, and those of static routes.
#[test]
fn sessions_of_bfd_by_themselves() {
    use crate::ast::Way;
    let of = |bfd: &str, hop: &str| {
        parsed(&format!(
            "router id 192.0.2.1; protocol static {{ ipv4; route 10.0.0.0/8 via {hop}; }} {bfd}"
        ))
    };
    let bfd = "protocol bfd { interface \"eth*\" { interval 40 ms; }; multihop { multiplier 7; };
        neighbor 192.0.2.7; neighbor 192.0.2.8 dev \"eth0\" local 192.0.2.1;
        neighbor 198.51.100.1 local 192.0.2.1 multihop on; neighbor fe80::1%eth1 multihop off; }";
    let c = of(bfd, "192.0.2.7 bfd dev \"eth0\" weight 3").unwrap();
    let bird = c.bird.unwrap();
    // The one pattern, and what there is for all other interfaces.
    assert_eq!(bird.bfd.len(), 2);
    let all = bird.bfd_neighbors.iter();
    let all: Vec<_> = all
        .map(|n| {
            let far = n.far.as_ref().map(|b| (b.multiplier.get(), b.multihop));
            let local = n.local.map(|l| l.to_string());
            (n.address.to_string(), n.interface.as_deref(), local, far)
        })
        .collect();
    let us = || Some("192.0.2.1".to_owned());
    let of_us = |a: &str| a.to_owned();
    assert_eq!(
        all,
        [
            (of_us("192.0.2.7"), None, None, None),
            (of_us("192.0.2.8"), Some("eth0"), us(), None),
            (of_us("198.51.100.1"), None, us(), Some((7, Some(true)))),
            (of_us("fe80::1"), Some("eth1"), None, None),
        ]
    );
    let router: std::net::IpAddr = "192.0.2.7".parse().unwrap();
    let way = c.originate.unwrap().networks.remove(0).way.unwrap();
    let at = Way::At {
        router,
        interface: "eth0".to_owned(),
        onlink: false,
    };
    assert_eq!(way, Way::Alive(Box::new(at.clone())));
    assert_eq!(
        (way.watched(), way.plain()),
        (vec![(router, Some("eth0"))], &at)
    );
    // Without one it waits for ever, as in BIRD, and that is said.
    let c = of("", "192.0.2.7 bfd").unwrap();
    assert!(format!("{:?}", c.warnings).contains("without a `protocol bfd`"));
    let c = of(bfd, "\"eth0\" bfd").unwrap();
    assert!(format!("{:?}", c.warnings).contains("does nothing for a next hop"));
    for (bfd, hop, why) in [
        ("", "192.0.2.7 bfd onlink", "cannot be combined"),
        (
            "protocol bfd { neighbor 192.0.2.7 multihop; }",
            "192.0.2.7",
            "local address",
        ),
        (
            "protocol bfd { neighbor 192.0.2.7 dev \"x\" local 192.0.2.1 multihop; }",
            "192.0.2.7",
            "both interface and multihop",
        ),
        (
            "protocol bfd { neighbor 192.0.2.7 local 2001:db8::1; }",
            "192.0.2.7",
            "one kind of address",
        ),
        (
            "protocol static { vrf \"red\"; ipv4 { table master4; }; route 10.1.0.0/16 via 192.0.2.9 bfd; }",
            "192.0.2.7",
            "default VRF alone",
        ),
    ] {
        let wrong = of(bfd, hop).unwrap_err();
        assert!(wrong.contains(why), "{wrong}");
    }
}

/// Routers whose interface a static route says, and what there is no `onlink` for.
#[test]
fn routers_on_an_interface() {
    use crate::ast::Way;
    let of = |hop: &str| {
        let text = format!(
            "router id 192.0.2.1; protocol static {{ ipv4; route 192.0.2.0/25 via {hop}; }}"
        );
        parsed(&text).map(|c| c.originate.unwrap().networks.remove(0).way.unwrap())
    };
    let at = |onlink| {
        let (router, interface) = ("10.0.0.1".parse().unwrap(), "a".to_owned());
        Ok(Way::At {
            router,
            interface,
            onlink,
        })
    };
    assert_eq!(of("10.0.0.1 dev \"a\""), at(false));
    assert_eq!(of("10.0.0.1%a onlink"), at(true));
    assert_eq!(of("10.0.0.1 onlink on dev \"a\""), at(true));
    assert_eq!(of("10.0.0.1%a onlink no"), at(false));
    for (hop, why) in [
        ("192.0.2.129 onlink", "`onlink` needs an address and `dev`"),
        ("\"eth0\" onlink", "`onlink` needs an address and `dev`"),
        ("fe80::1%eth0 onlink", "for a link-local address"),
        (
            "10.0.0.1%a; route 192.0.2.128/25 via 10.0.0.1%b",
            "10.0.0.1 on one interface",
        ),
    ] {
        let wrong = of(hop).unwrap_err();
        assert!(wrong.contains(why), "{hop}: {wrong}");
    }
}

/// Every kind of authentication of BFD, and passwords with numbers and times.
#[test]
fn authentication_of_bfd() {
    use crate::ast::BfdMethod::{Md5, Sha1, Simple};
    let of = |options: &str| {
        let bfd = format!("protocol bfd {{ interface \"*\" {{ {options} }}; }} protocol bgp");
        parsed(&neighbor("bfd on;", "").replace("protocol bgp", &bfd))
    };
    for (kind, method, meticulous, most) in [
        ("simple", Simple, false, 16),
        ("keyed md5", Md5, false, 16),
        ("meticulous keyed md5", Md5, true, 16),
        ("keyed sha1", Sha1, false, 20),
        ("meticulous keyed sha1", Sha1, true, 20),
    ] {
        let c = of(&format!(
            "authentication {kind}; password \"one\" {{ id 7; to \"1970-01-02\"; }}; \
             password \"123456789012345678901\" {{ generate from \"1970-01-02\"; }};"
        ))
        .unwrap();
        let auth = c.neighbors[0].bfd.as_ref().unwrap().auth.as_ref().unwrap();
        assert_eq!((auth.method, auth.meticulous), (method, meticulous));
        let keys: Vec<_> = (auth.keys.iter())
            .map(|k| (k.id, k.key.0.len(), k.signs.clone(), k.accepted.clone()))
            .collect();
        let ever = 0..u64::MAX;
        assert_eq!(
            keys,
            [
                (7, 3, 0..86_400, 0..86_400),
                (2, most, 86_400..u64::MAX, ever)
            ]
        );
        // The second is longer than the field is.
        assert!(format!("{:?}", c.warnings).contains(&format!("ends after {most} octets")));
    }
    for (options, why) in [
        ("password \"x\";", "should be used together"),
        ("authentication keyed sha1;", "should be used together"),
        (
            "authentication keyed sha1; password \"x\" { algorithm hmac sha1; };",
            "not available in BFD",
        ),
    ] {
        let wrong = of(options).unwrap_err();
        assert!(wrong.contains(why), "{wrong}");
    }
}

/// What a cache is asked with: an address, a password, and whether maximum lengths count.
#[test]
fn caches_with_an_address_and_a_password() {
    let of = |options: &str| {
        let text = "router id 192.0.2.1; roa4 table r; protocol rpki { roa4 { table r; }; \
                    remote 192.0.2.7;";
        parsed(&format!("{text} {options} }}")).map(|c| c.rpki)
    };
    let plain = of("transport tcp;").unwrap();
    assert!(plain.caches[0].password.is_none() && plain.caches[0].local.is_none());
    assert!(!plain.any_length);
    let r = of("local address 192.0.2.1; ignore max length;
        transport tcp { password \"secret\"; authentication md5; };")
    .unwrap();
    assert_eq!(r.caches[0].local, Some("192.0.2.1".parse().unwrap()));
    assert_eq!(&*r.caches[0].password.as_ref().unwrap().0, b"secret");
    assert!(r.any_length && !r.same_as(&plain));
    let r = of("transport tcp { authentication md5; password hex:00:ff:0a; };").unwrap();
    assert_eq!(&*r.caches[0].password.as_ref().unwrap().0, [0, 0xff, 10]);
    // Nobody reads it in a log.
    assert!(!format!("{r:?}").contains("secret"));
    let long = "x".repeat(81);
    for (options, why) in [
        ("transport tcp { authentication md5; };", "used together"),
        ("transport tcp { password \"x\"; };", "used together"),
        ("transport tcp; transport tcp;", "one transport"),
        (
            &format!("transport tcp {{ authentication md5; password \"{long}\"; }};"),
            "1 to 80 octets",
        ),
        (
            "} protocol rpki { roa4 { table r; }; remote 192.0.2.8; ignore max length;",
            "one `ignore max length`",
        ),
    ] {
        let wrong = of(options).unwrap_err();
        assert!(wrong.contains(why), "{wrong}");
    }
}

/// Of routes that a pipe makes level the first counts, and a pipe that starts has the best first.
#[test]
fn a_pipe_has_the_best_route_first() {
    let of = |one: u32, two: u32, three: u32| {
        let text = format!(
            "router id 192.0.2.1; ipv4 table t;
             protocol static one {{ ipv4 {{ table t; preference {one}; }}; route 10.0.0.0/8 blackhole; }}
             protocol static two {{ ipv4 {{ table t; preference {two}; }}; route 10.0.0.0/8 unreachable; }}
             protocol static three {{ ipv4 {{ table t; preference {three}; }}; route 10.0.0.0/8 prohibit; }}
             protocol pipe {{ table t; peer table master4; export filter {{ preference = 9; accept; }}; }}
             protocol bgp {{ local as 65000; neighbor 192.0.2.2 as 65001; ipv4 {{ import all; export all; }}; }}"
        );
        let c = parsed(&text).unwrap();
        let networks = c.originate.unwrap().networks;
        networks
            .iter()
            .map(|n| n.source.unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(of(200, 200, 200), [0, 1, 2]);
    assert_eq!(of(200, 214, 207), [1, 0, 2]);
    assert_eq!(of(200, 207, 214), [2, 0, 1]);
}

/// The ASPA records of all `static` protocols are one set, as they are in BIRD's table.
#[test]
fn aspas_of_the_file() {
    let of = |text: &str| parsed(&format!("router id 192.0.2.1; aspa table a; {text}"));
    let c = of(
        "protocol static one { aspa; route aspa 5 providers 9, 7, 5; route aspa 6 transit; }
         protocol static two { aspa; route aspa 5 providers 8, 0; }
         protocol bgp { local as 65000; neighbor 192.0.2.2 as 65001;
           ipv4 { import where aspa_check_upstream(a) != ASPA_INVALID; export none; }; }",
    )
    .unwrap();
    let all = c.rpki.own_aspas.iter().map(ToString::to_string);
    let all: Vec<String> = all.collect();
    assert_eq!(all, ["AS5 => AS7 AS8 AS9", "AS6 => AS0"]);
    let bird = c.bird.unwrap();
    assert_eq!(bird.aspas[0].1, [(5, vec![9, 7, 5]), (6, vec![])]);
    let e = of("protocol static { aspa; route 192.0.2.0/24 blackhole; }").unwrap_err();
    assert!(e.contains("incompatible with channel type"), "{e}");
    let c = of("protocol kernel { ipv4 { export where aspa_check_upstream(a) = ASPA_VALID; }; }");
    assert_eq!(c.unwrap().bird.unwrap().kernel.len(), 1);
}

/// BIRD starts with no such file, and one that was cut short must not end every session.
#[test]
fn a_file_without_a_protocol_is_refused() {
    let e = parsed("router id 192.0.2.1; ipv4 table one;").unwrap_err();
    assert!(e.starts_with("t.conf:1:1: No protocol"), "{e}");
}

mod labels;
