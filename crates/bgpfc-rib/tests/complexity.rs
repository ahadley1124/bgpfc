//! What handling a route costs is written down where it is spent: every
//! function that other modules may call of those that run for each route says
//! its time in its doc comment (AGENTS.md §7, "Complexity"), so that a change
//! that makes one slower has to say so.

/// The functions of `source` without a `Time:` line.
fn silent(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut said = false;
    for line in source.lines() {
        let line = line.trim_start();
        if line.starts_with("mod tests {") {
            break;
        }
        if line.starts_with("///") {
            said |= line.contains("Time: O(") || line.contains("Time: as ");
        } else if line.starts_with("#[") {
        } else {
            let function = line.starts_with("pub") && line.contains("fn ");
            if function && !said {
                found.push(line.to_owned());
            }
            said = false;
        }
    }
    found
}

#[test]
fn functions_that_run_for_each_route_say_what_they_cost() {
    for (name, source) in [
        ("store.rs", include_str!("../src/store.rs")),
        ("slab.rs", include_str!("../src/slab.rs")),
        ("pool.rs", include_str!("../src/pool.rs")),
        ("prefix_map.rs", include_str!("../src/prefix_map.rs")),
        ("decision.rs", include_str!("../src/decision.rs")),
        ("export.rs", include_str!("../src/export.rs")),
        ("nexthop.rs", include_str!("../src/nexthop.rs")),
        ("numbers.rs", include_str!("../src/numbers.rs")),
    ] {
        assert_eq!(silent(source), Vec::<String>::new(), "{name}");
    }
    assert_eq!(silent("/// It.\npub fn f() {}\n"), ["pub fn f() {}"]);
}
