//! The `isis` block of the IGP daemon's file ([`crate::igp`]).
//!
//! Implements: RFC 1142 §7.3.21 and §8.4.4 (the parameters, with their bounds); RFC 3719
//! §3.2 (three areas); RFC 5305 §3 (metrics of 24 bits).

use bgpfc_isis::{Families, Levels};

use super::Lowerer;
use super::igp::REFERENCE_BANDWIDTH;
use crate::igp::{Auth, Isis, IsisInterface, LinkKind};
use crate::parser::Statement;

/// The largest metric of a link that is used (RFC 5305 §3).
const MAX_METRIC: u32 = 0xff_fffe;

impl Lowerer {
    pub(super) fn isis(&mut self, s: &Statement) -> Option<Isis> {
        let block = self.block(s, 0)?;
        let mut out = Isis {
            pos: s.pos,
            areas: Vec::new(),
            system: None,
            levels: Levels::TWO,
            families: Families { v4: true, v6: true },
            multi_topology: false,
            hostname: None,
            reference_bandwidth: REFERENCE_BANDWIDTH,
            max_paths: 16,
            stub_router: false,
            leak: None,
            redistribute: Vec::new(),
            default_route: None,
            auth: Auth::None,
            interfaces: Vec::new(),
        };
        for t in block {
            match t.keyword.as_str() {
                "area" => {
                    for a in &t.args {
                        out.areas.extend(self.parse(a, "an area, such as 49.0001"));
                    }
                }
                "system-id" => {
                    let a = self.arg(t).cloned();
                    out.system =
                        a.and_then(|a| self.parse(&a, "a system ID, such as 1920.0000.2001"));
                }
                "level" => out.levels = self.isis_levels(t).unwrap_or(out.levels),
                "family" => out.families = self.isis_families(t),
                "multi-topology" => out.multi_topology = self.yes_no(t).unwrap_or_default(),
                "hostname" => out.hostname = self.isis_hostname(t),
                "reference-bandwidth" => {
                    let n = self.number_of(t, 1..=u32::MAX);
                    out.reference_bandwidth = n.unwrap_or(out.reference_bandwidth);
                }
                "maximum-paths" => {
                    out.max_paths = self.number_of(t, 1..=64).unwrap_or(out.max_paths);
                }
                "stub-router" => out.stub_router = self.yes_no(t).unwrap_or_default(),
                "leak" => match &t.args[..] {
                    [] => out.leak = Some(None),
                    [word, name] if word.value == "prefix-list" => {
                        out.leak = Some(Some(name.value.clone()));
                    }
                    _ => self.err(t.pos, "`leak` takes nothing, or `prefix-list` and a name"),
                },
                "redistribute" => out.redistribute.extend(self.igp_redistribute(t, false)),
                "default-route" => {
                    let metric = self.external_metric(t, "`default-route`", false, |_, _| false);
                    out.default_route = Some(metric);
                }
                "password-file" | "key" => self.igp_auth(t, None, &mut out.auth),
                "interface" => out.interfaces.extend(self.isis_interface(t)),
                _ => self.unknown(t, "`isis`"),
            }
        }
        self.check_isis(&out);
        Some(out)
    }

    fn check_isis(&mut self, i: &Isis) {
        if i.areas.is_empty() {
            self.err(i.pos, "`isis` needs an `area`, such as `area 49.0001;`");
        }
        if i.areas.len() > 3 {
            self.err(i.pos, "a router has three areas at most (RFC 3719 §3.2)");
        }
        if i.leak.is_some() && i.levels != Levels::BOTH {
            self.err(i.pos, "`leak` is for a router of both levels");
        }
        let mut seen: Vec<&str> = Vec::new();
        for x in &i.interfaces {
            if seen.contains(&x.name.as_str()) {
                self.err(x.pos, format!("interface `{}` is in two places", x.name));
            }
            seen.push(&x.name);
        }
    }

    fn isis_levels(&mut self, t: &Statement) -> Option<Levels> {
        let known = [
            ("1", Levels::ONE),
            ("2", Levels::TWO),
            ("1-2", Levels::BOTH),
        ];
        self.one_of(t, &known)
    }

    fn isis_families(&mut self, t: &Statement) -> Families {
        let mut out = Families {
            v4: false,
            v6: false,
        };
        for a in &t.args {
            match a.value.as_str() {
                "ipv4" => out.v4 = true,
                "ipv6" => out.v6 = true,
                other => self.err(a.pos, format!("`{other}` is not `ipv4` or `ipv6`")),
            }
        }
        if t.args.is_empty() {
            self.err(t.pos, "`family` takes `ipv4`, `ipv6` or both");
        }
        out
    }

    /// RFC 5301 §3: "The Value field ... 1-255 octets".
    fn isis_hostname(&mut self, t: &Statement) -> Option<String> {
        let a = self.arg(t)?.clone();
        if a.value.is_empty() || a.value.len() > 255 || !a.value.is_ascii() {
            self.err(a.pos, "a host name has 1 to 255 ASCII characters");
            return None;
        }
        Some(a.value)
    }

    /// `interface NAME;` or `interface NAME { ... }`.
    fn isis_interface(&mut self, s: &Statement) -> Option<IsisInterface> {
        let [name] = &s.args[..] else {
            self.err(s.pos, "`interface` takes one name");
            return None;
        };
        let mut out = IsisInterface {
            pos: s.pos,
            name: name.value.clone(),
            cost: None,
            kind: None,
            levels: Levels::BOTH,
            hello: 3,
            multiplier: 10,
            priority: 64,
            auth: Auth::None,
        };
        for t in s.block.iter().flatten() {
            match t.keyword.as_str() {
                "cost" => out.cost = self.number_of(t, 1..=MAX_METRIC),
                "type" => {
                    let known = [
                        ("broadcast", LinkKind::Broadcast),
                        ("point-to-point", LinkKind::PointToPoint),
                        ("passive", LinkKind::Passive),
                    ];
                    out.kind = self.one_of(t, &known);
                }
                "level" => out.levels = self.isis_levels(t).unwrap_or(out.levels),
                "hello-interval" => out.hello = self.number_of(t, 1..=600).unwrap_or(out.hello),
                "hold-multiplier" => {
                    out.multiplier = self.number_of(t, 2..=100).unwrap_or(out.multiplier);
                }
                "priority" => out.priority = self.number_of(t, 0..=127).unwrap_or(out.priority),
                "password-file" | "key" => self.igp_auth(t, None, &mut out.auth),
                _ => self.unknown(t, "an `interface`"),
            }
        }
        Some(out)
    }
}
