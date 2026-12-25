//! The `vrf` statement (`docs/config.md`, "VRF"), and what a bgpfcd with one cannot have.

use bgpfc_wire::nlri::Codec;
use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::vpn::{Label, RouteDistinguisher, RouteTarget};

use super::{FILE_START, Lowerer, Once};
use crate::ast::{Config, Fib, Neighbor, VpnService, Vrf, VrfVpn};
use crate::parser::Statement;

impl Lowerer {
    /// `vrf NAME`, and a block if it is part of a VPN. A name of an interface has 15 octets at
    /// most, and neither `/` nor white space (`dev_valid_name()`, `net/core/dev.c`).
    pub(super) fn vrf(&mut self, s: &Statement) -> Option<Vrf> {
        let Some(a) = s.args.first().cloned() else {
            self.err(s.pos, "`vrf` needs the name of its interface");
            return None;
        };
        let strange = |c: char| c == '/' || c == ':' || c.is_whitespace() || c.is_control();
        if a.value.is_empty() || a.value.len() > 15 || a.value.contains(strange) {
            self.err(
                a.pos,
                format!("`{}` is not the name of an interface", a.value),
            );
            return None;
        }
        let vpn = if s.block.is_some() {
            let block = self.block(s, 1)?;
            Some(self.vrf_vpn(s, block)?)
        } else {
            self.arg(s)?;
            None
        };
        Some(Vrf { name: a.value, vpn })
    }

    fn vrf_vpn(&mut self, s: &Statement, block: &[Statement]) -> Option<VrfVpn> {
        let mut rd = Once::new("rd");
        let mut service = Once::new("label` or `sid");
        let mut next_hop = Once::new("next-hop");
        let (mut import, mut export) = (Vec::new(), Vec::new());
        for t in block {
            match t.keyword.as_str() {
                "rd" => rd.read(self, t, |l, t| {
                    l.parse_arg::<RouteDistinguisher>(
                        t,
                        "a route distinguisher (AS:N or ADDRESS:N)",
                    )
                }),
                "import-target" => import.extend(self.targets(t)),
                "export-target" => export.extend(self.targets(t)),
                "label" => service.read(self, t, |l, t| {
                    let n = l.parse_arg::<u32>(t, "a label (16 to 1048575)")?;
                    let label = Label::new(n).filter(|l| *l >= Label::FIRST);
                    if label.is_none() {
                        l.err(t.pos, format!("`{n}` is not a label from 16 to 1048575"));
                    }
                    label.map(VpnService::Label)
                }),
                "sid" => service.read(self, t, |l, t| {
                    l.parse_arg(t, "an IPv6 address").map(VpnService::Sid)
                }),
                "next-hop" => next_hop.read(self, t, |l, t| l.parse_arg(t, "an IP address")),
                _ => self.unknown(t, "`vrf`"),
            }
        }
        for (seen, name) in [
            (rd.seen, "`rd`"),
            (service.seen, "`label` or `sid`"),
            (
                !import.is_empty() || !export.is_empty(),
                "`import-target` or `export-target`",
            ),
        ] {
            if !seen {
                self.err(s.pos, format!("a `vrf` with a block needs {name}"));
            }
        }
        let vpn = VrfVpn {
            rd: rd.value?,
            import,
            export,
            service: service.value?,
            next_hop: next_hop.value,
        };
        // RFC 9252 §5: "the egress PE sets the BGP next hop to one of its IPv6 addresses".
        if matches!(vpn.service, VpnService::Sid(_)) && !vpn.next_hop.is_none_or(|a| a.is_ipv6()) {
            self.err(s.pos, "with a `sid`, the `next-hop` is an IPv6 address");
        }
        Some(vpn)
    }

    /// One Route Target or more.
    fn targets(&mut self, t: &Statement) -> Vec<RouteTarget> {
        if t.args.is_empty() {
            self.err(t.pos, format!("`{}` needs a route target", t.keyword));
        }
        let one = |a| self.parse(a, "a route target (AS:N or ADDRESS:N)");
        t.args.iter().filter_map(one).collect()
    }

    /// What a bgpfcd with a `vrf` cannot have: another table than the VRF's, and nftables
    /// rules, which are for the traffic of every VRF.
    pub(super) fn within_vrf(&mut self, all: &[Statement], config: &mut Config) {
        let Some(vrf) = &config.vrf else {
            return;
        };
        let at = |keyword| all.iter().find(|s| s.keyword == keyword).map(|s| s.pos);
        if config.fib.table != Fib::default().table {
            let why = "`table` in `fib` cannot be with a `vrf`, whose table is used";
            self.err(at("fib").unwrap_or(FILE_START), why.to_owned());
        }
        if config.flowspec.install {
            let why = "`flowspec` with `install yes` cannot be with a `vrf`: the kernel's \
                       rules are for the traffic of all of them";
            self.err(at("flowspec").unwrap_or(FILE_START), why.to_owned());
        }
        for n in config.neighbor_blocks().filter(|n| n.is_in_vpn()) {
            let is_dynamic = config
                .dynamic
                .iter()
                .any(|d| std::ptr::eq(&raw const d.neighbor, n));
            self.in_vpn(vrf, n, is_dynamic);
        }
        // Where the next hops of a VPN are IPv6 addresses, those of its IPv4 routes are too.
        for n in config.neighbors.iter_mut().filter(|n| n.is_in_vpn()) {
            let v4 = |f: &&AddressFamily| **f == AddressFamily::IPV4_VPN;
            n.extended_next_hop = n.families.iter().filter(v4).copied().collect();
        }
    }

    /// A neighbor in the VPN, not in the VRF: bgpfcd connects to it from the default VRF, and
    /// does not listen there.
    fn in_vpn(&mut self, vrf: &Vrf, n: &Neighbor, is_dynamic: bool) {
        let of_vpn = |f: &AddressFamily| {
            matches!(Codec::of(*f), Some(Codec::Labeled { vpn: true, .. }))
                || *f == AddressFamily::ROUTE_TARGET
        };
        for (wrong, why) in [
            (
                vrf.vpn.is_none(),
                "has families of a VPN, for which `vrf` needs a block",
            ),
            (
                !n.families.iter().all(of_vpn),
                "has families of a VPN and others, which are of the VRF: they need a neighbor each",
            ),
            (
                is_dynamic || n.passive,
                "is in the VPN, where bgpfcd connects and does not listen",
            ),
            (n.bfd.is_some(), "is in the VPN, where `bfd` is not done"),
            (
                !n.add_path_receive.is_empty() || !n.add_path_send.is_empty(),
                "is in the VPN, where `add-path` is not done",
            ),
        ] {
            if wrong {
                self.err(n.pos, format!("{} {why}", n.label()));
            }
        }
    }
}
