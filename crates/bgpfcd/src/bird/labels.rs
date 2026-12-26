//! What commands show of labels: `show mpls ranges`, and what lines of routes have of them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpfc_birdc::reply::code;
use bgpfc_config::bird::{LabelDomain, Range as LabelRange};
use bgpfc_policy::bird::labels;
use bgpfc_rib::AttrSet;
use bgpfc_wire::encap::Encap;
use bgpfc_wire::evpn::label_or_vni;
use bgpfc_wire::vpn::Label;

use super::{Done, Failed, Out, Session, nothing};
use crate::control;
use crate::messages::RouteReport;
use crate::text;

/// The label that `r` has here.
pub(super) fn of(r: &RouteReport) -> Option<Label> {
    r.attrs.extra()?.label.given()
}

/// Write where `r` leads as BIRD does, with the label that it has here.
pub(super) fn destination(line: &mut String, r: &RouteReport) {
    let named = r.name.as_ref();
    match named.and_then(|(family, key)| labels::net(*family, key)) {
        Some(net) => line.push_str(&net.to_string()),
        None => control::write_destination(line, r),
    }
    if let Some(label) = of(r) {
        line.push_str(" mpls ");
        text::number(line, label.to_u32());
    }
}

/// ` mpls 100/200`, if packets are put into any labels.
pub(super) fn within(encap: Encap) -> String {
    match encap {
        Encap::Mpls(stack) if !stack.is_empty() => format!(" mpls {stack}"),
        _ => String::new(),
    }
}

/// The same for the labels that the next hop of a route with `a` wants to see.
pub(super) fn asked_for(a: &AttrSet) -> String {
    /// RFC 3032 §2.1: the Implicit NULL Label is none.
    const NONE: u32 = 3;
    let all = labels::stack(a).into_iter().filter(|l| *l != NONE);
    let all: Vec<String> = all.map(|l| l.to_string()).collect();
    if all.is_empty() {
        String::new()
    } else {
        format!(" mpls {}", all.join("/"))
    }
}

/// The type code of the `PMSI_TUNNEL` attribute (RFC 6514 §5).
pub(super) const PMSI_TUNNEL: u8 = 22;

/// The tunnel that broadcast traffic goes by, as a `PMSI_TUNNEL` attribute of these octets has it
/// (RFC 6514 §5, RFC 7432 §11.2); `None` if they are too few.
pub(super) fn tunnel(octets: &[u8]) -> Option<String> {
    let (head, id) = octets.split_first_chunk::<5>()?;
    let [_flags, kind, label @ ..] = *head;
    let label = match label_or_vni(label, true) {
        0 => String::new(),
        n => format!(" mpls {n}"),
    };
    let address = || -> Option<IpAddr> {
        match id.len() {
            4 => Some(Ipv4Addr::from(*id.first_chunk()?).into()),
            16 => Some(Ipv6Addr::from(*id.first_chunk()?).into()),
            _ => None,
        }
    };
    Some(match (kind, address()) {
        (0, _) => format!("no-info{label}"),
        (6, Some(router)) => format!("ingress-replication {router}{label}"),
        _ => {
            let id: Vec<String> = id.iter().map(|o| format!("{o:02x}")).collect();
            format!("type {kind}{label} {}", id.join(":"))
        }
    })
}

/// The ranges of `domains` that `words` name, of the domains that are asked for.
fn asked<'a>(
    domains: &'a [LabelDomain],
    words: &[String],
) -> Result<Vec<(&'a LabelDomain, Vec<&'a LabelRange>)>, String> {
    let of_domain = |w: &String| domains.iter().position(|d| *d.name == **w);
    let (mut domain, mut range) = (None, None);
    for word in words {
        if let Some(at) = of_domain(word) {
            if domain.replace(at).is_some() {
                return Err("Only one MPLS domain expected".to_owned());
            }
            continue;
        }
        let mut places = domains.iter().enumerate().filter_map(|(i, d)| {
            let its = d.ranges.iter().position(|r| *r.name == **word);
            its.map(|r| (i, r))
        });
        let found = places.find(|(i, _)| domain.is_none_or(|d| d == *i));
        let Some((at, place)) = found else {
            return Err(
                "syntax error, unexpected CF_SYM_UNDEFINED, expecting END or \
                        CF_SYM_KNOWN or STATIC or DYNAMIC"
                    .to_owned(),
            );
        };
        // NOTE(interop): BIRD takes the name of one alone for that of another domain's.
        if domain.is_none() && !matches!(word.as_str(), "static" | "dynamic") {
            return Err("MPLS label range from different MPLS domain".to_owned());
        }
        if range.replace(place).is_some() {
            return Err("Only one MPLS label range expected".to_owned());
        }
        domain = Some(at);
    }
    let all = domains.iter().enumerate();
    let all = all.filter(|(i, _)| domain.is_none_or(|d| d == *i));
    let its = |d: &'a LabelDomain| match range {
        Some(r) => d.ranges.get(r).into_iter().collect(),
        None => d.ranges.iter().collect(),
    };
    Ok(all.map(|(_, d)| (d, its(d))).collect())
}

impl Session<'_> {
    /// `show mpls ranges`, of what `words` name.
    pub(super) fn labels(&self, words: &[String], out: &mut dyn Out) -> Done {
        let v = self.view()?;
        let domains = v.config.bird.iter().flat_map(|b| &b.domains);
        let domains: Vec<LabelDomain> = domains.cloned().collect();
        if domains.is_empty() {
            return self.labels_of_our_own(&v.config, out);
        }
        let asked = asked(&domains, words).map_err(|text| Failed::Said(code::PARSE_ERROR, text))?;
        for (i, (domain, ranges)) in asked.into_iter().enumerate() {
            if i > 0 {
                out.line(code::MPLS, "")?;
            }
            out.line(code::MPLS, &format!("MPLS domain {}:", domain.name))?;
            let head = ["Start", "Length", "End", "Labels", "Last"];
            let [start, length, end, labels, last] = head;
            out.line(
                code::MPLS,
                &format!("Range       {start:>7} {length:>7} {end:>7} {labels:>7} {last:>7}"),
            )?;
            let bounds = ranges.iter().map(|r| r.bounds()).collect();
            let given = control::rib_labels_given(self.ctx, bounds).get()?;
            for (range, (count, last)) in ranges.into_iter().zip(given) {
                let (start, end) = range.bounds();
                let text = format!(
                    "{:<11} {start:>7} {:>7} {end:>7} {count:>7} {:>7}",
                    range.name,
                    range.length,
                    last.unwrap_or(0)
                );
                out.line(code::MPLS, &text)?;
            }
        }
        Ok(nothing())
    }

    /// The same of a file in bgpfcd's own language.
    fn labels_of_our_own(&self, config: &bgpfc_config::Config, out: &mut dyn Out) -> Done {
        let Some(m) = &config.mpls else {
            let text = "No MPLS domain defined".to_owned();
            return Err(Failed::Said(code::PARSE_ERROR, text));
        };
        out.line(
            code::MPLS,
            &format!(
                "{:<11} {:>8} {:>8} {:>8} {:>8}",
                "MPLS range", "Start", "Length", "Pools", "Labels"
            ),
        )?;
        let (first, last) = (m.first.to_u32(), m.last.to_u32());
        let next_hops = control::rib_next_hops(self.ctx).get()?;
        let used = next_hops.next_hops.iter().filter(|n| n.label.is_some());
        let text = format!(
            "{:<11} {first:>8} {:>8} {:>8} {:>8}",
            "dynamic",
            last - first + 1,
            1,
            used.count()
        );
        out.line(code::MPLS, &text)?;
        Ok(nothing())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tunnel_for_broadcast_traffic() {
        // RFC 6514 §5: the flags, the type, three octets of a label, and who it is about.
        for (octets, text) in [
            (
                &[0, 6, 0, 1, 244, 192, 0, 2, 1][..],
                Some("ingress-replication 192.0.2.1 mpls 500"),
            ),
            (
                &[0, 6, 0, 0, 0, 192, 0, 2, 1],
                Some("ingress-replication 192.0.2.1"),
            ),
            (&[0, 0, 0, 0, 0], Some("no-info")),
            (&[0, 3, 0, 0, 7, 1, 0xab], Some("type 3 mpls 7 01:ab")),
            (&[0, 6, 0, 0], None),
        ] {
            assert_eq!(tunnel(octets).as_deref(), text, "{octets:?}");
        }
    }
}
