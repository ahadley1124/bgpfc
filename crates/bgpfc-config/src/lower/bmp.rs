//! `bmp-station NAME { ... }`: a station told by the BGP Monitoring Protocol
//! (RFC 7854).

use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;

use super::{Lowerer, Once};
use crate::ast::{BmpStation, BmpView, DEFAULT_BMP_STATISTICS};
use crate::parser::Statement;

/// The longest `statistics-interval`, in seconds: a day.
const MAX_INTERVAL: u32 = 86_400;

impl Lowerer {
    pub(super) fn bmp_station(&mut self, s: &Statement, stations: &mut Vec<BmpStation>) {
        let Some(station) = self.bmp_block(s) else {
            return;
        };
        if stations.iter().any(|t| t.name == station.name) {
            self.err(
                s.pos,
                format!("bmp-station `{}` is defined twice", station.name),
            );
        }
        stations.push(station);
    }

    fn bmp_block(&mut self, s: &Statement) -> Option<BmpStation> {
        let mut address = Once::new("address");
        let mut port = Once::new("port");
        let mut monitor = Once::new("monitor");
        let mut statistics = Once::new("statistics-interval");
        for t in self.block(s, 1)? {
            match t.keyword.as_str() {
                "address" => {
                    let v = self.parse_arg::<IpAddr>(t, "an IP address");
                    address.set(self, t.pos, v);
                }
                "port" => {
                    let v = self.parse_arg::<NonZeroU16>(t, "a port number (1-65535)");
                    port.set(self, t.pos, v);
                }
                "monitor" => {
                    let v = self.bmp_views(t);
                    monitor.set(self, t.pos, v);
                }
                "statistics-interval" => {
                    let v = self.bmp_interval(t);
                    statistics.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`bmp-station`"),
            }
        }
        for (seen, what) in [(address.seen, "an `address`"), (port.seen, "a `port`")] {
            if !seen {
                self.err(s.pos, format!("`bmp-station` needs {what}"));
            }
        }
        Some(BmpStation {
            name: s.args.first()?.value.clone(),
            address: SocketAddr::new(address.value?, port.value?.get()),
            monitor: monitor
                .value
                .unwrap_or_else(|| vec![BmpView::PostPolicy, BmpView::LocRib]),
            statistics_interval: statistics.value.unwrap_or(DEFAULT_BMP_STATISTICS),
        })
    }

    /// `monitor VIEW...`, in whatever order.
    fn bmp_views(&mut self, t: &Statement) -> Option<Vec<BmpView>> {
        if t.block.is_some() || t.args.is_empty() {
            self.err(
                t.pos,
                "`monitor` takes one or more of `pre-policy`, `post-policy`, `adj-rib-out` \
                 and `loc-rib`",
            );
            return None;
        }
        let mut views = Vec::new();
        for a in &t.args {
            let view = match a.value.as_str() {
                "pre-policy" => BmpView::PrePolicy,
                "post-policy" => BmpView::PostPolicy,
                "adj-rib-out" => BmpView::AdjRibOut,
                "loc-rib" => BmpView::LocRib,
                other => {
                    self.err(
                        a.pos,
                        format!(
                            "`{other}` is not `pre-policy`, `post-policy`, `adj-rib-out` or \
                             `loc-rib`"
                        ),
                    );
                    return None;
                }
            };
            if views.contains(&view) {
                self.err(a.pos, format!("`{}` is listed twice", a.value));
                return None;
            }
            views.push(view);
        }
        views.sort_unstable();
        Some(views)
    }

    fn bmp_interval(&mut self, t: &Statement) -> Option<u32> {
        let a = self.arg(t)?;
        let v = a.value.parse().ok().filter(|n| *n <= MAX_INTERVAL);
        if v.is_none() {
            self.err(
                a.pos,
                format!("`{}` is not a number of seconds (0-86400)", a.value),
            );
        }
        v
    }
}
