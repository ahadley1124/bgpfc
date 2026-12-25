//! Link-local IPv6 addresses with the interface they are on.
//!
//! RFC 4007 §4: a link-local address names a host only together with its
//! link, so that the same one may be two neighbors. RFC 4291 §2.5.6 has 54
//! bits of such an address that are zero; [`scoped`] puts a number for the
//! interface's name in the second group, so that an address stays an
//! [`Ipv6Addr`] and is told apart wherever addresses are compared. As the BSD
//! kernels do, it is for inside this process only: [`raw`] gives the address
//! back for everything that leaves it, and [`show`] the text of RFC 4007
//! §11.2, `fe80::1%eth0`.
//!
//! The names are kept for as long as the process runs: there are as many as
//! configurations ever named.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};

static NAMES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Whether `addr` is in `fe80::/64`: link-local with nothing where RFC 4291
/// §2.5.6 has zeros, which is all that a scope can be given to.
#[must_use]
pub const fn is_link_local(addr: Ipv6Addr) -> bool {
    matches!(addr.segments(), [0xfe80, 0, 0, 0, ..])
}

/// `addr`, if it is link-local, on `interface`. `None` for another address,
/// a name that is none (`<linux/if.h>`, `IFNAMSIZ`: 15 octets at the most), or
/// when there are too many of them.
#[must_use]
pub fn scoped(addr: Ipv6Addr, interface: &str) -> Option<Ipv6Addr> {
    let valid = (1..=15).contains(&interface.len())
        && (interface.bytes()).all(|b| b.is_ascii_graphic() && !br#"/%"\"#.contains(&b));
    if !is_link_local(addr) || !valid {
        return None;
    }
    let mut names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
    let at = names.iter().position(|n| n == interface);
    let at = at.unwrap_or_else(|| {
        names.push(interface.to_owned());
        names.len() - 1
    });
    let mut segments = addr.segments();
    segments[1] = u16::try_from(at + 1).ok()?;
    Some(Ipv6Addr::from(segments))
}

/// The interface of an address that [`scoped`] made.
#[must_use]
pub fn interface(addr: IpAddr) -> Option<String> {
    let IpAddr::V6(v6) = addr else { return None };
    let [0xfe80, scope @ 1..=u16::MAX, 0, 0, ..] = v6.segments() else {
        return None;
    };
    let names = NAMES.lock().unwrap_or_else(PoisonError::into_inner);
    names.get(usize::from(scope) - 1).cloned()
}

/// Whether [`scoped`] made `addr`.
#[must_use]
pub const fn is_scoped(addr: IpAddr) -> bool {
    matches!(addr, IpAddr::V6(a) if matches!(a.segments(), [0xfe80, 1..=u16::MAX, 0, 0, ..]))
}

/// `addr` without its scope, as it is on the wire and in the kernel.
#[must_use]
pub const fn raw_v6(addr: Ipv6Addr) -> Ipv6Addr {
    match addr.segments() {
        [0xfe80, 1..=u16::MAX, 0, 0, a, b, c, d] => Ipv6Addr::new(0xfe80, 0, 0, 0, a, b, c, d),
        _ => addr,
    }
}

/// [`raw_v6`] of any address.
#[must_use]
pub const fn raw(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(a) => IpAddr::V6(raw_v6(a)),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// `addr` on the link that `like` has its scope from; `addr` itself where
/// one of them has none to give or take.
#[must_use]
pub fn on_link_of(addr: Ipv6Addr, like: IpAddr) -> Ipv6Addr {
    match like {
        IpAddr::V6(l) if is_scoped(like) && is_link_local(addr) => {
            let mut segments = addr.segments();
            segments[1] = l.segments()[1];
            Ipv6Addr::from(segments)
        }
        _ => addr,
    }
}

/// An address as people write it: an [`IpAddr`], or a link-local one with
/// `%` and its interface.
#[must_use]
pub fn parse(text: &str) -> Option<IpAddr> {
    match text.split_once('%') {
        None => text.parse().ok(),
        Some((addr, interface)) => scoped(addr.parse().ok()?, interface).map(IpAddr::V6),
    }
}

/// `text` with the addresses in it that have a scope written as
/// `fe80::1%eth0`: for all that a person reads.
#[must_use]
pub fn show(text: &str) -> Cow<'_, str> {
    const START: &str = "fe80:";
    if !text.contains(START) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while let Some(at) = rest.find(START) {
        out.push_str(&rest[..at]);
        let found = &rest[at..];
        let end = found
            .find(|c: char| !(c.is_ascii_hexdigit() || c == ':'))
            .unwrap_or(found.len());
        // What comes after may be a `:` of the text.
        let word = found[..end].trim_end_matches(':');
        let word = if word.len() + 2 <= end && found[word.len()..].starts_with("::") {
            &found[..word.len() + 2]
        } else {
            word
        };
        match word.parse().ok().map(IpAddr::V6) {
            Some(addr) if interface(addr).is_some() => {
                let name = interface(addr).unwrap_or_default();
                let _ = write!(out, "{}%{name}", raw(addr));
            }
            _ => out.push_str(word),
        }
        rest = &found[word.len()..];
    }
    out.push_str(rest);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_goes_in_and_out() {
        let bare: Ipv6Addr = "fe80::1:2".parse().unwrap();
        let on = |i| scoped(bare, i).unwrap();
        assert_ne!(on("eth0"), on("eth1"));
        assert_eq!(on("eth0"), on("eth0"));
        let a = IpAddr::V6(on("eth1"));
        assert_eq!(parse("fe80::1:2%eth1"), Some(a));
        assert!(is_scoped(a) && !is_scoped(IpAddr::V6(bare)));
        assert_eq!(interface(a).as_deref(), Some("eth1"));
        assert_eq!(raw(a), IpAddr::V6(bare));
        let other: Ipv6Addr = "fe80::9".parse().unwrap();
        assert_eq!(
            IpAddr::V6(on_link_of(other, a)),
            parse("fe80::9%eth1").unwrap()
        );
        for plain in ["2001:db8::1", "192.0.2.1", "fe80::1", "fe80:0:0:1::1"] {
            let plain = plain.parse().unwrap();
            assert_eq!(raw(plain), plain);
            assert_eq!(on_link_of(other, plain), other);
            assert_eq!(interface(plain), None);
        }
        for bad in [
            "2001:db8::1%eth0",
            "192.0.2.1%eth0",
            "fe80::1%",
            "fe80::1%a/b",
            "fe80::1%a%b",
            "fe80::1%0123456789abcdef",
            "fe80:0:1::1%eth0",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn text_shows_the_interface() {
        let a = parse("fe80::7%lan").unwrap();
        for (text, shown) in [
            (format!("peer={a} x"), "peer=fe80::7%lan x".to_owned()),
            (format!("[{a}]:179"), "[fe80::7%lan]:179".to_owned()),
            (format!("{a}: {a}"), "fe80::7%lan: fe80::7%lan".to_owned()),
            ("fe80::7, fe80:, fe80::".to_owned(), String::new()),
            ("x fe80:1:2:3:4:5:6:7:8 y".to_owned(), String::new()),
            ("nothing".to_owned(), String::new()),
        ] {
            let shown = if shown.is_empty() { &text } else { &shown };
            assert_eq!(show(&text), *shown);
        }
    }
}
