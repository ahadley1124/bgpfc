//! Text put together by hand, for listings of a million lines: a `format!` for each number and
//! column takes several times as long as all the rest of a line.

use std::fmt::Write as _;
use std::net::IpAddr;

use bgpfc_wire::prefix::Prefix;

/// Write `n` to `out`.
pub(crate) fn number(out: &mut String, n: u32) {
    let mut digits = [0; 10];
    let mut left = n;
    let mut at = digits.len();
    loop {
        at -= 1;
        // Less than ten.
        digits[at] = b'0' + u8::try_from(left % 10).unwrap_or_default();
        left /= 10;
        if left == 0 {
            break;
        }
    }
    out.push_str(std::str::from_utf8(&digits[at..]).unwrap_or_default());
}

/// Write `addr` to `out`.
pub(crate) fn address(out: &mut String, addr: IpAddr) {
    let IpAddr::V4(v4) = addr else {
        // Writing to a string does not fail.
        let _ = write!(out, "{addr}");
        return;
    };
    for (i, octet) in v4.octets().into_iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        number(out, octet.into());
    }
}

/// Write `p` to `out`.
pub(crate) fn prefix(out: &mut String, p: Prefix) {
    if p.is_object() {
        let _ = write!(out, "{p}");
        return;
    }
    address(out, p.addr());
    out.push('/');
    number(out, p.prefix_len().into());
}

/// Blanks after what `out` has since `from`, up to `width` characters.
pub(crate) fn left(out: &mut String, from: usize, width: usize) {
    const BLANKS: &str = "                                                                ";
    let has = out.len().saturating_sub(from);
    let more = width.saturating_sub(has).min(BLANKS.len());
    out.push_str(&BLANKS[..more]);
}

/// Write `n`, or `-`, with blanks before it up to `width` characters.
pub(crate) fn right(out: &mut String, n: Option<u32>, width: usize) {
    let digits = n.map_or(1, |n| n.checked_ilog10().map_or(1, |d| d as usize + 1));
    // As if they stood there already.
    let from = out.len();
    left(out, from, width.saturating_sub(digits));
    match n {
        Some(n) => number(out, n),
        None => out.push('-'),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn made(write: impl Fn(&mut String)) -> String {
        let mut out = "x".to_owned();
        write(&mut out);
        out
    }

    #[test]
    fn as_format_writes_it() {
        for n in [0, 9, 10, 99, 100, 65_535, 4_200_000_000, u32::MAX] {
            assert_eq!(made(|o| number(o, n)), format!("x{n}"));
            assert_eq!(made(|o| right(o, Some(n), 7)), format!("x{n:>7}"));
        }
        assert_eq!(made(|o| right(o, None, 5)), "x    -");
        for a in ["0.0.0.0", "192.0.2.255", "2001:db8::1", "::ffff:192.0.2.1"] {
            assert_eq!(made(|o| address(o, a.parse().unwrap())), format!("x{a}"));
        }
        for p in ["0.0.0.0/0", "100.64.0.0/10", "2001:db8::/32"] {
            assert_eq!(made(|o| prefix(o, p.parse().unwrap())), format!("x{p}"));
        }
        for width in [0, 1, 2, 5] {
            let text = made(|o| {
                o.push_str("ab");
                left(o, 1, width);
            });
            assert_eq!(text, format!("x{:<width$}", "ab"));
        }
    }
}
