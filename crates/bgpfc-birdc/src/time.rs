//! Times, in UTC.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::command::TimeFormat;

/// Longer ago than this, `iso short` shows the day.
const TODAY: Duration = Duration::from_hours(20);

/// The date of the day so many after 1970-01-01: year, month and day.
///
/// Time: O(1). Counted from March of a year that four hundred divides, so that a leap day
/// is the last of its year.
fn date(days: u64) -> (u64, u64, u64) {
    let days = days + 719_468;
    let (era, day) = (days / 146_097, days % 146_097);
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let of_month = day - (153 * month + 2) / 5 + 1;
    let month = if month < 10 { month + 3 } else { month - 9 };
    let year = year + era * 400 + u64::from(month <= 2);
    (year, month, of_month)
}

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn put(out: &mut String, what: std::fmt::Arguments<'_>) {
    // Writing to a `String` cannot fail.
    let _ = out.write_fmt(what);
}

/// `time` as `format` has it.
fn strftime(format: &str, time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let (days, second) = (since.as_secs() / 86_400, since.as_secs() % 86_400);
    let (year, month, day) = date(days);
    let (h, m, s) = (second / 3600, second / 60 % 60, second % 60);
    let micros = since.subsec_micros();
    let name = |names: &[&'static str], n: u64| {
        let at = usize::try_from(n).unwrap_or(usize::MAX);
        names.get(at).copied().unwrap_or_default()
    };
    let mut out = String::new();
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        let mut kind = chars.next();
        let digits = kind.and_then(|c| c.to_digit(10));
        if digits.is_some() {
            kind = chars.next();
        }
        match (kind, digits) {
            (Some('f'), Some(3)) => put(&mut out, format_args!("{:03}", micros / 1000)),
            (Some('f'), _) => put(&mut out, format_args!("{micros:06}")),
            (Some('T'), _) => put(&mut out, format_args!("{h:02}:{m:02}:{s:02}")),
            (Some('R'), _) => put(&mut out, format_args!("{h:02}:{m:02}")),
            (Some('F'), _) => put(&mut out, format_args!("{year:04}-{month:02}-{day:02}")),
            (Some('D'), _) => put(
                &mut out,
                format_args!("{month:02}/{day:02}/{:02}", year % 100),
            ),
            (Some('Y'), _) => put(&mut out, format_args!("{year:04}")),
            (Some('y'), _) => put(&mut out, format_args!("{:02}", year % 100)),
            (Some('m'), _) => put(&mut out, format_args!("{month:02}")),
            (Some('d'), _) => put(&mut out, format_args!("{day:02}")),
            (Some('e'), _) => put(&mut out, format_args!("{day:2}")),
            (Some('H'), _) => put(&mut out, format_args!("{h:02}")),
            (Some('M'), _) => put(&mut out, format_args!("{m:02}")),
            (Some('S'), _) => put(&mut out, format_args!("{s:02}")),
            (Some('s'), _) => out += &since.as_secs().to_string(),
            (Some('a'), _) => out += name(&DAYS, days % 7),
            (Some('b' | 'h'), _) => out += name(&MONTHS, month - 1),
            (Some('z'), _) => out += "+0000",
            (Some('Z'), _) => out += "UTC",
            (Some('%') | None, _) => out.push('%'),
            // One that is not known stays.
            (Some(c), _) => out.extend(['%', c]),
        }
    }
    out
}

impl TimeFormat {
    /// For protocols and routes, unless the session says otherwise.
    pub const SHORT: TimeFormat = TimeFormat::Iso {
        long: false,
        digits: 3,
    };

    /// For `show status`.
    pub const LONG: TimeFormat = TimeFormat::Iso {
        long: true,
        digits: 3,
    };

    /// `time` as this has it, seen at `now`.
    #[must_use]
    pub fn show(&self, time: SystemTime, now: SystemTime) -> String {
        let ago = now.duration_since(time).unwrap_or_default();
        match self {
            TimeFormat::Iso { long, digits } => {
                let fraction = match digits {
                    0 => String::new(),
                    n => format!(".%{n}f"),
                };
                if *long {
                    strftime(&format!("%F %T{fraction}"), time)
                } else if ago > TODAY {
                    strftime("%F", time)
                } else {
                    strftime(&format!("%T{fraction}"), time)
                }
            }
            TimeFormat::Own { format, limit } => match limit {
                Some((secs, other)) if ago > Duration::from_secs((*secs).into()) => {
                    strftime(other, time)
                }
                _ => strftime(format, time),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(secs: u64, micros: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, micros * 1000)
    }

    #[test]
    fn days_have_the_dates_of_the_calendar() {
        for (days, is) in [
            (0, (1970, 1, 1)),
            (59, (1970, 3, 1)),
            (789, (1972, 2, 29)),
            (790, (1972, 3, 1)),
            (11_016, (2000, 2, 29)),
            (20_813, (2026, 12, 26)),
            (47_540, (2100, 2, 28)),
            (47_541, (2100, 3, 1)),
        ] {
            assert_eq!(date(days), is, "{days}");
        }
    }

    #[test]
    fn times_are_shown_as_the_format_says() {
        let t = at(1_798_248_896, 78_901);
        let soon = t + Duration::from_mins(1);
        let later = t + Duration::from_hours(25);
        assert_eq!(TimeFormat::SHORT.show(t, soon), "01:34:56.078");
        assert_eq!(TimeFormat::SHORT.show(t, later), "2026-12-26");
        assert_eq!(TimeFormat::LONG.show(t, later), "2026-12-26 01:34:56.078");
        let us = TimeFormat::Iso {
            long: false,
            digits: 6,
        };
        assert_eq!(us.show(t, soon), "01:34:56.078901");
        let own = TimeFormat::Own {
            format: "%H:%M".to_owned(),
            limit: Some((3600, "%a %e %b %Y %% %q".to_owned())),
        };
        assert_eq!(own.show(t, soon), "01:34");
        assert_eq!(own.show(t, later), "Sat 26 Dec 2026 % %q");
    }
}
