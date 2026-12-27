//! `password`: a secret, how digests are made with it, and when it is used.

use std::ops::Range;

use bgpfc_crypto::Hash;
use bgpfc_filter::At;
use bgpfc_filter::parse::Read;
use bgpfc_rip::How;

use super::read::Reader;

/// How digests are made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Made {
    /// With one of the functions there are.
    With(How),
    /// With one that is not there, of this name.
    Unknown(&'static str),
}

/// The names of `algorithm`.
const ALGORITHMS: [(&str, Made); 14] = [
    ("keyed md5", Made::With(How::Keyed(Hash::Md5))),
    ("keyed sha1", Made::With(How::Keyed(Hash::Sha1))),
    ("keyed sha256", Made::With(How::Keyed(Hash::Sha256))),
    ("keyed sha384", Made::With(How::Keyed(Hash::Sha384))),
    ("keyed sha512", Made::With(How::Keyed(Hash::Sha512))),
    ("hmac md5", Made::With(How::Hmac(Hash::Md5))),
    ("hmac sha1", Made::With(How::Hmac(Hash::Sha1))),
    ("hmac sha256", Made::With(How::Hmac(Hash::Sha256))),
    ("hmac sha384", Made::With(How::Hmac(Hash::Sha384))),
    ("hmac sha512", Made::With(How::Hmac(Hash::Sha512))),
    ("blake2s128", Made::Unknown("blake2s128")),
    ("blake2s256", Made::Unknown("blake2s256")),
    ("blake2b256", Made::Unknown("blake2b256")),
    ("blake2b512", Made::Unknown("blake2b512")),
];

/// `password`.
#[derive(Clone)]
pub(super) struct Password {
    /// Where it stands.
    pub(super) at: At,
    pub(super) secret: Vec<u8>,
    pub(super) id: u8,
    pub(super) how: Option<Made>,
    /// `generate from` and `generate to`, in seconds since 1970.
    pub(super) signs: Range<u64>,
    /// `accept from` and `accept to`.
    pub(super) accepted: Range<u64>,
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "password {}", self.id)
    }
}

impl Password {
    /// The same for RIP, whose digests are of keyed MD5 unless something else is said.
    ///
    /// # Errors
    /// The algorithm that there is none of.
    pub(super) fn for_rip(&self) -> Result<bgpfc_rip::Secret, &'static str> {
        let how = match self.how {
            None => How::Keyed(Hash::Md5),
            Some(Made::With(how)) => how,
            Some(Made::Unknown(name)) => return Err(name),
        };
        Ok(bgpfc_rip::Secret {
            id: self.id,
            how,
            octets: self.secret.clone(),
            signs: self.signs.clone(),
            accepted: self.accepted.clone(),
        })
    }
}

/// `yyyy-mm-dd`, and `hh:mm:ss` with parts of a second after it or not, in seconds since 1970;
/// `None` if that is what `text` is not.
fn time(text: &str) -> Option<u64> {
    let (date, time) = text.split_once(' ').unwrap_or((text, "0:0:0"));
    let numbers = |text: &str, sign| -> Option<[u64; 3]> {
        let all: Option<Vec<u64>> = text.split(sign).map(|n| n.trim().parse().ok()).collect();
        all?.try_into().ok()
    };
    let (time, parts) = time.split_once('.').unwrap_or((time, "0"));
    let is_part = (1..=6).contains(&parts.len()) && parts.bytes().all(|b| b.is_ascii_digit());
    let [year, month, day] = numbers(date, '-')?;
    let [hours, minutes, seconds] = numbers(time, ':')?;
    let is_day = (1970..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (hours < 24 && minutes < 60 && seconds < 61);
    if !is_part || !is_day {
        return None;
    }
    // Days since 0000-03-01 by years that begin in March, so that leap days are the last.
    let (y, m) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + day - 1;
    let days = days.checked_sub(719_468)?;
    Some(days * 86_400 + hours * 3600 + minutes * 60 + seconds)
}

impl Reader<'_, '_> {
    /// `password`, or `passwords` with several, if that comes next, added to `all`.
    pub(super) fn passwords(&mut self, all: &mut Vec<Password>) -> Read<bool> {
        if self.phrase("passwords")? {
            self.p.words.expect("{")?;
            while !self.p.words.sign("}")? {
                if !self.phrase("password")? && !self.phrase("key")? {
                    return Err(self.p.words.unexpected("PASSWORD or KEY")?);
                }
                self.a_password(all)?;
                self.p.words.expect(";")?;
            }
            return Ok(true);
        }
        if self.phrase("password")? || self.phrase("key")? {
            self.a_password(all)?;
            return Ok(true);
        }
        Ok(false)
    }

    fn a_password(&mut self, all: &mut Vec<Password>) -> Read<()> {
        let ever = 0..u64::MAX;
        let mut p = Password {
            at: self.p.words.last().clone(),
            secret: self.secret()?,
            // From 1.
            id: u8::try_from(all.len() + 1).unwrap_or(u8::MAX),
            how: None,
            signs: ever.clone(),
            accepted: ever,
        };
        if self.p.words.sign("{")? {
            while !self.p.words.sign("}")? {
                if self.phrase("id")? {
                    let n = self.ranged("Password ID", 0, 255)?;
                    p.id = u8::try_from(n).unwrap_or(u8::MAX);
                } else if self.phrase("algorithm")? {
                    p.how = self.one_of(&ALGORITHMS)?;
                    if p.how.is_none() {
                        return Err(self.p.words.unexpected("an algorithm")?);
                    }
                } else if !self.password_times(&mut p.signs, &mut p.accepted)? {
                    return Err(self.p.words.unexpected("an option of a password")?);
                }
                self.p.words.expect(";")?;
            }
        }
        all.push(p);
        Ok(())
    }

    /// When a password signs and when what it has signed is accepted, if one of the options for
    /// that comes next.
    pub(super) fn password_times(
        &mut self,
        signs: &mut Range<u64>,
        accepted: &mut Range<u64>,
    ) -> Read<bool> {
        if self.phrase("generate from")? {
            signs.start = self.date()?;
        } else if self.phrase("generate to")? {
            signs.end = self.date()?;
        } else if self.phrase("accept from")? {
            accepted.start = self.date()?;
        } else if self.phrase("accept to")? {
            accepted.end = self.date()?;
        } else if self.phrase("from")? {
            signs.start = self.date()?;
            accepted.start = signs.start;
        } else if self.phrase("to")? {
            signs.end = self.date()?;
            accepted.end = signs.end;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn date(&mut self) -> Read<u64> {
        let text = self.p.text()?;
        time(&text).ok_or_else(|| self.p.wrong("Invalid date/time"))
    }
}

#[cfg(test)]
mod tests {
    use super::time;

    #[test]
    fn times_are_seconds_since_1970() {
        for (text, seconds) in [
            ("1970-01-01", Some(0)),
            ("1970-01-02 00:00:01", Some(86_401)),
            ("2000-02-29", Some(951_782_400)),
            ("2000-03-01", Some(951_868_800)),
            ("2023-11-14 22:13:20", Some(1_700_000_000)),
            ("2023-11-14 22:13:20.25", Some(1_700_000_000)),
            ("2100-03-01 00:00:00", Some(4_107_542_400)),
            ("2023-13-01", None),
            ("2023-11-14 22:13", None),
            ("2023-11-14 22:13:20.", None),
            ("2023-11-14 24:13:20", None),
            ("2023-11", None),
            ("1969-12-31", None),
            ("yesterday", None),
            ("", None),
        ] {
            assert_eq!(time(text), seconds, "{text}");
        }
    }
}
