//! The secrets that packets are authenticated with, each in a file of its own.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use bgpfc_config::igp::{self, Algorithm};
use bgpfc_crypto::Hash;
use bgpfc_isis::auth as isis;
use bgpfc_ospf::auth::{Auth, How, Key};

/// The secret in the file `path`, without the newline that an editor puts after it.
///
/// # Errors
/// Why there is none, naming the file.
fn read(path: &Path, hex: bool) -> Result<Vec<u8>, String> {
    let fail = |why: &dyn std::fmt::Display| {
        format!("cannot read the secret in {}: {why}", path.display())
    };
    let octets = fs::read(path).map_err(|e| fail(&e))?;
    let mode = fs::metadata(path).map_or(0, |m| m.permissions().mode());
    if mode & 0o007 != 0 {
        bgpfc_log::warn!(
            "every user of this host can reach a secret",
            path = path.display(),
            mode = format!("{:03o}", mode & 0o777)
        );
    }
    let text = octets.strip_suffix(b"\n").unwrap_or(&octets);
    let text = text.strip_suffix(b"\r").unwrap_or(text);
    let secret = if hex {
        from_hex(text).ok_or_else(|| fail(&"not pairs of hexadecimal digits"))?
    } else {
        text.to_vec()
    };
    if secret.is_empty() {
        return Err(fail(&"it is empty"));
    }
    Ok(secret)
}

fn from_hex(text: &[u8]) -> Option<Vec<u8>> {
    let (pairs, rest) = text.as_chunks::<2>();
    let digit = |d: u8| char::from(d).to_digit(16);
    let octet = |[a, b]: &[u8; 2]| u8::try_from(digit(*a)? * 16 + digit(*b)?).ok();
    rest.is_empty().then(|| pairs.iter().map(octet).collect())?
}

const fn how(algorithm: Algorithm) -> How {
    match algorithm {
        Algorithm::Md5 => How::Keyed(Hash::Md5),
        Algorithm::KeyedSha1 => How::Keyed(Hash::Sha1),
        Algorithm::KeyedSha256 => How::Keyed(Hash::Sha256),
        Algorithm::KeyedSha384 => How::Keyed(Hash::Sha384),
        Algorithm::KeyedSha512 => How::Keyed(Hash::Sha512),
        Algorithm::HmacMd5 => How::Hmac(Hash::Md5),
        Algorithm::HmacSha1 => How::Hmac(Hash::Sha1),
        Algorithm::HmacSha256 => How::Hmac(Hash::Sha256),
        Algorithm::HmacSha384 => How::Hmac(Hash::Sha384),
        Algorithm::HmacSha512 => How::Hmac(Hash::Sha512),
    }
}

/// What the configuration of an interface says, with its secrets.
///
/// # Errors
/// Why a file does not have one.
pub(crate) fn load(auth: &igp::Auth) -> Result<Auth, String> {
    match auth {
        igp::Auth::None => Ok(Auth::None),
        igp::Auth::Password(path) => {
            let secret = read(path, false)?;
            // RFC 2328 §D.2: "a 64-bit field".
            if secret.len() > 8 {
                return Err(format!(
                    "the password in {} has over 8 octets",
                    path.display()
                ));
            }
            Ok(Auth::Password(vec![Key {
                id: 0,
                how: How::Keyed(Hash::Md5),
                secret,
                signs: Key::EVER,
                accepted: Key::EVER,
            }]))
        }
        // As BIRD has it: what is over that is left out.
        igp::Auth::Plain(all) => ospf_keys(all).map(Auth::Password),
        igp::Auth::Keys(all) => ospf_keys(all).map(Auth::Keys),
    }
}

/// The same for IS-IS.
///
/// # Errors
/// As [`load`].
pub(crate) fn load_isis(auth: &igp::Auth) -> Result<isis::Auth, String> {
    match auth {
        // The second is of BIRD's language, which has no IS-IS.
        igp::Auth::None | igp::Auth::Plain(_) => Ok(isis::Auth::None),
        igp::Auth::Password(path) => {
            let secret = read(path, false)?;
            // The type of authentication and it are the value of a TLV.
            if secret.len() > 254 {
                return Err(format!(
                    "the password in {} has over 254 octets",
                    path.display()
                ));
            }
            Ok(isis::Auth::Password(secret))
        }
        igp::Auth::Keys(all) => keys(all).map(isis::Auth::Keys),
    }
}

fn secret(k: &igp::Key) -> Result<Vec<u8>, String> {
    match &k.secret {
        Some(secret) => Ok(secret.0.to_vec()),
        None => read(&k.secret_file, k.hex),
    }
}

fn ospf_keys(all: &[igp::Key]) -> Result<Vec<Key>, String> {
    let one = |k: &igp::Key| {
        Ok(Key {
            id: k.id,
            how: how(k.algorithm),
            secret: secret(k)?,
            signs: k.signs.clone(),
            accepted: k.accepted.clone(),
        })
    };
    all.iter().map(one).collect()
}

fn keys(all: &[igp::Key]) -> Result<Vec<isis::Key>, String> {
    let one = |k: &igp::Key| {
        let (How::Keyed(hash) | How::Hmac(hash)) = how(k.algorithm);
        Ok(isis::Key {
            id: k.id,
            hash,
            secret: secret(k)?,
        })
    };
    all.iter().map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_come_from_files() {
        let dir = std::env::temp_dir().join(format!("igpd-secrets-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = |name: &str, text: &str| {
            let path = dir.join(name);
            fs::write(&path, text).unwrap();
            path
        };
        let password = igp::Auth::Password(file("a", "four\n"));
        let Ok(Auth::Password(four)) = load(&password) else {
            panic!("no password");
        };
        assert_eq!(four[0].secret, b"four");
        let long = igp::Auth::Password(file("b", "nine octets"));
        assert!(load(&long).unwrap_err().contains("over 8 octets"));
        let nine = isis::Auth::Password(b"nine octets".to_vec());
        assert_eq!(load_isis(&long), Ok(nine));
        let long = igp::Auth::Password(file("g", &"x".repeat(255)));
        assert!(load_isis(&long).unwrap_err().contains("over 254 octets"));
        let key = |path, hex| {
            igp::Auth::Keys(vec![igp::Key {
                id: 7,
                algorithm: Algorithm::HmacSha256,
                secret_file: path,
                hex,
                secret: None,
                signs: Key::EVER,
                accepted: Key::EVER,
            }])
        };
        let Ok(Auth::Keys(keys)) = load(&key(file("c", "00fF"), true)) else {
            panic!("no keys");
        };
        assert_eq!((keys[0].id, &keys[0].secret[..]), (7, &[0, 255][..]));
        for (name, text) in [("d", "0"), ("e", "zz"), ("f", "\n")] {
            assert!(load(&key(file(name, text), true)).is_err(), "{text:?}");
        }
        assert!(load(&key(dir.join("none"), false)).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
