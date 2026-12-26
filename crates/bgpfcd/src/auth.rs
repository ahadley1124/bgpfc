//! The keys sessions are signed with: read from the files the configuration
//! names, given to the listeners, and followed through a reload
//! (`docs/config.md`, "Signed sessions").
//!
//! Implements: RFC 4271 (Security Considerations and Appendix E) and RFC
//! 2385, TCP MD5; RFC 5925, TCP-AO, with keys that change under a running
//! session (§4, §7.4). The kernel signs and checks; `bgpfc-sys` sets the
//! keys.

use std::collections::HashMap;
use std::fs;
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use bgpfc_config::Config;
use bgpfc_config::ast::{AoAlgorithm, Authentication};
use bgpfc_sys::{AoKey, AoState, Secret, TcpAuth};
use bgpfc_wire::prefix::Prefix;

/// `<asm-generic/errno.h>`: `ENOPROTOOPT`, a socket option the kernel does
/// not have.
const ENOPROTOOPT: i32 = 92;

/// How a neighbor's sessions are signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PeerAuth {
    /// The `tcp-ao` chain, for display; `None` with TCP MD5.
    chain: Option<String>,
    /// The keys.
    pub(crate) keys: TcpAuth,
}

/// How the sessions are signed that are, by the addresses each `neighbor`
/// or `dynamic-neighbors` is for (`Neighbor::scope`).
pub(crate) type Auths = HashMap<Prefix, PeerAuth>;

/// What a reload has to do for a neighbor whose sessions were signed as one
/// [`PeerAuth`] says and are to be as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// Nothing.
    None,
    /// Give the running session its keys.
    Keys,
    /// End the session: the next one is signed differently.
    Reset,
}

/// Read every secret `config` names, and see that this kernel takes it.
///
/// # Errors
/// What is wrong, naming the file or the neighbor. A session that should be
/// signed never runs unsigned instead.
pub(crate) fn load(config: &Config) -> Result<Auths, String> {
    let mut read = Files::default();
    let mut out = Auths::new();
    for n in config.neighbor_blocks() {
        // Those of one range share its key.
        if out.contains_key(&n.scope()) {
            continue;
        }
        let auth = match &n.authentication {
            None => continue,
            Some(Authentication::Md5 { file }) => PeerAuth {
                chain: None,
                keys: TcpAuth::Md5(read.secret(file, false)?),
            },
            Some(Authentication::Md5Key(key)) => PeerAuth {
                chain: None,
                keys: TcpAuth::Md5(given(key)?),
            },
            Some(Authentication::Ao { chain }) => {
                // invariant: validation found the chain.
                let keys = config.ao_chain(chain).map_or(&[][..], |c| &c.keys);
                PeerAuth {
                    chain: Some(chain.clone()),
                    keys: TcpAuth::Ao(
                        keys.iter()
                            .map(|k| {
                                Ok(AoKey {
                                    send_id: k.send_id,
                                    recv_id: k.recv_id,
                                    algorithm: match k.algorithm {
                                        AoAlgorithm::HmacSha1 => bgpfc_sys::AoAlgorithm::HmacSha1,
                                        AoAlgorithm::Aes128Cmac => {
                                            bgpfc_sys::AoAlgorithm::Aes128Cmac
                                        }
                                    },
                                    include_options: k.include_options,
                                    secret: match &k.secret {
                                        Some(key) => given(key)?,
                                        None => read.secret(&k.secret_file, k.hex)?,
                                    },
                                })
                            })
                            .collect::<Result<_, String>>()?,
                    ),
                }
            }
        };
        bgpfc_sys::check_auth(n.addr, &auth.keys).map_err(|e| refused(n.scope(), &auth, &e))?;
        out.insert(n.scope(), auth);
    }
    Ok(out)
}

/// A key that stands in the configuration.
fn given(key: &bgpfc_config::ast::Key) -> Result<Secret, String> {
    Secret::new(key.0.to_vec()).ok_or_else(|| "a key has at most 80 octets".to_owned())
}

/// Why the kernel did not take a neighbor's keys.
fn refused(peer: Prefix, auth: &PeerAuth, e: &std::io::Error) -> String {
    let who = if peer == Prefix::host(peer.addr()) {
        format!("neighbor {}", peer.addr())
    } else {
        format!("dynamic-neighbors {peer}")
    };
    match (e.raw_os_error(), &auth.keys) {
        (Some(ENOPROTOOPT), TcpAuth::Md5(_)) => {
            format!("{who}: `password-file` needs a kernel with TCP MD5 (CONFIG_TCP_MD5SIG)")
        }
        (Some(ENOPROTOOPT), TcpAuth::Ao(_)) => {
            format!("{who}: `tcp-ao` needs Linux 6.7 or later with CONFIG_TCP_AO")
        }
        _ => format!("{who}: the kernel does not take its key: {e}"),
    }
}

/// The files read so far: neighbors may share one, and it is complained
/// about once.
#[derive(Default)]
struct Files(HashMap<(PathBuf, bool), Secret>);

impl Files {
    fn secret(&mut self, path: &Path, hex: bool) -> Result<Secret, String> {
        if let Some(s) = self.0.get(&(path.to_owned(), hex)) {
            return Ok(s.clone());
        }
        let secret = read_key(path, hex).and_then(|key| {
            Secret::new(key).ok_or_else(|| cannot_read(path, &"a key has at most 80 octets"))
        })?;
        self.0.insert((path.to_owned(), hex), secret.clone());
        Ok(secret)
    }
}

pub(crate) fn cannot_read(path: &Path, why: &dyn std::fmt::Display) -> String {
    format!("cannot read the key in {}: {why}", path.display())
}

/// The key in the file `path`, one octet long at least.
///
/// # Errors
/// Why there is none, naming the file.
pub(crate) fn read_key(path: &Path, hex: bool) -> Result<Vec<u8>, String> {
    let octets = read_secret(path)?;
    key_of(&octets, hex).map_err(|e| cannot_read(path, &e))
}

/// What is in the file, with a warning if others can read it.
pub(crate) fn read_secret(path: &Path) -> Result<Vec<u8>, String> {
    let octets = fs::read(path).map_err(|e| cannot_read(path, &e))?;
    let mode = fs::metadata(path)
        .map_err(|e| cannot_read(path, &e))?
        .permissions()
        .mode();
    if mode & 0o007 != 0 {
        bgpfc_log::warn!(
            "every user of this host can reach a key file",
            path = path.display(),
            mode = format!("{:03o}", mode & 0o777)
        );
    }
    Ok(octets)
}

/// The key in the file with the content `octets`: its one line, without the
/// end of the line, which an editor adds and the operator does not mean.
fn key_of(octets: &[u8], hex: bool) -> Result<Vec<u8>, &'static str> {
    let line = octets.strip_suffix(b"\n").unwrap_or(octets);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.contains(&b'\n') {
        return Err("it has more than one line");
    }
    if line.is_empty() {
        return Err("it is empty");
    }
    if hex {
        // RFC 5926 §3.1.1: "any arbitrary binary string in hexadecimal form".
        return from_hex(line).ok_or("it is not hexadecimal, two digits an octet");
    }
    Ok(line.to_vec())
}

fn from_hex(digits: &[u8]) -> Option<Vec<u8>> {
    let digit = |d: u8| {
        char::from(d)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|[h, l]| Some(digit(*h)? << 4 | digit(*l)?))
        .collect()
}

/// What becomes of a session signed as `old` says when `new` is configured.
///
/// RFC 5925 §4 has TCP-AO keys change without a new connection, and with
/// them the chain's name. A key that is another under the same identifiers
/// is no such change: the neighbor could not tell the two apart (§3.1), so
/// the session starts again, as it does with a new TCP MD5 key.
pub(crate) fn change(old: Option<&PeerAuth>, new: Option<&PeerAuth>) -> Change {
    if old == new {
        return Change::None;
    }
    let (Some(old), Some(new)) = (old, new) else {
        return Change::Reset;
    };
    let (TcpAuth::Ao(had), TcpAuth::Ao(has)) = (&old.keys, &new.keys) else {
        return Change::Reset;
    };
    let clash = |k: &AoKey| {
        had.iter()
            .any(|h| h != k && (h.send_id == k.send_id || h.recv_id == k.recv_id))
    };
    if has.iter().any(clash) {
        Change::Reset
    } else {
        Change::Keys
    }
}

/// Give `stream`, a connection of a session signed as `old` says, the keys
/// of `new` ([`Change::Keys`]).
pub(crate) fn rekey(stream: &TcpStream, old: &PeerAuth, new: &PeerAuth) -> std::io::Result<()> {
    match (&old.keys, &new.keys) {
        (TcpAuth::Ao(old), TcpAuth::Ao(new)) => bgpfc_sys::change_ao_keys(stream, old, new),
        _ => Ok(()),
    }
}

/// How a neighbor's sessions are signed, for `show neighbor`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthReport {
    /// The `tcp-ao` chain; `None` with TCP MD5.
    pub(crate) chain: Option<String>,
    /// The kernel's state of the connection, with TCP-AO and one there.
    pub(crate) state: Option<AoState>,
}

impl PeerAuth {
    /// The report, for a session that runs on `stream`.
    pub(crate) fn report(&self, stream: Option<&TcpStream>) -> AuthReport {
        AuthReport {
            chain: self.chain.clone(),
            state: stream
                .filter(|_| self.chain.is_some())
                .and_then(|s| bgpfc_sys::ao_state(s).ok().flatten()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn md5(key: &str) -> PeerAuth {
        PeerAuth {
            chain: None,
            keys: TcpAuth::Md5(Secret::new(key.as_bytes().to_vec()).unwrap()),
        }
    }

    pub(crate) fn ao(chain: &str, keys: &[(u8, u8, &str)]) -> PeerAuth {
        PeerAuth {
            chain: Some(chain.to_owned()),
            keys: TcpAuth::Ao(
                keys.iter()
                    .map(|&(send_id, recv_id, secret)| AoKey {
                        send_id,
                        recv_id,
                        algorithm: bgpfc_sys::AoAlgorithm::HmacSha1,
                        include_options: true,
                        secret: Secret::new(secret.as_bytes().to_vec()).unwrap(),
                    })
                    .collect(),
            ),
        }
    }

    #[test]
    fn a_key_file_has_one_line() {
        let key = |s: &str| s.as_bytes().to_vec();
        for text in ["pass word", "pass word\n", "pass word\r\n"] {
            assert_eq!(
                key_of(text.as_bytes(), false),
                Ok(key("pass word")),
                "{text:?}"
            );
        }
        // Spaces may be part of a password.
        assert_eq!(key_of(b" x \n", false), Ok(key(" x ")));
        assert_eq!(key_of(b"", false), Err("it is empty"));
        assert_eq!(key_of(b"\n", false), Err("it is empty"));
        assert_eq!(key_of(b"a\nb\n", false), Err("it has more than one line"));
        assert_eq!(key_of(b"00fFa0\n", true), Ok(vec![0, 0xff, 0xa0]));
        for text in ["abc", "0g", "00 11", "+1"] {
            assert_eq!(
                key_of(text.as_bytes(), true),
                Err("it is not hexadecimal, two digits an octet"),
                "{text}"
            );
        }
        assert_eq!(key_of(b"", true), Err("it is empty"));
    }

    #[test]
    fn only_tcp_ao_keys_change_under_a_session() {
        let one = ao("A", &[(1, 1, "x")]);
        let two = ao("A", &[(2, 2, "y"), (1, 1, "x")]);
        for (old, new, what) in [
            (None, None, Change::None),
            (Some(md5("a")), Some(md5("a")), Change::None),
            (Some(md5("a")), Some(md5("b")), Change::Reset),
            (None, Some(md5("a")), Change::Reset),
            (Some(md5("a")), None, Change::Reset),
            (Some(md5("a")), Some(one.clone()), Change::Reset),
            (None, Some(one.clone()), Change::Reset),
            (Some(one.clone()), None, Change::Reset),
            (Some(one.clone()), Some(two.clone()), Change::Keys),
            (Some(two.clone()), Some(one.clone()), Change::Keys),
            // The order is which key to use.
            (
                Some(two.clone()),
                Some(ao("A", &[(1, 1, "x"), (2, 2, "y")])),
                Change::Keys,
            ),
            (
                Some(one.clone()),
                Some(ao("B", &[(1, 1, "x")])),
                Change::Keys,
            ),
            // None in common: the neighbor may have both.
            (
                Some(one.clone()),
                Some(ao("A", &[(2, 2, "y")])),
                Change::Keys,
            ),
            // The same identifier, another key.
            (
                Some(one.clone()),
                Some(ao("A", &[(1, 1, "z")])),
                Change::Reset,
            ),
            (Some(one), Some(ao("A", &[(1, 2, "x")])), Change::Reset),
        ] {
            assert_eq!(change(old.as_ref(), new.as_ref()), what, "{old:?} {new:?}");
        }
    }

    #[test]
    fn secrets_are_read_for_the_neighbors_that_name_them() {
        let dir = std::env::temp_dir().join(format!("bgpfcd-auth-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("key");
        fs::write(&file, "s3cret\n").unwrap();
        let config = |file: &Path| {
            bgpfc_config::parse_str(
                "t",
                &format!(
                    "router-id 192.0.2.1; local-as 65000;
                     policy A {{ term t {{ action accept; }} }}
                     neighbor 192.0.2.2 {{ remote-as 65001; import A; export A; \
                     password-file \"{}\"; }}
                     neighbor 192.0.2.3 {{ remote-as 65001; import A; export A; }}",
                    file.display()
                ),
            )
            .unwrap()
        };
        let auths = load(&config(&file)).unwrap();
        assert_eq!(
            auths,
            Auths::from([("192.0.2.2/32".parse().unwrap(), md5("s3cret"))])
        );
        assert!(!format!("{auths:?}").contains("s3cret"));
        let missing = dir.join("none");
        let e = load(&config(&missing)).unwrap_err();
        assert!(
            e.starts_with(&format!("cannot read the key in {}: ", missing.display())),
            "{e}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_kernel_without_the_option_is_named() {
        let peer = "192.0.2.2/32".parse().unwrap();
        let none = std::io::Error::from_raw_os_error(ENOPROTOOPT);
        assert_eq!(
            refused(peer, &md5("x"), &none),
            "neighbor 192.0.2.2: `password-file` needs a kernel with TCP MD5 (CONFIG_TCP_MD5SIG)"
        );
        assert_eq!(
            refused(peer, &ao("A", &[(1, 1, "x")]), &none),
            "neighbor 192.0.2.2: `tcp-ao` needs Linux 6.7 or later with CONFIG_TCP_AO"
        );
        assert!(
            refused("10.0.0.0/8".parse().unwrap(), &md5("x"), &none)
                .starts_with("dynamic-neighbors 10.0.0.0/8: `password-file`")
        );
    }
}
