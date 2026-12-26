//! How sessions are signed: `password-file` and `tcp-ao` of a neighbor, and
//! the `tcp-ao NAME { ... }` key chains. The secrets are in files of their
//! own, which bgpfcd reads: nothing here has one to show.
//!
//! Implements: RFC 2385 (one key per neighbor); RFC 5925 §3.1 (what a master
//! key tuple has) and §2.2 (TCP MD5 and TCP-AO exclude each other); RFC 5926
//! §2.1 (the algorithms).

use std::path::PathBuf;

use super::{Lowerer, NeighborBuilder, Once};
use crate::ast::{AoAlgorithm, AoChain, AoKey, Authentication};
use crate::parser::Statement;

impl Lowerer {
    pub(super) fn path(&mut self, t: &Statement) -> Option<PathBuf> {
        let a = self.arg(t)?;
        if a.value.is_empty() {
            self.err(a.pos, format!("`{}` needs the path of a file", t.keyword));
            return None;
        }
        Some(PathBuf::from(&a.value))
    }

    /// `tcp-ao NAME { key ID { ... } ... }`.
    pub(super) fn ao_chain(&mut self, s: &Statement) -> Option<AoChain> {
        let block = self.block(s, 1)?;
        let name = s.args[0].value.clone();
        let mut keys: Vec<AoKey> = Vec::new();
        for t in block {
            if t.keyword != "key" {
                self.unknown(t, "`tcp-ao`");
                continue;
            }
            let Some(key) = self.ao_key(t) else { continue };
            // RFC 5925 §3.1: "The IDs of MKTs MUST NOT overlap where their
            // TCP connection identifiers overlap", each kind by itself.
            for (what, id, twice) in [
                (
                    "send-id",
                    key.send_id,
                    keys.iter().any(|k| k.send_id == key.send_id),
                ),
                (
                    "recv-id",
                    key.recv_id,
                    keys.iter().any(|k| k.recv_id == key.recv_id),
                ),
            ] {
                if twice {
                    self.err(
                        t.pos,
                        format!("two keys of tcp-ao `{name}` have {what} {id} (RFC 5925 §3.1)"),
                    );
                }
            }
            keys.push(key);
        }
        if keys.is_empty() && self.errors.is_empty() {
            self.err(s.pos, format!("tcp-ao `{name}` has no `key`"));
        }
        Some(AoChain {
            pos: s.pos,
            name,
            keys,
        })
    }

    /// `key ID { ... }`: ID is both identifiers unless `send-id` or
    /// `recv-id` says otherwise.
    fn ao_key(&mut self, s: &Statement) -> Option<AoKey> {
        let block = self.block(s, 1)?;
        let id = self.parse::<u8>(&s.args[0], "a key ID (0-255)");
        let mut send_id = Once::new("send-id");
        let mut recv_id = Once::new("recv-id");
        let mut algorithm = Once::new("algorithm");
        let mut include_options = Once::new("include-tcp-options");
        let mut secret_file = Once::new("secret-file");
        let mut hex = Once::new("secret-format");
        for t in block {
            match t.keyword.as_str() {
                "send-id" => {
                    let v = self.parse_arg::<u8>(t, "a key ID (0-255)");
                    send_id.set(self, t.pos, v);
                }
                "recv-id" => {
                    let v = self.parse_arg::<u8>(t, "a key ID (0-255)");
                    recv_id.set(self, t.pos, v);
                }
                "algorithm" => {
                    let v = self.ao_algorithm(t);
                    algorithm.set(self, t.pos, v);
                }
                "include-tcp-options" => {
                    let v = self.yes_no(t);
                    include_options.set(self, t.pos, v);
                }
                "secret-file" => {
                    let v = self.path(t);
                    secret_file.set(self, t.pos, v);
                }
                "secret-format" => {
                    let v = self.secret_format(t);
                    hex.set(self, t.pos, v);
                }
                _ => self.unknown(t, "`key`"),
            }
        }
        if !secret_file.seen {
            self.err(s.pos, "`key` needs a `secret-file`");
        }
        let id = id?;
        Some(AoKey {
            secret: None,
            send_id: send_id.value.unwrap_or(id),
            recv_id: recv_id.value.unwrap_or(id),
            algorithm: algorithm.value.unwrap_or_default(),
            include_options: include_options.value.unwrap_or(true),
            secret_file: secret_file.value?,
            hex: hex.value.unwrap_or(false),
        })
    }

    /// Whether the secret is in hexadecimal.
    pub(super) fn secret_format(&mut self, t: &Statement) -> Option<bool> {
        let a = self.arg(t)?;
        match a.value.as_str() {
            "text" => Some(false),
            "hex" => Some(true),
            _ => {
                self.err(a.pos, format!("`{}` is not `text` or `hex`", a.value));
                None
            }
        }
    }

    fn ao_algorithm(&mut self, t: &Statement) -> Option<AoAlgorithm> {
        let a = self.arg(t)?;
        match a.value.as_str() {
            "sha1" => Some(AoAlgorithm::HmacSha1),
            "aes128" => Some(AoAlgorithm::Aes128Cmac),
            _ => {
                self.err(a.pos, format!("`{}` is not `sha1` or `aes128`", a.value));
                None
            }
        }
    }
}

impl NeighborBuilder {
    /// `password-file PATH` or `tcp-ao NAME`, of which a neighbor has one.
    pub(super) fn authentication(&mut self, l: &mut Lowerer, t: &Statement) {
        let v = if t.keyword == "password-file" {
            l.path(t).map(|file| Authentication::Md5 { file })
        } else {
            l.arg(t).map(|a| Authentication::Ao {
                chain: a.value.clone(),
            })
        };
        let (this, other) = if t.keyword == "password-file" {
            (&mut self.password_at, &self.tcp_ao_at)
        } else {
            (&mut self.tcp_ao_at, &self.password_at)
        };
        if this.is_some() {
            l.err(t.pos, format!("`{}` is given more than once", t.keyword));
        } else if other.is_some() {
            l.err(
                t.pos,
                "`password-file` and `tcp-ao` exclude each other (RFC 5925 §2.2)",
            );
        }
        *this = this.or(Some(t.pos));
        self.authentication = self.authentication.take().or(v);
    }
}
