//! Replays the committed seeds of the `update` fuzz target (issue #77):
//! UPDATEs of real speakers, hand-built malformed ones, and every input
//! that once broke the decoder. Each must hold the fuzz target's
//! properties, and meet the reaction its file name starts with
//! (`fuzz/seeds/README.md`).
//!
//! Not under Miri, which refuses to read files.
#![cfg(not(miri))]

use std::path::Path;

use bgpfc_wire::types::AddressFamily;
use bgpfc_wire::update::{AddPathFamilies, DecodeContext, PeerKind, UpdateMessage};

#[path = "../../../fuzz/checks/update.rs"]
mod checks;

/// What RFC 7606 §2 makes of `body` on an external session with four-octet
/// AS numbers and signed paths, and no ADD-PATH, or with it for IPv4 and IPv6 unicast.
fn reaction(body: &[u8], add_path: bool) -> &'static str {
    let families = [AddressFamily::IPV4_UNICAST, AddressFamily::IPV6_UNICAST];
    let ctx = DecodeContext {
        local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
        signed_paths: bgpfc_wire::bgpsec::SignedFamilies {
            ipv4: true,
            ipv6: true,
        },
        confederation: bgpfc_wire::update::Confederation::Outside,
        next_hops: bgpfc_wire::update::NextHops::Global,
        four_octet_as: true,
        peer: PeerKind::External,
        allow_as_set: false,
        extended_next_hop: false,
        add_path: AddPathFamilies::of(if add_path { &families } else { &[] }),
    };
    // The strongest first (RFC 7606 §3 h).
    match UpdateMessage::decode(body, &ctx) {
        Err(_) => "reset",
        Ok(d) if !d.disabled.is_empty() => "disable",
        Ok(d) if d.treated_as_withdraw.is_some() => "withdraw",
        Ok(d) if !d.discarded.is_empty() => "discard",
        Ok(d) if d.message.nlri_discarded() > 0 => "skip",
        Ok(_) => "ok",
    }
}

#[test]
fn every_update_seed_meets_its_reaction() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/update");
    let mut wrong = Vec::new();
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let body = std::fs::read(&path).unwrap();
        checks::check(&body);
        let got = reaction(&body, name.contains("add-path"));
        if !name.starts_with(&format!("{got}-")) {
            wrong.push(format!("{name}: {got}"));
        }
        count += 1;
    }
    assert!(count > 0, "no seeds");
    assert!(wrong.is_empty(), "{wrong:#?}");
}
