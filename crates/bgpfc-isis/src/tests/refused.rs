//! What a router does with PDUs that nobody should send.

use bgpfc_crypto::Hash;

use super::net::{Net, SECOND, link, loopbacks};
use super::system;
use crate::auth::{Auth, Key, Refused};
use crate::pdu::{self, Lsp};
use crate::tlv::{self, Entry};
use crate::{Drop, Event, Kind, Level, Levels, LspId, NodeId, State};

/// Two routers on a link of two, and a third that says what it likes to the first.
fn two(auth: Auth) -> Net {
    let mut net = Net::new();
    net.lsp_auth = auth;
    net.add_router(1, "49.0001", Levels::TWO);
    net.add_router(2, "49.0001", Levels::TWO);
    net.connect(1, link(Kind::PointToPoint, &[(1, 1), (2, 1)]));
    net.run(5 * SECOND);
    net.check().unwrap();
    net.events.clear();
    net
}

/// An LSP with these TLVs.
fn lsp(auth: &Auth, id: LspId, (sequence, lifetime): (u32, u16), tlvs: &[u8]) -> Vec<u8> {
    let entry = Entry {
        id,
        lifetime: 0,
        sequence,
        checksum: 0,
    };
    let mut out = Lsp { entry, flags: 3 }.begin(Level::Two);
    auth.begin(&mut out);
    out.extend(tlvs);
    let kind = pdu::Kind::Lsp(Level::Two);
    kind.end(&mut out);
    auth.sign(kind, &mut out);
    pdu::put(&mut out, pdu::LIFETIME, &lifetime.to_be_bytes());
    pdu::sum(&mut out);
    out
}

fn of(router: usize, number: u8) -> LspId {
    LspId {
        node: NodeId::router(system(router)),
        number,
    }
}

fn dropped(net: &Net) -> Vec<Drop> {
    let all = net.events.iter().filter_map(|(r, e)| match e {
        Event::Dropped { why, .. } if *r == 1 => Some(*why),
        _ => None,
    });
    all.collect()
}

/// The number that router 1 has for `id`, and whether it is alive.
fn known(net: &Net, id: LspId) -> Option<(u32, bool)> {
    let mut all = net.routers[&1].database(net.now);
    let (_, h, _) = all.find(|(_, h, _)| h.entry.id == id)?;
    Some((h.entry.sequence, h.entry.lifetime != 0))
}

#[test]
fn what_others_say_in_our_name_is_put_right() {
    let mut net = two(Auth::None);
    let before = known(&net, of(1, 0)).unwrap().0;
    // Ours with a higher number: we go past it.
    net.send(2, 1, &lsp(&Auth::None, of(1, 0), (before + 50, 1000), &[]));
    net.run(8 * SECOND);
    assert_eq!(known(&net, of(1, 0)), Some((before + 51, true)));
    net.check().unwrap();
    // One that we never said: it is purged.
    net.send(2, 1, &lsp(&Auth::None, of(1, 9), (3, 1000), &[]));
    net.run(5 * SECOND);
    assert_eq!(known(&net, of(1, 9)), Some((3, false)));
    // Somebody purges ours: we say it again, and the log says who.
    let by = [&[tlv::PURGED_BY, 7, 1], &system(6).0[..]].concat();
    net.send(2, 1, &lsp(&Auth::None, of(1, 0), (before + 60, 0), &by));
    net.run(8 * SECOND);
    assert_eq!(known(&net, of(1, 0)), Some((before + 61, true)));
    net.check().unwrap();
    let who = net
        .events
        .iter()
        .any(|(r, e)| *r == 1 && matches!(e, Event::Purged { by: Some(s), .. } if *s == system(6)));
    assert!(who, "{:?}", net.events);
    // §7.3.16.1: the last number there is. It is silent until all have forgotten.
    net.send(2, 1, &lsp(&Auth::None, of(1, 0), (u32::MAX, 1000), &[]));
    net.run(5 * SECOND);
    assert_eq!(net.cost(2, loopbacks(1)[0]), None);
    net.run(1300 * SECOND);
    net.check().unwrap();
    assert!(known(&net, of(1, 0)).unwrap().0 < 5);
}

/// Another system with our ID answers each LSP of ours with one of its own, and we it: once a
/// second and no faster, and past the highest number that came.
#[test]
fn whoever_speaks_in_our_name_is_answered_once_a_second() {
    let mut net = two(Auth::None);
    let before = known(&net, of(1, 0)).unwrap().0;
    let say = |net: &mut Net, n| {
        net.send(2, 1, &lsp(&Auth::None, of(1, 0), (before + n, 1000), &[]));
        net.run(SECOND / 10);
        known(net, of(1, 0)).unwrap().0 - before
    };
    assert_eq!(say(&mut net, 50), 51);
    assert_eq!(say(&mut net, 80), 51);
    assert_eq!(say(&mut net, 70), 51);
    net.run(SECOND);
    assert_eq!(known(&net, of(1, 0)), Some((before + 81, true)));
    net.run(8 * SECOND);
    net.check().unwrap();
}

/// RFC 5304 §2.1: LSPs of ours from before a start with another password.
#[test]
fn what_we_said_under_another_password_is_gone_past() {
    let key = |secret: &str| {
        Auth::Keys(vec![Key {
            id: 4,
            hash: Hash::Sha1,
            secret: secret.as_bytes().to_vec(),
        }])
    };
    let mut net = two(key("new"));
    let before = known(&net, of(1, 0)).unwrap().0;
    let old =
        |number: u8, sequence, lifetime| lsp(&key("old"), of(1, number), (sequence, lifetime), &[]);
    // Not a purge, nor what we never said, nor what would take most of the numbers.
    net.send(2, 1, &old(0, before + 70, 0));
    net.send(2, 1, &old(9, before + 70, 1000));
    net.send(2, 1, &old(0, u32::MAX - 1, 1000));
    net.run(8 * SECOND);
    assert_eq!(known(&net, of(1, 0)), Some((before, true)));
    assert_eq!(known(&net, of(1, 9)), None);
    net.send(2, 1, &old(0, before + 50, 1000));
    net.run(8 * SECOND);
    assert_eq!(known(&net, of(1, 0)), Some((before + 51, true)));
    assert_eq!(dropped(&net), [Drop::Auth(Refused::Digest); 4]);
    net.check().unwrap();
}

#[test]
fn two_lsps_of_one_number_are_both_forgotten() {
    // §7.3.16.2.
    let mut net = two(Auth::None);
    let tlvs = |name: &str| {
        let mut out = Vec::new();
        tlv::push(&mut out, tlv::HOSTNAME, name.as_bytes());
        out
    };
    net.send(2, 1, &lsp(&Auth::None, of(7, 0), (5, 1000), &tlvs("one")));
    net.run(SECOND);
    assert_eq!(known(&net, of(7, 0)), Some((5, true)));
    net.send(2, 1, &lsp(&Auth::None, of(7, 0), (5, 1000), &tlvs("two")));
    net.run(SECOND);
    assert_eq!(known(&net, of(7, 0)), Some((5, false)));
    // A purge that nobody has the LSP of is not kept (§7.3.16.4 a)).
    net.send(2, 1, &lsp(&Auth::None, of(8, 0), (5, 0), &[]));
    net.run(SECOND);
    assert_eq!(known(&net, of(8, 0)), None);
}

#[test]
fn what_is_not_right_is_dropped() {
    let mut net = two(Auth::None);
    let good = lsp(&Auth::None, of(7, 0), (5, 1000), &[tlv::AREAS, 2, 1, 0x49]);
    let mut cases: Vec<(Vec<u8>, Drop)> = Vec::new();
    let mut with = |at: usize, octet: u8, why| {
        let mut bad = good.clone();
        bad[at] = octet;
        cases.push((bad, why));
    };
    with(0, 0x82, Drop::Malformed);
    with(1, 26, Drop::Malformed);
    with(2, 2, Drop::Malformed);
    with(3, 8, Drop::IdLength);
    with(4, 19, Drop::Malformed);
    with(5, 2, Drop::Malformed);
    with(7, 4, Drop::Areas);
    with(9, 255, Drop::Malformed);
    with(28, 200, Drop::Malformed);
    with(29, 77, Drop::Checksum);
    cases.push((good[..20].to_vec(), Drop::Malformed));
    let alive = lsp(&Auth::None, of(7, 0), (5, 1000), &[tlv::PURGED_BY, 1, 0]);
    cases.push((alive, Drop::Purge));
    let count = cases.len();
    let whys: Vec<Drop> = cases.iter().map(|(_, why)| *why).collect();
    for (packet, _) in cases {
        net.send(2, 1, &packet);
    }
    net.run(SECOND);
    assert_eq!(dropped(&net), whys);
    assert_eq!((count, known(&net, of(7, 0))), (12, None));
    // The good one, with what a link put behind it, and the reserved bits set.
    let mut padded = [&good[..], &[0; 30]].concat();
    padded[4] |= 0xe0;
    net.send(2, 1, &padded);
    net.run(SECOND);
    assert_eq!(known(&net, of(7, 0)), Some((5, true)));
    net.check().unwrap();
    assert_eq!(net.state(1, 1, 2), Some(State::Up));
}

#[test]
fn a_purge_has_to_be_signed_and_empty() {
    let key = |secret: &str| {
        Auth::Keys(vec![Key {
            id: 4,
            hash: Hash::Sha1,
            secret: secret.as_bytes().to_vec(),
        }])
    };
    let mut net = two(key("right"));
    let sequence = known(&net, of(2, 0)).unwrap().0;
    let purge = |auth: &Auth, tlvs: &[u8]| lsp(auth, of(2, 0), (sequence, 0), tlvs);
    net.send(2, 1, &purge(&Auth::None, &[]));
    net.send(2, 1, &purge(&key("wrong"), &[]));
    // RFC 5304 §2: what a neighbor signed, with its time set to nothing, says too much.
    net.send(
        2,
        1,
        &purge(&key("right"), &[tlv::PROTOCOLS, 1, tlv::NLPID_V4]),
    );
    net.run(SECOND);
    let auth = |why| Drop::Auth(why);
    let whys = [auth(Refused::Type), auth(Refused::Digest), Drop::Purge];
    assert_eq!(dropped(&net), whys);
    assert_eq!(known(&net, of(2, 0)), Some((sequence, true)));
    net.send(2, 1, &purge(&key("right"), &[]));
    net.run(SECOND / 100);
    assert_eq!(known(&net, of(2, 0)), Some((sequence, false)));
    // RFC 6232 §3: with who it came from, as it does not say who made it.
    let who = [&[2], &system(1).0[..], &system(2).0[..]].concat();
    let says_who = |net: &Net| {
        let mut all = net.routers[&1].database(net.now);
        let (_, _, tlvs) = all.find(|(_, h, _)| h.entry.id == of(2, 0)).unwrap();
        tlvs.of(tlv::PURGED_BY).any(|w| w == who)
    };
    assert!(says_who(&net));
    // The one whose it was says it again.
    net.run(5 * SECOND);
    assert_eq!(known(&net, of(2, 0)), Some((sequence + 1, true)));
    net.check().unwrap();
}
