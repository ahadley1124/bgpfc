//! Checking and making the signatures of paths.
//!
//! The peer threads do both, each for its own neighbor, so that the RIB thread waits for no
//! signature: a peer thread checks a path before it hands the route on, and signs one that the
//! RIB thread made on its way out. The keys to check with come from the RPKI cache with the VRPs
//! and are here for all threads. When they change, the RIB thread finds the routes that they may
//! say something else of, and one more thread checks those again.
//!
//! Implements: RFC 8205 §4.2, §5 and §5.2; the keys are those of RFC 8210 §5.10.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, Sender, SyncSender, channel};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Instant;

use bgpfc_config::Config;
use bgpfc_crypto::p256::SigningKey;
use bgpfc_fsm::Session;
use bgpfc_rib::bgpsec::SignedRoute;
use bgpfc_rib::{Rib, Sink};
use bgpfc_rpki::{RouterKeys, Ski, ValidationSource, signed};
use bgpfc_wire::attribute::{PathAttribute, code};
use bgpfc_wire::bgpsec::{Signed, Verdict};
use bgpfc_wire::error::{DecodeError, UpdateSubcode};
use bgpfc_wire::header::{HEADER_LEN, MessageType, frame};
use bgpfc_wire::prefix::Prefix;
use bgpfc_wire::types::{AddressFamily, Asn, PathId};
use bgpfc_wire::update::{
    AddPathFamilies, DecodeContext, DecodedUpdate, EncodeContext, PeerKind, UpdateMessage,
};

use crate::auth::{cannot_read, read_secret};
use crate::messages::RibMsg;

/// As many routes are checked before the RIB hears of them: some 20 ms of work.
const AT_ONCE: usize = 32;

/// The keys of routers, and how many times they have changed.
#[derive(Clone, Default)]
struct Ring {
    number: u64,
    /// `None` until a cache has said which there are.
    keys: Option<Arc<RouterKeys>>,
}

/// What there is to sign and to check with.
#[derive(Default)]
pub(crate) struct Signing {
    /// The key of the `bgpsec` block.
    key: RwLock<Option<Arc<SigningKey>>>,
    ring: RwLock<Ring>,
}

impl Signing {
    /// With the key of `config`.
    ///
    /// # Errors
    /// What is wrong with its file.
    pub(crate) fn load(config: &Config) -> Result<Arc<Signing>, String> {
        let key = read_key(config)?;
        said(key.as_ref());
        Ok(Arc::new(Signing {
            key: RwLock::new(key),
            ring: RwLock::default(),
        }))
    }

    /// Sign with `key` from now on. Whether it is another.
    pub(crate) fn sign_with(&self, key: Option<Arc<SigningKey>>) -> bool {
        let Ok(mut now) = self.key.write() else {
            return false;
        };
        let name = |k: &Option<Arc<SigningKey>>| k.as_ref().map(|k| k.public().identifier());
        let other = name(&now) != name(&key);
        if other {
            said(key.as_ref());
        }
        *now = key;
        other
    }

    fn ring(&self) -> Ring {
        self.ring.read().map_or_default(|r| r.clone())
    }

    /// What came of checking a path to `to` that `us` was sent, and with which keys.
    fn check(
        &self,
        path: &bgpfc_wire::bgpsec::SecurePath,
        us: Asn,
        to: (AddressFamily, Prefix),
    ) -> (Verdict, u64) {
        let ring = self.ring();
        let verdict = (ring.keys).map_or(Verdict::Unverified, |k| signed::verify(path, &k, us, to));
        (verdict, ring.number)
    }

    /// See to the signed path of `update`, if it has one, that came over `session`, on which we
    /// are the AS `us`; `transparent` if the neighbor is a route server.
    pub(crate) fn received(
        &self,
        update: &mut DecodedUpdate,
        session: &Session,
        us: Asn,
        transparent: bool,
    ) {
        if update.treated_as_withdraw.is_some() {
            return;
        }
        let to = (update.message.mp_reach.as_ref())
            .and_then(|m| Some((m.family, m.nlri.first().copied()?)));
        let external = session.peer == PeerKind::External;
        let mut wrong = None;
        update.message.attributes.retain_mut(|a| {
            let (PathAttribute::BgpsecPath(s), Some(to)) = (a, to) else {
                return true;
            };
            let from = external.then_some(session.peer_as);
            if s.path.check(from, transparent).is_err() {
                let mut path = Vec::new();
                s.path.encode(&mut path);
                wrong = Some(DecodeError::update(UpdateSubcode::MalformedAsPath, path));
                return true;
            }
            if s.path.known().is_none() {
                // §5.2: "treat the UPDATE message as if it were received as an unsigned BGP
                // UPDATE message".
                return false;
            }
            // §5.1: "BGPsec validation need only be performed at the eBGP edge."
            if external {
                (s.verdict, s.keys) = self.check(&s.path, us, to);
            }
            true
        });
        // §5.2: "treat-as-withdraw".
        update.treated_as_withdraw = wrong;
    }

    /// `message`, framed, with the signature that is still to be made, if there is one: for the
    /// neighbor of `session`, on which it goes.
    pub(crate) fn sign(&self, message: &[u8], session: &Session) -> Option<Vec<u8>> {
        let body = message.get(HEADER_LEN..)?;
        let update = message.get(HEADER_LEN - 1) == Some(&(MessageType::Update as u8));
        if !update || !UpdateMessage::has_attribute(body, code::BGPSEC_PATH) {
            return None;
        }
        // As it was written, it is read.
        let add_path = AddPathFamilies::of(&session.add_path_send);
        let ctx = DecodeContext {
            local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
            four_octet_as: session.four_octet_as,
            peer: session.peer,
            confederation: bgpfc_wire::update::Confederation::Outside,
            allow_as_set: true,
            extended_next_hop: true,
            next_hops: bgpfc_wire::update::NextHops::LinkLocal,
            add_path,
            signed_paths: session.signed_send,
        };
        let mut update = UpdateMessage::decode(body, &ctx).ok()?.message;
        let reach = update.mp_reach.as_ref()?;
        let to = (reach.family, *reach.nlri.first()?);
        let key = self.key.read().ok()?.clone()?;
        let mut made = false;
        for a in &mut update.attributes {
            if let PathAttribute::BgpsecPath(Signed { path, .. }) = a {
                made = signed::sign(Arc::make_mut(path), &key, session.peer_as, to);
            }
        }
        let ctx = EncodeContext {
            four_octet_as: session.four_octet_as,
            extended_next_hop: true,
            add_path,
        };
        let body = made.then(|| update.encode(&ctx))?.ok()?;
        frame(MessageType::Update, &body).ok()
    }
}

/// The key that `config` names, if it does.
///
/// # Errors
/// What is wrong with its file.
pub(crate) fn read_key(config: &Config) -> Result<Option<Arc<SigningKey>>, String> {
    let Some(path) = &config.signing_key else {
        return Ok(None);
    };
    let text = String::from_utf8(read_secret(path)?).ok();
    let key = text.and_then(|text| SigningKey::from_pem(&text));
    let none = "it has no private key of the curve P-256 in PEM (RFC 8608)";
    let key = key.ok_or_else(|| cannot_read(path, &none))?;
    Ok(Some(Arc::new(key)))
}

/// The name of the key is what its certificate has to say (RFC 8209 §3.1.3.3).
fn said(key: Option<&Arc<SigningKey>>) {
    if let Some(key) = key {
        let ski = hex(&key.public().identifier());
        bgpfc_log::info!("bgpsec: signing", ski = ski);
    }
}

/// `name` as people write it.
pub(crate) fn hex(name: &Ski) -> String {
    let mut out = String::new();
    for b in name {
        // invariant: a string takes what is written.
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Routes whose path was checked again, and the number of the keys it was checked with.
#[derive(Debug)]
pub(crate) struct Checked {
    number: u64,
    routes: Vec<(SignedRoute, Verdict)>,
}

/// Has the paths of routes checked again. The RIB thread has it.
pub(crate) struct Checker {
    signing: Arc<Signing>,
    jobs: Sender<Vec<SignedRoute>>,
}

impl std::fmt::Debug for Checker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Checker")
    }
}

impl Checker {
    /// Start its thread, for the AS `us`. The queue to it has no bound but the routes there are.
    pub(crate) fn start(signing: Arc<Signing>, us: Asn, rib: SyncSender<RibMsg>) -> Checker {
        let (jobs, rx) = channel();
        let own = Arc::clone(&signing);
        let thread = thread::Builder::new().name("bgpsec".to_owned());
        thread
            .spawn(move || check(&own, us, &rx, &rib))
            .expect("spawning the bgpsec thread");
        Checker { signing, jobs }
    }

    /// The keys are those of `source` from now on: have the routes checked again that signatures
    /// with a key that came or went are in the path of (RFC 8205 §5).
    pub(crate) fn follow(&self, source: &dyn ValidationSource, rib: &Rib) {
        let new = source.router_keys();
        let old = {
            let Ok(mut ring) = self.signing.ring.write() else {
                return;
            };
            if ring.keys == new {
                return;
            }
            ring.number += 1;
            std::mem::replace(&mut ring.keys, new.clone())
        };
        let changed: Option<HashSet<(Asn, Ski)>> = old.zip(new.clone()).map(|(old, new)| {
            let of = |a: &RouterKeys, b: &RouterKeys| {
                let gone = a.iter().filter(|k| !b.contains(k));
                gone.map(|k| (k.asn, k.ski)).collect::<Vec<_>>()
            };
            of(&old, &new).into_iter().chain(of(&new, &old)).collect()
        });
        // Without keys before or now, every path.
        let routes = rib.signed_with(&|asn, ski| {
            (changed.as_ref()).is_none_or(|changed| changed.contains(&(asn, *ski)))
        });
        bgpfc_log::info!(
            "bgpsec: router keys changed",
            keys = new.map_or(0, |n| n.len()),
            routes = routes.len()
        );
        let _ = self.jobs.send(routes);
    }

    /// The RIB has taken `update` of `peer`: have its path checked again if the keys have changed
    /// since it was.
    pub(crate) fn taken(&self, rib: &Rib, peer: IpAddr, update: &DecodedUpdate) {
        let m = &update.message;
        let external = rib.peer(peer).is_some_and(|p| p.kind == PeerKind::External);
        let signed = m.attributes.iter().find_map(|a| match a {
            PathAttribute::BgpsecPath(s) if external => Some(s),
            _ => None,
        });
        let (Some(signed), Some(reach)) = (signed, &m.mp_reach) else {
            return;
        };
        if signed.keys == self.signing.ring().number {
            return;
        }
        let Some(prefix) = reach.nlri.first() else {
            return;
        };
        let _ = self.jobs.send(vec![SignedRoute {
            peer,
            family: reach.family,
            prefix: *prefix,
            id: m.mp_reach_ids().first().copied().unwrap_or(PathId(0)),
            path: Arc::clone(&signed.path),
        }]);
    }

    /// Give the RIB what came of checking routes again; if the keys have changed since, have them
    /// checked once more.
    pub(crate) fn checked(&self, rib: &mut Rib, done: Checked, now: Instant, out: &mut impl Sink) {
        if done.number != self.signing.ring().number {
            let again = done.routes.into_iter().map(|(route, _)| route).collect();
            let _ = self.jobs.send(again);
            return;
        }
        let checked = done.routes.len();
        let changed = rib.verified(done.routes, now, out);
        bgpfc_log::debug!("bgpsec: checked again", routes = checked, changed = changed);
    }
}

/// Check the routes of each job, and tell the RIB, until it is gone.
fn check(signing: &Signing, us: Asn, jobs: &Receiver<Vec<SignedRoute>>, rib: &SyncSender<RibMsg>) {
    while let Ok(mut job) = jobs.recv() {
        while !job.is_empty() {
            let rest = job.split_off(job.len().min(AT_ONCE));
            let ring = signing.ring();
            let verdict = |r: &SignedRoute| {
                (ring.keys.as_ref()).map_or(Verdict::Unverified, |keys| {
                    signed::verify(&r.path, keys, us, (r.family, r.prefix))
                })
            };
            let routes = std::mem::replace(&mut job, rest);
            let routes = routes.into_iter().map(|r| {
                let v = verdict(&r);
                (r, v)
            });
            let done = Checked {
                number: ring.number,
                routes: routes.collect(),
            };
            if rib.send(RibMsg::Checked(done)).is_err() {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::mpsc::sync_channel;

    use bgpfc_rpki::{RouterKey, ValidationData};
    use bgpfc_wire::as_path::AsPath;
    use bgpfc_wire::attribute::Origin;
    use bgpfc_wire::bgpsec::{SecurePath, SignedFamilies};
    use bgpfc_wire::mp::{MpReach, NextHop};
    use bgpfc_wire::types::{HoldTime, RouterId};
    use bgpfc_wire::update::{Confederation, NextHops};

    use super::*;

    const BOTH: SignedFamilies = SignedFamilies {
        ipv4: true,
        ipv6: true,
    };

    fn key(n: u8) -> SigningKey {
        SigningKey::new([n; 32]).unwrap()
    }

    /// The keys of the ASes, by their number.
    fn source(ases: &[u8]) -> ValidationData {
        let mut keys = RouterKeys::default();
        for n in ases {
            let public = key(*n).public().to_owned();
            keys.insert(RouterKey {
                asn: Asn(u32::from(*n)),
                ski: public.identifier(),
                spki: public.spki().into(),
            });
        }
        ValidationData {
            keys: Arc::new(keys),
            ..ValidationData::default()
        }
    }

    fn signing(own: Option<u8>, ases: &[u8]) -> Signing {
        Signing {
            key: RwLock::new(own.map(|n| Arc::new(key(n)))),
            ring: RwLock::new(Ring {
                number: 1,
                keys: source(ases).router_keys(),
            }),
        }
    }

    fn session(peer_as: u32) -> Session {
        let mut fsm = bgpfc_fsm::Config::new(Asn(100), RouterId::new(1).unwrap(), Asn(peer_as));
        fsm.capabilities = vec![bgpfc_wire::capability::Capability::Multiprotocol(
            AddressFamily::IPV4_UNICAST,
        )];
        let open = bgpfc_wire::open::OpenMessage::new(
            Asn(peer_as),
            HoldTime::new(90).unwrap(),
            RouterId::new(2).unwrap(),
            fsm.capabilities.clone(),
        );
        let mut fsm = bgpfc_fsm::Fsm::new(fsm);
        let now = Instant::now();
        fsm.handle(bgpfc_fsm::Event::ManualStart, now);
        fsm.handle(bgpfc_fsm::Event::TcpCrAcked, now);
        fsm.handle(bgpfc_fsm::Event::BgpOpen(open), now);
        let mut session = fsm.session().cloned().unwrap();
        (session.signed_receive, session.signed_send) = (BOTH, BOTH);
        session
    }

    /// The message that announces a route with `path`, framed.
    fn message(path: SecurePath) -> Vec<u8> {
        let m = UpdateMessage {
            mp_reach: Some(MpReach {
                family: AddressFamily::IPV4_UNICAST,
                next_hop: NextHop::Ipv4("192.0.2.1".parse().unwrap()),
                nlri: vec!["198.51.100.0/24".parse().unwrap()],
                objects: bgpfc_wire::nlri::Objects::default(),
            }),
            attributes: vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath::empty()),
                PathAttribute::BgpsecPath(path.into()),
            ],
            ..UpdateMessage::default()
        };
        let ctx = EncodeContext {
            four_octet_as: true,
            extended_next_hop: false,
            add_path: AddPathFamilies::NONE,
        };
        frame(MessageType::Update, &m.encode(&ctx).unwrap()).unwrap()
    }

    fn read(message: &[u8]) -> DecodedUpdate {
        let ctx = DecodeContext {
            local_pref: bgpfc_wire::update::ExternalLocalPref::Discarded,
            four_octet_as: true,
            peer: PeerKind::External,
            confederation: Confederation::Outside,
            allow_as_set: false,
            extended_next_hop: false,
            next_hops: NextHops::Global,
            add_path: AddPathFamilies::NONE,
            signed_paths: BOTH,
        };
        UpdateMessage::decode(&message[HEADER_LEN..], &ctx).unwrap()
    }

    fn path_of(update: &DecodedUpdate) -> Option<&Signed> {
        update.message.attributes.iter().find_map(|a| match a {
            PathAttribute::BgpsecPath(s) => Some(s),
            _ => None,
        })
    }

    /// AS 1 announces a route to AS 2, and that on to AS 3.
    #[test]
    fn a_route_is_signed_on_its_way_and_checked_on_arrival() {
        let (one, two, three) = (
            signing(Some(1), &[]),
            signing(Some(2), &[1, 2]),
            signing(None, &[1, 2]),
        );
        let unsigned = message(SecurePath::default().passed_on(Asn(1), 1));
        let sent = one.sign(&unsigned, &session(2)).unwrap();
        // There is nothing left to sign.
        assert_eq!(one.sign(&sent, &session(2)), None);
        let mut update = read(&sent);
        two.received(&mut update, &session(1), Asn(2), false);
        let signed = path_of(&update).unwrap();
        assert_eq!((signed.verdict, signed.keys), (Verdict::Valid, 1));
        let on = message(signed.path.passed_on(Asn(2), 2));
        let sent = two.sign(&on, &session(3)).unwrap();
        let mut update = read(&sent);
        three.received(&mut update, &session(2), Asn(3), false);
        assert_eq!(path_of(&update).unwrap().verdict, Verdict::Valid);
        assert_eq!(update.message.as_path().unwrap().to_string(), "2 2 1");
        // It was for AS 3, and nobody else.
        let mut update = read(&sent);
        three.received(&mut update, &session(2), Asn(4), false);
        assert_eq!(path_of(&update).unwrap().verdict, Verdict::NotValid);
        // Without any keys nothing is known of it.
        let none = Signing::default();
        let mut update = read(&sent);
        none.received(&mut update, &session(2), Asn(3), false);
        assert_eq!(path_of(&update).unwrap().verdict, Verdict::Unverified);
        // §5.2, check 2: from AS 2, and not from AS 5.
        let mut update = read(&sent);
        three.received(&mut update, &session(5), Asn(3), false);
        assert!(update.treated_as_withdraw.is_some());
    }

    /// RFC 8205 §7.2.
    #[test]
    fn only_a_route_server_may_leave_itself_out_of_the_count() {
        let (two, three) = (signing(Some(2), &[]), signing(None, &[2]));
        let unsigned = message(SecurePath::default().passed_on(Asn(2), 0));
        let sent = two.sign(&unsigned, &session(3)).unwrap();
        let mut update = read(&sent);
        three.received(&mut update, &session(2), Asn(3), false);
        assert!(update.treated_as_withdraw.is_some());
        let mut update = read(&sent);
        three.received(&mut update, &session(2), Asn(3), true);
        assert!(update.treated_as_withdraw.is_none());
        assert_eq!(path_of(&update).unwrap().verdict, Verdict::Valid);
    }

    /// §5.2: signatures of an algorithm that we do not know are as none.
    #[test]
    fn an_unknown_algorithm_leaves_an_unsigned_path() {
        let two = signing(None, &[1]);
        let mut path = SecurePath::default().passed_on(Asn(1), 1);
        path.blocks[0].suite = 9;
        path.blocks[0].signatures[0].octets = vec![1; 8].into();
        let mut update = read(&message(path));
        two.received(&mut update, &session(1), Asn(2), false);
        assert!(path_of(&update).is_none() && update.treated_as_withdraw.is_none());
        assert_eq!(update.message.as_path().unwrap().to_string(), "1");
    }

    /// A route of AS 1 that came before its key did, and when that goes.
    #[test]
    fn routes_are_checked_again_when_the_keys_change() {
        let (rib_tx, rib_rx) = sync_channel(8);
        let shared = Arc::new(Signing::default());
        let checker = Checker::start(Arc::clone(&shared), Asn(100), rib_tx);
        let mut rib = Rib::new(Asn(100));
        let peer: IpAddr = "192.0.2.1".parse().unwrap();
        let mut out: Vec<bgpfc_rib::Output> = Vec::new();
        let local = "192.0.2.2".parse().unwrap();
        let info = crate::rib::peer_info(peer, local, &session(1), std::time::Duration::ZERO);
        rib.peer_up(info, Instant::now(), &mut out);
        let one = signing(Some(1), &[]);
        let sent = message(SecurePath::default().passed_on(Asn(1), 1));
        let mut update = read(&one.sign(&sent, &session(100)).unwrap());
        shared.received(&mut update, &session(1), Asn(100), false);
        rib.update(peer, &update, Instant::now(), &mut out);
        checker.taken(&rib, peer, &update);
        assert!(rib_rx.try_recv().is_err());
        let verdict = |rib: &Rib| {
            let to = (
                AddressFamily::IPV4_UNICAST,
                "198.51.100.0/24".parse().unwrap(),
            );
            rib.routes(to.0, to.1)[0].attrs.signed().unwrap().verdict
        };
        assert_eq!(verdict(&rib), Verdict::Unverified);
        let mut follow = |rib: &mut Rib, ases: &[u8]| {
            checker.follow(&source(ases), rib);
            let Ok(RibMsg::Checked(done)) = rib_rx.recv() else {
                panic!("nothing was checked")
            };
            checker.checked(rib, done, Instant::now(), &mut out);
            verdict(rib)
        };
        assert_eq!(follow(&mut rib, &[1]), Verdict::Valid);
        // The key of another AS says nothing of it.
        checker.follow(&source(&[1, 2]), &rib);
        assert_eq!(follow(&mut rib, &[2]), Verdict::NotValid);
        // One that was checked with keys that have changed since is checked once more.
        checker.taken(&rib, peer, &update);
        assert_matches!(rib_rx.recv(), Ok(RibMsg::Checked(_)));
    }
}
