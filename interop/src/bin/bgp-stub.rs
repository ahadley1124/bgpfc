//! `bgp-stub`: a BGP speaker that says exactly what a test tells it to,
//! for what no real one can be made to send: malformed UPDATEs, and the
//! same competing routes to one implementation after the other.
//!
//! ```text
//! bgp-stub LOCAL PEER ROUTER-ID AS PEER-IS-OLD
//! ```
//!
//! It takes every address family that bgpfc knows. It connects from the address `LOCAL` to port 179 of `PEER`, again and
//! again until a session comes up, as a speaker in `AS` with `ROUTER-ID`.
//! With `old` for the last argument it is an OLD BGP speaker, one without
//! the four-octet AS number capability (RFC 6793 §3), and with `new` it has
//! it. Then each line of standard input, an UPDATE body in hexadecimal, is
//! sent as it stands. What happens is logged on stderr, a line each: `up`,
//! `update BODY`, `notification CODE SUBCODE` and `closed`, after which it
//! ends.
#![forbid(unsafe_code)]

use std::io::{BufRead as _, Read as _, Write as _};
use std::net::{Ipv4Addr, TcpStream};
use std::num::NonZeroU8;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use bgpfc_wire::capability::Capability;
use bgpfc_wire::header::{HEADER_LEN, Header, MessageType, frame};
use bgpfc_wire::keepalive::KEEPALIVE;
use bgpfc_wire::open::OpenMessage;
use bgpfc_wire::types::{AddressFamily, Asn, HoldTime, RouterId};

struct Args {
    local: Ipv4Addr,
    peer: Ipv4Addr,
    router_id: RouterId,
    asn: u32,
    old: bool,
}

fn parse(args: &[String]) -> Option<Args> {
    let [local, peer, router_id, asn, old] = args else {
        return None;
    };
    Some(Args {
        local: local.parse().ok()?,
        peer: peer.parse().ok()?,
        router_id: RouterId::new(router_id.parse::<Ipv4Addr>().ok()?.to_bits())?,
        asn: asn.parse().ok()?,
        old: match old.as_str() {
            "old" => true,
            "new" => false,
            _ => return None,
        },
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(args) = parse(&args) else {
        eprintln!("usage: bgp-stub LOCAL PEER ROUTER-ID AS old|new");
        return ExitCode::from(2);
    };
    loop {
        match session(&args) {
            Ok(()) => return ExitCode::SUCCESS,
            Err(e) => eprintln!("no session yet: {e}"),
        }
        thread::sleep(Duration::from_millis(300));
    }
}

/// One session, from the connection to its end; an error if it did not
/// come up.
fn session(args: &Args) -> std::io::Result<()> {
    let connect = bgpfc_sys::TcpConnect {
        ttl: Some(NonZeroU8::MIN),
        min_ttl: None,
        local: Some(args.local.into()),
        device: None,
        free_bind: false,
        auth: None,
    };
    let mut stream = connect.connect((args.peer, 179).into(), Duration::from_secs(3))?;
    let mut open = OpenMessage::new(
        Asn(args.asn),
        HoldTime::new(90).expect("a valid hold time"),
        args.router_id,
        (AddressFamily::KNOWN.iter())
            .map(|(family, _)| Capability::Multiprotocol(*family))
            .chain([Capability::RouteRefresh])
            .collect(),
    );
    if args.old {
        open.capabilities
            .retain(|c| !matches!(c, Capability::FourOctetAs(_)));
    }
    let body = open.encode().map_err(std::io::Error::other)?;
    stream.write_all(&frame(MessageType::Open, &body).map_err(std::io::Error::other)?)?;
    let (kind, _) = message(&mut stream)?;
    if kind != MessageType::Open {
        return Err(std::io::Error::other(format!("{kind:?}, not an OPEN")));
    }
    stream.write_all(&KEEPALIVE)?;
    let (kind, _) = message(&mut stream)?;
    if kind != MessageType::Keepalive {
        return Err(std::io::Error::other(format!("{kind:?}, not a KEEPALIVE")));
    }
    eprintln!("up");
    let out = Arc::new(Mutex::new(stream.try_clone()?));
    let keepalives = Arc::clone(&out);
    thread::spawn(move || {
        while send(&keepalives, &KEEPALIVE) {
            thread::sleep(Duration::from_secs(20));
        }
    });
    thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            let Some(update) = unhex(&line).and_then(|body| frame(MessageType::Update, &body).ok())
            else {
                eprintln!("not an UPDATE body: {line}");
                continue;
            };
            send(&out, &update);
        }
    });
    while let Ok((kind, body)) = message(&mut stream) {
        match kind {
            MessageType::Update => eprintln!("update {}", interop::bgp::hex(&body)),
            MessageType::Notification => eprintln!(
                "notification {} {}",
                body.first().copied().unwrap_or_default(),
                body.get(1).copied().unwrap_or_default()
            ),
            _ => {}
        }
    }
    eprintln!("closed");
    Ok(())
}

fn send(out: &Mutex<TcpStream>, octets: &[u8]) -> bool {
    out.lock()
        .is_ok_and(|mut stream| stream.write_all(octets).is_ok())
}

/// The next message: its type and body.
fn message(stream: &mut TcpStream) -> std::io::Result<(MessageType, Vec<u8>)> {
    let mut header = [0; HEADER_LEN];
    stream.read_exact(&mut header)?;
    let header = Header::decode(&header, false).map_err(std::io::Error::other)?;
    let mut body = vec![0; header.body_len()];
    stream.read_exact(&mut body)?;
    Ok((header.kind, body))
}

fn unhex(line: &str) -> Option<Vec<u8>> {
    let digits = line.trim().as_bytes();
    if digits.len() % 2 != 0 {
        return None;
    }
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}
