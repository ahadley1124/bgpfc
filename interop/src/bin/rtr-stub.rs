//! `rtr-stub`: a minimal RPKI cache (RFC 8210) for the interop tests,
//! for the one scenario `StayRTR` cannot be used for: a cache that
//! restarts and brings the router back in sync.
//!
//! A cache that restarts starts a new session with a new Session ID
//! (RFC 8210 §5.1), and the router resumes with a Serial Query for the
//! old one (§8.1). `StayRTR` 0.5.1 answers that query with an Error Report
//! but closes the connection at the same time, so whether the router
//! reloads or keeps asking depends on which arrives first. This stub
//! answers, every time, as RFC 8210 §8.3 has a cache that "cannot
//! supply an incremental update from the Serial Number specified by the
//! router" answer, for instance because it "has lost state": with a Cache
//! Reset, after which the router asks for everything with a Reset Query.
//! Routinator does the same.
//!
//! ```text
//! rtr-stub BIND SESSION-ID VRP|ASPA...
//! ```
//!
//! `BIND` is the address and port to listen on, `SESSION-ID` the Session
//! ID of this run, and each `VRP` is written `PREFIX-MAXLEN-ASN`, such as
//! `192.0.2.0/24-24-65001`. An `ASPA` is written `aspa:CUSTOMER:PROVIDER,...`,
//! such as `aspa:65001:65002,65003`, the providers in order, with 0 for a
//! customer without providers. The stub serves them as serial 1 of the
//! session to every router that connects, in the protocol version of the router's query (RFC 8210 §7);
//! the ASPA records in version 2 alone, which draft-ietf-sidrops-8210bis-32
//! describes. No released cache but Routinator speaks that version as the
//! draft now has it: `StayRTR` 0.5.1 lays the ASPA PDU out as an earlier
//! draft did.
//!
//! `BGPFC_STUB_MAX_VERSION=1` in the environment makes it a cache that knows
//! no version 2, and answers a query of that version with an Error Report,
//! code 4 (§7).
//!
//! `BGPFC_STUB_MD5=192.0.2.1:secret` has it take connections from that address signed with that
//! password alone (RFC 8210 §9.3, TCP MD5).
//!
//! - a Reset Query gets a Cache Response, a Prefix PDU per VRP, an ASPA PDU
//!   per record and an End of Data (§8.1);
//! - a Serial Query for serial 1 of this session gets a Cache Response and
//!   an End of Data, since nothing changed (§8.2);
//! - any other Serial Query, such as one for the session of an earlier
//!   run, gets a Cache Reset (§8.3).
//!
//! Anything else ends the connection. Each query and its answer are
//! logged on stderr, one line each.
#![forbid(unsafe_code)]

use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;

use bgpfc_rpki::{Aspa, Vrp};
use bgpfc_rtr::{AspaPdu, ErrorCode, ErrorReport, Framer, Intervals, Pdu, Timing, Version};
use bgpfc_sys::{Secret, TcpAuth};
use bgpfc_wire::types::Asn;

/// The environment variable with the highest version the stub speaks.
const MAX_VERSION: &str = "BGPFC_STUB_MAX_VERSION";

/// The environment variable with an address and the password it signs with.
const MD5: &str = "BGPFC_STUB_MD5";

/// The one serial the stub serves.
const SERIAL: u32 = 1;

/// What every connection is served.
struct Data {
    session_id: u16,
    vrps: Vec<Vrp>,
    aspas: Vec<Aspa>,
    max_version: u8,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let max_version = std::env::var(MAX_VERSION)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let (bind, session_id, records) = match parse(&args) {
        Ok(parsed) => parsed,
        Err(e) => {
            eprintln!(
                "rtr-stub: {e}\nusage: rtr-stub BIND SESSION-ID PREFIX-MAXLEN-ASN|aspa:CUSTOMER:PROVIDER..."
            );
            return ExitCode::from(2);
        }
    };
    let listener = match TcpListener::bind(bind) {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("rtr-stub: binding {bind}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Ok(key) = std::env::var(MD5)
        && let Err(e) = sign(&listener, &key)
    {
        eprintln!("rtr-stub: {MD5}: {e}");
        return ExitCode::FAILURE;
    }
    let (vrps, aspas) = records;
    eprintln!(
        "listening on {bind}: session {session_id} serial {SERIAL}, {} VRPs, {} ASPAs",
        vrps.len(),
        aspas.len()
    );
    let data = Arc::new(Data {
        session_id,
        vrps,
        aspas,
        max_version,
    });
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let data = Arc::clone(&data);
                thread::spawn(move || serve(stream, &data));
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
    ExitCode::SUCCESS
}

/// Take connections of the address in `key` signed with the password after it alone.
fn sign(listener: &TcpListener, key: &str) -> std::io::Result<()> {
    let wrong = || std::io::Error::other("not ADDRESS:PASSWORD");
    let (peer, password) = key.split_once(':').ok_or_else(wrong)?;
    let peer = peer.parse().map_err(|_| wrong())?;
    let secret = Secret::new(password.into()).ok_or_else(wrong)?;
    bgpfc_sys::set_listener_auth(listener, peer, None, Some(&TcpAuth::Md5(secret)))
}

/// What the stub serves: VRPs and ASPA records.
type Records = (Vec<Vrp>, Vec<Aspa>);

/// The arguments: where to listen, the Session ID and the records.
fn parse(args: &[String]) -> Result<(&str, u16, Records), String> {
    let [bind, session_id, records @ ..] = args else {
        return Err("too few arguments".to_owned());
    };
    let session_id = session_id
        .parse()
        .map_err(|e| format!("Session ID {session_id}: {e}"))?;
    let (mut vrps, mut aspas) = (Vec::new(), Vec::new());
    for arg in records {
        if let Some(record) = arg.strip_prefix("aspa:") {
            aspas.push(aspa(record).ok_or_else(|| format!("bad ASPA {arg}"))?);
        } else {
            vrps.push(vrp(arg).ok_or_else(|| format!("bad VRP {arg}"))?);
        }
    }
    Ok((bind, session_id, (vrps, aspas)))
}

/// `CUSTOMER:PROVIDER,...` as an ASPA record.
fn aspa(record: &str) -> Option<Aspa> {
    let (customer, providers) = record.split_once(':')?;
    let providers = providers
        .split(',')
        .map(|p| p.parse().ok().map(Asn))
        .collect::<Option<_>>()?;
    Aspa::new(Asn(customer.parse().ok()?), providers).ok()
}

/// `PREFIX-MAXLEN-ASN` as a VRP.
fn vrp(arg: &str) -> Option<Vrp> {
    let mut parts = arg.rsplitn(3, '-');
    let asn = parts.next()?.parse().ok()?;
    let max_len = parts.next()?.parse().ok()?;
    let prefix = parts.next()?.parse().ok()?;
    Vrp::new(prefix, max_len, Asn(asn)).ok()
}

/// Answer the queries of one router until it closes the connection or
/// sends something that is not a query.
fn serve(mut stream: TcpStream, data: &Data) {
    let peer = stream
        .peer_addr()
        .map_or_else(|_| "?".to_owned(), |a| a.to_string());
    eprintln!("{peer}: connected");
    let mut framer = Framer::new();
    let mut buf = [0; 4096];
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) => {
                eprintln!("{peer}: closed by the router");
                return;
            }
            Ok(n) => n,
            Err(e) => {
                eprintln!("{peer}: {e}");
                return;
            }
        };
        framer.feed(&buf[..n]);
        loop {
            let pdu = match framer.next_pdu() {
                Ok(Some(pdu)) => pdu,
                Ok(None) => break,
                Err(e) => {
                    eprintln!("{peer}: {e}; closing");
                    return;
                }
            };
            let Some((answer, what)) = answer(&pdu, data) else {
                eprintln!("{peer}: {} PDU; closing", pdu.pdu_type());
                return;
            };
            eprintln!("{peer}: {}: {what}", describe(&pdu));
            if let Err(e) = stream.write_all(&answer) {
                eprintln!("{peer}: {e}");
                return;
            }
        }
    }
}

/// The octets that answer `query`, and what they are, for the log; `None`
/// for a PDU that is not a query.
fn answer(query: &Pdu, data: &Data) -> Option<(Vec<u8>, String)> {
    let version = query.version();
    if version.to_u8() > data.max_version {
        // draft-ietf-sidrops-8210bis-32 §7: a cache that does not support
        // the router's version answers with an Error Report in its own.
        let own = Version::from_u8(data.max_version)?;
        let code = ErrorCode::UnsupportedProtocolVersion;
        let report = ErrorReport::new(own, code, &query.encode(), "");
        return Some((
            Pdu::ErrorReport(report).encode(),
            format!("Error Report, version {own} at most"),
        ));
    }
    let current = match *query {
        Pdu::ResetQuery { .. } => false,
        Pdu::SerialQuery {
            session_id, serial, ..
        } => {
            if session_id != data.session_id || serial != SERIAL {
                // RFC 8210 §8.3: "the cache replies with a Cache Reset to
                // tell the router that it cannot honor the request."
                return Some((
                    Pdu::CacheReset { version }.encode(),
                    "Cache Reset".to_owned(),
                ));
            }
            true
        }
        _ => return None,
    };
    let mut out = Pdu::CacheResponse {
        version,
        session_id: data.session_id,
    }
    .encode();
    // RFC 8210 §5.5: a reply to a Reset Query announces the whole data
    // set; one to a Serial Query, the changes since, of which there are
    // none.
    let vrps: &[Vrp] = if current { &[] } else { &data.vrps };
    let aspas: &[Aspa] = if current || version != Version::V2 {
        &[]
    } else {
        &data.aspas
    };
    for &vrp in vrps {
        Pdu::Prefix {
            version,
            announce: true,
            vrp,
        }
        .encode_into(&mut out);
    }
    for aspa in aspas {
        Pdu::Aspa(AspaPdu::announce(aspa.clone())?).encode_into(&mut out);
    }
    Pdu::EndOfData {
        session_id: data.session_id,
        serial: SERIAL,
        timing: Timing::new(version, Intervals::DEFAULT),
    }
    .encode_into(&mut out);
    Some((
        out,
        format!(
            "Cache Response, {} VRPs, {}End of Data session {} serial {SERIAL}",
            vrps.len(),
            if version == Version::V2 {
                format!("{} ASPAs, ", aspas.len())
            } else {
                String::new()
            },
            data.session_id
        ),
    ))
}

/// A query for the log: its type and version, and for a Serial Query the
/// session and serial it asks about.
fn describe(query: &Pdu) -> String {
    let base = format!("{} v{}", query.pdu_type(), query.version());
    match query {
        Pdu::SerialQuery {
            session_id, serial, ..
        } => format!("{base} session {session_id} serial {serial}"),
        _ => base,
    }
}
