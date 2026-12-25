//! RouteRefreshMessage::decode must never panic, with the capability
//! negotiated or not and room for the echo of any size (RFC 7313 §5), and
//! what it decodes encodes back. Nor may FilterMessage::decode, which reads
//! those with outbound route filters (RFC 5291), and what it reads can be said
//! again.
#![no_main]

use bgpfc_wire::header::HEADER_LEN;
use bgpfc_wire::notification::max_data_len;
use bgpfc_wire::orf::FilterMessage;
use bgpfc_wire::route_refresh::RouteRefreshMessage;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for echo in [None, Some(max_data_len(false)), Some(max_data_len(true)), Some(0)] {
        if let Ok(m) = RouteRefreshMessage::decode(data, echo) {
            assert_eq!(m.encode(), data);
            assert_eq!(RouteRefreshMessage::decode(&m.encode(), echo).unwrap(), m);
        }
    }
    if let Some(m) = FilterMessage::decode(data)
        && let Some(changes) = &m.changes
    {
        let mut again = Vec::new();
        for frame in FilterMessage::frames(m.family, m.when, changes, 4096) {
            let part = FilterMessage::decode(&frame[HEADER_LEN..]).unwrap();
            again.extend(part.changes.unwrap());
        }
        assert_eq!(&again, changes);
    }
});
