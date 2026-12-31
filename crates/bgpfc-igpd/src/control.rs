//! The Unix socket for commands: the protocol of `bgpfcctl` (`docs/control.md`), which is
//! the client of this daemon too.

use std::io::{BufRead, BufReader, Read as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::mpsc::{SyncSender, channel};
use std::time::Duration;

use bgpfc_control::proto::{self, Request, Response};

use crate::bird;
use crate::daemon::Msg;
use crate::kernel::spawn;

/// How long a request may take to come, and an answer to be taken.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Listen on `path`, for BIRD's commands alone if `bird`.
///
/// # Errors
/// The socket's.
pub(crate) fn serve(path: &Path, bird: bool, tx: SyncSender<Msg>) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("control socket {}: {e}", path.display());
    if path.exists() {
        // Of a run before: one that is still there would have our sockets.
        std::fs::remove_file(path).map_err(fail)?;
    }
    let listener = UnixListener::bind(path).map_err(fail)?;
    bgpfc_log::info!("control socket", path = path.display());
    spawn("control", move || {
        for stream in listener.incoming().flatten() {
            let tx = tx.clone();
            let _ = spawn("control-conn", move || answer(&stream, bird, &tx));
        }
    })
}

fn answer(stream: &UnixStream, bird: bool, tx: &SyncSender<Msg>) {
    let mut from = BufReader::new(stream);
    if bird {
        return bird::client(&mut from, stream, tx);
    }
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let mut line = String::new();
    // One that is longer is refused below, and what is left of it is not read.
    let most = u64::try_from(proto::MAX_REQUEST_LEN + 2).unwrap_or(u64::MAX);
    if from.by_ref().take(most).read_line(&mut line).is_err() {
        return;
    }
    if line.trim() == bgpfc_birdc::reply::SWITCH {
        return bird::client(&mut from, stream, tx);
    }
    let response = match Request::parse(line.trim_end_matches(['\r', '\n'])) {
        Err(e) => Response::error(e.to_string()),
        Ok(request) => {
            let (reply, wait) = channel();
            let asked = tx.send(Msg::Command(request.words, reply));
            let answered = asked.ok().and_then(|()| wait.recv().ok());
            answered.unwrap_or_else(|| Response::error("the daemon is stopping"))
        }
    };
    let _ = response.write_to(&mut &*stream);
}
