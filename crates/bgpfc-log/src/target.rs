//! Where lines go besides stderr: files, and the system's log.
//!
//! Implements: RFC 3164 §4.1.1 (the priority of a message to the system's log).

use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::net::UnixDatagram;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::Level;

/// The socket of the system's log.
const SYSLOG: &str = "/dev/log";

/// The facility of daemons (RFC 3164 §4.1.1).
const DAEMON: u8 = 3;

/// Where lines go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum To {
    /// To stderr.
    Stderr,
    /// To the system's log, under this name.
    Syslog(String),
    /// To the end of a file.
    File {
        /// Its path.
        path: PathBuf,
        /// At how many octets it is renamed, and to what, for a new one to be begun.
        limit: Option<(u64, PathBuf)>,
    },
}

/// A place for lines, and those of which levels go there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Which.
    pub to: To,
    /// The levels; those that [`crate::init`] leaves out do not come here either.
    pub levels: Vec<Level>,
}

/// One that is open.
enum Open {
    Stderr,
    Syslog(UnixDatagram, String),
    File {
        file: File,
        path: PathBuf,
        limit: Option<(u64, PathBuf)>,
        size: u64,
    },
}

static TARGETS: Mutex<Vec<(Open, Vec<Level>)>> = Mutex::new(Vec::new());

/// Whether there are any: without, lines go to stderr with no lock but its own.
static ANY: AtomicBool = AtomicBool::new(false);

fn append(path: &PathBuf) -> io::Result<(File, u64)> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let size = file.metadata()?.len();
    Ok((file, size))
}

impl Target {
    fn open(&self) -> io::Result<(Open, Vec<Level>)> {
        let open = match &self.to {
            To::Stderr => Open::Stderr,
            To::Syslog(name) => {
                let socket = UnixDatagram::unbound()?;
                socket.connect(SYSLOG)?;
                // Who reads slowly there must not hold us up.
                socket.set_nonblocking(true)?;
                Open::Syslog(socket, name.clone())
            }
            To::File { path, limit } => {
                let (file, size) = append(path)?;
                Open::File {
                    file,
                    path: path.clone(),
                    limit: limit.clone(),
                    size,
                }
            }
        };
        Ok((open, self.levels.clone()))
    }
}

/// Have lines go to `targets` alone from now on, or to stderr if there are none. A file is
/// opened anew even if it was open, for a program that has renamed it.
///
/// Those that cannot be opened are left out and returned with why. If none can, lines go to
/// stderr.
pub fn write_to(targets: &[Target]) -> Vec<(Target, io::Error)> {
    let (mut open, mut failed) = (Vec::new(), Vec::new());
    for t in targets {
        match t.open() {
            Ok(o) => open.push(o),
            Err(e) => failed.push((t.clone(), e)),
        }
    }
    ANY.store(!open.is_empty(), Ordering::Relaxed);
    if let Ok(mut all) = TARGETS.lock() {
        *all = open;
    }
    failed
}

impl Open {
    fn write(&mut self, level: Level, line: &str) -> io::Result<()> {
        match self {
            Open::Stderr => io::stderr().lock().write_all(line.as_bytes()),
            Open::Syslog(socket, name) => {
                let severity = match level {
                    Level::Error => 3,
                    Level::Warn => 4,
                    Level::Info => 6,
                    Level::Debug | Level::Trace => 7,
                };
                // It has a time and a level of its own.
                let text = line.split_once(" msg=").map_or(line, |(_, text)| text);
                let text = text.trim_end();
                let id = std::process::id();
                let line = format!("<{}>{name}[{id}]: msg={text}", DAEMON * 8 + severity);
                socket.send(line.as_bytes()).map(drop)
            }
            Open::File {
                file,
                path,
                limit,
                size,
            } => {
                if let Some((most, old)) = limit
                    && *size + line.len() as u64 > *most
                {
                    std::fs::rename(&*path, old)?;
                    (*file, *size) = append(path)?;
                }
                *size += line.len() as u64;
                file.write_all(line.as_bytes())
            }
        }
    }
}

/// Write `line`; `false` if it is for stderr alone, which the caller has.
pub(crate) fn write(level: Level, line: &str) -> bool {
    if !ANY.load(Ordering::Relaxed) {
        return false;
    }
    let Ok(mut all) = TARGETS.lock() else {
        return false;
    };
    for (open, levels) in all.iter_mut() {
        if levels.contains(&level) {
            // A full disk or a log that is not read has nowhere to be reported.
            let _ = open.write(level, line);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_takes_its_levels_and_is_renamed_when_it_is_full() {
        let dir = std::env::temp_dir().join(format!("bgpfc-log-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, old) = (dir.join("log"), dir.join("log.old"));
        let target = Target {
            to: To::File {
                path: path.clone(),
                limit: Some((20, old.clone())),
            },
            levels: vec![Level::Error, Level::Info],
        };
        let (mut open, levels) = target.open().unwrap();
        assert_eq!(levels, [Level::Error, Level::Info]);
        for line in ["the first line\n", "2nd\n", "one more\n"] {
            open.write(Level::Info, line).unwrap();
        }
        assert_eq!(
            std::fs::read_to_string(&old).unwrap(),
            "the first line\n2nd\n"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one more\n");
        // What is there already stays, and counts.
        let (mut open, _) = target.open().unwrap();
        open.write(Level::Info, "again\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one more\nagain\n");
        std::fs::remove_dir_all(&dir).unwrap();
        let missing = Target {
            to: To::File {
                path: dir.join("log"),
                limit: None,
            },
            levels: vec![Level::Error],
        };
        assert_eq!(write_to(&[missing]).len(), 1);
        assert!(!write(Level::Error, "x\n"));
    }
}
