//! BIRD's command line: the commands of `birdc` with their options and short forms, its
//! filter expressions, and the protocol of its control socket, as BIRD 2.20.1 has them.
//!
//! Pure: `bgpfcd` answers the commands from what its threads report, and `bgpfcctl` is a
//! client. None of this is BIRD's code: it follows its documentation and what it answers.
#![forbid(unsafe_code)]

pub mod command;
pub mod expr;
pub mod reply;
pub mod table;
pub mod time;
pub mod value;
pub mod words;
