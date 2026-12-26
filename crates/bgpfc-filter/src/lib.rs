//! The filter language of BIRD: read, checked and run on routes.
//!
//! Written from chapter "Filters" of the manual of BIRD 3 and from what BIRD 3.4.1 answers;
//! nothing here is of BIRD's own code. [`parse`] makes filters of text, [`run()`] runs them on
//! whatever is a [`run::Route`].
#![forbid(unsafe_code)]

pub mod lexer;
pub mod nets;
pub mod parse;
pub mod run;
pub mod set;
pub mod tree;
pub mod uses;
pub mod value;
pub mod visit;

pub use lexer::{At, Error, Lexer, Token};
pub use parse::{Parser, Symbol, Symbols};
pub use run::{Outcome, Route, run};
pub use tree::{Attribute, Filter, Known};
pub use uses::Uses;
pub use value::{Net, Type, Value};
