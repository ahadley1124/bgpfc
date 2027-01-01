# bgpfc in Rattle

A rewrite of bgpfc in [Rattle](https://github.com/anthropics/rattle), a Rust-like
verified language. This branch has no history in common with `main` and is never
merged into it. The Rust bgpfc on `main` stays the daemon in use.

**State:** the toolchain builds, and the BGP message header
(`crates/bgpfc_wire`) is proved and tested. Nothing else is rewritten yet, and
there is no daemon. See [PLAN.md](PLAN.md) for the order of work and
[NOTES.md](NOTES.md) for what was run.
