# Fuzz targets

cargo-fuzz targets for every decoder in `bgpfc-wire`, the configuration
parser, the AS-path regex engine, and the RTR PDU decoder, framer and
client session in `bgpfc-rtr`, and the BFD packets and sessions of
`bgpfc-bfd` (AGENTS.md §5). `table` has four neighbors send the RIB whatever
the input has, `commands` reads it as a line for one of the sockets, as a
request over HTTP and as an expression to evaluate, and `readers` as an MRT
file and as BMP messages. This
crate is deliberately outside the workspace: `libfuzzer-sys` and
`arbitrary` are allowed here and nowhere else (AGENTS.md §1.2).

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz list
mkdir -p corpus/update
cargo +nightly fuzz run update corpus/update seeds/update -- -max_total_time=600
```

`update`, `rtr_pdu`, `rtr_session` and `bfd` start from the inputs in
[`seeds/`](seeds/README.md), which `cargo test` replays as well; what each
must hold is in `checks/`, shared by both. For a long campaign add
`-max_len=65535`, the largest message, and `-rss_limit_mb=512`, so that
memory that grows without bound is a finding. With that limit set
`ASAN_OPTIONS=quarantine_size_mb=32` as well: AddressSanitizer otherwise
keeps up to 256 MB of freed memory, which counts towards it.

Each target also asserts a round trip for inputs the decoder accepts, so
a crash means either a panic in the decoder or an encode/decode asymmetry.
Crashing inputs land in `fuzz/artifacts/<target>/`; reproduce with
`cargo +nightly fuzz run <target> artifacts/<target>/<file>` and turn the
input into a unit test, or a seed, before fixing.

CI runs each target briefly on every push; long campaigns are run by hand.
