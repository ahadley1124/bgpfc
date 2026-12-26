# Seeds

Inputs for the `update`, `rtr_pdu`, `rtr_session`, `bfd`, `ospf`, `isis`, `rip` and `babel` fuzz
targets (issue #77), kept in the repository, unlike the corpus fuzzing grows
from them. `cargo test` replays them too (`tests/seeds.rs` in `bgpfc-wire`,
`bgpfc-rtr`, `bgpfc-bfd`, `bgpfc-ospf`, `bgpfc-isis`, `bgpfc-rip`, `bgpfc-radv` and
`bgpfc-babel`), so each is a regression test.

Three kinds:

- what real speakers and caches sent in the lab (`docs/lab.md`): FRR 8.4,
  BIRD 2.14, GoBGP 3.23, StayRTR 0.5.1 and Routinator 0.15.3;
- malformed input built by hand: lengths that run past the end, prefix
  lengths above the family's maximum, duplicate attributes, extended-length
  flags that do not fit, long AS_PATHs;
- every input that once made a decoder panic or a property fail, once
  there is one.

**`update/`** holds UPDATE messages without the 19-octet header. The name
starts with what bgpfcd must do with the message on an external session
with four-octet AS numbers (RFC 7606 §2): `ok`, `discard` (attribute
discard), `skip` (NLRI discard), `withdraw` (treat-as-withdraw), `disable` (AFI/SAFI disable) or
`reset` (session reset). With `add-path` in the name, ADD-PATH is on for
IPv4 and IPv6 unicast.

**`rtr_pdu/`**, **`rtr_session/`**, **`bfd/`**, **`ospf/`**, **`isis/`**, **`rip/`** and **`babel/`** hold a control octet or a
script, laid out as the file of that name in `../checks/` says.

To add a crash: minimize it with `cargo +nightly fuzz tmin`, copy it here
under a name that says what it is, see the test fail, then fix the decoder.
