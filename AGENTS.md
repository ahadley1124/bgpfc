# Rules for this branch

- Never merge this branch into `main`, nor `main` into it.
- The reference for behavior is the Rust code of `main` at the commit named in
  PLAN.md. The RFCs rule over it. Cite the section on every protocol rule.
- Before writing Rattle or AnTT, read `skills/` in the Rattle repository.
- Only Rattle's own libraries: no other dependency in shipped code.
- Whatever reads input from outside is `#[total]`, or at the least
  `#[never_panics]`.
- Never get a pass by weakening a contract, strengthening a `requires`, or
  adding `proved = False`, `unproved` or an axiom. If a claim cannot be
  proved, say so in PLAN.md.
- A part counts as ported when `bazel build` verifies it and the tests of the
  Rust code, carried over, pass. Nothing else counts.
- Nothing of BIRD's or any other GPL code or text.
