# The test machine

A separate virtual machine tests bgpfc: memory, speed, load and soak tests. The
session that writes code and the one that tests meet on this branch, `vm-tests`,
which is never merged.

- **Requests** go in `requests/`, one file each: `NNN-short-name.md`, with the
  commit or branch to test, what to compare it with, and what to look at.
- **Results** come in `results/`, under the same name. Results without a request
  start with a date.

The tester looks here every 15 minutes while idle. It changes no code of
bgpfc's; what it finds is in the results. One measured test runs at a time, with
no build beside it, and a comparison is five runs of each, in turns, of which
the middle one counts.

This repository is public. Some tests use a private table of routes: the results
have its totals and times only, never a peer, an address or a route of it.
