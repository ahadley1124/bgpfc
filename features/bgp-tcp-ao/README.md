# TCP Authentication Option (TCP-AO)

TCP-AO replaces TCP MD5 with a keyed MAC that supports several keys per
connection, stronger algorithms and key rollover without tearing the
session down: each key has a SendID and RecvID, and each side tells the
other which key it wants next (RNextKeyID). RFC 5926 lists the MAC
algorithms (HMAC-SHA-1-96 and AES-128-CMAC-96 mandatory) and the key
derivation. On Linux it is set through the `TCP_AO_*` socket options
(GoBGP's binding cites the v6.7 uapi header).

## Standards

| Document | Title | Notes |
|---|---|---|
| RFC 5925 | The TCP Authentication Option | obsoletes RFC 2385 |
| RFC 5926 | Cryptographic Algorithms for the TCP Authentication Option (TCP-AO) | HMAC-SHA-1-96, AES-128-CMAC-96 |

## Support at a glance

| Project | Support | Notes |
|---|---|---|
| BIRD 3.4 | yes | `authentication ao; keys { key {...}; }`; not on dynamic sessions |
| FRR 10.9-dev | no | no TCP-AO in `bgpd` or `lib`; only mentioned in a security note |
| GoBGP 4.11 | yes | Linux; named keychains in TOML or `gobgp keychain`; not on dynamic neighbors |
| bgpfc | out of scope | AGENTS.md §9 "TCP-MD5/AO" |

## BIRD

`authentication ao` takes keys from a `keys { key { ... }; }` block. Each
key has `id` (or separate `send id` and `recv id`, 0–255, unique per
direction), `secret` (text or hex bytestring), `algorithm` (`hmac md5`,
`hmac sha1` (default), `hmac sha224`, `hmac sha256`, `hmac sha384`, `hmac
sha512`, `cmac aes128`), and optional `preferred` or `deprecated`. BIRD
advertises a preferred, non-deprecated key as RNext. Keys can be added,
removed or changed at reconfiguration without breaking the session; the
docs recommend marking a key `deprecated` on both sides before removing
it. Only the selected key is used during the initial handshake. TCP-AO is
not supported on dynamic BGP sessions.
Sources: `bird doc/bird.sgml` (§ "BGP" › "Protocol configuration":
`authentication`, `keys`; § "Example"), `bird proto/bgp/bgp.c`,
`bird sysdep/linux/sysio.h` and `tcp-ao.h` (Linux socket options).

```bird
protocol bgp peer1 {
	local 198.51.100.14 as 64500;
	neighbor 198.51.100.130 as 64496;
	authentication ao;
	keys {
		key { id 0; secret "hello321"; algorithm hmac sha256; preferred; };
		key { send id 2; recv id 1; secret "bye123"; algorithm cmac aes128; };
	};
	ipv4 { import all; export none; };
}
```

## FRR

Not supported. `bgpd` and `lib/sockopt.c` handle only `TCP_MD5SIG`; the
string "TCP-AO" appears in `doc/user/unreachability.rst` as a deployment
recommendation and in `pceplib` (PCEP, not BGP) as a flag.
Sources: `frr lib/sockopt.c`, `frr doc/user/unreachability.rst`.

## GoBGP

Keys live in named keychains: `[[keychains]]` in the configuration file or
`gobgp keychain add|update|del` at run time. A key has `key-id` (SendID),
`receive-id`, `crypto-algorithm` (`hmac-sha-1-96`, `aes-128-cmac-96`,
`hmac-sha-256-96`, `hmac-sha-256-128`), `secret-key` (Base64; the CLI
reads it from a file and never shows it back) and `exclude-tcp-options`. A
neighbor or peer group points at a keychain with `[neighbors.tcp-ao.config]
keychain` and `send-id`, or `gobgp neighbor add ... tcp-ao-keychain NAME
tcp-ao-send-id N`. Keys are installed on the listener and the connection
(`AddTCPAOKeysSockopt`, Linux only; other platforms get a stub). Reloads
add new keys before peers use them and remove old ones after. TCP-AO and
MD5 on one neighbor, and TCP-AO on dynamic neighbors, are refused.
Sources: `gobgp docs/sources/cli-command-syntax.md` (§ 7.1, § 2.2),
`gobgp pkg/config/oc/bgp_configs.go` (`KeyConfig`, `TcpAoConfig`),
`gobgp pkg/config/config.go`, `gobgp pkg/server/server.go`,
`gobgp internal/pkg/netutils/tcp_ao_linux.go`.

```toml
[[keychains]]
  [keychains.config]
    name = "fabric"
  [[keychains.keys]]
    [keychains.keys.config]
      key-id = 1
      receive-id = 1
      crypto-algorithm = "hmac-sha-256-128"
      secret-key = "aW5pdGlhbA=="

[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.130"
    peer-as = 64496
  [neighbors.tcp-ao.config]
    keychain = "fabric"
    send-id = 1
```

## bgpfc

`out of scope`: AGENTS.md §9 lists "TCP-MD5/AO" as out of scope until the
maintainer says otherwise; README.md lists TCP-AO as later work. The
protected RTR transports, TCP-AO among them, are out of scope as well
(AGENTS.md §4, "RTR transport").

## Differences that matter

- FRR has no TCP-AO; between BIRD and GoBGP it works on Linux only with
  matching SendID/RecvID pairs and a common algorithm.
- Algorithms: BIRD also offers HMAC-MD5 and SHA-224/384/512; GoBGP offers
  SHA-256 in 96- and 128-bit truncations. The RFC 5926 pair is in both.
- Key rollover: BIRD uses `preferred`/`deprecated` flags; GoBGP picks the
  key by the neighbor's `send-id`.
- Neither supports TCP-AO on dynamic (range) neighbors.
