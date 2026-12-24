# Third-party sources

The code and documents here are under the GNU General Public License, version 3 (see
[LICENSE](LICENSE)). No code comes from another client; [docs/DESIGN.md](docs/DESIGN.md) says
what was learned from them. This page lists what else went into the repository.

## From repositories of the same author, under the GPL-3.0

| Files | From | Changes |
|---|---|---|
| `crypto/`, all of it | [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/43cc3746b402e8f8d1c53a0adc402b763df2dcdb/crypto) at `43cc374` | None |
| `crates/discv5_hashes/src/keccak.rs` | [eth-cl-rattle](https://github.com/alt-research/eth-cl-rattle/tree/662f654fcafd02ec31337723d4696c64a150d649/crates/hashes) at `662f654` | None |
| `crates/discv5_hashes/src/sha256.rs` | The same | Shortened, with HKDF added |
| `crates/discv5_secp256k1` | eth-rattle, `crates/curves`, at `e963488` | Numbers of a fixed size, total, with verification, shared points and nonces by RFC 6979 added |
| `crates/discv5_aes/src/portable.rs` | eth-rattle, `crates/p2p/src/aes.rs`, at `e963488` | GCM added |
| `crates/discv5_rlp` | eth-rattle, `crates/rlp`, at `e963488` | Made total |

The proofs weren't carried over by trust: `bazel build //...` checks them again here.

## OpenSSL

`crypto/sha256`, `crypto/sha512`, `crypto/aes_core`, `crypto/aes_ctr`, `crypto/ghash`,
`crypto/aes_gcm`, `crypto/hmac_sha2` and `crypto/hkdf_sha2` have modified ports of files of
OpenSSL. Copyright The OpenSSL Project Authors, under the
[Apache License 2.0](licenses/openssl/LICENSE). Each of those files names the C file at its
top, and openssl-rattle's
[THIRD_PARTY.md](https://github.com/jiayaoqijia/openssl-rattle/blob/43cc3746b402e8f8d1c53a0adc402b763df2dcdb/THIRD_PARTY.md)
lists them.

`crypto/aes_sixteen` and `crypto/ghash` use ideas from Emilia Käsper and Peter Schwabe, "Faster
and Timing-Attack Resistant AES-GCM", 2009, and from Joan Boyar and René Peralta, "A new
combinational logic minimization technique with applications to cryptology", 2010.

`crypto` is only part of the program `tests/ciphers`, and not of `discover`.

## Specifications, vectors and data

| What | From | License |
|---|---|---|
| The rules of discv5.1 and of records | [ethereum/devp2p](https://github.com/ethereum/devp2p/tree/9a2eb4d5b9f652063eb28e55753fb877a311e07d) at `9a2eb4d`, and [EIP-778](https://eips.ethereum.org/EIPS/eip-778) | devp2p states none, EIPs are CC0 |
| The record in `tests/vectors/src/checks.rs` and in the tests of `enr` | The example of [EIP-778](https://eips.ethereum.org/EIPS/eip-778) | CC0 |
| 46 published bootnode records in `crates/enr/src/data`, for a test | [Lighthouse](https://github.com/sigp/lighthouse/tree/57c2abc13078bf949e4d19df6178a644b064c32c/common/eth2_network_config/built_in_network_configs) at `57c2abc` | Apache-2.0. Each record is made and signed by whoever runs that node. |
| The circuit for the S-box in `crates/discv5_aes` | Joan Boyar and René Peralta, "[A depth-16 circuit for the AES S-box](https://eprint.iacr.org/2011/332)" | A published method |
| Test cases of AES and GCM in `crates/discv5_aes/src/tests.rs` | NIST SP 800-38A, F.5.1, and "The Galois/Counter Mode of Operation (GCM)" by David A. McGrew and John Viega | Public domain in the United States, and a published paper |

## Not in this repository

- **The vectors of discv5's packets**, `discovery/discv5/discv5-wire-test-vectors.md` in
  ethereum/devp2p at `9a2eb4d`, which states no license. `tools/get_vectors.sh` downloads the
  page and checks its hash. The tests do that by themselves.
- **Other clients.** `docs/DESIGN.md` names those that were read, with their commits.
- **Rattle**, with its standard library, which ends up in the programs that you build. It is
  under the
  [Apache License 2.0](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/LICENSE).
