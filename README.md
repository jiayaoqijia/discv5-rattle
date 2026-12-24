# discv5-rattle

Node discovery for Ethereum, proved never to panic or have undefined behavior: node records
([EIP-778](https://eips.ethereum.org/EIPS/eip-778)) and the protocol
[discv5.1](https://github.com/ethereum/devp2p/blob/master/discovery/discv5/discv5.md), written in the
Rust dialect of [Rattle](https://github.com/anthropics/rattle), a language whose compiler
can prove the programs that it builds.

It is made for [eth-cl-rattle](https://github.com/alt-research/eth-cl-rattle), but it needs
nothing from there.

> **Warning.** This is a research project that nobody has audited, and Rattle is a research
> preview with known holes. The cryptography doesn't run in constant time.

| Claim | Basis |
|---|---|
| No run of `discover` has undefined behavior or panics, whatever comes from the network | **Proved** by Rattle, for the whole program |
| Each function in `crates/` ends, whatever its input | **Proved** |
| It speaks discv5.1 | **Tested** with all vectors of the specification, against six consensus clients, and on a public network. Not proved. |
| Its ciphers are right | **Tested** with published vectors, and compared with ciphers that are proved to be right. Not proved. |

[SOUNDNESS.md](SOUNDNESS.md) says what the proofs leave open, and
[docs/TESTS.md](docs/TESTS.md) how to repeat each test. The vectors themselves are not in the
repository, since their page has no license: `cargo test` downloads it.

## Finding nodes

With stable Rust, on Linux or macOS:

```sh
cargo build --release
target/release/discover --seconds 60 enr:-...
```

`discover` begins with the nodes that you give it, for example a network's published
bootnodes. It prints the record of each node that answers, one in a line, and says on
standard error how it goes. Meanwhile it is a full node of the protocol: it answers others,
and its table is one that they can ask.

| Option | |
|---|---|
| `--listen ADDRESS:PORT` | Where to listen, `0.0.0.0:9000` if not given |
| `--ip ADDRESS` | The address that others can reach. Without it, the record has none until ten nodes agree on what they see. |
| `--key FILE` | The secret key in hexadecimal. Without it, each run has a new one. |
| `--seconds N` | When to stop |
| `--fork DIGEST` | Print only consensus nodes on this fork |
| `--subnet N` | Print only nodes in this attestation subnet, or in any of several |
| `--all` | Also print nodes that were only named by others |

What Cargo builds has no proof. For that, see below.

## As a library

Nothing in `crates/` has a clock, a socket or a thread. The caller brings in packets and the
time in milliseconds, and takes out what is to be sent and what was found:

```rust
let mut discovery = Discovery::new(&secret, &record, &seed, settings);
loop {
    if let Some((from, packet)) = network.receive() {
        discovery.receive(now, &from, &packet);
    }
    discovery.tick(now); // about ten times in a second
    for (to, packet) in discovery.take_packets() {
        network.send(&to, &packet);
    }
    for found in discovery.take_found() {
        // records of nodes, ends of lookups, TALKREQ messages
    }
}
```

`bin/discover/src/commands.rs` is a whole example.

| Crate | What it has |
|---|---|
| `discv5` | The node: lookups, answers to others, upkeep of the table |
| `discv5_sessions` | Handshakes, sessions, requests and their timeouts |
| `discv5_table` | The Kademlia table: buckets, checks, limits per range of addresses |
| `discv5_wire` | Packets and messages, and the keys of a session |
| `enr` | Records, their text form, and what `eth2`, `attnets` and `syncnets` say |
| `discv5_rlp`, `discv5_hashes`, `discv5_aes`, `discv5_secp256k1` | RLP, Keccak-256, SHA-256 with HKDF, AES-128 with GCM, and the curve |

[docs/DESIGN.md](docs/DESIGN.md) explains the choices, and which client each idea was
learned from.

## Checking the proofs

This takes x86-64 Linux, [Bazel](https://bazel.build) and a checkout of Rattle next to this
one, at the commit that `MODULE.bazel` names. The first build also checks Rattle's own library,
which takes long.

```sh
bazel build //... && for p in bin/discover/discover tests/vectors/vectors tests/ciphers/ciphers; do
  cmp bazel-bin/$p bazel-bin/$p.verdict && echo "$p is proved"
done
```

A program is proved if the build succeeds and the program is the same file as its verdict.

## License

[GNU General Public License, version 3](LICENSE) only. [THIRD_PARTY.md](THIRD_PARTY.md) lists
what comes from elsewhere.
