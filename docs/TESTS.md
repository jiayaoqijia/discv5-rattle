# Tests

What is proved is in [SOUNDNESS.md](../SOUNDNESS.md). This page is about the rest. All numbers
are of December 21, 2026, except those of `cargo test` and of what packets cost, which are of
December 29.

## With Cargo

```sh
cargo test --release
```

The first run downloads the page with the vectors of the packets, from a fixed commit of
[ethereum/devp2p](https://github.com/ethereum/devp2p), with `tools/get_vectors.sh`, which checks
its hash. The page has no license, so it isn't in this repository.

All 78 tests pass, on x86-64 Linux with rustc 1.100.1:

| Crate | Tests | Among them |
|---|--:|---|
| `discv5` | 27 | A network of 100 nodes that know one bootnode; one of 60 that loses a tenth of all packets and a third of its nodes; hostile answers; noise; few packets to nodes that are gone; new records in small networks; nodes with an endpoint of each kind, of which one is silent; limits for one address and for all; answers that get through whatever else comes |
| `discv5_wire` | 12 | All vectors, read and made; every prefix, every flipped bit; noise |
| `discv5_sessions` | 10 | A lost packet, forged packets, changed handshakes, handshakes that cross, a node that restarts, many strangers, limits |
| `discv5_secp256k1` | 6 | Known keys, the nonce of RFC 6979, signatures, shared secrets |
| `enr` | 6 | The example of EIP-778; every changed byte; 46 published bootnodes |
| `discv5_table` | 8 | Buckets, limits per range, checks, nodes that move |
| `discv5_hashes` | 4 | Published vectors, also of HKDF |
| `discv5_rlp` | 3 | Only the canonical encoding is read |
| `discv5_aes` | 2 | NIST SP 800-38A F.5.1, GCM test cases 1 to 4 |

The simulated networks say how many of the 16 closest nodes 20 lookups find. A bucket has room
for 16 nodes, so not each of the closest is always named:

```sh
cargo test --release -p discv5 network -- --nocapture
```

| Network | Found, of 320 |
|---|--:|
| 100 nodes, no loss | 318 |
| 60 nodes, 10% loss, a third gone | 315 |

`a_new_record_is_known_soon` and `checks_are_few` have networks in which nodes change their
records. In a longer run of the same, which is not among the tests, ten changes at different
moments took this long until all others had the new record, and all nodes together sent this
many checks in an hour without changes. No packets were lost:

| Nodes | Mean | Longest | Checks in an hour |
|--:|--:|--:|--:|
| 2 | 1.1 s | 9.1 s | 24 |
| 5 | 1.1 s | 9.1 s | 240 |
| 12 | 1.3 s | 9.1 s | 1,584 |
| 24 | 1.5 s | 9.1 s | 6,624 |

Before December 29, 2026, every answer put off the next check. Then nobody in the three smaller
networks had the new record after two hours, and with 24 nodes it took 341 seconds on average.

What packets cost that others send without being asked, in milliseconds of each second, on one
core of a Xeon at 2.2 GHz. Before the limits, 2,500 wrong handshakes in a second took all of it:

```sh
cargo test --release -p discv5 what_floods_cost -- --ignored --nocapture
```

| Packets | 2,500 in a second | Before | 20,000 in a second | Before |
|---|--:|--:|--:|--:|
| Handshakes with a wrong record | 4 | 359 | 14 | 2,796 |
| Handshakes with a wrong signature | 4 | 659 | 14 | 5,467 |
| Handshakes with a wrong message | 4 | 985 | 14 | 7,940 |
| Queries in a session | 7 | 348 | 18 | 2,914 |
| Long messages that can't be read | 3 | 131 | 14 | 1,081 |
| The same from many addresses | 41 | 166 | 53 | 1,309 |
| Handshakes with a wrong message from 120 addresses | 54 | 1,052 | 71 | 8,378 |

## The proved programs

`cargo test` tests what `rustc` builds. Two programs test what Rattle builds and proves:

```sh
bazel build //...
tools/get_vectors.sh
bazel-bin/tests/vectors/vectors build/discv5-wire-test-vectors.md
bazel-bin/tests/ciphers/ciphers
```

`vectors` runs the vectors of `discv5-wire-test-vectors.md` and the record of EIP-778. Then it
damages two packets and a record in every way that flips one bit or cuts the end off, and
looks up nodes in a network of 60:

```text
ok    ping packet
ok    WHOAREYOU packet
ok    handshake packet
ok    handshake packet with a record
ok    shared secret
ok    key derivation
ok    ID signature
ok    encryption
ok    record of EIP-778
of 4950 damaged packets and records, 0 were accepted
lookups in a network of 60 nodes found 319 of the 320 closest nodes
```

It also runs with
`cargo run --release -p vectors -- build/discv5-wire-test-vectors.md`, with the same output.

`ciphers` compares the AES, GCM, SHA-256 and HKDF of this repository with openssl-rattle's:

```text
of 20000 cases each, 0 differ for AES-CTR, 0 for AES-GCM, 0 for SHA-256 and HKDF
```

## Against six clients

In a private network of [Kurtosis](https://docs.kurtosis.com/install) with Lighthouse, Prysm,
Teku, Nimbus, Lodestar and Grandine:

```sh
kurtosis run --enclave discv5 github.com/ethpandaops/ethereum-package --args-file devnet/clients.yaml
tools/live.sh discv5 live 40
kurtosis enclave rm -f discv5
```

`tools/live.sh` starts six nodes of the proved `discover` for 40 seconds. Each knows only one
of the clients. All six found all 6 clients and all 5 of our other nodes:

```text
from lighthouse: 6 of 6 clients, 5 of 5 of our other nodes, 0 others
from prysm: 6 of 6 clients, 5 of 5 of our other nodes, 0 others
from teku: 6 of 6 clients, 5 of 5 of our other nodes, 0 others
from nimbus: 6 of 6 clients, 5 of 5 of our other nodes, 0 others
from lodestar: 6 of 6 clients, 5 of 5 of our other nodes, 0 others
from grandine: 6 of 6 clients, 5 of 5 of our other nodes, 0 others
```

Our nodes don't know each other at first, so the last number says that clients took them into
their tables and named them.

The images were those that the package picks by itself. `--fork` with the network's digest
printed all 6 clients, and with another digest none. `--subnet` printed exactly the clients
whose `attnets` have the subnet, in 10 tries.

Clients that filter packets count them per address. Many nodes behind one address get few
answers from Grandine, and a node on the Docker host is seen at a second address. So the script
gives each node a container of its own.

## On a public network

With the 19 bootnodes that
[hegota-devnet-0](https://github.com/ethpandaops/hegota-devnets) publishes:

```sh
curl -sO https://raw.githubusercontent.com/ethpandaops/hegota-devnets/master/network-configs/devnet-0/metadata/bootstrap_nodes.txt
bazel-bin/bin/discover/discover --seconds 180 $(grep enr: bootstrap_nodes.txt) > found.txt
```

In one run of three minutes, 16 of the 19 answered. In all, 405 nodes answered and 2,437 were
named, with 3,124 packets sent and 2,576 received. Many networks share this one table: 151 of
the 423 records printed have `eth2`, with 16 fork digests, and 16 of them are of the devnet's fork. The local node
learned its public address from the others. These numbers differ from run to run.

## Broken code

To see whether the proofs notice, three checks were taken out, one at a time. Each time,
`bazel build` refused the crate and named the function:

| Change | Refused |
|---|---|
| In `Packet::decode`, `plain[23..end]` in place of `get`, where the packet says what `end` is | `packet-impl-Packet-decode` |
| In `Table::bucket`, `distance(..) - 1` without the check for zero | `table-impl-Table-bucket` |
| In `Lookup::add`, a loop that goes on where it should stop | `lookup-impl-Lookup-add` |

`bytes[16..]` in place of `get` in `Packet::decode` is accepted, and rightly: the length was
checked just before.

## Not tested

- IPv6 between real nodes. Records and tests have IPv6 addresses, but no live run did.
- Days of running, or thousands of nodes that call.
- Fuzzing that is guided by coverage. The noise in the tests is random and always the same.
