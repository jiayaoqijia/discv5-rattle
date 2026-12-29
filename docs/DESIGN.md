# Design

The code is written anew from the specifications. It learns from all the clients, and this
page says what from whom.

## Layers

```
bin/discover        the socket, the clock, the options
crates/discv5       the node: lookups, answers, votes on the own address
crates/discv5_sessions   handshakes, sessions, requests, timeouts
crates/discv5_table      buckets, checks, limits per range
crates/discv5_wire       packets, messages, keys
crates/enr               records
```

Everything in `crates/` takes the time and the packets as arguments and hands out packets and
events. So a test can run a hundred nodes in one thread with a clock of its own, and a proof
that each function ends needs no assumption about threads or the network.

## What was learned, and from whom

| Idea | Learned from | Where it is here |
|---|---|---|
| Sessions and requests apart from the table and the lookups | sigp/discv5 (its handler and its service) | `discv5_sessions`, `discv5` |
| A small protocol without threads | nim-eth | All crates |
| A session belongs to a node ID and an endpoint, 1,000 at most | sigp/discv5 | `sessions.rs` |
| Requests time out after a second and are sent once more; 3 nodes are asked at once, and 16 are the result | sigp/discv5, go-ethereum | `calls.rs`, `lookup.rs` |
| A WHOAREYOU counts only from the endpoint that was asked, and a second one ends the request | sigp/discv5 | `sessions.rs` |
| After a handshake, other open requests are sent again under the new keys | sigp/discv5 | `sessions.rs` |
| The old reading key stays for a while, for handshakes that cross | sigp/discv5, go-ethereum | `Session::old_read_key` |
| A WHOAREYOU that is still open is sent again and not replaced, so nobody can break a handshake by sending noise | nim-eth, sigp/discv5 | `sessions.rs` |
| Each WHOAREYOU has one answer: after a handshake that is wrong, it is no longer open | go-ethereum, nim-eth | `sessions.rs` |
| A limit on the packets from one address and on those from all, which answers to this node's own requests don't count for | sigp/discv5 (its filter), Lodestar (its rate limiter) | `limits.rs` |
| At most 8 open requests per node | nim-eth | `calls.rs` |
| A nonce is a counter and a random part | go-ethereum | `sessions.rs` |
| 3 records in a NODES message, so that it fits in 1,280 bytes | nim-eth | `discovery.rs` |
| 16 records in an answer | go-ethereum | The same |
| A lookup asks for the target's distance and the two next to it | nim-eth, go-ethereum | `lookup.rs` |
| Records in an answer count only if they are at a distance that was asked for, new, and at an address that the sender may name; ports up to 1,024 are refused | go-ethereum, nim-eth | `Discovery::read_records`, `Address::may_name` |
| Spare nodes for each bucket, 10 at most, which count for the limits per range too | go-ethereum, nim-eth | `table.rs` |
| 10 nodes per /24 in the table and 2 in a bucket, except in private networks | go-ethereum, sigp/discv5, nim-eth | `table.rs` |
| A node that fails loses two thirds of its credit, and goes at zero | go-ethereum | `Table::failed` |
| Only nodes that answered are named to others | go-ethereum | `Table::at_distance` |
| A node that calls gets into the table only if its record has the endpoint that it calls from | sigp/discv5 | `Discovery::work` |
| Only a PONG puts off the next check, and its number says whether to ask for the record | go-ethereum, sigp/discv5 | `Table::answered`, `Discovery::compare` |
| A PING to all nodes when the local record changes | sigp/discv5 and Lodestar's discv5, which do so when their address changes | `Table::next_due` |
| Ten votes from PONG messages move the local record | sigp/discv5 | `votes.rs` |
| A lookup every five minutes, for the local ID and for random ones in turn | nim-eth | `Discovery::refresh` |
| The bootnodes come back into a table that has too few nodes | Teku | The same |
| Filters by fork and by subnet on what a lookup finds | Lighthouse, Prysm | `enr::fork_id`, `enr::has_bit`, `discover --fork`, `--subnet` |
| Bitfields of a wrong length are read as far as they go | Lodestar | `enr/src/beacon.rs` |

Read were [devp2p](https://github.com/ethereum/devp2p) at `9a2eb4d`,
[sigp/discv5](https://github.com/sigp/discv5) at `c899688`,
[nim-eth](https://github.com/status-im/nim-eth) at `cbedf21`,
[go-ethereum](https://github.com/ethereum/go-ethereum) at `5098f6b`,
[Lighthouse](https://github.com/sigp/lighthouse) at `57c2abc`,
[Prysm](https://github.com/OffchainLabs/prysm) at `b469a26`,
[Teku](https://github.com/Consensys/teku) at `019ea0b` and
[Lodestar](https://github.com/ChainSafe/lodestar) at `02a513b`,
and for the limits, the checks and the choice between two endpoints, Teku's
[discovery](https://github.com/Consensys/discovery) at `b717cef` and Lodestar's
[discv5](https://github.com/ChainSafe/discv5) at `58175d6`, and later versions of sigp/discv5
(`83442b7`), nim-eth (`66c6d2c`) and go-ethereum (`3c308e7`).

## Choices of our own

**Limits.** What a packet costs depends on its kind: a handshake takes up to three
multiplications on the curve, which is as much as dozens of other packets. So there are two
limits for each address and two for all addresses together:

| | At once | Then in a second |
|---|--:|--:|
| Packets from one address | 100 | 50 |
| Packets from all | 500 | 1,000 |
| Handshakes from one address | 20 | 10 |
| Handshakes from all | 100 | 100 |

What is more is dropped before anything is decoded, or for a handshake before a signature is
checked. Nobody is banned, since a sender can make up its address. Dozens of nodes can share
an address, and an IPv6 network of 64 bits counts as one, since one user has all of it.

If this node has asked an endpoint, the next 34 packets from there are looked at in any case,
which is room for the 16 messages of an answer twice. Those among them that turn out to be
requests, handshakes or unreadable count all the same. So a node that was asked can answer,
whatever others at its address send. If it is asked again at its other endpoint, the same holds
for that one.

The limits for addresses are 4,096 times of eight bytes, and a hash with a secret says which
one is an address's. So they never grow, and nobody can choose an address to share one with
another. See `limits.rs`. `Limits` is public, for programs that read the socket on a thread of
its own and drop floods there.

**Silent endpoints.** Nodes that are gone stay in the tables of others for a while, and
each lookup hears of them again. In a first version of this code, a node that looked up
something every second sent each of them up to 98 packets in a minute, and anyone could have
aimed those by naming an address. Now lookups and the table leave an endpoint out after it fails, for 10
seconds and then twice as long each time, up to five minutes. An answer ends that. In the same
test there are now 18 packets. See `silent.rs`.

**Checks.** The table pings a node 10 seconds after it answered, then after 20, and so on up
to five minutes. New nodes are proved to be there soon, and old ones cost little. Only a PONG
puts the next check off, since no other answer says which record a node has: in a small network
the nodes answer each other's lookups all the time, and then nobody would ever send a PING. A
PING tells the number of the local record, and who has an older one asks for it. So when the
local record changes, all nodes are due at once, but none twice within 10 seconds, and at most
four begin at each tick. [TESTS.md](TESTS.md) has the times.

**Two endpoints.** A record can have one over IPv4 and one over IPv6. A node that calls gets into
the table if its record has the endpoint that it calls from, whichever of the two that is. With
`Family::Both`, a node with two is asked over IPv4 first, since a socket for both says nothing
about whether the network behind it has IPv6 too. If it is silent, the same request goes to its
other endpoint, and the table keeps that one while it answers. So a request to a node that is
gone takes four seconds and not two if it has both. The second endpoint counts as named by the
node at the first one, so a record with a public and a private address has nobody send packets
into their own network. A move counts for the limits per range. None of the other clients goes on
at the second endpoint, as far as we have seen.

**Random numbers.** The library never asks for any. The caller brings a seed once, and
`random.rs` hashes it with a counter.

**The ciphers.** openssl-rattle has AES-GCM and HKDF with proofs that they compute what the
standards define, but in Rattle's own syntax, which `rustc` doesn't read. The crates here have
to build with both, so they have ciphers of their own, and `tests/ciphers` compares the two. A
program that contains both has to share `sha256` and the other names in `crypto` with whatever
else uses openssl-rattle, since a name can be there only once.

**The curve.** Whoever has the secret key signs and multiplies with it in variable time. A
random number splits the secret in two each time, which makes measurements less useful, but is
no proof against them. The key only names a node; nothing is paid with it.

## What isn't there

- Bans. sigp/discv5 has them for addresses that go over its limits.
- Topics. The specification of v5.1 has no messages for them yet.
- The choice of which peers to connect to. That is for the node that uses this.
- A database of nodes across restarts. The caller can keep the records that it gets, and give
  them as bootnodes.
