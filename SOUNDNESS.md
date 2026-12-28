# Formal verification in discv5-rattle: scope, assumptions, risks

This page says what the proofs are about, what they take for granted, and where they could
mislead you. What is only tested is in [docs/TESTS.md](docs/TESTS.md).

## What is proved

| Code | Claim | Where it is made |
|---|---|---|
| The programs `discover`, `vectors` and `ciphers`, with all they use of Rattle's library | No run has undefined behavior, and none panics, whatever the arguments, files and packets are | `#![never_panics]` in `src/never_panics.rt`, and in `src/main.rt` for `ciphers` |
| The nine crates in `crates/` | No function panics, and each one ends, whatever its input | `#![total]` in each `src/total.rt` |
| The ciphers in `crypto/`, which only `ciphers` uses | They compute what the standards define | The contracts of openssl-rattle, checked again here |

There are no unproved modules, no axioms, no foreign code and no `unsafe`. Both of these print
nothing:

```sh
grep -rnE "proved *=|unproved|axioms|cc_deps" --include=BUILD.bazel --include='*.antt' bin crates crypto tests
grep -rnE "\b(unsafe|extern)\b" --include='*.rs' --include='*.rt' bin crates crypto tests
```

Nor do these, so nothing is left out of the claims:

```sh
grep -L '^#!\[total\]' crates/*/src/total.rt
grep -L 'root = "src/total.rt"' crates/*/BUILD.bazel
grep -L '^#!\[never_panics\]' bin/discover/src/never_panics.rt tests/vectors/src/never_panics.rt tests/ciphers/src/main.rt
```

A program is proved if `bazel build //...` succeeds and the program is the same file as its
`.verdict`.

So no packet can stop a node that uses this by an overflow, a bad index or an endless loop.

## What isn't proved

| Property | What there is instead |
|---|---|
| It follows the protocol, and lookups find the closest nodes | Tests |
| AES, GCM, SHA-256, HKDF, Keccak and the curve in `crates/` are right | Published vectors. All but Keccak and the curve were also compared with the proved ones in `crypto`, in 20,000 cases each. |
| It keeps secrets | Nothing. In particular, signing and shared secrets on the curve take variable time. |
| It ends in good time | Functions are proved to end, but not how soon. Lists have limits, listed below. |
| It has enough memory | Nothing. Running out of it stops a program, which isn't a panic. |
| A hostile network can't mislead it | Tests of single attacks. Limits per range of addresses make it harder to fill a table, and not impossible. |
| What Cargo builds | Nothing. It relies on `rustc`. |

"Never panics" isn't "right". Where a sum or an index couldn't be shown to be fine, the code
drops the packet or goes on with a limit. That is meant for cases that can't come up, but
nothing proves that they can't.

## Known weak spots

- Packets have limits, and at most 256 handshakes can be open. Who sends enough packets from
  made-up addresses can keep new nodes from beginning one, and can keep requests of others from
  being answered. This node's own requests go on, and so do the answers to them.
- `discover` takes its keys and its seed from `/dev/urandom`. A caller of the library that
  gives the same seed twice for one key would repeat nonces, which breaks AES-GCM.
- Secrets aren't wiped from memory.
- Ten nodes can move the address in the local record, if they are more than half of those that
  voted on one of its kind, IPv4 or IPv6. Give `--ip` to rule that out.

| Limit | |
|---|--:|
| Sessions | 1,000 |
| Open handshakes that others began | 256 |
| Packets in a second from one address, and from all | 50 and 1,000 |
| Handshakes in a second from one address, and from all | 10 and 100 |
| Open requests per node | 8 |
| Lookups at once, and nodes that each one remembers | 8 and 200 |
| Nodes and spare ones per bucket | 16 and 10 |
| Silent endpoints | 1,000 |

## What the proofs take for granted

- **Rattle.** Its compiler's reading of the source, its model of x86-64-v3 processors and of
  Linux, and its proof checker, which is new. Rattle's
  [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  has the full lists, with known holes.
- **The build.** Bazel, its rules and its caches. For a result that matters, build once more
  with `bazel --output_base=/some/new/folder build //...`.
- **Honest sources.** Rattle doesn't defend against sources or build files that try to fool it.
