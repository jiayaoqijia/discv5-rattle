# Contributing

Issues and pull requests are welcome.

## Before you send a change

```sh
cargo fmt --check
cargo clippy --release --all-targets
cargo test --release
cargo run --release -p vectors
bazel build //...    # if you have Rattle
```

There is no CI here. Please say which of these you ran, and what came out.

## Rules

- No dependencies, no `unsafe`, no axioms, no foreign code and no unproved modules. The
  claims in the [README](README.md) rest on this.
- Packets and records can be hostile. A bad one has to be dropped or give an error, and never
  a panic.
- All crates in `crates/` are proved never to panic and always to end. If the build refuses a
  change, `bazel run //crates/enr:enr.dev` names the line. Use `get` for an index and saturating
  arithmetic, since a caller's checks don't count in a function. A `while` needs its invariant
  in `proofs/Invariants.antt`, and a `for` mostly doesn't. Don't take `#![total]` out of
  `src/total.rt`.
- A module that is new in `src/lib.rs` goes into `src/total.rt` too, and one in `main.rs` into
  `never_panics.rt`. Neither has code of its own, except for the clock of `discover`.
- No clocks, sockets, threads or random numbers in the crates. The caller brings them in.
- Whatever others can make this node store needs a limit. So does whatever they can make it
  send.
- Write plain loops and short comments. The sources have to compile with stable `rustc` too,
  except for `crypto` and `tests/ciphers`.
- Don't change `crypto`. It is openssl-rattle's, and only a test uses it.
- Don't copy code from other clients. Ideas are fine, with credit in
  [docs/DESIGN.md](docs/DESIGN.md). Anything else that comes from elsewhere goes into
  [THIRD_PARTY.md](THIRD_PARTY.md), with its license.
- A bug fix comes with a test that fails without it.
- If a number in the documents changes, measure it again and say how.

By sending a change, you agree that it is under the
[GNU General Public License, version 3](LICENSE), like the rest.
