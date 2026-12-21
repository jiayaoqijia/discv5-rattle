// Runs the published vectors of discv5 and EIP-778, damaged packets, and a network of
// nodes in one process. The unit tests do the same and more, but only in Cargo's builds.
// This also runs as a program that Rattle built and proved.

mod checks;
mod network;
mod vectors;

use std::process::ExitCode;

fn main() -> ExitCode {
    checks::main()
}
