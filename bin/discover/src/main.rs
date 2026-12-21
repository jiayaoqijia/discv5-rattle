// Finds nodes with Ethereum's discovery protocol v5.1, and prints their records.

mod commands;
mod network;
mod options;
mod seen;

/// The time. `never_panics.rt` has this with a call that Rust's library doesn't have.
mod clock {
    use std::time::{Duration, UNIX_EPOCH};

    /// The time since 1970, or zero if Linux doesn't say.
    pub fn since_1970() -> Duration {
        match UNIX_EPOCH.elapsed() {
            Ok(time) => time,
            Err(_) => Duration::ZERO,
        }
    }
}

use std::process::ExitCode;

fn main() -> ExitCode {
    commands::main()
}
