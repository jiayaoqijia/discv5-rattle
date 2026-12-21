// The program: a node that looks for others all the time.

use crate::clock::since_1970;
use crate::network::{Network, address};
use crate::options::{self, Options, USAGE};
use crate::seen::Seen;
use discv5::{Discovery, Family, Found, Settings};
use enr::{Builder, Endpoint, Record, fork_id, has_bit};
use std::io::{Write, stderr, stdout};
use std::process::ExitCode;

/// How many milliseconds there are between two calls of `tick`, and between two lines
/// on how it goes.
const TICK: u64 = 100;
const REPORT: u64 = 10_000;
/// How many lookups run at once, and the fewest milliseconds from the start of one to
/// that of the next. Without a pause, a small network would be asked all the time.
const LOOKUPS: usize = 3;
const PAUSE: u64 = 1000;

fn milliseconds() -> u64 {
    let time = since_1970();
    time.as_secs()
        .saturating_mul(1000)
        .saturating_add(time.subsec_millis() as u64)
}

/// Prints a line. Unlike `println!`, this doesn't panic if nobody reads it.
fn print(text: &str) -> Result<(), String> {
    match stdout().write_all(format!("{text}\n").as_bytes()) {
        Ok(()) => Ok(()),
        Err(error) => Err(format!("can't print: {error}")),
    }
}

/// Says something that isn't a result.
fn say(text: &str) {
    // If nobody can hear it, there is nobody to tell.
    let _ = stderr().write_all(format!("{text}\n").as_bytes());
}

/// Whether the options ask for this node.
fn is_wanted(options: &Options, record: &Record) -> bool {
    if let Some(digest) = &options.fork {
        match fork_id(record) {
            Some(fork) if fork.digest == *digest => {}
            _ => return false,
        }
    }
    if options.subnets.is_empty() {
        return true;
    }
    for subnet in &options.subnets {
        if has_bit(record, b"attnets", *subnet) {
            return true;
        }
    }
    false
}

fn local_record(options: &Options) -> Result<Record, String> {
    // Later runs with the same key have higher numbers.
    let mut builder = Builder::new(since_1970().as_secs());
    let ip = match options.ip {
        Some(ip) => Some(ip),
        None if !options.listen.ip().is_unspecified() => Some(options.listen.ip()),
        None => None,
    };
    if let Some(address) = ip.and_then(address) {
        builder.set_endpoint(&Endpoint {
            address,
            port: options.listen.port(),
        });
    }
    match builder.sign(&options.secret, &options.seed) {
        Some(record) => Ok(record),
        None => Err("the secret key isn't in the range for keys".to_string()),
    }
}

fn run() -> Result<(), String> {
    let mut options = options::read()?;
    if options.bootnodes.is_empty() {
        return Err(USAGE.to_string());
    }
    let record = local_record(&options)?;
    let mut bootnodes = Vec::new();
    bootnodes.append(&mut options.bootnodes);
    let settings = Settings {
        family: if options.listen.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        },
        bootnodes,
        protocols: Vec::new(),
        may_move: options.ip.is_none(),
    };
    let mut network = Network::new(options.listen)?;
    let mut discovery = Discovery::new(&options.secret, &record, &options.seed, settings);
    say(&format!("this node is {}", record.to_text()));

    let mut named = Seen::new();
    let mut live = Seen::new();
    let mut sent = 0u64;
    let mut received = 0u64;
    let start = milliseconds();
    let mut next_tick = start;
    let mut next_lookup = start.saturating_add(PAUSE);
    let mut next_report = start.saturating_add(REPORT);
    loop {
        let packet = network.receive()?;
        let now = milliseconds();
        if let Some((from, bytes)) = packet {
            received = received.saturating_add(1);
            discovery.receive(now, &from, &bytes);
        }
        if now >= next_tick {
            next_tick = now.saturating_add(TICK);
            discovery.tick(now);
            if discovery.lookup_count() < LOOKUPS && now >= next_lookup {
                next_lookup = now.saturating_add(PAUSE);
                discovery.random_lookup(now);
            }
        }
        for (to, packet) in discovery.take_packets() {
            if network.send(&to, &packet) {
                sent = sent.saturating_add(1);
            }
        }
        for found in discovery.take_found() {
            match found {
                Found::Node(record) => {
                    let is_new = named.note(&record);
                    if is_new && options.prints_all && is_wanted(&options, &record) {
                        print(&record.to_text())?;
                    }
                }
                Found::Live(record) => show(&options, &mut live, &mut named, &record)?,
                Found::Lookup { closest, .. } => {
                    for record in &closest {
                        show(&options, &mut live, &mut named, record)?;
                    }
                }
                Found::Moved(record) => {
                    say(&format!("this node is now {}", record.to_text()));
                }
                _ => {}
            }
        }
        let time = now.saturating_sub(start) / 1000;
        let is_over = match options.seconds {
            Some(seconds) => time >= seconds,
            None => false,
        };
        if now >= next_report || is_over {
            next_report = now.saturating_add(REPORT);
            let (all, checked) = discovery.table().count();
            say(&format!(
                "{time} s: {} nodes answered, {} were named, {checked} of {all} in the table are checked, {} sessions, {sent} packets sent, {received} received",
                live.len(),
                named.len(),
                discovery.session_count(),
            ));
        }
        if is_over {
            return Ok(());
        }
    }
}

/// Prints the record of a node that answered, if it is a new one.
fn show(
    options: &Options,
    live: &mut Seen,
    named: &mut Seen,
    record: &Record,
) -> Result<(), String> {
    if !live.note(record) || !is_wanted(options, record) {
        return Ok(());
    }
    // With `--all`, it was printed when it was named.
    if options.prints_all && !named.note(record) {
        return Ok(());
    }
    print(&record.to_text())
}

pub fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            say(&error);
            ExitCode::FAILURE
        }
    }
}
