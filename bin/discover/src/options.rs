// What the command line says.

use enr::Record;
use std::env;
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub const USAGE: &str = "usage: discover [OPTION]... ENR...

Finds nodes with Ethereum's discovery protocol v5.1, beginning with the given ones,
and prints the record of each that answers.

--listen ADDRESS:PORT  where to listen, 0.0.0.0:9000 if not given
--ip ADDRESS           the local address that others can reach. Without it, the
                       record has none until enough of them say what they see
--key FILE             the secret key in hexadecimal. Without it, a new one is used
--seconds N            when to stop. Without it, this runs until it is stopped
--fork DIGEST          print only nodes of the consensus layer whose `eth2` has these
                       four bytes, in hexadecimal
--subnet N             print only nodes in this attestation subnet. With several,
                       those in any of them
--all                  also print nodes that others named and that haven't answered";

pub struct Options {
    pub listen: SocketAddr,
    pub ip: Option<IpAddr>,
    pub secret: [u8; 32],
    /// What the random numbers are made of.
    pub seed: [u8; 32],
    pub seconds: Option<u64>,
    pub fork: Option<[u8; 4]>,
    pub subnets: Vec<usize>,
    pub prints_all: bool,
    pub bootnodes: Vec<Record>,
}

/// Random bytes from Linux.
fn random() -> Result<[u8; 32], String> {
    let fail = |error: std::io::Error| format!("/dev/urandom: {error}");
    let mut out = [0; 32];
    fs::File::open("/dev/urandom")
        .map_err(fail)?
        .read_exact(&mut out)
        .map_err(fail)?;
    Ok(out)
}

fn digit(letter: u8) -> Option<u8> {
    match letter {
        b'0'..=b'9' => Some(letter - b'0'),
        b'a'..=b'f' => Some(letter - b'a' + 10),
        b'A'..=b'F' => Some(letter - b'A' + 10),
        _ => None,
    }
}

/// Reads bytes in hexadecimal, with or without `0x`.
fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let text = text.trim();
    let digits = text.strip_prefix("0x").unwrap_or(text).as_bytes();
    let mut out = [0; N];
    let mut letters = digits.iter();
    for byte in out.iter_mut() {
        let high = digit(*letters.next()?)?;
        let low = digit(*letters.next()?)?;
        *byte = high << 4 | low;
    }
    if letters.next().is_some() {
        return None;
    }
    Some(out)
}

pub fn read() -> Result<Options, String> {
    let mut options = Options {
        listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 9000),
        ip: None,
        secret: random()?,
        seed: random()?,
        seconds: None,
        fork: None,
        subnets: Vec::new(),
        prints_all: false,
        bootnodes: Vec::new(),
    };
    let mut texts = Vec::new();
    for argument in env::args_os().skip(1) {
        match argument.into_string() {
            Ok(text) => texts.push(text),
            Err(_) => return Err("an argument isn't Unicode".to_string()),
        }
    }
    let mut arguments = texts.into_iter();
    while let Some(argument) = arguments.next() {
        if argument == "--all" {
            options.prints_all = true;
            continue;
        }
        if !argument.starts_with("--") {
            let record =
                Record::from_text(&argument).map_err(|error| format!("{argument}: {error:?}"))?;
            options.bootnodes.push(record);
            continue;
        }
        let Some(value) = arguments.next() else {
            return Err(format!("{argument} needs a value, or doesn't exist"));
        };
        let bad = || format!("{argument} can't be {value}");
        if argument == "--listen" {
            options.listen = value.parse().map_err(|_| bad())?;
        } else if argument == "--ip" {
            options.ip = Some(value.parse().map_err(|_| bad())?);
        } else if argument == "--key" {
            let text = fs::read_to_string(&value).map_err(|error| format!("{value}: {error}"))?;
            options.secret =
                from_hex(&text).ok_or_else(|| format!("{value} has no key of 32 bytes"))?;
        } else if argument == "--seconds" {
            options.seconds = Some(value.parse().map_err(|_| bad())?);
        } else if argument == "--fork" {
            options.fork = Some(from_hex(&value).ok_or_else(bad)?);
        } else if argument == "--subnet" {
            options.subnets.push(value.parse().map_err(|_| bad())?);
        } else {
            return Err(format!("there is no option {argument}"));
        }
    }
    Ok(options)
}
