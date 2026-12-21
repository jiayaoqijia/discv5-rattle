use crate::network;
use crate::vectors::{self, HANDSHAKE, PING, WHO, WITH_ENR};
use discv5_secp256k1::{expand, public_key, shared_point};
use discv5_wire::{
    Keys, Kind, Message, Packet, Start, challenge_signature, check_signature, decrypt, derive_keys,
    recover_keys, seal_handshake, seal_message, who_are_you,
};
use enr::{Address, Endpoint, NodeId, Record, node_id};
use std::env;
use std::fs;
use std::io::{Write, stderr, stdout};
use std::process::ExitCode;

/// The example of EIP-778.
const RECORD: &str = "enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0gmlwhH8AAAGJc2VjcDI1NmsxoQPKY0yuDUmstAHYpMa2_oxVtw0RW_QAdpzBQA8yWM0xOIN1ZHCCdl8";

const BLIND: [u8; 32] = [0x5a; 32];

fn digit(letter: u8) -> u8 {
    match letter {
        b'0'..=b'9' => letter - b'0',
        b'a'..=b'f' => letter - b'a' + 10,
        _ => 0,
    }
}

fn hex(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut letters = text.as_bytes().iter();
    while let (Some(high), Some(low)) = (letters.next(), letters.next()) {
        out.push(digit(*high) << 4 | digit(*low));
    }
    out
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    let mut out = [0; N];
    for (to, from) in out.iter_mut().zip(&hex(text)) {
        *to = *from;
    }
    out
}

/// The page with the vectors.
struct Page {
    text: String,
}

impl Page {
    /// A value by its name, and by how many of that name come before it. It is empty if the
    /// page doesn't have it, and then the check fails.
    fn bytes(&self, name: &str, number: usize) -> Vec<u8> {
        hex(&vectors::value(&self.text, name, number).unwrap_or_default())
    }

    fn array<const N: usize>(&self, name: &str, number: usize) -> [u8; N] {
        array(&vectors::value(&self.text, name, number).unwrap_or_default())
    }

    fn packet(&self, number: usize) -> Vec<u8> {
        hex(&vectors::packet(&self.text, number).unwrap_or_default())
    }

    fn node_a(&self) -> NodeId {
        self.array("src-node-id", 0)
    }

    fn node_b(&self) -> NodeId {
        self.array("dest-node-id", 0)
    }
}

fn ping(sequence: u64) -> Message {
    Message::Ping {
        id: vec![0, 0, 0, 1],
        sequence,
    }
}

const START: Start = Start {
    iv: [0; 16],
    nonce: [0xff; 12],
};

fn ping_packet(page: &Page) -> Option<bool> {
    let (a, b, known) = (page.node_a(), page.node_b(), page.packet(PING));
    let key = page.array("read-key", 0);
    let packet = Packet::decode(&b, &known).ok()?;
    let text = decrypt(&packet, &key)?;
    let made = seal_message(&b, &START, &a, &key, &ping(2).encode())?;
    Some(
        packet.kind == Kind::Message { source: a }
            && Message::decode(&text) == Ok(ping(2))
            && made == known,
    )
}

fn who_packet(page: &Page) -> Option<bool> {
    let (b, known) = (page.node_b(), page.packet(WHO));
    let packet = Packet::decode(&b, &known).ok()?;
    let id_nonce = page.array("whoareyou.id-nonce", 0);
    let start = Start {
        iv: [0; 16],
        nonce: page.array("whoareyou.request-nonce", 0),
    };
    let (made, signed) = who_are_you(&b, &start, &id_nonce, 0);
    let kind = Kind::WhoAreYou {
        id_nonce,
        sequence: 0,
    };
    let challenge = page.bytes("whoareyou.challenge-data", 0);
    Some(packet.kind == kind && made == known && signed == challenge)
}

/// Reads and makes one of the two handshake packets. `before` says how many come before it
/// that have a key to read them, and how many that have a challenge.
fn handshake(page: &Page, number: usize, before: usize) -> Option<bool> {
    let (a, b, known) = (page.node_a(), page.node_b(), page.packet(number));
    let packet = Packet::decode(&b, &known).ok()?;
    let Kind::Handshake {
        source,
        signature,
        ephemeral_key,
        record,
    } = &packet.kind
    else {
        return None;
    };
    let signed = page.bytes("whoareyou.challenge-data", before);
    let (secret_a, secret_b) = (page.array("node-a-key", 0), page.array("node-b-key", 0));
    let key_a = public_key(&secret_a, &BLIND)?;
    let key_b = public_key(&secret_b, &BLIND)?;
    let keys = recover_keys(&secret_b, ephemeral_key, &signed, &a, &b, &BLIND)?;
    let message = decrypt(&packet, &keys.initiator)?;
    if *source != a
        || node_id(&key_a) != a
        || node_id(&key_b) != b
        || !check_signature(signature, &key_a, &signed, ephemeral_key, &b)
        || keys.initiator != page.array::<16>("read-key", before)
        || Message::decode(&message) != Ok(ping(1))
    {
        return Some(false);
    }
    let ephemeral = page.array("ephemeral-key", 0);
    let keys = derive_keys(&ephemeral, &key_b, &signed, &a, &b, &BLIND)?;
    let signature = challenge_signature(&secret_a, &signed, ephemeral_key, &b, &BLIND)?;
    let made = seal_handshake(
        &b,
        &START,
        &a,
        &signature,
        ephemeral_key,
        record,
        &keys.initiator,
        &ping(1).encode(),
    )?;
    Some(made == known)
}

fn shared_secret(page: &Page) -> Option<bool> {
    let public = expand(&page.array("public-key", 0))?;
    let made = shared_point(&page.array("secret-key", 0), &public, &BLIND)?;
    Some(made == page.array::<33>("shared-secret", 0))
}

fn key_derivation(page: &Page) -> Option<bool> {
    let made = derive_keys(
        // Two packets have such a key as well.
        &page.array("ephemeral-key", 2),
        &expand(&page.array("dest-pubkey", 0))?,
        &page.bytes("challenge-data", 0),
        &page.node_a(),
        &page.node_b(),
        &BLIND,
    )?;
    let known = Keys {
        initiator: page.array("initiator-key", 0),
        recipient: page.array("recipient-key", 0),
    };
    Some(made == known)
}

fn signature(page: &Page) -> Option<bool> {
    let made = challenge_signature(
        &page.array("static-key", 0),
        &page.bytes("challenge-data", 1),
        &page.array("ephemeral-pubkey", 2),
        &page.node_b(),
        &BLIND,
    )?;
    Some(made == page.array::<64>("id-signature", 0))
}

fn encryption(page: &Page) -> Option<bool> {
    let mut text = page.bytes("pt", 0);
    let tag = discv5_aes::seal(
        &page.array("encryption-key", 0),
        // Three packets have a nonce as well.
        &page.array("nonce", 3),
        &page.bytes("ad", 0),
        &mut text,
    )?;
    text.extend_from_slice(&tag);
    Some(text == page.bytes("message-ciphertext", 0))
}

fn record() -> Option<bool> {
    let record = Record::from_text(RECORD).ok()?;
    let id = "a448f24c6d18e575453db13171562b71999873db5b286df957af199ec94617f7";
    let endpoint = Endpoint {
        address: Address::V4([127, 0, 0, 1]),
        port: 30303,
    };
    Some(
        *record.id() == array::<32>(id)
            && record.sequence() == 1
            && record.endpoint4() == Some(endpoint)
            && record.to_text() == RECORD,
    )
}

/// How many damaged packets and records there were, and how many were accepted.
fn damaged(page: &Page) -> (usize, usize) {
    let mut count = 0usize;
    let mut accepted = 0usize;
    let node = page.node_b();
    let cases = [
        (page.packet(PING), page.array("read-key", 0), false),
        (page.packet(WITH_ENR), page.array("read-key", 2), false),
        (
            match Record::from_text(RECORD) {
                Ok(record) => record.encoding().to_vec(),
                Err(_) => Vec::new(),
            },
            [0; 16],
            true,
        ),
    ];
    for (good, key, is_record) in &cases {
        let accepts = |bytes: &[u8]| {
            if *is_record {
                return Record::decode(bytes).is_ok();
            }
            match Packet::decode(&node, bytes) {
                Ok(packet) => decrypt(&packet, key).is_some(),
                Err(_) => false,
            }
        };
        for at in 0..good.len() {
            let mut bad = Vec::new();
            bad.extend_from_slice(good.get(..at).unwrap_or(&[]));
            count = count.saturating_add(1);
            accepted = accepted.saturating_add(accepts(&bad) as usize);
            for bit in 0..8u32 {
                let mut bad = good.clone();
                if let Some(byte) = bad.get_mut(at) {
                    *byte ^= 1 << (bit % 8);
                }
                count = count.saturating_add(1);
                accepted = accepted.saturating_add(accepts(&bad) as usize);
            }
        }
    }
    (count, accepted)
}

fn print(text: &str) -> bool {
    stdout().write_all(format!("{text}\n").as_bytes()).is_ok()
}

/// Reads the page that the only argument names.
fn read_page() -> Result<Page, String> {
    let mut arguments = env::args_os().skip(1);
    let Some(path) = arguments.next().and_then(|path| path.into_string().ok()) else {
        return Err("usage: vectors build/discv5-wire-test-vectors.md\n\ntools/get_vectors.sh downloads the page.".to_string());
    };
    let bytes = fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
    match String::from_utf8(bytes) {
        Ok(text) => Ok(Page { text }),
        Err(_) => Err(format!("{path} isn't text")),
    }
}

pub fn main() -> ExitCode {
    let page = match read_page() {
        Ok(page) => page,
        Err(error) => {
            // If nobody can hear it, there is nobody to tell.
            let _ = stderr().write_all(format!("{error}\n").as_bytes());
            return ExitCode::FAILURE;
        }
    };
    let results = [
        ("ping packet", ping_packet(&page)),
        ("WHOAREYOU packet", who_packet(&page)),
        ("handshake packet", handshake(&page, HANDSHAKE, 1)),
        (
            "handshake packet with a record",
            handshake(&page, WITH_ENR, 2),
        ),
        ("shared secret", shared_secret(&page)),
        ("key derivation", key_derivation(&page)),
        ("ID signature", signature(&page)),
        ("encryption", encryption(&page)),
        ("record of EIP-778", record()),
    ];
    let mut is_good = true;
    for (name, result) in &results {
        let is_right = *result == Some(true);
        is_good = is_good && is_right;
        print(&format!(
            "{} {name}",
            if is_right { "ok   " } else { "WRONG" }
        ));
    }
    let (count, accepted) = damaged(&page);
    is_good = is_good && accepted == 0 && count > 0;
    print(&format!(
        "of {count} damaged packets and records, {accepted} were accepted"
    ));
    let (right, all) = network::run();
    // A bucket has no room for all nodes, so a few of the closest can be missed.
    is_good = is_good && right.saturating_mul(20) >= all.saturating_mul(19) && all > 0;
    is_good = print(&format!(
        "lookups in a network of {} nodes found {right} of the {all} closest nodes",
        network::NODES
    )) && is_good;
    if is_good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
