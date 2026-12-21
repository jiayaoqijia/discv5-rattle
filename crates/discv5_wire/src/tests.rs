use crate::vectors::{self, HANDSHAKE, PING, WHO, WITH_ENR};
use crate::*;
use discv5_secp256k1::{compress, expand, public_key, shared_point};
use enr::{Address, Builder, Endpoint, NodeId, Record, node_id};
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

const BLIND: [u8; 32] = [0x5a; 32];

fn hex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The page with the vectors. It isn't in the repository, so the first test downloads it.
fn page() -> &'static str {
    static PAGE: OnceLock<String> = OnceLock::new();
    PAGE.get_or_init(|| {
        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let path = format!("{root}/build/discv5-wire-test-vectors.md");
        if !Path::new(&path).exists() {
            let script = format!("{root}/tools/get_vectors.sh");
            let status = Command::new(script).status().unwrap();
            assert!(status.success(), "the vectors can't be downloaded");
        }
        std::fs::read_to_string(path).unwrap()
    })
}

/// A value by its name, and by how many of that name come before it.
fn value(name: &str, number: usize) -> Vec<u8> {
    hex(&vectors::value(page(), name, number).unwrap())
}

fn known<const N: usize>(name: &str, number: usize) -> [u8; N] {
    value(name, number).try_into().unwrap()
}

fn packet(number: usize) -> Vec<u8> {
    hex(&vectors::packet(page(), number).unwrap())
}

fn key_a() -> [u8; 32] {
    known("node-a-key", 0)
}

fn key_b() -> [u8; 32] {
    known("node-b-key", 0)
}

fn a() -> NodeId {
    known("src-node-id", 0)
}

fn b() -> NodeId {
    known("dest-node-id", 0)
}

/// What the WHOAREYOU packet asks to sign, with the sequence number at its end.
fn challenge() -> Vec<u8> {
    value("whoareyou.challenge-data", 0)
}

const NONCE: [u8; 12] = [0xff; 12];

fn ping(sequence: u64) -> Message {
    Message::Ping {
        id: vec![0, 0, 0, 1],
        sequence,
    }
}

const ZERO: Start = Start {
    iv: [0; 16],
    nonce: NONCE,
};

#[test]
fn the_keys_name_the_nodes() {
    assert_eq!(node_id(&public_key(&key_a(), &BLIND).unwrap()), a());
    assert_eq!(node_id(&public_key(&key_b(), &BLIND).unwrap()), b());
}

#[test]
fn vector_ping() {
    let bytes = packet(PING);
    let packet = Packet::decode(&b(), &bytes).unwrap();
    assert_eq!(packet.kind, Kind::Message { source: a() });
    assert_eq!(packet.nonce, NONCE);
    let text = decrypt(&packet, &[0; 16]).unwrap();
    assert_eq!(Message::decode(&text), Ok(ping(2)));
    let made = seal_message(&b(), &ZERO, &a(), &[0; 16], &ping(2).encode());
    assert_eq!(made, Some(bytes));
}

#[test]
fn vector_who_are_you() {
    let bytes = packet(WHO);
    let packet = Packet::decode(&b(), &bytes).unwrap();
    let id_nonce = known("whoareyou.id-nonce", 0);
    let kind = Kind::WhoAreYou {
        id_nonce,
        sequence: 0,
    };
    assert_eq!(packet.kind, kind);
    assert_eq!(packet.start, challenge());
    let start = Start {
        iv: [0; 16],
        nonce: known("whoareyou.request-nonce", 0),
    };
    let made = who_are_you(&b(), &start, &id_nonce, 0);
    assert_eq!(made, (bytes, challenge()));
}

/// Reads and makes one of the two handshake packets.
fn handshake(number: usize, has_record: bool) {
    let bytes = packet(number);
    // The WHOAREYOU packet comes before these, and the ping has a key too.
    let challenge = value("whoareyou.challenge-data", number - 1);
    let read_key = known("read-key", number - 1);
    let packet = Packet::decode(&b(), &bytes).unwrap();
    let Kind::Handshake {
        source,
        signature,
        ephemeral_key,
        record,
    } = &packet.kind
    else {
        panic!("not a handshake");
    };
    assert_eq!(*source, a());
    assert_eq!(*ephemeral_key, known("ephemeral-pubkey", 0));
    let node = public_key(&key_a(), &BLIND).unwrap();
    assert!(check_signature(
        signature,
        &node,
        &challenge,
        ephemeral_key,
        &b()
    ));
    let keys = recover_keys(&key_b(), ephemeral_key, &challenge, &a(), &b(), &BLIND).unwrap();
    assert_eq!(keys.initiator, read_key);
    let message = decrypt(&packet, &keys.initiator).unwrap();
    assert_eq!(Message::decode(&message), Ok(ping(1)));
    assert_eq!(record.is_empty(), !has_record);
    if has_record {
        assert_eq!(*Record::decode(record).unwrap().id(), a());
    }

    // And now the same packet from the other side.
    let other = public_key(&key_b(), &BLIND).unwrap();
    let secret = known("ephemeral-key", 0);
    let keys = derive_keys(&secret, &other, &challenge, &a(), &b(), &BLIND).unwrap();
    let signature = challenge_signature(&key_a(), &challenge, ephemeral_key, &b(), &BLIND).unwrap();
    let made = seal_handshake(
        &b(),
        &ZERO,
        &a(),
        &signature,
        ephemeral_key,
        record,
        &keys.initiator,
        &ping(1).encode(),
    );
    assert_eq!(made, Some(bytes));
}

#[test]
fn vector_handshake() {
    handshake(HANDSHAKE, false);
}

#[test]
fn vector_handshake_with_record() {
    handshake(WITH_ENR, true);
}

#[test]
fn vector_shared_secret() {
    let public = expand(&known("public-key", 0)).unwrap();
    let shared = shared_point(&known("secret-key", 0), &public, &BLIND);
    assert_eq!(shared, Some(known("shared-secret", 0)));
}

#[test]
fn vector_key_derivation() {
    let other = expand(&known("dest-pubkey", 0)).unwrap();
    // Two packets have such a key as well.
    let secret = known("ephemeral-key", 2);
    let data = value("challenge-data", 0);
    let keys = derive_keys(&secret, &other, &data, &a(), &b(), &BLIND);
    let known = Keys {
        initiator: known("initiator-key", 0),
        recipient: known("recipient-key", 0),
    };
    assert_eq!(keys, Some(known));
}

#[test]
fn vector_signature() {
    let secret = known("static-key", 0);
    let data = value("challenge-data", 1);
    let public = known("ephemeral-pubkey", 2);
    let signature = known("id-signature", 0);
    let made = challenge_signature(&secret, &data, &public, &b(), &BLIND);
    assert_eq!(made, Some(signature));
    let key = public_key(&secret, &BLIND).unwrap();
    let check = |key, id| check_signature(&signature, key, &data, &public, &id);
    assert!(check(&key, b()));
    assert!(!check(&key, a()));
    assert!(compress(&key) != public);
}

#[test]
fn vector_encryption() {
    let key = known("encryption-key", 0);
    // Three packets have a nonce as well.
    let nonce = known("nonce", 3);
    let mut text = value("pt", 0);
    let tag = discv5_aes::seal(&key, &nonce, &value("ad", 0), &mut text).unwrap();
    assert_eq!([&text[..], &tag].concat(), value("message-ciphertext", 0));
}

/// Every prefix of the packets, every flipped bit, and noise of every length. None
/// of them may be taken for the packet that was sent.
#[test]
fn malformed_packets() {
    let read = |bytes: &[u8], key: &[u8; 16]| {
        let packet = Packet::decode(&b(), bytes).ok()?;
        decrypt(&packet, key)
    };
    for (number, key) in [(PING, 0), (WITH_ENR, 2)] {
        let good = packet(number);
        let key = known("read-key", key);
        assert!(read(&good, &key).is_some());
        for cut in 0..good.len() {
            assert_eq!(read(&good[..cut], &key), None);
        }
        for bit in 0..8 * good.len() {
            let mut bad = good.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(read(&bad, &key), None, "bit {bit}");
        }
        assert_eq!(read(&[&good[..], &[0]].concat(), &key), None);
    }
    let who = packet(WHO);
    for cut in 0..who.len() {
        assert!(Packet::decode(&b(), &who[..cut]).is_err());
    }
    let mut state = 1u64;
    for length in 0..1400 {
        let noise: Vec<u8> = (0..length)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 56) as u8
            })
            .collect();
        assert!(Packet::decode(&b(), &noise).is_err());
    }
    // For another node.
    assert_eq!(
        Packet::decode(&a(), &packet(PING)),
        Err(PacketError::NotForUs)
    );
}

/// Headers whose mask is right, but whose content isn't.
#[test]
fn malformed_headers() {
    let packet = |change: &dyn Fn(&mut Vec<u8>), number: usize, extra: usize| {
        let bytes = packet(number);
        let mut plain = bytes[16..].to_vec();
        let mask = |data: &mut [u8]| {
            let key = b()[..16].try_into().unwrap();
            discv5_aes::mask(&key, &[0; 16], data);
        };
        mask(&mut plain);
        change(&mut plain);
        mask(&mut plain);
        plain.extend(vec![0; extra]);
        Packet::decode(&b(), &[&[0; 16][..], &plain].concat()).err()
    };
    use PacketError::*;
    let none = |_: &mut Vec<u8>| {};
    assert_eq!(packet(&none, PING, 0), None);
    assert_eq!(packet(&none, PING, 1280 - 95), None);
    assert_eq!(packet(&none, PING, 1281 - 95), Some(TooLong));
    assert_eq!(packet(&none, WHO, 1), Some(Unsupported));
    assert_eq!(packet(&|p| p[0] ^= 1, PING, 0), Some(NotForUs));
    assert_eq!(packet(&|p| p[7] = 2, PING, 0), Some(UnknownVersion));
    assert_eq!(packet(&|p| p[8] = 3, PING, 0), Some(UnknownKind));
    assert_eq!(packet(&|p| p[22] = 31, PING, 0), Some(WrongLength));
    assert_eq!(packet(&|p| p[21] = 0xff, PING, 0), Some(WrongLength));
    assert_eq!(packet(&|p| p[22] = 23, WHO, 0), Some(WrongLength));
    assert_eq!(packet(&|p| p[22] = 33, HANDSHAKE, 0), Some(WrongLength));
    assert_eq!(packet(&|p| p[22] = 130, HANDSHAKE, 0), Some(WrongLength));
    assert_eq!(
        packet(&|p| p[23 + 32] = 65, HANDSHAKE, 0),
        Some(Unsupported)
    );
}

#[test]
fn messages_come_back() {
    let id = vec![1, 2, 3];
    let endpoint = Endpoint {
        address: Address::V4([127, 0, 0, 1]),
        port: 9000,
    };
    let mut builder = Builder::new(3);
    builder.set_endpoint(&endpoint);
    let record = builder.sign(&key_a(), &BLIND).unwrap();
    let messages = [
        ping(u64::MAX),
        Message::Pong {
            id: id.clone(),
            sequence: 0,
            address: Address::V6([7; 16]),
            port: 65535,
        },
        Message::Pong {
            id: Vec::new(),
            sequence: 1,
            address: endpoint.address,
            port: endpoint.port,
        },
        Message::FindNode {
            id: id.clone(),
            distances: vec![0, 256, 255],
        },
        Message::Nodes {
            id: id.clone(),
            total: 2,
            records: vec![record.encoding().to_vec(); 3],
        },
        Message::TalkRequest {
            id: id.clone(),
            protocol: b"history".to_vec(),
            request: vec![0; 300],
        },
        Message::TalkResponse {
            id: vec![9; 8],
            response: Vec::new(),
        },
    ];
    for message in &messages {
        let bytes = message.encode();
        assert_eq!(Message::decode(&bytes).as_ref(), Ok(message));
        for cut in 0..bytes.len() {
            assert!(Message::decode(&bytes[..cut]).is_err());
        }
        assert!(Message::decode(&[&bytes[..], &[0]].concat()).is_err());
        // Any change has to be refused or give another message, and never a panic.
        for bit in 0..8 * bytes.len() {
            let mut bad = bytes.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(Message::decode(&bad).as_ref() != Ok(message));
        }
    }
    assert!(messages[1].answers(&messages[0]) && !messages[4].answers(&messages[0]));
    assert_eq!(
        Message::decode(&[7, 0xc0]),
        Err(MessageError::UnknownType(7))
    );
    let long = Message::Ping {
        id: vec![1; 9],
        sequence: 1,
    };
    assert_eq!(Message::decode(&long.encode()), Err(MessageError::LongId));
}
