// What a node does for others who send more than they should.

use crate::*;
use discv5_sessions::{Ask, Event, MOST_CHALLENGES, Sessions, TIMEOUT};
use discv5_wire::{
    Keys, Kind, Message, Packet, Start, challenge_signature, derive_keys, seal_handshake,
    seal_message,
};
use enr::{Address, Builder, Endpoint, Record};

fn at(address: [u8; 4], port: u16) -> Endpoint {
    Endpoint {
        address: Address::V4(address),
        port,
    }
}

fn node() -> Discovery {
    let secret = [0x77; 32];
    let mut builder = Builder::new(1);
    builder.set_endpoint(&at([10, 0, 0, 1], 9000));
    let record = builder.sign(&secret, &[1; 32]).unwrap();
    let settings = Settings {
        family: Family::Both,
        bootnodes: Vec::new(),
        protocols: Vec::new(),
        may_move: false,
    };
    Discovery::new(&secret, &record, &[3; 32], settings)
}

/// Someone who makes each packet by hand.
struct Stranger {
    secret: [u8; 32],
    record: Record,
    from: Endpoint,
    count: u64,
}

/// What is wrong with a handshake.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Fault {
    None,
    /// The record that comes with it isn't signed by its key.
    Record,
    /// The answer to the challenge isn't signed by the record's key.
    Signature,
    /// All signatures are right, but the message can't be decrypted.
    Message,
}

impl Stranger {
    fn new(number: u64, from: Endpoint) -> Stranger {
        let mut secret = [1; 32];
        secret[..8].copy_from_slice(&number.to_be_bytes());
        let mut builder = Builder::new(1);
        builder.set_endpoint(&from);
        Stranger {
            secret,
            record: builder.sign(&secret, &[1; 32]).unwrap(),
            from,
            count: 0,
        }
    }

    fn start(&mut self) -> Start {
        self.count += 1;
        let mut nonce = [0; 12];
        nonce[..8].copy_from_slice(&self.count.to_be_bytes());
        Start { iv: [9; 16], nonce }
    }

    /// A packet that a node can't decrypt, unless `key` is that of a session.
    fn message(&mut self, node: &Discovery, key: &[u8; 16], text: &[u8]) -> Vec<u8> {
        let start = self.start();
        seal_message(node.record().id(), &start, self.record.id(), key, text).unwrap()
    }

    /// Has the node ask who this is. Gives what it asks, if it does.
    fn knock(&mut self, node: &mut Discovery, now: u64) -> Option<Packet> {
        let packet = self.message(node, &[5; 16], b"anything");
        node.receive(now, &self.from, &packet);
        let (to, packet) = node.take_packets().pop()?;
        assert_eq!(to, self.from);
        let packet = Packet::decode(self.record.id(), &packet).unwrap();
        assert!(matches!(packet.kind, Kind::WhoAreYou { .. }));
        Some(packet)
    }

    /// The handshake that answers a question, and the keys of its session.
    fn handshake(&mut self, node: &Discovery, asked: &Packet, fault: Fault) -> (Vec<u8>, Keys) {
        let to = node.record();
        let ephemeral = [6; 32];
        let point = discv5_secp256k1::public_key(&ephemeral, &[1; 32]).unwrap();
        let point = discv5_secp256k1::compress(&point);
        let own = *self.record.id();
        let key = to.public_key();
        let keys = derive_keys(&ephemeral, key, &asked.start, &own, to.id(), &[1; 32]).unwrap();
        let signer = if fault == Fault::Signature {
            [8; 32]
        } else {
            self.secret
        };
        let signature =
            challenge_signature(&signer, &asked.start, &point, to.id(), &[1; 32]).unwrap();
        let mut record = self.record.encoding().to_vec();
        if fault == Fault::Record {
            record[20] ^= 1;
        }
        let sealed_with = if fault == Fault::Message {
            [5; 16]
        } else {
            keys.initiator
        };
        let ping = Message::Ping {
            id: vec![1],
            sequence: 1,
        };
        let start = self.start();
        let text = ping.encode();
        let packet = seal_handshake(
            to.id(),
            &start,
            &own,
            &signature,
            &point,
            &record,
            &sealed_with,
            &text,
        );
        (packet.unwrap(), keys)
    }
}

type Flood = Vec<(Endpoint, Vec<u8>)>;

/// An address for each number.
fn place(number: usize) -> Endpoint {
    at(
        [10, 1, (number / 250) as u8, (number % 250) as u8 + 1],
        9000,
    )
}

/// Whoever answers a question wrongly has to be asked again before the right answer counts.
/// So each question makes this node look at one handshake only.
#[test]
fn a_question_has_one_answer() {
    for fault in [Fault::Record, Fault::Signature, Fault::Message] {
        let mut node = node();
        let mut stranger = Stranger::new(1, place(0));
        let asked = stranger.knock(&mut node, 1000).unwrap();
        let (wrong, _) = stranger.handshake(&node, &asked, fault);
        let (right, _) = stranger.handshake(&node, &asked, Fault::None);
        for packet in [&wrong, &right] {
            node.receive(1000, &stranger.from, packet);
            assert_eq!(node.session_count(), 0, "{fault:?}");
        }
        let asked = stranger.knock(&mut node, 1000).unwrap();
        let (right, _) = stranger.handshake(&node, &asked, Fault::None);
        node.receive(1000, &stranger.from, &right);
        assert_eq!(node.session_count(), 1);
        assert_eq!(node.take_packets().len(), 1);
    }
}

/// How many of these get a question from the node.
fn questions(node: &mut Discovery, now: u64, places: impl Iterator<Item = Endpoint>) -> usize {
    let mut count = 0;
    for (i, from) in places.enumerate() {
        let mut stranger = Stranger::new(i as u64, from);
        count += stranger.knock(node, now).is_some() as usize;
    }
    count
}

/// One address, with whatever ports and ids, gets a hundred answers at once, and then fifty in
/// a second. Its neighbors get theirs all the same.
#[test]
fn an_address_has_a_limit() {
    let mut node = node();
    let ports = |count: u16| (0..count).map(|port| at([10, 0, 0, 2], 1000 + port));
    assert_eq!(questions(&mut node, 1000, ports(200)), 100);
    assert_eq!(questions(&mut node, 1019, ports(200)), 0);
    assert_eq!(questions(&mut node, 1020, ports(200)), 1);
    assert_eq!(questions(&mut node, 1020, (0..50).map(place)), 50);
    // The first questions are over by then.
    assert_eq!(questions(&mut node, 2020, ports(200)), 50);
    assert_eq!(questions(&mut node, 9000, ports(200)), 100);
}

/// One user has a whole network of IPv6, and so has one limit for all of it.
#[test]
fn a_network_of_ipv6_has_one_limit() {
    let mut node = node();
    let mut hosts = |network: u8, count: u8| {
        let place = |host| {
            let mut bytes = [0; 16];
            bytes[..2].copy_from_slice(&[0x2a, 1]);
            bytes[7] = network;
            bytes[8] = host;
            bytes[15] = host;
            Endpoint {
                address: Address::V6(bytes),
                port: 9000,
            }
        };
        questions(&mut node, 1000, (0..count).map(place))
    };
    assert_eq!(hosts(1, 150), 100);
    assert_eq!(hosts(2, 50), 50);
    assert_eq!(hosts(1, 1), 0);
}

/// Has strangers begin sessions, and gives how many could.
fn sessions(node: &mut Discovery, now: u64, places: impl Iterator<Item = Endpoint>) -> usize {
    let before = node.session_count();
    for (i, from) in places.enumerate() {
        let mut stranger = Stranger::new(now * 1000 + i as u64, from);
        let asked = stranger.knock(node, now).unwrap();
        let (packet, _) = stranger.handshake(node, &asked, Fault::None);
        node.receive(now, &from, &packet);
        node.take_packets();
    }
    node.session_count() - before
}

/// Handshakes cost much more than other packets, so there are fewer of them, from one address
/// and from all. Twenty nodes can share an address and all begin at once.
#[test]
fn handshakes_have_limits_of_their_own() {
    let mut one = node();
    let ports = |count: u16| (0..count).map(|port| at([10, 0, 0, 2], 1000 + port));
    assert_eq!(sessions(&mut one, 1000, ports(40)), 20);
    assert_eq!(sessions(&mut one, 1000, (0..5).map(place)), 5);
    assert_eq!(sessions(&mut one, 1500, ports(10)), 5);

    let mut node = node();
    assert_eq!(sessions(&mut node, 1000, (0..150).map(place)), 100);
    assert_eq!(sessions(&mut node, 2100, (0..150).map(place)), 100);
    assert_eq!(sessions(&mut node, 2600, (0..100).map(place)), 50);
}

/// All together can't have more than some hundred packets looked at, whatever addresses they
/// make up. Here each stays under its own limit.
#[test]
fn all_addresses_have_a_limit_together() {
    let mut node = node();
    let mut count = 0;
    for number in 0..1000 {
        let mut stranger = Stranger::new(1, place(number));
        count += stranger.knock(&mut node, 1000).is_some() as usize;
        // Questions that are open have a limit too, which this isn't about.
        if count == MOST_CHALLENGES {
            break;
        }
    }
    assert_eq!(count, MOST_CHALLENGES);
    let mut stranger = Stranger::new(1, place(0));
    let mut left = 0;
    // The same question comes again for each packet.
    for number in 0..1000 {
        stranger.from = place(number % MOST_CHALLENGES);
        left += stranger.knock(&mut node, 1000).is_some() as usize;
    }
    assert_eq!(count + left, 500);
    assert!(stranger.knock(&mut node, 1001).is_some());
    assert!(stranger.knock(&mut node, 1001).is_none());
}

/// A node that this one has asked, and what it has to say.
struct Other {
    sessions: Sessions,
    from: Endpoint,
}

impl Other {
    fn new(from: Endpoint) -> Other {
        Other::with_both(from, from)
    }

    /// One that has another endpoint too, but sends from this one.
    fn with_both(from: Endpoint, other: Endpoint) -> Other {
        let secret = [77; 32];
        let mut builder = Builder::new(1);
        builder.set_endpoint(&from);
        builder.set_endpoint(&other);
        let record = builder.sign(&secret, &[1; 32]).unwrap();
        Other {
            sessions: Sessions::new(&secret, &record, &[4; 32]),
            from,
        }
    }

    /// Takes in what the node has sent, and gives what this one answers.
    fn answers(&mut self, node: &mut Discovery, now: u64) -> Vec<Vec<u8>> {
        for (to, packet) in node.take_packets() {
            assert_eq!(to, self.from);
            let here = node.record().endpoint4().unwrap();
            self.sessions.receive(now, &here, &packet);
        }
        for event in self.sessions.take_events() {
            match event {
                Event::Unknown { peer, nonce } => {
                    self.sessions.challenge(now, &peer, &nonce, None);
                }
                Event::Request { peer, message } => {
                    let answer = Message::TalkResponse {
                        id: message.id().clone(),
                        response: b"yes".to_vec(),
                    };
                    self.sessions.respond(now, &peer, &answer);
                }
                _ => {}
            }
        }
        let packets = self.sessions.take_packets();
        packets.into_iter().map(|(_, packet)| packet).collect()
    }
}

/// Whether the node got the answer to what it asked.
fn has_answer(node: &mut Discovery, number: u64) -> bool {
    let mut found = node.take_found().into_iter();
    found.any(|found| {
        matches!(found, Found::TalkResponse { number: n, response: Some(_) } if n == number)
    })
}

/// Has others at an address send so much that nothing more of it is looked at.
fn fill(node: &mut Discovery, now: u64, address: [u8; 4]) {
    let ports = (0..100).map(|port| at(address, 1000 + port));
    assert_eq!(questions(node, now, ports), 100);
    assert_eq!(questions(node, now, [at(address, 999)].into_iter()), 0);
}

/// Whatever others at its address do, a node that was asked something can answer.
#[test]
fn answers_get_through() {
    let mut node = node();
    let mut other = Other::new(at([10, 0, 0, 2], 9000));
    let record = other.sessions.record().clone();
    fill(&mut node, 1000, [10, 0, 0, 2]);
    // With a handshake, and then in the session that it has.
    for now in [1000, 1001] {
        let number = node.talk(now, &record, b"any", b"thing").unwrap();
        for _ in 0..3 {
            for packet in other.answers(&mut node, now) {
                // Other ports there weren't asked, and take nothing of what this one has.
                let ports = (0..50).map(|port| at([10, 0, 0, 2], 2000 + port));
                assert_eq!(questions(&mut node, now, ports), 0);
                node.receive(now, &other.from, &packet);
            }
        }
        assert!(has_answer(&mut node, number), "{now}");
    }
    // Answers don't count, so all is as it was.
    assert_eq!(
        questions(&mut node, 1019, [at([10, 0, 0, 2], 999)].into_iter()),
        0
    );
    assert_eq!(
        questions(&mut node, 1020, [at([10, 0, 0, 2], 999)].into_iter()),
        1
    );
}

/// A node that is silent at one endpoint is asked at its other one. Then that address may
/// answer, whatever else comes from it, and nothing of this counts for the first address.
#[test]
fn a_second_endpoint_may_answer_too() {
    let mut node = node();
    let first = at([10, 0, 0, 2], 9000);
    let second = |port| {
        let mut bytes = [0; 16];
        bytes[..2].copy_from_slice(&[0x2a, 1]);
        Endpoint {
            address: Address::V6(bytes),
            port,
        }
    };
    let mut other = Other::with_both(second(9000), first);
    let record = other.sessions.record().clone();
    let number = node.talk(1000, &record, b"any", b"thing").unwrap();
    for now in [1000, 1000 + TIMEOUT] {
        node.tick(now);
        let packets = node.take_packets();
        assert!(!packets.is_empty() && packets.iter().all(|(to, _)| *to == first));
    }
    let now = 1000 + 2 * TIMEOUT;
    assert_eq!(questions(&mut node, now, (0..150).map(second)), 100);
    node.tick(now);
    for _ in 0..3 {
        for packet in other.answers(&mut node, now) {
            node.receive(now, &other.from, &packet);
        }
    }
    assert!(has_answer(&mut node, number));
    assert_eq!(questions(&mut node, now, [second(1)].into_iter()), 0);
    let ports = (0..150).map(|port| at([10, 0, 0, 2], 1000 + port));
    assert_eq!(questions(&mut node, now, ports), 100);
}

/// To have been asked is no leave to send whatever one likes: requests count, and some packets
/// later even answers do.
#[test]
fn an_asked_node_has_a_limit_too() {
    for (noise, is_heard) in [(0, true), (33, true), (34, false)] {
        let mut node = node();
        let mut other = Other::new(at([10, 0, 0, 2], 9000));
        let record = other.sessions.record().clone();
        node.talk(1000, &record, b"any", b"thing").unwrap();
        for _ in 0..3 {
            for packet in other.answers(&mut node, 1000) {
                node.receive(1000, &other.from, &packet);
            }
        }
        fill(&mut node, 1000, [10, 0, 0, 2]);
        let number = node.talk(1000, &record, b"any", b"thing").unwrap();
        let answers = other.answers(&mut node, 1000);
        // Requests in the session, and messages that can't be read.
        let mut stranger = Stranger::new(77, other.from);
        stranger.record = record.clone();
        for i in 0..noise {
            let packet = if i % 2 == 0 && i < 16 {
                let to = node.record().clone();
                let here = to.endpoint4().unwrap();
                other.sessions.call(1000, &to, &here, Ask::Ping).unwrap();
                other.sessions.take_packets().pop().unwrap().1
            } else {
                stranger.message(&node, &[5; 16], b"anything")
            };
            node.receive(1000, &other.from, &packet);
        }
        assert!(node.take_packets().is_empty(), "{noise}");
        for packet in answers {
            node.receive(1000, &other.from, &packet);
        }
        assert_eq!(has_answer(&mut node, number), is_heard, "{noise}");
        // What is sent once more has room again.
        if !is_heard {
            node.tick(1000 + TIMEOUT);
            let answers = other.answers(&mut node, 1000 + TIMEOUT);
            // All others at the address take what there is for it by then.
            let ports = (0..100).map(|port| at([10, 0, 0, 2], 1000 + port));
            assert_eq!(questions(&mut node, 1000 + TIMEOUT, ports), 50);
            for packet in answers {
                node.receive(1000 + TIMEOUT, &other.from, &packet);
            }
            assert!(has_answer(&mut node, number));
        }
    }
}

/// How much of each second floods take from the thread that reads the packets.
#[test]
#[ignore = "it measures"]
fn what_floods_cost() {
    const SECONDS: u64 = 5;
    // Each second begins with what `begin` does, which gives the packets that then come in turn.
    let measure = |name: &str, begin: &mut dyn FnMut(&mut Discovery, u64) -> Flood| {
        print!("{name}:");
        for rate in [100u64, 2500, 20_000] {
            let mut node = node();
            let mut time = std::time::Duration::ZERO;
            for second in 1..=SECONDS {
                let packets = begin(&mut node, 1000 * second);
                node.take_packets();
                let start = std::time::Instant::now();
                for i in 0..rate {
                    let now = 1000 * second + 999 * i / rate;
                    let (from, packet) = &packets[i as usize % packets.len()];
                    node.receive(now, from, packet);
                }
                time += start.elapsed();
                node.take_packets();
            }
            let cost = time.as_secs_f64() * 1000.0 / SECONDS as f64;
            print!(" {cost:.1} ms at {rate} a second,");
        }
        println!();
    };
    let ping = Message::Ping {
        id: vec![1],
        sequence: 1,
    };
    let query = Message::FindNode {
        id: vec![1],
        distances: (0..=256).collect(),
    };
    for fault in [Fault::Record, Fault::Signature, Fault::Message] {
        let name = format!("handshakes with a wrong {fault:?}");
        measure(&name, &mut |node, now| {
            let mut stranger = Stranger::new(1, place(0));
            let asked = stranger.knock(node, now).unwrap();
            let (packet, _) = stranger.handshake(node, &asked, fault);
            vec![(stranger.from, packet)]
        });
    }
    for (name, message) in [("pings", &ping), ("queries", &query)] {
        measure(&format!("{name} in a session"), &mut |node, now| {
            let mut stranger = Stranger::new(1, place(0));
            let asked = stranger.knock(node, now).unwrap();
            let (packet, keys) = stranger.handshake(node, &asked, Fault::None);
            node.receive(now, &stranger.from, &packet);
            let packet = stranger.message(node, &keys.initiator, &message.encode());
            vec![(stranger.from, packet)]
        });
    }
    let others = |count: usize, size: usize| {
        move |node: &mut Discovery, _: u64| {
            let mut stranger = Stranger::new(1, place(0));
            let text = vec![0; size];
            let packet = stranger.message(node, &[5; 16], &text);
            (0..count).map(|i| (place(i), packet.clone())).collect()
        }
    };
    measure("long messages of nobody known", &mut others(1, 1100));
    measure("the same from many addresses", &mut others(20_000, 1100));
    measure("noise from many addresses", &mut |_, _| {
        (0..20_000).map(|i| (place(i), vec![7; 1280])).collect()
    });
    measure(
        "wrong messages from 120 with handshakes",
        &mut |node, now| {
            let mut packets = Vec::new();
            for i in 0..120 {
                let mut stranger = Stranger::new(i as u64, place(i));
                if let Some(asked) = stranger.knock(node, now) {
                    let (packet, _) = stranger.handshake(node, &asked, Fault::Message);
                    packets.push((stranger.from, packet));
                }
            }
            packets
        },
    );
}
