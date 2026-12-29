use crate::*;
use discv5_wire::{Kind, Message, Packet};
use enr::{Address, Builder, Endpoint, Record};

struct Side {
    sessions: Sessions,
    endpoint: Endpoint,
    /// What this side knows of the others.
    known: Vec<Record>,
    events: Vec<Event>,
}

fn side(number: u8) -> Side {
    let endpoint = Endpoint {
        address: Address::V4([10, 0, 0, number]),
        port: 9000,
    };
    let secret = [number; 32];
    let mut builder = Builder::new(1);
    builder.set_endpoint(&endpoint);
    let record = builder.sign(&secret, &[1; 32]).unwrap();
    Side {
        sessions: Sessions::new(&secret, &record, &[number + 100; 32]),
        endpoint,
        known: Vec::new(),
        events: Vec::new(),
    }
}

impl Side {
    /// Answers requests, and lets unknown nodes begin a session.
    fn work(&mut self, now: u64) {
        for event in self.sessions.take_events() {
            match &event {
                Event::Unknown { peer, nonce } => {
                    let known = self.known.iter().find(|record| *record.id() == peer.id);
                    self.sessions.challenge(now, peer, nonce, known);
                }
                Event::Request { peer, message } => {
                    let id = message.id().clone();
                    match message {
                        Message::Ping { .. } => {
                            let pong = Message::Pong {
                                id,
                                sequence: 1,
                                address: peer.endpoint.address,
                                port: peer.endpoint.port,
                            };
                            self.sessions.respond(now, peer, &pong);
                        }
                        Message::FindNode { .. } => {
                            let record = self.sessions.record().encoding().to_vec();
                            for _ in 0..3 {
                                let nodes = Message::Nodes {
                                    id: id.clone(),
                                    total: 3,
                                    records: vec![record.clone()],
                                };
                                self.sessions.respond(now, peer, &nodes);
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
            self.events.push(event);
        }
    }
}

/// Carries packets between two sides until there are none. `lose` says which don't
/// arrive. Gives how many there were.
fn exchange(a: &mut Side, b: &mut Side, now: u64, lose: &mut dyn FnMut(usize) -> bool) -> usize {
    let mut count = 0;
    loop {
        a.work(now);
        b.work(now);
        let from_a = a.sessions.take_packets();
        let from_b = b.sessions.take_packets();
        if from_a.is_empty() && from_b.is_empty() {
            return count;
        }
        for (to, packet) in from_a {
            assert_eq!(to, b.endpoint);
            if !lose(count) {
                b.sessions.receive(now, &a.endpoint, &packet);
            }
            count += 1;
        }
        for (to, packet) in from_b {
            assert_eq!(to, a.endpoint);
            if !lose(count) {
                a.sessions.receive(now, &b.endpoint, &packet);
            }
            count += 1;
        }
    }
}

fn ask(a: &mut Side, b: &Side, now: u64, ask: Ask) -> Option<u64> {
    let record = b.sessions.record().clone();
    a.sessions.call(now, &record, &b.endpoint, ask)
}

fn answered(side: &Side, number: u64) -> bool {
    let is_it = |event: &Event| matches!(event, Event::Answer { call, .. } if *call == number);
    side.events.iter().filter(|event| is_it(event)).count() == 1
}

fn failed(side: &Side, number: u64) -> bool {
    let is_it = |event: &Event| matches!(event, Event::Failed { call, .. } if *call == number);
    side.events.iter().any(is_it)
}

#[test]
fn a_handshake_and_then_a_session() {
    let (mut a, mut b) = (side(1), side(2));
    let first = ask(&mut a, &b, 0, Ask::Ping).unwrap();
    // A random packet, WHOAREYOU, the handshake, and PONG.
    assert_eq!(exchange(&mut a, &mut b, 0, &mut |_| false), 4);
    assert!(answered(&a, first));
    let record = a.sessions.record().clone();
    let met = |event: &Event| matches!(event, Event::Met { record: known, .. } if *known == record);
    assert!(b.events.iter().any(met));
    // From now on, two packets are enough, and in both directions.
    let second = ask(&mut a, &b, 10, Ask::Ping).unwrap();
    assert_eq!(exchange(&mut a, &mut b, 10, &mut |_| false), 2);
    let third = ask(&mut b, &a, 20, Ask::Ping).unwrap();
    assert_eq!(exchange(&mut a, &mut b, 20, &mut |_| false), 2);
    assert!(answered(&a, second) && answered(&b, third));
    assert_eq!(a.sessions.count(), (1, 0));
}

/// Requests that come while a handshake runs wait for it.
#[test]
fn several_requests_at_once() {
    let (mut a, mut b) = (side(1), side(2));
    let mut calls = Vec::new();
    for i in 0..MOST_CALLS_PER_PEER {
        let distances = vec![i as u64];
        calls.push(ask(&mut a, &b, 0, Ask::FindNode { distances }).unwrap());
    }
    assert_eq!(ask(&mut a, &b, 0, Ask::Ping), None);
    // One random packet, and one question.
    exchange(&mut a, &mut b, 0, &mut |_| false);
    for call in calls {
        assert!(answered(&a, call));
    }
    let all = |event: &Event| match event {
        Event::Answer { message, .. } => {
            matches!(message, Message::Nodes { records, .. } if records.len() == 3)
        }
        _ => true,
    };
    assert!(a.events.iter().all(all));
}

/// Both begin at once, and still understand each other afterwards.
#[test]
fn both_at_once() {
    let (mut a, mut b) = (side(1), side(2));
    let one = ask(&mut a, &b, 0, Ask::Ping).unwrap();
    let two = ask(&mut b, &a, 0, Ask::Ping).unwrap();
    exchange(&mut a, &mut b, 0, &mut |_| false);
    assert!(answered(&a, one) && answered(&b, two));
    let one = ask(&mut a, &b, 5, Ask::Ping).unwrap();
    let two = ask(&mut b, &a, 5, Ask::Ping).unwrap();
    assert_eq!(exchange(&mut a, &mut b, 5, &mut |_| false), 4);
    assert!(answered(&a, one) && answered(&b, two));
}

/// Loses each packet of the handshake in turn. The request is sent once more.
#[test]
fn a_lost_packet() {
    for lost in 0..4 {
        let (mut a, mut b) = (side(1), side(2));
        let call = ask(&mut a, &b, 0, Ask::Ping).unwrap();
        exchange(&mut a, &mut b, 0, &mut |i| i == lost);
        assert!(!answered(&a, call) && !failed(&a, call));
        a.sessions.tick(TIMEOUT - 1);
        assert_eq!(exchange(&mut a, &mut b, TIMEOUT - 1, &mut |_| false), 0);
        a.sessions.tick(TIMEOUT);
        exchange(&mut a, &mut b, TIMEOUT, &mut |_| false);
        assert!(answered(&a, call), "packet {lost}");
    }
}

#[test]
fn nobody_there() {
    let (mut a, mut b) = (side(1), side(2));
    let first = ask(&mut a, &b, 0, Ask::Ping).unwrap();
    let second = ask(&mut a, &b, 0, Ask::Ping).unwrap();
    for now in [0, TIMEOUT, 2 * TIMEOUT] {
        a.sessions.tick(now);
        exchange(&mut a, &mut b, now, &mut |_| true);
    }
    assert!(failed(&a, first) && failed(&a, second));
    assert_eq!(a.sessions.count(), (0, 0));
}

/// A node that forgot its sessions gets a new one.
#[test]
fn after_a_restart() {
    let (mut a, mut b) = (side(1), side(2));
    ask(&mut a, &b, 0, Ask::Ping).unwrap();
    exchange(&mut a, &mut b, 0, &mut |_| false);
    let mut b = side(2);
    b.known.push(a.sessions.record().clone());
    let call = ask(&mut a, &b, 50, Ask::Ping).unwrap();
    assert_eq!(exchange(&mut a, &mut b, 50, &mut |_| false), 4);
    assert!(answered(&a, call));
}

/// Someone else can't end a session or a handshake, nor use a packet again.
#[test]
fn forged_packets() {
    let (mut a, mut b) = (side(1), side(2));
    let mut c = side(3);
    ask(&mut a, &b, 0, Ask::Ping).unwrap();
    let mut seen = Vec::new();
    for _ in 0..4 {
        a.work(0);
        b.work(0);
        for (_, packet) in a.sessions.take_packets() {
            b.sessions.receive(0, &a.endpoint, &packet);
            seen.push(packet);
        }
        for (_, packet) in b.sessions.take_packets() {
            // From another address, it is nobody's answer.
            a.sessions.receive(0, &c.endpoint, &packet);
            a.sessions.receive(0, &b.endpoint, &packet);
        }
    }
    a.work(0);
    // It only asks who is at that other address.
    let asked = a.sessions.take_packets();
    assert!(asked.iter().all(|(to, _)| *to == c.endpoint));
    assert_eq!((a.sessions.count(), b.sessions.count()), ((1, 0), (1, 0)));

    // A packet in a's name, from its address, only leads to a question.
    let before = b.events.len();
    c.sessions = {
        let mut builder = a.sessions.record().to_builder();
        builder.sequence = 9;
        let record = builder.sign(&[1; 32], &[1; 32]).unwrap();
        Sessions::new(&[3; 32], &record, &[77; 32])
    };
    ask(&mut c, &b, 1, Ask::Ping).unwrap();
    for (_, packet) in c.sessions.take_packets() {
        b.sessions.receive(1, &a.endpoint, &packet);
    }
    b.work(1);
    // The signature is of another key, so there is no session.
    for (_, packet) in b.sessions.take_packets() {
        c.sessions.receive(1, &b.endpoint, &packet);
    }
    for (_, packet) in c.sessions.take_packets() {
        b.sessions.receive(1, &a.endpoint, &packet);
    }
    b.work(1);
    assert!(
        b.events[before..]
            .iter()
            .all(|event| matches!(event, Event::Unknown { .. }))
    );

    // The old handshake again.
    for packet in &seen {
        b.sessions.receive(5000, &a.endpoint, packet);
    }
    let met = |event: &&Event| matches!(event, Event::Met { .. });
    b.work(5000);
    assert_eq!(b.events.iter().filter(met).count(), 1);
    b.sessions.take_packets();
    let call = ask(&mut a, &b, 5000, Ask::Ping).unwrap();
    assert_eq!(exchange(&mut a, &mut b, 5000, &mut |_| false), 2);
    assert!(answered(&a, call));
}

/// Every changed handshake is refused. If the other side took it for the real one, that comes
/// too late, but then the request is sent once more.
#[test]
fn changed_handshakes() {
    let mut spoiled = 0;
    for at in 0..usize::MAX {
        let (mut a, mut b) = (side(1), side(2));
        let call = ask(&mut a, &b, 0, Ask::Ping).unwrap();
        for (_, packet) in a.sessions.take_packets() {
            b.sessions.receive(0, &a.endpoint, &packet);
        }
        b.work(0);
        for (_, packet) in b.sessions.take_packets() {
            a.sessions.receive(0, &b.endpoint, &packet);
        }
        let (_, packet) = a.sessions.take_packets().pop().unwrap();
        let decoded = Packet::decode(b.sessions.record().id(), &packet).unwrap();
        assert!(matches!(decoded.kind, Kind::Handshake { .. }));
        let mut bad = packet.clone();
        let Some(byte) = bad.get_mut(7 * at) else {
            break;
        };
        *byte ^= 4;
        b.sessions.receive(0, &a.endpoint, &bad);
        assert_eq!(b.sessions.count().0, 0);
        b.sessions.receive(0, &a.endpoint, &packet);
        if b.sessions.count().0 == 0 {
            spoiled += 1;
            exchange(&mut a, &mut b, 0, &mut |_| false);
            assert!(!answered(&a, call));
            a.sessions.tick(TIMEOUT);
        }
        exchange(&mut a, &mut b, TIMEOUT, &mut |_| false);
        assert!(answered(&a, call), "byte {}", 7 * at);
    }
    assert!(spoiled > 30, "{spoiled}");
}

/// Each address has room for as many as the rate allows, and all have some together.
#[test]
fn limits_for_addresses() {
    let each = Rate {
        burst: 3,
        pause: 10,
    };
    let all = Rate { burst: 5, pause: 1 };
    let mut limits = Limits::new(&[1; 32], each, all);
    let address = |number| Address::V4([10, 0, 0, number]);
    let mut count = |now, number| {
        let mut count = 0;
        while limits.takes(now, &address(number)) {
            count += 1;
        }
        count
    };
    assert_eq!((count(1000, 1), count(1000, 1)), (3, 0));
    // Nobody else gets more than is left of what all have.
    assert_eq!((count(1000, 2), count(1000, 3)), (2, 0));
    assert_eq!((count(1009, 1), count(1010, 1), count(1025, 1)), (0, 1, 1));
    assert_eq!((count(1030, 1), count(2000, 1)), (1, 3));
    // The clock was set back.
    assert_eq!((count(500, 1), count(500, 1)), (3, 0));
    assert_eq!(count(510, 1), 1);
}

/// Neither sessions nor challenges grow without end.
#[test]
fn many_strangers() {
    let mut b = side(2);
    let record = b.sessions.record().clone();
    // Each has an address of its own, and there is time for all of them.
    let place = |i: u32| {
        let [_, _, high, low] = i.to_be_bytes();
        Address::V4([10, 1, high, low])
    };
    for i in 0..1200u32 {
        let mut a = side(1);
        a.endpoint.address = place(i);
        let now = 10 * i as u64;
        ask(&mut a, &b, now, Ask::Ping).unwrap();
        let mut packets = a.sessions.take_packets();
        for _ in 0..2 {
            for (_, packet) in packets {
                b.sessions.receive(now, &a.endpoint, &packet);
            }
            b.work(now);
            for (_, packet) in b.sessions.take_packets() {
                a.sessions.receive(now, &b.endpoint, &packet);
            }
            packets = a.sessions.take_packets();
        }
    }
    assert_eq!(b.sessions.count(), (MOST_SESSIONS, 0));

    let mut questions = 0;
    for i in 0..1000u32 {
        let mut a = side(1);
        a.endpoint.address = place(i);
        a.endpoint.port = 10000;
        a.sessions
            .call(20_000, &record, &b.endpoint, Ask::Ping)
            .unwrap();
        for (_, packet) in a.sessions.take_packets() {
            b.sessions.receive(20_000, &a.endpoint, &packet);
        }
        b.work(20_000);
        questions += b.sessions.take_packets().len();
    }
    assert_eq!(questions, MOST_CHALLENGES);
}
