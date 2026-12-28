use crate::*;
use discv5_sessions::{Ask, Event, Peer, Sessions};
use discv5_table::{distance, id_at, is_closer};
use discv5_wire::Message;
use enr::{Address, Builder, Endpoint, NodeId, Record};

/// Numbers with many patterns, always the same ones.
struct Noise(u64);

impl Noise {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 ^ self.0 >> 29
    }

    fn bytes(&mut self) -> [u8; 32] {
        std::array::from_fn(|_| self.next() as u8)
    }
}

fn endpoint(number: usize) -> Endpoint {
    Endpoint {
        address: Address::V4([10, 0, (number / 250) as u8, (number % 250) as u8 + 1]),
        port: 9000,
    }
}

fn signed(secret: &[u8; 32], endpoint: &Endpoint) -> Record {
    let mut builder = Builder::new(1);
    builder.set_endpoint(endpoint);
    builder.sign(secret, &[1; 32]).unwrap()
}

fn settings(bootnodes: Vec<Record>) -> Settings {
    Settings {
        family: Family::V4,
        bootnodes,
        protocols: vec![b"echo".to_vec()],
        may_move: true,
    }
}

/// A network in which every packet takes 20 ms, and some are lost.
struct Network {
    nodes: Vec<Discovery>,
    found: Vec<Vec<Found>>,
    is_up: Vec<bool>,
    /// Packets on their way, with the time, the sender, and the receiver.
    packets: Vec<(u64, usize, usize, Vec<u8>)>,
    noise: Noise,
    /// How many packets of 100 are lost.
    loss: u64,
    now: u64,
    sent: usize,
    /// How many packets the first node sent to each node that is gone.
    to_gone: Vec<usize>,
}

impl Network {
    /// All nodes only know the first one.
    fn new(count: usize, loss: u64) -> Network {
        let mut noise = Noise(count as u64);
        let mut nodes: Vec<Discovery> = Vec::new();
        for i in 0..count {
            let secret = noise.bytes();
            let record = signed(&secret, &endpoint(i));
            let bootnodes = nodes.first().map(|node| node.record().clone());
            let settings = settings(bootnodes.into_iter().collect());
            nodes.push(Discovery::new(&secret, &record, &noise.bytes(), settings));
        }
        Network {
            found: vec![Vec::new(); count],
            is_up: vec![true; count],
            nodes,
            packets: Vec::new(),
            noise,
            loss,
            now: 1000,
            sent: 0,
            to_gone: vec![0; count],
        }
    }

    fn run(&mut self, time: u64) {
        let end = self.now + time;
        while self.now < end {
            self.now += 20;
            let now = self.now;
            for (_, from, to, packet) in std::mem::take(&mut self.packets) {
                if self.is_up[to] {
                    self.nodes[to].receive(now, &endpoint(from), &packet);
                }
            }
            for i in 0..self.nodes.len() {
                if !self.is_up[i] {
                    continue;
                }
                if now % 100 == 0 {
                    self.nodes[i].tick(now);
                }
                for (to, packet) in self.nodes[i].take_packets() {
                    let Address::V4([_, _, high, low]) = to.address else {
                        panic!("an IPv6 address");
                    };
                    self.sent += 1;
                    let to = high as usize * 250 + low as usize - 1;
                    if i == 0 && !self.is_up[to] {
                        self.to_gone[to] += 1;
                    }
                    if self.noise.next() % 100 >= self.loss {
                        self.packets.push((now, i, to, packet));
                    }
                }
                let found = self.nodes[i].take_found();
                self.found[i].extend(found);
            }
        }
    }

    /// The closest nodes that are up, but the one that asks.
    fn closest(&self, target: &NodeId, asks: usize) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = (0..self.nodes.len())
            .filter(|i| self.is_up[*i] && *i != asks)
            .map(|i| *self.nodes[i].record().id())
            .collect();
        ids.sort_by(|a, b| {
            if is_closer(target, a, b) {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            }
        });
        ids.truncate(RESULT);
        ids
    }

    /// Has one node look for a random ID, and says how many of the closest nodes it
    /// finds, of 16.
    fn lookup(&mut self, asks: usize) -> usize {
        let target = self.noise.bytes();
        let now = self.now;
        let number = self.nodes[asks].lookup(now, &target).unwrap();
        self.run(10_000);
        let closest = self.found[asks].iter().find_map(|found| match found {
            Found::Lookup { number: n, closest } if *n == number => Some(closest),
            _ => None,
        });
        let closest = closest.expect("the lookup has no end");
        let known = self.closest(&target, asks);
        let is_right = |record: &&Record| known.contains(record.id());
        closest.iter().filter(is_right).count()
    }
}

/// From one bootnode, 100 nodes find each other, and lookups give nearly all of the
/// nodes that are the closest. A bucket has room for 16 of the 50 nodes that are the
/// farthest apart, so now and then nobody names a node who should.
#[test]
fn a_network() {
    let mut network = Network::new(100, 0);
    network.run(60_000);
    for node in &network.nodes {
        assert!(node.table().count().1 >= 16, "{:?}", node.table().count());
    }
    let mut right = 0;
    for asks in 0..20 {
        right += network.lookup(asks);
    }
    println!("{right} of 320, with {} packets", network.sent);
    assert!(right >= 304);
}

/// One packet of ten is lost, and a third of the nodes goes away.
#[test]
fn a_bad_network() {
    let mut network = Network::new(60, 10);
    network.run(60_000);
    for i in 0..20 {
        network.is_up[3 * i + 1] = false;
    }
    network.run(600_000);
    let mut right = 0;
    for asks in 0..20 {
        right += network.lookup(3 * asks);
    }
    println!("{right} of 320, with {} packets", network.sent);
    assert!(right >= 304);
    for i in 0..60 {
        if !network.is_up[i] {
            continue;
        }
        for at in 1..=256 {
            for node in network.nodes[i].table().at_distance(at) {
                let id = node.record.id();
                let who = network
                    .nodes
                    .iter()
                    .position(|node| node.record().id() == id);
                assert!(
                    network.is_up[who.unwrap()],
                    "a node that is gone is still named"
                );
            }
        }
    }
}

/// Others name nodes that are gone for as long as they have them in their tables, but
/// those get few packets, however many lookups there are.
#[test]
fn nodes_that_are_gone_get_few_packets() {
    let mut network = Network::new(40, 0);
    network.run(60_000);
    for i in 0..10 {
        network.is_up[4 * i + 1] = false;
    }
    for _ in 0..60 {
        let now = network.now;
        network.nodes[0].random_lookup(now);
        network.run(1000);
    }
    let most = *network.to_gone.iter().max().unwrap();
    println!("at most {most} packets in a minute");
    // A minute has three rounds, with pauses of 10, 20 and 40 seconds after them. A round
    // takes the two seconds until the first failure, enough for three lookups and a ping
    // of the table to begin, with two packets each.
    assert!((1..=3 * 4 * 2).contains(&most), "{most}");
}

#[test]
fn pauses_get_longer() {
    let mut silent = Silent::new();
    let at = endpoint(1);
    let mut now = 5;
    for pause in [10, 20, 40, 80, 160, 300, 300] {
        silent.failed(now, &at);
        silent.failed(now + 1, &at);
        assert!(silent.has(now + pause * 1000 - 1, &at));
        assert!(!silent.has(now, &endpoint(2)));
        now += pause * 1000;
        assert!(!silent.has(now, &at));
    }
    silent.failed(now, &at);
    silent.answered(&at);
    assert!(!silent.has(now, &at));
    silent.failed(now, &at);
    assert!(!silent.has(now + SHORT_PAUSE, &at));
    // Only the last 1,000 are remembered.
    for i in 2..1002 {
        silent.failed(now, &endpoint(i));
    }
    assert!(!silent.has(now, &at) && silent.has(now, &endpoint(2)));
}

/// A node that says what the test wants, on the same layer of sessions.
struct Puppet {
    sessions: Sessions,
    endpoint: Endpoint,
}

impl Puppet {
    fn new(secret: [u8; 32], endpoint: Endpoint) -> Puppet {
        Puppet {
            sessions: Sessions::new(&secret, &signed(&secret, &endpoint), &secret),
            endpoint,
        }
    }

    fn call(&mut self, node: &Discovery, to: &Endpoint, ask: Ask) {
        let record = node.record().clone();
        self.sessions.call(0, &record, to, ask).unwrap();
    }

    fn exchange(
        &mut self,
        now: u64,
        node: &mut Discovery,
        node_at: &Endpoint,
        answer: &mut dyn FnMut(&Peer, &Message) -> Vec<Message>,
    ) -> Vec<Message> {
        exchange(std::slice::from_mut(self), now, node, node_at, answer)
    }
}

/// Carries packets both ways, and gives the answers that came to the puppets.
/// `answer` makes answers to requests.
fn exchange(
    puppets: &mut [Puppet],
    now: u64,
    node: &mut Discovery,
    node_at: &Endpoint,
    answer: &mut dyn FnMut(&Peer, &Message) -> Vec<Message>,
) -> Vec<Message> {
    let mut out = Vec::new();
    for _ in 0..20 {
        for puppet in puppets.iter_mut() {
            for (_, packet) in puppet.sessions.take_packets() {
                node.receive(now, &puppet.endpoint, &packet);
            }
        }
        for (to, packet) in node.take_packets() {
            for puppet in puppets.iter_mut() {
                if to == puppet.endpoint {
                    puppet.sessions.receive(now, node_at, &packet);
                }
            }
        }
        for puppet in puppets.iter_mut() {
            for event in puppet.sessions.take_events() {
                match event {
                    Event::Unknown { peer, nonce } => {
                        puppet.sessions.challenge(now, &peer, &nonce, None);
                    }
                    Event::Request { peer, message } => {
                        for message in answer(&peer, &message) {
                            puppet.sessions.respond(now, &peer, &message);
                        }
                    }
                    Event::Answer { message, .. } => out.push(message),
                    _ => {}
                }
            }
        }
    }
    out
}

fn pong(peer: &Peer, message: &Message) -> Vec<Message> {
    match message {
        Message::Ping { id, .. } => vec![Message::Pong {
            id: id.clone(),
            sequence: 1,
            address: peer.endpoint.address,
            port: peer.endpoint.port,
        }],
        _ => Vec::new(),
    }
}

fn single(bootnodes: Vec<Record>) -> Discovery {
    let secret = [0x77; 32];
    let record = signed(&secret, &endpoint(0));
    Discovery::new(&secret, &record, &[3; 32], settings(bootnodes))
}

/// What a node answers to FINDNODE and TALKREQ.
#[test]
fn answers() {
    let mut node = single(Vec::new());
    let here = endpoint(0);
    // It gets to know 20 others, which all answer its checks.
    let mut puppets: Vec<Puppet> = (1..21u8)
        .map(|i| Puppet::new([i; 32], endpoint(i as usize)))
        .collect();
    for puppet in puppets.iter_mut() {
        puppet.call(&node, &here, Ask::Ping);
        puppet.exchange(0, &mut node, &here, &mut pong);
    }
    let mut asker = Puppet::new([99; 32], endpoint(99));
    let all = Ask::FindNode {
        distances: vec![256, 255, 254, 253, 252, 300, u64::MAX, 256],
    };
    // Nobody is named who hasn't answered yet.
    asker.call(&node, &here, all.clone());
    let answer = asker.exchange(0, &mut node, &here, &mut pong);
    assert!(matches!(&answer[..], [Message::Nodes { records, .. }] if records.is_empty()));
    for i in 0..10 {
        node.tick(1 + i);
        exchange(&mut puppets, 1 + i, &mut node, &here, &mut pong);
    }
    asker.call(&node, &here, all);
    let answer = asker.exchange(20, &mut node, &here, &mut pong);
    let [Message::Nodes { records, .. }] = &answer[..] else {
        panic!("{answer:?}");
    };
    let mut ids: Vec<NodeId> = records
        .iter()
        .map(|bytes| *Record::decode(bytes).unwrap().id())
        .collect();
    assert_eq!(ids.len(), 16);
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 16);

    let own = Ask::FindNode { distances: vec![0] };
    asker.call(&node, &here, own);
    let answer = asker.exchange(20, &mut node, &here, &mut pong);
    let encoding = node.record().encoding().to_vec();
    assert!(matches!(&answer[..], [Message::Nodes { records, .. }] if *records == [encoding]));

    // An unknown protocol gets an empty answer, and the caller sees the others.
    let talk = |protocol: &[u8]| Ask::Talk {
        protocol: protocol.to_vec(),
        request: b"hello".to_vec(),
    };
    asker.call(&node, &here, talk(b"other"));
    let answer = asker.exchange(20, &mut node, &here, &mut pong);
    assert!(matches!(&answer[..], [Message::TalkResponse { response, .. }] if response.is_empty()));
    node.take_found();
    asker.call(&node, &here, talk(b"echo"));
    assert!(asker.exchange(20, &mut node, &here, &mut pong).is_empty());
    for found in node.take_found() {
        if let Found::TalkRequest {
            peer, id, request, ..
        } = found
        {
            node.answer_talk(20, &peer, &id, &request);
        }
    }
    let answer = asker.exchange(20, &mut node, &here, &mut pong);
    assert!(
        matches!(&answer[..], [Message::TalkResponse { response, .. }] if response == b"hello")
    );
}

/// A node on the internet that names others falsely.
#[test]
fn records_that_are_not_believed() {
    let public = |a: u8, port| Endpoint {
        address: Address::V4([a, 1, 1, 1]),
        port,
    };
    let mut liar = Puppet::new([5; 32], public(5, 9000));
    let boot = liar.sessions.record().clone();
    let mut node = single(vec![boot.clone()]);
    let own = node.record().encoding().to_vec();
    let good = signed(&[40; 32], &public(6, 9000));
    let far = distance(boot.id(), good.id()) as u64;
    let private = Endpoint {
        address: Address::V4([192, 168, 0, 1]),
        port: 9000,
    };
    let mut forged = good.encoding().to_vec();
    forged[80] ^= 1;
    let mut asked = Vec::new();
    let mut answer = |peer: &Peer, message: &Message| {
        let Message::FindNode { id, distances } = message else {
            return pong(peer, message);
        };
        asked.push(distances.clone());
        // Whichever distances it asked for, these are at others.
        let mut wrong = Vec::new();
        for i in 50..70u8 {
            let record = signed(&[i; 32], &public(i, 9000));
            if !distances.contains(&(distance(boot.id(), record.id()) as u64)) {
                wrong.push(record.encoding().to_vec());
            }
        }
        wrong.truncate(2);
        let mut records = vec![
            forged.clone(),
            own.clone(),
            signed(&[41; 32], &private).encoding().to_vec(),
            signed(&[42; 32], &public(7, 53)).encoding().to_vec(),
            signed(&[43; 32], &public(127, 9000)).encoding().to_vec(),
            good.encoding().to_vec(),
            good.encoding().to_vec(),
        ];
        records.append(&mut wrong);
        let mut parts = Vec::new();
        for records in records.chunks(3) {
            parts.push(Message::Nodes {
                id: id.clone(),
                total: 3,
                records: records.to_vec(),
            });
        }
        parts
    };
    for i in 0..60 {
        let now = 1000 * i;
        node.tick(now);
        liar.exchange(now, &mut node, &endpoint(0), &mut answer);
    }
    assert!(asked.iter().any(|distances| distances.contains(&far)));
    let mut named = 0;
    for found in node.take_found() {
        if let Found::Node(record) = found {
            assert_eq!(record, good);
            named += 1;
        }
    }
    assert!(named > 0);
}

/// Enough nodes that agree can tell a node where it is, and a few can't.
#[test]
fn the_address_that_others_see() {
    let seen = Endpoint {
        address: Address::V4([10, 9, 9, 9]),
        port: 4000,
    };
    let mut node = single(Vec::new());
    for i in 1..=20u8 {
        let mut puppet = Puppet::new([i; 32], endpoint(i as usize));
        // To the others, its packets come from there.
        puppet.call(&node, &seen, Ask::Ping);
        puppet.exchange(i as u64, &mut node, &seen, &mut pong);
        node.tick(i as u64);
        puppet.exchange(i as u64, &mut node, &seen, &mut pong);
        let has_moved = node.record().endpoint4() == Some(seen);
        assert_eq!(has_moved, i as usize >= FEWEST_VOTES, "after {i}");
    }
    assert_eq!(node.record().sequence(), 2);
    assert!(Record::decode(node.record().encoding()).is_ok());
}

/// Whatever arrives, the node goes on.
#[test]
fn noise() {
    let mut node = single(Vec::new());
    let mut noise = Noise(7);
    for i in 0..5000u64 {
        // One address alone would soon have no room.
        let from = endpoint(1 + i as usize % 200);
        let length = noise.next() as usize % 1300;
        let mut bytes: Vec<u8> = (0..length).map(|_| noise.next() as u8).collect();
        if i % 2 == 0 && length >= 63 {
            // With a right mask, so that more of it is read.
            let id = *node.record().id();
            let mut start = b"discv5\x00\x01".to_vec();
            start.push(noise.next() as u8 % 4);
            start.extend_from_slice(&bytes[..12]);
            start.extend_from_slice(&(noise.next() as u16 % 200).to_be_bytes());
            bytes[16..16 + 23].copy_from_slice(&start);
            let iv = bytes[..16].try_into().unwrap();
            let key = id[..16].try_into().unwrap();
            discv5_aes::mask(&key, &iv, &mut bytes[16..]);
        }
        node.receive(i, &from, &bytes);
        node.tick(i);
        node.take_packets();
    }
    assert_eq!(node.table().count(), (0, 0));
    assert_eq!(node.session_count(), 0);
}

#[test]
fn a_lookup_of_a_dead_node_ends() {
    let gone = signed(&[8; 32], &endpoint(8));
    let mut node = single(vec![gone]);
    let mut done = 0;
    for i in 0..100 {
        node.tick(i * 100);
        let is_end =
            |found: &Found| matches!(found, Found::Lookup { closest, .. } if closest.is_empty());
        done += node
            .take_found()
            .iter()
            .filter(|found| is_end(found))
            .count();
    }
    assert!(done >= 1 && node.table().count() == (0, 0));
}

#[test]
fn lookups_ask_the_closest_first() {
    let target = [0x55; 32];
    let mut lookup = Lookup::new(1, &target);
    let mut records: Vec<Record> = (1..40u8)
        .map(|i| signed(&[i; 32], &endpoint(i as usize)))
        .collect();
    for record in &records {
        lookup.add(record, &record.endpoint4().unwrap());
        lookup.add(record, &record.endpoint4().unwrap());
    }
    records.sort_by(|a, b| {
        if is_closer(&target, a.id(), b.id()) {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    });
    // Each second one fails, so 31 have to be asked for 16 answers.
    for (i, record) in records[..31].iter().enumerate() {
        let (next, _, distances) = lookup.next().unwrap();
        assert_eq!(next.id(), record.id());
        assert_eq!(distances[0], distance(&target, record.id()) as u64);
        assert!(!lookup.is_done());
        lookup.asked(next.id(), Some(i as u64));
        assert!(lookup.ended(i as u64, i % 2 == 0));
    }
    assert!(lookup.is_done());
    let result: Vec<NodeId> = lookup.result().iter().map(|record| *record.id()).collect();
    let known: Vec<NodeId> = records[..31]
        .iter()
        .step_by(2)
        .map(|record| *record.id())
        .collect();
    assert_eq!(result, known);
    assert_eq!(id_at(&target, 0, &[1; 32]), target);
}

/// A node with both kinds of address learns each from the nodes that reach it at that
/// one, however many more reach it at the other.
#[test]
fn each_address_has_its_own_votes() {
    let seen4 = Endpoint {
        address: Address::V4([10, 9, 9, 9]),
        port: 4000,
    };
    let mut six = [0; 16];
    six[..4].copy_from_slice(&[0x2a, 0x01, 0x04, 0xf8]);
    six[15] = 9;
    let seen6 = Endpoint {
        address: Address::V6(six),
        port: 4000,
    };
    let secret = [0x77; 32];
    let record = signed(&secret, &endpoint(0));
    let mut settings = settings(Vec::new());
    settings.family = Family::Both;
    let mut node = Discovery::new(&secret, &record, &[3; 32], settings);
    // Thirty see it at one address, then twenty at the other. Like the first ones,
    // these are in a private network, so that the table takes all of them.
    for i in 1..=50u8 {
        let (from, seen) = if i <= 30 {
            (endpoint(i as usize), seen4)
        } else {
            let mut address = [0; 16];
            address[0] = 0xfd;
            address[15] = i;
            let from = Endpoint {
                address: Address::V6(address),
                port: 9000,
            };
            (from, seen6)
        };
        let mut puppet = Puppet::new([i; 32], from);
        puppet.call(&node, &seen, Ask::Ping);
        puppet.exchange(i as u64, &mut node, &seen, &mut pong);
        node.tick(i as u64);
        puppet.exchange(i as u64, &mut node, &seen, &mut pong);
    }
    assert_eq!(node.record().endpoint4(), Some(seen4));
    assert_eq!(node.record().endpoint6(), Some(seen6));
}
