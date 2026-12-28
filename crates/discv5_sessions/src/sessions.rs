use crate::calls::{Call, Calls, Outcome, TIMEOUT};
use crate::limits::{Limits, Rate};
use crate::random::Random;
use discv5_secp256k1::{PublicKey, compress, public_key};
use discv5_wire::{
    Kind, Message, Nonce, Packet, RequestId, Start, challenge_signature, check_signature, decrypt,
    derive_keys, recover_keys, seal_handshake, seal_message, who_are_you,
};
use enr::{Endpoint, NodeId, Record};

/// How many sessions are kept. The one that wasn't used for the longest time goes
/// first.
pub const MOST_SESSIONS: usize = 1000;
/// How many handshakes others may have begun and not finished.
pub const MOST_CHALLENGES: usize = 256;

/// How many packets are looked at from one address, and from all, if this node hasn't
/// asked for them. A busy node sends a few in a second to one that it knows, so dozens of
/// nodes can share an address.
pub const PACKETS: [Rate; 2] = [
    Rate {
        burst: 100,
        pause: 20,
    },
    Rate {
        burst: 500,
        pause: 1,
    },
];
/// The same for handshakes. Each takes up to three multiplications on the curve, which cost
/// as much as dozens of other packets, and a node needs only one.
pub const HANDSHAKES: [Rate; 2] = [
    Rate {
        burst: 20,
        pause: 100,
    },
    Rate {
        burst: 100,
        pause: 10,
    },
];

/// A node at an endpoint. If it moves, it needs a new session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Peer {
    pub id: NodeId,
    pub endpoint: Endpoint,
}

/// A request, before it has an ID.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Ask {
    Ping,
    FindNode { distances: Vec<u64> },
    Talk { protocol: Vec<u8>, request: Vec<u8> },
}

impl Ask {
    pub fn into_message(self, id: RequestId) -> Message {
        match self {
            // The number is filled in when it is sent.
            Ask::Ping => Message::Ping { id, sequence: 0 },
            Ask::FindNode { distances } => Message::FindNode { id, distances },
            Ask::Talk { protocol, request } => Message::TalkRequest {
                id,
                protocol,
                request,
            },
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    /// A packet came that can't be decrypted. To let its sender begin a session, call
    /// `challenge` with this and the newest record that is known of it.
    Unknown {
        peer: Peer,
        nonce: Nonce,
    },
    /// The peer finished a handshake that it began. This is its newest record.
    Met {
        peer: Peer,
        record: Record,
    },
    Request {
        peer: Peer,
        message: Message,
    },
    /// The answer to a call. That to a FINDNODE request has all records in one.
    Answer {
        call: u64,
        peer: Peer,
        message: Message,
    },
    Failed {
        call: u64,
        peer: Peer,
    },
}

struct Session {
    peer: Peer,
    write_key: [u8; 16],
    read_key: [u8; 16],
    /// Of the session before. If both sides begin a handshake at once, each may end
    /// up with the other's keys as its newest.
    old_read_key: Option<[u8; 16]>,
    /// When it was last used.
    used: u64,
}

/// A WHOAREYOU packet that waits for its handshake.
struct Challenge {
    peer: Peer,
    /// What the handshake has to sign.
    start: Vec<u8>,
    packet: Vec<u8>,
    known: Option<Record>,
    deadline: u64,
}

pub struct Sessions {
    secret: [u8; 32],
    record: Record,
    random: Random,
    sessions: Vec<Session>,
    challenges: Vec<Challenge>,
    calls: Calls,
    limits: Limits,
    handshakes: Limits,
    packets: Vec<(Endpoint, Vec<u8>)>,
    events: Vec<Event>,
}

/// The session with a peer.
fn find(sessions: &[Session], peer: &Peer) -> Option<usize> {
    let mut i = 0;
    while i < sessions.len() {
        if sessions[i].peer == *peer {
            return Some(i);
        }
        i += 1;
    }
    None
}

impl Sessions {
    /// `record` has to be signed with `secret`. `seed` is a random number that is
    /// used for nothing else.
    pub fn new(secret: &[u8; 32], record: &Record, seed: &[u8; 32]) -> Sessions {
        let mut random = Random::new(seed);
        let [each, all] = PACKETS;
        let limits = Limits::new(&random.take(), each, all);
        let [each, all] = HANDSHAKES;
        let handshakes = Limits::new(&random.take(), each, all);
        Sessions {
            secret: *secret,
            record: record.clone(),
            random,
            sessions: Vec::new(),
            challenges: Vec::new(),
            calls: Calls::new(),
            limits,
            handshakes,
            packets: Vec::new(),
            events: Vec::new(),
        }
    }

    pub fn record(&self) -> &Record {
        &self.record
    }

    /// Changes the local record, which has to be of the same node.
    pub fn set_record(&mut self, record: &Record) {
        if record.id() == self.record.id() {
            self.record = record.clone();
        }
    }

    pub fn random(&mut self) -> &mut Random {
        &mut self.random
    }

    /// The packets to send, in this order.
    pub fn take_packets(&mut self) -> Vec<(Endpoint, Vec<u8>)> {
        let mut out = Vec::new();
        out.append(&mut self.packets);
        out
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        out.append(&mut self.events);
        out
    }

    /// How many sessions there are, and how many calls wait.
    pub fn count(&self) -> (usize, usize) {
        (self.sessions.len(), self.calls.list.len())
    }

    /// When `tick` has something to do again.
    pub fn next_deadline(&self) -> Option<u64> {
        let mut first: Option<u64> = None;
        for call in &self.calls.list {
            first = match first {
                Some(time) if time <= call.deadline => Some(time),
                _ => Some(call.deadline),
            };
        }
        first
    }

    fn new_start(&mut self) -> Start {
        Start {
            iv: self.random.sixteen(),
            nonce: self.random.nonce(),
        }
    }

    /// Sends a request to the node of a record, or lets it wait if a handshake with
    /// it has begun. Gives the number of the call, unless there are too many.
    pub fn call(
        &mut self,
        now: u64,
        record: &Record,
        endpoint: &Endpoint,
        ask: Ask,
    ) -> Option<u64> {
        let peer = Peer {
            id: *record.id(),
            endpoint: *endpoint,
        };
        if peer.id == *self.record.id() {
            return None;
        }
        let must_wait = find(&self.sessions, &peer).is_none() && self.calls.is_busy(&peer);
        let id = self.random.number().to_be_bytes().to_vec();
        let number = self.calls.add(now, &peer, record.public_key(), ask, id)?;
        if !must_wait {
            self.send_call(now, number);
        }
        Some(number)
    }

    /// The message of a call, with the present number of the local record.
    fn text(&self, request: &Message) -> Vec<u8> {
        match request {
            Message::Ping { id, .. } => Message::Ping {
                id: id.clone(),
                sequence: self.record.sequence(),
            }
            .encode(),
            other => other.encode(),
        }
    }

    /// Sends the packet of a call. Without a session its content is random, and only
    /// has the peer ask who this is.
    fn send_call(&mut self, now: u64, number: u64) {
        let start = self.new_start();
        let noise = self.random.take();
        let noise_key = self.random.sixteen();
        let mut at = 0;
        while at < self.calls.list.len() && self.calls.list[at].number != number {
            at += 1;
        }
        let Some(call) = self.calls.list.get(at) else {
            return;
        };
        let peer = call.peer;
        let text = self.text(&call.request);
        let source = *self.record.id();
        let packet = match find(&self.sessions, &peer).and_then(|i| self.sessions.get_mut(i)) {
            Some(session) => {
                session.used = now;
                seal_message(&peer.id, &start, &source, &session.write_key, &text)
            }
            None => seal_message(&peer.id, &start, &source, &noise_key, &noise),
        };
        if let Some(call) = self.calls.list.get_mut(at) {
            call.deadline = now.saturating_add(TIMEOUT);
            call.nonce = Some(start.nonce);
        }
        if let Some(packet) = packet {
            self.packets.push((peer.endpoint, packet));
        }
    }

    /// Sends all requests to a peer with which there is a new session, but `except`,
    /// which went with the handshake.
    fn send_waiting(&mut self, now: u64, peer: &Peer, except: Option<u64>) {
        let mut numbers = Vec::new();
        for call in &self.calls.list {
            if call.peer == *peer && Some(call.number) != except {
                numbers.push(call.number);
            }
        }
        for number in numbers {
            self.send_call(now, number);
        }
    }

    /// Sends a message under the session with a peer. Without one it is lost.
    pub fn respond(&mut self, now: u64, peer: &Peer, message: &Message) {
        let start = self.new_start();
        let source = *self.record.id();
        let Some(at) = find(&self.sessions, peer) else {
            return;
        };
        let Some(session) = self.sessions.get_mut(at) else {
            return;
        };
        session.used = now;
        let text = message.encode();
        let packet = seal_message(&peer.id, &start, &source, &session.write_key, &text);
        if let Some(packet) = packet {
            self.packets.push((peer.endpoint, packet));
        }
    }

    /// Takes a packet from the network. Those that this side hasn't asked for count, and
    /// nothing is done with more than there is room for.
    pub fn receive(&mut self, now: u64, from: &Endpoint, bytes: &[u8]) {
        let is_counted = !self.calls.awaits(from);
        if is_counted && !self.limits.takes(now, &from.address) {
            return;
        }
        let Ok(packet) = Packet::decode(self.record.id(), bytes) else {
            return;
        };
        match &packet.kind {
            Kind::Message { source } => {
                let peer = Peer {
                    id: *source,
                    endpoint: *from,
                };
                self.receive_message(now, &peer, &packet, is_counted);
            }
            Kind::WhoAreYou { sequence, .. } => {
                self.receive_challenge(now, from, &packet, *sequence);
            }
            Kind::Handshake {
                source,
                signature,
                ephemeral_key,
                record,
            } => {
                let peer = Peer {
                    id: *source,
                    endpoint: *from,
                };
                if self.may_ask(now, from, is_counted) {
                    self.receive_handshake(now, &peer, &packet, signature, ephemeral_key, record);
                }
            }
        }
    }

    /// Whether there is room for a packet that is no answer. It may be counted already.
    fn may_ask(&mut self, now: u64, from: &Endpoint, is_counted: bool) -> bool {
        is_counted || self.limits.takes(now, &from.address)
    }

    fn receive_message(&mut self, now: u64, peer: &Peer, packet: &Packet, is_counted: bool) {
        if let Some(at) = find(&self.sessions, peer) {
            if let Some(session) = self.sessions.get_mut(at) {
                let mut text = decrypt(packet, &session.read_key);
                if text.is_none() {
                    if let Some(key) = &session.old_read_key {
                        text = decrypt(packet, key);
                    }
                }
                if let Some(text) = text {
                    session.used = now;
                    self.receive_text(now, peer, &text, is_counted);
                    return;
                }
            }
        }
        if !self.may_ask(now, &peer.endpoint, is_counted) {
            return;
        }
        // Anyone can send such a packet, so an old session stays until there is a new
        // one.
        self.events.push(Event::Unknown {
            peer: *peer,
            nonce: packet.nonce,
        });
    }

    fn receive_text(&mut self, now: u64, peer: &Peer, text: &[u8], is_counted: bool) {
        let Ok(message) = Message::decode(text) else {
            return;
        };
        if message.is_request() {
            if self.may_ask(now, &peer.endpoint, is_counted) {
                self.events.push(Event::Request {
                    peer: *peer,
                    message,
                });
            }
            return;
        }
        if let Outcome::Answer(call, message) = self.calls.answer(peer, message) {
            self.events.push(Event::Answer {
                call,
                peer: *peer,
                message,
            });
        }
    }

    /// Asks the sender of a packet who it is. If it was asked already, it gets the
    /// same question, since its answer may be on its way.
    pub fn challenge(&mut self, now: u64, peer: &Peer, nonce: &Nonce, known: Option<&Record>) {
        let mut kept = Vec::new();
        let mut old = Vec::new();
        old.append(&mut self.challenges);
        let mut packet = None;
        for challenge in old {
            if challenge.deadline <= now {
                continue;
            }
            if challenge.peer == *peer {
                packet = Some(challenge.packet.clone());
            }
            kept.push(challenge);
        }
        self.challenges = kept;
        if let Some(packet) = packet {
            self.packets.push((peer.endpoint, packet));
            return;
        }
        if self.challenges.len() >= MOST_CHALLENGES {
            return;
        }
        let start = Start {
            iv: self.random.sixteen(),
            nonce: *nonce,
        };
        let id_nonce = self.random.sixteen();
        let sequence = match known {
            Some(record) => record.sequence(),
            None => 0,
        };
        let (packet, start) = who_are_you(&peer.id, &start, &id_nonce, sequence);
        self.challenges.push(Challenge {
            peer: *peer,
            start,
            packet: packet.clone(),
            known: known.cloned(),
            deadline: now.saturating_add(TIMEOUT),
        });
        self.packets.push((peer.endpoint, packet));
    }

    /// Keeps the keys of a new session.
    fn begin(&mut self, now: u64, peer: &Peer, write_key: [u8; 16], read_key: [u8; 16]) {
        let mut session = Session {
            peer: *peer,
            write_key,
            read_key,
            old_read_key: None,
            used: now,
        };
        if let Some(at) = find(&self.sessions, peer) {
            if let Some(old) = self.sessions.get_mut(at) {
                session.old_read_key = Some(old.read_key);
                *old = session;
                return;
            }
        }
        if self.sessions.len() >= MOST_SESSIONS {
            let mut oldest = 0;
            let mut time = u64::MAX;
            let mut i = 0;
            while i < self.sessions.len() {
                if self.sessions[i].used < time {
                    time = self.sessions[i].used;
                    oldest = i;
                }
                i += 1;
            }
            if let Some(old) = self.sessions.get_mut(oldest) {
                *old = session;
                return;
            }
        }
        self.sessions.push(session);
    }

    /// The other side can't decrypt a packet, so this makes a handshake.
    fn receive_challenge(&mut self, now: u64, from: &Endpoint, packet: &Packet, sequence: u64) {
        let Some(at) = self.calls.with_nonce(&packet.nonce) else {
            return;
        };
        let Some(call) = self.calls.list.get_mut(at) else {
            return;
        };
        let peer = call.peer;
        // Only the node that got the packet may ask.
        if peer.endpoint != *from {
            return;
        }
        if call.is_challenged {
            // The handshake was of no use.
            if let Some(call) = self.calls.take(at) {
                self.fail(call);
            }
            return;
        }
        call.is_challenged = true;
        let number = call.number;
        let key = call.key;
        let request = call.request.clone();
        let text = self.text(&request);
        let start = self.new_start();
        let Some((bytes, write_key, read_key)) =
            self.handshake(&peer, &key, &packet.start, sequence, &start, &text)
        else {
            return;
        };
        if let Some(call) = self.calls.list.get_mut(at) {
            call.nonce = Some(start.nonce);
            call.deadline = now.saturating_add(TIMEOUT);
        }
        self.packets.push((peer.endpoint, bytes));
        self.begin(now, &peer, write_key, read_key);
        self.send_waiting(now, &peer, Some(number));
    }

    /// The handshake packet, and the keys to write and to read with.
    fn handshake(
        &mut self,
        peer: &Peer,
        key: &PublicKey,
        challenge: &[u8],
        sequence: u64,
        start: &Start,
        text: &[u8],
    ) -> Option<(Vec<u8>, [u8; 16], [u8; 16])> {
        let secret = self.random.take();
        let ephemeral = compress(&public_key(&secret, &self.random.take())?);
        let own = *self.record.id();
        let blind = self.random.take();
        let keys = derive_keys(&secret, key, challenge, &own, &peer.id, &blind)?;
        let blind = self.random.take();
        let signature = challenge_signature(&self.secret, challenge, &ephemeral, &peer.id, &blind)?;
        let record: &[u8] = if sequence < self.record.sequence() {
            self.record.encoding()
        } else {
            &[]
        };
        let packet = seal_handshake(
            &peer.id,
            start,
            &own,
            &signature,
            &ephemeral,
            record,
            &keys.initiator,
            text,
        )?;
        Some((packet, keys.initiator, keys.recipient))
    }

    /// The other side answers a challenge. If anything is wrong the challenge is over, so
    /// that nobody can have this side check one handshake after the other. A node that
    /// someone else has spoiled it for asks again after a second.
    fn receive_handshake(
        &mut self,
        now: u64,
        peer: &Peer,
        packet: &Packet,
        signature: &[u8; 64],
        ephemeral_key: &[u8; 33],
        record: &[u8],
    ) {
        let mut at = 0;
        while at < self.challenges.len() && self.challenges[at].peer != *peer {
            at += 1;
        }
        if at >= self.challenges.len() {
            return;
        }
        let challenge = self.challenges.remove(at);
        if challenge.deadline <= now || !self.handshakes.takes(now, &peer.endpoint.address) {
            return;
        }
        let blind = self.random.take();
        let Some(record) = newest(&peer.id, &challenge.known, record) else {
            return;
        };
        let own = *self.record.id();
        let start = &challenge.start;
        if !check_signature(signature, record.public_key(), start, ephemeral_key, &own) {
            return;
        }
        let keys = recover_keys(&self.secret, ephemeral_key, start, &peer.id, &own, &blind);
        let Some(keys) = keys else {
            return;
        };
        let Some(text) = decrypt(packet, &keys.initiator) else {
            return;
        };
        self.begin(now, peer, keys.recipient, keys.initiator);
        self.events.push(Event::Met {
            peer: *peer,
            record,
        });
        self.receive_text(now, peer, &text, true);
        self.send_waiting(now, peer, None);
    }

    /// Says that a call has failed, or that only a part of its answer came.
    fn end(&mut self, call: Call) {
        let number = call.number;
        let peer = call.peer;
        self.events.push(match call.into_partial() {
            Some(message) => Event::Answer {
                call: number,
                peer,
                message,
            },
            None => Event::Failed { call: number, peer },
        });
    }

    /// Ends a call, and all that waited for its handshake.
    fn fail(&mut self, call: Call) {
        let peer = call.peer;
        self.end(call);
        for other in self.calls.take_waiting(&peer) {
            self.end(other);
        }
    }

    /// Sends requests again that weren't answered in time, or gives them up.
    pub fn tick(&mut self, now: u64) {
        let (again, failed) = self.calls.expire(now);
        for number in again {
            self.send_call(now, number);
        }
        for call in failed {
            self.fail(call);
        }
    }
}

/// The newest record of a node, of the one that is known and the one that it sent.
fn newest(id: &NodeId, known: &Option<Record>, sent: &[u8]) -> Option<Record> {
    let sent = Record::decode(sent).ok();
    let sent = match sent {
        Some(record) if record.id() == id => Some(record),
        _ => None,
    };
    match (sent, known) {
        (Some(sent), Some(known)) if sent.sequence() < known.sequence() => Some(known.clone()),
        (Some(sent), _) => Some(sent),
        (None, Some(known)) => Some(known.clone()),
        (None, None) => None,
    }
}
