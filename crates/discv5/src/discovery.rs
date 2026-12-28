use crate::lookup::Lookup;
use crate::silent::Silent;
use crate::votes::Votes;
use discv5_sessions::{Ask, Event, Peer, Sessions};
use discv5_table::{Added, Table, distance};
use discv5_wire::{Message, RequestId};
use enr::{Address, Builder, Endpoint, NodeId, Record};

/// How many milliseconds there are between two lookups that keep the table fresh, if
/// it has enough nodes, and if it doesn't.
pub const REFRESH: u64 = 300_000;
const EARLY_REFRESH: u64 = 10_000;
/// How many nodes that answered are enough.
const ENOUGH: usize = 16;
/// How many nodes are checked at once when `tick` is called.
const CHECKS: usize = 4;
/// How many lookups there may be at once.
const MOST_LOOKUPS: usize = 8;
/// How many records an answer may have, and how many of them fit in one message.
const MOST_RECORDS: usize = 16;
const PER_MESSAGE: usize = 3;
/// How many distances are read of a request. There are no more.
const MOST_DISTANCES: usize = 257;
/// How many records are kept whose signatures were checked.
const CHECKED: usize = 64;
/// Ports up to this one are for other services, and nobody should be able to have us
/// send packets to those.
const LOWEST_PORT: u16 = 1024;

/// Which addresses the caller's socket can reach.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Family {
    V4,
    V6,
    Both,
}

pub struct Settings {
    pub family: Family,
    /// The nodes to begin with.
    pub bootnodes: Vec<Record>,
    /// The protocols whose TALKREQ messages the caller answers. All others get an
    /// empty answer.
    pub protocols: Vec<Vec<u8>>,
    /// Whether the local record gets the address that other nodes see.
    pub may_move: bool,
}

/// What the caller hears of.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Found {
    /// Another node named this one. Its record is signed, but nobody knows yet
    /// whether it is there. The same node can come more than once.
    Node(Record),
    /// A node answered for the first time, or has a newer record.
    Live(Record),
    /// The end of a lookup, with the closest nodes that answered.
    Lookup { number: u64, closest: Vec<Record> },
    /// To answer, call `answer_talk`.
    TalkRequest {
        peer: Peer,
        id: RequestId,
        protocol: Vec<u8>,
        request: Vec<u8>,
    },
    /// The answer to `talk`, or nothing if there was none.
    TalkResponse {
        number: u64,
        response: Option<Vec<u8>>,
    },
    /// Other nodes see this one at a new address, and the local record has it now.
    Moved(Record),
}

/// What a FINDNODE request was for.
struct Query {
    call: u64,
    distances: Vec<u64>,
    record: Record,
    /// Where the node is asked next if it is silent.
    other: Option<Endpoint>,
}

/// A TALKREQ message that waits for an answer.
struct Talk {
    /// What the caller knows it by. The call has another number once the node is asked
    /// at its other endpoint.
    number: u64,
    call: u64,
    ask: Ask,
    record: Record,
    other: Option<Endpoint>,
}

pub struct Discovery {
    secret: [u8; 32],
    settings: Settings,
    sessions: Sessions,
    table: Table,
    lookups: Vec<Lookup>,
    next_lookup: u64,
    queries: Vec<Query>,
    /// The calls of `talk` that wait for an answer.
    talks: Vec<Talk>,
    silent: Silent,
    /// What others say of each address apart: a node with both can be told less often
    /// of one, and the votes for one are no votes against the other.
    votes4: Votes,
    votes6: Votes,
    refresh_at: u64,
    /// Whether the next refresh looks for the local node.
    is_self_next: bool,
    found: Vec<Found>,
    /// Records of answers whose signatures were checked lately. Nodes answer with the
    /// same records again and again, and the same bytes are the same record.
    checked: Vec<Record>,
    /// Where the next record goes once there are `CHECKED`.
    next_checked: usize,
}

/// An endpoint, if one node can have it.
fn usable(endpoint: Option<Endpoint>) -> Option<Endpoint> {
    let endpoint = endpoint?;
    if endpoint.address.is_special() {
        None
    } else {
        Some(endpoint)
    }
}

/// Where a node can be reached over IPv4 and over IPv6.
fn endpoints_of(record: &Record, family: Family) -> (Option<Endpoint>, Option<Endpoint>) {
    let four = match family {
        Family::V6 => None,
        _ => usable(record.endpoint4()),
    };
    let six = match family {
        Family::V4 => None,
        _ => usable(record.endpoint6()),
    };
    (four, six)
}

/// Where a node is asked first, if it can be reached. With both, that is IPv4: a socket
/// for both says nothing about whether the network behind it has IPv6 too.
fn endpoint_of(record: &Record, family: Family) -> Option<Endpoint> {
    match endpoints_of(record, family) {
        (Some(four), _) => Some(four),
        (None, six) => six,
    }
}

/// An endpoint, if a node at `from` may name it.
fn named(from: &Endpoint, endpoint: Option<Endpoint>) -> Option<Endpoint> {
    let endpoint = endpoint?;
    if endpoint.port > LOWEST_PORT && from.address.may_name(&endpoint.address) {
        Some(endpoint)
    } else {
        None
    }
}

/// Where to ask a node with two endpoints when it is silent at this one. It counts as
/// named by the node itself, so that no record has us send packets into our own network.
fn other_endpoint(record: &Record, family: Family, endpoint: &Endpoint) -> Option<Endpoint> {
    let (four, six) = endpoints_of(record, family);
    match endpoint.address {
        Address::V4(_) => named(endpoint, six),
        Address::V6(_) => named(endpoint, four),
    }
}

impl Discovery {
    /// `record` has to be signed with `secret`. `seed` is a random number that is
    /// used for nothing else.
    pub fn new(
        secret: &[u8; 32],
        record: &Record,
        seed: &[u8; 32],
        settings: Settings,
    ) -> Discovery {
        Discovery {
            secret: *secret,
            settings,
            sessions: Sessions::new(secret, record, seed),
            table: Table::new(record.id()),
            lookups: Vec::new(),
            next_lookup: 0,
            queries: Vec::new(),
            talks: Vec::new(),
            silent: Silent::new(),
            votes4: Votes::new(),
            votes6: Votes::new(),
            refresh_at: 0,
            is_self_next: true,
            found: Vec::new(),
            checked: Vec::new(),
            next_checked: 0,
        }
    }

    pub fn record(&self) -> &Record {
        self.sessions.record()
    }

    pub fn table(&self) -> &Table {
        &self.table
    }

    /// How many sessions there are.
    pub fn session_count(&self) -> usize {
        self.sessions.count().0
    }

    /// Signs the local record with other content, and the next sequence number. This
    /// is how a node says that it is in other subnets, for one.
    pub fn change_record(&mut self, builder: &Builder) -> bool {
        let mut builder = builder.clone();
        builder.sequence = self.record().sequence().saturating_add(1);
        let blind = self.sessions.random().take();
        let Some(record) = builder.sign(&self.secret, &blind) else {
            return false;
        };
        self.sessions.set_record(&record);
        true
    }

    /// The packets to send, in this order.
    pub fn take_packets(&mut self) -> Vec<(Endpoint, Vec<u8>)> {
        self.sessions.take_packets()
    }

    pub fn take_found(&mut self) -> Vec<Found> {
        let mut out = Vec::new();
        out.append(&mut self.found);
        out
    }

    /// Takes a packet from the network.
    pub fn receive(&mut self, now: u64, from: &Endpoint, bytes: &[u8]) {
        self.sessions.receive(now, from, bytes);
        self.work(now);
    }

    /// Does what is due. Call this about ten times in a second.
    pub fn tick(&mut self, now: u64) {
        self.sessions.tick(now);
        self.work(now);
        let sequence = self.record().sequence();
        for _ in 0..CHECKS {
            let Some(node) = self.table.next_due(now, sequence) else {
                break;
            };
            self.sessions
                .call(now, &node.record, &node.endpoint, Ask::Ping);
        }
        if now >= self.refresh_at {
            self.refresh(now);
        }
        self.drive(now);
    }

    fn refresh(&mut self, now: u64) {
        let has_enough = self.table.count().1 >= ENOUGH;
        let pause = if has_enough { REFRESH } else { EARLY_REFRESH };
        self.refresh_at = now.saturating_add(pause);
        if !has_enough {
            for at in 0..self.settings.bootnodes.len() {
                if let Some(record) = self.settings.bootnodes.get(at) {
                    if let Some(first) = endpoint_of(record, self.settings.family) {
                        let endpoint = self.best_endpoint(now, record, &first);
                        self.table.add(record, &endpoint, now);
                    }
                }
            }
        }
        let target = if self.is_self_next {
            *self.record().id()
        } else {
            self.sessions.random().take()
        };
        self.is_self_next = !self.is_self_next;
        self.lookup(now, &target);
    }

    /// Looks for the nodes closest to an ID. Gives the number that the result will
    /// have, unless there are too many lookups already.
    pub fn lookup(&mut self, now: u64, target: &NodeId) -> Option<u64> {
        if self.lookups.len() >= MOST_LOOKUPS {
            return None;
        }
        let number = self.next_lookup;
        self.next_lookup = self.next_lookup.wrapping_add(1);
        let mut lookup = Lookup::new(number, target);
        for node in self.table.closest(target, 16, false, None) {
            lookup.add(&node.record, &node.endpoint);
        }
        self.lookups.push(lookup);
        self.drive(now);
        Some(number)
    }

    /// Looks for a random ID, which finds nodes from everywhere.
    pub fn random_lookup(&mut self, now: u64) -> Option<u64> {
        let target = self.sessions.random().take();
        self.lookup(now, &target)
    }

    /// How many lookups are under way.
    pub fn lookup_count(&self) -> usize {
        self.lookups.len()
    }

    /// Where to ask a node: where the table has it, or else at `first`. If it was silent
    /// there lately, it is asked at its other endpoint.
    fn best_endpoint(&self, now: u64, record: &Record, first: &Endpoint) -> Endpoint {
        if let Some(node) = self.table.get(record.id()) {
            if record.has_endpoint(&node.endpoint) {
                return node.endpoint;
            }
        }
        if self.silent.has(now, first) {
            if let Some(other) = self.awake_other(now, record, first) {
                return other;
            }
        }
        *first
    }

    /// The other endpoint of a node, if it wasn't silent there lately.
    fn awake_other(&self, now: u64, record: &Record, endpoint: &Endpoint) -> Option<Endpoint> {
        let other = other_endpoint(record, self.settings.family, endpoint)?;
        if self.silent.has(now, &other) {
            None
        } else {
            Some(other)
        }
    }

    /// Sends a TALKREQ message. Gives the number that the answer will have.
    pub fn talk(
        &mut self,
        now: u64,
        record: &Record,
        protocol: &[u8],
        request: &[u8],
    ) -> Option<u64> {
        let first = endpoint_of(record, self.settings.family)?;
        let endpoint = self.best_endpoint(now, record, &first);
        let ask = Ask::Talk {
            protocol: protocol.to_vec(),
            request: request.to_vec(),
        };
        let number = self.sessions.call(now, record, &endpoint, ask.clone())?;
        self.talks.push(Talk {
            number,
            call: number,
            ask,
            record: record.clone(),
            other: other_endpoint(record, self.settings.family, &endpoint),
        });
        Some(number)
    }

    /// Takes the TALKREQ message that was sent with this call, if there is one.
    fn take_talk(&mut self, call: u64) -> Option<Talk> {
        let mut out = None;
        let mut old = Vec::new();
        old.append(&mut self.talks);
        for talk in old {
            if talk.call == call {
                out = Some(talk);
            } else {
                self.talks.push(talk);
            }
        }
        out
    }

    /// Asks a node again that was silent, at its other endpoint. Gives the number of the
    /// call, if there is such an endpoint and it wasn't silent lately.
    fn ask_elsewhere(
        &mut self,
        now: u64,
        record: &Record,
        other: Option<Endpoint>,
        ask: Ask,
    ) -> Option<u64> {
        let endpoint = other?;
        if self.silent.has(now, &endpoint) {
            return None;
        }
        self.sessions.call(now, record, &endpoint, ask)
    }

    pub fn answer_talk(&mut self, now: u64, peer: &Peer, id: &RequestId, response: &[u8]) {
        let message = Message::TalkResponse {
            id: id.clone(),
            response: response.to_vec(),
        };
        self.sessions.respond(now, peer, &message);
    }

    /// Sends a FINDNODE request, and notes what was asked for.
    fn query(
        &mut self,
        now: u64,
        record: &Record,
        endpoint: &Endpoint,
        distances: Vec<u64>,
    ) -> Option<u64> {
        let ask = Ask::FindNode {
            distances: distances.clone(),
        };
        let call = self.sessions.call(now, record, endpoint, ask)?;
        self.queries.push(Query {
            call,
            distances,
            record: record.clone(),
            other: other_endpoint(record, self.settings.family, endpoint),
        });
        Some(call)
    }

    fn take_query(&mut self, call: u64) -> Option<Query> {
        let mut out = None;
        let mut old = Vec::new();
        old.append(&mut self.queries);
        for query in old {
            if query.call == call {
                out = Some(query);
            } else {
                self.queries.push(query);
            }
        }
        out
    }

    /// Sends what the lookups want to know next, and ends those that are done.
    fn drive(&mut self, now: u64) {
        let mut old = Vec::new();
        old.append(&mut self.lookups);
        let mut kept = Vec::new();
        for mut lookup in old {
            // More than one can fail to be asked, but this is tried again soon.
            for _ in 0..MOST_RECORDS {
                let Some((record, endpoint, distances)) = lookup.next() else {
                    break;
                };
                let endpoint = self.best_endpoint(now, &record, &endpoint);
                let call = if self.silent.has(now, &endpoint) {
                    None
                } else {
                    self.query(now, &record, &endpoint, distances)
                };
                lookup.asked(record.id(), call);
            }
            if lookup.is_done() {
                self.found.push(Found::Lookup {
                    number: lookup.number,
                    closest: lookup.result(),
                });
            } else {
                kept.push(lookup);
            }
        }
        self.lookups = kept;
    }

    fn work(&mut self, now: u64) {
        let events = self.sessions.take_events();
        if events.is_empty() {
            return;
        }
        for event in events {
            match event {
                Event::Unknown { peer, nonce } => {
                    let known = self.table.get(&peer.id).map(|node| &node.record);
                    self.sessions.challenge(now, &peer, &nonce, known);
                }
                Event::Met { peer, record } => {
                    self.silent.answered(&peer.endpoint);
                    // Its own record has to say where it is, since that is what others
                    // would hear.
                    let (four, six) = endpoints_of(&record, self.settings.family);
                    if four == Some(peer.endpoint) || six == Some(peer.endpoint) {
                        self.add(now, &record, &peer.endpoint);
                    }
                }
                Event::Request { peer, message } => self.answer(now, &peer, message),
                Event::Answer {
                    call,
                    peer,
                    message,
                } => self.answered(now, call, &peer, message),
                Event::Failed { call, peer } => self.failed(now, call, &peer),
            }
        }
        self.drive(now);
    }

    fn add(&mut self, now: u64, record: &Record, endpoint: &Endpoint) {
        if self.table.add(record, endpoint, now) == Added::Updated {
            self.found.push(Found::Live(record.clone()));
        }
    }

    fn answer(&mut self, now: u64, peer: &Peer, message: Message) {
        match message {
            Message::Ping { id, sequence } => {
                let pong = Message::Pong {
                    id,
                    sequence: self.record().sequence(),
                    address: peer.endpoint.address,
                    port: peer.endpoint.port,
                };
                self.sessions.respond(now, peer, &pong);
                self.compare(now, peer, sequence);
            }
            Message::FindNode { id, distances } => self.answer_query(now, peer, &id, &distances),
            Message::TalkRequest {
                id,
                protocol,
                request,
            } => {
                let mut is_known = false;
                for known in &self.settings.protocols {
                    if *known == protocol {
                        is_known = true;
                    }
                }
                if is_known {
                    self.found.push(Found::TalkRequest {
                        peer: *peer,
                        id,
                        protocol,
                        request,
                    });
                } else {
                    self.answer_talk(now, peer, &id, &[]);
                }
            }
            _ => {}
        }
    }

    /// Asks a node for its record if it has a newer one than the table. It may call from
    /// its other endpoint, so it is asked where it is now.
    fn compare(&mut self, now: u64, peer: &Peer, sequence: u64) {
        let record = match self.table.get(&peer.id) {
            Some(node) if node.record.sequence() < sequence => node.record.clone(),
            _ => return,
        };
        self.query(now, &record, &peer.endpoint, vec![0]);
    }

    /// Answers with nodes at these distances from this one that the asking node
    /// could reach.
    fn answer_query(&mut self, now: u64, peer: &Peer, id: &RequestId, distances: &[u64]) {
        let mut records: Vec<Vec<u8>> = Vec::new();
        let mut done: Vec<u64> = Vec::new();
        for distance in distances.iter().take(MOST_DISTANCES) {
            if *distance > 256 || done.contains(distance) {
                continue;
            }
            done.push(*distance);
            if *distance == 0 && records.len() < MOST_RECORDS {
                records.push(self.record().encoding().to_vec());
                continue;
            }
            for node in self.table.at_distance(*distance as usize) {
                if records.len() < MOST_RECORDS
                    && *node.record.id() != peer.id
                    && peer.endpoint.address.may_name(&node.endpoint.address)
                {
                    records.push(node.record.encoding().to_vec());
                }
            }
        }
        let mut parts: Vec<Vec<Vec<u8>>> = Vec::new();
        let mut part = Vec::new();
        for record in records {
            part.push(record);
            if part.len() >= PER_MESSAGE {
                parts.push(part);
                part = Vec::new();
            }
        }
        if !part.is_empty() || parts.is_empty() {
            parts.push(part);
        }
        let total = parts.len() as u64;
        for records in parts {
            let message = Message::Nodes {
                id: id.clone(),
                total,
                records,
            };
            self.sessions.respond(now, peer, &message);
        }
    }

    fn answered(&mut self, now: u64, call: u64, peer: &Peer, message: Message) {
        let was_checked = match self.table.get(&peer.id) {
            Some(node) => node.checks > 0,
            None => true,
        };
        let is_pong = matches!(message, Message::Pong { .. });
        self.table.answered(&peer.id, &peer.endpoint, is_pong, now);
        self.silent.answered(&peer.endpoint);
        if !was_checked {
            if let Some(node) = self.table.get(&peer.id) {
                if node.checks > 0 {
                    self.found.push(Found::Live(node.record.clone()));
                }
            }
        }
        match message {
            Message::Pong {
                sequence,
                address,
                port,
                ..
            } => {
                self.vote(now, &peer.id, &Endpoint { address, port });
                self.compare(now, peer, sequence);
            }
            Message::Nodes { records, .. } => {
                let distances = match self.take_query(call) {
                    Some(query) => query.distances,
                    None => Vec::new(),
                };
                let nodes = self.read_records(now, peer, &distances, &records);
                for (record, endpoint) in &nodes {
                    // The table would check it at once.
                    if !self.silent.has(now, endpoint) {
                        self.add(now, record, endpoint);
                    }
                    if *record.id() != peer.id {
                        self.found.push(Found::Node(record.clone()));
                    }
                }
                for lookup in self.lookups.iter_mut() {
                    if lookup.ended(call, true) {
                        for (record, endpoint) in &nodes {
                            lookup.add(record, endpoint);
                        }
                    }
                }
            }
            Message::TalkResponse { response, .. } => {
                if let Some(talk) = self.take_talk(call) {
                    self.found.push(Found::TalkResponse {
                        number: talk.number,
                        response: Some(response),
                    });
                }
            }
            _ => {}
        }
    }

    /// The records of an answer that are signed, asked for, and of nodes at an address
    /// that the answering node may name.
    fn read_records(
        &mut self,
        now: u64,
        peer: &Peer,
        distances: &[u64],
        records: &[Vec<u8>],
    ) -> Vec<(Record, Endpoint)> {
        let mut out: Vec<(Record, Endpoint)> = Vec::new();
        for bytes in records.iter().take(MOST_RECORDS) {
            let Some(record) = self.decode(bytes) else {
                continue;
            };
            let id = *record.id();
            if id == *self.record().id() {
                continue;
            }
            if !distances.contains(&(distance(&peer.id, &id) as u64)) {
                continue;
            }
            let (four, six) = endpoints_of(&record, self.settings.family);
            let first = match named(&peer.endpoint, four) {
                Some(four) => Some(four),
                None => named(&peer.endpoint, six),
            };
            let Some(first) = first else {
                continue;
            };
            let endpoint = self.best_endpoint(now, &record, &first);
            let mut is_new = true;
            for (other, _) in &out {
                if *other.id() == id {
                    is_new = false;
                }
            }
            if is_new {
                out.push((record, endpoint));
            }
        }
        out
    }

    /// The record that these bytes are, if it is signed. The signature is checked only
    /// if the same bytes didn't come lately.
    fn decode(&mut self, bytes: &[u8]) -> Option<Record> {
        for record in &self.checked {
            if record.encoding() == bytes {
                return Some(record.clone());
            }
        }
        let record = Record::decode(bytes).ok()?;
        if self.checked.len() < CHECKED {
            self.checked.push(record.clone());
        } else if let Some(place) = self.checked.get_mut(self.next_checked) {
            *place = record.clone();
        }
        self.next_checked = self.next_checked.saturating_add(1) % CHECKED;
        Some(record)
    }

    fn failed(&mut self, now: u64, call: u64, peer: &Peer) {
        self.silent.failed(now, &peer.endpoint);
        self.note_failure(now, peer);
        if let Some(query) = self.take_query(call) {
            let ask = Ask::FindNode {
                distances: query.distances.clone(),
            };
            let next = self.ask_elsewhere(now, &query.record, query.other, ask);
            if let Some(next) = next {
                self.queries.push(Query {
                    call: next,
                    distances: query.distances,
                    record: query.record,
                    other: None,
                });
            }
            for lookup in self.lookups.iter_mut() {
                match next {
                    Some(next) => lookup.moved(call, next),
                    None => {
                        lookup.ended(call, false);
                    }
                }
            }
            return;
        }
        if let Some(talk) = self.take_talk(call) {
            match self.ask_elsewhere(now, &talk.record, talk.other, talk.ask.clone()) {
                Some(next) => self.talks.push(Talk {
                    number: talk.number,
                    call: next,
                    ask: talk.ask,
                    record: talk.record,
                    other: None,
                }),
                None => self.found.push(Found::TalkResponse {
                    number: talk.number,
                    response: None,
                }),
            }
        }
    }

    /// Has the table ask a node at its other endpoint, or count the failure if it has none.
    fn note_failure(&mut self, now: u64, peer: &Peer) {
        let other = match self.table.get(&peer.id) {
            Some(node) if node.endpoint == peer.endpoint => {
                self.awake_other(now, &node.record, &node.endpoint)
            }
            _ => return,
        };
        let has_moved = match other {
            Some(other) => self.table.move_to(&peer.id, &other, now),
            None => false,
        };
        if !has_moved {
            self.table.failed(&peer.id, now);
        }
    }

    /// Counts what a node says of the local address, and changes the record if enough
    /// of them agree on another one.
    fn vote(&mut self, now: u64, voter: &NodeId, endpoint: &Endpoint) {
        if !self.settings.may_move || endpoint.address.is_special() || endpoint.port == 0 {
            return;
        }
        let votes = match endpoint.address {
            Address::V4(_) => &mut self.votes4,
            Address::V6(_) => &mut self.votes6,
        };
        let Some(place) = votes.add(now, voter, endpoint) else {
            return;
        };
        let old = match place.address {
            Address::V4(_) => self.record().endpoint4(),
            Address::V6(_) => self.record().endpoint6(),
        };
        if old == Some(place) {
            return;
        }
        let mut builder = self.record().to_builder();
        builder.set_endpoint(&place);
        if self.change_record(&builder) {
            self.found.push(Found::Moved(self.record().clone()));
        }
    }
}
