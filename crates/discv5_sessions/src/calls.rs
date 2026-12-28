// The requests that wait for an answer.

use crate::sessions::{Ask, Peer};
use discv5_secp256k1::PublicKey;
use discv5_wire::{Message, Nonce};
use enr::Endpoint;

/// How many milliseconds an answer may take, and each step of a handshake.
pub const TIMEOUT: u64 = 1000;
/// How often a request is sent again.
const RETRIES: u32 = 1;
/// How long a request may wait for the handshake of another one.
const LONGEST_WAIT: u64 = 5000;
/// How many requests to one node there may be at once.
pub const MOST_CALLS_PER_PEER: usize = 8;
/// How many messages may answer one request.
const MOST_PARTS: u64 = 16;
/// How many packets from the asked endpoint are looked at for each time that a request is
/// sent, however many come from there otherwise: the answer, the question who this is, and
/// as many again.
const MOST_AWAITED: u32 = 34;

pub struct Call {
    pub number: u64,
    pub peer: Peer,
    pub key: PublicKey,
    pub request: Message,
    /// Of the last packet with this request, or nothing if it wasn't sent yet.
    pub nonce: Option<Nonce>,
    pub deadline: u64,
    pub tries: u32,
    /// Whether it already led to a handshake.
    pub is_challenged: bool,
    /// How many packets were looked at since it was sent.
    awaited: u32,
    /// The records so far, if the answer has several messages.
    records: Vec<Vec<u8>>,
    parts: u64,
}

/// What a message is to the calls.
pub enum Outcome {
    /// It answers none of them.
    NoCall,
    /// More messages belong to this answer.
    Partial,
    Answer(u64, Message),
}

pub struct Calls {
    pub list: Vec<Call>,
    next: u64,
}

impl Calls {
    pub fn new() -> Calls {
        Calls {
            list: Vec::new(),
            next: 0,
        }
    }

    pub fn count(&self, peer: &Peer) -> usize {
        let mut count = 0usize;
        for call in &self.list {
            if call.peer == *peer {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Whether a request to this node is on its way.
    pub fn is_busy(&self, peer: &Peer) -> bool {
        for call in &self.list {
            if call.peer == *peer && call.nonce.is_some() {
                return true;
            }
        }
        false
    }

    /// Whether a packet from here may be an answer. Each call has room for a few.
    pub fn awaits(&mut self, from: &Endpoint) -> bool {
        for call in self.list.iter_mut() {
            let is_asked = call.nonce.is_some() && call.peer.endpoint == *from;
            if is_asked && call.awaited < MOST_AWAITED {
                call.awaited = call.awaited.saturating_add(1);
                return true;
            }
        }
        false
    }

    /// Adds a request that isn't sent yet.
    pub fn add(
        &mut self,
        now: u64,
        peer: &Peer,
        key: &PublicKey,
        ask: Ask,
        id: Vec<u8>,
    ) -> Option<u64> {
        if self.count(peer) >= MOST_CALLS_PER_PEER {
            return None;
        }
        let number = self.next;
        self.next = self.next.wrapping_add(1);
        self.list.push(Call {
            number,
            peer: *peer,
            key: *key,
            request: ask.into_message(id),
            nonce: None,
            deadline: now.saturating_add(LONGEST_WAIT),
            tries: 0,
            is_challenged: false,
            awaited: 0,
            records: Vec::new(),
            parts: 0,
        });
        Some(number)
    }

    /// Where the call is whose last packet had this nonce, and went to `peer`'s
    /// endpoint.
    pub fn with_nonce(&self, nonce: &Nonce) -> Option<usize> {
        let mut i = 0;
        while i < self.list.len() {
            if self.list[i].nonce == Some(*nonce) {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Takes a call out.
    pub fn take(&mut self, at: usize) -> Option<Call> {
        if at < self.list.len() {
            Some(self.list.remove(at))
        } else {
            None
        }
    }

    /// Matches an answer with its request.
    pub fn answer(&mut self, peer: &Peer, message: Message) -> Outcome {
        let mut at = 0;
        while at < self.list.len() {
            let call = &self.list[at];
            if call.peer == *peer && call.nonce.is_some() && call.request.id() == message.id() {
                break;
            }
            at += 1;
        }
        let Some(call) = self.list.get_mut(at) else {
            return Outcome::NoCall;
        };
        if !message.answers(&call.request) {
            return Outcome::NoCall;
        }
        let number = call.number;
        let answer = match message {
            Message::Nodes {
                id,
                total,
                mut records,
            } => {
                call.parts = call.parts.saturating_add(1);
                call.records.append(&mut records);
                if call.parts < total && call.parts < MOST_PARTS {
                    return Outcome::Partial;
                }
                let mut all = Vec::new();
                all.append(&mut call.records);
                Message::Nodes {
                    id,
                    total,
                    records: all,
                }
            }
            other => other,
        };
        self.take(at);
        Outcome::Answer(number, answer)
    }

    /// The calls whose time is up. Those that may be sent again stay in the list, and
    /// their numbers come first.
    pub fn expire(&mut self, now: u64) -> (Vec<u64>, Vec<Call>) {
        let mut again = Vec::new();
        let mut failed: Vec<Call> = Vec::new();
        let mut kept = Vec::new();
        let mut old = Vec::new();
        old.append(&mut self.list);
        for mut call in old {
            if call.deadline > now {
                kept.push(call);
            } else if call.nonce.is_some() && call.tries < RETRIES && call.parts == 0 {
                call.tries = call.tries.saturating_add(1);
                call.is_challenged = false;
                call.awaited = 0;
                again.push(call.number);
                kept.push(call);
            } else {
                failed.push(call);
            }
        }
        self.list = kept;
        (again, failed)
    }

    /// Takes out the calls to a node that wait for its handshake.
    pub fn take_waiting(&mut self, peer: &Peer) -> Vec<Call> {
        let mut taken = Vec::new();
        let mut kept = Vec::new();
        let mut old = Vec::new();
        old.append(&mut self.list);
        for call in old {
            if call.peer == *peer && call.nonce.is_none() {
                taken.push(call);
            } else {
                kept.push(call);
            }
        }
        self.list = kept;
        taken
    }
}

impl Call {
    /// What came before the time was up, if that is something.
    pub fn into_partial(self) -> Option<Message> {
        if self.records.is_empty() {
            return None;
        }
        Some(Message::Nodes {
            id: self.request.id().clone(),
            total: self.parts,
            records: self.records,
        })
    }
}
