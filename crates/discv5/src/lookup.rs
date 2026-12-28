// A search for the nodes that are closest to an ID. It asks the closest ones that it
// knows for closer ones, until those closest have all answered.

use discv5_table::{distance, is_closer};
use enr::{Endpoint, NodeId, Record};

/// How many nodes are asked at once.
pub const PARALLEL: usize = 3;
/// How many of the closest nodes have to answer.
pub const RESULT: usize = 16;
/// How many nodes a lookup remembers.
const MOST_CANDIDATES: usize = 200;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    New,
    /// Asked with the call of this number.
    Asked(u64),
    Answered,
    Failed,
}

struct Candidate {
    record: Record,
    endpoint: Endpoint,
    state: State,
}

pub struct Lookup {
    pub number: u64,
    target: NodeId,
    /// From the closest to the farthest.
    candidates: Vec<Candidate>,
}

/// The distances to ask a node for: the one that the target has, and those next to
/// it, where most of the other close nodes are.
fn distances(target: &NodeId, node: &NodeId) -> Vec<u64> {
    let exact = distance(target, node);
    let mut out = Vec::new();
    if exact > 0 {
        out.push(exact as u64);
    }
    if exact < 256 {
        out.push(exact as u64 + 1);
    }
    if exact > 1 {
        out.push(exact as u64 - 1);
    }
    out
}

impl Lookup {
    pub fn new(number: u64, target: &NodeId) -> Lookup {
        Lookup {
            number,
            target: *target,
            candidates: Vec::new(),
        }
    }

    /// Adds a node that may be asked, unless it is there already.
    pub fn add(&mut self, record: &Record, endpoint: &Endpoint) {
        let id = record.id();
        for candidate in &self.candidates {
            if candidate.record.id() == id {
                return;
            }
        }
        let mut at = self.candidates.len();
        while at > 0 {
            let before = at - 1;
            match self.candidates.get(before) {
                Some(other) if is_closer(&self.target, id, other.record.id()) => at = before,
                _ => break,
            }
        }
        if at >= MOST_CANDIDATES {
            return;
        }
        if at <= self.candidates.len() {
            self.candidates.insert(
                at,
                Candidate {
                    record: record.clone(),
                    endpoint: *endpoint,
                    state: State::New,
                },
            );
        }
        self.candidates.truncate(MOST_CANDIDATES);
    }

    /// The next node to ask, and for which distances.
    pub fn next(&self) -> Option<(Record, Endpoint, Vec<u64>)> {
        let mut asked = 0;
        for candidate in &self.candidates {
            if matches!(candidate.state, State::Asked(_)) {
                asked += 1;
                if asked >= PARALLEL {
                    return None;
                }
            }
        }
        let mut good = 0;
        for candidate in &self.candidates {
            if good >= RESULT {
                return None;
            }
            match candidate.state {
                State::New => {
                    let id = candidate.record.id();
                    return Some((
                        candidate.record.clone(),
                        candidate.endpoint,
                        distances(&self.target, id),
                    ));
                }
                State::Failed => {}
                _ => good += 1,
            }
        }
        None
    }

    fn set(&mut self, id: &NodeId, state: State) {
        for candidate in self.candidates.iter_mut() {
            if candidate.record.id() == id {
                candidate.state = state;
            }
        }
    }

    /// Notes that a node was asked with this call, or can't be asked.
    pub fn asked(&mut self, id: &NodeId, call: Option<u64>) {
        self.set(
            id,
            match call {
                Some(call) => State::Asked(call),
                None => State::Failed,
            },
        );
    }

    /// Notes how a call ended, if it is one of this lookup. Says whether it is.
    pub fn ended(&mut self, call: u64, has_answer: bool) -> bool {
        for candidate in self.candidates.iter_mut() {
            if candidate.state == State::Asked(call) {
                candidate.state = if has_answer {
                    State::Answered
                } else {
                    State::Failed
                };
                return true;
            }
        }
        false
    }

    /// Notes that a node is asked again, with the call `next` in place of `call`.
    pub fn moved(&mut self, call: u64, next: u64) {
        for candidate in self.candidates.iter_mut() {
            if candidate.state == State::Asked(call) {
                candidate.state = State::Asked(next);
            }
        }
    }

    pub fn is_done(&self) -> bool {
        for candidate in &self.candidates {
            if matches!(candidate.state, State::Asked(_)) {
                return false;
            }
        }
        self.next().is_none()
    }

    /// The closest nodes that answered.
    pub fn result(&self) -> Vec<Record> {
        let mut out = Vec::new();
        for candidate in &self.candidates {
            if candidate.state == State::Answered && out.len() < RESULT {
                out.push(candidate.record.clone());
            }
        }
        out
    }
}
