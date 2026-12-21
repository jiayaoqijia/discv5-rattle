// What other nodes say of where this one is. Each PONG has the address that the PING
// came from.

use enr::{Endpoint, NodeId};

/// How many nodes have to agree.
pub const FEWEST_VOTES: usize = 10;
/// How many votes count, and for how many milliseconds.
const MOST_VOTES: usize = 100;
const LIFETIME: u64 = 300_000;

struct Vote {
    voter: NodeId,
    endpoint: Endpoint,
    time: u64,
}

/// The newest vote of each node, from the oldest to the newest.
pub struct Votes {
    votes: Vec<Vote>,
}

impl Votes {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Votes {
        Votes { votes: Vec::new() }
    }

    /// Counts a vote, and gives the endpoint that more than half agree on, if they
    /// are enough.
    pub fn add(&mut self, now: u64, voter: &NodeId, endpoint: &Endpoint) -> Option<Endpoint> {
        let mut old = Vec::new();
        old.append(&mut self.votes);
        for vote in old {
            if vote.voter != *voter && vote.time.saturating_add(LIFETIME) > now {
                self.votes.push(vote);
            }
        }
        if self.votes.len() >= MOST_VOTES {
            self.votes.remove(0);
        }
        self.votes.push(Vote {
            voter: *voter,
            endpoint: *endpoint,
            time: now,
        });
        let mut same = 0usize;
        for vote in &self.votes {
            if vote.endpoint == *endpoint {
                same = same.saturating_add(1);
            }
        }
        if same >= FEWEST_VOTES && same > self.votes.len() / 2 {
            Some(*endpoint)
        } else {
            None
        }
    }
}
