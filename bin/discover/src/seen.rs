// Which nodes were seen, with the number of their newest record.

use enr::{NodeId, Record};

/// The nodes in the order of their IDs.
pub struct Seen {
    nodes: Vec<(NodeId, u64)>,
}

fn is_before(a: &NodeId, b: &NodeId) -> bool {
    for (left, right) in a.iter().zip(b) {
        if left != right {
            return left < right;
        }
    }
    false
}

impl Seen {
    pub fn new() -> Seen {
        Seen { nodes: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// The first place whose node isn't before this one.
    fn place(&self, id: &NodeId) -> usize {
        let mut low = 0usize;
        let mut size = self.nodes.len();
        while size > 0 {
            let half = size / 2;
            let middle = low.saturating_add(half);
            match self.nodes.get(middle) {
                Some((other, _)) if is_before(other, id) => {
                    low = middle.saturating_add(1);
                    size = size.saturating_sub(half).saturating_sub(1);
                }
                _ => size = half,
            }
        }
        low
    }

    /// Notes a record, and says whether it is a new one.
    pub fn note(&mut self, record: &Record) -> bool {
        let at = self.place(record.id());
        if let Some((id, sequence)) = self.nodes.get_mut(at) {
            if id == record.id() {
                let is_new = *sequence < record.sequence();
                if is_new {
                    *sequence = record.sequence();
                }
                return is_new;
            }
        }
        if at <= self.nodes.len() {
            self.nodes.insert(at, (*record.id(), record.sequence()));
        }
        true
    }
}
