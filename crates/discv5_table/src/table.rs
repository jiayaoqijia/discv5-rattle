use crate::distance::{distance, is_closer};
use enr::{Address, Endpoint, NodeId, Record};

/// How many nodes a bucket has at most.
pub const MOST_NODES: usize = 16;
/// How many more wait there for one of them to go.
pub const MOST_SPARE: usize = 10;
/// How many nodes may have addresses of one range, in the whole table and in one
/// bucket. Otherwise, a single owner of many addresses could fill it.
pub const PER_RANGE: usize = 10;
pub const PER_RANGE_AND_BUCKET: usize = 2;

/// One for each distance but 0.
const BUCKETS: usize = 256;

/// When a node is checked for the first time after an answer, and the longest time
/// between two checks. In between, the time doubles.
const FIRST_CHECK: u64 = 10_000;
const LONGEST_PAUSE: u64 = 300_000;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Node {
    pub record: Record,
    /// Where it gets its packets.
    pub endpoint: Endpoint,
    /// How often it has answered. It is only named to others if it did.
    pub checks: u32,
    /// When it should be asked again whether it is there.
    pub next_check: u64,
}

struct Bucket {
    nodes: Vec<Node>,
    /// The newest one is last.
    spare: Vec<Node>,
}

pub struct Table {
    local: NodeId,
    /// The nodes at distance `i + 1` are in bucket `i`.
    buckets: Vec<Bucket>,
}

/// What became of a node that was to be added.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Added {
    New,
    /// It was there, and now has this newer record.
    Updated,
    /// It was there, with this record or a newer one.
    Known,
    /// Its bucket is full, so it waits.
    Spare,
    /// This is the local node, or there are too many of its range of addresses.
    Refused,
}

fn place(nodes: &[Node], id: &NodeId) -> Option<usize> {
    let mut i = 0;
    while i < nodes.len() {
        if nodes[i].record.id() == id {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// How many of the nodes but `id` have an address of this range.
fn count_range(nodes: &[Node], range: &Address, id: &NodeId) -> usize {
    let mut count = 0usize;
    for node in nodes {
        if node.endpoint.address.range() == *range && node.record.id() != id {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Takes out the element at this place, and keeps the order of the others.
fn take_out(nodes: &mut Vec<Node>, at: usize) -> Option<Node> {
    if at < nodes.len() {
        Some(nodes.remove(at))
    } else {
        None
    }
}

fn pause(checks: u32) -> u64 {
    let mut pause = FIRST_CHECK;
    let mut left = checks;
    while left > 1 && pause < LONGEST_PAUSE {
        pause = pause.saturating_mul(2);
        left -= 1;
    }
    if pause > LONGEST_PAUSE {
        LONGEST_PAUSE
    } else {
        pause
    }
}

/// Puts a node in a list that goes from the closest to the farthest, and has at most
/// `most` of them.
fn insert<'a>(list: &mut Vec<&'a Node>, node: &'a Node, target: &NodeId, most: usize) {
    let mut at = list.len();
    while at > 0 {
        let before = at - 1;
        match list.get(before) {
            Some(other) if is_closer(target, node.record.id(), other.record.id()) => at = before,
            _ => break,
        }
    }
    if at >= most {
        return;
    }
    if at <= list.len() {
        list.insert(at, node);
    }
    list.truncate(most);
}

impl Table {
    pub fn new(local: &NodeId) -> Table {
        let mut buckets = Vec::new();
        for _ in 0..BUCKETS {
            buckets.push(Bucket {
                nodes: Vec::new(),
                spare: Vec::new(),
            });
        }
        Table {
            local: *local,
            buckets,
        }
    }

    fn bucket(&self, id: &NodeId) -> Option<&Bucket> {
        self.buckets.get(distance(&self.local, id).checked_sub(1)?)
    }

    fn bucket_mut(&mut self, id: &NodeId) -> Option<&mut Bucket> {
        let at = distance(&self.local, id).checked_sub(1)?;
        self.buckets.get_mut(at)
    }

    /// Whether another node may have this address.
    fn has_room(&self, id: &NodeId, address: &Address) -> bool {
        // In a private network, all addresses are of a few ranges.
        if address.is_private() || address.is_loopback() {
            return true;
        }
        let range = address.range();
        let Some(bucket) = self.bucket(id) else {
            return false;
        };
        let near = count_range(&bucket.nodes, &range, id).saturating_add(count_range(
            &bucket.spare,
            &range,
            id,
        ));
        if near >= PER_RANGE_AND_BUCKET {
            return false;
        }
        let mut all = 0usize;
        for bucket in &self.buckets {
            all = all
                .saturating_add(count_range(&bucket.nodes, &range, id))
                .saturating_add(count_range(&bucket.spare, &range, id));
        }
        all < PER_RANGE
    }

    /// Adds a node, or its newer record. It has to show that it is at this endpoint
    /// before others hear of it.
    pub fn add(&mut self, record: &Record, endpoint: &Endpoint, now: u64) -> Added {
        let id = *record.id();
        let is_allowed = self.has_room(&id, &endpoint.address);
        let Some(bucket) = self.bucket_mut(&id) else {
            return Added::Refused;
        };
        let new = Node {
            record: record.clone(),
            endpoint: *endpoint,
            checks: 0,
            next_check: now,
        };
        if let Some(at) = place(&bucket.nodes, &id) {
            let Some(old) = bucket.nodes.get_mut(at) else {
                return Added::Refused;
            };
            return update(old, new, is_allowed);
        }
        if let Some(at) = place(&bucket.spare, &id) {
            let Some(old) = bucket.spare.get_mut(at) else {
                return Added::Refused;
            };
            return update(old, new, is_allowed);
        }
        if !is_allowed {
            return Added::Refused;
        }
        if bucket.nodes.len() < MOST_NODES {
            bucket.nodes.push(new);
            return Added::New;
        }
        if bucket.spare.len() >= MOST_SPARE {
            take_out(&mut bucket.spare, 0);
        }
        if bucket.spare.len() < MOST_SPARE {
            bucket.spare.push(new);
        }
        Added::Spare
    }

    pub fn get(&self, id: &NodeId) -> Option<&Node> {
        let bucket = self.bucket(id)?;
        bucket.nodes.get(place(&bucket.nodes, id)?)
    }

    /// Notes that a node answered from `endpoint`, if it is the one that the table
    /// has.
    pub fn answered(&mut self, id: &NodeId, endpoint: &Endpoint, now: u64) {
        let Some(bucket) = self.bucket_mut(id) else {
            return;
        };
        let Some(at) = place(&bucket.nodes, id) else {
            return;
        };
        let Some(node) = bucket.nodes.get_mut(at) else {
            return;
        };
        if node.endpoint == *endpoint {
            node.checks = node.checks.saturating_add(1);
            node.next_check = now.saturating_add(pause(node.checks));
        }
    }

    /// Notes that a node didn't answer. One that often did gets more chances. If it
    /// has none left, the newest spare one takes its place. Says whether it is gone.
    pub fn failed(&mut self, id: &NodeId, now: u64) -> bool {
        let Some(bucket) = self.bucket_mut(id) else {
            return false;
        };
        let Some(at) = place(&bucket.nodes, id) else {
            return false;
        };
        let Some(node) = bucket.nodes.get_mut(at) else {
            return false;
        };
        node.checks /= 3;
        if node.checks > 0 {
            node.next_check = now.saturating_add(FIRST_CHECK);
            return false;
        }
        take_out(&mut bucket.nodes, at);
        if let Some(mut spare) = bucket.spare.pop() {
            spare.next_check = now;
            if bucket.nodes.len() < MOST_NODES {
                bucket.nodes.push(spare);
            }
        }
        true
    }

    /// The node whose check is the longest overdue, if one is. Its next check is put
    /// off, so that it isn't given again before its answer can be there.
    pub fn next_due(&mut self, now: u64) -> Option<Node> {
        let mut oldest: Option<NodeId> = None;
        let mut time = now;
        for bucket in &self.buckets {
            for node in &bucket.nodes {
                if node.next_check < time || (node.next_check == time && oldest.is_none()) {
                    oldest = Some(*node.record.id());
                    time = node.next_check;
                }
            }
        }
        let id = oldest?;
        let bucket = self.bucket_mut(&id)?;
        let at = place(&bucket.nodes, &id)?;
        let node = bucket.nodes.get_mut(at)?;
        node.next_check = now.saturating_add(FIRST_CHECK);
        Some(node.clone())
    }

    /// The nodes closest to the target, the closest first, without `except`.
    pub fn closest(
        &self,
        target: &NodeId,
        most: usize,
        only_checked: bool,
        except: Option<&NodeId>,
    ) -> Vec<Node> {
        let mut found: Vec<&Node> = Vec::new();
        for bucket in &self.buckets {
            for node in &bucket.nodes {
                if only_checked && node.checks == 0 {
                    continue;
                }
                if Some(node.record.id()) == except {
                    continue;
                }
                insert(&mut found, node, target, most);
            }
        }
        let mut out = Vec::new();
        for node in &found {
            out.push((*node).clone());
        }
        out
    }

    /// The checked nodes at this distance from the local one.
    pub fn at_distance(&self, distance: usize) -> Vec<&Node> {
        let mut out = Vec::new();
        if distance == 0 {
            return out;
        }
        let Some(bucket) = self.buckets.get(distance - 1) else {
            return out;
        };
        for node in &bucket.nodes {
            if node.checks > 0 {
                out.push(node);
            }
        }
        out
    }

    /// How many nodes there are, and how many of them have answered.
    pub fn count(&self) -> (usize, usize) {
        let mut all = 0usize;
        let mut checked = 0usize;
        for bucket in &self.buckets {
            all = all.saturating_add(bucket.nodes.len());
            for node in &bucket.nodes {
                if node.checks > 0 {
                    checked = checked.saturating_add(1);
                }
            }
        }
        (all, checked)
    }

    /// The nodes in a bucket and those that wait there, for tests.
    pub fn sizes(&self, distance: usize) -> (usize, usize) {
        match self.buckets.get(distance.saturating_sub(1)) {
            Some(bucket) => (bucket.nodes.len(), bucket.spare.len()),
            None => (0, 0),
        }
    }
}

/// Replaces a node's record by a newer one.
fn update(old: &mut Node, new: Node, is_allowed: bool) -> Added {
    if new.record.sequence() <= old.record.sequence() {
        return Added::Known;
    }
    if new.endpoint == old.endpoint {
        old.record = new.record;
        return Added::Updated;
    }
    if !is_allowed {
        return Added::Refused;
    }
    // At a new endpoint, it has to answer again.
    *old = new;
    Added::Updated
}
