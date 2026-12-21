use crate::*;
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

    fn id(&mut self) -> NodeId {
        std::array::from_fn(|_| self.next() as u8)
    }

    fn below(&mut self, bound: usize) -> usize {
        self.next() as usize % bound
    }
}

fn node(secret: &[u8; 32], sequence: u64, address: [u8; 4]) -> (Record, Endpoint) {
    let endpoint = Endpoint {
        address: Address::V4(address),
        port: 9000,
    };
    let mut builder = Builder::new(sequence);
    builder.set_endpoint(&endpoint);
    (builder.sign(secret, &[9; 32]).unwrap(), endpoint)
}

#[test]
fn distances() {
    let mut noise = Noise(3);
    for _ in 0..200 {
        let (from, random, other) = (noise.id(), noise.id(), noise.id());
        assert_eq!(distance(&from, &from), 0);
        for at in 0..=256 {
            let id = id_at(&from, at, &random);
            assert_eq!(distance(&from, &id), at);
        }
        let xor = |id: &NodeId| -> Vec<u8> { id.iter().zip(&from).map(|(a, b)| a ^ b).collect() };
        assert_eq!(
            is_closer(&from, &random, &other),
            xor(&random) < xor(&other)
        );
        assert!(!is_closer(&from, &random, &random));
    }
}

/// Thousands of random changes, with the limits checked after each.
#[test]
fn the_limits_always_hold() {
    let mut noise = Noise(8);
    let local = noise.id();
    let mut table = Table::new(&local);
    let nodes: Vec<([u8; 32], [u8; 4])> = (0..600)
        .map(|i| (noise.id(), [8, 8, (i % 40) as u8, i as u8]))
        .collect();
    let made: Vec<_> = nodes
        .iter()
        .map(|(secret, ip)| [node(secret, 1, *ip), node(secret, 2, [8, 9, ip[2], ip[3]])])
        .collect();
    let mut outcomes = [0usize; 5];
    for step in 0..6000u64 {
        let (record, endpoint) = &made[noise.below(600)][(noise.below(8) == 0) as usize];
        let id = *record.id();
        match noise.below(6) {
            0..=3 => {
                let added = table.add(record, endpoint, step);
                outcomes[added as usize] += 1;
            }
            4 => table.answered(&id, endpoint, step),
            _ => {
                table.failed(&id, step);
            }
        }
        let mut ranges = std::collections::HashMap::new();
        for at in 1..=256 {
            let (nodes, spare) = table.sizes(at);
            assert!(nodes <= MOST_NODES && spare <= MOST_SPARE);
            let mut near = std::collections::HashMap::new();
            for node in table.at_distance(at) {
                assert_eq!(distance(&local, node.record.id()), at);
                *near
                    .entry(format!("{:?}", node.endpoint.address.range()))
                    .or_insert(0) += 1;
                *ranges
                    .entry(format!("{:?}", node.endpoint.address.range()))
                    .or_insert(0) += 1;
            }
            assert!(near.values().all(|count| *count <= PER_RANGE_AND_BUCKET));
        }
        assert!(ranges.values().all(|count| *count <= PER_RANGE));
    }
    assert!(outcomes.iter().all(|count| *count > 0), "{outcomes:?}");
}

#[test]
fn the_closest_are_found() {
    let mut noise = Noise(4);
    let local = noise.id();
    let mut table = Table::new(&local);
    let mut ids = Vec::new();
    for i in 0..120u8 {
        // Of a private network, so without limits for ranges.
        let (record, endpoint) = node(&noise.id(), 1, [10, 0, 0, i]);
        if table.add(&record, &endpoint, 0) == Added::New {
            if i % 3 > 0 {
                table.answered(record.id(), &endpoint, 0);
                ids.push(*record.id());
            }
        }
    }
    assert_eq!(table.count().1, ids.len());
    for _ in 0..50 {
        let target = noise.id();
        ids.sort_by_key(|id| -> Vec<u8> { id.iter().zip(&target).map(|(a, b)| a ^ b).collect() });
        let except = ids[1];
        let found = table.closest(&target, 16, true, Some(&except));
        let found: Vec<NodeId> = found.iter().map(|node| *node.record.id()).collect();
        let mut known = ids[..17].to_vec();
        known.remove(1);
        assert_eq!(found, known);
    }
}

#[test]
fn checks_and_spares() {
    let mut noise = Noise(5);
    let local = noise.id();
    let mut table = Table::new(&local);
    let mut far = Vec::new();
    while far.len() < 30 {
        let made = node(&noise.id(), 1, [10, 0, 0, far.len() as u8]);
        if distance(&local, made.0.id()) == 256 {
            far.push(made);
        }
    }
    for (i, (record, endpoint)) in far.iter().enumerate() {
        let added = table.add(record, endpoint, 100);
        let known = if i < 16 { Added::New } else { Added::Spare };
        assert_eq!(added, known);
        assert_eq!(table.add(record, endpoint, 100), Added::Known);
    }
    assert_eq!(table.sizes(256), (16, 10));
    // Nobody is named before it answered.
    assert!(table.at_distance(256).is_empty());

    // Each is due once, and then not for a while.
    for _ in 0..16 {
        let due = table.next_due(100).unwrap();
        table.answered(due.record.id(), &due.endpoint, 100);
    }
    assert!(table.next_due(100 + 9_999).is_none());
    assert!(table.next_due(100 + 10_000).is_some());
    assert_eq!(table.at_distance(256).len(), 16);

    // One that often answered isn't dropped at once.
    let (record, endpoint) = &far[0];
    for _ in 0..8 {
        table.answered(record.id(), endpoint, 200);
    }
    assert!(!table.failed(record.id(), 300) && !table.failed(record.id(), 300));
    assert!(table.failed(record.id(), 300));
    // The newest spare one has its place.
    assert_eq!(table.sizes(256), (16, 9));
    assert!(table.get(record.id()).is_none() && table.get(far[29].0.id()).is_some());

    // The local node is never in its own table.
    let secret = noise.id();
    let (own, endpoint) = node(&secret, 1, [10, 0, 0, 1]);
    assert_eq!(Table::new(own.id()).add(&own, &endpoint, 0), Added::Refused);
}

/// The addresses of one owner get only a few places.
#[test]
fn one_range_of_addresses() {
    let mut noise = Noise(6);
    let mut table = Table::new(&noise.id());
    let mut added = 0;
    for i in 0..200u8 {
        let (record, endpoint) = node(&noise.id(), 1, [8, 8, 8, i]);
        added += (table.add(&record, &endpoint, 0) != Added::Refused) as usize;
    }
    assert!(added > 2 && added <= PER_RANGE);
    let (all, _) = table.count();
    assert!(all <= added);
}
