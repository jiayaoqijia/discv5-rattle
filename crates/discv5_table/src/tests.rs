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
            4 => table.answered(&id, endpoint, step % 2 == 0, step),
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
                table.answered(record.id(), &endpoint, true, 0);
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
        let due = table.next_due(100, 1).unwrap();
        table.answered(due.record.id(), &due.endpoint, true, 100);
    }
    assert!(table.next_due(100 + 9_999, 1).is_none());
    assert!(table.next_due(100 + 10_000, 1).is_some());
    assert_eq!(table.at_distance(256).len(), 16);

    // One that often answered isn't dropped at once.
    let (record, endpoint) = &far[0];
    for _ in 0..8 {
        table.answered(record.id(), endpoint, true, 200);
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

/// Node `number` with an endpoint of its own over IPv4, and one over IPv6 in a range that
/// all of them share.
fn with_both(secret: &[u8; 32], sequence: u64, number: u8) -> (Record, Endpoint, Endpoint) {
    let (record, four) = node(secret, sequence, [9, 0, number, 1]);
    let mut address = [0; 16];
    address[..4].copy_from_slice(&[0x26, 0x06, 0x47, 0]);
    address[15] = number;
    let six = Endpoint {
        address: Address::V6(address),
        port: 9000,
    };
    let mut builder = record.to_builder();
    builder.set_endpoint(&six);
    (builder.sign(secret, &[9; 32]).unwrap(), four, six)
}

/// A second endpoint is no way around the limits for ranges.
#[test]
fn nodes_that_move() {
    let mut noise = Noise(9);
    let mut table = Table::new(&noise.id());
    let mut moved = 0;
    for i in 0..200u8 {
        let (record, four, six) = with_both(&noise.id(), 1, i);
        let was_added = table.add(&record, &four, 0) == Added::New;
        let has_moved = table.move_to(record.id(), &six, 50);
        assert!(was_added || !has_moved);
        moved += has_moved as usize;
        if let Some(node) = table.get(record.id()) {
            assert_eq!(node.endpoint, if has_moved { six } else { four });
        }
        if has_moved {
            // It is asked there at once.
            assert_eq!(table.get(record.id()).unwrap().next_check, 50);
        }
    }
    assert!(moved > 2 && moved <= PER_RANGE, "{moved}");
}

/// A node with two endpoints stays where it is while its record has that one, and keeps
/// what it has earned.
#[test]
fn newer_records() {
    let mut noise = Noise(10);
    let mut table = Table::new(&noise.id());
    let secret = noise.id();
    let (old, _, six) = with_both(&secret, 1, 1);
    let id = *old.id();
    assert_eq!(table.add(&old, &six, 0), Added::New);
    table.answered(&id, &six, true, 0);
    let (new, four, _) = with_both(&secret, 2, 1);
    assert_eq!(table.add(&new, &four, 5), Added::Updated);
    let known = table.get(&id).unwrap();
    assert_eq!(
        (&known.record, known.endpoint, known.checks),
        (&new, six, 1)
    );
    // Without that endpoint in its record, it has to answer at the other one.
    let (last, _) = node(&secret, 3, [9, 0, 1, 1]);
    assert_eq!(table.add(&last, &four, 7), Added::Updated);
    let known = table.get(&id).unwrap();
    assert_eq!(
        (known.endpoint, known.checks, known.next_check),
        (four, 0, 7)
    );
}

/// Only a PONG puts the next check off, and a newer local record brings it forward.
#[test]
fn when_a_node_is_checked() {
    let mut noise = Noise(11);
    let mut table = Table::new(&noise.id());
    let (record, endpoint) = node(&noise.id(), 1, [10, 0, 0, 1]);
    let id = *record.id();
    table.add(&record, &endpoint, 0);
    assert!(table.next_due(0, 1).is_some());
    table.answered(&id, &endpoint, true, 100);
    for i in 0..90 {
        table.answered(&id, &endpoint, false, 200 + 100 * i);
    }
    assert_eq!(table.get(&id).unwrap().checks, 91);
    assert!(table.next_due(10_099, 1).is_none() && table.next_due(10_100, 1).is_some());
    table.answered(&id, &endpoint, true, 10_200);
    assert!(table.next_due(310_199, 1).is_none() && table.next_due(310_200, 1).is_some());
    // The local record changes while that check is on its way, so its answer doesn't mean
    // that the node heard of it.
    table.answered(&id, &endpoint, true, 310_300);
    assert!(table.next_due(320_199, 2).is_none() && table.next_due(320_200, 2).is_some());
    table.answered(&id, &endpoint, true, 320_300);
    assert!(table.next_due(620_299, 2).is_none() && table.next_due(620_300, 2).is_some());
}
