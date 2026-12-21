// Nodes that send each other packets through a list in place of a network.

use discv5::{Discovery, Family, Found, RESULT, Settings};
use enr::{Address, Builder, Endpoint, NodeId, Record};

pub const NODES: usize = 60;
const LOOKUPS: usize = 20;
/// How many milliseconds a packet takes.
const DELAY: u64 = 20;

fn endpoint(number: usize) -> Endpoint {
    Endpoint {
        address: Address::V4([10, 0, 0, number as u8]),
        port: 9000,
    }
}

/// An array that is a different one for each number.
fn unlike(number: usize, kind: u8) -> [u8; 32] {
    let mut out = [kind; 32];
    out[0] = number as u8;
    out
}

fn node(number: usize, first: Option<&Record>) -> Option<Discovery> {
    let secret = unlike(number, 1);
    let mut builder = Builder::new(1);
    builder.set_endpoint(&endpoint(number));
    let record = builder.sign(&secret, &unlike(number, 2))?;
    let mut bootnodes = Vec::new();
    if let Some(first) = first {
        bootnodes.push(first.clone());
    }
    let settings = Settings {
        family: Family::V4,
        bootnodes,
        protocols: Vec::new(),
        may_move: true,
    };
    Some(Discovery::new(
        &secret,
        &record,
        &unlike(number, 3),
        settings,
    ))
}

struct Network {
    nodes: Vec<Discovery>,
    packets: Vec<(Endpoint, Endpoint, Vec<u8>)>,
    now: u64,
}

impl Network {
    /// Lets time pass, and gives what the node `watched` finds.
    fn run(&mut self, time: u64, watched: usize) -> Vec<Found> {
        let mut out = Vec::new();
        for _ in 0..time / DELAY {
            self.now = self.now.saturating_add(DELAY);
            let mut packets = Vec::new();
            packets.append(&mut self.packets);
            for (from, to, packet) in packets {
                if let Address::V4([_, _, _, number]) = to.address {
                    if let Some(node) = self.nodes.get_mut(number as usize) {
                        node.receive(self.now, &from, &packet);
                    }
                }
            }
            let mut number = 0usize;
            for node in self.nodes.iter_mut() {
                if self.now % 100 == 0 {
                    node.tick(self.now);
                }
                for (to, packet) in node.take_packets() {
                    self.packets.push((endpoint(number), to, packet));
                }
                let mut found = node.take_found();
                if number == watched {
                    out.append(&mut found);
                }
                number = number.saturating_add(1);
            }
        }
        out
    }

    /// Whether fewer than 16 other nodes are closer to the target.
    fn is_close(&self, target: &NodeId, id: &NodeId, asks: &NodeId) -> bool {
        let mut closer = 0usize;
        for node in &self.nodes {
            let other = node.record().id();
            if other != asks && discv5::is_closer(target, other, id) {
                closer = closer.saturating_add(1);
            }
        }
        closer < RESULT
    }
}

/// How many of the closest nodes some lookups find, and how many there are.
pub fn run() -> (usize, usize) {
    let mut nodes: Vec<Discovery> = Vec::new();
    for number in 0..NODES {
        let first = nodes.first().map(|node| node.record().clone());
        if let Some(node) = node(number, first.as_ref()) {
            nodes.push(node);
        }
    }
    let mut network = Network {
        nodes,
        packets: Vec::new(),
        now: 1000,
    };
    network.run(60_000, 0);
    let mut right = 0usize;
    for asks in 0..LOOKUPS {
        let target = unlike(asks.wrapping_mul(11), 0x35);
        let now = network.now;
        let Some(node) = network.nodes.get_mut(asks) else {
            continue;
        };
        let own = *node.record().id();
        let Some(number) = node.lookup(now, &target) else {
            continue;
        };
        for found in network.run(10_000, asks) {
            let Found::Lookup {
                number: of,
                closest,
            } = found
            else {
                continue;
            };
            if of != number {
                continue;
            }
            for record in &closest {
                if network.is_close(&target, record.id(), &own) {
                    right = right.saturating_add(1);
                }
            }
        }
    }
    (right, LOOKUPS * RESULT)
}
